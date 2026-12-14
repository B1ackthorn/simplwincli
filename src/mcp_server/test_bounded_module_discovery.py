from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import shutil

import pytest

pytest.importorskip("fastmcp")

from mcp_server import simpl_mcp as server
from mcp_server.access import identity
from simplwin_assets import AssetRef, AssetSnapshot, AssetStore, canonical_json
from simplwin_controller import discovery
from simplwin_project import ProjectLock, ResolvedSnapshot
from smw_parser.parse_smw import Program
from smw_parser.semantic_ir import SemanticProgramIR


pytestmark = pytest.mark.usefixtures("relaxed_store_durability")

def _identity() -> identity.DeploymentIdentity:
    key = identity.IdentityKey.from_secret(
        key_id="test", generation=1, secret=sha256(b"bounded-discovery").digest()
    )
    return identity.DeploymentIdentity(identity.DURABLE, 1, (key,), 1)


def _catalog(tmp_path: Path, count: int = 72) -> tuple[Path, Path]:
    store_root = tmp_path / "assets"
    store = AssetStore(store_root, create=True)
    refs = []
    for index in range(count):
        source = tmp_path / f"Module{index:03}.cmc"
        source.write_bytes(
            (
                f"Name=Module{index:03}\r\n"
                "Sgntr=CresMacro\r\n"
                "NumFixedInputs=2\r\nNumFixedOutputs=1\r\nNumFixedParams=1\r\n"
                "MinVariableInputs=0\r\nMinVariableInputsList2=0\r\n"
                "MinVariableInputsList3=0\r\nMinVariableOutputs=0\r\n"
                "MinVariableOutputsList2=0\r\nMinVariableOutputsList3=0\r\n"
                "MinVariableParams=0\r\nInputCue1='First'\r\nInputCue2='Second'\r\n"
                "OutputCue1='Done'\r\nParameterCue1='Delay'\r\nIncl=1,2\r\n"
                "[\r\nObjTp=Sm\r\nH=1\r\n]\r\n"
            ).encode("latin-1")
        )
        descriptor = store.import_file(
            source,
            asset_id=f"test/modules/module-{index:03}",
            version="1.0",
            kind="stock-module",
            logical_path=f"modules/Module{index:03}.cmc",
            source_uri="https://example.invalid/catalog",
            license_class="organization-licensed",
            distribution="full-mirror",
            metadata={"source_relative_path": source.name},
        )
        refs.append(
            AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
        )
    snapshot = AssetSnapshot("test/modules", "1", tuple(refs), state="validated")
    snapshot_sha256 = store.create_snapshot(snapshot)
    lock = ProjectLock(
        project_id="test/discovery",
        project_sha256="1" * 64,
        target_profile="test/profile",
        snapshots=(ResolvedSnapshot("official", "test/modules", "1", snapshot_sha256),),
        assets=tuple(refs),
        overrides={},
    )
    lock_path = tmp_path / "simplwin.lock.json"
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    return store_root, lock_path


def _single_module_catalog(
    tmp_path: Path,
    source_text: str,
    *,
    compatibility: dict[str, str] | None = None,
    metadata: dict[str, str] | None = None,
) -> tuple[Path, Path, object]:
    store_root = tmp_path / "assets"
    store = AssetStore(store_root, create=True)
    source = tmp_path / "Special.cmc"
    source.write_bytes(source_text.encode("latin-1"))
    descriptor = store.import_file(
        source,
        asset_id="test/modules/special",
        version="1.0",
        kind="stock-module",
        logical_path="modules/Special.cmc",
        source_uri="https://example.invalid/catalog",
        license_class="organization-licensed",
        distribution="full-mirror",
        compatibility=compatibility,
        metadata=metadata,
    )
    reference = AssetRef(descriptor.asset_id, descriptor.version, descriptor.sha256)
    snapshot = AssetSnapshot("test/modules", "1", (reference,), state="validated")
    snapshot_sha256 = store.create_snapshot(snapshot)
    lock = ProjectLock(
        project_id="test/special",
        project_sha256="1" * 64,
        target_profile="test/profile",
        snapshots=(ResolvedSnapshot("official", "test/modules", "1", snapshot_sha256),),
        assets=(reference,),
        overrides={},
    )
    lock_path = tmp_path / "simplwin.lock.json"
    lock_path.write_bytes(canonical_json(lock.to_dict()))
    return store_root, lock_path, descriptor


def _program(
    path: Path, *, bindings: int = 1_050, long_parameter: bool = False
) -> None:
    blocks = ["[\nObjTp=Hd\nPrNm=Fixture\nVersion=1\n]\n"]
    for index in range(1, bindings + 1):
        blocks.append(f"[\nObjTp=Sg\nH={10000 + index}\nNm=Signal {index}\nSgTp=2\n]\n")
    fields = [
        "ObjTp=Sm",
        "H=391",
        "Nm=Target.umc",
        "SmC=155",
        "PrH=4",
        *(f"I{index}={10000 + index}" for index in range(1, bindings + 1)),
        f"P3={'x' * 9000 if long_parameter else '42'}",
    ]
    blocks.append("[\n" + "\n".join(fields) + "\n]\n")
    blocks.append("[\nObjTp=Sm\nH=392\nNm=Target.usp\nSmC=155\n]\n")
    blocks.append("[\nObjTp=Sm\nH=393\nNm=Target.umc\nSmC=6\n]\n")
    path.write_bytes("".join(blocks).encode("latin-1"))


@pytest.fixture(scope="module")
def _server_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("discovery-template")
    programs = root / "programs"
    programs.mkdir()
    store_root, lock = _catalog(root)
    (programs / lock.name).write_bytes(lock.read_bytes())
    _program(programs / "Fixture.smw")
    return root


@pytest.fixture
def configured_server(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, _server_template: Path
):
    shutil.copytree(_server_template, tmp_path, dirs_exist_ok=True)
    programs = tmp_path / "programs"
    target_lock = programs / "simplwin.lock.json"
    program = programs / "Fixture.smw"
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", tmp_path / "assets")
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", _identity())
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY_MUST_BE_DURABLE", False)
    return programs, target_lock, program


def _all_pages(call):
    items = []
    cursor = None
    pages = []
    while True:
        page = call(cursor)
        pages.append(page)
        items.extend(page["items"])
        assert discovery.canonical_size(page) <= discovery.MAX_CANONICAL_PAGE_BYTES
        cursor = page["next_cursor"]
        if cursor is None:
            assert page["collection_complete"] is True
            return items, pages


def test_catalog_pages_are_complete_ordered_and_lightweight(configured_server) -> None:
    _programs, lock, _program_path = configured_server
    items, pages = _all_pages(
        lambda cursor: server.catalog_modules_page(lock.name, limit=7, cursor=cursor)
    )
    assert len(items) == 72
    assert [item["filename"] for item in items] == sorted(
        item["filename"] for item in items
    )
    assert all("interface" not in item for item in items)
    assert len({page["snapshot_sha256"] for page in pages}) == 1
    assert server.catalog_modules_page(lock.name, query="no-match")["items"] == []


def test_catalog_interface_sections_reassemble_exactly(configured_server) -> None:
    _programs, lock, _program_path = configured_server
    summary = server.catalog_module_page(lock.name, "Module000.cmc")
    interface = summary["summary"]["interface"]
    assert interface["name"] == "Module000"
    assert interface["format"] == "cmc"
    assert interface["input_pin_count"] == 2
    assert interface["output_pin_count"] == 1
    assert interface["parameter_count"] == 1
    assert interface["dependency_count"] == 2
    assert isinstance(interface["complete"], bool)
    assert isinstance(interface["fixed_shape"], bool)
    pins, _pages = _all_pages(
        lambda cursor: server.catalog_module_page(
            lock.name, "Module000.cmc", section="input_pins", limit=1, cursor=cursor
        )
    )
    assert [pin["index"] for pin in pins] == [1, 2]


def test_catalog_refuses_each_unbound_lock_identity_through_both_tools(
    configured_server,
) -> None:
    programs, lock_path, _program = configured_server
    valid = json.loads(lock_path.read_bytes())
    wrong_snapshot = json.loads(lock_path.read_bytes())
    wrong_snapshot["snapshots"][0]["sha256"] = "0" * 64
    missing_assets = json.loads(lock_path.read_bytes())
    missing_assets["assets"] = []

    for name, document in (
        ("wrong-sha.lock.json", wrong_snapshot),
        ("missing-assets.lock.json", missing_assets),
    ):
        (programs / name).write_bytes(canonical_json(document))
        for call in (
            lambda: server.catalog_modules_page(name),
            lambda: server.catalog_module_page(name, "Module000.cmc"),
        ):
            with pytest.raises(ValueError, match="could not be completed"):
                call()

    assert valid["snapshots"][0]["sha256"] != "0" * 64
    assert valid["assets"]


def test_catalog_oversize_scalars_refuse_at_their_original_indices(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source = (
        "Name=Special\r\nSgntr=CresMacro\r\n"
        "NumFixedInputs=2\r\nNumFixedOutputs=0\r\nNumFixedParams=2\r\n"
        "MinVariableInputs=0\r\nMinVariableInputsList2=0\r\n"
        "MinVariableInputsList3=0\r\nMinVariableOutputs=0\r\n"
        "MinVariableOutputsList2=0\r\nMinVariableOutputsList3=0\r\n"
        "MinVariableParams=0\r\n"
        f"InputCue1='{'x' * 9000}'\r\nInputCue2='Kept'\r\n"
        f"ParameterCue1='{'y' * 9000}'\r\nParameterCue2='Kept Param'\r\n"
        "[\r\nObjTp=Sm\r\nH=1\r\n]\r\n"
    )
    store_root, lock, _descriptor = _single_module_catalog(tmp_path, source)
    programs = tmp_path / "programs"
    programs.mkdir()
    target_lock = programs / lock.name
    target_lock.write_bytes(lock.read_bytes())
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", store_root)
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", _identity())
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY_MUST_BE_DURABLE", False)

    for section in ("input_pins", "parameters"):
        with pytest.raises(
            discovery.DiscoveryItemTooLarge,
            match=rf"item-too-large: section={section} index=1$",
        ):
            server.catalog_module_page(lock.name, "Special.cmc", section=section)


def test_descriptor_policy_is_path_private_but_exactly_identity_bound(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    compatibility = {"runtime": "/owner/private/toolchain-root"}
    metadata = {
        "source_relative_path": "Special.cmc",
        "private_note": "/owner/private/source-root",
    }
    store_root, lock, descriptor = _single_module_catalog(
        tmp_path,
        "Name=Special\r\nSgntr=CresMacro\r\n[\r\nObjTp=Sm\r\nH=1\r\n]\r\n",
        compatibility=compatibility,
        metadata=metadata,
    )
    programs = tmp_path / "programs"
    programs.mkdir()
    target_lock = programs / lock.name
    target_lock.write_bytes(lock.read_bytes())
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "ASSET_STORE_ROOT", store_root)
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", _identity())
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY_MUST_BE_DURABLE", False)

    page = server.catalog_module_page(
        lock.name, "Special.cmc", section="descriptor_policy"
    )
    serialized = json.dumps(page, sort_keys=True)
    assert "/owner/private" not in serialized
    assert page["items"][0]["compatibility_entries"] == 1
    policy_identity = {
        "kind": descriptor.kind,
        "source_format": ".cmc",
        "license_class": descriptor.license_class,
        "distribution": descriptor.distribution,
        "media_type": descriptor.media_type,
        "compatibility": compatibility,
        "metadata_sha256": sha256(
            canonical_json({"metadata": metadata})
        ).hexdigest(),
        "metadata": metadata,
    }
    expected = sha256(
        discovery._DESCRIPTOR_POLICY_DOMAIN + canonical_json(policy_identity)
    ).hexdigest()
    assert page["summary"]["descriptor_policy_sha256"] == expected


def test_program_upgrade_targets_and_sparse_bindings_are_exact(
    configured_server,
) -> None:
    _programs, _lock, program = configured_server
    targets = server.program_inspection_page(
        program.name, section="module_instances", module_filename="TARGET.UMC", limit=1
    )
    assert [item["symbol_handle"] for item in targets["items"]] == [391]
    assert targets["collection_complete"] is True
    assert targets["summary"]["module_instances"]["affected_handle_count"] == 1
    from simplwin_authoring.upgrade import _affected_instance

    parsed = Program.load(program)
    semantic = SemanticProgramIR.from_program(parsed)
    ir_symbol = next(item for item in semantic.symbols if item.handle == 391)
    assert targets["items"][0] == _affected_instance(
        parsed.symbols[391], ir_symbol, parsed
    )
    inputs, pages = _all_pages(
        lambda cursor: server.program_inspection_page(
            program.name,
            section="inputs",
            symbol_handle=391,
            limit=100,
            cursor=cursor,
        )
    )
    assert len(inputs) == 1_050
    assert [row["pin"] for row in inputs] == list(range(1, 1_051))
    core = {
        "schema_version": "simplwin.module-upgrade-binding/v1",
        "handle": 391,
        "parent_handle": 4,
        "inputs": inputs,
        "outputs": [],
        "parameters": [{"index": 3, "value": "42"}],
    }
    assert (
        pages[0]["summary"]["selected_symbol"]["binding_sha256"]
        == sha256(canonical_json(core)).hexdigest()
    )


def test_cursor_refuses_cross_section_and_stale_source(configured_server) -> None:
    _programs, _lock, program = configured_server
    first = server.program_inspection_page(
        program.name, section="inputs", symbol_handle=391, limit=1
    )
    cursor = first["next_cursor"]
    assert cursor
    with pytest.raises(identity.CursorRefused) as cross_section:
        server.program_inspection_page(
            program.name, section="outputs", symbol_handle=391, cursor=cursor
        )
    assert cross_section.value.reason == identity.COLLECTION_CURSOR_BINDING_MISMATCH
    program.write_bytes(program.read_bytes() + b"[\nObjTp=Et\n]\n")
    with pytest.raises(identity.CursorRefused) as stale:
        server.program_inspection_page(
            program.name, section="inputs", symbol_handle=391, cursor=cursor
        )
    assert stale.value.reason == identity.COLLECTION_CURSOR_BINDING_MISMATCH


@pytest.mark.parametrize("limit", [True, 0, 101])
def test_invalid_limits_are_refused(configured_server, limit) -> None:
    _programs, lock, _program = configured_server
    with pytest.raises(discovery.DiscoveryError):
        server.catalog_modules_page(lock.name, limit=limit)


def test_single_oversize_scalar_is_refused_not_truncated(monkeypatch, tmp_path) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    program = programs / "Large.smw"
    _program(program, bindings=1, long_parameter=True)
    monkeypatch.setattr(server, "PROGRAMS_ROOT", programs)
    monkeypatch.setattr(server, "_DISCOVERY_IDENTITY", _identity())
    with pytest.raises(discovery.DiscoveryItemTooLarge, match="item-too-large"):
        server.program_inspection_page(
            program.name, section="parameters", symbol_handle=391
        )


def test_schema_is_the_exact_packaged_artifact() -> None:
    result = server.module_upgrade_request_schema()
    raw = (
        Path(__file__).resolve().parents[2]
        / "src/simplwin_authoring/schemas/module-upgrade-request-v1.schema.json"
    ).read_bytes()
    assert result["request_schema"] == json.loads(raw)
    assert result["request_schema_sha256"] == sha256(raw).hexdigest()
    assert result["request_schema"]["required"] == [
        "schema_version",
        "project_id",
        "entrypoint",
        "expected_source_sha256",
        "before_lock_sha256",
        "after_lock_sha256",
        "before_module",
        "after_module",
        "expected_comparison_sha256",
        "expected_classification",
        "expected_affected_handles",
    ]


def test_authorization_precedes_catalog_reads(monkeypatch, configured_server) -> None:
    _programs, lock, _program = configured_server
    called = False

    def forbidden(*_args, **_kwargs):
        nonlocal called
        called = True
        raise AssertionError("catalog was read before authorization")

    monkeypatch.setattr(discovery, "catalog_modules", forbidden)
    monkeypatch.setattr(
        server.access,
        "require_corpus_path",
        lambda *_args: (_ for _ in ()).throw(PermissionError("hidden")),
    )
    with pytest.raises(ValueError, match="could not be completed"):
        server.catalog_modules_page(lock.name)
    assert called is False


def test_inspection_refusals_name_the_missing_argument_and_where_it_comes_from(configured_server) -> None:
    _programs, _lock, program = configured_server
    with pytest.raises(ValueError, match="needs module_filename") as raised:
        server.program_inspection_page(program.name, section="module_instances")
    assert 'preflight_program_modules(section="instances")' in str(raised.value)
    assert str(_programs) not in str(raised.value)
    with pytest.raises(ValueError, match='need symbol_handle; section="symbols" lists'):
        server.program_inspection_page(program.name, section="inputs")
    with pytest.raises(ValueError, match="names no symbol"):
        server.program_inspection_page(program.name, section="outputs", symbol_handle=999_999)

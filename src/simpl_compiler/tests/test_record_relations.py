"""Five relation rows (families 12/13) are the hardcoded ledger; six (families 3, 4, 56, 205) come from the pinned catalog."""

from __future__ import annotations

import ast
from dataclasses import replace
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
from types import MappingProxyType
import zipfile

import pytest

from simpl_compiler.codegen import record_relations as relations


S8_CATALOG_PATH = (
    Path(__file__).resolve().parents[1] / "catalogs" / "record-pin-relations.json"
)


ROOT = Path(__file__).resolve().parents[3]

EXPECTED_LEDGER_SHA256 = (
    "50ea18c75b3eacd02f4465f156521f2c9a885df2645cb4ee399c8a3ddd5bc402"
)

EXPECTED_ARTIFACT_SHA256 = {
    "s4-f12-i12-o1": {
        "boot.bt": "622f53b3a46e4a4f27da613d1c55bdfed9d45c021fbaab773eaa615f4370b44e",
        "s4-f12-i12-o1.bin": (
            "1a8b72450675068d0e6822c0bb3ee972cd59ec53354ee0c6fa1a83c32097b502"
        ),
        "s4-f12-i12-o1.cdm": (
            "74ac2ae4ebcd9f54f376f0ca763e6a62e7f142f8c3a4e231c6669d425df4cdac"
        ),
        "s4-f12-i12-o1.lpz": (
            "c73b9a41b446848b466c0f35c2e22d9b2e490b020aa5cdf92ce2b6066dd7bd82"
        ),
        "s4-f12-i12-o1.rte": (
            "7e34b131d1c39f645cb16bd64787cc968f53ef1f5cdf2177b640f82966a046c5"
        ),
        "s4-f12-i12-o1.sig": (
            "d33ba651653f6045b345fdcff6d0415cec5626c6f1160267ee3a5206fc516b00"
        ),
    },
    "s4-f12-i12-o12": {
        "boot.bt": "4eded5494f958e8a959252d44b290d781605676c1344ef666e8f959635f441d6",
        "s4-f12-i12-o12.bin": (
            "85e098c16bfa0467c4371a235ec2018d29ffa0b1c51b8b697431975e752c1347"
        ),
        "s4-f12-i12-o12.cdm": (
            "74ac2ae4ebcd9f54f376f0ca763e6a62e7f142f8c3a4e231c6669d425df4cdac"
        ),
        "s4-f12-i12-o12.lpz": (
            "116173e45aada3dd688c3b76f93af47fe3c59abf11ca5c90b4869ce0c48ff6dc"
        ),
        "s4-f12-i12-o12.rte": (
            "9faae340df28b614f34e9883bf98dc19969b97d5ff280db67d630501d9429004"
        ),
        "s4-f12-i12-o12.sig": (
            "50c72ecf809e3b16055d27056d87a6dacd8401ee6dab3fe8569525b289669717"
        ),
    },
    "s4-f13-i123-o12": {
        "boot.bt": "f137d92bd1bbdcac55ebc18d3ce70595efea02009c043d092a1380c4f689b2a6",
        "s4-f13-i123-o12.bin": (
            "ed3a2797193a3c2d34570388f39bb90104ae9685b28662a765c3dec1747cf8ac"
        ),
        "s4-f13-i123-o12.cdm": (
            "74ac2ae4ebcd9f54f376f0ca763e6a62e7f142f8c3a4e231c6669d425df4cdac"
        ),
        "s4-f13-i123-o12.lpz": (
            "222a01244b68599f9e50c81b05b0c34dd71e573c6689d8d06d3b81ab46641135"
        ),
        "s4-f13-i123-o12.rte": (
            "c239f97cc35a9a34c5a45b5d6ca408709d73fbb5a971f7da4295d3b1f3a49476"
        ),
        "s4-f13-i123-o12.sig": (
            "4ed2ca31644778bfc92d3c96fd1ad568ef3406d07f7130700f5ef86e1e96da86"
        ),
    },
    "s4-f13-i3-o1": {
        "boot.bt": "002b23ad856c559fbacbee47e43deb9f5ff9fe924cd7f9c63ecd676517f21378",
        "s4-f13-i3-o1.bin": (
            "605c9ebb5e4fc0fb3a9652e01a4e7e92713a3085b171110f956426b95e553f33"
        ),
        "s4-f13-i3-o1.cdm": (
            "74ac2ae4ebcd9f54f376f0ca763e6a62e7f142f8c3a4e231c6669d425df4cdac"
        ),
        "s4-f13-i3-o1.lpz": (
            "2f3e73b07706ee1fe804b068091deeaafc96708204a753f1d1073806abeae40f"
        ),
        "s4-f13-i3-o1.rte": (
            "b66929e7bc6bc8cc43c40dacd8b5dc611e9a15a0769af0f2f81e8ddb189cd137"
        ),
        "s4-f13-i3-o1.sig": (
            "ba2286484ffbcc184ba917f9af93f091c2d6b08f1ade83fa68f4a71f835c9d1a"
        ),
    },
    "s4-f13-i3-o12": {
        "boot.bt": "cc0a8cf8221feb086a9d57279284c34af12d488b0b99f28fa9af06c739a97a01",
        "s4-f13-i3-o12.bin": (
            "1b14c0814d85ef819ae0e8861a2621677d3f1a744822ada8105ec22d987400aa"
        ),
        "s4-f13-i3-o12.cdm": (
            "74ac2ae4ebcd9f54f376f0ca763e6a62e7f142f8c3a4e231c6669d425df4cdac"
        ),
        "s4-f13-i3-o12.lpz": (
            "0b7f7573827c8b402bac08edda59d7058ccba9822e0fe1b82c959242f94cfeef"
        ),
        "s4-f13-i3-o12.rte": (
            "e380801a5618cd8c33fe851e79ae802e3c74e318d968c7ddf23c83cec7df6710"
        ),
        "s4-f13-i3-o12.sig": (
            "273656f94bf32b0b59e2c70d38fd27e29326a56c776d51b882376bebf2296cd5"
        ),
    },
}


EXPECTED_S8_CATALOG_SHA256 = (
    "0ce0a4728b6899063f2b3d8d5f244f473cc01b951519c5c4907b6f4a92afc5e2"
)
EXPECTED_S8_SOURCE_CANDIDATE_DOCUMENT_SHA256 = (
    "a85f6ce5e11070fde55ea9332d279511c9ef884baeb78cc978e13d68560d4508"
)
EXPECTED_S8_SOURCE_REPORT_DIGEST_SHA256 = (
    "6cf3b8a0b29fb03bcadaab4e158c3d284d36bb973e42aebd73232cd99a6194a0"
)
EXPECTED_S8_ADMITTED_CELL_KEYS = frozenset(
    {
        (3, ((1, 2), (1,), ())),
        (3, ((1, 2, 3), (1,), ())),
        (3, ((1, 2, 3, 4), (1,), ())),
        (4, ((1,), (1,), ())),
        (56, ((1, 2), (1,), ())),
        (205, ((1,), (1,), ())),
    }
)


class _FakeCatalogResource:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def joinpath(self, _name: str) -> "_FakeCatalogResource":
        return self

    def open(self, mode: str):
        assert mode == "rb"
        return io.BytesIO(self._data)


def _install_fake_s8_catalog(monkeypatch: pytest.MonkeyPatch, document: bytes) -> None:
    """Point the catalog loader at ``document`` and repin the file digest to it, so the internal checks run first."""

    monkeypatch.setattr(
        relations.importlib.resources, "files", lambda _pkg: _FakeCatalogResource(document)
    )
    monkeypatch.setattr(
        relations, "RECORD_RELATIONS_S8_CATALOG_SHA256", sha256(document).hexdigest()
    )


def test_ledger_is_exact_immutable_and_digest_pinned() -> None:
    assert len(relations.RECORD_RELATIONS) == 11
    assert len(relations.ADMITTED_CELL_KEYS) == 11
    assert relations.RELATION_LEDGER_SHA256 == EXPECTED_LEDGER_SHA256
    assert (
        relations.relation_ledger_sha256(relations.RECORD_RELATIONS)
        == EXPECTED_LEDGER_SHA256
    )
    validated = relations.validate_relation_ledger(relations.RECORD_RELATIONS)
    assert isinstance(validated, MappingProxyType)
    assert frozenset(validated) == relations.ADMITTED_CELL_KEYS


def test_s8_scope_is_exactly_the_six_catalog_cells() -> None:
    assert relations.S8_ADMITTED_CELL_KEYS == EXPECTED_S8_ADMITTED_CELL_KEYS
    assert len(relations.S8_RECORD_RELATIONS) == 6
    assert relations.ADMITTED_CELL_KEYS == (
        relations.S7_ADMITTED_CELL_KEYS | relations.S8_ADMITTED_CELL_KEYS
    )
    assert not (relations.S7_ADMITTED_CELL_KEYS & relations.S8_ADMITTED_CELL_KEYS)


def test_non_admitted_cells_do_not_consult_the_relation_mapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(relations, "_RELATION_BY_KEY", None)
    assert relations.resolve_digital_record_relation(3, {1: 10}, {1: 11}, {}) is None
    assert (
        relations.resolve_digital_record_relation(
            13, {1: 10, 2: 11}, {1: 12}, {}
        )
        is None
    )


def test_missing_admitted_row_refuses_instead_of_falling_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key = (12, ((1, 2), (1,), ()))
    reduced = {
        other_key: entry
        for other_key, entry in relations._RELATION_BY_KEY.items()
        if other_key != key
    }
    monkeypatch.setattr(relations, "_RELATION_BY_KEY", MappingProxyType(reduced))
    with pytest.raises(relations.RelationRouteError):
        relations.resolve_digital_record_relation(
            12, {1: 10, 2: 11}, {1: 12}, {}
        )


def test_tampered_rule_and_evidence_refuse_validation() -> None:
    # Family 12's actual input_rule is DESCENDING_CONNECTED_PIN, so flipping it to ASCENDING is a real tamper.
    first = next(entry for entry in relations.RECORD_RELATIONS if entry.family_code == 12)
    assert first.input_rule is relations.PinOrderRule.DESCENDING_CONNECTED_PIN
    others = tuple(
        entry for entry in relations.RECORD_RELATIONS if entry is not first
    )
    wrong_rule = replace(
        first, input_rule=relations.PinOrderRule.ASCENDING_CONNECTED_PIN
    )
    with pytest.raises(relations.RelationRouteError):
        relations.validate_relation_ledger((wrong_rule, *others))
    wrong_evidence = replace(first, output_evidence_sha256="0" * 64)
    with pytest.raises(relations.RelationRouteError):
        relations.validate_relation_ledger((wrong_evidence, *others))


def test_s7_duplicate_or_malformed_handles_fail_closed() -> None:
    with pytest.raises(relations.RelationRouteError):
        relations.resolve_digital_record_relation(
            12, {1: 10, 2: 10}, {1: 12}, {}
        )
    with pytest.raises(relations.RelationRouteError):
        relations.resolve_digital_record_relation(
            12, {1: 10, 2: 11}, {1: 10}, {}
        )
    with pytest.raises(relations.RelationRouteError):
        relations.resolve_digital_record_relation(
            12, {1: 10, 2: 11}, {1: 0}, {}
        )


def test_s8_reused_input_handles_preserve_prior_compile_behavior() -> None:
    decision = relations.resolve_digital_record_relation(
        3, {1: 10, 2: 10, 3: 11, 4: 12}, {1: 13}, {}
    )
    assert decision is not None
    assert decision.input_pin_order == (1, 2, 3, 4)
    with pytest.raises(relations.RelationRouteError):
        relations.resolve_digital_record_relation(
            3, {1: 10, 2: 11}, {1: 10}, {}
        )
    with pytest.raises(relations.RelationRouteError):
        relations.resolve_digital_record_relation(
            3, {1: 10, 2: 11}, {1: 0}, {}
        )


def test_relation_decision_refuses_missing_duplicate_and_boolean_pins() -> None:
    relation = relations.RECORD_RELATIONS[0]
    with pytest.raises(relations.RelationRouteError):
        relations.RelationDecision(
            family_code=relation.family_code,
            shape=relation.shape,
            input_pin_order=(1,),
            output_pin_order=(1,),
            relation_sha256=relation.sha256,
        )
    with pytest.raises(relations.RelationRouteError):
        relations.RelationDecision(
            family_code=relation.family_code,
            shape=relation.shape,
            input_pin_order=(True, 2),
            output_pin_order=(1,),
            relation_sha256=relation.sha256,
        )


def test_report_and_repr_are_sanitized_and_deterministic() -> None:
    first = relations.relation_ledger_report()
    second = relations.relation_ledger_report()
    assert first == second
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    serialized = json.dumps(first, sort_keys=True)
    for forbidden in (str(ROOT), "/home", "toggle-"):
        assert forbidden not in serialized
    for entry in relations.RECORD_RELATIONS:
        rendered = repr(entry)
        assert str(ROOT) not in rendered
        assert "toggle-" not in rendered


def test_product_module_has_no_dataset_tool_test_or_cli_dependency() -> None:
    path = ROOT / "src/simpl_compiler/codegen/record_relations.py"
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    assert not any(
        name.startswith(("tools", "simpl_compiler.tests", "simpl_compiler.dataset"))
        for name in imports
    )
    assert "argparse" not in source
    assert '__name__ == "__main__"' not in source


def test_product_wheel_contains_relation_module(tmp_path: Path) -> None:
    from release import build_reproducible_wheel

    before = {entry.name for entry in ROOT.iterdir()}
    try:
        result = build_reproducible_wheel.build_wheel(ROOT, tmp_path)
        wheel = next(tmp_path.glob("*.whl"))
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist()
            assert "simpl_compiler/codegen/record_relations.py" in names
            assert "simpl_compiler/catalogs/record-pin-relations.json" in names
        assert result["wheel"]["sha256"]
    finally:
        for entry in ROOT.iterdir():
            if entry.name in before:
                continue
            if entry.name == "build" or entry.name.endswith(".egg-info"):
                shutil.rmtree(entry, ignore_errors=True)


def test_s8_catalog_file_digest_is_pinned_and_matches_repository_bytes() -> None:
    data = S8_CATALOG_PATH.read_bytes()
    assert sha256(data).hexdigest() == EXPECTED_S8_CATALOG_SHA256
    assert sha256(data).hexdigest() == relations.RECORD_RELATIONS_S8_CATALOG_SHA256
    document = json.loads(data)
    assert (
        document["source_candidate_document_sha256"]
        == EXPECTED_S8_SOURCE_CANDIDATE_DOCUMENT_SHA256
    )
    assert (
        document["source_report_digest_sha256"]
        == EXPECTED_S8_SOURCE_REPORT_DIGEST_SHA256
    )
    assert len(document["rows"]) == 6


def test_s8_catalog_byte_tamper_refuses_at_load(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tampered = bytearray(S8_CATALOG_PATH.read_bytes())
    tampered[0] ^= 0x01
    monkeypatch.setattr(
        relations.importlib.resources,
        "files",
        lambda _pkg: _FakeCatalogResource(bytes(tampered)),
    )
    with pytest.raises(relations.RelationRouteError):
        relations._load_s8_catalog_rows()


def test_s8_catalog_oversize_refuses_before_digest_or_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        relations.importlib.resources,
        "files",
        lambda _pkg: _FakeCatalogResource(
            b"x" * (relations._S8_MAX_CATALOG_BYTES + 1)
        ),
    )
    with pytest.raises(relations.RelationRouteError, match="byte ceiling"):
        relations._load_s8_catalog_rows()


def test_s8_catalog_duplicate_top_level_key_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base_text = S8_CATALOG_PATH.read_text(encoding="utf-8")
    needle = '"schema_version": "simplwin.record-relations-catalog/v1",'
    assert base_text.count(needle) == 1
    duplicated_text = base_text.replace(needle, needle + needle, 1)
    document = duplicated_text.encode("utf-8")
    _install_fake_s8_catalog(monkeypatch, document)
    with pytest.raises(relations.RelationRouteError):
        relations._load_s8_catalog_rows()


def test_s8_catalog_unexpected_top_level_field_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parsed = json.loads(S8_CATALOG_PATH.read_bytes())
    parsed["unexpected_field"] = "x"
    document = json.dumps(parsed).encode("utf-8")
    _install_fake_s8_catalog(monkeypatch, document)
    with pytest.raises(relations.RelationRouteError):
        relations._load_s8_catalog_rows()


def test_s8_catalog_wrong_row_count_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    parsed = json.loads(S8_CATALOG_PATH.read_bytes())
    parsed["rows"] = parsed["rows"][:-1]
    document = json.dumps(parsed).encode("utf-8")
    _install_fake_s8_catalog(monkeypatch, document)
    with pytest.raises(relations.RelationRouteError):
        relations._load_s8_catalog_rows()


def test_s8_catalog_malformed_row_field_set_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parsed = json.loads(S8_CATALOG_PATH.read_bytes())
    del parsed["rows"][0]["evidence_identities"]
    document = json.dumps(parsed).encode("utf-8")
    _install_fake_s8_catalog(monkeypatch, document)
    with pytest.raises(relations.RelationRouteError):
        relations._load_s8_catalog_rows()


def test_s8_row_rejects_runtime_signum_and_multi_pin_not_applicable() -> None:
    base_row = {
        "family": 3,
        "inputs": [1, 2],
        "outputs": [1],
        "parameters": [],
        "discovery_observations": 2,
        "holdout_observations": 2,
        "input_status": "PROVEN_DISCRIMINATING",
        "output_status": "DEGENERATE_SINGLE_PIN",
        "input_pin_order_rule": "RUNTIME_SIGNUM_ASCENDING",
        "output_pin_order_rule": "NOT_APPLICABLE",
        "input_pin_order": [1, 2],
        "output_pin_order": [1],
        "cell_status": "PROVEN_FOR_PROMOTION_EVIDENCE",
        "evidence_identities": ["a" * 64, "b" * 64],
    }
    with pytest.raises(relations.RelationRouteError):
        relations._s8_build_relation(base_row)

    multi_pin_not_applicable = {
        **base_row,
        "input_pin_order_rule": "NOT_APPLICABLE",
    }
    with pytest.raises(relations.RelationRouteError):
        relations._s8_build_relation(multi_pin_not_applicable)


def test_s8_row_rejects_non_permutation_pin_order() -> None:
    row = {
        "family": 4,
        "inputs": [1],
        "outputs": [1],
        "parameters": [],
        "discovery_observations": 2,
        "holdout_observations": 2,
        "input_status": "DEGENERATE_SINGLE_PIN",
        "output_status": "DEGENERATE_SINGLE_PIN",
        "input_pin_order_rule": "NOT_APPLICABLE",
        "output_pin_order_rule": "NOT_APPLICABLE",
        "input_pin_order": [2],
        "output_pin_order": [1],
        "cell_status": "PROVEN_FOR_PROMOTION_EVIDENCE",
        "evidence_identities": ["a" * 64, "b" * 64],
    }
    with pytest.raises(relations.RelationRouteError):
        relations._s8_build_relation(row)


def test_s8_row_rejects_weakened_counts_identities_or_side_status() -> None:
    row = json.loads(S8_CATALOG_PATH.read_bytes())["rows"][0]
    for mutation in (
        {"discovery_observations": 1},
        {"holdout_observations": 1},
        {"evidence_identities": [row["evidence_identities"][0]]},
        {"input_status": "INSUFFICIENT_INDEPENDENCE"},
        {"output_status": "PROVEN_DISCRIMINATING"},
    ):
        with pytest.raises(relations.RelationRouteError):
            relations._s8_build_relation({**row, **mutation})


def test_s8_disjoint_scope_check_refuses_on_overlap() -> None:
    overlapping = frozenset({(12, ((1, 2), (1,), ()))})
    with pytest.raises(relations.RelationRouteError):
        relations._require_disjoint_admitted_scopes(overlapping, overlapping)
    relations._require_disjoint_admitted_scopes(
        relations.S7_ADMITTED_CELL_KEYS, relations.S8_ADMITTED_CELL_KEYS
    )


def test_s8_catalog_duplicate_cell_refuses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    row = json.loads(S8_CATALOG_PATH.read_bytes())["rows"][0]
    monkeypatch.setattr(relations, "_load_s8_catalog_rows", lambda: (row, row))
    with pytest.raises(relations.RelationRouteError, match="duplicate family/shape"):
        relations._build_s8_relations()


def test_s8_catalog_carries_no_record_kind_operation_or_path_data() -> None:
    text = S8_CATALOG_PATH.read_text(encoding="utf-8")
    for forbidden in (
        str(ROOT),
        "/home",
        "toggle-",
        "record_kind",
        "smw",
        ".smw",
        "signum",
    ):
        assert forbidden not in text

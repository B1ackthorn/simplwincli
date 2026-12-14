from __future__ import annotations

import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import parse_smw  # noqa: E402
import pin_names  # noqa: E402
import render_smw  # noqa: E402
from simpl_compiler.tests.owner_inputs import owner_input  # noqa: E402

LARGE_PROGRAM = owner_input("large-program")


def _sym(name, *, inputs=None, outputs=None, params=None, dvh=None, extras=None):
    return parse_smw.Symbol(
        handle=1,
        name=name,
        smc=1,
        parent=None,
        comment="",
        inputs=inputs or {},
        outputs=outputs or {},
        params=params or {},
        device_handle=dvh,
        extras=extras or {},
    )


def test_decode_signal():
    s = render_smw.decode_signal("X-82_[Power_On]")
    assert s.cls == "AV-hw" and s.instance == "82" and s.role == "Power_On"
    assert render_smw.decode_signal("//T-02_[Foo]").commented
    assert render_smw.decode_signal("R-04_Room_Exists_Fb").is_feedback
    assert render_smw.decode_signal("__digital_reserved__").is_placeholder
    assert render_smw.decode_signal("//__analog_reserved__").is_placeholder
    assert render_smw.decode_signal("MyRandomSignal").cls is None


def test_classify_module():
    m = render_smw.classify_module(_sym("Room Control v1.1.0.umc", inputs={1: 5}), False)
    assert m.carriage == "user-macro" and m.version == "1.1.0"
    assert (
        render_smw.classify_module(
            _sym("TCP_IP_CLIENT.usp", inputs={1: 5}), False
        ).carriage
        == "SIMPL+"
    )
    assert (
        render_smw.classify_module(
            _sym("MC4 Relay", inputs={1: 5}, dvh=10), False
        ).carriage
        == "device"
    )
    assert (
        render_smw.classify_module(_sym("OR", inputs={1: 5}), False).carriage
        == "builtin"
    )
    assert render_smw.classify_module(_sym("Logic"), True).carriage == "folder"


def test_pin_name_list_split(tmp_path):
    ush = tmp_path / "Foo.ush"
    ush.write_text(
        "[BEGIN]\nObjTp=Symbol\n"
        "InputCue1=Connect\nInputSigType1=0\n"
        "InputCue2=[~UNUSED~]\nInputSigType2=0\n"
        "InputList2Cue1=Tx$\nInputList2SigType1=4\n"
        "OutputCue1=ConnectFb\nOutputSigType1=0\n"
        "OutputList2Cue1=Status\nOutputList2SigType1=2\n"
        "OutputList2Cue2=Rx$\nOutputList2SigType2=4\n"
        "ParamCue5=Ipaddress\nParamCue6=Port\n"
        "[END]\n",
        encoding="latin-1",
    )
    sym = _sym(
        "Foo.usp",
        inputs={3: 100},
        outputs={1: 101, 2: 102, 3: 103},
        params={5: "203.0.113.5", 6: "23"},
        extras={"n1I": "2", "n1O": "1"},
    )
    pn = pin_names.PinNameResolver(tmp_path)(sym)
    assert pn is not None
    assert pn.inputs == {1: "Connect", 3: "Tx$"}
    assert pn.outputs == {1: "ConnectFb", 2: "Status", 3: "Rx$"}
    assert pn.params.get(5) == "Ipaddress" and pn.params.get(6) == "Port"


def test_pin_name_split_defaults_to_list1_len(tmp_path):
    ush = tmp_path / "Bar.ush"
    ush.write_text(
        "[BEGIN]\nObjTp=Symbol\nInputCue1=A\nInputCue2=B\nInputList2Cue1=C\n[END]\n",
        encoding="latin-1",
    )
    sym = _sym("Bar.usp", inputs={1: 1, 2: 2, 3: 3}, extras={})
    pn = pin_names.PinNameResolver(tmp_path)(sym)
    assert pn.inputs == {1: "A", 2: "B", 3: "C"}


def test_pin_name_missing_ush_returns_none(tmp_path):
    assert pin_names.PinNameResolver(tmp_path)(_sym("Nope.usp", inputs={1: 1})) is None
    assert pin_names.PinNameResolver(tmp_path)(_sym("Foo.umc", inputs={1: 1})) is None


def test_missing_cues_name_the_import_step(tmp_path, monkeypatch):
    monkeypatch.delenv("SIMPLWIN_ASSET_STORE", raising=False)
    with pytest.raises(ValueError, match="simplwin catalog cues-promote"):
        pin_names.PinNameResolver(tmp_path)(_sym("Device", dvh=1))


def test_builtin_fallback_for_symbol_outside_imported_table(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text('{"symbols": {}}')
    sym = _sym("Toggle", inputs={1: 1, 2: 2, 3: 3}, outputs={1: 4, 2: 5})
    assert pin_names.PinNameResolver(tmp_path, device_cue_path=path)(sym) is None
    fallback = pin_names.PinNameResolver(tmp_path, device_cue_path=path, resolve_builtins=True)(sym)
    assert fallback.inputs == {1: "set", 2: "reset", 3: "clock"}
    assert fallback.outputs == {1: "out", 2: "out*"}


def test_device_pin_names(tmp_path):
    import json

    (tmp_path / "device_cues.json").write_text(
        json.dumps(
            {
                "_cresdb": "x",
                "symbols": {
                    "18577": {
                        "digital": ["DeviceMode"],
                        "analog": ["[~UNUSED~]", "VideoSource"],
                        "serial": ["Stream"],
                        "params": {"1": "FriendlyName"},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    sym = parse_smw.Symbol(
        handle=1,
        name="DM-NVX-384C",
        smc=18577,
        parent=None,
        comment="X-81",
        inputs={1: 10},
        outputs={3: 11, 4: 12},
        params={1: "TX1"},
        device_handle=5,
        extras={},
    )
    pn = pin_names.PinNameResolver(tmp_path, device_cue_path=tmp_path / "device_cues.json")(sym)
    assert pn is not None
    assert pn.inputs[1] == "DeviceMode"
    assert pn.outputs[3] == "VideoSource"
    assert pn.outputs[4] == "Stream"
    assert 2 not in pn.inputs
    assert pn.params[1] == "FriendlyName"


def test_device_output_pins_use_output_cues(tmp_path):
    import json

    (tmp_path / "device_cues.json").write_text(
        json.dumps(
            {
                "symbols": {
                    "1": {
                        "digital": ["Enable", "Up"],
                        "digital_out": ["Enable_FB", "[~BeginGroup~]Sensed", "Sensed"],
                        "analog": ["Level"],
                        "analog_out": ["Level_FB"],
                        "serial": [],
                        "serial_out": [],
                    },
                    "2": {"digital": ["A", "B"], "analog": [], "serial": []},
                }
            }
        ),
        encoding="utf-8",
    )
    resolve = pin_names.PinNameResolver(tmp_path, device_cue_path=tmp_path / "device_cues.json")
    one = _sym("Dev", inputs={1: 1}, outputs={1: 2})
    one.smc = 1
    pn = resolve(one)
    assert pn.inputs == {1: "Enable", 2: "Up", 3: "Level"}
    assert pn.outputs == {1: "Enable_FB", 3: "Sensed", 4: "Level_FB"}
    two = _sym("Dev", inputs={1: 1}, outputs={2: 2})
    two.smc = 2
    assert resolve(two).outputs == {1: "A", 2: "B"}


def test_umc_pin_names(tmp_path):
    umc = tmp_path / "Demo.umc"
    umc.write_text(
        "[\nVersion=1\n]\n"
        "[\nObjTp=Symbol\nName=Demo\nNumFixedInputs=3\nNumFixedOutputs=2\n"
        "InputCue1=[Power_On]\nInputCue2=[~UNUSED~]\nInputCue3=[Volume_Up]\n"
        "OutputCue1=[~BEGINGROUP~]Feedback\nOutputCue2=[Power_Is_On]\n"
        "ParamCue1=Name\nParamCue2=Room ID\n"
        "]\n"
        "[\nObjTp=Sg\nH=99\nNm=internal\n]\n",
        encoding="latin-1",
    )
    sym = _sym(
        "Demo.umc", inputs={1: 10, 3: 11}, outputs={2: 12}, params={1: "Foyer", 2: "4"}
    )
    pn = pin_names.PinNameResolver(tmp_path)(sym)
    assert pn is not None
    assert pn.inputs == {1: "Power_On", 3: "Volume_Up"}
    assert pn.outputs == {2: "Power_Is_On"}
    assert pn.params == {1: "Name", 2: "Room ID"}


def _load_large_program():
    if not LARGE_PROGRAM.exists():
        return None
    return parse_smw.Program.load(LARGE_PROGRAM)


def test_renders_without_crash():
    prog = _load_large_program()
    if prog is None:
        return
    r = render_smw.Renderer(prog)
    assert r.header() and r.outline() and r.full()
    for h in list(prog.symbols)[:300]:
        r.block_detail(h)


def test_ascii_mode_emits_no_unicode_glyphs():
    prog = _load_large_program()
    if prog is None:
        return
    r = render_smw.Renderer(prog, ascii=True)
    text = "\n".join(
        r.header()
        + r.full()
        + r.outline()
        + r.trace(
            next(h for h, s in prog.signals.items() if s.drivers and s.consumers),
            direction="both",
        )
    )
    glyphs = "├└│◂▸«»▍…·↩▲▼→←⇄─═"
    present = sorted({g for g in glyphs if g in text})
    assert not present, f"unicode glyphs leaked into --ascii output: {present}"


def test_hide_empty_shrinks_outline():
    prog = _load_large_program()
    if prog is None:
        return
    full = render_smw.Renderer(prog, hide_empty=False).outline()
    lean = render_smw.Renderer(prog, hide_empty=True).outline()
    assert len(lean) <= len(full)


def _stock(smc, name=None, *, inputs=None, outputs=None, params=None):

    sym = _sym(name if name is not None else "unlabelled",
               inputs=inputs, outputs=outputs, params=params)
    sym.smc = smc
    return sym


def test_logic_decode():
    import logic_decode

    orr = _stock(3, "OR", inputs={1: 1, 2: 2, 3: 3}, outputs={1: 10})
    assert logic_decode.decode(orr, ["A", "B", "C"], ["Z"]) == ["Z = A OR B OR C"]
    assert logic_decode.decode(
        _stock(1, "AND", inputs={1: 1, 2: 2}, outputs={1: 10}), ["A", "B"], ["Z"]
    ) == ["Z = A AND B"]
    assert logic_decode.decode(
        _stock(205, "NOT", inputs={1: 1}, outputs={1: 10}), ["A"], ["Z"]
    ) == ["Z = NOT A"]
    assert logic_decode.decode(
        _stock(4, "NOR", inputs={1: 1, 2: 2}, outputs={1: 10}), ["A", "B"], ["Z"]
    ) == ["Z = NOT (A OR B)"]
    tt = _stock(
        28,
        "Truth Table",
        inputs={1: 1, 2: 2},
        outputs={1: 10},
        params={2: "H,L", 3: "L,L", 4: "H,L"},
    )
    assert logic_decode.decode(tt, ["P1_open", "P2_open"], ["G1"]) == [
        "G1 = P1_open AND NOT P2_open"
    ]
    assert logic_decode.decode(orr, ["//A", "B", "C"], ["//Z"]) == ["Z = A OR B OR C"]
    assert (
        logic_decode.decode(
            _stock(7777, "OR", inputs={1: 1}, outputs={1: 2}), ["A"], ["Z"]
        )
        is None
    )


def test_logic_decode_follows_the_class_and_not_the_label():

    import logic_decode

    mislabelled = _stock(1, "OR", inputs={1: 1, 2: 2}, outputs={1: 10})
    assert logic_decode.decode(mislabelled, ["In_A", "In_B"], ["Mid"]) == [
        "Mid = In_A AND In_B"
    ]
    note = logic_decode.label_note(mislabelled)
    assert note is not None
    assert "'OR'" in note and "SmC=1" in note and "AND" in note

    assert logic_decode.label_note(_stock(3, "OR")) is None
    assert logic_decode.label_note(_stock(7777, "Whatever")) is None
    assert logic_decode.label_note(_stock(1, "")) is None
    assert logic_decode.label_note(_stock(12, "Set/Reset Latch")) is None
    assert logic_decode.label_note(_stock(12, "Set Reset Latch")) is None


def test_crosspoint_bridge():
    S = parse_smw.Signal
    Y = parse_smw.Symbol
    powr = S(handle=100, name="X-99_[Power_On]", sig_type="digital", drivers=[(1, 1)])
    panel = S(
        handle=101,
        name="T-09_[Listen_01_Source]",
        sig_type="digital",
        consumers=[(2, 1)],
    )
    sw_sub = Y(
        handle=10, name="SUBSYSTEM", smc=156, parent=None, comment="X-99 [Test Room]"
    )
    hrsc_sub = Y(
        handle=11, name="SUBSYSTEM", smc=156, parent=None, comment="T-09 [Test Room]"
    )
    switcher = Y(
        handle=1,
        name="Room Switcher v1.2.0.umc",
        smc=200,
        parent=10,
        inputs={},
        outputs={1: 100},
    )
    hrsc = Y(
        handle=2,
        name="Rooms-Sources Controller v3.1.0.umc",
        smc=201,
        parent=11,
        inputs={1: 101},
        outputs={},
    )
    prog = parse_smw.Program(
        path="x",
        raw=None,
        signals={100: powr, 101: panel},
        symbols={1: switcher, 2: hrsc, 10: sw_sub, 11: hrsc_sub},
    )
    out = "\n".join(
        render_smw.Renderer(prog, ascii=True).trace(100, direction="backward", depth=2)
    )
    assert "Room Switcher" in out and "crosspoint" in out
    assert "Test Room" in out
    assert "Rooms-Sources Controller" in out
    assert "T-09_[Listen_01_Source]" in out
    out.encode("ascii")


def test_crosspoint_bridge_finds_a_versioned_rooms_module():
    S = parse_smw.Signal
    Y = parse_smw.Symbol
    powr = S(handle=100, name="X-99_[Power_On]", sig_type="digital", drivers=[(1, 1)])
    room = Y(handle=10, name="SUBSYSTEM", smc=156, parent=None, comment="X-99 [Test Room]")
    switcher = Y(handle=1, name="Room Switcher v1.2.0.umc", smc=200, parent=10, inputs={}, outputs={1: 100})
    rooms = Y(handle=2, name="Example Rooms v1.1.0.umc", smc=201, parent=10, inputs={}, outputs={})
    mixer = Y(handle=3, name="Conference Rooms Mixer.umc", smc=202, parent=10, inputs={}, outputs={})
    prog = parse_smw.Program(
        path="x", raw=None, signals={100: powr}, symbols={1: switcher, 2: rooms, 3: mixer, 10: room}
    )
    out = "\n".join(render_smw.Renderer(prog, ascii=True).trace(100, direction="backward", depth=2))
    assert "via room controller(s): " in out
    assert "Example Rooms" in out
    assert "Conference Rooms Mixer" not in out


def test_module_inline(tmp_path):
    import module_inline

    (tmp_path / "Plain.umc").write_text(
        "[\nObjTp=Symbol\nInputCue1=[A]\n]\n[\nObjTp=Sm\nH=5\nNm=OR\n]\n",
        encoding="latin-1",
    )
    (tmp_path / "Compiled.umc").write_text(
        "[\nObjTp=Symbol\nInputCue1=[A]\n]\nFeSchVr=001\n\x00\x00\x00",
        encoding="latin-1",
    )
    assert module_inline.find_plaintext_umc("Plain.umc", [tmp_path]) is not None
    assert module_inline.find_plaintext_umc("Compiled.umc", [tmp_path]) is None
    assert "compiled" in module_inline.module_status("Compiled.umc", [tmp_path]).lower()

    mod = parse_smw.RawDocument(
        blocks=[
            parse_smw.RawBlock(
                [("ObjTp", "Symbol"), ("InputCue1", "[A]"), ("OutputCue1", "[Z]")]
            )
        ]
    )
    mprog = parse_smw.Program.from_raw(mod, path="m")
    psym = parse_smw.Symbol(
        handle=1,
        name="X.umc",
        smc=1,
        parent=None,
        comment="",
        inputs={1: 100},
        outputs={1: 101},
        params={},
        device_handle=None,
        extras={"n1I": "1", "n1O": "1"},
    )
    pprog = parse_smw.Program(
        path="p",
        raw=None,
        signals={
            100: parse_smw.Signal(100, "PIN", "digital"),
            101: parse_smw.Signal(101, "OUT", "digital"),
        },
        symbols={1: psym},
    )
    assert module_inline.boundary_subst(psym, pprog, mprog) == {
        "[A]": "PIN",
        "[Z]": "OUT",
    }


def test_module_resolution_fails_closed_on_byte_different_duplicate_roots(tmp_path):
    import module_inline

    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    body_a = "[\nObjTp=Sm\nH=1\nSmC=205\nNm=NOT\n]\n"
    body_b = "[\nObjTp=Sm\nH=1\nSmC=3\nNm=OR\n]\n"
    (first / "Shared.umc").write_text(body_a, encoding="latin-1")
    (second / "shared.UMC").write_text(body_b, encoding="latin-1")

    result = module_inline.resolve_plaintext_umc("Shared.umc", [first, second])
    assert result.status == "ambiguous"
    assert result.path is None
    assert tuple(p.name for p in result.candidates) == ("Shared.umc", "shared.UMC")
    assert module_inline.find_plaintext_umc("Shared.umc", [first, second]) is None
    assert "ambiguous" in module_inline.module_status(
        "Shared.umc", [first, second]
    )

    (second / "shared.UMC").write_text(body_a, encoding="latin-1")
    result = module_inline.resolve_plaintext_umc("Shared.umc", [first, second])
    assert result.status == "resolved"
    assert result.path == first / "Shared.umc"
    assert len(result.candidates) == 2


def test_module_resolution_treats_stale_internal_identity_as_advisory(tmp_path):
    import module_inline

    path = tmp_path / "Renamed.umc"
    path.write_text(
        "[\nObjTp=Hd\nPrNm=Original.umc\n]\n"
        "[\nObjTp=Symbol\nMcNm=Original\nSmplCName=Original.umc\n"
        "FileName=Original.umc\n]\n"
        "[\nObjTp=Sm\nH=1\nSmC=205\nNm=NOT\n]\n",
        encoding="latin-1",
    )
    result = module_inline.resolve_plaintext_umc("Renamed.umc", [tmp_path])
    assert result.status == "resolved"
    assert result.path == path
    assert result.advisory_name_drift is True
    assert module_inline.module_status("Renamed.umc", [tmp_path]) == ""

    path.write_text(
        path.read_text(encoding="latin-1").replace("Original", "Renamed"),
        encoding="latin-1",
    )
    result = module_inline.resolve_plaintext_umc("Renamed.umc", [tmp_path])
    assert result.status == "resolved"
    assert result.path == path
    assert result.advisory_name_drift is False


def test_module_resolution_returns_one_listed_name_for_hard_links(tmp_path):
    import module_inline

    first = tmp_path / "Mixed.umc"
    first.write_text("[\nObjTp=Sm\nH=1\nSmC=205\nNm=NOT\n]\n", encoding="latin-1")
    alias = tmp_path / "mIXED.UMC"
    if not alias.exists():
        alias.hardlink_to(first)
    second = tmp_path / "second"
    second.mkdir()
    (second / "MIXED.umc").hardlink_to(first)

    result = module_inline.resolve_plaintext_umc("mixed.umc", [tmp_path, second])
    assert result.status == "resolved"
    assert result.candidates == (first,)
    assert result.path.name == "Mixed.umc"


def test_module_resolution_never_escapes_a_search_root(tmp_path):
    import module_inline

    root = tmp_path / "modules"
    root.mkdir()
    outside = tmp_path / "Outside.umc"
    outside.write_text("[\nObjTp=Sm\nH=1\nSmC=205\nNm=NOT\n]\n", encoding="latin-1")

    assert module_inline.resolve_plaintext_umc("../Outside.umc", [root]).status == (
        "not_found"
    )

    (root / "Outside.umc").symlink_to(outside)
    assert module_inline.resolve_plaintext_umc("Outside.umc", [root]).status == (
        "not_found"
    )


def test_module_expansion_propagates_typed_resource_failures(tmp_path, monkeypatch):
    import module_inline

    source = tmp_path / "Macro.umc"
    source.write_bytes(b"[\nObjTp=Sm\nH=1\nNm=NOT\n]\n")
    symbol = _sym("Macro.umc", inputs={1: 100})
    program = parse_smw.Program(
        path="parent.smw",
        raw=None,
        signals={100: parse_smw.Signal(100, "IN", "digital")},
        symbols={1: symbol},
    )
    renderer = render_smw.Renderer(
        program,
        expand=1,
        module_dirs=[tmp_path],
    )
    monkeypatch.setattr(module_inline, "find_plaintext_umc", lambda *_args: source)

    def resource_failure(*_args, **_kwargs):
        raise parse_smw.SmwResourceLimitError("bounded module rejected")

    monkeypatch.setattr(parse_smw.Program, "load", resource_failure)
    with pytest.raises(parse_smw.SmwResourceLimitError, match="bounded module"):
        renderer._expand_module(symbol, "")


def test_module_identity_digest_is_privacy_safe_domain_separated_and_stable():
    import hashlib

    import module_inline

    digest = module_inline.module_identity_digest("MultiDelay.umc")
    assert len(digest) == 64
    assert all(ch in "0123456789abcdef" for ch in digest)
    assert "multidelay" not in digest.lower()
    assert digest == module_inline.module_identity_digest("  MultiDelay  .umc")
    assert digest == module_inline.module_identity_digest("MULTIDELAY")
    assert digest == module_inline.module_identity_digest(
        r"C:\authorized\snapshot\MultiDelay.umc"
    )
    assert digest == module_inline.module_identity_digest(
        "/authorized/snapshot/MultiDelay.cmc"
    )
    assert digest != module_inline.module_identity_digest("OtherModule")
    bare = hashlib.sha256(
        module_inline.normalize_module_identity("MultiDelay.umc").encode("utf-8")
    ).hexdigest()
    assert digest != bare


def test_trace_terminates():
    prog = _load_large_program()
    if prog is None:
        return
    r = render_smw.Renderer(prog)
    seed = next((h for h, s in prog.signals.items() if s.drivers and s.consumers), None)
    if seed is None:
        return
    out = r.trace(seed, direction="both", depth=3)
    assert out and len(out) < 5000


if __name__ == "__main__":
    import traceback

    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    import tempfile

    passed = 0
    for fn in fns:
        try:
            if "tmp_path" in fn.__code__.co_varnames[: fn.__code__.co_argcount]:
                with tempfile.TemporaryDirectory() as d:
                    fn(Path(d))
            else:
                fn()
            passed += 1
            print(f"  ok  {fn.__name__}")
        except Exception:
            print(f"FAIL  {fn.__name__}")
            traceback.print_exc()
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(0 if passed == len(fns) else 1)

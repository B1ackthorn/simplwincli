import pytest

from simplwin_catalog.catalog import scan_simplplus_header
from simplwin_catalog.construction import ConstructionError
from simplwin_catalog.simplplus_header import named_counts, read_simplplus_header, simplplus_instance_contract


def header(*, leading=(), **changes) -> bytes:
    fields = {
        "ObjTp": "Symbol", "Name": "Fixture", "InputCue1": "go", "InputSigType1": "Digital",
        "InputList2Cue1": "level", "InputList2SigType1": "Analog", "InputList2Cue2": "text$", "InputList2SigType2": "Serial",
        "OutputCue1": "done", "OutputSigType1": "Digital", "OutputList2Cue1": "reply$", "OutputList2SigType1": "Serial",
        "ParamCue1": "[Reference Name]", "ParamSigType1": "String", "ParamCue2": "Count", "ParamSigType2": "Constant",
        "MinVariableInputs": "1", "MaxVariableInputs": "1", "MinVariableInputsList2": "2", "MaxVariableInputsList2": "2",
        "MinVariableOutputs": "1", "MaxVariableOutputs": "1", "MinVariableOutputsList2": "1", "MaxVariableOutputsList2": "1",
        "MinVariableParams": "1", "MaxVariableParams": "1", "NumFixedParams": "1", **changes,
    }
    fields = {key: value for key, value in fields.items() if value is not None}
    ordered = [*((key, fields.pop(key)) for key in leading), *fields.items()]
    body = "".join(f"  {key}={value}\r\n" for key, value in ordered)
    return ("[BEGIN]\r\n  Version=1\r\n[END]\r\n[BEGIN]\r\n" + body + "[END]\r\n").encode()


def contract(data: bytes, **named):
    declared = read_simplplus_header("Fixture.csp", data)
    return simplplus_instance_contract(declared, named_counts(declared, **named))


def test_a_fixed_header_numbers_each_direction_across_its_two_lists():
    shape = contract(header())
    assert [(p.index, p.cue, p.signal_types) for p in shape.inputs] == [
        (1, "go", ("digital",)), (2, "level", ("analog",)), (3, "text$", ("serial",))]
    assert [(p.index, p.cue) for p in shape.outputs] == [(1, "done"), (2, "reply$")]
    assert [(p.index, p.cue, p.domains) for p in shape.parameters] == [
        (1, "[Reference Name]", ("string",)), (2, "Count", ("constant",))]
    assert shape.list_counts == {"Input": 1, "InputList2": 2, "Output": 1, "OutputList2": 1, "Param": 2}
    assert read_simplplus_header("Fixture.csp", header()).fixed_shape


def test_cue_fields_ahead_of_the_type_field_are_read():
    assert contract(header(leading=("InputCue1", "InputSigType1"))).inputs[0].cue == "go"


def test_a_trailing_repeating_position_reaches_the_highest_named_element():
    data = header(InputList2Cue2="levels[#]", InputList2SigType2="Analog", MaxVariableInputsList2="9",
                  ParamCue2="Limit[#]", MaxVariableParams="4")
    assert [p.cue for p in contract(data).inputs] == ["go", "level", "levels[1]"]
    shape = contract(data, inputs=["go", "LEVELS[3]"], parameters=["Limit[2]"])
    assert [p.cue for p in shape.inputs] == ["go", "level", "levels[1]", "levels[2]", "levels[3]"]
    assert [p.cue for p in shape.parameters] == ["[Reference Name]", "Limit[1]", "Limit[2]"]
    assert shape.list_counts["InputList2"] == 4 and shape.list_counts["Param"] == 3
    with pytest.raises(ConstructionError, match="LIBRARY-SHAPE"):
        contract(data, inputs=["levels[9]"])


def test_an_array_written_out_to_the_maximum_repeats_from_the_minimum():
    extra = {f"ParamCue{index + 2}": f"Limit[{index}]" for index in range(1, 4)}
    extra.update({f"ParamSigType{index + 2}": "Constant" for index in range(1, 4)})
    data = header(MinVariableParams="2", MaxVariableParams="4", **extra)
    assert [p.cue for p in contract(data).parameters] == ["[Reference Name]", "Count", "Limit[1]"]
    assert [p.cue for p in contract(data, parameters=["limit[3]"]).parameters][-1] == "Limit[3]"
    assert not read_simplplus_header("Fixture.csp", data).fixed_shape
    with pytest.raises(ConstructionError, match="LIBRARY-MODULE-VARIABLE"):
        contract(header(MinVariableParams="2", MaxVariableParams="4", **{**extra, "ParamCue4": "Other"}))


def test_a_repeating_position_with_one_size_is_a_fixed_shape():
    data = header(InputList2Cue2="levels[#]", InputList2SigType2="Analog", MinVariableInputsList2="4", MaxVariableInputsList2="4")
    assert [p.cue for p in contract(data).inputs] == ["go", "level", "levels[1]", "levels[2]", "levels[3]"]
    assert read_simplplus_header("Fixture.csp", data).fixed_shape
    with pytest.raises(ConstructionError, match="LIBRARY-SHAPE"):
        contract(data, inputs=["levels[4]"])


def test_an_unused_position_keeps_its_number_and_takes_no_signal():
    shape = contract(header(InputList2Cue1="[~UNUSED~]"))
    assert [(p.index, p.policy) for p in shape.inputs] == [(1, "required"), (2, "absent"), (3, "required")]


def test_a_list_parameter_names_its_values():
    parameter = contract(header(ParamCue2="Mode,Off,On", ParamSigType2="List")).parameters[1]
    assert (parameter.cue, parameter.choices) == ("Mode", ("Off", "On"))


@pytest.mark.parametrize("offset", ["2", "expand_separately"])
def test_an_output_offset_leaves_the_instance_contract_as_it_is(offset):
    assert contract(header(OffsetOutputs=offset)) == contract(header())


@pytest.mark.parametrize("changes,code", [
    ({"MinVariableInputsList2": "1"}, "LIBRARY-MODULE-VARIABLE"),
    ({"MaxVariableInputsList2": "5"}, "LIBRARY-MODULE-VARIABLE"),
    ({"InputList2Cue1": "level[#]"}, "LIBRARY-MODULE-VARIABLE"),
    ({"MinVariableParams": "0"}, "LIBRARY-MODULE-VARIABLE"),
    ({"ParamCue1": "Name"}, "LIBRARY-MODULE-INTERFACE"),
    ({"InputList2Cue2": "LEVEL"}, "LIBRARY-MODULE-INTERFACE"),
    ({"InputList2Cue2": None, "InputList2Cue3": "late"}, "LIBRARY-MODULE-INTERFACE"),
    ({"InputSigType1": "Analog"}, "LIBRARY-PIN-TYPE"),
    ({**{f"{side}{part}{index}": None for side in ("Input", "InputList2", "Output", "OutputList2")
         for part in ("Cue", "SigType") for index in (1, 2)},
      **{f"{bound}Variable{plural}": "0" for bound in ("Min", "Max")
         for plural in ("Inputs", "InputsList2", "Outputs", "OutputsList2")}}, "LIBRARY-MODULE-NO-PIN"),
    ({"ParamSigType2": "Colour"}, "LIBRARY-PARAMETER-TYPE"),
])
def test_what_an_instance_cannot_be_derived_from_is_refused(changes, code):
    with pytest.raises(ConstructionError, match=code):
        contract(header(**changes))


def test_a_second_symbol_definition_is_refused():
    with pytest.raises(ConstructionError, match="LIBRARY-MODULE-INTERFACE"):
        read_simplplus_header("Fixture.csp", header() + b"[BEGIN]\r\n  ObjTp=Symbol\r\n[END]\r\n")


def test_the_interface_is_identified_by_its_header_and_names_a_refusal():
    good = scan_simplplus_header(header(), source_name="Fixture.csp", header_sha256="a" * 64)
    assert (good.format, good.complete, good.fixed_shape, good.parameters) == ("csp", True, True, ("[Reference Name]", "Count"))
    assert good.interface_sha256 != scan_simplplus_header(header(), source_name="Fixture.csp", header_sha256="b" * 64).interface_sha256
    bad = scan_simplplus_header(header(MinVariableParams="0"), source_name="Fixture.csp", header_sha256="a" * 64)
    assert not bad.complete and "LIBRARY-MODULE-VARIABLE" in bad.issues[0]

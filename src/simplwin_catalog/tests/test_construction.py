import pytest

from simplwin_catalog.construction import ConstructionError, construct_component
from simplwin_authoring.library_insertion import parameter_literal


def stock(**fields):
    values = {"Code": "20", "Name": "Buffer", "NumFixedInputs": "1", "MaxVariableInputs": "4000",
              "MaxVariableOutputs": "4000", "Expand": "expand_inputs_with_outputs", "InputCue1": "enable",
              "InputCue2": "i#", **fields}
    return {"summary": {"kind": "symbol"}, "definition": {"fields": values, "compact_fields": dict(values)}}


def block(**fields):
    return ("[\r\n" + "\r\n".join(f"{k}={v}" for k, v in fields.items()) + "\r\n]\r\n").encode()


def macro(*, outputs=True, **header):
    fields = {"ObjTp": "Symbol", "Name": "Fixture", "NumFixedInputs": "3", "NumFixedParams": "1",
              "InputCue1": "start", "InputCue2": "[~UNUSED~]", "InputCue3": "data$",
              "ParamCue1": "label", "ParamSigType1": "String", "OutputCue1": "result$", **header}
    if outputs:
        fields["NumFixedOutputs"] = "1"
    arguments = {"ObjTp": "Sm", "H": "6", "SmC": "55", "mI": "3", "I1": "4", "I2": "5", "I3": "7",
                 "mO": "1", "mP": "1", "P1": "label"}
    if outputs:
        arguments["O1"] = "8"
    return b"".join([block(**fields), block(**arguments), block(ObjTp="Sg", H="4", Nm="start"),
                     block(ObjTp="Sg", H="5", Nm="unused", SgTp="31"),
                     block(ObjTp="Sg", H="7", Nm="data$", SgTp="4"),
                     block(ObjTp="Sg", H="8", Nm="result$", SgTp="4")])


def module_entry(format="umc"):
    return {"summary": {"kind": "module", "name": "Fixture", "source_path": f"Fixture.{format}"},
            "definition": {"format": format}}


@pytest.mark.parametrize("lanes", [1, 7, 43, 1001, 4000])
def test_buffer_expands_from_definition_in_either_direction(lanes):
    for requested in [{"inputs": lanes + 1}, {"outputs": lanes}]:
        shape = construct_component(stock(), requested)
        assert len(shape.inputs) == lanes + 1 and len(shape.outputs) == lanes
        assert shape.inputs[-1].cue == f"i{lanes}"


@pytest.mark.parametrize("requested,code", [({"inputs": 4, "outputs": 2}, "COUPLING"),
                                           ({"outputs": 4001}, "SHAPE"), ({"outputs": True}, "SHAPE")])
def test_bad_counts_fail_before_writing(requested, code):
    with pytest.raises(ConstructionError, match=code):
        construct_component(stock(), requested)


@pytest.mark.parametrize("mode,requested,expected", [
    ("expand_outputs_with_params", {"outputs": 5}, (1, 5, 5)),
    ("expand_outputs_with_2_parameters", {"outputs": 5}, (1, 5, 10)),
    ("expand_p_with_i_xor_o", {"inputs": 1, "outputs": 7}, (1, 7, 7)),
    ("expand_p_with_i_xor_o", {"inputs": 9, "outputs": 1}, (9, 1, 9)),
    ("expand_parameters_with_total_inputs_and_outputs", {"inputs": 4, "outputs": 6}, (4, 6, 10)),
])
def test_parameter_cardinality_follows_declared_expansion(mode, requested, expected):
    entry = stock(NumFixedInputs="0", Expand=mode, MaxVariableParams="4000", InputCue1="i#", ParamCue1="p#")
    shape = construct_component(entry, requested)
    assert (len(shape.inputs), len(shape.outputs), len(shape.parameters)) == expected


def test_analog_initialize_refuses_two_expanded_sides():
    with pytest.raises(ConstructionError, match="COUPLING"):
        construct_component(stock(Expand="expand_p_with_i_xor_o", NumFixedInputs="0", MaxVariableParams="4000"),
                            {"inputs": 2, "outputs": 3})


def test_definition_disagreement_is_not_silently_selected():
    entry = stock()
    entry["definition"]["compact_fields"]["NumFixedInputs"] = "2"
    with pytest.raises(ConstructionError, match="VARIANTS"):
        construct_component(entry)


@pytest.mark.parametrize("format", ["umc", "cmc"])
def test_macro_types_and_layout_come_from_public_source(format):
    shape = construct_component(module_entry(format), source=macro())
    assert [p.signal_types for p in shape.inputs] == [("digital",), (), ("serial",)]
    assert shape.inputs[1].policy == "absent"
    assert shape.outputs[0].signal_types == ("serial",)
    assert parameter_literal(shape.parameters[0], {"text": "Living room"}) == "Living room"
    assert parameter_literal(shape.parameters[0], {"bytes_hex": "010D"}) == "\\x01\\x0D"


def test_missing_fixed_output_count_means_zero_despite_default_cue():
    shape = construct_component(module_entry(), source=macro(outputs=False))
    assert shape.outputs == ()
    with pytest.raises(ConstructionError, match="SHAPE"):
        construct_component(module_entry(), {"outputs": 1}, source=macro(outputs=False))


def test_parameter_description_includes_actual_source_uses():
    source = macro() + block(ObjTp="Sm", H="20", SmC="32", mP="1", P1="\\[#label\\]00h")
    parameter = construct_component(module_entry(), source=source).parameters[0]
    assert parameter.to_dict()["source_examples"] == [{"symbol_code": 32, "parameter": 1, "expression": "\\[#label\\]00h"}]


@pytest.mark.parametrize("source,code", [
    (macro(MaxVariableOutputs="32"), "VARIABLE"),
    (macro(InputSigType3="Digital"), "PIN-TYPE"),
    (macro().replace(b"I2=5", b"I2=4"), "LAYOUT"),
    (macro() + block(ObjTp="Sm", H="7", SmC="3", I1="5"), "LAYOUT"),
    (macro().replace(b"I3=7", b"I2=7"), "INTERFACE"),
    (macro().replace(b"SgTp=4", b"SgTp=4\r\nSgTp=0"), "INTERFACE"),
    (macro(InputCue2="[~ENDGROUP~]"), "LAYOUT"),
])
def test_unsafe_macro_interfaces_have_named_refusals(source, code):
    with pytest.raises(ConstructionError, match=code):
        construct_component(module_entry(), source=source)


def test_parameter_domains_and_source_constraints():
    from simplwin_catalog.construction import ConstructionParameter

    number = ConstructionParameter(1, "route", ("constant",), pattern="[1-9A-D][0-9A-F]{3}")
    assert parameter_literal(number, {"literal": "1001h"}) == "1001h"
    for value in [{"text": "1001"}, {"literal": "1001"}, {"literal": "FFFFh"}, {"literal": "70000d"}]:
        with pytest.raises(ConstructionError, match="PARAMETER-VALUE"):
            parameter_literal(number, value)
    duration = ConstructionParameter(1, "delay", ("duration",))
    assert parameter_literal(duration, {"literal": "0.5s"}) == "0.5s"
    with pytest.raises(ConstructionError, match="PARAMETER-VALUE"):
        parameter_literal(duration, {"literal": "-5s"})


def test_an_open_parameter_declaration_keeps_only_the_types_it_can_read():
    parameter = construct_component(
        module_entry("cmc"), source=macro(ParamSigType1="Time|Percent|Constant|String|FileName|HexAddress|Any")).parameters[0]
    assert parameter.domains == ("duration", "constant", "string")
    assert "choices" not in parameter.to_dict()
    for declared in ["HexAddress", "Any", "Time|Unknown"]:
        with pytest.raises(ConstructionError, match="PARAMETER-TYPE"):
            construct_component(module_entry("cmc"), source=macro(ParamSigType1=declared))


def test_a_list_parameter_takes_only_the_values_its_definition_names():
    parameter = construct_component(
        module_entry("cmc"), source=macro(ParamSigType1="List", ParamCue1="label,0d,1d")).parameters[0]
    assert (parameter.cue, parameter.domains, parameter.choices) == ("label", ("list",), ("0d", "1d"))
    assert parameter.to_dict()["choices"] == ["0d", "1d"]
    assert parameter_literal(parameter, {"literal": "1d"}) == "1d"
    for value in [{"literal": "2d"}, {"text": "0d"}, {"literal": "1"}]:
        with pytest.raises(ConstructionError, match="PARAMETER-VALUE"):
            parameter_literal(parameter, value)
    for cue in ["label", "label,0d,0d", "label,,1d"]:
        with pytest.raises(ConstructionError, match="PARAMETER-TYPE|INTERFACE"):
            construct_component(module_entry("cmc"), source=macro(ParamSigType1="List", ParamCue1=cue))


def test_a_header_field_may_repeat_only_with_one_value():
    repeated = macro().replace(b"Name=Fixture\r\n", b"Name=Fixture\r\nName=Fixture\r\n")
    assert construct_component(module_entry("cmc"), source=repeated).name == "Fixture"
    with pytest.raises(ConstructionError, match="INTERFACE"):
        construct_component(module_entry("cmc"), source=macro().replace(b"Name=Fixture\r\n", b"Name=Fixture\r\nName=Other\r\n"))


@pytest.mark.parametrize("text,pattern", [("Label of the room", None), ("[A-Z]{1,8}", "[A-Z]{1,8}")])
def test_only_constraint_notation_constrains_a_parameter(text, pattern):
    source = macro(Pp1="9") + block(ObjTp="Dp", H="9", SD=text)
    parameter = construct_component(module_entry("cmc"), source=source).parameters[0]
    assert parameter.pattern == pattern
    assert parameter_literal(parameter, {"text": "LOBBY"}) == "LOBBY"


def test_a_source_literal_is_accepted_only_when_a_declared_type_reads_it_back():
    from simplwin_authoring.library_insertion import source_parameter_literal
    from simplwin_catalog.construction import ConstructionParameter

    text = ConstructionParameter(1, "label", ("string",))
    for literal in ["Music 1", "255.255.255.255", "", "\\x04", "\\x01\\x0D"]:
        assert source_parameter_literal(text, literal) == literal
    for literal in ["\\x4", "a\\b", '"quoted"', "\\x0d"]:
        with pytest.raises(ConstructionError, match="PARAMETER-VALUE"):
            source_parameter_literal(text, literal)
    timed = ConstructionParameter(1, "hold", ("duration",))
    assert [source_parameter_literal(timed, literal) for literal in ["1.5s", ".1s"]] == ["1.5s", ".1s"]
    number = ConstructionParameter(1, "id", ("constant",))
    assert source_parameter_literal(number, "41798d") == "41798d"
    for parameter, literal in [(timed, "soon"), (number, "4"), (number, "Music 1")]:
        with pytest.raises(ConstructionError, match="PARAMETER-VALUE"):
            source_parameter_literal(parameter, literal)
    assert source_parameter_literal(ConstructionParameter(1, "digits", ("duration", "constant", "string")), "4") == "4"


def test_a_cmc_position_cued_unused_is_layout_whatever_its_inner_signal():
    typed = macro().replace(b"I2=5", b"I2=4")
    shape = construct_component(module_entry("cmc"), source=typed)
    assert (shape.inputs[1].policy, shape.inputs[1].signal_types) == ("absent", ())
    with pytest.raises(ConstructionError, match="LAYOUT"):
        construct_component(module_entry("umc"), source=typed)

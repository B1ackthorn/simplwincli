"""A module whose source is a ``.csp`` is generated as a Crestron module; any other as a user module."""

import pytest

from simpl_compiler.splus_translate import is_crestron_module, module_names, translate_source

SOURCE = "DIGITAL_INPUT go;\nDIGITAL_OUTPUT done;\nPUSH go\n{\n    done = 1;\n}\n"


@pytest.mark.parametrize(
    "name, crestron",
    [
        ("Probe.csp", True),
        ("Probe v1.0.CSP", True),
        ("Probe.usp", False),
        ("Probe.csp.usp", False),
        ("Probe.cs", False),
        ("Probe", False),
    ],
)
def test_the_source_extension_states_the_module_kind(name, crestron):
    assert is_crestron_module(name) is crestron


def test_each_kind_names_its_namespace_and_class():
    assert module_names("PROBE") == ("UserModule_PROBE", "UserModuleClass_PROBE")
    assert module_names("PROBE", crestron_module=True) == ("CrestronModule_PROBE", "CrestronModuleClass_PROBE")


def test_a_user_module_is_generated_under_user_module_names():
    result = translate_source(SOURCE, stem="Probe v1.0")
    assert (result.namespace, result.class_name) == ("UserModule_PROBE_V1_0", "UserModuleClass_PROBE_V1_0")
    assert "namespace UserModule_PROBE_V1_0\n" in result.csharp
    assert "public class UserModuleClass_PROBE_V1_0 : SplusObject" in result.csharp
    assert "CrestronModule" not in result.csharp


def test_a_crestron_module_differs_from_a_user_module_only_in_its_names():
    user = translate_source(SOURCE, stem="Probe v1.0").csharp
    result = translate_source(SOURCE, stem="Probe v1.0", crestron_module=True)
    assert (result.namespace, result.class_name) == ("CrestronModule_PROBE_V1_0", "CrestronModuleClass_PROBE_V1_0")
    assert "public class CrestronModuleClass_PROBE_V1_0 : SplusObject" in result.csharp
    assert "public CrestronModuleClass_PROBE_V1_0 ( string InstanceName" in result.csharp
    assert "UserModule" not in result.csharp
    assert result.csharp == user.replace("UserModuleClass_", "CrestronModuleClass_").replace("UserModule_", "CrestronModule_")

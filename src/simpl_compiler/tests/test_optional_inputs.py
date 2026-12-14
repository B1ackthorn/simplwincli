import json

from simpl_compiler.tests import owner_inputs


def test_input_index_precedence_and_legacy_roles(tmp_path, monkeypatch):
    monkeypatch.setattr(owner_inputs, "ROOT", tmp_path)
    monkeypatch.delenv("SIMPLWIN_TEST_INPUTS", raising=False)
    monkeypatch.delenv("SIMPLWIN_OWNER_TEST_INPUTS", raising=False)
    (tmp_path / "config").mkdir()

    def check(index, setting=None):
        roles = {"splus-references": index.stem + "/references",
                 "simplsharp-library": str(tmp_path / index.stem / "BiampTesiraLib3.clz")}
        index.write_text(json.dumps(roles), encoding="utf-8")
        if setting:
            monkeypatch.setenv(setting, str(index))
        for role, path in roles.items():
            assert owner_inputs.owner_input(role) == tmp_path / path

    check(tmp_path / "config" / "owner-test-inputs.json")
    check(tmp_path / "legacy.json", "SIMPLWIN_OWNER_TEST_INPUTS")
    check(tmp_path / "inputs.json", "SIMPLWIN_TEST_INPUTS")

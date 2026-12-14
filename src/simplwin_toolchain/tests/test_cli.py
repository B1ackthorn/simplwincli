from __future__ import annotations

import json


from simplwin_toolchain import cli


def test_ir_lock_cli_creates_a_reusable_lock_and_refuses_missing_inputs(tmp_path, capsys):
    from simplwin_toolchain.ir_inputs import IrAssetLock
    from .test_ir_inputs import driver, source

    smw = tmp_path / "Program.smw"
    smw.write_bytes(source())
    output = tmp_path / "ir.lock.json"
    arguments = ["ir-lock", str(smw), "--output", str(output), "--stock-root", str(tmp_path)]
    assert cli.main(arguments) == 2
    error = json.loads(capsys.readouterr().err)
    assert error["error"] == "VL-IR-INPUT-NOT-FOUND"
    assert not output.exists()
    (tmp_path / "DEVICE.IR").write_bytes(driver("On", "Off"))
    assert cli.main(arguments) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["expected_commands"] == 2
    assert IrAssetLock.from_path(output).digest == report["lock_sha256"]

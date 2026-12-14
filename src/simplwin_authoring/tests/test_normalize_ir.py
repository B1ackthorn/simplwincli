from hashlib import sha256

import pytest

from simplwin_authoring.device_tree import apply_device_tree_edit, draft_device_tree_plan
from simplwin_authoring.engine import AuthoringError
from simplwin_project.adopt import adopt_program_project
from simplwin_project.tests.test_native_intake import GATES, TABLES, _central
from simplwin_toolchain.tests.test_ir_discovery import editable_ir_program
from simplwin_toolchain.tests.test_ir_inputs import driver


def test_typed_ir_edit_rederives_lock_and_refuses_unlocked_replacement(tmp_path):
    job = tmp_path / "job"
    job.mkdir()
    (job / "smpwin.ini").write_text("[CompilerSettings]\nGenerateCrosspointRouteFile=False\n")
    original = editable_ir_program()
    source = job / "Room.smw"
    source.write_bytes(original)
    (job / "Device.ir").write_bytes(driver("On", "Off"))
    library = "".join(f"[BEGIN]\n  ObjTp=Symbol\n  Code={code}\n[END]\n" for code in (107, 157, 3392))
    central = _central(tmp_path, compatibility={"archive-writer-version": "1.0"}, tables={
        "Programming/symlib.tio": library.encode(),
        "Programming/iodev.tio": b"[BEGIN]\n  ObjTp=FSgntr\n  RelVrs=1\n[END]\n",
    })
    new = adopt_program_project(source, tmp_path / "project", tmp_path / "store", gates=GATES, library_store=central, tables=TABLES)
    args = new["manifest"], new["lock"], new["store"]
    op = {"op": "normalize-ir", "operation_id": "trim", "symbol_handle": 20, "shape": "vendor"}
    plan = draft_device_tree_plan(*args, [op])
    saved = apply_device_tree_edit(*args, plan, tmp_path / "Candidate.smw")
    assert b"P3=Ignored" not in saved.source_bytes
    assert source.read_bytes() == original
    candidate = saved.report["operations"][0]["candidate_ir"]
    assert candidate["lock"]["source_sha256"] == sha256(saved.source_bytes).hexdigest()
    assert candidate["wired_inputs"] == 2
    op.update(shape="driver", rebind={"origin": "project", "filename": "Other.ir", "sha256": "a" * 64})
    with pytest.raises(AuthoringError, match="exact locked project driver"):
        apply_device_tree_edit(*args, draft_device_tree_plan(*args, [op]), tmp_path / "Other.smw")

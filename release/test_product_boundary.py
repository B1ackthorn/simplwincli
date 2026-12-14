import pytest

from release.product_boundary import FORBIDDEN_PYTHON_MARKERS, forbidden_python_markers
from release.test_verify_product_tree import _installed_tree
from release.test_verify_product_wheel import _write_wheel
from release.verify_product_tree import verify_tree
from release.verify_product_wheel import verify


PLAIN_SOURCE = b"VALUE = 1\n"


@pytest.fixture(params=["wheel", "tree"])
def check_members(request, tmp_path):
    def check(entries):
        if request.param == "wheel":
            return verify(_write_wheel(tmp_path, entries=entries))
        root = _installed_tree(tmp_path)
        for name, payload in entries.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        return verify_tree(root, profile="installed")

    return check


@pytest.mark.parametrize("source", [
    b'OTHER = "smpwin.exe"\n',
    b"# SMPWIN.EXE\n",
    b'subprocess.run(["smpwin.exe"])\n',
    b'os.system("smpwin.exe")\n',
])
def test_the_ide_executable_name_is_refused_everywhere(check_members, source):
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        check_members({"simplwin_toolchain/installed_generation.py": PLAIN_SOURCE + source})


@pytest.mark.parametrize("marker", FORBIDDEN_PYTHON_MARKERS)
def test_every_marker_is_reported(marker):
    assert marker in forbidden_python_markers("any/module.py", PLAIN_SOURCE + b"# " + marker + b"\n")


@pytest.mark.parametrize(("path", "payload"), [
    ("simplwin_toolchain/smpwin.exe", b"not even an executable"),
    ("simplwin_toolchain/metadata.dat", b"MZ" + bytes(62)),
    ("simplwin_toolchain/metadata.bin", b"\x7fELF" + bytes(60)),
])
def test_executable_payloads_are_refused(check_members, path, payload):
    with pytest.raises(ValueError, match="executable"):
        check_members({path: payload})


SDK_SOURCE = PLAIN_SOURCE + b'PACKAGE = "Crestron.SimplSharp.SDK.Library"\n'


def test_one_module_may_name_the_public_sdk_packages():
    from release.product_boundary import SDK_PACKAGE_MARKER, SDK_PACKAGE_MODULES

    assert SDK_PACKAGE_MODULES == {"simplwin_project/runtime_sources.py"}
    assert forbidden_python_markers("simplwin_project/runtime_sources.py", SDK_SOURCE) == ()
    assert SDK_PACKAGE_MARKER in forbidden_python_markers("simplwin_project/runtime_sources.py".upper(), SDK_SOURCE)


@pytest.mark.parametrize("path", [
    "simplwin_project/crestron_update.py",
    "simplwin_project/runtime_sources_copy.py",
    "other/simplwin_project/runtime_sources.py",
    "runtime_sources.py",
    "simplwin_clz/builder.py",
])
def test_every_other_file_is_still_covered(path):
    assert b"Crestron.SimplSharp.SDK" in forbidden_python_markers(path, SDK_SOURCE)


def test_the_exempt_module_is_still_held_to_every_other_marker():
    source = SDK_SOURCE + b"# native_packager\n"
    assert forbidden_python_markers("simplwin_project/runtime_sources.py", source) == (b"native_packager",)


def test_the_exempt_module_names_the_packages_literally_and_passes_the_shipped_checks(check_members):
    from pathlib import Path

    source = (Path(__file__).resolve().parents[1] / "src/simplwin_project/runtime_sources.py").read_bytes()
    assert b"Crestron.SimplSharp.SDK.Library" in source
    check_members({"simplwin_project/runtime_sources.py": source})


def test_the_same_source_in_any_other_shipped_file_is_refused(check_members):
    from pathlib import Path

    source = (Path(__file__).resolve().parents[1] / "src/simplwin_project/runtime_sources.py").read_bytes()
    with pytest.raises(ValueError, match="forbidden implementation marker"):
        check_members({"simplwin_project/other_sources.py": source})

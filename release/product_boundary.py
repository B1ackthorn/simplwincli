from __future__ import annotations

import re


ALLOWED_PACKAGE_ROOTS = frozenset(
    {
        "cip_discovery",
        "simplwin_assets",
        "simplwin_artifact",
        "simplwin_authoring",
        "simplwin_catalog",
        "simplwin_home",
        "simplwin_lessons",
        "simplwin_project",
        "simplwin_controller",
        "simplwin_clz",
        "simpl_compiler",
        "simpl_uploader",
        "smw_parser",
        "simplwin_toolchain",
        "simplwin_fsio",
        "simplwin_session",
        "simplwin_scenario",
        "simplwin_transaction",
        "simplwin_corpus",
        "simplwin_config",
    }
)
ALLOWED_TOP_LEVEL_FILES = frozenset({"simplwin_cli.py"})

# The registry generator separately prevents an IDE capability from claiming native completion.
PRODUCT_CAPABILITY_PROVIDERS = frozenset({"portable", "ide"})

ALLOWED_CONTAINER_ROOTS = frozenset(
    set(ALLOWED_PACKAGE_ROOTS)
    | {
        "capabilities",
        "config",
        "corpus",
        "ctpdbg",
        "mcp_server",
        "umc_edit",
    }
)
ALLOWED_CONTAINER_TOP_LEVEL_FILES = frozenset({"requirements.lock"})
ALLOWED_INSTALLED_AUXILIARY_ROOTS = frozenset({"bin"})

WINDOWS_RESERVED_BASENAMES = frozenset(
    {"con", "prn", "aux", "nul", "clock$"}
    | {f"com{index}" for index in range(1, 10)}
    | {f"lpt{index}" for index in range(1, 10)}
)

FORBIDDEN_IMPORTS = (
    "simplwin_agent",
    "simplwin_ide",
    "simplwin_oracle",
    "simplwin_oracle.clz_legacy",
    "simplwin_oracle.home_legacy",
    "simplwin_oracle.smw_legacy",
    "simplwin_worker",
    "simplwin_controller.spool_transport",
    "simplwin_controller.transport",
    "simplwin_clz.build_adapter",
    "simplwin_clz.contract",
    "simplwin_clz.native_packager",
    "simplwin_home.build",
    "smw_parser.compile_smw",
)

FORBIDDEN_TREE_PATHS = (
    "simplwin_agent",
    "simplwin_ide",
    "simplwin_oracle",
    "simplwin_worker",
    "simplwin_controller/spool_transport.py",
    "simplwin_controller/transport.py",
    "simplwin_clz/build_adapter.py",
    "simplwin_clz/contract.py",
    "simplwin_clz/native_packager.py",
    "simplwin_clz/schemas/request-v1.schema.json",
    "simplwin_clz/schemas/result-v1.schema.json",
    "simplwin_home/build.py",
    "smw_parser/compile_smw.py",
    "smw_parser/compile_smw.ps1",
    "smw_parser/scripts/dump_device_cues.ps1",
)

FORBIDDEN_PARTS = frozenset(
    {
        "simplwin_agent",
        "simplwin_ide",
        "simplwin_oracle",
        "simplwin_worker",
        "__pycache__",
        "clz_legacy",
        "home_legacy",
        "smw_legacy",
        "tests",
    }
)
FORBIDDEN_NAMES = frozenset(
    {
        "spool_transport.py",
        "spool-sftp-config-v1.schema.json",
        "transport.py",
        "build_adapter.py",
        "native_packager.py",
    }
)
FORBIDDEN_PATHS = frozenset(
    {
        "simplwin_clz/build_adapter.py",
        "simplwin_clz/contract.py",
        "simplwin_clz/native_packager.py",
        "simplwin_clz/schemas/request-v1.schema.json",
        "simplwin_clz/schemas/result-v1.schema.json",
        "simplwin_home/build.py",
        "smw_parser/compile_smw.py",
        "smw_parser/compile_smw.ps1",
        "smw_parser/scripts/dump_device_cues.ps1",
    }
)
FORBIDDEN_SUFFIXES = (
    ".a",
    ".class",
    ".com",
    ".exe",
    ".dll",
    ".dylib",
    ".jar",
    ".lib",
    ".msi",
    ".msp",
    ".ocx",
    ".pkg",
    ".psd1",
    ".psm1",
    ".ps1",
    ".bat",
    ".cmd",
    ".pyd",
    ".so",
    ".sys",
    ".vbs",
    ".wasm",
    ".whl",
    ".zip",
    ".clz",
    ".cpz",
    ".lpz",
    ".nupkg",
    ".pyc",
    ".pyo",
)

FORBIDDEN_BINARY_PREFIXES = (
    b"MZ",                         # PE / .NET assembly
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",         # Mach-O 32-bit
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",         # Mach-O 64-bit
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",         # Mach universal / Java class
    b"\x00asm",
    b"BSJB",                       # portable .NET metadata/PDB
    b"!<arch>\n",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"\x1f\x8b",                  # gzip
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!",
    b"\xfd7zXZ\x00",
)

FORBIDDEN_PATH_LEAK_PATTERN = re.compile(
    rb"(?:"
    rb"/home/[^\s\"'\\]+"
    rb"|/root/[^\s\"'\\]+"
    rb"|/Users/[^\s\"'\\]+"
    rb"|[A-Za-z]:\\{1,2}Users\\{1,2}[^\s\"'\\]+"
    rb"|[A-Za-z]:\\{1,2}Program Files[^\s\"'\\]*"
    rb")"
)

FORBIDDEN_PYTHON_MARKERS = (
    b"ClzBuildRequest",
    b"Crestron.SimplSharp.SDK",
    b"native_packager",
    b"build_home_dll",
    b"build_home_driver_dll",
    b"simplwin_oracle",
    b"powershell.exe",
    b"cmd.exe",
    b"smpwin.exe",
    b"_execute_windows",
    b"WorkerTransport",
    b"windows-headless",
    b"windows-ide",
    b"maintainer-oracle",
    b"reference-assisted",
    b"clz_legacy",
    b"home_legacy",
    b"smw_legacy",
)


# This importer names public SDK packages to obtain the SIMPL+ runtime.
SDK_PACKAGE_MARKER = b"Crestron.SimplSharp.SDK"
SDK_PACKAGE_MODULES = frozenset({"simplwin_project/runtime_sources.py"})


def forbidden_python_markers(relative_path: str, source: bytes) -> tuple[bytes, ...]:
    folded = source.lower()
    exempt = relative_path.replace("\\", "/") in SDK_PACKAGE_MODULES
    return tuple(marker for marker in FORBIDDEN_PYTHON_MARKERS
                 if marker.lower() in folded and not (exempt and marker == SDK_PACKAGE_MARKER))


FORBIDDEN_METADATA_SUBSTRINGS = (
    "home.driver.build.dll",
    "crestron.simplsharp.sdk",
    "reference-assisted home",
    "reference-assisted build-dll",
    "simplwin home build-dll",
)
FORBIDDEN_PRODUCT_REGISTRY_TEXT_MARKERS = (
    b"simplwin_oracle",
    b"native_packager",
    b"reference-assisted",
    b"home.driver.build.dll",
    b"clz_legacy",
    b"home_legacy",
    b"smw_legacy",
)

REQUIRED_NATIVE_CONTRACTS = frozenset(
    {
        "simplwin_artifact/diff.py",
        "simplwin_artifact/schemas/artifact-diff-v1.schema.json",
        "simplwin_catalog/change.py",
        "simplwin_catalog/schemas/module-change-v1.schema.json",
        "simplwin_authoring/upgrade.py",
        "simplwin_authoring/schemas/module-upgrade-request-v1.schema.json",
        "simplwin_authoring/schemas/module-upgrade-result-v1.schema.json",
        "simplwin_authoring/schemas/module-upgrade-evidence-v1.schema.json",
        "simplwin_controller/corpus.py",
        "simplwin_controller/resume.py",
        "simplwin_controller/schemas/program-corpus-v1.schema.json",
        "simplwin_transaction/swap.py",
        "simplwin_transaction/schemas/processor-swap-v1.schema.json",
        "simpl_uploader/_truth_table.py",
        "simpl_uploader/build_deploy.py",
        "simpl_uploader/transaction.py",
        "simpl_uploader/schemas/build-deploy-result-v1.schema.json",
        "simpl_uploader/schemas/digital-truth-table-scenario-v1.schema.json",
        "simpl_uploader/schemas/digital-truth-table-scenario-result-v1.schema.json",
        "simpl_uploader/schemas/target-policy-v1.schema.json",
        "simpl_uploader/schemas/transaction-result-v1.schema.json",
        "smw_parser/semantic_ir.py",
        "smw_parser/schemas/semantic-program-v1.schema.json",
    }
)

MAX_WHEEL_MEMBERS = 10_000
MAX_WHEEL_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_WHEEL_CENTRAL_DIRECTORY_BYTES = 16 * 1024 * 1024
MAX_WHEEL_MEMBER_NAME_BYTES = 1_024
MAX_WHEEL_MEMBER_BYTES = 64 * 1024 * 1024
MAX_WHEEL_TOTAL_BYTES = 512 * 1024 * 1024
MAX_PYTHON_SOURCE_BYTES = 4 * 1024 * 1024
MAX_METADATA_BYTES = 4 * 1024 * 1024
MAX_PRODUCT_TREE_ENTRIES = 20_000
MAX_PRODUCT_TREE_FILES = 10_000
MAX_PRODUCT_TREE_FILE_BYTES = 64 * 1024 * 1024
MAX_PRODUCT_TREE_TOTAL_BYTES = 512 * 1024 * 1024

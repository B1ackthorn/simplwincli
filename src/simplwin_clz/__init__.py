from importlib import import_module

_EXPORTS = {
    "program_info": (
        "ProgramInfoSpec", "build_program_info", "write_program_info",
    ),
    "errors": (
        "ClzError",
    ),
    "clz_package": (
        "ClzFileRequest", "package_clz_files",
    ),
    "project_build": (
        "LockedSimplSharpBuildError", "SimplSharpProjectBuildResult", "compile_locked_simplsharp_project",
        "create_simplsharp_toolchain_profile",
    ),
}
_MODULE_FOR = {name: module for module, names in _EXPORTS.items() for name in names}
__all__ = list(_MODULE_FOR)


def __getattr__(name: str):
    if name in _EXPORTS:
        return import_module(f".{name}", __name__)
    if name in _MODULE_FOR:
        return getattr(import_module(f".{_MODULE_FOR[name]}", __name__), name)
    raise AttributeError(name)


def __dir__():
    return sorted(set(globals()) | _EXPORTS.keys() | _MODULE_FOR.keys())

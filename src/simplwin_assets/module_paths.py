from pathlib import PurePosixPath

from .models import AssetDescriptor


MODULE_DIRECTORY_POLICY = "simplwin.module-directories/v1"
_DIRECTORIES = {
    "user modules": frozenset({".umc", ".cmc"}),
    "simpl+ modules": frozenset({".usp", ".ush", ".usl", ".clz", ".csp", ".csh"}),
}


def module_directory_error(source_path: str) -> str | None:
    path = PurePosixPath(source_path.replace("\\", "/"))
    directories = {part.casefold() for part in path.parts[:-1]} & _DIRECTORIES.keys()
    if len(directories) > 1:
        return "source path crosses both User Modules and Simpl+ Modules directories"
    if directories:
        directory = next(iter(directories))
        if path.suffix.casefold() not in _DIRECTORIES[directory]:
            return f"{path.suffix} source does not belong in {directory!r}"
    return None


def asset_module_directory_error(descriptor: AssetDescriptor) -> str | None:
    source = descriptor.metadata.get("source_relative_path") or descriptor.logical_path
    return module_directory_error(source)

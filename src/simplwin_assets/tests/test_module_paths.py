import pytest

from simplwin_assets.module_paths import module_directory_error


@pytest.mark.parametrize("path", [
    "Program/Macro.umc", "Macro.umc", "User Modules/Nested/Macro.umc",
    r"user MODULES\Nested\Macro.UMC", "Simpl+ Modules/Plus.usp", "Simpl+ Modules/Plus.USH",
    "Simpl+ Modules/Library.clz", "Cresdb/Modules/Vendor.cmc",
])
def test_valid_source_locations(path: str) -> None:
    assert module_directory_error(path) is None


@pytest.mark.parametrize("path", [
    "Simpl+ Modules/Stray.umc", "User Modules/Stray.usp", "User Modules/Stray.ush",
    "User Modules/Stray.clz", "User Modules/Simpl+ Modules/Conflicting.umc",
])
def test_misplaced_or_conflicting_source_locations(path: str) -> None:
    assert module_directory_error(path)

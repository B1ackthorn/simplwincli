from decimal import Decimal, DecimalException, InvalidOperation
import os
from pathlib import Path
import shutil


MIN_FREE_ENV = "SIMPLWIN_MIN_FREE_GB"
GB = 1_000_000_000
DEFAULT_MIN_FREE_GB = 5


class FreeSpaceError(ValueError):
    pass


def filesystem(path: str | Path) -> Path:
    location = Path(path).expanduser().resolve()
    while not location.is_dir():
        location = location.parent
    while location.parent != location and not location.is_mount():
        location = location.parent
    return location


def require_free_space(*paths: str | Path) -> None:
    try:
        minimum = Decimal(os.environ.get(MIN_FREE_ENV, str(DEFAULT_MIN_FREE_GB)))
        if not minimum.is_finite() or minimum < 0:
            raise InvalidOperation
        required = minimum * GB
    except DecimalException as exc:
        raise FreeSpaceError(f"{MIN_FREE_ENV} must be a finite nonnegative number of GB") from exc

    for mount in dict.fromkeys(map(filesystem, paths)):
        free = shutil.disk_usage(mount).free
        if free < required:
            raise FreeSpaceError(
                f"filesystem {mount} has {free / GB:.2f} GB free ({free:,} bytes), "
                f"requires {minimum} GB ({MIN_FREE_ENV})"
            )

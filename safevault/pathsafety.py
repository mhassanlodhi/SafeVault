"""Path validation helpers — the core security boundary for SafeVault.

SECURITY: never follow symlinks/junctions into unexpected locations. All
protected and data directories are resolved with strict checks before use.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

# Win32 FILE_ATTRIBUTE_REPARSE_POINT
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400

# Well-known Windows system directories (case-insensitive match on resolved paths)
_SYSTEM_DIR_NAMES = {
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
}


def is_reparse_point(p: Path | str) -> bool:
    """Return True if *p* is a symlink or Windows reparse point (junction, etc.)."""
    path = Path(p)
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True  # treat unreadable as unsafe

    try:
        st = os.lstat(path)
    except OSError:
        return False

    attrs = getattr(st, "st_file_attributes", None)
    if attrs is not None:
        return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)
    # Fallback: if lstat and stat disagree on inode/size, treat carefully — on
    # non-Windows, is_symlink already covered the common case.
    return False


def is_inside(child: Path | str, parent: Path | str) -> bool:
    """Return True if resolved *child* is equal to or under resolved *parent*."""
    try:
        c = Path(child).resolve(strict=False)
        p = Path(parent).resolve(strict=False)
    except OSError:
        return False
    try:
        c.relative_to(p)
        return True
    except ValueError:
        return False


def _is_drive_root(path: Path) -> bool:
    """True if *path* is a drive root like C:\\."""
    resolved = path
    # On Windows, drive root's parent equals itself
    return resolved.parent == resolved


def _is_system_dir(path: Path) -> bool:
    """True if *path* is (or is inside) a well-known Windows system directory."""
    parts_lower = [part.lower() for part in path.parts]
    # Drive root + system folder name, e.g. C:\Windows
    if len(parts_lower) >= 2 and parts_lower[1] in _SYSTEM_DIR_NAMES:
        return True
    # Exact match when path is the system folder itself
    if path.name.lower() in _SYSTEM_DIR_NAMES:
        return True
    return False


def validate_protected_dir(p: str | Path) -> Path:
    """Validate and return the protected directory Path.

    Must exist, be a directory, not a drive root, not a Windows system directory,
    resolved with Path.resolve(strict=True), and not a reparse point/symlink.

    Raises ValueError with a clear message on failure.
    """
    if p is None or str(p).strip() == "":
        raise ValueError("Protected directory path is empty")

    raw = Path(p)
    try:
        path = raw.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ValueError(f"Protected directory does not exist: {p}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot resolve protected directory: {p} ({exc})") from exc

    if not path.is_dir():
        raise ValueError(f"Protected path is not a directory: {path}")

    if _is_drive_root(path):
        raise ValueError(f"Protected directory must not be a drive root: {path}")

    if _is_system_dir(path):
        raise ValueError(
            f"Protected directory must not be a Windows system directory "
            f"(Windows, Program Files, ProgramData): {path}"
        )

    # SECURITY: reject symlinks/junctions so monitoring cannot be redirected.
    if is_reparse_point(path):
        raise ValueError(f"Protected directory must not be a symlink or reparse point: {path}")

    # Also reject if any parent component is a reparse point leading here via resolve —
    # resolve(strict=True) already followed them; check the path itself suffices for the leaf.

    return path


def validate_data_dir(d: str | Path | None, protected: Path) -> Path:
    """Validate (and create if missing) the SafeVault data directory.

    D must NOT be inside P, and P must not be inside D.
    """
    if d is None or str(d).strip() == "":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            raw = Path(local) / "SafeVault"
        else:
            raw = Path.home() / "AppData" / "Local" / "SafeVault"
    else:
        raw = Path(d)

    try:
        raw.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"Cannot create data directory: {raw} ({exc})") from exc

    try:
        path = raw.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"Cannot resolve data directory: {raw} ({exc})") from exc

    if not path.is_dir():
        raise ValueError(f"Data path is not a directory: {path}")

    if is_reparse_point(path):
        raise ValueError(f"Data directory must not be a symlink or reparse point: {path}")

    # SECURITY: D must stay outside P so ransomware activity cannot wipe our evidence store.
    if is_inside(path, protected):
        raise ValueError(
            f"Data directory must not be inside the protected directory: D={path}, P={protected}"
        )
    if is_inside(protected, path):
        raise ValueError(
            f"Protected directory must not be inside the data directory: P={protected}, D={path}"
        )

    return path

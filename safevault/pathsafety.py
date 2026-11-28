"""Path validation helpers — the core security boundary for SafeVault.

SECURITY: never follow symlinks/junctions into unexpected locations.
Reparse points are rejected on the unresolved path (os.path.abspath, then
os.lstat) before Path.resolve, so a junction cannot redirect SafeVault to
a different folder.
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


def _unresolved_components(path: str | Path) -> list[Path]:
    """Return path components from the drive anchor to the leaf.

    os.path.abspath is lexical: it does not follow reparse points.
    Path.resolve() must not be used here — on Windows it follows junctions,
    and the check would then see the real target instead of the link.
    """
    absolute = os.path.abspath(path)
    parts = Path(absolute).parts
    if not parts:
        return []
    components: list[Path] = []
    current = Path(parts[0])
    components.append(current)
    for name in parts[1:]:
        current = current / name
        components.append(current)
    return components


def _reject_reparse_components(path: str | Path) -> None:
    """Raise if any existing component is a symlink or Windows reparse point.

    SECURITY:
    - Problem solved: directory-redirection (junction) tricks. The check runs
      on the unresolved path, so a junction cannot redirect SafeVault to a
      different folder. The error names the offending component.
    - Assumption: the attacker cannot change the path after validation.
    - Limitation: a junction swapped in after the check (TOCTOU) is not detected.

    Each existing component is stated with os.lstat (does not follow links).
    is_reparse_point then rejects symlinks and FILE_ATTRIBUTE_REPARSE_POINT
    (st_file_attributes & 0x400), which is how Windows reports junctions.
    """
    for component in _unresolved_components(path):
        try:
            os.lstat(component)
        except OSError:
            # Not an existing component (or not stat-able). A missing leaf is
            # reported by the exists/resolve checks that run after this walk.
            continue
        if is_reparse_point(component):
            raise ValueError(f"symlink/reparse point not allowed: {component}")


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

    Symlinks and junctions are rejected on the unresolved path first. Only
    then is the path resolved and checked: it must exist, be a directory,
    not a drive root, and not a Windows system directory.

    Raises ValueError with a clear message on failure. The returned path is
    the resolved directory, which is safe to use only because the walk above
    already rejected every reparse point on the way there.
    """
    if p is None or str(p).strip() == "":
        raise ValueError("Protected directory path is empty")

    # SECURITY: before resolve(). resolve() follows junctions, so a check
    # after it would see the target and miss the directory-redirection trick.
    _reject_reparse_components(p)

    raw = Path(os.path.abspath(p))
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

    return path


def validate_data_dir(d: str | Path | None, protected: Path) -> Path:
    """Validate (and create if missing) the SafeVault data directory.

    D must NOT be inside P, and P must not be inside D.
    Symlinks and junctions are rejected on the unresolved path before mkdir,
    so a junction cannot redirect the data directory to a different folder.
    """
    if d is None or str(d).strip() == "":
        local = os.environ.get("LOCALAPPDATA")
        if local:
            raw = Path(local) / "SafeVault"
        else:
            raw = Path.home() / "AppData" / "Local" / "SafeVault"
    else:
        raw = Path(d)

    # SECURITY: mkdir would create D inside a junction target if a parent
    # component were a reparse point. Reject those before creating anything.
    _reject_reparse_components(raw)

    try:
        raw.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ValueError(f"Cannot create data directory: {raw} ({exc})") from exc

    # Leaf exists now. Walk again so the final component is checked too.
    _reject_reparse_components(raw)

    try:
        path = Path(os.path.abspath(raw)).resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"Cannot resolve data directory: {raw} ({exc})") from exc

    if not path.is_dir():
        raise ValueError(f"Data path is not a directory: {path}")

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

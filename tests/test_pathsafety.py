"""Unit tests for pathsafety validation helpers."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from safevault.pathsafety import (
    is_inside,
    is_reparse_point,
    validate_data_dir,
    validate_protected_dir,
)


def test_rejects_drive_root() -> None:
    with pytest.raises(ValueError, match="drive root"):
        validate_protected_dir("C:\\")


def test_rejects_nonexistent(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist_xyz"
    with pytest.raises(ValueError, match="does not exist"):
        validate_protected_dir(missing)


def test_rejects_file(tmp_path: Path) -> None:
    f = tmp_path / "not_a_dir.txt"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        validate_protected_dir(f)


def test_rejects_symlink_or_junction(tmp_path: Path) -> None:
    """Reject a junction itself and a path whose parent is a junction.

    The child exists through the junction, so resolving first would follow
    the link and accept a normal directory. The check must name the junction.
    """
    normal = tmp_path / "normal_dir"
    normal.mkdir()
    accepted = validate_protected_dir(normal)
    assert accepted.is_dir()

    target = tmp_path / "real_dir"
    target.mkdir()
    (target / "child").mkdir()
    link = tmp_path / "link_dir"

    # Junction does not require admin. Argument list, never shell=True.
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        pytest.skip(
            "mklink failed: " + (result.stderr or result.stdout or "").strip()
        )

    assert is_reparse_point(link) is True

    with pytest.raises(ValueError, match="symlink/reparse point not allowed") as exc:
        validate_protected_dir(link)
    assert str(link) in str(exc.value)

    # Parent is the junction; the leaf is a real directory behind it.
    via_parent = link / "child"
    with pytest.raises(ValueError, match="symlink/reparse point not allowed") as exc_parent:
        validate_protected_dir(via_parent)
    assert str(exc_parent.value).endswith(str(link))

    with pytest.raises(ValueError, match="symlink/reparse point not allowed") as exc_data:
        validate_data_dir(link, accepted)
    assert str(link) in str(exc_data.value)


def test_rejects_data_dir_inside_protected(tmp_path: Path) -> None:
    protected = tmp_path / "protected"
    protected.mkdir()
    nested = protected / "data"
    nested.mkdir()
    p = validate_protected_dir(protected)
    with pytest.raises(ValueError, match="must not be inside the protected"):
        validate_data_dir(nested, p)


def test_accepts_normal_temp_dir(tmp_path: Path) -> None:
    protected = tmp_path / "ok_protected"
    protected.mkdir()
    data = tmp_path / "ok_data"
    data.mkdir()
    p = validate_protected_dir(protected)
    d = validate_data_dir(data, p)
    assert p.is_dir()
    assert d.is_dir()
    assert not is_inside(d, p)


def test_is_inside_not_fooled_by_dotdot(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    child = parent / "child"
    sibling = tmp_path / "sibling"
    child.mkdir(parents=True)
    sibling.mkdir()

    assert is_inside(child, parent) is True
    # Escape attempt via ".." must not report sibling as inside parent
    tricky = child / ".." / ".." / "sibling"
    assert is_inside(tricky, parent) is False
    assert is_inside(sibling, parent) is False

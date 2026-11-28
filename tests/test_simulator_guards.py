"""Unit tests for simulator path guards (validate_target / safe_join)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Import simulator as a standalone module (must not import safevault).
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "simulator"))
import simulator as sim  # noqa: E402


def test_validate_target_rejects_drive_root() -> None:
    with pytest.raises(ValueError, match="drive root"):
        sim.validate_target("C:\\")


def test_validate_target_rejects_windows() -> None:
    with pytest.raises(ValueError, match="Windows|Program"):
        sim.validate_target(r"C:\Windows")


def test_validate_target_rejects_directory_without_marker(tmp_path: Path) -> None:
    """A plain directory is accepted by validate_target, but run/setup guards
    require the marker. require_marker must refuse an unmarked directory.
    """
    plain = tmp_path / "unmarked"
    plain.mkdir()
    # validate_target only checks path safety — unmarked dirs resolve fine
    resolved = sim.validate_target(plain)
    assert resolved.is_dir()
    # Marker gate (used by run/restore) refuses
    assert sim.read_marker(plain) is None
    with pytest.raises(SystemExit) as exc:
        sim.require_marker(plain)
    assert exc.value.code == 2


def test_validate_target_accepts_setup_directory(tmp_path: Path) -> None:
    p = tmp_path / "sim_target"
    p.mkdir()
    # setup needs enough depth; tmp_path usually has it. Call setup via API.
    rc = sim.cmd_setup(str(p), 5)
    assert rc == 0
    assert (p / ".safevault_testdir").is_file()
    got = sim.validate_target(p)
    assert got == p.resolve(strict=True)
    assert sim.read_marker(p) is not None


def test_safe_join_rejects_dotdot(tmp_path: Path) -> None:
    base = tmp_path / "base"
    base.mkdir()
    with pytest.raises(ValueError, match=r"\.\.|traversal|escapes"):
        sim.safe_join(base, "..\\x")


def test_safe_join_rejects_absolute(tmp_path: Path) -> None:
    base = tmp_path / "base"
    base.mkdir()
    with pytest.raises(ValueError, match="Absolute"):
        sim.safe_join(base, r"C:\Windows\System32\cmd.exe")

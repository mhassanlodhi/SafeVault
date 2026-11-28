"""Unit tests for shannon_entropy and read_sample."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from safevault.events import read_sample, shannon_entropy


def test_all_zero_bytes_near_zero() -> None:
    data = b"\x00" * 4096
    assert shannon_entropy(data) == pytest.approx(0.0, abs=1e-9)


def test_random_64kb_near_max() -> None:
    data = os.urandom(65536)
    ent = shannon_entropy(data)
    assert 7.9 <= ent <= 8.0


def test_english_text_mid_range() -> None:
    text = (
        "The quick brown fox jumps over the lazy dog. "
        "SafeVault uses Shannon entropy to spot encrypted payloads. "
        "Repeated English prose sits in a middle band of randomness.\n"
    ) * 200
    ent = shannon_entropy(text.encode("utf-8"))
    assert 3.5 <= ent <= 5.0


def test_read_sample_missing_returns_none(tmp_path: Path) -> None:
    missing = tmp_path / "no_such_file.bin"
    assert read_sample(missing, 1024) is None


def test_read_sample_locked_returns_none(tmp_path: Path) -> None:
    """Exclusive-open a file so a concurrent read fails (Windows)."""
    path = tmp_path / "locked.bin"
    path.write_bytes(b"secret-data-12345")

    if sys.platform != "win32":
        # Best-effort: remove read permission
        path.chmod(0o000)
        try:
            assert read_sample(path, 64) is None
        finally:
            path.chmod(0o644)
        return

    import ctypes
    from ctypes import wintypes

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    CreateFileW = ctypes.windll.kernel32.CreateFileW
    CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    CreateFileW.restype = wintypes.HANDLE
    CloseHandle = ctypes.windll.kernel32.CloseHandle

    # dwShareMode=0 → exclusive lock
    handle = CreateFileW(
        str(path),
        GENERIC_READ | GENERIC_WRITE,
        0,
        None,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        None,
    )
    if handle == INVALID_HANDLE_VALUE or handle is None or int(handle) == -1:
        pytest.skip("Could not open file with exclusive share mode")

    try:
        assert read_sample(path, 64) is None
    finally:
        CloseHandle(handle)


def test_empty_bytes_zero() -> None:
    assert shannon_entropy(b"") == 0.0

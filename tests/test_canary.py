"""Unit tests for CanaryManager trigger rules."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from safevault.canary import CanaryManager
from safevault.config import load_config


@pytest.fixture
def canary_env(tmp_path: Path):
    protected = tmp_path / "P"
    data = tmp_path / "D"
    protected.mkdir()
    data.mkdir()
    cfg = load_config(None)
    cfg["canary"] = {"enabled": True, "count": 1, "floor": 70}
    mgr = CanaryManager(protected, data, cfg)
    created = mgr.deploy()
    assert created, "expected at least one canary"
    path = created[0]
    return mgr, path


def test_attribute_only_modify_does_not_trigger(canary_env) -> None:
    mgr, path = canary_env
    # Change mtime only — content hash unchanged
    st = path.stat()
    os.utime(path, (st.st_atime, st.st_mtime + 10))
    assert mgr.is_trigger("modified", str(path), None) is False


def test_content_change_triggers(canary_env) -> None:
    mgr, path = canary_env
    with open(path, "ab") as f:
        f.write(b"\nTAMPERED\n")
    assert mgr.is_trigger("modified", str(path), None) is True


def test_rename_triggers(canary_env, tmp_path: Path) -> None:
    mgr, path = canary_env
    dest = path.with_name(path.stem + "_moved" + path.suffix)
    assert mgr.is_trigger("renamed", str(path), str(dest)) is True


def test_delete_triggers(canary_env) -> None:
    mgr, path = canary_env
    assert mgr.is_trigger("deleted", str(path), None) is True


def test_reading_file_does_not_trigger(canary_env) -> None:
    mgr, path = canary_env
    # A pure read must not change hash; there is no "read" raw_type — confirm
    # that reading leaves is_trigger(modified) False.
    _ = path.read_bytes()
    assert mgr.is_trigger("modified", str(path), None) is False
    # created events never trigger
    assert mgr.is_trigger("created", str(path), None) is False

"""Shared fixtures for SafeVault unit and e2e tests.

SECURITY: every fixture uses pytest tmp_path (or TemporaryDirectory under
the system temp root). Tests must never touch real user folders.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from safevault.config import load_config  # noqa: E402
from safevault.events import Event  # noqa: E402


@pytest.fixture
def cfg() -> dict:
    """Fresh copy of the packaged default config."""
    return load_config(None)


@pytest.fixture
def make_event():
    """Factory for synthetic Event objects with controllable timestamps."""

    def _make(
        ts: float,
        event_type: str,
        path: str,
        *,
        new_path: str | None = None,
        new_ext: str | None = None,
        size: int | None = 100,
        entropy: float | None = None,
        entropy_prev: float | None = None,
        is_canary: bool = False,
        ext: str | None = None,
    ) -> Event:
        p = Path(path)
        np = Path(new_path) if new_path else None
        return Event(
            ts=ts,
            event_type=event_type,
            path=str(path),
            ext=(ext if ext is not None else p.suffix.lower()),
            new_path=str(new_path) if new_path else None,
            new_ext=(
                new_ext
                if new_ext is not None
                else (np.suffix.lower() if np is not None else None)
            ),
            size=size,
            entropy=entropy,
            entropy_prev=entropy_prev,
            is_canary=is_canary,
            pid=None,
        )

    return _make


@pytest.fixture
def write_cfg(tmp_path: Path):
    """Write a partial config JSON under tmp_path and return its path."""

    def _write(overrides: dict, name: str = "cfg.json") -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(overrides), encoding="utf-8")
        return path

    return _write

"""Unit tests for config.load_config validation and defaults."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from safevault.config import config_sha256, load_config


def test_valid_load_defaults() -> None:
    cfg = load_config(None)
    assert cfg["window_seconds"] == 10
    assert cfg["levels"]["critical"] == 85
    assert cfg["alert"]["threshold"] == 60
    weight_sum = sum(float(s["weight"]) for s in cfg["indicators"].values())
    assert abs(weight_sum - 100.0) < 0.01


def test_valid_load_from_file(tmp_path: Path) -> None:
    path = tmp_path / "ok.json"
    path.write_text(json.dumps({"window_seconds": 8, "tick_seconds": 2}), encoding="utf-8")
    cfg = load_config(str(path))
    assert cfg["window_seconds"] == 8
    assert cfg["tick_seconds"] == 2
    # Unmentioned keys keep defaults
    assert cfg["queue_max"] == 50000


def test_missing_keys_use_defaults(tmp_path: Path) -> None:
    path = tmp_path / "partial.json"
    path.write_text("{}", encoding="utf-8")
    cfg = load_config(str(path))
    defaults = load_config(None)
    assert cfg["window_seconds"] == defaults["window_seconds"]
    assert cfg["indicators"] == defaults["indicators"]
    assert cfg["canary"]["floor"] == defaults["canary"]["floor"]


def test_weights_not_summing_to_100_fall_back(tmp_path: Path) -> None:
    defaults = load_config(None)
    bad = copy.deepcopy(defaults)
    bad["indicators"]["entropy_jump"]["weight"] = 1
    bad["indicators"]["event_rate"]["weight"] = 1
    path = tmp_path / "bad_weights.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    cfg = load_config(str(path))
    assert cfg["indicators"] == defaults["indicators"]


def test_negative_numbers_rejected(tmp_path: Path) -> None:
    path = tmp_path / "neg.json"
    path.write_text(json.dumps({"window_seconds": -5, "tick_seconds": -1}), encoding="utf-8")
    cfg = load_config(str(path))
    defaults = load_config(None)
    assert cfg["window_seconds"] == defaults["window_seconds"]
    assert cfg["tick_seconds"] == defaults["tick_seconds"]


def test_config_sha256_stable() -> None:
    a = load_config(None)
    b = load_config(None)
    assert config_sha256(a) == config_sha256(b)
    assert len(config_sha256(a)) == 64

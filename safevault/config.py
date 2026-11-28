"""Configuration loading, validation, and hashing for SafeVault."""

from __future__ import annotations

import copy
import hashlib
import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent.parent / "config" / "default_config.json"


def _load_defaults() -> dict:
    with open(_DEFAULT_CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _coerce_like(default: Any, value: Any) -> Any:
    if isinstance(default, bool):
        return bool(value)
    if isinstance(default, int) and not isinstance(default, bool):
        return int(value)
    if isinstance(default, float):
        return float(value)
    return value


def _validate_scalar(full: str, default_val: Any, src_val: Any) -> Any | None:
    """Return coerced value, or None to keep the default (after logging)."""
    if isinstance(default_val, bool):
        if not isinstance(src_val, bool):
            logger.warning("Invalid config %s: expected bool, using default", full)
            return None
        return src_val

    if isinstance(default_val, list):
        if not isinstance(src_val, list) or not all(isinstance(x, str) for x in src_val):
            logger.warning("Invalid config %s: expected list of strings, using default", full)
            return None
        return list(src_val)

    if isinstance(default_val, str):
        if not isinstance(src_val, str):
            logger.warning("Invalid config %s: expected string, using default", full)
            return None
        return src_val

    if _is_number(default_val):
        if not _is_number(src_val):
            logger.warning("Invalid config %s: expected number, using default", full)
            return None
        # Most numeric knobs must be positive; allow zero where the default is zero (e.g. op_mix.lo).
        if default_val > 0 and float(src_val) <= 0:
            logger.warning("Invalid config %s: must be positive, using default", full)
            return None
        if float(src_val) < 0:
            logger.warning("Invalid config %s: must be >= 0, using default", full)
            return None
        try:
            return _coerce_like(default_val, src_val)
        except (TypeError, ValueError):
            logger.warning("Invalid config %s: cannot coerce, using default", full)
            return None

    logger.warning("Invalid config %s: unsupported type, using default", full)
    return None


def _merge_dict(dst: dict, src: dict, defaults_subtree: dict, path: str = "") -> None:
    for key, default_val in list(dst.items()):
        if key not in src:
            continue
        src_val = src[key]
        full = f"{path}.{key}" if path else key

        if isinstance(default_val, dict):
            if not isinstance(src_val, dict):
                logger.warning("Invalid config %s: expected object, using default", full)
                continue
            _merge_dict(default_val, src_val, defaults_subtree.get(key, {}), full)
            continue

        coerced = _validate_scalar(full, default_val, src_val)
        if coerced is not None:
            dst[key] = coerced

    for key in src:
        if key not in dst:
            logger.warning("Unknown config key %s ignored", f"{path}.{key}" if path else key)


def _validate_indicators(result: dict, defaults: dict) -> None:
    indicators = result.get("indicators", {})
    defaults_ind = defaults.get("indicators", {})
    for name, spec in list(indicators.items()):
        dspec = defaults_ind.get(name)
        if dspec is None:
            continue
        if not isinstance(spec, dict):
            logger.warning("Invalid indicator %s, using default", name)
            indicators[name] = copy.deepcopy(dspec)
            continue
        lo, hi, weight = spec.get("lo"), spec.get("hi"), spec.get("weight")
        if not (_is_number(lo) and _is_number(hi) and _is_number(weight)):
            logger.warning("Invalid indicator %s types, using default", name)
            indicators[name] = copy.deepcopy(dspec)
            continue
        if float(hi) <= float(lo):
            logger.warning("Invalid indicator %s: hi must be > lo, using default", name)
            indicators[name] = copy.deepcopy(dspec)
            continue
        if float(weight) < 0:
            logger.warning("Invalid indicator %s: weight must be >= 0, using default", name)
            indicators[name] = copy.deepcopy(dspec)
            continue
        # lo may be 0; hi/weight already checked
        indicators[name] = {
            "lo": float(lo) if isinstance(dspec["lo"], float) else int(lo),
            "hi": float(hi) if isinstance(dspec["hi"], float) else int(hi),
            "weight": float(weight) if isinstance(dspec["weight"], float) else int(weight),
        }


def _validate_levels(result: dict, defaults: dict) -> None:
    levels = result.get("levels", {})
    dlevels = defaults.get("levels", {})
    try:
        m = float(levels["medium"])
        h = float(levels["high"])
        c = float(levels["critical"])
        if not (0 < m < h < c <= 100):
            logger.warning("Invalid levels (must be ascending within 0-100), using defaults")
            result["levels"] = copy.deepcopy(dlevels)
    except (KeyError, TypeError, ValueError):
        logger.warning("Invalid levels, using defaults")
        result["levels"] = copy.deepcopy(dlevels)


def _validate_and_merge(user: dict | None, defaults: dict) -> dict:
    """Merge user config over defaults; invalid values fall back with a warning."""
    result = copy.deepcopy(defaults)
    if not user:
        return result

    _merge_dict(result, user, defaults)
    _validate_indicators(result, defaults)
    _validate_levels(result, defaults)

    weight_sum = sum(float(spec.get("weight", 0)) for spec in result.get("indicators", {}).values())
    if abs(weight_sum - 100.0) > 0.01:
        logger.warning(
            "Indicator weights sum to %.4f (expected 100 +/- 0.01); falling back to default weights",
            weight_sum,
        )
        result["indicators"] = copy.deepcopy(defaults["indicators"])

    return result


def load_config(path: str | None = None) -> dict:
    """Load config from *path*, merging over packaged defaults.

    Invalid values log a warning and fall back to the default for that key.
    If indicator weights do not sum to 100 ± 0.01, all indicator defaults are restored.
    """
    defaults = _load_defaults()
    if path is None:
        return copy.deepcopy(defaults)

    cfg_path = Path(path)
    try:
        with open(cfg_path, encoding="utf-8") as f:
            user = json.load(f)
    except FileNotFoundError:
        logger.warning("Config file not found: %s; using defaults", cfg_path)
        return copy.deepcopy(defaults)
    except json.JSONDecodeError as exc:
        logger.warning("Invalid JSON in %s (%s); using defaults", cfg_path, exc)
        return copy.deepcopy(defaults)

    if not isinstance(user, dict):
        logger.warning("Config root must be an object; using defaults")
        return copy.deepcopy(defaults)

    return _validate_and_merge(user, defaults)


def config_sha256(cfg: dict) -> str:
    """Return SHA-256 of the canonical JSON encoding of *cfg*."""
    blob = json.dumps(cfg, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()

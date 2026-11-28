"""Filesystem event model, entropy helpers, and enrichment."""

from __future__ import annotations

import logging
import math
import os
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path

from safevault.pathsafety import is_inside, is_reparse_point

logger = logging.getLogger(__name__)


@dataclass
class Event:
    """Enriched filesystem event used by the sliding window and detector."""

    ts: float
    event_type: str  # created | modified | deleted | renamed
    path: str
    ext: str
    new_path: str | None
    new_ext: str | None
    size: int | None
    entropy: float | None
    entropy_prev: float | None
    is_canary: bool
    pid: int | None = None


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte. Returns 0.0 for empty input."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    ent = 0.0
    for c in counts:
        if c == 0:
            continue
        p = c / length
        ent -= p * math.log2(p)
    return ent


def read_sample(path: str | Path, n: int) -> bytes | None:
    """Read up to *n* bytes from *path*.

    Returns None on any OSError/PermissionError/FileNotFoundError so that
    race conditions and locked files never crash the engine.
    """
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except (OSError, PermissionError, FileNotFoundError):
        return None


class Enricher:
    """Turn raw watchdog tuples into enriched Event objects."""

    def __init__(self, cfg: dict, protected_dir: Path) -> None:
        self.cfg = cfg
        self.protected_dir = Path(protected_dir)
        self._sample_bytes = int(cfg["entropy"]["sample_bytes"])
        self._max_tracked = int(cfg["entropy"]["max_tracked_files"])
        self._max_scan = int(cfg["entropy"]["max_initial_scan_files"])
        self._ignore_names = set(cfg.get("ignore", {}).get("names", []))
        self._ignore_exts = {e.lower() for e in cfg.get("ignore", {}).get("exts", [])}
        # LRU: path -> last_entropy
        self._entropy_cache: OrderedDict[str, float] = OrderedDict()

    def _cache_get(self, path: str) -> float | None:
        if path not in self._entropy_cache:
            return None
        self._entropy_cache.move_to_end(path)
        return self._entropy_cache[path]

    def _cache_set(self, path: str, entropy: float) -> None:
        if path in self._entropy_cache:
            self._entropy_cache.move_to_end(path)
        self._entropy_cache[path] = entropy
        while len(self._entropy_cache) > self._max_tracked:
            self._entropy_cache.popitem(last=False)

    def _cache_pop(self, path: str) -> float | None:
        return self._entropy_cache.pop(path, None)

    def _should_ignore(self, path: Path) -> bool:
        name = path.name
        if name in self._ignore_names:
            return True
        ext = path.suffix.lower()
        if ext in self._ignore_exts:
            return True
        return False

    def initial_scan(self, protected_dir: Path | None = None) -> int:
        """Populate entropy cache via scandir (no symlink follow). Returns files scanned."""
        root = Path(protected_dir) if protected_dir is not None else self.protected_dir
        scanned = 0
        stack = [root]
        while stack and scanned < self._max_scan:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if scanned >= self._max_scan:
                            break
                        try:
                            # SECURITY: do not follow reparse points / symlinks.
                            if entry.is_symlink():
                                continue
                            ep = Path(entry.path)
                            if is_reparse_point(ep):
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(ep)
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            if self._should_ignore(ep):
                                continue
                            sample = read_sample(ep, self._sample_bytes)
                            if sample is None:
                                continue
                            self._cache_set(str(ep), shannon_entropy(sample))
                            scanned += 1
                        except OSError:
                            continue
            except OSError:
                continue
        logger.info("Initial entropy scan populated %d file(s)", scanned)
        return scanned

    def enrich(
        self,
        raw_type: str,
        src: str | None,
        dest: str | None,
        ts: float,
    ) -> Event | None:
        """Build an Event from a raw monitor tuple, or None if it should be dropped."""
        src_path = Path(src) if src else None
        dest_path = Path(dest) if dest else None

        # Determine the primary path used for ignore / inside checks
        if raw_type == "renamed":
            check_paths = [p for p in (src_path, dest_path) if p is not None]
        else:
            check_paths = [src_path] if src_path is not None else []

        if not check_paths:
            return None

        # Drop events not inside P
        inside = False
        for p in check_paths:
            if is_inside(p, self.protected_dir):
                inside = True
                break
        if not inside:
            logger.debug("Dropping event outside protected dir: type=%s src=%s dest=%s", raw_type, src, dest)
            return None

        for p in check_paths:
            if self._should_ignore(p):
                logger.debug("Ignoring event for ignored name/ext: %s", p)
                return None

        path_str = str(src_path) if src_path is not None else ""
        ext = src_path.suffix.lower() if src_path is not None else ""
        new_path_str: str | None = None
        new_ext: str | None = None
        size: int | None = None
        entropy: float | None = None
        entropy_prev: float | None = None

        if raw_type == "renamed":
            new_path_str = str(dest_path) if dest_path is not None else None
            new_ext = dest_path.suffix.lower() if dest_path is not None else None
            entropy_prev = self._cache_pop(path_str)
            # Entropy is computed on the NEW path's content
            if dest_path is not None:
                sample = read_sample(dest_path, self._sample_bytes)
                if sample is not None:
                    entropy = shannon_entropy(sample)
                    self._cache_set(str(dest_path), entropy)
                    try:
                        size = dest_path.stat().st_size
                    except OSError:
                        size = len(sample)
                else:
                    try:
                        size = dest_path.stat().st_size
                    except OSError:
                        size = None
        elif raw_type == "deleted":
            entropy_prev = self._cache_pop(path_str)
            entropy = None
            size = None
        else:
            # created / modified
            entropy_prev = self._cache_get(path_str)
            sample = read_sample(path_str, self._sample_bytes)
            if sample is not None:
                entropy = shannon_entropy(sample)
                self._cache_set(path_str, entropy)
                try:
                    size = Path(path_str).stat().st_size
                except OSError:
                    size = len(sample)
            else:
                try:
                    size = Path(path_str).stat().st_size
                except OSError:
                    size = None

        return Event(
            ts=ts,
            event_type=raw_type,
            path=path_str,
            ext=ext,
            new_path=new_path_str,
            new_ext=new_ext,
            size=size,
            entropy=entropy,
            entropy_prev=entropy_prev,
            is_canary=False,
            pid=None,
        )

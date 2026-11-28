"""Sliding-window feature extraction over enriched events."""

from __future__ import annotations

import logging
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path

from safevault.events import Event

logger = logging.getLogger(__name__)

_MAX_STORED_EVENTS = 100_000


@dataclass
class Features:
    """Aggregated signals over the current sliding window."""

    n_events: int
    unique_files: int
    events_per_sec: float
    n_modified: int
    n_created: int
    n_deleted: int
    n_renamed: int
    n_ext_changed: int
    top_new_ext_count: int
    n_entropy_jump: int
    dir_spread: int
    canary_hit: bool
    window_start: float
    window_end: float


def _clamp(x: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, x))


class SlidingWindow:
    """Bounded time window of events with ransomware-oriented feature stats."""

    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.window_seconds = float(cfg["window_seconds"])
        self.min_effective_window = float(cfg["min_effective_window"])
        ent = cfg["entropy"]
        self.high_threshold = float(ent["high_threshold"])
        self.min_jump = float(ent["min_jump"])
        self.compressed_exts = {e.lower() for e in ent.get("compressed_exts", [])}
        self._events: deque[Event] = deque()

    def add(self, event: Event) -> None:
        self._events.append(event)
        while len(self._events) > _MAX_STORED_EVENTS:
            self._events.popleft()

    def prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._events and self._events[0].ts < cutoff:
            self._events.popleft()

    def _is_entropy_jump(self, ev: Event) -> bool:
        if ev.entropy is None:
            return False
        if ev.entropy < self.high_threshold:
            return False
        if ev.entropy_prev is not None:
            return (ev.entropy - ev.entropy_prev) >= self.min_jump
        # No previous entropy: jump if extension is not a known compressed/media type
        ext = (ev.new_ext if ev.event_type == "renamed" and ev.new_ext else ev.ext) or ""
        return ext.lower() not in self.compressed_exts

    def compute(self, now: float) -> Features:
        canary_hit = False
        n_modified = n_created = n_deleted = n_renamed = 0
        n_ext_changed = 0
        n_entropy_jump = 0
        paths: set[str] = set()
        dirs: set[str] = set()
        new_ext_counts: Counter[str] = Counter()
        volume_events = 0
        window_start = now
        window_end = now

        for ev in self._events:
            if ev.is_canary:
                canary_hit = True
                # Canary events count ONLY toward canary_hit, not volume counts
                continue

            volume_events += 1
            window_start = min(window_start, ev.ts)
            window_end = max(window_end, ev.ts)

            if ev.event_type == "modified":
                n_modified += 1
            elif ev.event_type == "created":
                n_created += 1
            elif ev.event_type == "deleted":
                n_deleted += 1
            elif ev.event_type == "renamed":
                n_renamed += 1
                if (ev.ext or "") != (ev.new_ext or ""):
                    n_ext_changed += 1
                    if ev.new_ext:
                        new_ext_counts[ev.new_ext] += 1

            primary = ev.new_path if ev.event_type == "renamed" and ev.new_path else ev.path
            if primary:
                paths.add(primary)
                dirs.add(str(Path(primary).parent))

            if self._is_entropy_jump(ev):
                n_entropy_jump += 1

        if volume_events == 0:
            window_start = now - self.window_seconds
            window_end = now

        span = window_end - window_start
        denom = _clamp(span, self.min_effective_window, self.window_seconds)
        events_per_sec = volume_events / denom if denom > 0 else 0.0
        top_new_ext_count = new_ext_counts.most_common(1)[0][1] if new_ext_counts else 0

        return Features(
            n_events=volume_events,
            unique_files=len(paths),
            events_per_sec=events_per_sec,
            n_modified=n_modified,
            n_created=n_created,
            n_deleted=n_deleted,
            n_renamed=n_renamed,
            n_ext_changed=n_ext_changed,
            top_new_ext_count=top_new_ext_count,
            n_entropy_jump=n_entropy_jump,
            dir_spread=len(dirs),
            canary_hit=canary_hit,
            window_start=window_start,
            window_end=window_end,
        )

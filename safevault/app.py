"""SafeVault application orchestration (monitor + engine thread).

The engine thread never prints and never writes to stdout/stderr. Status and
alert payloads go to the bounded ui_queue; the CLI (main thread) is the only
place that prints them. Logging from this thread is safe only when the root
logger uses a QueueHandler, which the CLI installs.

A paused consumer must not score a burst against the wall clock. Events are
handled in timestamp order, and each missed tick is closed at that tick's
own timestamp before a later event is added.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import time
from dataclasses import asdict
from pathlib import Path

from safevault.alerts import AlertManager
from safevault.canary import CanaryManager
from safevault.config import config_sha256, load_config
from safevault.detector import Detector
from safevault.events import Enricher
from safevault.features import SlidingWindow
from safevault.monitor import FolderMonitor
from safevault.pathsafety import validate_data_dir, validate_protected_dir
from safevault.storage import Storage, verify_log

logger = logging.getLogger(__name__)

_UI_QUEUE_MAX = 1000
# Warn when the event being processed is this far behind the wall clock.
_LAG_WARN_AFTER = 5.0
# Availability: do not spam the log queue if the consumer stays behind.
_LAG_WARN_EVERY = 30.0


class SafeVaultApp:
    """Headless SafeVault core: validates paths, monitors P, scores, alerts."""

    def __init__(
        self,
        protected_dir: str | Path,
        data_dir: str | Path | None = None,
        config_path: str | None = None,
    ) -> None:
        self._protected_arg = protected_dir
        self._data_arg = data_dir
        self._config_path = config_path

        self.cfg: dict = {}
        self.protected_dir: Path | None = None
        self.data_dir: Path | None = None
        self.storage: Storage | None = None
        self.canaries: CanaryManager | None = None
        self.enricher: Enricher | None = None
        self.monitor: FolderMonitor | None = None
        self.window: SlidingWindow | None = None
        self.detector: Detector | None = None
        self.alerts: AlertManager | None = None

        self.raw_queue: queue.Queue | None = None
        self.ui_queue: queue.Queue = queue.Queue(maxsize=_UI_QUEUE_MAX)

        self._engine_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._active = False
        self._level = "LOW"
        self._score = 0.0
        self._events_total = 0
        self._last_chain_hash = "0" * 64
        self._event_buffer: list = []
        # ts of the raw event the engine is inside, or None when idle.
        # The CLI thread reads this; attribute assignment is atomic under the GIL.
        self._processing_ts: float | None = None
        self._last_lag_warn = 0.0
        # Timestamp of the last event actually added to the window.
        self._last_event_ts: float | None = None

    def start(self) -> None:
        if self._active:
            return

        self.protected_dir = validate_protected_dir(self._protected_arg)
        self.cfg = load_config(self._config_path)
        self.data_dir = validate_data_dir(self._data_arg, self.protected_dir)

        self.storage = Storage(self.data_dir)
        sha = config_sha256(self.cfg)
        self.storage.start_session(str(self.protected_dir), sha)

        self.canaries = CanaryManager(self.protected_dir, self.data_dir, self.cfg)
        self.canaries.deploy()

        self.enricher = Enricher(self.cfg, self.protected_dir)
        self.enricher.initial_scan(self.protected_dir)

        self.window = SlidingWindow(self.cfg)
        self.detector = Detector(self.cfg)
        self.alerts = AlertManager(self.cfg)

        qmax = int(self.cfg.get("queue_max", 50000))
        self.raw_queue = queue.Queue(maxsize=qmax)
        self.monitor = FolderMonitor(self.protected_dir, self.raw_queue, self.cfg)

        self._stop.clear()
        self._event_buffer = []
        self._events_total = 0
        self._level = "LOW"
        self._score = 0.0
        self._processing_ts = None
        self._last_lag_warn = 0.0
        self._last_event_ts = None
        self._active = True

        self.monitor.start()
        self._engine_thread = threading.Thread(
            target=self._engine_loop, name="safevault-engine", daemon=True
        )
        self._engine_thread.start()
        logger.info("SafeVault started on %s (data=%s)", self.protected_dir, self.data_dir)

    def _push_ui(self, msg: dict) -> None:
        """Push to ui_queue; drop oldest on overflow.

        SECURITY (availability): the UI queue is bounded. A slow dashboard
        must not stall detection, so the oldest status/event is discarded.
        """
        try:
            self.ui_queue.put_nowait(msg)
        except queue.Full:
            try:
                self.ui_queue.get_nowait()
            except queue.Empty:
                pass
            try:
                self.ui_queue.put_nowait(msg)
            except queue.Full:
                pass

    def _flush_events(self) -> None:
        if not self._event_buffer or self.storage is None:
            return
        batch = self._event_buffer
        self._event_buffer = []
        try:
            self.storage.insert_events(batch)
        except Exception:  # noqa: BLE001
            logger.exception("Failed to insert events batch")

    def _note_lag(self, event_ts: float) -> None:
        """Record how far behind the wall clock this event is, and warn sparsely."""
        self._processing_ts = event_ts
        now = time.time()
        lag = now - event_ts
        if lag > _LAG_WARN_AFTER and (now - self._last_lag_warn) >= _LAG_WARN_EVERY:
            self._last_lag_warn = now
            logger.warning(
                "Engine lag %.1fs exceeds %.0fs (event ts=%.3f); detection continues",
                lag,
                _LAG_WARN_AFTER,
                event_ts,
            )

    def _engine_lag_seconds(self) -> float:
        """Wall clock minus the timestamp of the event being processed, or 0 if idle."""
        ts = self._processing_ts
        if ts is None:
            return 0.0
        return max(0.0, time.time() - ts)

    def _take_raw_batch(self, timeout: float) -> list:
        """Return queued raw events, oldest timestamp first.

        Blocks up to *timeout* for the first item, then drains whatever else
        is already queued (non-blocking). Sorting keeps a backlog in event
        order so a late burst is scored in the window where it happened.
        """
        assert self.raw_queue is not None
        try:
            first = self.raw_queue.get(timeout=timeout)
        except queue.Empty:
            return []
        batch = [first]
        while True:
            try:
                batch.append(self.raw_queue.get_nowait())
            except queue.Empty:
                break

        def _ts(item: object) -> float:
            try:
                return float(item[0])  # type: ignore[index]
            except (TypeError, ValueError, IndexError):
                return 0.0

        batch.sort(key=_ts)
        return batch

    def _evaluate(self, tick_ts: float) -> None:
        """Score the sliding window as of *tick_ts* and persist that snapshot.

        *tick_ts* is the tick boundary (event time) while catching up a
        backlog, and the wall clock when the queue is idle. Window rows and
        alerts store this value, not "now", so a delayed burst keeps the
        time it actually happened.
        """
        assert self.window is not None
        assert self.detector is not None
        assert self.alerts is not None
        assert self.storage is not None
        try:
            self.window.prune(tick_ts)
            features = self.window.compute(tick_ts)
            assessment = self.detector.score(features)
            self._level = assessment.level
            self._score = assessment.score

            if features.n_events > 0 or features.canary_hit:
                reasons = [i.reason for i in assessment.indicators]
                # Store window row only if n_events > 0 (contract)
                if features.n_events > 0:
                    self.storage.insert_window(
                        tick_ts,
                        features.n_events,
                        features.unique_files,
                        json.dumps(asdict(features)),
                        assessment.score,
                        assessment.level,
                        json.dumps(reasons),
                    )

                alert = self.alerts.process(assessment, features, tick_ts)
                if alert is not None:
                    payload = {
                        "ts": alert.ts,
                        "level": alert.level,
                        "score": alert.score,
                        "files_affected": alert.files_affected,
                        "events_affected": alert.events_affected,
                        "window_start": alert.window_start,
                        "window_end": alert.window_end,
                        "reasons": alert.reasons,
                        "canary_hit": alert.canary_hit,
                    }
                    self.storage.insert_alert(payload)
                    self._last_chain_hash = self.storage.chain.last_hash
                    self._push_ui({"type": "alert", "data": payload})

            self._push_ui({"type": "status", "data": self.status()})
            self._flush_events()
        except Exception:  # noqa: BLE001
            logger.exception("Error in engine tick at ts=%.3f", tick_ts)

    def _advance_to_event(self, next_tick: float, event_ts: float, tick: float) -> float:
        """Close every tick at or before *event_ts*, then return the next open one.

        Walking tick-by-tick scores each burst in its own window. Once the
        open window can no longer contain an event we already accepted, the
        remaining gap is skipped: one far-future timestamp must not spin the
        engine (availability).
        """
        if tick <= 0 or event_ts < next_tick:
            return next_tick

        window = float(self.cfg.get("window_seconds", 10))
        # Bound the walk. A corrupt timestamp cannot stall detection.
        max_steps = int(window / tick) + 5
        steps = 0
        while event_ts >= next_tick and steps < max_steps:
            if self._stop.is_set():
                return next_tick
            last_ts = self._last_event_ts
            # Further boundaries would score an empty window. Jump them.
            if last_ts is not None and next_tick > last_ts + window:
                break
            if last_ts is None and steps > 0:
                break
            self._evaluate(next_tick)
            next_tick += tick
            steps += 1

        if event_ts >= next_tick:
            jump = int((event_ts - next_tick) / tick)
            next_tick += jump * tick
            if event_ts >= next_tick:
                next_tick += tick
        return next_tick

    def _ingest_raw(self, item: object, next_tick: float, tick: float, batch_size: int) -> float:
        """Add one raw event, closing any missed ticks first. Returns next_tick."""
        assert self.enricher is not None
        assert self.canaries is not None
        assert self.window is not None
        try:
            ts, raw_type, src, dest = item  # type: ignore[misc]
            ts = float(ts)
        except (TypeError, ValueError):
            logger.exception("Malformed raw event %r", item)
            return next_tick

        self._note_lag(ts)
        # Before an event at or past the boundary is added, score each missed
        # tick so the events already in the window keep their own timestamps.
        next_tick = self._advance_to_event(next_tick, ts, tick)
        try:
            ev = self.enricher.enrich(raw_type, src, dest, ts)
            if ev is not None:
                if self.canaries.is_trigger(raw_type, src, dest):
                    ev.is_canary = True
                self.window.add(ev)
                self._last_event_ts = ev.ts
                self._event_buffer.append(ev)
                self._events_total += 1
                self._push_ui(
                    {
                        "type": "event",
                        "data": {
                            "ts": ev.ts,
                            "event_type": ev.event_type,
                            "path": ev.path,
                            "is_canary": ev.is_canary,
                            "entropy": ev.entropy,
                            "entropy_prev": ev.entropy_prev,
                        },
                    }
                )
                if len(self._event_buffer) >= batch_size:
                    self._flush_events()
        except Exception:  # noqa: BLE001 — one bad event must never kill the thread
            logger.exception("Error processing raw event %s", item)
        return next_tick

    def _idle_tick(self, next_tick: float, tick: float) -> float:
        """When nothing is queued, tick from the wall clock as before.

        If we are more than one tick behind and events are still sitting in
        the open window, close those ticks at event time first. Otherwise a
        burst that ended just before the boundary would be scored at "now"
        and fall out of a 10s window after a long stall.
        """
        self._processing_ts = None
        now = time.time()
        if now < next_tick or tick <= 0:
            return next_tick

        if (now - next_tick) > tick and self._last_event_ts is not None:
            window = float(self.cfg.get("window_seconds", 10))
            horizon = min(now, self._last_event_ts + window)
            if horizon >= next_tick:
                next_tick = self._advance_to_event(next_tick, horizon, tick)

        if now >= next_tick:
            scheduled = now
            next_tick = now + tick
            self._evaluate(scheduled)
        return next_tick

    def _engine_loop(self) -> None:
        # SECURITY: this thread must never print or write stdout/stderr.
        # A paused console (PowerShell text selection) blocks the writer.
        # Alerts and status travel on ui_queue; log records travel on the
        # CLI's QueueHandler. Either queue absorbs a slow consumer.
        assert self.raw_queue is not None
        assert self.enricher is not None
        assert self.canaries is not None
        assert self.window is not None
        assert self.detector is not None
        assert self.alerts is not None
        assert self.storage is not None
        assert self.monitor is not None

        tick = float(self.cfg.get("tick_seconds", 1))
        batch_size = int(self.cfg.get("db_batch_size", 200))
        next_tick = time.time() + tick

        while not self._stop.is_set():
            try:
                batch = self._take_raw_batch(0.2)
                if batch:
                    for item in batch:
                        if self._stop.is_set():
                            break
                        next_tick = self._ingest_raw(item, next_tick, tick, batch_size)
                else:
                    next_tick = self._idle_tick(next_tick, tick)
            except Exception:  # noqa: BLE001 — one failure must not kill detection
                logger.exception("Unhandled engine loop error")
                if self._stop.wait(0.2):
                    break

        self._processing_ts = None
        self._flush_events()

    def stop(self) -> None:
        if not self._active and self._engine_thread is None:
            return
        self._stop.set()
        if self.monitor is not None:
            self.monitor.stop()
        if self._engine_thread is not None:
            self._engine_thread.join(timeout=10)
            self._engine_thread = None
        self._flush_events()
        if self.storage is not None:
            self.storage.flush()
        if self.canaries is not None:
            self.canaries.remove()
        if self.storage is not None:
            self.storage.end_session()
            self._last_chain_hash = self.storage.chain.last_hash
            logger.info("Final audit chain hash: %s", self._last_chain_hash)
            self.storage.close()
        self._active = False
        logger.info("SafeVault stopped")

    def status(self) -> dict:
        dropped = self.monitor.dropped if self.monitor is not None else 0
        recent_count = 0
        if self.storage is not None and self.storage.session_id is not None:
            try:
                recent_count = len(self.storage.recent_alerts(50))
            except Exception:  # noqa: BLE001
                recent_count = 0
        return {
            "active": self._active and not self._stop.is_set(),
            "protected_dir": str(self.protected_dir) if self.protected_dir else None,
            "level": self._level,
            "score": self._score,
            "events_total": self._events_total,
            "dropped_events": dropped,
            "engine_lag_seconds": self._engine_lag_seconds(),
            "recent_alerts": recent_count,
        }

    def verify_log(self) -> tuple[bool, int | None, str]:
        path = self.data_dir / "audit.log" if self.data_dir else None
        if path is None and self._data_arg:
            path = Path(self._data_arg) / "audit.log"
        if path is None:
            return False, None, "no data dir"
        return verify_log(path)

    @property
    def last_chain_hash(self) -> str:
        if self.storage is not None:
            return self.storage.chain.last_hash
        return self._last_chain_hash

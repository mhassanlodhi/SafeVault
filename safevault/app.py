"""SafeVault application orchestration (monitor + engine thread)."""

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
        self._active = True

        self.monitor.start()
        self._engine_thread = threading.Thread(
            target=self._engine_loop, name="safevault-engine", daemon=True
        )
        self._engine_thread.start()
        logger.info("SafeVault started on %s (data=%s)", self.protected_dir, self.data_dir)

    def _push_ui(self, msg: dict) -> None:
        """Push to ui_queue; drop oldest on overflow."""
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

    def _engine_loop(self) -> None:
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
                try:
                    item = self.raw_queue.get(timeout=0.2)
                except queue.Empty:
                    item = None

                if item is not None:
                    ts, raw_type, src, dest = item
                    try:
                        ev = self.enricher.enrich(raw_type, src, dest, ts)
                        if ev is not None:
                            if self.canaries.is_trigger(raw_type, src, dest):
                                ev.is_canary = True
                            self.window.add(ev)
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
                                    },
                                }
                            )
                            if len(self._event_buffer) >= batch_size:
                                self._flush_events()
                    except Exception:  # noqa: BLE001 — one bad event must never kill the thread
                        logger.exception("Error processing raw event %s", item)

                now = time.time()
                if now >= next_tick:
                    next_tick = now + tick
                    try:
                        self.window.prune(now)
                        features = self.window.compute(now)
                        assessment = self.detector.score(features)
                        self._level = assessment.level
                        self._score = assessment.score

                        if features.n_events > 0 or features.canary_hit:
                            reasons = [i.reason for i in assessment.indicators]
                            # Store window row only if n_events > 0 (contract)
                            if features.n_events > 0:
                                self.storage.insert_window(
                                    now,
                                    features.n_events,
                                    features.unique_files,
                                    json.dumps(asdict(features)),
                                    assessment.score,
                                    assessment.level,
                                    json.dumps(reasons),
                                )

                            alert = self.alerts.process(assessment, features, now)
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

                        self._push_ui(
                            {
                                "type": "status",
                                "data": self.status(),
                            }
                        )
                        self._flush_events()
                    except Exception:  # noqa: BLE001
                        logger.exception("Error in engine tick")

            except Exception:  # noqa: BLE001 — outer guard for the whole loop body
                logger.exception("Unhandled engine loop error")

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

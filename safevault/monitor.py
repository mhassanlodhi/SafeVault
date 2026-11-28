"""Non-blocking recursive folder monitor based on watchdog."""

from __future__ import annotations

import logging
import queue
import time
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

logger = logging.getLogger(__name__)


class _Handler(FileSystemEventHandler):
    """Maps create/modify/delete/move to raw queue tuples; never blocks."""

    def __init__(self, raw_queue: queue.Queue, dedupe_ms: int, monitor: "FolderMonitor") -> None:
        super().__init__()
        self._queue = raw_queue
        self._dedupe_ms = dedupe_ms
        self._monitor = monitor
        # path -> last modified enqueue time
        self._last_modified: dict[str, float] = {}

    def _put(self, event_type: str, src: str, dest: str | None = None) -> None:
        try:
            self._queue.put_nowait((time.time(), event_type, src, dest))
        except queue.Full:
            self._monitor._dropped += 1  # noqa: SLF001 — intentional shared counter

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._put("created", event.src_path, None)

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        now = time.time()
        last = self._last_modified.get(event.src_path)
        if last is not None and (now - last) * 1000.0 < self._dedupe_ms:
            return
        self._last_modified[event.src_path] = now
        # Bound dedupe map growth
        if len(self._last_modified) > 10000:
            # Drop oldest half by clearing — simple bound
            self._last_modified.clear()
            self._last_modified[event.src_path] = now
        self._put("modified", event.src_path, None)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._put("deleted", event.src_path, None)

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        dest = getattr(event, "dest_path", None)
        self._put("renamed", event.src_path, dest)

    # Explicitly ignore every other event type (opened, closed, etc.)


class FolderMonitor:
    """Wraps watchdog Observer(recursive=True) with a bounded non-blocking queue."""

    def __init__(self, protected_dir: Path, raw_queue: queue.Queue, cfg: dict) -> None:
        self.protected_dir = Path(protected_dir)
        self.raw_queue = raw_queue
        self.cfg = cfg
        self._dedupe_ms = int(cfg.get("dedupe_ms", 300))
        self._dropped = 0
        self._observer: Observer | None = None
        self._handler = _Handler(raw_queue, self._dedupe_ms, self)

    @property
    def dropped(self) -> int:
        """Number of raw events dropped because the queue was full."""
        return self._dropped

    def start(self) -> None:
        if self._observer is not None:
            return
        observer = Observer()
        observer.schedule(self._handler, str(self.protected_dir), recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer
        logger.info("FolderMonitor started on %s", self.protected_dir)

    def stop(self) -> None:
        if self._observer is None:
            return
        try:
            self._observer.stop()
            self._observer.join(timeout=5)
        except Exception:  # noqa: BLE001
            logger.debug("Observer stop issue", exc_info=True)
        self._observer = None
        logger.info("FolderMonitor stopped (dropped=%d)", self._dropped)

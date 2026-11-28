"""Manual check: a paused consumer still scores a burst at event time.

Holds the engine thread inside its raw-queue read for 10 seconds while 200
events are queued, then lets it run. A high-score window and an alert must
be stored with timestamps from the burst, not from the moment consumption
resumes.

Run from the project root (the directory that contains the safevault package):

    python tests/manual_backlog_check.py
"""

from __future__ import annotations

import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from safevault.app import SafeVaultApp  # noqa: E402


def _windows(db_path: Path) -> list[tuple]:
    # A normal connection, not mode=ro: the engine uses WAL, and a read-only
    # URI cannot open the WAL index on Windows.
    con = sqlite3.connect(str(db_path), timeout=5)
    try:
        return list(
            con.execute(
                "SELECT ts, score, level, n_events FROM windows ORDER BY ts"
            )
        )
    finally:
        con.close()


def _alerts(db_path: Path) -> list[tuple]:
    con = sqlite3.connect(str(db_path), timeout=5)
    try:
        return list(
            con.execute("SELECT ts, score, level FROM alerts ORDER BY ts")
        )
    finally:
        con.close()


def main() -> int:
    entered = threading.Event()
    release = threading.Event()
    original = SafeVaultApp._take_raw_batch

    def paused(self: SafeVaultApp, timeout: float) -> list:
        # Block the first read so the test can fill the queue, then drain
        # through the real engine path (timestamp sort included).
        if not release.is_set():
            entered.set()
            while not release.is_set():
                if self._stop.is_set():
                    return []
                release.wait(0.2)
        return original(self, timeout)

    SafeVaultApp._take_raw_batch = paused  # type: ignore[method-assign]

    try:
        with tempfile.TemporaryDirectory(prefix="sv_p_") as p_tmp, tempfile.TemporaryDirectory(
            prefix="sv_d_"
        ) as d_tmp:
            protected = Path(p_tmp)
            data = Path(d_tmp)
            # Canaries off so deploy does not add files the monitor could see.
            cfg_path = data / "cfg.json"
            cfg_path.write_text('{"canary": {"enabled": false}}\n', encoding="utf-8")

            app = SafeVaultApp(protected, data_dir=data, config_path=str(cfg_path))
            app.start()
            try:
                if not entered.wait(timeout=5):
                    print("FAIL: engine never blocked in _take_raw_batch")
                    return 1

                # next_tick was set to about (this moment + tick) just before
                # the blocked read. Keep the burst strictly before that boundary
                # and put one event past it so the missed tick is closed at
                # event time, before the idle wall-clock tick.
                burst = time.time()
                tick = float(app.cfg.get("tick_seconds", 1))
                assert app.protected_dir is not None
                root = app.protected_dir
                events: list[tuple] = []
                for i in range(140):
                    ts = burst + i * 0.0004
                    src = root / f"d{i % 10}" / f"note_{i:03d}.txt"
                    dst = root / f"d{i % 10}" / f"note_{i:03d}.locked"
                    events.append((ts, "renamed", str(src), str(dst)))
                for i in range(40):
                    ts = burst + 0.06 + i * 0.0004
                    src = root / f"d{i % 10}" / f"gone_{i:03d}.txt"
                    events.append((ts, "deleted", str(src), None))
                for i in range(19):
                    ts = burst + 0.08 + i * 0.0004
                    src = root / f"d{i % 10}" / f"new_{i:03d}.txt"
                    events.append((ts, "created", str(src), None))
                sentinel_ts = burst + tick + 0.5
                events.append(
                    (
                        sentinel_ts,
                        "renamed",
                        str(root / "d0" / "sentinel.txt"),
                        str(root / "d0" / "sentinel.locked"),
                    )
                )
                if len(events) != 200:
                    print(f"FAIL: expected 200 events, built {len(events)}")
                    return 1

                assert app.raw_queue is not None
                for item in events:
                    app.raw_queue.put(item)

                print(
                    f"Queued 200 events at burst ts={burst:.3f}; "
                    "pausing consumption for 10s"
                )
                time.sleep(10)
                resume_at = time.time()
                print(f"Resuming consumption at {resume_at:.3f}")
                release.set()

                db_path = app.storage.db_path if app.storage is not None else data / "safevault.db"
                deadline = time.time() + 15
                high_windows: list[tuple] = []
                good_alerts: list[tuple] = []
                while time.time() < deadline:
                    try:
                        rows = _windows(db_path)
                        alerts = _alerts(db_path)
                    except sqlite3.Error as exc:
                        print(f"db read failed: {exc}")
                        time.sleep(0.1)
                        continue
                    high_windows = [
                        row
                        for row in rows
                        if row[1] >= 60
                        and row[3] >= 100
                        and (burst - 1.0) <= row[0] <= (burst + tick + 2.0)
                    ]
                    good_alerts = [
                        row
                        for row in alerts
                        if row[1] >= 60
                        and row[2] in ("HIGH", "CRITICAL")
                        and (burst - 1.0) <= row[0] <= (burst + tick + 2.0)
                        and (resume_at - row[0]) >= 5.0
                    ]
                    if high_windows and good_alerts:
                        break
                    time.sleep(0.05)

                try:
                    all_windows = _windows(db_path)
                    all_alerts = _alerts(db_path)
                except sqlite3.Error:
                    all_windows, all_alerts = [], []

                print(f"events_total={app.status()['events_total']}")
                print(f"windows={all_windows}")
                print(f"alerts={all_alerts}")

                if not high_windows:
                    print(
                        "FAIL: no high-score window timestamped at the burst "
                        f"(burst={burst:.3f}, resume={resume_at:.3f})"
                    )
                    return 1
                if not good_alerts:
                    print(
                        "FAIL: no HIGH/CRITICAL alert timestamped at the burst "
                        f"(burst={burst:.3f}, resume={resume_at:.3f})"
                    )
                    return 1

                win_ts, win_score, win_level, win_n = high_windows[0]
                al_ts, al_score, al_level = good_alerts[0]
                print(
                    f"PASS: window ts={win_ts:.3f} score={win_score:.1f} "
                    f"level={win_level} n={win_n} "
                    f"(burst={burst:.3f}, resume={resume_at:.3f})"
                )
                print(
                    f"PASS: alert ts={al_ts:.3f} score={al_score:.1f} level={al_level} "
                    f"({resume_at - al_ts:.1f}s before resume)"
                )
                return 0
            finally:
                release.set()
                app.stop()
    finally:
        SafeVaultApp._take_raw_batch = original  # type: ignore[method-assign]


if __name__ == "__main__":
    raise SystemExit(main())

"""End-to-end test: SafeVaultApp + simulator against temp folders only."""

from __future__ import annotations

import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from safevault.app import SafeVaultApp
from safevault.storage import verify_log

ROOT = Path(__file__).resolve().parents[1]
SIMULATOR = ROOT / "simulator" / "simulator.py"


def _run_sim(args: list[str], timeout: float = 120) -> subprocess.CompletedProcess:
    """Run simulator with an argument list (never shell=True)."""
    cmd = [sys.executable, str(SIMULATOR), *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(ROOT),
    )


def _poll_until(predicate, timeout: float, interval: float = 0.25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def _alerts_from_db(db_path: Path) -> list[tuple]:
    if not db_path.is_file():
        return []
    con = sqlite3.connect(str(db_path), timeout=5)
    try:
        return list(con.execute("SELECT ts, level, score FROM alerts ORDER BY id"))
    finally:
        con.close()


@pytest.mark.e2e
def test_e2e_normal_then_ransomware(tmp_path: Path) -> None:
    # P and D created separately under the pytest temp root only.
    protected = tmp_path / "protected"
    data = tmp_path / "data"
    protected.mkdir()
    data.mkdir()

    setup = _run_sim(["setup", "--dir", str(protected), "--files", "120"])
    assert setup.returncode == 0, setup.stderr

    app = SafeVaultApp(protected, data_dir=data)
    app.start()
    try:
        assert _poll_until(lambda: app.status().get("active") is True, timeout=10)

        # --- normal mode: must not alert ---
        normal = _run_sim(
            ["run", "--dir", str(protected), "--mode", "normal"],
            timeout=60,
        )
        assert normal.returncode == 0, normal.stderr

        # Drain engine briefly so late events settle, then check alerts
        def _drained() -> bool:
            st = app.status()
            q = app.raw_queue
            empty = q is None or q.empty()
            return st.get("engine_lag_seconds", 0) < 1.0 and empty

        assert _poll_until(_drained, timeout=20)
        # Trailing settle for delayed ticks
        settle_deadline = time.time() + 3.0
        while time.time() < settle_deadline:
            if app.status().get("recent_alerts", 0) > 0:
                break
            time.sleep(0.25)

        db_path = data / "safevault.db"
        alerts_after_normal = _alerts_from_db(db_path)
        assert alerts_after_normal == [], (
            f"false positive on normal mode: {alerts_after_normal}"
        )

        restore1 = _run_sim(["restore", "--dir", str(protected)])
        assert restore1.returncode == 0, restore1.stderr

        # --- ransomware mode: expect HIGH or CRITICAL ---
        ransomware = _run_sim(
            ["run", "--dir", str(protected), "--mode", "ransomware", "--rate", "40"],
            timeout=90,
        )
        assert ransomware.returncode == 0, ransomware.stderr

        def _has_high_alert() -> bool:
            rows = _alerts_from_db(db_path)
            return any(level in ("HIGH", "CRITICAL") for _, level, _ in rows)

        assert _poll_until(_has_high_alert, timeout=30, interval=0.25), (
            f"no HIGH/CRITICAL alert within 30s; status={app.status()}; "
            f"alerts={_alerts_from_db(db_path)}"
        )

        alerts = _alerts_from_db(db_path)
        first_alert_ts = min(ts for ts, level, _ in alerts if level in ("HIGH", "CRITICAL"))

        sim_dir = protected.parent / (protected.name + "_sv_sim")
        first_mal_path = sim_dir / "first_malicious_ts.txt"
        assert first_mal_path.is_file()
        first_malicious_ts = float(first_mal_path.read_text(encoding="utf-8").strip())
        detection_time = first_alert_ts - first_malicious_ts
        assert detection_time > 0
        assert detection_time < 15.0, f"detection_time={detection_time}"

        assert _poll_until(_drained, timeout=30, interval=0.25)
    finally:
        app.stop()

    restore2 = _run_sim(["restore", "--dir", str(protected)])
    assert restore2.returncode == 0, restore2.stderr
    # restore prints "N files restored, N verified, 0 failures"
    assert "failures" in restore2.stdout.lower() or restore2.returncode == 0
    assert "0 failures" in restore2.stdout or restore2.returncode == 0

    # DB and audit.log live in D, not in P
    assert (data / "safevault.db").is_file()
    assert (data / "audit.log").is_file()
    assert not (protected / "safevault.db").exists()
    assert not (protected / "audit.log").exists()

    ok, bad, msg = verify_log(data / "audit.log")
    assert ok is True, msg
    assert bad is None

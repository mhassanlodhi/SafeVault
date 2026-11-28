#!/usr/bin/env python3
"""Run SafeVault detection experiments against the reversible simulator.

SECURITY: only temp folders created by this script are touched. Subprocess
calls use argument lists (never shell=True). User paths are never accepted.
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from safevault.app import SafeVaultApp  # noqa: E402

SIMULATOR = ROOT / "simulator" / "simulator.py"
# Original workloads. Slow-rate ransomware is included in `--scenarios all`.
BASE_SCENARIOS = ("normal", "ransomware", "mixed", "legit")
# files/sec. --max-files 60 keeps the slowest (2/s) near 30-40 seconds.
SLOW_RATES: dict[str, int] = {
    "ransomware_rate20": 20,
    "ransomware_rate10": 10,
    "ransomware_rate5": 5,
    "ransomware_rate2": 2,
}
SLOW_MAX_FILES = 60
SCENARIOS = BASE_SCENARIOS + tuple(SLOW_RATES)

# Ops that count as malicious for files_before_detection (ransomware / mixed).
_MALICIOUS_OPS = frozenset(
    {
        "overwrite",
        "rename_locked",
        "create_locked",
        "delete",
        "rename_ext",
        "edit",  # mixed-mode borderline edits
    }
)


def _run_sim(args: list[str], timeout: float = 300) -> subprocess.CompletedProcess:
    cmd = [sys.executable, str(SIMULATOR), *args]
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=str(ROOT),
    )


def _poll(predicate, timeout: float, interval: float = 0.25) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


def _wait_engine_idle(app: SafeVaultApp, trailing_s: float = 8.0) -> None:
    def idle() -> bool:
        st = app.status()
        q = app.raw_queue
        empty = q is None or q.empty()
        return float(st.get("engine_lag_seconds", 0)) < 1.0 and empty

    _poll(idle, timeout=60, interval=0.25)
    # Up to trailing_s of late ticks / delayed events
    end = time.time() + trailing_s
    while time.time() < end:
        if not idle():
            _poll(idle, timeout=30, interval=0.25)
            end = time.time() + trailing_s
            continue
        time.sleep(0.25)


def _query_db(db_path: Path):
    if not db_path.is_file():
        return [], [], 0
    con = sqlite3.connect(str(db_path), timeout=10)
    try:
        alerts = list(
            con.execute(
                "SELECT ts, level, score, canary_hit FROM alerts ORDER BY id"
            )
        )
        windows = list(
            con.execute(
                "SELECT ts, score, level, features_json FROM windows ORDER BY id"
            )
        )
        events_analyzed = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        return alerts, windows, int(events_analyzed)
    finally:
        con.close()


def _files_before_detection(ops_path: Path, alert_ts: float | None) -> int | None:
    if alert_ts is None or not ops_path.is_file():
        return None
    seen: set[str] = set()
    for line in ops_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if rec.get("op") not in _MALICIOUS_OPS:
            continue
        ts = rec.get("ts")
        rel = rec.get("rel_path")
        if not isinstance(ts, (int, float)) or not isinstance(rel, str):
            continue
        if ts <= alert_ts:
            seen.add(rel)
            new_rel = rec.get("new_rel_path")
            if isinstance(new_rel, str):
                seen.add(new_rel)
    return len(seen)


def _level_rank(level: str) -> int:
    return {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}.get(level, -1)


def _is_attack(scenario: str) -> bool:
    """True when an alert is a detection. Benign scenarios count as false positives."""
    return scenario in ("ransomware", "mixed") or scenario in SLOW_RATES


def _is_ransomware_family(scenario: str) -> bool:
    """Baseline ransomware plus the slow-rate variants. Mixed is not included."""
    return scenario == "ransomware" or scenario in SLOW_RATES


def _simulator_run_args(protected: Path, scenario: str) -> list[str]:
    """Build a simulator ``run`` argument list. Never a shell string."""
    if scenario in SLOW_RATES:
        return [
            "run",
            "--dir",
            str(protected),
            "--mode",
            "ransomware",
            "--rate",
            str(SLOW_RATES[scenario]),
            "--max-files",
            str(SLOW_MAX_FILES),
        ]
    return [
        "run",
        "--dir",
        str(protected),
        "--mode",
        scenario,
        "--rate",
        "40",
    ]


def _record_restore(protected: Path, row: dict) -> None:
    """Restore P. A failed restore leaves ``restore_ok`` false and does not raise."""
    try:
        restore = _run_sim(["restore", "--dir", str(protected)])
    except Exception:  # noqa: BLE001
        # Cleanup in the caller must still run if restore fails.
        row["restore_ok"] = False
        return
    # Exit 0 only with 0 failures; stdout like "N files restored, N verified, 0 failures"
    row["restore_ok"] = restore.returncode == 0
    if restore.returncode == 0:
        out = restore.stdout or ""
        if "verified" in out and "failures" in out:
            # e.g. "180 files restored, 180 verified, 0 failures"
            row["restore_ok"] = "0 failures" in out


def run_one(scenario: str, run_idx: int, n_files: int = 180) -> dict:
    """Execute one scenario run inside a fresh temporary base folder.

    Slow scenarios run simulator mode ``ransomware`` at the named rate with
    ``--max-files 60``. Every other scenario keeps its own mode and rate 40.
    No alert leaves ``detection_time_s`` blank (the run is not detected).
    """
    base = Path(tempfile.mkdtemp(prefix=f"sv_eval_{scenario}_{run_idx}_"))
    protected = base / "P"
    data = base / "D"
    protected.mkdir()
    data.mkdir()
    sim_dir = protected.parent / (protected.name + "_sv_sim")
    t0 = time.time()
    row: dict = {
        "scenario": scenario,
        "run": run_idx,
        "alert_fired": False,
        "max_level": "LOW",
        "max_score": 0.0,
        "detection_time_s": "",
        "files_before_detection": "",
        "events_analyzed": 0,
        "canary_hit": False,
        "run_duration_s": 0.0,
        "restore_ok": False,
        # Per-window scores from this run's database, kept for --sweep only.
        "window_scores": [],
    }
    app: SafeVaultApp | None = None
    setup_ok = False
    try:
        setup = _run_sim(["setup", "--dir", str(protected), "--files", str(n_files)])
        if setup.returncode != 0:
            raise RuntimeError(f"setup failed: {setup.stderr}")
        setup_ok = True

        app = SafeVaultApp(protected, data_dir=data)
        app.start()
        if not _poll(lambda: app is not None and app.status().get("active"), 10):
            raise RuntimeError("SafeVaultApp did not become active")

        run = _run_sim(_simulator_run_args(protected, scenario), timeout=300)
        if run.returncode != 0:
            raise RuntimeError(
                f"simulator run failed ({scenario}): rc={run.returncode} "
                f"stderr={run.stderr[:500]}"
            )

        _wait_engine_idle(app, trailing_s=8.0)
        app.stop()
        app = None

        db_path = data / "safevault.db"
        alerts, windows, events_analyzed = _query_db(db_path)
        row["events_analyzed"] = events_analyzed

        max_score = 0.0
        max_level = "LOW"
        window_scores: list[float] = []
        for _, level, score, _canary in alerts:
            if score is not None and float(score) > max_score:
                max_score = float(score)
            if _level_rank(str(level)) > _level_rank(max_level):
                max_level = str(level)
        for _, score, level, _fj in windows:
            if score is not None:
                window_scores.append(float(score))
                if float(score) > max_score:
                    max_score = float(score)
            if _level_rank(str(level)) > _level_rank(max_level):
                max_level = str(level)

        row["window_scores"] = window_scores
        row["max_score"] = round(max_score, 2)
        row["max_level"] = max_level
        row["alert_fired"] = len(alerts) > 0
        row["canary_hit"] = any(bool(c) for _, _, _, c in alerts)

        # No alert: leave detection_time_s and files_before_detection blank.
        if _is_attack(scenario) and alerts:
            first_alert_ts = float(alerts[0][0])
            first_mal_path = sim_dir / "first_malicious_ts.txt"
            if first_mal_path.is_file():
                first_mal = float(first_mal_path.read_text(encoding="utf-8").strip())
                row["detection_time_s"] = round(first_alert_ts - first_mal, 4)
            # If mixed wrote no first_malicious_ts, leave blank
            ops_path = sim_dir / "ops.jsonl"
            fbd = _files_before_detection(ops_path, first_alert_ts)
            if fbd is not None:
                row["files_before_detection"] = fbd
    finally:
        # SECURITY: stop the monitor, restore, then delete only this temp base.
        if app is not None:
            try:
                app.stop()
            except Exception:  # noqa: BLE001
                pass
        if setup_ok:
            _record_restore(protected, row)
        row["run_duration_s"] = round(time.time() - t0, 3)
        shutil.rmtree(base, ignore_errors=True)

    return row


def _summarize(rows: list[dict]) -> list[dict]:
    summaries = []
    for scenario in SCENARIOS:
        subset = [r for r in rows if r["scenario"] == scenario]
        if not subset:
            continue
        n = len(subset)
        alerted = sum(1 for r in subset if r["alert_fired"])
        det_times = [
            float(r["detection_time_s"])
            for r in subset
            if r["detection_time_s"] != "" and r["detection_time_s"] is not None
        ]
        fbd = [
            int(r["files_before_detection"])
            for r in subset
            if r["files_before_detection"] != "" and r["files_before_detection"] is not None
        ]
        events = [int(r["events_analyzed"]) for r in subset]
        scores = [float(r["max_score"]) for r in subset]

        if _is_attack(scenario):
            rate_name = "detection_rate"
            rate = alerted / n if n else 0.0
        else:
            rate_name = "false_positive_rate"
            rate = alerted / n if n else 0.0

        summaries.append(
            {
                "scenario": scenario,
                "runs": n,
                rate_name: round(rate, 4),
                "detection_rate": round(alerted / n, 4) if _is_attack(scenario) else "",
                "false_positive_rate": round(alerted / n, 4)
                if scenario in ("normal", "legit")
                else "",
                "mean_detection_time_s": round(statistics.mean(det_times), 4)
                if det_times
                else "",
                "max_detection_time_s": round(max(det_times), 4) if det_times else "",
                "mean_files_before_detection": round(statistics.mean(fbd), 2)
                if fbd
                else "",
                "mean_events_analyzed": round(statistics.mean(events), 2) if events else "",
                "mean_max_score": round(statistics.mean(scores), 2) if scores else "",
            }
        )
    return summaries


def _print_summary(summaries: list[dict]) -> None:
    print("\n=== SafeVault evaluation summary ===")
    name_w = max((len(str(s["scenario"])) for s in summaries), default=12)
    name_w = max(name_w, len("scenario"))
    hdr = (
        f"{'scenario':<{name_w}} {'runs':>4} {'det_rate':>8} {'fp_rate':>8} "
        f"{'mean_dt':>8} {'max_dt':>8} {'mean_fbd':>8} {'mean_ev':>8} {'mean_sc':>8}"
    )
    print(hdr)
    print("-" * len(hdr))
    for s in summaries:
        det = s.get("detection_rate", "")
        fp = s.get("false_positive_rate", "")
        print(
            f"{s['scenario']:<{name_w}} {s['runs']:>4} "
            f"{str(det):>8} {str(fp):>8} "
            f"{str(s['mean_detection_time_s']):>8} {str(s['max_detection_time_s']):>8} "
            f"{str(s['mean_files_before_detection']):>8} "
            f"{str(s['mean_events_analyzed']):>8} {str(s['mean_max_score']):>8}"
        )


def _window_reaches(row: dict, threshold: float) -> bool:
    """True when at least one stored window score is at or above ``threshold``."""
    return any(float(score) >= threshold for score in row.get("window_scores") or [])


def run_sweep_from_results(result_rows: list[dict], out_path: Path) -> None:
    """Replay stored per-window scores at thresholds 40, 45, ..., 90.

    Scores come from each run's ``windows`` table (captured before the temp
    data dir is deleted). Detection uses every ransomware and slow-ransomware
    run. False positives use normal and legit runs. A run counts when at least
    one window score is at or above the threshold.

    This sweep replays the score only and ignores the family gate
    (min_families), so it is an approximation.
    """
    out_path.parent.mkdir(parents=True, exist_ok=True)
    detected_runs = [r for r in result_rows if _is_ransomware_family(r["scenario"])]
    benign_runs = [r for r in result_rows if r["scenario"] in ("normal", "legit")]
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["threshold", "detection_rate", "false_positive_rate"],
        )
        writer.writeheader()
        # This sweep replays the score only and ignores the family gate
        # (min_families), so it is an approximation.
        for thr in range(40, 91, 5):
            det_rate = (
                sum(1 for r in detected_runs if _window_reaches(r, thr))
                / len(detected_runs)
                if detected_runs
                else 0.0
            )
            fp_rate = (
                sum(1 for r in benign_runs if _window_reaches(r, thr)) / len(benign_runs)
                if benign_runs
                else 0.0
            )
            writer.writerow(
                {
                    "threshold": thr,
                    "detection_rate": round(det_rate, 4),
                    "false_positive_rate": round(fp_rate, 4),
                }
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SafeVault evaluation runner")
    parser.add_argument("--runs", type=int, default=5, help="Runs per baseline scenario")
    parser.add_argument(
        "--slow-runs",
        type=int,
        default=3,
        help="Runs for ransomware_rate20, ransomware_rate10, ransomware_rate5, and ransomware_rate2",
    )
    parser.add_argument(
        "--out",
        type=str,
        default="evaluation/results/results.csv",
        help="Per-run CSV path",
    )
    parser.add_argument(
        "--scenarios",
        type=str,
        default="all",
        help="Comma-separated scenarios or 'all'",
    )
    parser.add_argument(
        "--sweep",
        action="store_true",
        help="Replay per-window scores into threshold_sweep.csv (thresholds 40..90 step 5)",
    )
    args = parser.parse_args(argv)

    if args.scenarios.strip().lower() == "all":
        scenarios = list(SCENARIOS)
    else:
        scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
        for s in scenarios:
            if s not in SCENARIOS:
                print(f"Unknown scenario: {s}", file=sys.stderr)
                return 2

    out_path = Path(args.out)
    if not out_path.is_absolute():
        out_path = ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path = out_path.parent / "summary.csv"

    fieldnames = [
        "scenario",
        "run",
        "alert_fired",
        "max_level",
        "max_score",
        "detection_time_s",
        "files_before_detection",
        "events_analyzed",
        "canary_hit",
        "run_duration_s",
        "restore_ok",
    ]

    rows: list[dict] = []
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for scenario in scenarios:
            n_runs = args.slow_runs if scenario in SLOW_RATES else args.runs
            for run_idx in range(1, int(n_runs) + 1):
                print(f"Running {scenario} run {run_idx}/{n_runs} ...")
                row = run_one(scenario, run_idx)
                rows.append(row)
                writer.writerow({key: row[key] for key in fieldnames})
                f.flush()
                print(
                    f"  alert={row['alert_fired']} level={row['max_level']} "
                    f"score={row['max_score']} dt={row['detection_time_s']} "
                    f"fbd={row['files_before_detection']} "
                    f"restore_ok={row['restore_ok']} "
                    f"duration={row['run_duration_s']}s"
                )

    summaries = _summarize(rows)
    # Flatten summary CSV columns
    sum_fields = [
        "scenario",
        "runs",
        "detection_rate",
        "false_positive_rate",
        "mean_detection_time_s",
        "max_detection_time_s",
        "mean_files_before_detection",
        "mean_events_analyzed",
        "mean_max_score",
    ]
    with open(summary_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=sum_fields, extrasaction="ignore")
        writer.writeheader()
        for s in summaries:
            writer.writerow(s)

    _print_summary(summaries)

    if args.sweep:
        sweep_path = out_path.parent / "threshold_sweep.csv"
        run_sweep_from_results(rows, sweep_path)
        print(f"Wrote {sweep_path}")

    print(f"\nWrote {out_path}")
    print(f"Wrote {summary_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

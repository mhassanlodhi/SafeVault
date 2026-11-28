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
SCENARIOS = ("normal", "ransomware", "mixed", "legit")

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


def run_one(scenario: str, run_idx: int, n_files: int = 180) -> dict:
    """Execute one scenario run inside a fresh temporary base folder."""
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
    }
    app: SafeVaultApp | None = None
    try:
        setup = _run_sim(["setup", "--dir", str(protected), "--files", str(n_files)])
        if setup.returncode != 0:
            raise RuntimeError(f"setup failed: {setup.stderr}")

        app = SafeVaultApp(protected, data_dir=data)
        app.start()
        if not _poll(lambda: app is not None and app.status().get("active"), 10):
            raise RuntimeError("SafeVaultApp did not become active")

        run = _run_sim(
            ["run", "--dir", str(protected), "--mode", scenario, "--rate", "40"],
            timeout=300,
        )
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
        for _, level, score, _canary in alerts:
            if score is not None and float(score) > max_score:
                max_score = float(score)
            if _level_rank(str(level)) > _level_rank(max_level):
                max_level = str(level)
        for _, score, level, _fj in windows:
            if score is not None and float(score) > max_score:
                max_score = float(score)
            if _level_rank(str(level)) > _level_rank(max_level):
                max_level = str(level)

        row["max_score"] = round(max_score, 2)
        row["max_level"] = max_level
        row["alert_fired"] = len(alerts) > 0
        row["canary_hit"] = any(bool(c) for _, _, _, c in alerts)

        if scenario in ("ransomware", "mixed") and alerts:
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

        restore = _run_sim(["restore", "--dir", str(protected)])
        # Exit 0 only with 0 failures; stdout like "N files restored, N verified, 0 failures"
        row["restore_ok"] = restore.returncode == 0
        if restore.returncode == 0:
            # Prefer explicit verified count when present
            out = restore.stdout or ""
            if "verified" in out and "failures" in out:
                # e.g. "180 files restored, 180 verified, 0 failures"
                row["restore_ok"] = "0 failures" in out
    finally:
        if app is not None:
            try:
                app.stop()
            except Exception:  # noqa: BLE001
                pass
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

        if scenario in ("ransomware", "mixed"):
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
                "detection_rate": round(alerted / n, 4)
                if scenario in ("ransomware", "mixed")
                else "",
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
    hdr = (
        f"{'scenario':<12} {'runs':>4} {'det_rate':>8} {'fp_rate':>8} "
        f"{'mean_dt':>8} {'max_dt':>8} {'mean_fbd':>8} {'mean_ev':>8} {'mean_sc':>8}"
    )
    print(hdr)
    print("-" * len(hdr))
    for s in summaries:
        det = s.get("detection_rate", "")
        fp = s.get("false_positive_rate", "")
        print(
            f"{s['scenario']:<12} {s['runs']:>4} "
            f"{str(det):>8} {str(fp):>8} "
            f"{str(s['mean_detection_time_s']):>8} {str(s['max_detection_time_s']):>8} "
            f"{str(s['mean_files_before_detection']):>8} "
            f"{str(s['mean_events_analyzed']):>8} {str(s['mean_max_score']):>8}"
        )


def run_sweep_from_results(result_rows: list[dict], out_path: Path) -> None:
    """Optional --sweep: detection vs FP rate across thresholds using max_score."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["threshold", "detection_rate", "false_positive_rate"],
        )
        writer.writeheader()
        for thr in range(40, 91, 5):
            det_sc = [r for r in result_rows if r["scenario"] in ("ransomware", "mixed")]
            fp_sc = [r for r in result_rows if r["scenario"] in ("normal", "legit")]
            det_rate = (
                sum(1 for r in det_sc if float(r["max_score"]) >= thr) / len(det_sc)
                if det_sc
                else 0.0
            )
            fp_rate = (
                sum(1 for r in fp_sc if float(r["max_score"]) >= thr) / len(fp_sc)
                if fp_sc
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
    parser.add_argument("--runs", type=int, default=5, help="Runs per scenario")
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
        help="Write threshold_sweep.csv from max_score values",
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
            for run_idx in range(1, int(args.runs) + 1):
                print(f"Running {scenario} run {run_idx}/{args.runs} ...")
                row = run_one(scenario, run_idx)
                rows.append(row)
                writer.writerow(row)
                f.flush()
                print(
                    f"  alert={row['alert_fired']} level={row['max_level']} "
                    f"score={row['max_score']} restore_ok={row['restore_ok']} "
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

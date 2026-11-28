"""SafeVault command-line runner.

Usage:
    python -m safevault.cli --dir P [--data-dir D] [--config C]

Console I/O stays on this main thread. The engine thread only enqueues log
records; a QueueListener writes them to the console and to D/safevault.log.
A paused console (PowerShell text selection blocks the writer) therefore
cannot stall detection.
"""

from __future__ import annotations

import argparse
import logging
import logging.handlers
import queue
import sys
import time
from pathlib import Path

from safevault.alerts import Alert
from safevault.app import SafeVaultApp
from safevault.pathsafety import validate_data_dir, validate_protected_dir


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="safevault.cli",
        description="SafeVault headless ransomware-behavior monitor",
    )
    p.add_argument("--dir", required=True, help="Protected directory (P)")
    p.add_argument("--data-dir", default=None, help="SafeVault data directory (D)")
    p.add_argument("--config", default=None, help="Path to config JSON")
    p.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging level for diagnostics",
    )
    return p


def _start_queue_logging(
    level_name: str, data_dir: Path
) -> tuple[logging.handlers.QueueListener, logging.Handler]:
    """Send every log record through a queue so workers never block on the console.

    The log queue is unbounded on purpose. A bounded queue would eventually
    call handleError and write to stderr from the engine thread, which is
    the failure mode this exists to prevent. The raw event queue and the UI
    queue stay bounded elsewhere.

    SECURITY (availability): the listener thread, not the engine, is what
    blocks when the console is paused. The file handler runs first so the
    record reaches D/safevault.log before a blocked console write.
    """
    log_queue: queue.Queue = queue.Queue()
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    root.setLevel(getattr(logging, level_name))
    root.addHandler(logging.handlers.QueueHandler(log_queue))

    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setFormatter(formatter)

    log_path = data_dir / "safevault.log"
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)

    listener = logging.handlers.QueueListener(
        log_queue,
        file_handler,
        console_handler,
        respect_handler_level=True,
    )
    listener.start()
    return listener, file_handler


def _print_alert(data: dict) -> None:
    alert = Alert(
        ts=data["ts"],
        level=data["level"],
        score=data["score"],
        files_affected=data["files_affected"],
        events_affected=data["events_affected"],
        window_start=data["window_start"],
        window_end=data["window_end"],
        reasons=list(data.get("reasons") or []),
        canary_hit=bool(data.get("canary_hit")),
    )
    print()
    print(alert.to_text())
    print()


def _run_status_loop(app: SafeVaultApp) -> None:
    """Print alerts and status lines. This is the only thread that touches the console."""
    while True:
        while True:
            try:
                msg = app.ui_queue.get_nowait()
            except queue.Empty:
                break
            if msg.get("type") == "alert":
                _print_alert(msg["data"])

        st = app.status()
        print(
            f"[{time.strftime('%H:%M:%S')}] "
            f"level={st['level']:<8} score={st['score']:5.1f} "
            f"events={st['events_total']} "
            f"dropped={st['dropped_events']} "
            f"lag={st['engine_lag_seconds']:4.1f}s",
            flush=True,
        )
        time.sleep(1.0)


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    try:
        protected = validate_protected_dir(args.dir)
        data_dir = validate_data_dir(args.data_dir, protected)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    listener, file_handler = _start_queue_logging(args.log_level, data_dir)
    app: SafeVaultApp | None = None
    started = False
    exit_code = 0
    try:
        app = SafeVaultApp(
            protected_dir=protected,
            data_dir=data_dir,
            config_path=args.config,
        )
        try:
            app.start()
            started = True
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            exit_code = 2
            return exit_code

        print(f"SafeVault monitoring: {app.protected_dir}")
        print(f"Data directory:       {app.data_dir}")
        print(f"Log file:             {data_dir / 'safevault.log'}")
        print("Press Ctrl+C to stop.\n")

        try:
            _run_status_loop(app)
        except KeyboardInterrupt:
            print("\nStopping…")
    finally:
        if app is not None and started:
            app.stop()
            print(f"Final audit chain hash: {app.last_chain_hash}")
        # Drain log records, then release the file. Stop joins the listener.
        listener.stop()
        file_handler.close()

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

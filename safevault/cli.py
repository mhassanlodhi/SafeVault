"""SafeVault command-line runner.

Usage:
    python -m safevault.cli --dir P [--data-dir D] [--config C]
"""

from __future__ import annotations

import argparse
import logging
import queue
import sys
import time

from safevault.alerts import Alert
from safevault.app import SafeVaultApp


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


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    app = SafeVaultApp(
        protected_dir=args.dir,
        data_dir=args.data_dir,
        config_path=args.config,
    )

    try:
        app.start()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"SafeVault monitoring: {app.protected_dir}")
    print(f"Data directory:       {app.data_dir}")
    print("Press Ctrl+C to stop.\n")

    try:
        while True:
            # Drain UI queue for alerts / status
            while True:
                try:
                    msg = app.ui_queue.get_nowait()
                except queue.Empty:
                    break
                if msg.get("type") == "alert":
                    data = msg["data"]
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

            st = app.status()
            print(
                f"[{time.strftime('%H:%M:%S')}] "
                f"level={st['level']:<8} score={st['score']:5.1f} "
                f"events={st['events_total']}",
                flush=True,
            )
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("\nStopping…")
    finally:
        app.stop()
        print(f"Final audit chain hash: {app.last_chain_hash}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

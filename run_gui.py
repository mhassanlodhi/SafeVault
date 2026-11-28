"""Launch the SafeVault dashboard.

Usage:
    python run_gui.py [--dir P] [--data-dir D]

``--dir`` only prefills the protected-folder box. Monitoring starts when
the operator presses Start. ``--data-dir`` is passed through to
SafeVaultApp, which checks that the data directory stays outside the
protected folder.

The window validates the folder again on Start. Closing the window stops
the monitor.
"""

from __future__ import annotations

import argparse
import logging
import sys

from ui.dashboard import Dashboard

logger = logging.getLogger("run_gui")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_gui.py",
        description="SafeVault dashboard (ransomware-behavior monitor)",
    )
    parser.add_argument(
        "--dir",
        default=None,
        help="Protected directory to prefill (monitoring does not start yet)",
    )
    parser.add_argument(
        "--data-dir",
        default=None,
        help="SafeVault data directory (default: %%LOCALAPPDATA%%\\SafeVault)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        dash = Dashboard(initial_dir=args.dir, data_dir=args.data_dir)
    except Exception:
        logger.exception("Failed to create the dashboard")
        return 1
    try:
        dash.mainloop()
    except KeyboardInterrupt:
        logger.info("Dashboard interrupted")
        try:
            dash._on_close()
        except Exception:
            logger.exception("Close after interrupt failed")
    except Exception:
        logger.exception("Dashboard exited with an error")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

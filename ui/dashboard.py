"""Tkinter dashboard for the SafeVault monitor.

The engine thread never touches widgets. It only pushes dicts onto
``SafeVaultApp.ui_queue``. This window polls that queue on the Tk thread.

SECURITY:
- Problem solved: the user sees WHY an alert fired (level, score, reasons,
  the time window, and how many files were affected), not only that
  something happened.
- Assumption: someone is watching the dashboard while monitoring is on.
- Limitation: a purely visual alert can be missed if nobody is looking
  (future work: sound or a toast notification).
- The protected folder is validated with ``pathsafety`` before use.
- File names and reasons are never used as format strings. Long paths are
  truncated before they are placed in a table.
- This UI cannot change detection thresholds or disable canaries. Those
  stay in the config the engine loaded; there is no control here for them.
"""

from __future__ import annotations

import logging
import queue
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from safevault.app import SafeVaultApp
from safevault.pathsafety import validate_protected_dir

logger = logging.getLogger(__name__)

# How often the Tk thread drains the engine queue, and how much it may
# do in one turn so a burst of file events cannot freeze the window.
_POLL_MS = 200
_MAX_PER_POLL = 200
# Above this backlog the oldest event rows are not painted. Counters still
# update, because they come from every event message and from status.
_STORM_BACKLOG = 500
_MAX_ACTIVITY_ROWS = 200
_MAX_ALERT_ROWS = 100

_NAME_LIMIT = 64
_CELL_LIMIT = 160

# Display-only. Matches the default entropy.high_threshold of 7.0.
# SECURITY: highlighting a row does not change the detector's threshold.
_HIGH_ENTROPY_DISPLAY = 7.0

_FLASH_TICKS = 12  # 12 * 250 ms = 3 s
_FLASH_MS = 250

_LEVEL_TITLE = {
    "LOW": "Low",
    "MEDIUM": "Medium",
    "HIGH": "High",
    "CRITICAL": "Critical",
}
_LEVEL_FG = {
    "LOW": "#1b7f3a",
    "MEDIUM": "#b8860b",
    "HIGH": "#d35400",
    "CRITICAL": "#c0392b",
}
_LEVEL_BG = {
    "LOW": "#e7f6ee",
    "MEDIUM": "#fff6dc",
    "HIGH": "#fff1e6",
    "CRITICAL": "#fdecea",
}
_IDLE_BG = "#f3f4f6"
_IDLE_FG = "#888888"
_FLASH_BG = "#c0392b"
_FLASH_FG = "#ffffff"


def _one_line(value: object, limit: int) -> str:
    """Flatten and truncate *value* for a table cell.

    The result is plain text. Callers must not use it as a format string.
    """
    text = " ".join(str(value).split())
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return text[: limit - 3] + "..."


def _level_key(value: object) -> str:
    text = str(value or "").strip().upper()
    if text in _LEVEL_TITLE:
        return text
    return "LOW"


def _round_score(value: object) -> int:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0
    if number < 0:
        number = 0.0
    if number > 100:
        number = 100.0
    return int(round(number))


def _fmt_score(value: object) -> str:
    """Risk-panel score, e.g. ``86/100``."""
    return "%d/100" % _round_score(value)


def _fmt_score_precise(value: object) -> str:
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "0.0/100"
    if number < 0:
        number = 0.0
    if number > 100:
        number = 100.0
    return "%.1f/100" % number


def _as_int(value: object) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _fmt_clock(ts: object) -> str:
    """Local ``HH:MM:SS`` from an epoch float. Empty string if unusable."""
    try:
        stamp = float(ts)  # type: ignore[arg-type]
        return time.strftime("%H:%M:%S", time.localtime(stamp))
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _fmt_clock_ms(ts: object) -> str:
    """Local time with milliseconds, for the alert window line."""
    try:
        stamp = float(ts)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return ""
    try:
        base = time.strftime("%H:%M:%S", time.localtime(stamp))
    except (OverflowError, OSError, ValueError):
        return ""
    millis = int(round((stamp - int(stamp)) * 1000))
    if millis >= 1000:
        millis = 999
    if millis < 0:
        millis = 0
    return "%s.%03d" % (base, millis)


def _event_name_and_ext(data: dict) -> tuple[str, str]:
    """File name and extension for one activity row.

    Prefer fields the engine sent. Fall back to the path suffix. The name
    is truncated so a very long path cannot blow out the table.
    """
    raw = data.get("new_path") or data.get("path") or ""
    raw_text = str(raw)
    name = Path(raw_text).name if raw_text else ""
    ext = data.get("new_ext")
    if not ext:
        ext = data.get("ext")
    if not ext and name:
        ext = Path(name).suffix
    ext_text = _one_line(ext or "", 16).lower()
    return _one_line(name, _NAME_LIMIT), ext_text


def _entropy_text(data: dict) -> str:
    """Entropy cell. ``-`` when the queue payload has no entropy.

    The public event message is whatever the engine enqueued. This window
    does not open the file itself: reading hundreds of files on the Tk
    thread would freeze the UI, which is the failure mode the poll budget
    is there to avoid.
    """
    value = data.get("entropy")
    if value is None or value == "":
        return "-"
    try:
        return "%.1f" % float(value)
    except (TypeError, ValueError):
        return "-"


def _is_high_entropy(data: dict) -> bool:
    value = data.get("entropy")
    if value is None or value == "":
        return False
    try:
        return float(value) >= _HIGH_ENTROPY_DISPLAY
    except (TypeError, ValueError):
        return False


def _reason_lines(data: dict, limit: int | None = None) -> list[str]:
    reasons = data.get("reasons") or []
    items: list[str] = []
    if isinstance(reasons, str):
        items = [reasons]
    elif isinstance(reasons, (list, tuple)):
        items = [str(item) for item in reasons]
    else:
        items = [str(reasons)]
    if limit is not None:
        items = items[:limit]
    return items


def _banner_text(data: dict) -> str:
    """Non-modal banner. The format string is a literal, never user text."""
    level = str(data.get("level") or "UNKNOWN").strip().upper()
    if level not in _LEVEL_TITLE:
        level = _one_line(level, 16) or "UNKNOWN"
    score = _round_score(data.get("score"))
    files = _as_int(data.get("files_affected"))
    head = "THREAT DETECTED: %s, score %d, %d files affected" % (level, score, files)
    top = [_one_line(item, _CELL_LIMIT) for item in _reason_lines(data, limit=3)]
    top = [item for item in top if item]
    if not top:
        return head
    return head + "\n" + " | ".join(top)


def _alert_detail_text(data: dict) -> str:
    """Full reasons, window, and affected counts for the read-only pane."""
    lines = [
        "Level: " + _LEVEL_TITLE.get(_level_key(data.get("level")), _one_line(data.get("level"), 16)),
        "Score: " + _fmt_score_precise(data.get("score")),
        "Files affected: %d" % _as_int(data.get("files_affected")),
        "Events affected: %d" % _as_int(data.get("events_affected")),
        "Window: %s  ..  %s" % (
            _fmt_clock_ms(data.get("window_start")),
            _fmt_clock_ms(data.get("window_end")),
        ),
        "Canary hit: " + ("yes" if data.get("canary_hit") else "no"),
        "",
        "Reasons:",
    ]
    reasons = _reason_lines(data)
    if reasons:
        for reason in reasons:
            # Concatenate. ``reason`` must not become the format string.
            lines.append("  - " + _one_line(reason, 500))
    else:
        lines.append("  - (none)")
    return "\n".join(lines)


def _alert_copy_text(data: dict) -> str:
    """Plain-text snapshot of the latest alert for the clipboard."""
    lines = [
        "SafeVault alert",
        "Level: " + str(data.get("level") or ""),
        "Score: " + _fmt_score_precise(data.get("score")),
        "Files affected: %d" % _as_int(data.get("files_affected")),
        "Events affected: %d" % _as_int(data.get("events_affected")),
        "Window start: " + _fmt_clock_ms(data.get("window_start")),
        "Window end: " + _fmt_clock_ms(data.get("window_end")),
        "Canary hit: " + ("yes" if data.get("canary_hit") else "no"),
        "Reasons:",
    ]
    reasons = _reason_lines(data)
    if reasons:
        for reason in reasons:
            lines.append("- " + _one_line(reason, 500))
    else:
        lines.append("- (none)")
    return "\n".join(lines)


class Dashboard(tk.Tk):
    """SafeVault monitoring window.

    Construct one, optionally prefill the folder, then call ``mainloop``.
    ``data_dir`` is forwarded to :class:`SafeVaultApp` and is not editable
    from the window (the engine validates it).
    """

    def __init__(
        self,
        initial_dir: str | None = None,
        data_dir: str | None = None,
    ) -> None:
        super().__init__()
        self.title("SafeVault")
        self.geometry("1020x760")
        self.minsize(840, 620)

        self._data_dir = data_dir
        self._app: SafeVaultApp | None = None
        self._running = False
        self._closing = False
        self._poll_after: str | None = None
        self._flash_job: str | None = None
        self._flash_ticks = 0
        self._topmost_job: str | None = None
        self._copy_job: str | None = None

        self._level = "LOW"
        self._events_seen = 0
        self._last_alert: dict | None = None
        self._alert_by_iid: dict[str, dict] = {}

        self._dir_var = tk.StringVar(value=initial_dir or "")

        self._configure_styles()
        self._build()
        self._set_stopped_view()
        self._paint_idle()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Configure>", self._on_resize, add="+")
        # THREADING: poll on the Tk thread. The engine only writes the queue.
        self._poll_after = self.after(_POLL_MS, self._poll)

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        # clam honors Treeview tag colors. The native Windows theme often
        # paints over them, which would hide canary and high-entropy rows.
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=22, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("TButton", font=("Segoe UI", 9), padding=4)
        style.configure("TLabel", font=("Segoe UI", 10))
        style.configure(
            "Risk.Horizontal.TProgressbar",
            troughcolor="#d9d9d9",
            background=_LEVEL_FG["LOW"],
            thickness=16,
        )
        self._style = style

    def _build(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(4, weight=2)
        self.rowconfigure(6, weight=2)

        self._build_top()
        self._build_banner()
        self._build_risk()
        self._build_activity()
        self._build_alerts()
        self._build_buttons()

    def _build_top(self) -> None:
        # tk.Frame so the status color sits on the same background as the bar.
        top = tk.Frame(self, padx=10, pady=10)
        top.grid(row=0, column=0, sticky="ew")
        top.columnconfigure(1, weight=1)
        self._top = top

        ttk.Label(top, text="Protected folder").grid(row=0, column=0, padx=(0, 8))
        self._dir_entry = ttk.Entry(top, textvariable=self._dir_var)
        self._dir_entry.grid(row=0, column=1, sticky="ew")
        self._dir_entry.bind("<Return>", lambda _e: self._on_start())

        self._browse_btn = ttk.Button(top, text="Browse", command=self._on_browse)
        self._browse_btn.grid(row=0, column=2, padx=(8, 0))

        self._start_btn = ttk.Button(top, text="Start", command=self._on_start)
        self._start_btn.grid(row=0, column=3, padx=(12, 4))

        self._stop_btn = ttk.Button(top, text="Stop", command=self._on_stop)
        self._stop_btn.grid(row=0, column=4)

        # tk.Label so the active/stopped color is reliable on Windows.
        self._status_lbl = tk.Label(
            top,
            text="○ STOPPED",
            font=("Segoe UI", 11, "bold"),
            fg="#666666",
            bg=top.cget("bg"),
        )
        self._status_lbl.grid(row=0, column=5, padx=(14, 0))

    def _build_banner(self) -> None:
        # A label in the layout, not a grabbed dialog. Alerts must stay
        # non-modal so the operator can keep reading the tables.
        self._banner = tk.Label(
            self,
            text="",
            bg="#7b1113",
            fg="#ffffff",
            font=("Segoe UI", 11, "bold"),
            justify="left",
            anchor="w",
            padx=12,
            pady=8,
            wraplength=900,
        )
        self._banner.grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 8))
        self._banner.grid_remove()

    def _build_risk(self) -> None:
        self._risk = tk.Frame(self, padx=14, pady=10, highlightthickness=1, highlightbackground="#cccccc")
        self._risk.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 8))
        self._risk.columnconfigure(0, weight=1)

        self._risk_caption = tk.Label(self._risk, text="Risk", font=("Segoe UI", 9), anchor="w")
        self._risk_caption.grid(row=0, column=0, sticky="w")

        self._score_lbl = tk.Label(self._risk, text="0/100", font=("Segoe UI", 20, "bold"), anchor="e")
        self._score_lbl.grid(row=0, column=1, rowspan=2, sticky="e", padx=(12, 0))

        self._level_lbl = tk.Label(self._risk, text="Low", font=("Segoe UI", 32, "bold"), anchor="w")
        self._level_lbl.grid(row=1, column=0, sticky="w")

        self._bar = ttk.Progressbar(
            self._risk,
            style="Risk.Horizontal.TProgressbar",
            orient="horizontal",
            mode="determinate",
            maximum=100,
        )
        self._bar.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 6))

        self._counts = tk.Frame(self._risk)
        self._counts.grid(row=3, column=0, columnspan=2, sticky="ew")
        self._events_lbl = tk.Label(self._counts, text="Events monitored: 0", font=("Segoe UI", 10), anchor="w")
        self._events_lbl.pack(side="left")
        self._dropped_lbl = tk.Label(
            self._counts, text="Dropped events: 0", font=("Segoe UI", 10), anchor="w"
        )
        self._dropped_lbl.pack(side="left", padx=(24, 0))

    def _build_activity(self) -> None:
        ttk.Label(self, text="Recent activity").grid(row=3, column=0, sticky="w", padx=12, pady=(2, 2))

        wrap = ttk.Frame(self, padding=(10, 0, 10, 4))
        wrap.grid(row=4, column=0, sticky="nsew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)

        columns = ("time", "type", "file", "ext", "entropy")
        self._activity = ttk.Treeview(wrap, columns=columns, show="headings", selectmode="browse")
        self._activity.heading("time", text="Time")
        self._activity.heading("type", text="Type")
        self._activity.heading("file", text="File name")
        self._activity.heading("ext", text="Ext")
        self._activity.heading("entropy", text="Entropy")
        self._activity.column("time", width=90, stretch=False, anchor="w")
        self._activity.column("type", width=90, stretch=False, anchor="w")
        self._activity.column("file", width=320, stretch=True, anchor="w")
        self._activity.column("ext", width=70, stretch=False, anchor="w")
        self._activity.column("entropy", width=80, stretch=False, anchor="e")
        self._activity.tag_configure("canary", background="#ffe08a")
        self._activity.tag_configure("highent", background="#ffd7b5")
        self._activity.tag_configure("canary-hot", background="#ffb347")

        scroll = ttk.Scrollbar(wrap, orient="vertical", command=self._activity.yview)
        self._activity.configure(yscrollcommand=scroll.set)
        self._activity.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")

    def _build_alerts(self) -> None:
        ttk.Label(self, text="Recent alerts").grid(row=5, column=0, sticky="w", padx=12, pady=(2, 2))

        wrap = ttk.Frame(self, padding=(10, 0, 10, 4))
        wrap.grid(row=6, column=0, sticky="nsew")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=3)
        wrap.columnconfigure(1, weight=2)

        columns = ("time", "level", "score", "files")
        self._alerts = ttk.Treeview(wrap, columns=columns, show="headings", selectmode="browse")
        self._alerts.heading("time", text="Time")
        self._alerts.heading("level", text="Level")
        self._alerts.heading("score", text="Score")
        self._alerts.heading("files", text="Files")
        self._alerts.column("time", width=90, stretch=False, anchor="w")
        self._alerts.column("level", width=100, stretch=False, anchor="w")
        self._alerts.column("score", width=70, stretch=False, anchor="e")
        self._alerts.column("files", width=70, stretch=False, anchor="e")
        for key, color in _LEVEL_FG.items():
            self._alerts.tag_configure(key, foreground=color)
        self._alerts.bind("<<TreeviewSelect>>", self._on_alert_select)

        scroll = ttk.Scrollbar(wrap, orient="vertical", command=self._alerts.yview)
        self._alerts.configure(yscrollcommand=scroll.set)
        self._alerts.grid(row=0, column=0, sticky="nsew")
        scroll.grid(row=0, column=1, sticky="ns")

        detail_wrap = ttk.Frame(wrap)
        detail_wrap.grid(row=0, column=2, sticky="nsew", padx=(8, 0))
        detail_wrap.rowconfigure(1, weight=1)
        detail_wrap.columnconfigure(0, weight=1)
        ttk.Label(detail_wrap, text="Why this alert fired").grid(row=0, column=0, sticky="w")

        self._detail = tk.Text(
            detail_wrap,
            height=8,
            wrap="word",
            font=("Consolas", 10),
            relief="flat",
            padx=8,
            pady=6,
            highlightthickness=1,
            highlightbackground="#cccccc",
        )
        self._detail.grid(row=1, column=0, sticky="nsew")
        detail_scroll = ttk.Scrollbar(detail_wrap, orient="vertical", command=self._detail.yview)
        self._detail.configure(yscrollcommand=detail_scroll.set)
        detail_scroll.grid(row=1, column=1, sticky="ns")
        self._set_detail_text("Select an alert to see why it fired.")

    def _build_buttons(self) -> None:
        bar = ttk.Frame(self, padding=(10, 4, 10, 10))
        bar.grid(row=7, column=0, sticky="ew")
        self._verify_btn = ttk.Button(bar, text="Verify audit log", command=self._on_verify)
        self._verify_btn.pack(side="left")
        self._copy_btn = ttk.Button(bar, text="Copy last alert", command=self._on_copy)
        self._copy_btn.pack(side="left", padx=(8, 0))

    def _on_resize(self, event: tk.Event) -> None:
        if event.widget is not self:
            return
        # Keep the banner inside the window. Width is ours, not user text.
        self._banner.configure(wraplength=max(240, int(event.width) - 48))

    # ------------------------------------------------------------------
    # Start / stop
    # ------------------------------------------------------------------

    def _on_browse(self) -> None:
        if self._running:
            return
        current = self._dir_var.get().strip()
        initial = current if current and Path(current).is_dir() else None
        chosen = filedialog.askdirectory(
            title="Select protected folder",
            initialdir=initial,
            parent=self,
        )
        if chosen:
            # Store the path as data. Do not interpolate it into a format string.
            self._dir_var.set(chosen)

    def _on_start(self) -> None:
        """Validate P, then start the engine. Errors stay in a dialog."""
        if self._running or self._closing:
            return

        self._start_btn.configure(state="disabled")
        self._status_lbl.configure(text="Starting...", fg="#666666")
        self.update_idletasks()

        raw = self._dir_var.get().strip()
        try:
            # SECURITY: reject drive roots, system dirs, missing paths, and
            # symlinks/junctions before the monitor is created.
            protected = validate_protected_dir(raw)
        except ValueError as exc:
            logger.warning("Rejected protected directory: %s", exc)
            messagebox.showerror("Invalid folder", str(exc), parent=self)
            self._set_stopped_view()
            return

        # Show the path we actually accepted (resolved, no symlink).
        self._dir_var.set(str(protected))

        if self._app is not None:
            if not self._stop_engine(show_errors=True):
                return
            self._app = None

        # No config_path: the UI cannot retune thresholds or turn canaries off.
        app = SafeVaultApp(protected_dir=protected, data_dir=self._data_dir)
        try:
            app.start()
        except Exception as exc:
            logger.exception("SafeVault start failed")
            try:
                app.stop()
            except Exception:
                logger.exception("Cleanup after a failed start also failed")
            messagebox.showerror(
                "Start failed",
                "Could not start monitoring:\n%s" % (str(exc),),
                parent=self,
            )
            self._set_stopped_view()
            return

        self._app = app
        self._reset_session_views()
        self._set_running_view()
        logger.info("Dashboard monitoring %s", protected)

    def _on_stop(self) -> None:
        self._stop_engine(show_errors=True)

    def _on_close(self) -> None:
        """Stop the monitor, then destroy the window."""
        if self._closing:
            return
        self._closing = True
        self._cancel_poll()
        self._cancel_flash()
        try:
            self._stop_engine(show_errors=True)
        except Exception:
            logger.exception("Error while closing the dashboard")
        try:
            self.destroy()
        except tk.TclError:
            logger.debug("Window already destroyed", exc_info=True)

    def _stop_engine(self, *, show_errors: bool) -> bool:
        """Call ``app.stop()``. Return True when the monitor is not active.

        A failure is logged and shown. The window itself keeps running.
        """
        app = self._app
        if app is None:
            self._set_stopped_view()
            return True
        try:
            app.stop()
        except Exception as exc:
            logger.exception("SafeVault stop failed")
            if show_errors:
                try:
                    messagebox.showerror(
                        "Stop failed",
                        "Could not stop monitoring cleanly:\n%s" % (str(exc),),
                        parent=self,
                    )
                except tk.TclError:
                    logger.debug("Could not show the stop-failure dialog", exc_info=True)
            active = True
            try:
                active = bool(app.status().get("active"))
            except Exception:
                logger.exception("Could not read status after stop failed")
            if active:
                return False
        self._set_stopped_view()
        return True

    def _set_running_view(self) -> None:
        self._running = True
        self._cancel_flash()
        self._status_lbl.configure(text="● ACTIVE", fg="#1b7f3a")
        self._start_btn.configure(state="disabled")
        self._stop_btn.configure(state="normal")
        self._dir_entry.configure(state="readonly")
        self._browse_btn.configure(state="disabled")
        # The engine starts at LOW / 0. Show that immediately; status
        # messages will refresh it on the next tick.
        self._level = "LOW"
        self._level_lbl.configure(text="Low")
        self._score_lbl.configure(text="0/100")
        self._bar["value"] = 0
        self._paint_level("LOW")

    def _set_stopped_view(self) -> None:
        self._running = False
        if self._closing:
            return
        try:
            self._status_lbl.configure(text="○ STOPPED", fg="#666666")
            self._start_btn.configure(state="normal")
            self._stop_btn.configure(state="disabled")
            self._dir_entry.configure(state="normal")
            self._browse_btn.configure(state="normal")
        except tk.TclError:
            logger.debug("Widgets already gone while marking stopped", exc_info=True)

    def _reset_session_views(self) -> None:
        self._events_seen = 0
        self._set_event_count(0)
        self._set_dropped_count(0)
        self._last_alert = None
        self._alert_by_iid.clear()
        self._hide_banner()
        self._set_detail_text("Select an alert to see why it fired.")
        for tree in (self._activity, self._alerts):
            children = tree.get_children()
            if children:
                tree.delete(*children)

    def _cancel_poll(self) -> None:
        if self._poll_after is None:
            return
        try:
            self.after_cancel(self._poll_after)
        except tk.TclError:
            pass
        self._poll_after = None

    # ------------------------------------------------------------------
    # Queue polling (Tk thread only)
    # ------------------------------------------------------------------

    def _poll(self) -> None:
        """Drain a bounded slice of ``ui_queue`` and reschedule."""
        if self._closing:
            return
        try:
            self._drain()
        except Exception:
            logger.exception("UI queue poll failed")
        if self._closing:
            return
        try:
            self._poll_after = self.after(_POLL_MS, self._poll)
        except tk.TclError:
            self._poll_after = None

    def _drain(self) -> None:
        app = self._app
        if app is None:
            return
        try:
            waiting = app.ui_queue.qsize()
        except Exception:
            logger.debug("Could not read ui_queue size", exc_info=True)
            waiting = 0

        # The queue is FIFO, so a large backlog means the messages we are
        # about to read are the oldest. Skip painting those event rows.
        # Status and alerts in the same slice are still applied, and every
        # event still updates the monitored-event counter.
        skip_event_rows = waiting > _STORM_BACKLOG

        for _ in range(_MAX_PER_POLL):
            try:
                msg = app.ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                self._dispatch(msg, render_event=not skip_event_rows)
            except Exception:
                logger.exception("Failed to handle a UI queue message")
        # Trim once per poll, not once per row, so a full batch stays cheap.
        self._trim_activity()

    def _dispatch(self, msg: object, *, render_event: bool) -> None:
        if not isinstance(msg, dict):
            return
        kind = msg.get("type")
        data = msg.get("data")
        if not isinstance(data, dict):
            data = {}
        if kind == "event":
            # Count even when the row is not drawn, so a storm cannot
            # under-report activity. A later status message overwrites this
            # with the engine's own total (including events the UI never saw).
            self._set_event_count(self._events_seen + 1)
            if render_event:
                self._add_event_row(data)
        elif kind == "status":
            self._apply_status(data)
        elif kind == "alert":
            self._on_alert(data)

    def _add_event_row(self, data: dict) -> None:
        name, ext = _event_name_and_ext(data)
        entropy = _entropy_text(data)
        event_type = _one_line(data.get("event_type") or "", 24)
        is_canary = bool(data.get("is_canary"))
        high = _is_high_entropy(data)
        if is_canary and high:
            tags: tuple[str, ...] = ("canary-hot",)
        elif is_canary:
            tags = ("canary",)
        elif high:
            tags = ("highent",)
        else:
            tags = ()
        # values are data, not a format template.
        self._activity.insert(
            "",
            0,
            values=(_fmt_clock(data.get("ts")), event_type, name, ext, entropy),
            tags=tags,
        )

    def _trim_activity(self) -> None:
        children = self._activity.get_children()
        extra = len(children) - _MAX_ACTIVITY_ROWS
        if extra > 0:
            # Index 0 is the newest row, so the tail is the oldest.
            self._activity.delete(*children[-extra:])

    def _apply_status(self, data: dict) -> None:
        level = _level_key(data.get("level"))
        self._level = level
        score = _round_score(data.get("score"))
        self._level_lbl.configure(text=_LEVEL_TITLE[level])
        self._score_lbl.configure(text=_fmt_score(score))
        self._bar["value"] = score
        # Authoritative counters from the engine. This corrects the running
        # event count if the UI queue dropped messages.
        self._set_event_count(_as_int(data.get("events_total")))
        self._set_dropped_count(_as_int(data.get("dropped_events")))
        if self._flash_job is None:
            self._paint_level(level)

    def _set_event_count(self, count: int) -> None:
        self._events_seen = max(0, int(count))
        self._events_lbl.configure(text="Events monitored: %d" % self._events_seen)

    def _set_dropped_count(self, count: int) -> None:
        self._dropped_lbl.configure(text="Dropped events: %d" % max(0, int(count)))

    # ------------------------------------------------------------------
    # Alerts (non-modal)
    # ------------------------------------------------------------------

    def _on_alert(self, data: dict) -> None:
        self._last_alert = data
        level = _level_key(data.get("level"))
        score = _round_score(data.get("score"))
        files = _as_int(data.get("files_affected"))
        # Log with a literal format. Do not log raw paths as the message.
        logger.warning(
            "Dashboard alert level=%s score=%s files=%s",
            data.get("level"),
            data.get("score"),
            files,
        )
        iid = self._alerts.insert(
            "",
            0,
            values=(
                _fmt_clock(data.get("ts")),
                _LEVEL_TITLE.get(level, _one_line(data.get("level"), 16)),
                str(score),
                str(files),
            ),
            tags=(level,),
        )
        self._alert_by_iid[iid] = data
        children = self._alerts.get_children()
        extra = len(children) - _MAX_ALERT_ROWS
        if extra > 0:
            for old in children[-extra:]:
                self._alert_by_iid.pop(old, None)
            self._alerts.delete(*children[-extra:])
        self._alerts.selection_set(iid)
        self._alerts.see(iid)
        self._set_detail_text(_alert_detail_text(data))
        self._show_banner(_banner_text(data))
        self._flash_risk()
        self._raise_window()

    def _on_alert_select(self, _event: object = None) -> None:
        selected = self._alerts.selection()
        if not selected:
            return
        data = self._alert_by_iid.get(selected[0])
        if data is None:
            return
        self._set_detail_text(_alert_detail_text(data))

    def _set_detail_text(self, text: str) -> None:
        self._detail.configure(state="normal")
        self._detail.delete("1.0", "end")
        self._detail.insert("1.0", text)
        self._detail.configure(state="disabled")

    def _show_banner(self, text: str) -> None:
        self._banner.configure(text=text)
        self._banner.grid()

    def _hide_banner(self) -> None:
        self._banner.grid_remove()

    def _raise_window(self) -> None:
        """Bring the dashboard forward without leaving it stuck above everything."""
        try:
            self.deiconify()
            self.lift()
            self.attributes("-topmost", True)
            self.focus_force()
        except tk.TclError:
            logger.debug("Could not raise the dashboard", exc_info=True)
            return
        if self._topmost_job is not None:
            try:
                self.after_cancel(self._topmost_job)
            except tk.TclError:
                pass
        self._topmost_job = self.after(800, self._clear_topmost)

    def _clear_topmost(self) -> None:
        self._topmost_job = None
        if self._closing:
            return
        try:
            self.attributes("-topmost", False)
        except tk.TclError:
            pass

    def _flash_risk(self) -> None:
        self._cancel_flash()
        self._flash_ticks = _FLASH_TICKS
        self._flash_step()

    def _flash_step(self) -> None:
        if self._closing:
            return
        if self._flash_ticks <= 0:
            self._flash_job = None
            self._paint_level(self._level)
            return
        if self._flash_ticks % 2 == 0:
            self._apply_risk_colors(_FLASH_BG, _FLASH_FG, muted=_FLASH_FG)
        else:
            self._paint_level(self._level)
        self._flash_ticks -= 1
        try:
            self._flash_job = self.after(_FLASH_MS, self._flash_step)
        except tk.TclError:
            self._flash_job = None

    def _cancel_flash(self) -> None:
        if self._flash_job is not None:
            try:
                self.after_cancel(self._flash_job)
            except tk.TclError:
                pass
            self._flash_job = None
        self._flash_ticks = 0

    def _paint_idle(self) -> None:
        """Neutral risk panel used before the first successful start."""
        self._level_lbl.configure(text="—")
        self._score_lbl.configure(text="—")
        self._bar["value"] = 0
        self._apply_risk_colors(_IDLE_BG, _IDLE_FG, muted="#666666")
        try:
            self._style.configure("Risk.Horizontal.TProgressbar", background="#b0b0b0")
        except tk.TclError:
            pass

    def _paint_level(self, level: str) -> None:
        key = level if level in _LEVEL_FG else "LOW"
        self._apply_risk_colors(_LEVEL_BG[key], _LEVEL_FG[key])
        try:
            self._style.configure("Risk.Horizontal.TProgressbar", background=_LEVEL_FG[key])
        except tk.TclError:
            pass

    def _apply_risk_colors(self, bg: str, fg: str, muted: str = "#222222") -> None:
        self._risk.configure(bg=bg)
        self._counts.configure(bg=bg)
        for widget in (
            self._risk_caption,
            self._level_lbl,
            self._score_lbl,
            self._events_lbl,
            self._dropped_lbl,
        ):
            widget.configure(bg=bg)
        self._level_lbl.configure(fg=fg)
        self._score_lbl.configure(fg=fg)
        self._risk_caption.configure(fg=muted)
        self._events_lbl.configure(fg=muted)
        self._dropped_lbl.configure(fg=muted)

    # ------------------------------------------------------------------
    # Buttons
    # ------------------------------------------------------------------

    def _on_verify(self) -> None:
        """Check the hash chain and show OK or the first tampered record."""
        app = self._app
        if app is None:
            messagebox.showinfo(
                "Verify audit log",
                "Start monitoring first so an audit log exists.",
                parent=self,
            )
            return
        try:
            ok, bad_seq, msg = app.verify_log()
        except Exception as exc:
            logger.exception("Audit log verification failed")
            messagebox.showerror(
                "Verify audit log",
                "Could not verify the audit log:\n%s" % (str(exc),),
                parent=self,
            )
            return
        logger.info("Audit verify ok=%s seq=%s msg=%s", ok, bad_seq, msg)
        if ok:
            messagebox.showinfo("Verify audit log", "OK", parent=self)
            return
        if bad_seq is None:
            detail = str(msg)
        else:
            detail = "First tampered record (seq %s):\n%s" % (bad_seq, msg)
        messagebox.showerror("Verify audit log", detail, parent=self)

    def _on_copy(self) -> None:
        """Copy the most recent alert. Does nothing modal when one exists."""
        if not self._last_alert:
            messagebox.showinfo("Copy last alert", "No alert yet.", parent=self)
            return
        text = _alert_copy_text(self._last_alert)
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            # Windows drops the clipboard unless the app processes an update.
            self.update()
        except tk.TclError as exc:
            logger.exception("Clipboard copy failed")
            messagebox.showerror(
                "Copy last alert",
                "Could not copy the alert:\n%s" % (str(exc),),
                parent=self,
            )
            return
        self._copy_btn.configure(text="Copied")
        if self._copy_job is not None:
            try:
                self.after_cancel(self._copy_job)
            except tk.TclError:
                pass
        self._copy_job = self.after(1500, self._reset_copy_button)

    def _reset_copy_button(self) -> None:
        self._copy_job = None
        if self._closing:
            return
        try:
            self._copy_btn.configure(text="Copy last alert")
        except tk.TclError:
            pass

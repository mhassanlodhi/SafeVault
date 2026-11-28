"""SQLite evidence store and hash-chained audit log.

HashChainLog detects tampering but does not prevent it. An attacker who rewrites
the whole chain is not detected unless the last hash is anchored elsewhere
(print the last hash at stop).
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

from safevault.events import Event

logger = logging.getLogger(__name__)

_GENESIS = "0" * 64


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class HashChainLog:
    """Append-only JSONL hash chain for audit records.

    Detects tampering but does not prevent it; an attacker who rewrites the whole
    chain is not detected unless the last hash is anchored elsewhere.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = 0
        self._prev_hash = _GENESIS
        self._resume()

    def _resume(self) -> None:
        if not self.path.is_file():
            return
        last_line = ""
        try:
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        last_line = line
        except OSError as exc:
            logger.warning("Could not resume audit log: %s", exc)
            return
        if not last_line.strip():
            return
        try:
            rec = json.loads(last_line)
            self._seq = int(rec.get("seq", 0))
            self._prev_hash = str(rec.get("hash", _GENESIS))
        except (json.JSONDecodeError, TypeError, ValueError):
            logger.warning("Corrupt last audit line; continuing from genesis state fields")

    @property
    def last_hash(self) -> str:
        return self._prev_hash

    def append(self, kind: str, payload: dict) -> str:
        """Append a record and return its hash."""
        self._seq += 1
        record = {
            "seq": self._seq,
            "ts": time.time(),
            "kind": kind,
            "payload": payload,
            "prev_hash": self._prev_hash,
        }
        digest = hashlib.sha256(
            (self._prev_hash + _canonical_json(record)).encode("utf-8")
        ).hexdigest()
        record["hash"] = digest
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(_canonical_json(record) + "\n")
        except OSError as exc:
            logger.error("Failed to append audit log: %s", exc)
        self._prev_hash = digest
        return digest


def verify_log(path: Path | str) -> tuple[bool, int | None, str]:
    """Verify the hash chain. Returns (ok, first_bad_seq, message)."""
    p = Path(path)
    if not p.is_file():
        return True, None, "log file missing (empty chain)"

    prev_hash = _GENESIS
    expected_seq = 0
    try:
        with open(p, encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    return False, expected_seq + 1, f"invalid JSON at line {line_no}"

                expected_seq += 1
                seq = rec.get("seq")
                if seq != expected_seq:
                    return False, seq if isinstance(seq, int) else expected_seq, (
                        f"sequence mismatch at line {line_no}: got {seq}, expected {expected_seq}"
                    )

                if rec.get("prev_hash") != prev_hash:
                    return False, seq, f"prev_hash mismatch at seq {seq}"

                stored_hash = rec.get("hash")
                without_hash = {k: v for k, v in rec.items() if k != "hash"}
                computed = hashlib.sha256(
                    (prev_hash + _canonical_json(without_hash)).encode("utf-8")
                ).hexdigest()
                if stored_hash != computed:
                    return False, seq, f"hash mismatch at seq {seq}"

                prev_hash = stored_hash
    except OSError as exc:
        return False, None, f"cannot read log: {exc}"

    return True, None, "ok"


class Storage:
    """SQLite persistence for sessions, events, windows, and alerts."""

    def __init__(self, data_dir: Path | str) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "safevault.db"
        self.audit_path = self.data_dir / "audit.log"
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._create_tables()
        self.chain = HashChainLog(self.audit_path)
        self.session_id: int | None = None

    def _create_tables(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY,
                started_ts REAL,
                ended_ts REAL,
                protected_dir TEXT,
                config_sha256 TEXT
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY,
                session_id INT,
                ts REAL,
                event_type TEXT,
                path TEXT,
                ext TEXT,
                new_path TEXT,
                new_ext TEXT,
                size INT,
                entropy REAL,
                entropy_prev REAL,
                is_canary INT,
                pid INT
            );
            CREATE TABLE IF NOT EXISTS windows (
                id INTEGER PRIMARY KEY,
                session_id INT,
                ts REAL,
                n_events INT,
                unique_files INT,
                features_json TEXT,
                score REAL,
                level TEXT,
                reasons_json TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY,
                session_id INT,
                ts REAL,
                level TEXT,
                score REAL,
                files_affected INT,
                events_affected INT,
                window_start REAL,
                window_end REAL,
                reasons_json TEXT,
                canary_hit INT,
                log_hash TEXT
            );
            """
        )
        self._conn.commit()

    def start_session(self, protected_dir: str, config_sha: str) -> int:
        cur = self._conn.cursor()
        cur.execute(
            "INSERT INTO sessions (started_ts, ended_ts, protected_dir, config_sha256) "
            "VALUES (?, NULL, ?, ?)",
            (time.time(), protected_dir, config_sha),
        )
        self._conn.commit()
        self.session_id = int(cur.lastrowid)
        self.chain.append(
            "session_start",
            {"session_id": self.session_id, "protected_dir": protected_dir, "config_sha256": config_sha},
        )
        return self.session_id

    def end_session(self) -> None:
        if self.session_id is None:
            return
        self._conn.execute(
            "UPDATE sessions SET ended_ts = ? WHERE id = ?",
            (time.time(), self.session_id),
        )
        self._conn.commit()
        self.chain.append("session_end", {"session_id": self.session_id})

    def insert_events(self, events: Iterable[Event]) -> int:
        rows = []
        sid = self.session_id
        for ev in events:
            rows.append(
                (
                    sid,
                    ev.ts,
                    ev.event_type,
                    ev.path,
                    ev.ext,
                    ev.new_path,
                    ev.new_ext,
                    ev.size,
                    ev.entropy,
                    ev.entropy_prev,
                    1 if ev.is_canary else 0,
                    ev.pid,
                )
            )
        if not rows:
            return 0
        self._conn.executemany(
            "INSERT INTO events (session_id, ts, event_type, path, ext, new_path, new_ext, "
            "size, entropy, entropy_prev, is_canary, pid) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        self._conn.commit()
        return len(rows)

    def insert_window(
        self,
        ts: float,
        n_events: int,
        unique_files: int,
        features_json: str,
        score: float,
        level: str,
        reasons_json: str,
    ) -> None:
        self._conn.execute(
            "INSERT INTO windows (session_id, ts, n_events, unique_files, features_json, "
            "score, level, reasons_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.session_id,
                ts,
                n_events,
                unique_files,
                features_json,
                score,
                level,
                reasons_json,
            ),
        )
        self._conn.commit()

    def insert_alert(self, alert_payload: dict) -> str:
        """Insert alert row, append to hash chain, store log_hash. Returns hash."""
        log_hash = self.chain.append("alert", alert_payload)
        self._conn.execute(
            "INSERT INTO alerts (session_id, ts, level, score, files_affected, events_affected, "
            "window_start, window_end, reasons_json, canary_hit, log_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                self.session_id,
                alert_payload.get("ts"),
                alert_payload.get("level"),
                alert_payload.get("score"),
                alert_payload.get("files_affected"),
                alert_payload.get("events_affected"),
                alert_payload.get("window_start"),
                alert_payload.get("window_end"),
                json.dumps(alert_payload.get("reasons", [])),
                1 if alert_payload.get("canary_hit") else 0,
                log_hash,
            ),
        )
        self._conn.commit()
        return log_hash

    def recent_alerts(self, n: int) -> list[dict]:
        cur = self._conn.execute(
            "SELECT ts, level, score, files_affected, events_affected, canary_hit, reasons_json "
            "FROM alerts WHERE session_id = ? ORDER BY id DESC LIMIT ?",
            (self.session_id, n),
        )
        out = []
        for row in cur.fetchall():
            out.append(
                {
                    "ts": row[0],
                    "level": row[1],
                    "score": row[2],
                    "files_affected": row[3],
                    "events_affected": row[4],
                    "canary_hit": bool(row[5]),
                    "reasons": json.loads(row[6] or "[]"),
                }
            )
        return out

    def count_events(self, session_id: int | None = None) -> int:
        sid = session_id if session_id is not None else self.session_id
        cur = self._conn.execute(
            "SELECT COUNT(*) FROM events WHERE session_id = ?",
            (sid,),
        )
        row = cur.fetchone()
        return int(row[0]) if row else 0

    def flush(self) -> None:
        self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.commit()
            self._conn.close()
        except sqlite3.Error:
            pass

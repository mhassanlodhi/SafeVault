"""Unit tests for Storage parameterized inserts and HashChainLog integrity."""

from __future__ import annotations

import json
from pathlib import Path

from safevault.events import Event
from safevault.storage import HashChainLog, Storage, verify_log


def _event(path: str) -> Event:
    return Event(
        ts=1.0,
        event_type="modified",
        path=path,
        ext=".txt",
        new_path=None,
        new_ext=None,
        size=10,
        entropy=4.0,
        entropy_prev=3.0,
        is_canary=False,
        pid=None,
    )


def test_parameterized_insert_survives_sql_injection_path(tmp_path: Path) -> None:
    store = Storage(tmp_path / "data")
    store.start_session(str(tmp_path / "P"), "abc")
    evil = '"; DROP TABLE events;--'
    n = store.insert_events([_event(evil)])
    assert n == 1
    # Table still exists and row stored literally
    cur = store._conn.execute("SELECT path FROM events")
    rows = cur.fetchall()
    assert len(rows) == 1
    assert rows[0][0] == evil
    store.close()


def test_hash_chain_verifies(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    chain = HashChainLog(log_path)
    chain.append("a", {"x": 1})
    chain.append("b", {"y": 2})
    ok, bad, msg = verify_log(log_path)
    assert ok is True
    assert bad is None
    assert msg == "ok"


def test_edit_one_byte_fails_at_correct_seq(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    chain = HashChainLog(log_path)
    chain.append("a", {"n": 1})
    chain.append("b", {"n": 2})
    chain.append("c", {"n": 3})

    lines = log_path.read_text(encoding="utf-8").splitlines()
    # Flip one character inside the payload of seq 2 (line index 1)
    rec = json.loads(lines[1])
    # Corrupt stored hash by one hex nibble
    h = rec["hash"]
    flipped = ("0" if h[0] != "0" else "1") + h[1:]
    rec["hash"] = flipped
    lines[1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad, msg = verify_log(log_path)
    assert ok is False
    assert bad == 2
    assert "hash mismatch" in msg


def test_deleting_a_line_fails(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    chain = HashChainLog(log_path)
    chain.append("a", {"n": 1})
    chain.append("b", {"n": 2})
    chain.append("c", {"n": 3})

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    # Delete middle record
    del lines[1]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad, msg = verify_log(log_path)
    assert ok is False
    # After deleting seq 2, the next line still claims seq=3 while expected_seq=2
    assert bad is not None


def test_reordering_lines_fails(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    chain = HashChainLog(log_path)
    chain.append("a", {"n": 1})
    chain.append("b", {"n": 2})
    chain.append("c", {"n": 3})

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    lines[0], lines[1] = lines[1], lines[0]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok, bad, msg = verify_log(log_path)
    assert ok is False
    assert bad is not None


def test_chain_resumes_after_reopening(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.log"
    c1 = HashChainLog(log_path)
    h1 = c1.append("first", {"i": 1})
    assert c1._seq == 1

    c2 = HashChainLog(log_path)
    assert c2._seq == 1
    assert c2.last_hash == h1
    h2 = c2.append("second", {"i": 2})
    assert c2._seq == 2

    ok, bad, msg = verify_log(log_path)
    assert ok is True
    assert bad is None
    assert h1 != h2

# SafeVault: Shared Contract

**Instruction to the AI assistant:** Follow this contract exactly in every task. It defines the layout, directories, config, and public interfaces that all modules depend on. Do not rename anything listed here. Do not change modules that the current task does not list.

## Project

SafeVault is a behavior-based ransomware detection prototype (university Information Security project). It targets Windows and Python 3.11+.

- Dependencies: `watchdog` and `pytest` only. Everything else is stdlib.
- Style: type hints, small functions, docstrings, comments on SECURITY decisions.
- Use the `logging` module. No `print` except in the CLI and UI.
- No global mutable state.
- All timestamps are epoch floats from `time.time()`.
- Code must be understandable by students in a viva.

## Layout

```
safevault/
  config/default_config.json
  safevault/{__init__,config,pathsafety,events,canary,monitor,features,detector,alerts,storage,app,cli}.py
  ui/dashboard.py          run_gui.py
  simulator/simulator.py
  tests/                   evaluation/run_experiments.py
  docs/                    README.md    requirements.txt
```

## Directories (the key security boundary)

| Name | Meaning | Rule |
|---|---|---|
| **P** | Protected directory (user-selected) | Contains user files, canary files, and the simulator marker `.safevault_testdir` |
| **D** | SafeVault data dir, default `%LOCALAPPDATA%\SafeVault` | Holds the sqlite db, `audit.log`, `canaries.json`. **MUST be outside P.** |
| **S** | `P.parent / (P.name + "_sv_sim")` | Holds `backup/`, `manifest.json`, `first_malicious_ts.txt`, `ops.jsonl`. **Outside P, never monitored.** |

- Simulator marker file: `P/.safevault_testdir`, JSON: `{"created_by":"safevault-simulator","uuid":...,"created_ts":...}`.
- The only SafeVault-created files inside P are canary files.

## Config (`config/default_config.json`)

Validated on load. Weights must sum to 100, thresholds must be ascending, `hi > lo`, and all numbers positive. Invalid values fall back to defaults with a logged warning.

```json
{
  "window_seconds": 10,
  "tick_seconds": 1,
  "min_effective_window": 2,
  "dedupe_ms": 300,
  "queue_max": 50000,
  "db_batch_size": 200,
  "entropy": {
    "sample_bytes": 65536,
    "high_threshold": 7.0,
    "min_jump": 2.0,
    "max_initial_scan_files": 2000,
    "max_tracked_files": 50000,
    "compressed_exts": [".zip",".7z",".rar",".gz",".jpg",".jpeg",".png",".gif",".mp3",".mp4",".mkv",".docx",".xlsx",".pptx",".pdf"]
  },
  "indicators": {
    "entropy_jump":       {"lo": 3,  "hi": 20, "weight": 25},
    "event_rate":         {"lo": 5,  "hi": 40, "weight": 15},
    "unique_files":       {"lo": 10, "hi": 60, "weight": 15},
    "ext_change_renames": {"lo": 3,  "hi": 25, "weight": 15},
    "deletes":            {"lo": 5,  "hi": 30, "weight": 10},
    "baseline_deviation": {"lo": 3,  "hi": 20, "weight": 10},
    "op_mix":             {"lo": 0,  "hi": 1,  "weight": 5},
    "dir_spread":         {"lo": 2,  "hi": 10, "weight": 5}
  },
  "baseline": {"events_per_sec": 0.5},
  "bonus": {"families_required": 3, "family_min_norm": 0.5, "points": 10},
  "levels": {"medium": 30, "high": 60, "critical": 85},
  "alert": {"threshold": 60, "min_families": 2, "family_min_norm": 0.3, "rearm_quiet_seconds": 15},
  "canary": {"enabled": true, "count": 3, "floor": 70},
  "ignore": {"names": [".safevault_testdir", "Thumbs.db", "desktop.ini"], "exts": [".tmp~"]}
}
```

## Event and feature notes

- **Event fields:** `ts`, `event_type` (created/modified/deleted/renamed), `path`, `ext`, `new_path`, `new_ext`, `size`, `entropy`, `entropy_prev`, `is_canary`, `pid` (always `None`).
- **Feature fields:** `n_events`, `unique_files`, `events_per_sec`, `n_modified`, `n_created`, `n_deleted`, `n_renamed`, `n_ext_changed`, `top_new_ext_count`, `n_entropy_jump`, `dir_spread`, `canary_hit`, `window_start`, `window_end`.
- **Entropy jump:** `entropy >= high_threshold` AND (`entropy - entropy_prev >= min_jump`, OR no previous value and the extension is not in `compressed_exts`).
- **Renamed files:** entropy is computed on the NEW path's content, and `entropy_prev` is carried from the old path.
- **Canary events** count only toward `canary_hit`, never toward volume counts.

## Scoring

- Normalize: `f = clamp((x - lo) / (hi - lo), 0, 1)`, then `points = weight * f`.
- Families: entropy, volume (event rate, unique files, baseline deviation), rename, delete.
- Bonus: `+10` if at least 3 families have `f >= 0.5`.
- `score = min(100, sum(points) + bonus)`.
- Canary hit: `score = max(score, 70)` plus the reason "canary touched".
- Levels: Low 0-29, Medium 30-59, High 60-84, Critical 85-100.
- Alert when `score >= 60` AND (at least 2 families with `f >= 0.3`, OR a canary hit).
- Debounce: one alert per episode. Re-arm after 15 s below the threshold, or immediately on escalation to a higher level.

## Canary rules

- A canary fires **only** on delete, rename (source or destination is a canary), or a modify where the current content hash/size differs from the stored one.
- Attribute-only modify events, our own creation, and reads must **never** trigger.
- Canaries only help if the attacker touches them (document this).

## Core interfaces (exact names)

```
config.load_config(path: str|None) -> dict
config.config_sha256(cfg) -> str
pathsafety.validate_protected_dir(p) -> Path
pathsafety.validate_data_dir(d, protected) -> Path
pathsafety.is_inside(child, parent) -> bool
pathsafety.is_reparse_point(p) -> bool
events.Event                              (dataclass)
events.shannon_entropy(data: bytes) -> float
events.read_sample(path, n) -> bytes | None
app.SafeVaultApp(protected_dir, data_dir=None, config_path=None)
    .start()  .stop()  .status() -> dict
    .ui_queue            (queue.Queue of dicts {"type": "event"|"status"|"alert", "data": {...}})
    .verify_log() -> tuple[bool, int | None, str]
storage.Storage(data_dir)
storage.HashChainLog(path).append(kind, payload) -> hash
storage.verify_log(path) -> (ok, bad_seq, msg)
```

## SQLite schema (in D)

```sql
sessions(id INTEGER PK, started_ts REAL, ended_ts REAL, protected_dir TEXT, config_sha256 TEXT);
events(id INTEGER PK, session_id INT, ts REAL, event_type TEXT, path TEXT, ext TEXT, new_path TEXT,
       new_ext TEXT, size INT, entropy REAL, entropy_prev REAL, is_canary INT, pid INT);
windows(id INTEGER PK, session_id INT, ts REAL, n_events INT, unique_files INT,
        features_json TEXT, score REAL, level TEXT, reasons_json TEXT);
alerts(id INTEGER PK, session_id INT, ts REAL, level TEXT, score REAL, files_affected INT, events_affected INT,
       window_start REAL, window_end REAL, reasons_json TEXT, canary_hit INT, log_hash TEXT);
```

Use parameterized queries only.

## Hash-chained log (`D/audit.log`, JSON lines)

`{seq, ts, kind, payload, prev_hash, hash}`, where `hash = SHA256(prev_hash + canonical_json(record without hash))` and genesis `prev_hash = "0"*64`. It detects tampering but does not prevent it.

## CLIs

```
python -m safevault.cli --dir P [--data-dir D] [--config C]
python simulator/simulator.py setup --dir P [--files N]
python simulator/simulator.py run --dir P --mode normal|ransomware|mixed|legit [--rate R]
python simulator/simulator.py restore --dir P
```

## Simulator contract

- The simulator is standalone (stdlib only) and must not import `safevault`.
- It refuses to run without a valid marker, and refuses drive roots, system paths, and symlinks/junctions.
- Backups go to `S/backup` (outside P).
- It writes the epoch timestamp of its first malicious operation to `S/first_malicious_ts.txt`.
- It logs every operation to `S/ops.jsonl` as `{ts, op, rel_path}`.
- It is reversible: `restore` returns files byte-exact, verified by SHA-256.
- No real encryption, no network, no persistence, no evasion.

## Rules for every task

1. Do not change modules that the current task does not list.
2. Do not add dependencies.
3. Never follow symlinks or junctions. Validate all paths with `pathsafety`.
4. Bounded queues and windows. File races (vanished or locked files) must never crash the program.
5. Never claim the system is "100% secure". Document limitations honestly.
6. Keep everything explainable in a viva.

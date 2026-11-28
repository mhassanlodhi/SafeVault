# Architecture

SafeVault is a pipeline. A watcher thread records file events inside one folder. An engine thread turns those events into a score once a second. The dashboard or the CLI, on the main thread, only displays what the engine already decided.

The engine is the package `safevault/`. The window is `ui/dashboard.py`. The test attacker is `simulator/simulator.py`, which is not allowed to import `safevault`.

## Components

| Piece | File | Job |
|---|---|---|
| Config | `safevault/config.py` | Load `config/default_config.json`, reject bad values, hash the config |
| Path boundary | `safevault/pathsafety.py` | Accept or reject the protected folder and the data folder |
| Events | `safevault/events.py` | `Event` record, Shannon entropy, read a sample without crashing |
| Canaries | `safevault/canary.py` | Three decoy files inside the protected folder, hashes stored outside it |
| Monitor | `safevault/monitor.py` | watchdog observer, non-blocking queue |
| Features | `safevault/features.py` | 10-second sliding window and the feature record |
| Detector | `safevault/detector.py` | Weights, bonus, canary floor, level |
| Alerts | `safevault/alerts.py` | Threshold, two-family rule, debounce |
| Storage | `safevault/storage.py` | SQLite plus the hash-chained `audit.log` |
| App | `safevault/app.py` | Start, stop, engine loop, `ui_queue` |
| CLI | `safevault/cli.py` | Status lines and the logging queue |
| Dashboard | `ui/dashboard.py`, `run_gui.py` | Tkinter view of the same queue |
| Simulator | `simulator/simulator.py` | Reversible workloads and backups |
| Evaluation | `evaluation/run_experiments.py` | Repeated runs and the CSV files |

## Data flow

```text
  files in P
      |
      |  watchdog Observer thread (daemon)
      |  handler maps created / modified / deleted / moved
      v
  raw_queue          max 50000 tuples (ts, type, src, dest)
      |              full queue: drop the event, increment dropped
      v
  engine thread "safevault-engine"
      |
      |-- Enricher     drop events outside P and ignored names
      |                sample up to 65536 bytes, Shannon entropy
      |-- CanaryManager   set is_canary only for a confirmed trigger
      |-- SlidingWindow   keep events from the last 10 seconds
      |-- Detector        score, level, reason strings
      |-- AlertManager    maybe one Alert
      |-- Storage         events, windows, alerts, audit.log
      |
      v
  ui_queue           max 1000 dicts
      |              full queue: drop the oldest
      |
      +-- CLI main thread     print status and alerts
      +-- Tk main thread      paint the dashboard (poll every 200 ms)

  CLI only:
      engine log records -> QueueHandler -> QueueListener thread
                         -> D\safevault.log, then the console
```

Each `ui_queue` message is `{"type": "event"|"status"|"alert", "data": {...}}`.

The engine scores a backlog at **event time**. If the consumer was stuck, it sorts the queued tuples by their timestamp and closes each missed 1-second tick at that tick's own time before it adds a later event. Window rows and alerts store that tick time. They do not store "now". This is the fix for a burst that used to fall out of the 10-second window and score 0.0 after a stall.

## Threading

| Thread | Who starts it | What it may do |
|---|---|---|
| Watcher | `FolderMonitor.start` (`Observer`, `daemon=True`) | Push a tuple onto `raw_queue` with `put_nowait`. It never scores and never touches the UI. |
| Engine | `SafeVaultApp.start`, name `safevault-engine`, daemon | Enrich, score, write SQLite, push `ui_queue`. It must not print and must not write the console. |
| CLI main, or Tk main | `python -m safevault.cli` or `python run_gui.py` | The only thread that prints or paints. The CLI drains `ui_queue` about once a second. The dashboard polls it every 200 ms and handles at most 200 messages per poll. |
| Log listener | CLI only, `QueueListener` | Writes log lines to `D\safevault.log` first, then to stderr. A paused console blocks this thread, not the engine. |

`run_gui.py` calls `logging.basicConfig`, which attaches a normal stream handler. The queue listener is installed by the CLI, not by the dashboard. Engine log lines in a console that launched `run_gui.py` can still be written from the engine thread. The detection path itself still does not print.

Modified events for the same path inside `dedupe_ms` (300 ms) are not queued. The dedupe map is cleared if it grows past 10,000 paths. Directory events are ignored. There is no handler for open or close.

## Directory boundary

Three directories, and the split between them is the main security boundary.

```text
  parent\
      P\                          protected folder (monitored)
          user files
          .safevault_testdir      simulator marker, ignored by the watcher
          <canary files>          the only files SafeVault itself creates in P
      P_sv_sim\                   S = parent / (P.name + "_sv_sim")
          backup\                 pristine copies, taken at setup
          manifest.json
          ops.jsonl
          first_malicious_ts.txt
      D\                          data folder, default %LOCALAPPDATA%\SafeVault
          safevault.db
          audit.log
          canaries.json
          safevault.log           CLI only
```

| Name | Meaning | Rule in the code |
|---|---|---|
| **P** | The folder the user selected | `validate_protected_dir`: must exist, must be a directory, must not be a drive root, must not be `Windows`, `Program Files`, or `ProgramData`, and no component on the unresolved path may be a symlink or junction. |
| **D** | Evidence | `validate_data_dir`. Default is `%LOCALAPPDATA%\SafeVault`, or `~/AppData/Local/SafeVault` when `LOCALAPPDATA` is unset. Created if missing. Rejected when D is inside P or P is inside D. |
| **S** | Simulator state | `P.parent / (P.name + "_sv_sim")`. Backups, the manifest, the op log, and the first-malicious timestamp. Outside P, so the watcher does not see the backup copies. |

The watcher is scheduled on P only. With S defined as P's sibling, the backup copies are outside the watch. The simulator never imports SafeVault.

## How a path is accepted

`validate_protected_dir` does **not** call `Path.resolve()` first. `resolve()` on Windows follows junctions, and an earlier version of this function did that, so a junction was invisible to the check. The current order is:

1. Walk every component of `os.path.abspath(path)` (lexical; it does not follow links).
2. `os.lstat` each component that exists, and reject it when `is_reparse_point` is true (symlink, or `st_file_attributes & 0x400`).
3. Only then `resolve(strict=True)` and reject missing paths, files, drive roots, and system directories.

The same unresolved walk is used for D, both before `mkdir` and again after it.

Assumption stated in the code: the path is not swapped for a junction after this check returns. That race is still open (TOCTOU). A path that passes validation and is replaced before the watcher starts is not detected.

`is_inside` is a different helper. It **does** resolve both paths. The enricher uses it to drop an event whose resolved path is not under P.

## SQLite schema

Database file: `D\safevault.db`. The connection sets `journal_mode=WAL` and `synchronous=NORMAL`. Queries are parameterized. `check_same_thread=False` because the engine thread writes and the status path on the main thread reads recent alerts.

```sql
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
```

A window row is inserted only when `n_events > 0`. A canary-only tick can still raise an alert and update the live score, and that tick does not get a `windows` row.

Timestamps are epoch seconds from `time.time()` (floats).

## Hash-chained audit log

`D\audit.log` is JSON lines. Each record is:

```text
{seq, ts, kind, payload, prev_hash, hash}
```

`hash = SHA-256(prev_hash + canonical_json(record without the hash field))`. Canonical JSON uses sorted keys, separators `("," , ":")`, and UTF-8. The genesis `prev_hash` is 64 zeros. `kind` is `session_start`, `session_end`, or `alert`.

`verify_log` walks the file from the start and returns `(ok, first_bad_seq, message)`. A missing file is reported as an empty chain (`ok` true). The dashboard button **Verify audit log** shows `OK` or `First tampered record (seq N)` plus the message (`hash mismatch`, `prev_hash mismatch`, `sequence mismatch`, or invalid JSON).

The chain detects edits, deleted lines, and reordered lines. It does not stop an attacker who can rewrite the whole file and replace the last hash the operator saw. The CLI prints that last hash on shutdown so a careful operator can write it down. Nothing in the program sends it anywhere else. The SQLite file is not covered by the chain.

## Event and feature records

`Event` (`safevault/events.py`):

| Field | Meaning |
|---|---|
| `ts` | Epoch seconds, taken when the watcher queues the event |
| `event_type` | `created`, `modified`, `deleted`, or `renamed` |
| `path`, `ext` | Source path and its lower-case suffix |
| `new_path`, `new_ext` | Set for renames. Entropy is computed on the **new** path |
| `size` | File size, or the sample length if `stat` fails. `None` on delete or if the file vanished |
| `entropy`, `entropy_prev` | Shannon entropy of the sample now, and the cached value for that path |
| `is_canary` | Set by the app after `CanaryManager.is_trigger`. The enricher always starts it as false |
| `pid` | Always `None`. There is no process attribution |

Ignored names (dropped before an `Event` is built): `.safevault_testdir`, `Thumbs.db`, `desktop.ini`. Ignored extension: `.tmp~`.

`Features` (`safevault/features.py`), also stored as `features_json`:

| Field | Meaning |
|---|---|
| `n_events` | Events in the window, **excluding** canary events |
| `unique_files` | Distinct paths (a rename counts the new path) |
| `events_per_sec` | `n_events / clamp(span, 2, 10)` |
| `n_modified`, `n_created`, `n_deleted`, `n_renamed` | Counts by type |
| `n_ext_changed` | Renames whose old suffix differs from the new one |
| `top_new_ext_count` | How many renames shared the single most common new suffix. **Recorded, not used by the scorer** |
| `n_entropy_jump` | Events that pass the entropy-jump test |
| `dir_spread` | Distinct parent directories |
| `canary_hit` | True if any canary event is in the window |
| `window_start`, `window_end` | Start at the tick time, then the earliest and latest of that tick and the event times. With no volume events the span is the full 10 seconds |

The window deque is capped at 100,000 events.

## Config identity

`load_config(None)` returns a deep copy of `config/default_config.json`. A user file is merged on top. A bad value logs a warning and that key keeps the default. If the indicator weights do not sum to 100 ± 0.01, **all** indicator defaults are restored. Levels must satisfy `0 < medium < high < critical <= 100`. `config_sha256` is the SHA-256 of the canonical JSON, stored in `sessions.config_sha256` when the session starts. The running process does not reload the file later.

The dashboard constructs `SafeVaultApp` without a config path, so it always runs on the packaged defaults.

## Each module: problem, assumption, limitation

### `config.py`

- **Problem solved:** a broken config file should not silently change the detector, and a session should record which config it used.
- **Assumption:** the numbers in `default_config.json` are the policy we meant to ship.
- **Limitation:** any *valid* config is accepted, including one that sets the alert threshold to 1. The stored hash is not checked against a trusted copy later.

### `pathsafety.py`

- **Problem solved:** a junction must not redirect the monitor or the data folder to some other place.
- **Assumption:** nobody replaces a path component with a junction after `validate_protected_dir` returns.
- **Limitation:** that replacement is a time-of-check/time-of-use race, and the code does not detect it.

### `events.py`

- **Problem solved:** turn a raw watcher tuple into a content signal (entropy) without dying when a file disappears or is locked.
- **Assumption:** the first 65,536 bytes are enough to tell structured text from encrypted bytes, and a jump of at least 2.0 bits above 7.0 means the content changed character.
- **Limitation:** `read_sample` returns `None` on any `OSError`, so a locked file contributes no entropy. `pid` is always `None`. The cache holds at most 50,000 paths and the initial scan stops at 2,000 files.

### `canary.py`

- **Problem solved:** one deliberate touch of a decoy is strong evidence, even when the volume of other events is small.
- **Assumption:** the attacker modifies, renames, or deletes files without skipping the decoys.
- **Limitation:** canaries do nothing if the attacker never touches them. Reads and attribute-only updates do not fire. The evaluation workloads do not touch them (`canary_hit` is false on every row of `results.csv`).

### `monitor.py`

- **Problem solved:** observe P without blocking the process that is writing the files, and without blocking the scorer.
- **Assumption:** watchdog delivers file create, modify, delete, and move events for the tree under P.
- **Limitation:** a full `raw_queue` (50,000) drops events. Modify events closer than 300 ms for the same path are merged. Directory events are ignored. There is no process id.

### `features.py`

- **Problem solved:** turn a stream of events into a fixed set of numbers a person can explain.
- **Assumption:** a ransomware burst shows up inside 10 seconds.
- **Limitation:** activity slower than the window is diluted. Canary events are removed from every volume count. `top_new_ext_count` is stored and then ignored by the detector.

### `detector.py`

- **Problem solved:** combine the indicators into one score and a list of reasons, with no trained model.
- **Assumption:** the weights and the `lo`/`hi` bands in the default config separate a ransomware burst from ordinary work.
- **Limitation:** the bands are hand-chosen. A bulk copy can score in the high 40s or low 50s. A slow attack can score in the same range. The score caps at 100, so the reason lines can add up to more than the number on screen.

### `alerts.py`

- **Problem solved:** do not emit a new alert on every 1-second tick of the same burst.
- **Assumption:** one episode is "the score stays over the alert rule", and a new episode starts after 15 seconds in which the rule is false, or immediately when the level rises.
- **Limitation:** a second attack at the same level, inside those 15 seconds, produces no second alert. A score of 59 with many families produces none at all.

### `storage.py`

- **Problem solved:** keep evidence after the window has slid on, and make a quiet edit of the audit log visible.
- **Assumption:** D stays outside P and the operator can read it after an incident.
- **Limitation:** the hash chain detects tampering and does not prevent it. Rewriting the whole chain, including the last hash, is not visible unless that hash was copied somewhere else. SQLite is not chained.

### `app.py`

- **Problem solved:** keep the watcher, the scorer, and the UI from blocking each other, and score a delayed burst at the time it happened.
- **Assumption:** the queues are the only way those threads share work.
- **Limitation:** `raw_queue` drops new events when full, and `ui_queue` (max 1,000) drops the oldest. Either loss is silent apart from the dropped-event counter on the raw queue. One bad event is logged and the loop continues, so a bug in one event does not stop the thread, and that event is also gone.

### `cli.py`

- **Problem solved:** a blocked console write must not stall the engine. A paused PowerShell selection used to do exactly that.
- **Assumption:** the `QueueListener` is running for the whole session.
- **Limitation:** the log queue is unbounded on purpose (a bounded queue would eventually write an error from the engine thread). A huge log can grow memory. The dashboard process does not install this listener.

### `ui/dashboard.py`

- **Problem solved:** show *why* an alert fired (level, score, reasons, window, file count), and let the operator check the audit chain.
- **Assumption:** a person is looking at the window while monitoring is on.
- **Limitation:** the alert is visual. Nobody looking means nobody sees it. The panel shows the live 10-second score and returns to Low after the burst; the operator has to look at the alert list for the history. The UI cannot change thresholds. Under a backlog above 500 queued messages it skips painting the oldest event rows (the counters still update).

### `simulator/simulator.py`

- **Problem solved:** exercise the detector without real malware, and put the test folder back byte for byte.
- **Assumption:** the operator passes a directory they created for the test, and they ran `setup` so the marker and the backups exist.
- **Limitation:** `validate_target` does not check the marker. It resolves the path first and then rejects drive roots, system trees, shallow paths (fewer than 3 components), the home directory, the Desktop / Documents / Downloads roots, and a reparse point on that resolved chain. `require_marker` is what `run` and `restore` call. A junction argument is followed by `resolve` before that walk, which is a weaker check than SafeVault's own unresolved `lstat` walk. The simulator is not real ransomware.

### `evaluation/run_experiments.py`

- **Problem solved:** measure detection rate, false positives, detection time, and files touched, on repeatable workloads.
- **Assumption:** the simulator's file operations are a fair stand-in for the behaviors the rules were written for.
- **Limitation:** that assumption is circular. The runs are few and very similar. The threshold sweep replays scores and ignores the two-family gate. See [results.md](results.md).

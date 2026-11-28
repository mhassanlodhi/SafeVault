# Instructions

How to install SafeVault, run every part of it, and what each command and function does.

Run every command from the **project root**: the folder that contains `safevault/`, `run_gui.py`, `simulator/`, and `requirements.txt`. On this machine that folder is `SafeVault/SafeVault` inside the workspace.

SafeVault watches one folder, scores file activity over a 10-second window, and raises an alert when the score looks like a ransomware burst. It does not stop the process, quarantine files, or restore user files. The simulator can put its own test folder back.

## 1. Requirements

- Windows 10 or later. Path checks and the hidden-canary flag are Windows-specific.
- Python 3.11 or newer.
- Packages in `requirements.txt`: `watchdog` and `pytest`. Tkinter and everything else come from the Python standard library.

```text
pip install -r requirements.txt
```

## 2. The three folders

| Name | What it is | Rule |
|---|---|---|
| **P** | The folder you choose to watch | Must already exist before the monitor starts. Must be a real directory, not a drive root, and not under `Windows`, `Program Files`, or `ProgramData`. No component on the path may be a symlink or junction. |
| **D** | Evidence | Holds `safevault.db`, `audit.log`, and `canaries.json`. Default is `%LOCALAPPDATA%\SafeVault`. Must sit outside P. Created if it is missing. |
| **S** | Simulator state | `P`'s sibling: `P.parent / (P.name + "_sv_sim")`. Holds `backup/`, `manifest.json`, `ops.jsonl`, and `first_malicious_ts.txt`. Outside P, so the watcher never sees the backups. |

Example used below:

```text
C:\SafeVaultDemo\P            protected folder
C:\SafeVaultDemo\D            evidence for this demo
C:\SafeVaultDemo\P_sv_sim     simulator backups
```

Do not point the monitor or the simulator at `Documents`, `Desktop`, `Downloads`, your home folder, or a system directory. Use a folder you created for this project.

## 3. Run it once, end to end

Create the parent first. `setup` creates `P` only when the parent already exists.

```text
mkdir C:\SafeVaultDemo
python simulator/simulator.py setup --dir C:\SafeVaultDemo\P --files 200
python run_gui.py --dir C:\SafeVaultDemo\P --data-dir C:\SafeVaultDemo\D
```

In the window, press **Start**. Status becomes **ACTIVE**. Then, in a second terminal, still from the project root:

```text
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode normal
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode ransomware --rate 40
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode legit
```

What you should see:

- **normal** stays **Low**. No alert.
- **ransomware --rate 40** climbs through High into **Critical**, shows a banner, and adds a row under Recent alerts. After the burst leaves the 10-second window the big panel falls back toward Low. The alert row stays.
- **legit** can reach **Medium** (around the low 50s). It does not alert.

Then click **Verify audit log** (expect **OK**), press **Stop**, and restore the test files:

```text
python simulator/simulator.py restore --dir C:\SafeVaultDemo\P
```

Expect:

```text
200 files restored, 200 verified, 0 failures
```

Stop the monitor before restore so the copy-back is not scored as a new burst. `--rate 40` is the rate the evaluation and the end-to-end test use. If you omit `--rate`, ransomware mode uses 30.

To stop a simulator run early, create a file named `STOP_SIM` in the **parent** of P (`C:\SafeVaultDemo\STOP_SIM`).

## 4. Dashboard

```text
python run_gui.py
python run_gui.py --dir C:\SafeVaultDemo\P --data-dir C:\SafeVaultDemo\D
```

| Flag | What it does |
|---|---|
| `--dir` | Fills the protected-folder box. Monitoring does not start until you press **Start**. The folder must already exist. |
| `--data-dir` | Evidence folder. Default is `%LOCALAPPDATA%\SafeVault`. |

The dashboard always uses `config/default_config.json`. It has no `--config` flag and cannot change thresholds or turn canaries off.

Closing the window stops the monitor.

### Controls

| Control | Function |
|---|---|
| Protected folder box | Path of P. Press Enter to start. |
| **Browse** | Pick P in a folder dialog. |
| **Start** | Validate P and D, deploy three hidden canary files inside P, start the watcher and the scoring engine. Status becomes **ACTIVE**. |
| **Stop** | Stop the watcher, remove the canary files, close the session, and write the end of the audit chain. |
| Risk panel | Live score of the **last 10 seconds**, from 0 to 100, plus the level (Low, Medium, High, Critical). It returns to Low after a burst. History is the alert list, not this panel. |
| Events monitored | How many file events the engine has accepted this session. |
| Dropped events | Events the watcher could not queue because the raw queue (50,000) was full. |
| Recent activity | Time, type (`created`, `modified`, `deleted`, `renamed`), file name, extension, and Shannon entropy. Canary rows and high-entropy rows are highlighted. |
| Recent alerts | Time, level, score, and file count. Click a row. |
| Why this alert fired | Level, score, files, events, window, canary yes/no, and one reason line per indicator. |
| **Verify audit log** | Walk `D\audit.log`. A clean chain shows **OK**. A changed, deleted, or reordered line shows `First tampered record (seq N)` and the reason (`hash mismatch`, `prev_hash mismatch`, `sequence mismatch`, or invalid JSON). If monitoring has not started, the dialog says to start first. |
| **Copy last alert** | Copy the newest alert to the clipboard. The button label changes to **Copied** for about 1.5 seconds. If there is no alert, a dialog says so. |

The banner is not a dialog. You can keep using the window while it is visible.

## 5. Command-line monitor

```text
python -m safevault.cli --dir C:\SafeVaultDemo\P --data-dir C:\SafeVaultDemo\D
python -m safevault.cli --dir C:\SafeVaultDemo\P --data-dir C:\SafeVaultDemo\D --config path\to\config.json --log-level INFO
```

| Flag | Required | Default | Function |
|---|---|---|---|
| `--dir` | yes | — | Protected folder P. Monitoring starts immediately. |
| `--data-dir` | no | `%LOCALAPPDATA%\SafeVault` | Evidence folder D. |
| `--config` | no | packaged `config/default_config.json` | Extra JSON merged on top of the defaults. A bad value is ignored and the default is kept. |
| `--log-level` | no | `WARNING` | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

The CLI prints one status line about once a second:

```text
[HH:MM:SS] level=LOW      score=  0.0 events=0 dropped=0 lag= 0.0s
```

`level` and `score` are the live window. `events` is the session total. `dropped` is the raw-queue drop count. `lag` is how far the engine is behind the newest event, in seconds.

When an alert fires it prints a block: severity, score, files, events, window, canary, and reasons.

Stop with Ctrl+C. On the way out it prints:

```text
Final audit chain hash: <64 hex characters>
```

Write that hash down if you care about detecting a full rewrite of `audit.log`. The program does not store a trusted copy anywhere else.

Engine log lines go to `D\safevault.log` first, then to the console. The scoring thread itself does not print. A paused PowerShell selection blocks the log listener, not detection.

Exit code `2` means P or D failed validation (missing folder, drive root, system directory, symlink or junction, or D inside P). Exit code `0` is a clean stop.

## 6. Simulator

The simulator does not import SafeVault. It does not encrypt, use the network, or install anything. It overwrites test files with random bytes, renames them, or deletes them, and it can put the originals back from backups taken at setup.

```text
python simulator/simulator.py setup --dir C:\SafeVaultDemo\P --files 200
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode normal
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode ransomware --rate 40
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode mixed
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode legit
python simulator/simulator.py restore --dir C:\SafeVaultDemo\P
```

Help for the flags: `python simulator/simulator.py -h`, or `setup -h`, `run -h`, `restore -h`.

### `setup`

Creates P if it is missing (the parent must exist), writes the marker `P\.safevault_testdir`, creates sample files under `docs`, `logs`, `data`, and `misc`, and copies each one to `P_sv_sim\backup`. Hashes in `manifest.json` are taken from those backup copies.

| Flag | Default | Function |
|---|---|---|
| `--dir` | required | Target folder P. |
| `--files` | 200 | How many sample files. Clamped to 1–2000. |

Most files are low-entropy text (`.txt`, `.csv`, `.log`, `.md`). Every 20th file is a short random blob with a `.docx` or `.pdf` extension. Re-running setup deletes the old `P_sv_sim` and takes fresh backups. Setup refuses a folder that already has files and has no marker.

Prints `setup: created N files in ...` and the sim-dir path. Exit `0` on success, `2` on a bad path or a non-empty unmarked folder.

### `run`

Requires the marker **and** `P_sv_sim\manifest.json`. A hand-made marker file is not enough.

| Flag | Default | Function |
|---|---|---|
| `--dir` | required | Target folder P. |
| `--mode` | required | `normal`, `ransomware`, `mixed`, or `legit`. |
| `--rate` | 30 | Files per second. **Only ransomware mode uses it.** |
| `--jitter` | 0.3 | Random stretch of the delay, as a fraction of `1/rate`. Ransomware mode only. |
| `--max-files` | 500 | Cap on manifest files ransomware mode will touch. Clamped to 1–2000. |
| `--seed` | current time | RNG seed, so a run can be repeated. |

The summary prints mode, files touched, duration, P, the sim dir, and whether `first_malicious_ts.txt` was written.

| Mode | What it does | Expected detector result |
|---|---|---|
| `normal` | About 5 edits, 3 new text files, and 2 same-extension renames, with 0.5–2 second pauses. | Low, around 4–5. No alert. Does not write `first_malicious_ts.txt`. |
| `ransomware` | For each file, either overwrite with random bytes and rename to `.locked`, or write a `.locked` file and delete the original. Then writes `README_SAFEVAULT_TEST.txt`. Checks that backups still match the manifest before the first change. | At `--rate 40`, High or Critical, typically score 100. Alert. Writes `first_malicious_ts.txt` immediately before the first change. |
| `mixed` | About 20 edits, 10 renames to a `.mixed` suffix, and 5 deletes, spread over about 20 seconds. | Borderline. May or may not alert. Writes `first_malicious_ts.txt`. |
| `legit` | Under `P\legit_workload`: 150 text files, 60 zip/jpg/png files, then 100 `.obj` files that are rewritten, plus 20 temp files that are deleted. | Medium, peak around 53 in the stored evaluation. No alert. Entropy stays off the jump test because archives are excluded and the object files are tiny. |

Exit codes: `0` finished, `2` bad path, missing marker, or missing sim dir, `3` a backup is missing or its SHA-256 does not match the manifest (ransomware mode refuses to continue).

### `restore`

Undoes recorded creates and renames, deletes `README_SAFEVAULT_TEST.txt`, `legit_workload`, and leftover `.locked` / `.mixed` files, then copies every manifest file back from `P_sv_sim\backup` and checks SHA-256 and size. The marker is left in place. Canary files are not part of this count; SafeVault removes those when monitoring stops.

Prints `N files restored, N verified, M failures`. Exit `0` when failures are 0, `1` when any file failed verification, `2` when the marker or sim dir is missing.

### Simulator functions

These are the functions `simulator/simulator.py` exposes. The commands above call the `cmd_*` ones.

| Function | What it does |
|---|---|
| `validate_target(p)` | Accept or reject P. Resolves the path, then rejects a drive root, `Windows` / `Program Files` / `ProgramData`, a path with fewer than 3 components, the home directory, the Desktop / Documents / Downloads roots, and a symlink or junction. Does **not** look at the marker. |
| `require_marker(p)` | Read `P\.safevault_testdir` and refuse the run if it is missing or not the simulator's marker. Called by `run` and `restore`. |
| `read_marker(p)` | Return the marker JSON, or `None`. |
| `marker_path(p)` | Path of `P\.safevault_testdir`. |
| `sim_dir_for(p)` | Return S, the sibling `P_sv_sim` folder. |
| `safe_join(base, rel)` | Join a relative path onto P and reject `..` and absolute paths. |
| `cmd_setup(dir, n_files)` | Create the sample tree, the marker, and the backups. |
| `cmd_run(dir, mode, rate, jitter, max_files, seed)` | Play one workload. |
| `mode_normal` | The quiet edit / create / same-extension rename workload. |
| `mode_ransomware` | The overwrite-or-delete plus `.locked` workload. Not real encryption. |
| `mode_mixed` | The slower mixed edit / rename / delete workload. |
| `mode_legit` | The bulk copy, archive burst, and build churn. |
| `cmd_restore(dir)` | Put the sample files back and verify hashes. |
| `stop_requested(p)` | True when `P.parent\STOP_SIM` exists. |
| `sha256_file(path)` | SHA-256 of a file, used for the manifest and for restore. |
| `append_ops(...)` | Append one operation to `S\ops.jsonl`. |
| `is_reparse_point(p)` | True for a symlink or a Windows junction. |
| `build_parser()` / `main()` | The command-line entry point. |

## 7. What the monitor does

Start (`SafeVaultApp.start`) does this, in order:

1. Load and validate the config. Store its SHA-256 on the session row.
2. Reject P or D if the path checks fail, including the case where one folder is inside the other.
3. Open `D\safevault.db` and append a `session_start` line to `D\audit.log`.
4. Scan up to 2,000 existing files and cache their entropy, so the first real write has a previous value to compare with.
5. Create three hidden decoy files inside P (`Budget_Backup.xlsx`, `HR_Salaries_2024.xlsx`, and similar names). Their hashes live in `D\canaries.json`, not inside P.
6. Start a watchdog thread on P and an engine thread named `safevault-engine`.

The engine, about once a second (or at the event's own time if the queue was backed up):

1. Drops events outside P and ignored names (`.safevault_testdir`, `Thumbs.db`, `desktop.ini`, extension `.tmp~`).
2. Reads up to 65,536 bytes and computes Shannon entropy. A missing or locked file contributes no entropy. The process id is always empty.
3. Marks a canary only when the decoy is deleted, renamed, or modified so that its content hash or size changes. A read or an attribute-only update does not count. Canary events do not inflate the volume counts.
4. Keeps events from the last 10 seconds and builds one feature record.
5. Scores that record. See the next section.
6. Maybe raises one alert (not one per second of the same burst).
7. Writes events, window rows, and alerts to SQLite, and appends an `alert` line to the audit log.
8. Pushes `event`, `status`, and `alert` messages to the UI queue. The dashboard polls that queue every 200 ms. The CLI prints from it about once a second.

`SafeVaultApp.stop` stops the watcher, removes the canary files, ends the session, and records the final chain hash.

### Score

Each indicator is normalized between its `lo` and `hi` band, then multiplied by its weight. Weights sum to 100.

| Indicator | Band (lo–hi) | Weight | What is counted |
|---|---|---|---|
| Entropy jump | 3–20 | 25 | Events whose sample entropy is at least 7.0 and at least 2.0 above the previous sample (or a new file whose extension is not already compressed or media) |
| Event rate | 5–40 per second | 15 | Events in the window divided by the window span (span clamped to 2–10 seconds) |
| Unique files | 10–60 | 15 | Distinct paths |
| Extension-changing renames | 3–25 | 15 | Renames whose suffix changes |
| Deletes | 5–30 | 10 | Deletes |
| Baseline deviation | 3–20 | 10 | How far the rate is above a fixed quiet rate of 0.5 events/second |
| Operation mix | 0–1 | 5 | Whether several operation types are present. Adds points only. |
| Directory spread | 2–10 | 5 | Distinct parent folders. Adds points only. |

Families are entropy, volume (rate, unique files, baseline), rename, and delete. If at least three families are at least half-strong, the score gets +10. The score is capped at 100. A confirmed canary sets the score to at least 70 and adds the reason "canary touched".

| Score | Level |
|---|---|
| 0–29 | Low |
| 30–59 | Medium |
| 60–84 | High |
| 85–100 | Critical |

An alert fires when the score is at least 60 **and** either two families are at least mildly active, or a canary was touched. One alert per episode. A new alert waits until the score has stayed under the rule for 15 seconds, unless the level rises (Medium to High, or High to Critical), which alerts immediately.

Compressed and media extensions (`.zip`, `.jpg`, `.png`, `.pdf`, `.docx`, `.mp4`, and the rest of the list in `config/default_config.json`) do not count as an entropy jump when SafeVault has never sampled that path before. That is why unpacking an archive does not look like encryption.

### Evidence files in D

| File | Function |
|---|---|
| `safevault.db` | SQLite, WAL mode. Tables: `sessions`, `events`, `windows`, `alerts`. A window row is written only when the tick had volume events. |
| `audit.log` | JSON lines `{seq, ts, kind, payload, prev_hash, hash}`. `kind` is `session_start`, `session_end`, or `alert`. Each hash is SHA-256 of the previous hash plus the canonical JSON of the record. The chain detects an edited, deleted, or reordered line. It does not stop someone who rewrites the whole file and replaces the last hash. |
| `canaries.json` | Path, hash, and size of the decoys. Outside P. |
| `safevault.log` | Diagnostic log. Written by the CLI only. |

`check_db.py` and `check_db3.py` print rows from the **default** database at `%LOCALAPPDATA%\SafeVault\safevault.db`. They do not read a custom `--data-dir`. They are inspection scripts, not part of detection.

```text
python check_db.py
python check_db3.py
```

## 8. Engine functions

Public functions and methods. Names that start with `_` are internal helpers.

### `safevault.config`

| Function | What it does |
|---|---|
| `load_config(path=None)` | Return a copy of `config/default_config.json`. If `path` is set, merge that file on top. A bad value logs a warning and keeps the default. If indicator weights do not sum to 100, every indicator goes back to the default. Levels must satisfy `0 < medium < high < critical <= 100`. |
| `config_sha256(cfg)` | SHA-256 of the canonical JSON. Stored on the session row when monitoring starts. The running process does not reload the file later. |

### `safevault.pathsafety`

| Function | What it does |
|---|---|
| `validate_protected_dir(p)` | Accept P. Walks the path without following links, rejects a symlink or junction, then rejects a missing path, a file, a drive root, and a system directory. |
| `validate_data_dir(d, protected)` | Accept or create D. Default when `d` is `None` is `%LOCALAPPDATA%\SafeVault`. Rejects D inside P and P inside D. |
| `is_inside(child, parent)` | True when the resolved child is under the resolved parent. The enricher uses this to drop events that resolved outside P. |
| `is_reparse_point(p)` | True for a symlink or a Windows reparse point (junction). |

### `safevault.events`

| Function | What it does |
|---|---|
| `shannon_entropy(data)` | Shannon entropy in bits per byte. Empty input is 0. Random bytes sit near 8. English text sits near 4. |
| `read_sample(path, n)` | Read up to `n` bytes. Returns `None` on any `OSError` (missing or locked) instead of raising. |
| `Event` | One file event: time, type, path, extension, new path on a rename, size, entropy, previous entropy, canary flag, and `pid` (always `None`). |
| `Enricher.initial_scan(protected_dir)` | Cache entropy for existing files, up to 2,000 files. Does not follow symlinks or junctions. |
| `Enricher.enrich(...)` | Turn one watcher tuple into an `Event`, or drop it. |

### `safevault.canary`

| Method | What it does |
|---|---|
| `CanaryManager.deploy()` | Create the decoy files inside P, mark them hidden, and write `canaries.json` in D. |
| `CanaryManager.is_canary(path)` | True if this path is one of the deployed decoys. |
| `CanaryManager.is_trigger(raw_type, src, dest)` | True only for a delete, a rename of a decoy, or a modify whose content hash or size changed. |
| `CanaryManager.remove()` | Delete the decoy files when monitoring stops. |

### `safevault.monitor`

| Method | What it does |
|---|---|
| `FolderMonitor.start()` | Start a daemon watchdog observer, recursive, on P only. |
| `FolderMonitor.stop()` | Stop that observer. |
| `FolderMonitor.dropped` | Count of events dropped because the raw queue was full. |

The handler maps create, modify, delete, and move into `(timestamp, type, src, dest)`. Directory events are ignored. Modify events for the same path closer than `dedupe_ms` (300 ms) are not queued.

### `safevault.features`

| Method | What it does |
|---|---|
| `SlidingWindow.add(event)` | Append one event. The deque is capped at 100,000. |
| `SlidingWindow.prune(now)` | Drop events older than 10 seconds. |
| `SlidingWindow.compute(now)` | Return a `Features` record: counts, rate, entropy jumps, directory spread, canary flag, and the window start and end. |

### `safevault.detector`

| Method | What it does |
|---|---|
| `Detector.score(features)` | Return an `Assessment`: score, level (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), one `Indicator` per signal (with a reason string), canary flag, and how many families are active. |

### `safevault.alerts`

| Method | What it does |
|---|---|
| `AlertManager.process(assessment, features, now)` | Return an `Alert` or `None`, using the threshold, the two-family rule, and the 15-second re-arm. |
| `Alert.to_text()` | The multi-line block the CLI prints. |

### `safevault.storage`

| Function | What it does |
|---|---|
| `Storage.start_session(protected_dir, config_sha)` | Insert a `sessions` row and return its id. |
| `Storage.end_session()` | Set `ended_ts` and append `session_end` to the audit log. |
| `Storage.insert_events(events)` | Insert event rows. Queries are parameterized. |
| `Storage.insert_window(...)` | Insert one `windows` row (features, score, level, reasons). |
| `Storage.insert_alert(payload)` | Insert one `alerts` row and append an `alert` line to the audit log. Returns that line's hash. |
| `Storage.recent_alerts(n)` | The newest alerts, for the status line. |
| `Storage.count_events(session_id)` | How many events are stored for a session. |
| `Storage.flush()` / `Storage.close()` | Commit and close the database. |
| `HashChainLog.append(kind, payload)` | Append one chained record and return its hash. |
| `verify_log(path)` | Return `(ok, first_bad_seq, message)`. A missing file is an empty chain and counts as OK. |

### `safevault.app`

| Method | What it does |
|---|---|
| `SafeVaultApp(protected_dir, data_dir=None, config_path=None)` | Build the engine. Does not start it. |
| `start()` | Validate paths, open storage, scan, deploy canaries, start the watcher and the engine thread. |
| `stop()` | Stop everything, remove canaries, end the session. |
| `status()` | Dict with `active`, `protected_dir`, `level`, `score`, `events_total`, `dropped_events`, `engine_lag_seconds`, `recent_alerts`. |
| `ui_queue` | Queue of `{"type": "event"\|"status"\|"alert", "data": {...}}`, max 1,000. If it is full, the oldest message is dropped. |
| `verify_log()` | Check `D\audit.log`. Same tuple as `storage.verify_log`. |
| `last_chain_hash` | The hash of the latest audit record. |

### `safevault.cli` and `run_gui`

| Function | What it does |
|---|---|
| `safevault.cli.main()` | Parse flags, start the app, print status and alerts, stop on Ctrl+C, print the final chain hash. |
| `run_gui.main()` | Parse `--dir` and `--data-dir`, open the Tk window, run until it closes. |

## 9. Tests

From the project root. Unit tests use temporary folders only.

```text
pytest -m "not e2e"
pytest -m e2e
python tests/manual_backlog_check.py
```

| Command | What it checks |
|---|---|
| `pytest -m "not e2e"` | Config fallbacks, path rejection, entropy, canary trigger rules, feature window, detector cases (normal stays low, a burst goes critical, a bulk copy and an unzip do not alert, deletes alone do not alert, a canary alone does), alert debounce and escalation, hash-chain tamper detection, simulator path guards. |
| `pytest -m e2e` | Starts SafeVault and the simulator. Normal mode does not alert. Ransomware mode at `--rate 40` raises a High or Critical alert in under 15 seconds. Slower. |
| `python tests/manual_backlog_check.py` | Pauses the engine for 10 seconds while 200 events queue, then checks that the stored window and alert use the burst's timestamps rather than the time consumption resumed. Not a pytest test. |

## 10. Evaluation

The runner creates its own temporary folders, runs the simulator against a live engine, restores, and deletes the folders. It does not accept a user path.

```text
python evaluation/run_experiments.py
python evaluation/run_experiments.py --sweep
python evaluation/run_experiments.py --runs 1 --slow-runs 1 --scenarios ransomware,normal
```

| Flag | Default | Function |
|---|---|---|
| `--runs` | 5 | Repeats for `normal`, `ransomware`, `mixed`, and `legit`. |
| `--slow-runs` | 3 | Repeats for `ransomware_rate20`, `ransomware_rate10`, `ransomware_rate5`, and `ransomware_rate2`. Those use `--max-files 60`. The baseline ransomware scenario uses `--rate 40`. |
| `--scenarios` | `all` | Comma-separated names from that list, or `all`. An unknown name exits 2. |
| `--out` | `evaluation/results/results.csv` | Per-run CSV. `summary.csv` is written next to it. |
| `--sweep` | off | Replay the stored window scores at thresholds 40, 45, …, 90 and write `threshold_sweep.csv`. The sweep does not apply the two-family rule. |

A full default run is about 11 minutes. The CSVs already in `evaluation/results/` are the numbers discussed in `docs/results.md`. Re-running overwrites those files.

Each results row records: scenario, run index, whether an alert fired, max level, max score, detection time, files touched before detection, files targeted, percent of targeted files affected, events analyzed, canary hit, duration, and whether restore verified.

### Evaluation functions

| Function | What it does |
|---|---|
| `run_one(scenario, run_idx, n_files=180)` | One setup, one monitored simulator run, then restore. Returns the metrics dict. |
| `_summarize(rows)` | Detection rate, false-positive rate, and mean detection time and file counts per scenario. |
| `run_sweep_from_results(rows, out_path)` | Threshold replay into `threshold_sweep.csv`. |
| `main()` | Parse flags, write the CSVs, print the summary table. |

## 11. Config file

`config/default_config.json` is the policy. To try a different policy with the CLI, copy that file, change values, and pass `--config`. The dashboard cannot do this.

Values that matter when you are running it:

| Key | Default | Effect if you change it |
|---|---|---|
| `window_seconds` | 10 | How much history one score sees. |
| `tick_seconds` | 1 | How often an idle engine scores. |
| `levels.medium` / `high` / `critical` | 30 / 60 / 85 | Where the color bands sit. |
| `alert.threshold` | 60 | Score required before an alert. |
| `alert.min_families` | 2 | How many families must be active, unless a canary fired. |
| `alert.rearm_quiet_seconds` | 15 | Quiet time before a second alert at the same level. |
| `canary.enabled` | true | Turn decoys off. |
| `canary.count` | 3 | How many decoys to plant. |
| `canary.floor` | 70 | Minimum score after a confirmed canary touch. |
| `entropy.high_threshold` | 7.0 | Entropy that counts as "looks random". |
| `entropy.min_jump` | 2.0 | How big the rise from the previous sample must be. |
| `entropy.sample_bytes` | 65536 | How many leading bytes are read. |

Indicator `lo`, `hi`, and `weight` are in the same file. Weights must sum to 100 or the loader restores every indicator default.

## 12. Exit codes and common failures

| What you ran | Code | Meaning |
|---|---|---|
| CLI | 0 | Stopped with Ctrl+C after a clean start. |
| CLI | 2 | P or D was rejected, or start failed validation. The message is on stderr. |
| `run_gui.py` | 0 | Window closed. |
| `run_gui.py` | 1 | The window failed to open or crashed. |
| Simulator `setup` / `run` | 0 | Finished. |
| Simulator | 2 | Bad path, parent missing, non-empty folder with no marker, marker missing, or sim dir missing. |
| Simulator `run` (ransomware) | 3 | A backup is missing or does not match the manifest. Run `setup` again. Do not keep going. |
| Simulator `restore` | 0 | `0 failures`. |
| Simulator `restore` | 1 | One or more files failed the SHA-256 check. |
| Evaluation | 2 | `--scenarios` named something that is not a known scenario. |

| Message | What to do |
|---|---|
| `Parent directory does not exist` | `mkdir` the parent, then run `setup`. |
| `Directory is not empty and lacks .safevault_testdir` | Point `setup` at an empty folder, or at a folder this simulator already marked. |
| `Missing or invalid marker` | Run `setup` before `run` or `restore`. |
| `Sim directory missing` | The marker alone is not enough. Run `setup`. |
| `Backup ... does not match manifest` | Something edited `P_sv_sim\backup` after setup. Run `setup` again. |
| Verify says `hash mismatch at seq N` | That line of `audit.log` was edited. That is the check working. Use a fresh `--data-dir` if you need a clean chain. |
| Panel returns to Low while an alert is still listed | Expected. The panel is the live 10-second score. The list is the history. |
| `pytest` is not recognized | `pip install -r requirements.txt` from the project root, and use that same Python. |

## 13. Safety

- Never run `setup`, `run`, or `restore` on a folder whose files you cannot replace. `restore` only puts back what `setup` backed up.
- `validate_target` does not check the marker. `run` and `restore` do, through `require_marker`.
- Do not point SafeVault at `P_sv_sim`. That folder is the backup store.
- SafeVault does not decrypt or restore your files. Stopping the monitor does not undo a simulator run. `restore` does.
- Detection only. A High or Critical alert does not kill a process.
- The same user who can write P can also write D. Keep D outside P so wiping the protected folder does not wipe the database. That does not protect D from that user.

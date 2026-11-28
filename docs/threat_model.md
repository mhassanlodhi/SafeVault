# Threat model

SafeVault assumes a ransomware process on the **same Windows machine**, running as the **same user**, with permission to create, modify, rename, and delete files inside the protected folder P. It does not assume administrator rights, a kernel driver, or a stolen account on another host.

The prototype watches that one folder and writes evidence outside it. It does not claim to survive an attacker who can do everything the user can do.

## Assets

| Asset | Where | Why it matters |
|---|---|---|
| User files | P | The thing ransomware would encrypt or delete |
| Canary files | P (three decoys) | A high-confidence signal, only if they are touched |
| Event and window history, alerts | `D\safevault.db` | Evidence after the 10-second window has moved on |
| Audit log and its last hash | `D\audit.log`, printed by the CLI on exit | Tamper-evident record of session start, session end, and alerts |
| Canary hashes | `D\canaries.json` | How a modify is confirmed |
| Config | `config/default_config.json` or the file passed to `--config` | The weights and the threshold. The dashboard does not take a config path |
| Simulator originals | `S\backup` and `S\manifest.json` | Only for the test folder. SafeVault cannot restore a real victim folder |

D defaults to `%LOCALAPPDATA%\SafeVault`. S is `P`'s sibling `P_sv_sim`. Both are outside P by construction. Both are still on the same disk, writable by the same user.

## Trust boundaries

```text
  attacker (user-level process)
        |
        |  writes files in P only, from SafeVault's point of view
        v
  +---------------- P (untrusted contents) ----------------+
  |  user files, canaries, simulator marker                |
  +-------------------------|------------------------------+
                            | watchdog events (no pid)
                            v
  +---------------- SafeVault process (user mode) ---------+
  |  watcher thread, engine thread, UI thread              |
  |  trusts its own code and the config it loaded          |
  +------------|--------------------------------|-----------+
               | writes                         | reads
               v                                v
        D (evidence)                     operator (dashboard / CLI)
        S (simulator only, not monitored)
```

- **P is untrusted.** Anything in it may be the attacker. Events are dropped when the resolved path is not inside P.
- **The process trusts itself while it is running.** It does not protect its own memory, and it does not notice if it is killed.
- **D is trusted relative to P** (ransomware that only wipes P does not wipe the database) and **not trusted relative to the user account**. The same user can edit `audit.log` or delete `safevault.db`.
- **The config is trusted input that is checked for shape**, not a signed policy. A well-formed file that sets `"alert": {"threshold": 1}` is accepted.
- **S is outside the monitor.** The watcher will not see backup traffic. Anyone who can write S can corrupt the simulator's ability to restore. That does not affect detection of P.

## Assumptions

- Someone starts SafeVault **before** the interesting activity, and leaves it running.
- The attacker writes inside P. Activity anywhere else is out of view on purpose.
- watchdog delivers file create, modify, delete, and move events for that tree.
- D was validated at start and is not inside P. P is not inside D.
- Encrypted content of a non-compressed file raises the entropy of the first 65,536 bytes by at least 2.0 above a previous sample, or appears with no previous sample.
- A 10-second window is long enough for the burst we claim to detect. The results show this is false for 2 files/second.
- The operator will look at the dashboard or the CLI. There is no mail, sound, or network alarm.

## Out of scope

These are not things SafeVault does badly. They are things it does not attempt.

| Out of scope | What that means here |
|---|---|
| Kernel malware, bootkits, drivers | The prototype is a user-mode Python process. It has no minifilter and no ETW session. |
| Malware that kills or tampers with SafeVault | Killing `python.exe`, suspending the engine, or editing D is enough to end or rewrite the record. There is no watchdog process and no service restart. |
| Attacks outside P | A second folder, another drive, or another user profile is invisible. `is_inside` drops those events. |
| Network detection | No packets, no C2, no download. The simulator is also forbidden to use the network. |
| Pre-execution detection | Nothing is scored until files in P change. A dropper that has not touched P yet is invisible. |
| Recovery | No decryption, no Volume Shadow Copy, no snapshot of P. `restore` belongs to the simulator and only works for a folder that `setup` backed up. |

## Weaknesses of SafeVault itself

This is a STRIDE-style list of the prototype, not of ransomware in general. "Mitigation" means what the code actually does today. Residual risk is what remains. None of the rows end at "solved".

| Weakness | What goes wrong | What the code does | Residual risk |
|---|---|---|---|
| Log tampering | The attacker, or anyone as the user, edits `D\audit.log` or deletes rows in `safevault.db` | `HashChainLog` links each line to the previous hash. `verify_log` catches a changed byte, a deleted line, and a reordered line (`tests/test_storage_chain.py`). The dashboard button reports the first bad sequence. The CLI prints the final hash on exit. SQLite writes use parameter binding, so a hostile path is stored as text (`test_parameterized_insert_survives_sql_injection_path`) | The chain does not stop the edit. An attacker who rewrites the whole file, and replaces the hash the operator might have seen, passes verification. The database is not in the chain at all. Alerts in SQLite can be deleted while the log still verifies, or the other way around |
| Config tampering | A weaker threshold or a zeroed entropy weight is written before start | `load_config` drops unknown keys, rejects non-positive numbers where the default is positive, rejects `hi <= lo`, rejects levels that are not strictly increasing, and restores every indicator default if the weights do not sum to 100 ± 0.01. The accepted config's SHA-256 is stored on the session row | A **valid** weaker file is the new policy. The hash is recorded and never compared with a pinned value. The file is not signed. After start, the process keeps the dict it already loaded; editing the file on disk does not change the running score, and it does change the next run |
| Event flood | Thousands of changes fill the queues, or the UI, so the score is late or blind | `raw_queue` holds at most `queue_max` (50000) and **drops new events**, counting them in `dropped_events`. Modify events inside 300 ms for the same path are not queued. `ui_queue` holds 1000 and drops the **oldest**. The dashboard paints at most 200 messages per 200 ms poll, and above a backlog of 500 it skips drawing old event rows while still updating counters. The engine scores a backlog at event time so a delay does not by itself zero the score | Dropped events never reach the window. A flood can push the real burst out of the 50000-slot queue. The UI can fall behind the engine even when detection itself is fine. The CLI log queue is unbounded, so a flood of log lines grows memory instead of dropping |
| Race conditions | A file vanishes or is locked between the watcher event and the read; a path is replaced after it was checked | `read_sample` returns `None` on `OSError` / `PermissionError` / `FileNotFoundError`. The engine loop catches an exception per event and per tick and keeps running. Delayed events are sorted by timestamp and scored at that time, not at wall-clock "now" | The vanished file contributes no entropy for that event. A burst that arrives with a wildly wrong timestamp is only walked for a bounded number of ticks (`window_seconds / tick` + 5) and then jumped, so one bad timestamp cannot spin the thread, and that jump can skip a window boundary |
| Symlink and junction tricks | A junction makes P or D point somewhere else, or a link inside P points at files outside P | `validate_protected_dir` and `validate_data_dir` reject a reparse point on the **unresolved** path, component by component, using `os.lstat` before `resolve`. The error names the offending component. The enricher drops an event when `is_inside` says the resolved path is not under P. The initial scan and canary placement skip symlinks and reparse points | The check is not repeated. A junction swapped in **after** validation (TOCTOU) is not detected. `is_inside` follows links, so it depends on the resolve result at event time. The simulator's `validate_target` is a different function: it calls `resolve` **first** and does not look at the marker |
| Privilege | The attacker is the user. SafeVault is the user | The process asks for no admin rights, installs no service, and holds no driver. D is placed outside P so wiping the protected folder does not wipe the database. Canary hashes and the audit log live in D | Anything the user can kill or edit, the ransomware can kill or edit: the Python process, `D`, the config, the dashboard. There is no separate integrity level |
| Simulator misuse | `setup` is pointed at a real folder, or `run` is pointed at a folder that was never set up | `validate_target` rejects drive roots, `Windows` / `Program Files` / `ProgramData`, paths with fewer than 3 components, the home directory, and the Desktop, Documents, and Downloads roots, and a reparse point on the resolved chain. `setup` refuses a non-empty directory that has no marker. **`validate_target` does not check the marker.** `run` and `restore` call `require_marker`, and they also require the sim directory and `manifest.json`, so a hand-made marker with no `P_sv_sim` still exits 2. Backups are taken only in `setup`, outside P. Ransomware mode refuses to start (exit 3) if a backup is missing or its SHA-256 does not match the manifest. `restore` checks every file's SHA-256 | A directory that passes the path checks can still be `setup`'s target: a deep folder the operator cares about, if it is empty or already marked. `resolve`-then-check is weaker than SafeVault's unresolved walk, so a junction path is followed to its target and the other checks run on that target. The marker is a JSON file a person can create; the sim-directory check is what stops `run` after that. None of this is a lock. It is a guard for a careful operator |

## What "same user" means for the evidence

Placing D outside P stops the simple case: ransomware that encrypts P and does not know about `%LOCALAPPDATA%\SafeVault`. It does not stop ransomware that looks for SafeVault, deletes the data folder, or kills the process and then encrypts P. Those are listed as out of scope above, and they are also the residual risk in the privilege row. The honest summary is: evidence survives an attack that only touches P, for as long as the process was running and the attacker did not also touch D.

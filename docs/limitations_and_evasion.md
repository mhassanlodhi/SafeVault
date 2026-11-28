# Limitations and evasion

SafeVault detects some ransomware-like bursts inside one folder. It misses others, including a slow walk that this project's own simulator produces. It does not stop the writer, and it does not survive an attacker who can kill the process. Nothing here is 100% detection, and nothing here is 100% secure.

Each row is something the code really does not do, how an attacker uses that, and what would have to be built later. "Future work" means it is **not** in this repository.

## Detection limits

| Limitation | What the code does today | How an attacker evades it | What would mitigate it |
|---|---|---|---|
| No PID attribution | `Event.pid` is always `None`. watchdog tells us the path, not the process. The alert says which files moved, not who moved them | Run the encryption from any process, or from several. SafeVault cannot tell ransomware from a script the user launched, and cannot kill the writer | Process attribution: ETW or a file-system minifilter that records the requesting PID, then a rule that ties the burst to one process |
| Detection only | The alert is a record, a dashboard banner, and a CLI print. No handle is closed, no file is locked, no process is suspended | Ignore the alert and keep writing. The files already touched stay touched. On the default evaluation runs the alert arrived after a mean of **68.2** files (about 38% of the 180 targeted) | A response action (block the writer) needs a PID first. Snapshots or copy-on-write of P would at least keep a clean copy. Neither exists here |
| User mode | A normal Python process. No driver, no service, no protected process | Kill it, suspend it, or run the encryption in a context the watcher does not see (see "killing the monitor") | A minifilter or an ETW consumer running as a service, with a watchdog that restarts it |
| Event loss when the queue is full | `raw_queue` max is `queue_max` **50000**. A full queue drops the new event and increments `dropped_events`. The dashboard shows that counter | Generate enough noise to overflow the queue, or combine a flood with the 300 ms modify-dedupe so the interesting writes never sit in the window | A minifilter with its own ring buffer, and a score that treats "we dropped events" as a signal. Today the counter is only displayed |
| Compressed and already-random formats | A new file whose extension is in `entropy.compressed_exts` does not count as an entropy jump when there is no previous sample. The list includes zip, images, audio, video, and Office/PDF. The sample is only the first **65536** bytes. Very short random files often cannot reach entropy 7.0 | Encrypt by wrapping ciphertext in `.zip` / `.jpg` names, or encrypt only bytes after the first 64 KB, or only touch files that were already high-entropy so the delta stays under `min_jump` (2.0). The stored legit window had `n_entropy_jump = 0` for the archive-like half of the burst; an attacker can look like that half | Sample more of the file, including the tail. Keep a hash of the whole file. Do not let the extension alone suppress a jump when the size or the header changed. Still not a guarantee |
| Slow-and-low | The score uses one 10-second window. At `--rate 2` the evaluation peaked at 44.33, 47.39, and 44.72 (mean **45.48**, MEDIUM) and alerted **0/3**. The legit bulk copy peaked at **52.88** and also did not alert | Stay near or below 2 files per second, or pause so that each 10-second slice stays under the legit peak. No threshold on this window catches 44 and rejects 53 | Multi-scale windows, about 60–120 seconds, with cumulative counts (distinct files touched since monitoring started, entropy jumps over the long window). Not implemented |
| Partial encryption | The jump test needs entropy ≥ 7.0 and a rise of ≥ 2.0 against the cached prefix, unless the file is new and the extension is not on the compressed list | Flip a header, encrypt a middle block, or encrypt a small fraction of each file so the first 64 KB stays low-entropy. A delete-only burst also stays under the alert line: the 40-delete unit test scores 33.82 and does not alert | Whole-file hashes, or samples at several offsets. A second, slower detector for "many small changes over a minute" |
| Canaries are optional for the attacker | The floor of 70 and the canary bypass of the two-family rule run only after `is_trigger` confirms a delete, a rename, or a hash-changing modify | Skip the three decoys. They have known name patterns and the hidden attribute. The evaluation never touches them, and every `results.csv` row has `canary_hit` false | More decoys, decoys that look like the user's real files, and a check that a mass rename skipped a suspicious fraction of the tree. An attacker who lists files and skips the decoys still wins until attribution exists |
| Attack before monitoring | The cache is filled by `initial_scan` at **start**. Files that are already random have a high `entropy_prev`. A later rewrite with a small delta is not a jump | Encrypt P, then let the user start SafeVault. The dashboard comes up on an already-damaged folder and the quiet window scores Low | Snapshots taken while the folder was healthy, or a scan that flags "this `.txt` is already entropy 7.9" as its own finding. The current scan only stores the number; it does not alert on it |
| Running outside P | The enricher drops an event unless `is_inside` says the path is under P. One `SafeVaultApp` watches one directory | Encrypt a different folder, a second drive, or a network share. SafeVault will show Low the whole time, correctly, because that activity is not in P | A policy for several folders, or a default of the user profile. Each extra folder is more false positives. It is a product choice this prototype does not make |

## Availability limits

These are bugs that were found and fixed, and the limit that remains.

### A blocked console stalled the engine

The engine used to be able to block on a console write. Selecting text in a PowerShell window blocks the process that is writing that console. The engine thread stalled inside that write. When it woke up, a backlog was scored against the wall clock, the events had already fallen out of the 10-second window, and a real burst scored **0.0**.

What the code does now:

- The engine thread never prints. Alerts and status go to `ui_queue`.
- The CLI sends log records through a `QueueHandler`. A `QueueListener` thread writes `D\safevault.log` first and the console second. A paused console blocks the listener.
- Backlogged events are sorted by their own timestamp. Missed ticks are closed at that tick's time (`SafeVaultApp._advance_to_event`) before a later event is added. The window row stores that time.

`tests/manual_backlog_check.py` holds the engine's queue read, fills it, releases it, and checks that the stored window is stamped with the burst rather than with the moment consumption resumed. It is a manual script, not part of `pytest`.

What remains: `run_gui.py` uses `logging.basicConfig` and does **not** install the queue listener. A console attached to the dashboard can still take log writes from the engine thread. The raw event queue can still drop events. Scoring at event time does not recover an event that was never queued.

### Junctions were followed during validation

`validate_protected_dir` used to call `resolve()` before the reparse-point check. On Windows `resolve()` follows a junction, so the check inspected the target and accepted the link.

What the code does now: walk the unresolved absolute path and `lstat` each existing component (`pathsafety._reject_reparse_components`). A junction fails the check, and the error names that component. `tests/test_pathsafety.py` builds a junction with `mklink /J` and expects both the junction and a child path under it to be rejected.

What remains: the check runs at start. A component replaced with a junction **after** validation is not detected. That is a TOCTOU race, and the docstring in `pathsafety.py` says so. The simulator's `validate_target` still resolves first; it is a separate function and a weaker check. `validate_target` also does not read the marker. `require_marker`, called by `run` and `restore`, does.

### Simulator backups were taken too late

An earlier simulator took backups when a destructive mode started, after normal or mixed mode had already edited the files. `restore` then verified the edited bytes, or failed, because the "original" was no longer original.

What the code does now: `cmd_setup` copies each sample into `S\backup` and hashes **that copy** into `manifest.json`. `mode_ransomware` never refreshes backups. It calls `_verify_backups_or_abort` and exits with code 3 if a backup is missing or the hash differs. `restore` copies the backup back and compares SHA-256 and size. The evaluation sets `restore_ok` from that result. Every stored run in `results.csv` has `restore_ok` true.

What remains: `restore` only knows files that setup recorded. Anything the operator put in P later is not in the manifest. Canary files are SafeVault's, and the simulator does not try to restore them; SafeVault deletes its canaries when monitoring stops.

## Integrity limits

| Limitation | What an attacker does | What would mitigate it |
|---|---|---|
| Killing the monitor | End the Python process, then encrypt P. Events stop. The live score freezes at whatever it was. Evidence already flushed to D remains only if the attacker leaves D alone | A service the user cannot kill without admin, plus a second process that notices the silence. Not in this prototype |
| Hash chain rewritable | Delete `audit.log` and write a fresh chain, or recompute every hash after an edit. `verify_log` returns success, because the links are consistent. The genesis previous-hash is just 64 zeros; there is no external anchor | Sign each record, or anchor the last hash off the machine (a signed timestamp, a remote log). The CLI already prints the final hash so a person can copy it. The program does not store that copy anywhere trustworthy. "Signed logs" and "remote anchoring" are future work |
| Database not chained | Delete rows from `alerts` or `events` and leave `audit.log` alone, or the reverse | Include database page hashes in the chain, or append every event, not only alerts. Today the chain records `session_start`, `session_end`, and `alert` |
| Same-user D | Delete `%LOCALAPPDATA%\SafeVault` | Put D on a volume the user process cannot write, which fights the "no admin" design of this prototype. A remote copy of the log is the practical version |

## What the evaluation does not prove

The CSVs show that the rules fire on the fast simulator and do not fire on its normal mode or its legit burst. They do not show detection of real ransomware. The simulator is the behavior we wrote: random overwrite, `.locked` rename, delete. Families that encrypt in place slowly, or that skip P, are absent. Read [results.md](results.md) before quoting "5/5" as a detection rate in the wild. It is 5/5 on this simulator at the default rate.

## Future work (not built)

- ETW or a minifilter, so events survive a user-mode stall and carry a process id.
- Process attribution, then an optional block of that process.
- Snapshots of P taken before anything looks wrong.
- A learned model (Isolation Forest or a shallow decision tree) **beside** the rule score, trained on something other than this simulator.
- Signed log records and a remote anchor for the last hash.
- Multi-scale windows (60–120 seconds) with cumulative indicators, aimed at the 2 files/second miss.

Any of those would still leave an evasion. A detector that publishes its rules can be paced against those rules. The point of writing them down is so the miss is visible, as it is at 2 files/second.

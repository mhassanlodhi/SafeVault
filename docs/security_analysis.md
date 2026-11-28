# Security analysis

This is the discussion of what SafeVault actually secured, what the measurements showed, how the detector performed, and what those results teach. The numbers are the CSVs in `evaluation/results/`. The threat is the one in [threat_model.md](threat_model.md). The misses and the evasions are listed in [limitations_and_evasion.md](limitations_and_evasion.md). This page is the argument that ties them together.

SafeVault is a user-mode behavior monitor for one folder. The security claim that survives the evidence is narrow: a fast, noisy rewrite of files inside that folder is scored, explained, and recorded outside the folder, while ordinary edits stay quiet and a loud legitimate copy stays under the alert line. The claim that does not survive is "ransomware is detected". A slow walk of the same simulator finishes under the line, and a bulk copy scores higher than that walk.

## What was in scope for the analysis

The attacker is a process on the same Windows machine, running as the same user, with permission to create, modify, rename, and delete files in the protected folder P. The assets are the files in P, the three canary decoys, and the evidence in D (`safevault.db`, `audit.log`, `canaries.json`). D is outside P so a wipe of the folder does not wipe the record. D is still writable by that same user.

Out of scope, and treated as such in the findings below: kernel drivers, killing the Python process, editing D, activity outside P, the network, and anything that happens before a file in P changes. Recovery is also out of scope. The simulator can restore a folder it set up. SafeVault cannot restore a victim.

The evaluation did not run real malware. It ran the project's own simulator: random overwrites, `.locked` renames, deletes, a quiet edit workload, a paced mixed workload, and a legitimate bulk copy. Setup used 180 files. The default ransomware rate was 40 files per second. The slow rates (20, 10, 5, and 2 files per second) were capped at 60 files. Every stored row has `canary_hit` false and `restore_ok` true. Five repeats of a fixed workload, or three, show that the harness is stable. They are not a sample for a confidence interval.

## Findings

### The boundary between P and D holds for an attack that only touches P

`validate_protected_dir` and `validate_data_dir` reject a drive root, a system directory, a symlink or junction on the unresolved path, and the case where one folder sits inside the other. The watcher is scheduled on P only. Events whose resolved path is outside P are dropped. The simulator's backups live in the sibling folder `P_sv_sim`, which the watcher does not see.

That split is the main security boundary the code enforces, and the tests lock the parts of it that can be locked: a junction built with `mklink /J` is rejected, D inside P is rejected, and `..` does not make a sibling look like a child. The evaluation databases and audit logs were written in D and were not inside P.

What the boundary does not do is survive the user who owns both sides. The same account can kill `python.exe`, delete `%LOCALAPPDATA%\SafeVault`, or rewrite `audit.log`. Placing D outside P beats ransomware that encrypts P and does not know about SafeVault. It does not beat ransomware that looks for the data folder. That residual risk is accepted in the threat model, and it is still a residual risk.

### The audit chain detects the tampering it was built to detect

`verify_log` walks `audit.log` from the start. Each line's hash is SHA-256 of the previous hash plus the canonical JSON of the record. The unit tests change one byte, delete a line, and reorder lines, and each of those fails at a sequence number. The dashboard button reports that sequence. A hostile file path stored in SQLite is stored as text, because the inserts are parameterized.

The chain is tamper-evident for those edits. It is not tamper-resistant. An attacker who rewrites the whole file and recomputes every hash, including the last one, verifies as clean. The genesis previous-hash is 64 zeros. There is no signature and no copy of the last hash off the machine. The CLI prints that hash on shutdown so a person can write it down. The program does not keep a trusted copy. The SQLite file is not in the chain at all, so deleting alert rows and leaving the log alone is invisible to `verify_log`.

### Path checks have to happen before Windows follows the link

An earlier `validate_protected_dir` called `resolve()` first. On Windows that follows a junction, so the check inspected the target and accepted the link. The current check `lstat`s each component of the absolute path before anyone resolves it, and the error names the component that failed.

The race that remains is time-of-check to time-of-use. A junction swapped in after validation returns is not detected. The code states that assumption. The simulator's `validate_target` is a separate, weaker function: it resolves first, and it does not read the marker. `run` and `restore` call `require_marker`, and they also require the sim directory and `manifest.json`. A hand-made marker with no backups still exits 2. `validate_target` would have accepted the path.

### Canaries are a strong signal the attacker can skip

A confirmed touch of a decoy (delete, rename, or a modify whose hash or size changed) floors the score at 70 and bypasses the two-family rule. Reads and attribute-only updates do not fire. The hashes live in D, not in P. The unit tests cover those trigger rules.

The evaluation never touches the decoys. `canary_hit` is false on all 32 stored runs. A detection rate that includes the canaries would be describing a path this campaign did not exercise. An attacker who lists the three known names, or who simply does not open hidden files, gets no floor and no family bypass. The canaries help when the attacker is careless. They do not help when the attacker is selecting files.

### A published rule set can be paced

The weights, the bands, the threshold of 60, the two-family gate, and the entropy rules are in `config/default_config.json`. That is a feature for a reviewer and a map for an attacker who can read the file. Staying near 2 files per second, skipping the decoys, wrapping ciphertext in an extension on the compressed list, or changing only bytes after the first 64 KB are all ways to stay off the indicators the file describes. The 2 files/second row is the one we measured. The others are consequences of the same rules, confirmed by the unit tests (compressed creates produce zero entropy jumps; 40 deletes alone score 33.82 and do not alert) and by the sample-length limit in the entropy code.

### The detector's own availability is a security property

A paused PowerShell selection used to block the engine thread inside a console write. When the thread continued, the backlog was scored against the wall clock, the events had already left the 10-second window, and a real burst scored 0.0. Detection failed because the user interface stalled, not because the files looked benign.

The CLI path now keeps printing off the engine thread. Log records go through a queue, the file `D\safevault.log` is written before the console, and a delayed burst is scored at the events' own timestamps. The manual script `tests/manual_backlog_check.py` checks that the stored window keeps the burst's time. The dashboard process still uses a normal stream handler, so a console attached to `run_gui.py` can still take log writes from the engine thread. Dropped events, once the raw queue of 50,000 is full, are gone. Scoring at event time cannot recover an event that was never queued.

### Config shape is checked, and config intent is not

`load_config` rejects non-positive numbers where the default is positive, rejects bands with `hi <= lo`, rejects levels that are not strictly increasing, and restores every indicator default if the weights do not sum to 100. The accepted file's SHA-256 is stored on the session row.

A file that is valid and weaker is accepted. `"alert": {"threshold": 1}` is a legal policy. The stored hash is never compared with a pinned value. The file is not signed. After start, the process keeps the dictionary it loaded, so editing the file on disk does not change the running score. It does change the next run. The dashboard cannot pass a config path, so a dashboard session is the packaged defaults. The CLI can be pointed at anything well-formed.

## Results

The table is `summary.csv`. An empty detection rate means the row is benign. An empty false-positive rate means the row is labeled an attack. A blank time or file count means there was no alert.

| Scenario | Runs | Detection | False positives | Mean time (s) | Mean files before alert | Mean peak score |
|---|---:|---:|---:|---:|---:|---:|
| normal | 5 | | 0.0 | | | 4.63 |
| ransomware, 40 files/s | 5 | 1.0 | | 1.94 | 68.2 of 180 | 100 |
| mixed | 5 | 0.0 | | | | 12.61 |
| legit | 5 | | 0.0 | | | 52.88 |
| ransomware, 20/s | 3 | 1.0 | | 2.96 | 56.3 of 60 | 100 |
| ransomware, 10/s | 3 | 1.0 | | 3.95 | 38.7 of 60 | 98.54 |
| ransomware, 5/s | 3 | 1.0 | | 6.78 | 33 of 60 | 89.75 |
| ransomware, 2/s | 3 | 0.0 | | | | 45.48 |

Times in the CSV are 1.9448, 2.9571, 3.9465, and 6.7839. File means are 68.2, 56.33, 38.67, and 33. The 2 files/second peaks are 44.33, 47.39, and 44.72.

### Fast ransomware is caught, after the damage

All five default runs reached CRITICAL and a capped score of 100, in a band of about 0.04 seconds (1.9239 to 1.9601). The first alert was written after 66 to 71 original files had already been touched. The mean is 68.2, which is 37.89% of the 180 files that mode was allowed to touch. Because the prototype does not block the writer, those files stay overwritten. Two seconds is a fast alert and a large loss. On the slow rows the percentage is a share of 60 targeted files, not of the folder of 180. The absolute counts are the ones to quote: about 56 files at 20/s, 39 at 10/s, and 33 at 5/s.

A worked window from a live session, before the score hit the cap, shows why the alert is explainable. Fifteen entropy jumps, 58 distinct paths, a rate of 36 events per second, 15 extension changes, and 14 deletes produced 82.11, HIGH, with a +10 bonus because three families were at least half-strong. The next window's reasons add to 104.6 and the stored score is 100. The cap is why a Critical alert can list more points than the number on screen. The arithmetic is in [detection_methodology.md](detection_methodology.md).

### The benign ceiling is real, and it sits just under 60

Normal activity peaked at 4.38 or 5.0, mean 4.63, LOW, with no alert in five runs. The margin to the Medium line of 30 is large.

The legitimate burst is the case that matters. All five runs peaked at 52.88, which is `round(52.875, 2)`, MEDIUM, and none alerted. The stored window has 1360 events and 330 paths in about 1.72 seconds, so the rate divisor floors at 2 seconds and the rate is 680 per second. Event rate, unique files, and baseline all take their full weights (15 + 15 + 10). Twenty temp deletes add 6. Operation mix and directory spread add 3.75 and 3.125. Entropy jumps and extension changes add nothing, because the archive extensions are excluded and the object files are too short to reach entropy 7.0. The total is 52.875.

On that window the two-family gate would already pass: volume is saturated and deletes are at 0.6. The score gate is what keeps the alert from firing. The gap from 52.875 to 60 is about seven points. That is why the threshold is 60 and not 50.

### No threshold on this window separates the slow attack from the copy

The three 2 files/second runs peaked at 44.33, 47.39, and 44.72, mean 45.48, MEDIUM, and alerted 0 out of 3. The runs lasted about 40 seconds. Sixty files at 2 per second is 30 seconds of work, so this is a finished attack that stayed under the line, not a run that was cut off.

Put the peaks on one line. The slowest ransomware tops out at 47.39. The bulk copy sits at 52.88. Any cutoff low enough to catch 44.33 also catches 52.88. Any cutoff that catches the single run at 47.39 still sits under 52.88. A cutoff that spares the copy, which is what 55 and 60 do, misses every 2 files/second run.

The threshold sweep is that fact as a table. From 55 through 85, detection stays at 0.8235 (14 of 17 ransomware-family runs) and the false-positive rate stays at 0. From 40 through 50 the false-positive rate is 0.5, because every legit run counts and none of the normal runs do. At 90, two of the three 5 files/second runs fall out (peaks 88.95 and 89.12), and detection drops to 0.7059. The operating point of 60 is inside the flat region: above the copy, below the runs that do alert, and silent on 2 files/second.

The sweep replays scores and ignores the two-family gate, so it overstates false positives for a burst that is loud in only one family. The measured legit window is not that burst. Its delete term is already a second family. At a threshold of 50 the shipped rule would have alerted on it as well. The shipped detector was not re-run at threshold 40. The 0.5 in the table is a score replay, and for this legit workload the family gate does not erase it.

### Mixed is a miss with a large margin

Mixed is labeled an attack: edits, extension changes, and deletes, spread over about 20 seconds so that only part of the work sits in any 10-second window. Detection was 0 of 5. The peaks are about 12.6, and every run is LOW. That is under the Medium line of 30. The simulator comment calls the mode borderline. The measurement says this pacing did not come close to an alert. It is a false negative against the label, and it is not a near miss.

### What 5/5 is allowed to mean

Five out of five at 40 files/second means five runs of this simulator, each with score 100 and 452 events. The rules were written for entropy jumps, `.locked` renames, deletes, and a high rate. The simulator does those things quickly. The result shows that the implementation fires on the behavior it was written for. It does not estimate a detection rate for ransomware families that were never executed. Real malware was not part of the project, and adding it would not turn a circular test into a field measurement.

## Performance

Performance here is detection delay, how many files are already damaged, and whether the engine keeps scoring when the interface stalls. CPU time and memory were not measured. There is no number in this repository for either.

### Delay grows as the burst slows, then detection stops

| Rate (files/s) | Mean detection time | Mean files before the alert | Mean peak |
|---:|---:|---:|---:|
| 40 | 1.94 s | 68.2 | 100 |
| 20 | 2.96 s | 56.3 | 100 |
| 10 | 3.95 s | 38.7 | 98.54 |
| 5 | 6.78 s | 33 | 89.75 |
| 2 | no alert | the attack still touches its 60 files | 45.48 |

The time goes up because the 10-second window fills more slowly. The file count goes down because the score crosses 60 earlier in the file list and later on the clock. At 5 files/second the level is still CRITICAL (mean peak 89.75). The level is not what fails first. At 2 files/second the score never reaches 60, so there is no detection time to report. Blank in the CSV means "no alert". It does not mean zero files were touched.

On the runs that alert, the engine is keeping up with the writer well enough that the lag is not the story. The story is the window. A score that needs a crowd of entropy jumps, renames, and deletes inside ten seconds cannot fire on the first handful of files. The default campaign analyzes 452 events and still needs about 68 files before the first alert row exists.

### The legitimate copy is the heaviest benign load we ran

Legit mode produces 1360 events and a peak of 52.88 with no sleeps between operations. The engine recorded that burst, scored it, and did not alert. That is the performance result on the false-positive side: the hottest benign workload we have is inside the Medium band, and the alert path stays quiet. The same design choice, a short window and a rate divisor that never goes below 2 seconds, is what makes 1360 events in 1.7 seconds look more dangerous than 2 files per second for 40 seconds.

### A stall used to erase the score; the fix is on the CLI path

The 0.0 score after a paused console was a performance failure with a security consequence. The engine is now separated from console writes on the CLI. Backlogged tuples are sorted by timestamp, and missed one-second ticks are closed at the tick's own time before a later event is added. Window rows store that time. They do not store "now".

What that fix does not change: the raw queue drops new events at 50,000, the UI queue drops the oldest at 1,000, and the dashboard paints at most 200 messages per 200 ms poll. Under a backlog above 500 the dashboard skips old event rows and still updates the counters. The operator can fall behind the engine while detection itself is fine. A flood large enough to overflow the raw queue can push the real burst out of the queue. The dropped-event counter is displayed. It is not itself a score.

### Detection-only means the clock keeps running after the alert

There is no process id on any event. There is nothing to suspend. The alert is a database row, a hash-chain record, a dashboard banner, and a CLI print. On the default runs the writer has already touched about 68 files by the time that record exists, and it keeps going. A response that locked the writer would need a pid first, which watchdog does not provide. A snapshot of P taken while the folder was healthy would at least keep a clean copy. Neither exists. The performance of the alert, about two seconds at 40 files/second, is therefore an upper bound on how fast a person can be told, and it is not a bound on how much of the folder survives.

## Lessons

**A short window ranks volume above intent.** The legit copy saturates the volume terms and lands at 52.875 with zero entropy jumps. The slow encryption never fills those terms inside ten seconds and lands near 45 with the entropy signal present and still too small. The security lesson is that "busy" and "encrypting" are different questions, and one 10-second sum answers the first one better. No retuning of the threshold fixes both. The change that matches the miss is a second window, on the order of 60 to 120 seconds, with counts that keep accumulating after the copy has fallen out of it. That window is not in the detector.

**Explainable rules made the miss readable.** Each alert carries the raw value and the points. The legit total can be added by hand and it matches the CSV. A model fitted to this simulator would have learned the same burst, and the test would have been the same simulator again. The circularity would have been inside weights that a viva could not unpack. Leaving the rules in one JSON file is what makes 52.88 versus 45.48 an argument instead of a percentage.

**Speed of detection is not preservation of files.** Under two seconds still means more than a third of a 180-file folder is already overwritten, and the process that did it is unidentified. A security requirement that says "alert quickly" is weaker than a requirement that says "keep a copy" or "stop the writer". This prototype meets the first and does not attempt the other two. Quoting 1.94 seconds without the 68 files overstates what the user still has.

**Evidence design and evidence integrity are different problems.** Putting D outside P is the right split for an attacker who only rewrites P, and the evaluation kept the database there. Integrity of that evidence is a hash chain over three kinds of record (`session_start`, `session_end`, `alert`), checked by a button, with the last hash printed once. The lesson from the chain tests is that detection of a quiet edit works. The lesson from the threat model is that the person who can edit D can also replace the chain. Tamper-evidence without an anchor outside the account is a detector for mistakes and for partial edits. It is not a defense against the user the threat model already gave the attacker.

**Availability of the scorer is part of detection.** The console stall is the clearest lesson in the implementation history. A correct formula scored 0.0 because the thread that owned the formula was stuck on a write the operator had paused. Separating the engine from the console, and scoring a backlog at event time, fixed that failure mode on the CLI. The general form of the lesson remains: any shared resource the engine can block on (a full queue that is handled by dropping, a log write, a lock) is a way to blind the score. The dropped-event counter is the honest leftover. It tells the operator the window is incomplete. It does not fill the window back in.

**The order of a Windows path check matters.** Following the junction and then asking whether the result is a junction answers a different question from the one the operator asked. The unresolved `lstat` walk is the finding. The leftover TOCTOU race is the limit of a check that runs once at start. The simulator still resolves first, which is a reminder that a second path checker in the same repository can reintroduce the bug the first one fixed.

**Canaries and the campaign answer different questions.** The floor of 70 is real, and the unit tests show a lone canary alerts. The campaign's detection rates are entirely from volume, entropy, renames, and deletes. Reporting "the system, including canaries, caught 5/5" would attach a control that never fired to a result that did not need it. The lesson for the next experiment is to have a scenario that touches a decoy and a scenario that deliberately skips them, and to keep those rows separate.

**A safe test harness is part of the security work.** The simulator is not ransomware, and it is still able to destroy a folder the operator points it at. The guards that matter are the ones the code actually runs: refuse a shallow path and the personal roots, refuse a non-empty folder with no marker, take backups only at setup and outside P, and abort ransomware mode with exit code 3 when a backup hash does not match. Every stored evaluation row restored with zero failures. That is a property of the experiment, and it is the reason the file-loss numbers can be discussed at all. An earlier simulator took backups after a previous mode had already edited the files, so restore verified the wrong bytes. Measuring detection on a harness that cannot put the folder back is not a measurement you can trust twice.

**Five identical runs are a stability check.** Every legit row is 52.88 and 1360 events. Every default ransomware row is 100 and 452 events. Setup places files with seed 42. The workload shape dominates the clock seed used at run time. The lesson is to say "the harness repeated" and to stop there. A confidence interval on 5/5 of one script would dress up a unit test as a field study.

## What the analysis will not conclude

SafeVault detects a fast, in-folder burst of the kind its rules describe, explains the score, and keeps an evidence trail that shows a partial edit. On this simulator that burst is caught in about 1.9 seconds, after about 68 files, with no false positive on the normal workload or on the legitimate copy.

SafeVault does not detect the slow version of the same burst. It does not stop the writer. It does not name the process. It does not survive being killed. It does not notice a full rewrite of its own log. The threshold of 60 is the right operating point for the scores we measured, and it is also the point that leaves 2 files per second on the benign side of a bulk copy. That inversion is the result. The useful outcome of the project is that inversion, written down with the file counts beside the times, and a list of what would have to be built before the claim got any wider.

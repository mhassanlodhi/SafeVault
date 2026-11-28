# Viva cheat sheet

Short answers. The numbers are the default config and the CSVs. If a question needs the arithmetic, [detection_methodology.md](detection_methodology.md) has it.

### 1. What is SafeVault?

A user-mode Python prototype that watches one folder and scores file behavior over 10 seconds. It raises an alert with reasons when the score and the family rule say so. It does not block the writer, scan signatures, or restore files. It is not an antivirus and not an EDR.

### 2. What did you decide is out of scope?

Kernel malware, anything that kills or edits SafeVault itself, file activity outside the chosen folder, network detection, and detection before a file in that folder changes. Also recovery. The simulator can restore its own test folder. SafeVault cannot restore a victim.

### 3. Why watchdog, and not a minifilter?

The project had to run as a normal Python program on Windows, with `watchdog` and `pytest` as the only dependencies. A minifilter is a kernel driver: a different skill set, a signing problem, and a much larger chance of damaging the machine. Watchdog is enough to see create, modify, rename, and delete in one folder. The cost is no process id, user-mode only, and a queue that can drop events. A minifilter or ETW is the documented next step, not this submission.

### 4. Why not machine learning?

There is no real ransomware corpus here. The only attacks are the simulator, which we wrote. Fitting Isolation Forest or a decision tree to those runs would learn the simulator, and the test would be the same simulator again. The rule score is a sentence: each reason has a raw value and the points. A forest does not give that sentence. The weights live in one JSON file. A model next to the rules, trained on something else, is future work.

### 5. Why entropy?

Encryption turns structured bytes into bytes that look random. Shannon entropy of English text in our test sits between 3.5 and 5.0. A 64 KB random buffer sits between 7.9 and 8.0. The jump test asks for entropy at least 7.0 and a rise of at least 2.0 from the cached sample (or a new file whose extension is not on the compressed list). It is the heaviest term, weight 25, because it is the closest thing we have to "the content changed character", not just "the folder got busy".

### 6. What is wrong with entropy on zip and jpeg files?

They are already near 8 bits per byte. A brand-new `.zip`, `.jpg`, `.docx`, `.pdf`, and the other extensions in `compressed_exts` do not count as a jump when we have no older sample. That is why the unzip-like half of the legit workload did not move `n_entropy_jump` (it was 0 on the stored legit window). The exclusion is only for the no-previous case. We also only read the first 65536 bytes, and a very short random file cannot reach 7.0 at all.

### 7. Why canary files?

They are a high-confidence signal that does not need a crowd of other events. Three decoys, hashes in `D\canaries.json`. A hit forces the score to at least 70 and skips the two-family requirement. They fire on delete, rename, or a modify whose SHA-256 changed. They do not fire on a read or on an attribute-only modify. They only help if the attacker touches them. Our evaluation never touches them: `canary_hit` is false on every row. The unit tests cover the trigger rules.

### 8. Why a hash chain, if SQLite already stores the alert?

SQLite is convenient and easy to edit. The chain makes an edit of `audit.log` visible: each line's hash covers the previous hash and the canonical JSON. Changing one byte, deleting a line, or reordering lines fails `verify_log` at a sequence number. The dashboard button runs that check. The chain does not prevent the edit. Someone who rewrites the whole file and replaces the final hash will verify as clean. The CLI prints that hash on exit so a person can copy it. Nothing anchors it off the box. The database itself is not in the chain.

### 9. What if ransomware kills SafeVault?

Detection stops. The process is the same user, with no service and no restart. Evidence already flushed to D survives only if the attacker does not delete D too. Placing D outside P beats an attacker that only encrypts P. It does not beat an attacker that looks for `%LOCALAPPDATA%\SafeVault`. That case is out of scope, and it is still a real residual risk. We do not claim the monitor stays up.

### 10. How would you evade your own detector?

Stay outside P. Or stay inside P and go slower than the legit bulk copy: at 2 files/s our own simulator peaked around 44–47 and never alerted, while the legit copy peaked at 52.88. Or skip the three canaries. Or encrypt only past the first 64 KB, or hide ciphertext in extensions on the compressed list. Or kill the process, or rewrite `audit.log` completely, or overflow the 50,000-slot queue. I would not claim any of those are hard.

### 11. Why does slow ransomware score below a bulk copy?

Because the score is one 10-second window. The legit mode throws 1360 events and 330 paths into about 1.7 seconds, the rate divisor is floored at 2 seconds, and rate, unique files, and baseline all hit their caps: 52.875 points, no entropy required. At 2 files/s a 10-second slice only contains on the order of 20 files, and the measured peaks are 44.33, 47.39, and 44.72. No cutoff catches 44 and rejects 53. Longer windows (60–120 seconds) with cumulative counts are the fix, and they are not built.

### 12. Walk through the legit score.

1360 events, 330 files, 20 deletes, 0 entropy jumps, 0 renames, 7 directories, span about 1.72 s so the rate is 1360/2 = 680. Points: rate 15, unique files 15, baseline 10, deletes (20−5)/25 × 10 = 6, op mix 0.75 × 5 = 3.75, directories (7−2)/8 × 5 = 3.125. Total 52.875, which the CSV rounds to 52.88. Volume and delete are two families, so the family gate would pass and the score gate does not. MEDIUM, no alert.

### 13. Why is the alert threshold 60, and why a second gate?

60 is the bottom of HIGH. The sweep from 55 to 85 detects 14 of 17 ransomware-family runs (0.8235) with a false-positive rate of 0, because legit stops at 52.88 and the 2 files/s runs stop at about 45. At 40–50 the slow runs start to count and so does every legit run (false-positive rate 0.5). The two-family rule (two families at f ≥ 0.3, or a canary) stops a one-family burst, such as deletes alone, from alerting on a high score. On the measured legit window the second family is already active, so for that window the score is what saves us, not the family rule. The sweep ignores the family rule, so it overstates false positives for a one-family burst. It does not invent the legit peak.

### 14. What are P, D, and S?

P is the folder we watch. D is the evidence folder, default `%LOCALAPPDATA%\SafeVault`, and it must not be inside P or contain P. S is the simulator's sibling folder `P_sv_sim`: backups, manifest, op log, and the first-malicious timestamp. S is outside P so the watcher does not see the backups. The only files SafeVault itself creates in P are the canaries. The marker `.safevault_testdir` is the simulator's.

### 15. Does `validate_target` check the marker?

No. It checks the path shape: exists, not a drive root, not a system directory, at least three components, not home or Desktop or Documents or Downloads, and no reparse point on the chain it walks after `resolve`. `setup` writes the marker. `run` and `restore` call `require_marker`, and they also require the sim directory and `manifest.json`. A marker file with no `P_sv_sim` is still rejected. The unit test `test_validate_target_rejects_directory_without_marker` is named for that distinction: `validate_target` accepts the unmarked directory, and `require_marker` exits 2.

### 16. What does the dashboard show after the attack?

The big number is the live 10-second window. When the burst ages out, the panel goes back to Low. Alerts stay in the list and in the `alerts` table. In a stored session the later windows of the same attack scored 98.28, 94.69, 76.17, then 5.00, and the alerts were still there. Do not read a Low panel a few seconds later as "it missed".

### 17. Why did a paused console once score a real burst as 0?

The engine thread blocked on a console write. PowerShell text selection blocks that write. When the thread continued, it scored the backlog against the wall clock, the events were older than 10 seconds, and the score was 0.0. Now the engine never prints. The CLI logs through a `QueueHandler` and a `QueueListener`. Backlogged events are scored at their own timestamps. The dashboard process still uses `basicConfig`, so this fix is the CLI path.

### 18. How do you stop a junction, and what race is left?

We `lstat` each component of the unresolved path before anyone calls `resolve`. `resolve` on Windows follows the junction, which is why the old order missed it. A junction fails, and the error names the component. The race that remains: swap the junction in after the check returns. We do not re-check. The simulator still resolves first; that is a weaker, separate guard.

### 19. What does 5/5 actually mean?

Five runs of our simulator at 40 files/s all alerted, in about 1.9 seconds, after about 68 files. The runs are almost identical (score 100 and 452 events every time), so five is not a statistical sample. It shows the detector fires on the behavior we coded. It does not measure real ransomware. Mixed, which we also labeled an attack, was 0/5 at a peak of about 12.6, LOW. That one is a false negative, and it was not close to the threshold.

### 20. Why will you not say the system is secure?

Because the slow attack scores under a normal bulk copy, canaries are optional for the attacker, there is no process id, killing the process ends detection, the audit chain can be rewritten, the queue can drop events, and D is writable by the same user. The rules are publishable, so they can be paced. The useful outcome is a measured miss at 2 files/s and a written list of what we would build next, not a percentage that sounds finished.

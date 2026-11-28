# Demo script

Run this from the project root (the folder that contains `run_gui.py` and `simulator/`). Use a folder created for the demo. The example path is `C:\SafeVaultDemo\P`. Its parent has to exist before `setup`.

Do the setup **before** you press Start. The engine's first scan should see the original low-entropy files, and `run` refuses a folder with no marker. The live story after that is the one in the project definition: quiet, then ransomware, then the legit burst, then the audit log, then restore, then the numbers.

Have [results.md](results.md) and [threat_model.md](threat_model.md) open in a second window. A full evaluation takes about 11.4 minutes (the stored `run_duration_s` values add up to 683.5 seconds). For the viva, show the CSVs that are already in `evaluation/results/`, and run the unit tests live.

## 0. Create the test folder

Say:

> The simulator will only run in a directory it has marked. I am not pointing it at Documents or the Desktop. The parent folder has to exist first. `setup` creates `P` and takes every backup immediately, into a sibling folder the monitor does not watch.

```text
mkdir C:\SafeVaultDemo
python simulator/simulator.py setup --dir C:\SafeVaultDemo\P --files 200
```

Expect: `setup: created 200 files in ...` and a line naming `C:\SafeVaultDemo\P_sv_sim`.

If the parent is missing, setup stops with `Parent directory does not exist` and creates nothing. That is the check to mention if someone asks what happens when the path is wrong.

## 1. Start SafeVault

Say:

> This is a behavior monitor for one folder. It is not an antivirus. It will not stop a process. The number on the panel is the score of the last 10 seconds, and it will fall back to Low after a burst. The alert list is what keeps the history.

```text
python run_gui.py --dir C:\SafeVaultDemo\P --data-dir C:\SafeVaultDemo\D
```

Press **Start**. The status line becomes **ACTIVE**. The risk panel starts at Low, 0/100. D is `C:\SafeVaultDemo\D`, outside P, which is where `safevault.db`, `audit.log`, and `canaries.json` go.

`--dir` only fills the box. If you start `run_gui.py` with no arguments, browse to `C:\SafeVaultDemo\P` and press Start. Do not browse to `P_sv_sim`.

## 2. Normal mode stays Low

Say:

> Normal mode is a handful of edits, three new files, and two renames that keep the same extension, with pauses. The evaluation peaked around 4.6 to 5, which is Low. I do not expect an alert.

```text
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode normal
```

Expect: the activity table moves a little. The panel stays **Low**. The alert list stays empty. The run summary says `first_malicious_ts.txt: (not written — no malicious ops in this mode)`.

If a late event is still in the window, wait a few seconds and the panel settles. The pauses keep the rate under the band that starts at 5 events per second. The stored normal runs peaked at 4.38 or 5.0.

## 3. Ransomware mode alerts

Say:

> This is not encryption. The simulator overwrites a file with random bytes and renames it to `.locked`, or it writes the `.locked` file and deletes the original. Random bytes have entropy near 8. The text we just scanned was near 4. That jump, plus the rename and the delete, is what the score is built from. The evaluation at 40 files per second alerted 5 out of 5, in about 1.9 seconds, after about 68 files.

```text
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode ransomware --rate 40
```

`--rate 40` is what the evaluation and the end-to-end test use. If you leave `--rate` off, the simulator defaults to 30, which is a different experiment. Do not quote the CSV times for a rate you did not run.

Expect, while the run is going:

- The panel climbs through High into **Critical**. The stored evaluation runs all reached 100.
- A non-modal banner, and a new row in **Recent alerts**.
- The detail pane lists reasons. You want to point at three of them: an entropy jump, extension-changing renames, and deletes. A multi-family bonus line is there once three families are strong. Canary should say **no**. The scenarios do not touch the decoys.
- After the burst leaves the 10-second window, the panel falls back toward **Low**. The alert row stays. Say that out loud so it does not look like a bug.

A worked window from a real session scored 82.11 on the first alerting tick (15 entropy jumps, 15 extension changes, 14 deletes) and 100 on the next tick. That 100 is a cap: the reason points on that next window add to 104.6. Your demo numbers will not match those digits exactly. The shape should: High or Critical, reasons, canary no, then the panel returns to Low.

## 4. Legit mode is Medium and does not alert

Say:

> This is a bulk copy, a small unzip-like burst of zip and image files, and a build that writes object files and deletes temps. It is supposed to be loud and legitimate. In the evaluation every run peaked at 52.88, which is Medium, under the alert line of 60. Entropy stays at zero because the archive extensions are excluded and the object files are tiny.

```text
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode legit
```

Expect: the panel moves to **Medium** while the burst is inside the window. It can sit in the low 50s. **No new alert.** Then it falls back to Low. The ransomware alert is still in the list.

If someone asks why this can score higher than a slow encryption: at 2 files per second the same detector peaked around 44 to 47 and did not alert. A 10-second window thinks the copy is worse. That is the main negative result.

## 5. Show the evidence, then verify the log

Say:

> The alert is not only a color. This pane is the level, the score, how many files and events were in the window, and the reason for each indicator. I am going to check the audit log before I touch it. Each line is hashed with the previous line. A clean chain says OK.

Click the ransomware row. Read one reason aloud.

Click **Verify audit log**.

Expect a dialog that says **OK**.

The file you will tamper is `C:\SafeVaultDemo\D\audit.log`. Say the path so it is obvious the evidence is not inside P.

## 6. Tamper one byte and verify again

Say:

> The chain detects tampering. It does not prevent it. I am changing one byte. Verification should fail at that record. If I rewrote the entire file and every hash, this check would pass, which is why the last hash has to be copied somewhere else. The program only prints it. It does not store a trusted copy.

Leave the dashboard open. In an editor, change one character of a hash or a payload line in `C:\SafeVaultDemo\D\audit.log` and save.

Click **Verify audit log** again.

Expect an error dialog. For a changed byte inside a record it reads:

```text
First tampered record (seq N):
hash mismatch at seq N
```

`N` depends on which line you edited. The unit test `test_edit_one_byte_fails_at_correct_seq` locks the same behavior. Do not "fix" the file by hand during the demo. The failure is the point. A later run can use a fresh `--data-dir` if you need a clean chain.

## 7. Restore the folder

Say:

> I stop the monitor first, so the restore copies are not scored as a new burst. Restore copies the backups taken at setup and checks SHA-256. I expect 200 restored and 200 verified, because setup used `--files 200`. Those are the simulator's sample files. SafeVault's canaries are removed when monitoring stops; they are not part of this count.

Press **Stop** on the dashboard.

```text
python simulator/simulator.py restore --dir C:\SafeVaultDemo\P
```

Expect:

```text
200 files restored, 200 verified, 0 failures
```

If you see a non-zero failure count, do not claim success. The usual cause in this project was a backup taken after an earlier mode had already edited the files. The current simulator takes backups only in `setup`, and ransomware mode aborts with exit code 3 if a backup hash does not match.

`run` or `restore` on a folder with no marker exits 2 and prints that the marker is missing. `validate_target` would still have accepted the path. Mention that if an examiner asks which function actually checks the marker: `require_marker`, called by `run` and `restore`, not `validate_target`.

## 8. Tests and the results table

Say:

> The unit tests do not need the demo folder. They use temporary directories. The end-to-end test is the same story as just now, automated, with 120 files and a 15-second limit on detection time. I will not re-run the whole evaluation in the room. The stored runs took 683.5 seconds, and the tables are already written.

```text
pytest -m "not e2e"
```

If there is time:

```text
pytest -m e2e
```

Open `evaluation/results/summary.csv` and point at four cells:

- `ransomware`: detection rate 1.0, mean time 1.9448 s, mean 68.2 files, 37.89% of 180, mean score 100.
- `normal`: false-positive rate 0.0, mean peak 4.63.
- `legit`: false-positive rate 0.0, mean peak 52.88.
- `ransomware_rate2`: detection rate 0.0, mean peak 45.48. Say the file-count cell is blank because there was no alert, and that 45 sits under the legit peak of 52.88.

Then `threshold_sweep.csv`: from 55 to 85 the detection rate stays 0.8235 and the false-positive rate stays 0. At 40 to 50 the false-positive rate is 0.5 because legit scores about 53. That is why the threshold is 60. The sweep ignores the two-family gate, so it is a worse false-positive story than the real rule for a one-family burst. On the legit window we measured, deletes already open a second family, so the score is what keeps that one under the line.

Say the caveat in one sentence:

> Five out of five means five runs of our own simulator, almost identical to each other. It does not mean five families of real ransomware.

## 9. Threat model and limitations

Say, from [threat_model.md](threat_model.md) and [limitations_and_evasion.md](limitations_and_evasion.md), in this order. Do not add a claim that is not in those pages.

1. **Attacker.** Same machine, same user, able to write P. We do not model a kernel driver or a stolen admin account.
2. **Boundary.** P is untrusted. D is outside P so a wipe of the folder does not wipe the database. D is still writable by that same user.
3. **Out of scope.** Killing SafeVault, editing D, working in a different folder, the network, and anything that happens before a file in P changes.
4. **The miss we measured.** Two files per second scores below a bulk copy. No 10-second threshold fixes both.
5. **The races we know about.** A junction swapped in after the path check. A full rewrite of the hash chain. A queue that drops events after 50,000. Entropy that only sees the first 64 KB, and ignores new compressed files.
6. **Close.** We detect a fast, noisy, in-folder burst, and we can show why. We do not detect a slow one, and we do not stop either of them.

If the demo folder should be removed afterward, stop the dashboard, then delete `C:\SafeVaultDemo`. Do not delete `%LOCALAPPDATA%\SafeVault` unless you mean to: that is the default data directory from other runs, and this demo used `C:\SafeVaultDemo\D` instead so the tamper would not touch it.

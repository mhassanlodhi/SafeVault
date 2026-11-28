# Test plan

The tests answer two different questions.

1. **Unit tests** (`pytest -m "not e2e"`). Given a synthetic event list or a temporary folder, does this function follow the contract? No real user directory is used. `tests/conftest.py` builds events in memory and loads the default config.
2. **End-to-end and evaluation.** On a temporary folder, does the running app stay quiet on normal mode and alert on the simulator's ransomware mode? The evaluation repeats that idea across modes and rates and writes the CSVs.

`tests/manual_backlog_check.py` is a third thing: a script you run by hand. Pytest does not collect it.

## How to run

From the project root (the directory that contains `pytest.ini`, which sets `pythonpath = .` and `testpaths = tests`):

```text
pytest -m "not e2e"
pytest -m e2e
python tests/manual_backlog_check.py
python evaluation/run_experiments.py --sweep
```

`pytest.ini` defines one marker, `e2e`. Only `tests/test_e2e.py` uses it. The e2e test starts `SafeVaultApp` and the simulator, so it takes longer than the unit tests.

The evaluation defaults are `--runs 5` for `normal`, `ransomware`, `mixed`, and `legit`, and `--slow-runs 3` for `ransomware_rate20`, `ransomware_rate10`, `ransomware_rate5`, and `ransomware_rate2`. It refuses any scenario name outside that list. It writes `evaluation/results/results.csv` and `summary.csv`. `--sweep` also writes `threshold_sweep.csv`.

## Scenario table

The simulator modes are the scenarios. The evaluation always calls `setup --files 180` inside a fresh temporary directory. For the four base scenarios it then calls `run --rate 40`. Only ransomware mode sleeps to that rate. The slow rows call `run --mode ransomware --rate <20|10|5|2> --max-files 60`.

| Scenario | What the simulator does | What a pass looks like |
|---|---|---|
| normal | About 5 appends, 3 new text files, and 2 renames that **keep** the extension, with a 0.5–2 s pause between operations. No `first_malicious_ts.txt` | No alert. Peak stays LOW |
| ransomware | For each file, either overwrite with `os.urandom` and rename to `.locked`, or write `<name>.locked` and delete the original. Then write `README_SAFEVAULT_TEST.txt`. Not real encryption. Default evaluation rate 40 files/s, up to the manifest | An alert at HIGH or CRITICAL. `first_malicious_ts.txt` exists |
| ransomware at 20 / 10 / 5 / 2 files/s | The same ransomware mode, capped at 60 files | Measured, not assumed. At 20, 10, and 5 the stored runs all alerted. At 2 none did. See [results.md](results.md) |
| mixed | About 20 appends, 10 renames onto a `.mixed` suffix, and 5 deletes, spread over about 20 seconds (`delay = 20 / number of ops`). The code comment calls this borderline. It does write `first_malicious_ts.txt` before the first modify, rename, or delete | The evaluation **labels** mixed as an attack (`_is_attack`). A miss is a false negative against that label. The stored runs scored about 12.6 and did not alert |
| legit | Under `P\legit_workload\`: 150 text creates, 60 creates with `.zip` / `.jpg` / `.png`, 100 `.obj` creates and rewrites, 20 temp creates and deletes. No pacing sleeps | No alert. Peak may be MEDIUM. The stored peak is 52.88 |

`STOP_SIM` in the parent of P makes a mode return early. The evaluation does not use it.

Ransomware mode will not refresh backups. If `S\backup` does not match the manifest it exits 3. That check exists so a backup taken after an earlier mode had edited the files cannot be treated as the original.

## Unit tests

| File | Tests | What they lock down |
|---|---|---|
| `tests/test_config.py` | `test_valid_load_defaults`, `test_valid_load_from_file`, `test_missing_keys_use_defaults`, `test_weights_not_summing_to_100_fall_back`, `test_negative_numbers_rejected`, `test_config_sha256_stable` | Defaults: window 10, critical level 85, alert threshold 60, weights sum to 100. A partial file keeps the other defaults. Bad weights restore the indicator block. Negative window and tick are rejected. The config hash is 64 hex characters and stable |
| `tests/test_entropy.py` | `test_all_zero_bytes_near_zero`, `test_random_64kb_near_max`, `test_english_text_mid_range`, `test_read_sample_missing_returns_none`, `test_read_sample_locked_returns_none`, `test_empty_bytes_zero` | Zeros and empty input are entropy 0. 64 KB of `os.urandom` is in [7.9, 8.0]. English text is in [3.5, 5.0]. A missing file and an exclusively locked file return `None` instead of raising |
| `tests/test_pathsafety.py` | `test_rejects_drive_root`, `test_rejects_nonexistent`, `test_rejects_file`, `test_rejects_symlink_or_junction`, `test_rejects_data_dir_inside_protected`, `test_accepts_normal_temp_dir`, `test_is_inside_not_fooled_by_dotdot` | Drive roots, missing paths, and files are rejected. A junction (via `mklink /J`) and a path whose parent is that junction are rejected by name. D inside P is rejected. `..` does not make a sibling look inside the parent |
| `tests/test_canary.py` | `test_attribute_only_modify_does_not_trigger`, `test_content_change_triggers`, `test_rename_triggers`, `test_delete_triggers`, `test_reading_file_does_not_trigger` | Hash match: no trigger. Appended bytes: trigger. Rename and delete: trigger. A read, and a `created` event, do not |
| `tests/test_features.py` | `test_window_pruning_drops_old_events`, `test_canary_events_do_not_inflate_volume` | An event older than the window is gone. A canary event sets `canary_hit` and does not add to `n_events` |
| `tests/test_detector.py` | `test_three_normal_edits_low`, `test_ransomware_burst_critical`, `test_bulk_copy_low_entropy_no_alert`, `test_unzip_like_compressed_high_entropy_no_alert`, `test_forty_deletes_only_no_alert_without_canary`, `test_canary_alone_alerts`, `test_boundary_levels`, `test_canary_does_not_inflate_volume_counts` | Three edits stay under 30 with no alert. 120 modify-plus-rename events with entropy 7.9 (previous 3.5) inside 10 s score at least 85 and alert CRITICAL. 200 low-entropy creates stay under 60. 80 high-entropy `.zip` creates produce `n_entropy_jump == 0` and no alert. 40 deletes do not alert (that window scores 33.82, with volume and delete both active). A synthetic score of 80 with one family does not alert, and the same score with a canary does. A canary alone scores at least 70 and alerts. Levels: 29 LOW, 30 MEDIUM, 59 MEDIUM, 60 HIGH, 84 HIGH, 85 CRITICAL. Five canary events leave `n_events` at 0 and the score at least 70 |
| `tests/test_alerts.py` | `test_debounce_one_alert_across_continuous_attack`, `test_rearm_after_quiet_period`, `test_escalation_produces_second_alert` | Thirty ticks at score 75 produce one HIGH alert. After `rearm_quiet_seconds` (15) below the rule, a new HIGH alerts again. A second tick at the same HIGH level is suppressed; a rise to CRITICAL alerts immediately |
| `tests/test_storage_chain.py` | `test_parameterized_insert_survives_sql_injection_path`, `test_hash_chain_verifies`, `test_edit_one_byte_fails_at_correct_seq`, `test_deleting_a_line_fails`, `test_reordering_lines_fails`, `test_chain_resumes_after_reopening` | A path containing SQL is stored as data. A clean chain verifies. Changing one byte fails at that sequence with `hash mismatch`. Deleting a line fails. Reordering lines fails. Reopening the log continues the sequence |
| `tests/test_simulator_guards.py` | `test_validate_target_rejects_drive_root`, `test_validate_target_rejects_windows`, `test_validate_target_rejects_directory_without_marker`, `test_validate_target_accepts_setup_directory`, `test_safe_join_rejects_dotdot`, `test_safe_join_rejects_absolute` | `C:\` and `C:\Windows` are rejected. **`validate_target` accepts a directory that has no marker.** `require_marker` on that directory exits with code 2. After `setup`, the marker `.safevault_testdir` exists and `validate_target` returns the resolved path. `safe_join` rejects `..` and an absolute path |

## End-to-end test

`tests/test_e2e.py`, `test_e2e_normal_then_ransomware` (marker `e2e`):

1. Create `P` and `D` under the pytest temp root.
2. `setup --files 120`.
3. Start `SafeVaultApp` and wait until `status()["active"]` is true (up to 10 s).
4. `run --mode normal`. After the engine queue drains, the `alerts` table must be empty.
5. `restore`. Exit code 0.
6. `run --mode ransomware --rate 40`. A HIGH or CRITICAL alert must show up within 30 s.
7. Detection time is the first such alert timestamp minus `S\first_malicious_ts.txt`. It must be greater than 0 and less than 15 s.
8. Stop the app, `restore` again, and require `0 failures` in the restore output.
9. `safevault.db` and `audit.log` must be in D and must not be in P. `verify_log` must return success.

## Manual backlog script

`python tests/manual_backlog_check.py` patches `SafeVaultApp._take_raw_batch` so the first read blocks. It queues 200 events while the engine is held, releases it, and checks the database. The point of the script: a delayed burst must be stored with the burst's timestamps and a high score, not scored at the moment the consumer woke up (the failure that produced a 0.0). Canaries are turned off in the temporary config it writes, so deploy does not add extra files.

## Metric definitions

The evaluation computes these. The names match the CSV headers.

**Detection rate.** For an attack scenario (`ransomware`, `mixed`, and the four `ransomware_rate*` names), the fraction of runs whose `alerts` table was non-empty. `summary.csv` leaves this cell blank for `normal` and `legit`.

**False-positive rate.** For `normal` and `legit` only, the fraction of runs that produced any alert. Attack rows leave this cell blank. Mixed is not counted as a false positive; a mixed run that stays silent is a missed detection (detection rate 0).

**Detection time.** First alert timestamp minus the float in `S\first_malicious_ts.txt`. The simulator writes that file, with `flush` and `fsync`, immediately before its first malicious modification (ransomware mode, and mixed mode before the first edit, rename, or delete). The cell is blank when there is no alert, or when that file was not written. It is not zero.

**Files affected before detection.** The number of **distinct original manifest files** that have a malicious operation at a timestamp `<=` the first alert. Malicious operations are `overwrite`, `edit`, `rename`, `rename_locked`, `rename_ext`, `create_locked`, and `delete`. `create_note` (the README the simulator drops) is ignored. A rename is mapped from the new path back to the old path, and a trailing `.locked` is stripped, so an overwrite followed by a rename to `.locked` counts as **one** file. The same is true of create-`.locked` plus delete. The cell is blank when there is no alert. Blank is not zero: the run did not detect, so "files lost before the alert" is undefined.

An earlier version of this metric counted both paths and double-counted the file. The function `_originals_touched` in `evaluation/run_experiments.py` is the fix. The CSVs in `evaluation/results/` were produced with that definition.

**Percent of targeted files.** `files_before_detection / files_targeted * 100`, rounded to 2 decimals. `files_targeted` is how many distinct originals had a malicious op by the end of the run. On the slow scenarios only 60 files are targeted (`--max-files 60`) while `files_total` is still 180. A percentage of those 60 is easy to misread as a percentage of the folder. Use the percentage for the default ransomware row (180 targeted). Quote the absolute file counts for the slow rows.

**Events analyzed.** `SELECT COUNT(*) FROM events` for that run's database, including canary events if any had been stored. In these CSVs the canary flag on alerts is false for every run.

**Max score and max level.** The highest score and the highest level seen on any alert row or any window row. Level order is LOW < MEDIUM < HIGH < CRITICAL.

**Restore ok.** True when `restore` exits 0 and its stdout contains `0 failures`.

## How an experiment run is put together

`run_one` in `evaluation/run_experiments.py`:

1. `tempfile.mkdtemp` with a prefix `sv_eval_<scenario>_<run>_`. P is `<base>\P`, D is `<base>\D`. The simulator then creates S beside P. No user path is accepted. Subprocess calls use an argument list, never `shell=True`.
2. `setup --dir P --files 180`.
3. `SafeVaultApp(P, data_dir=D).start()` and wait until it reports active (up to 10 s).
4. Run the scenario (timeout 300 s).
5. Wait until the raw queue is empty and `engine_lag_seconds < 1`, then keep waiting through a quiet tail of 8 s so a late tick is not cut off.
6. `app.stop()`, read `D\safevault.db` (alerts, windows, event count) and `S\first_malicious_ts.txt`, `S\manifest.json`, `S\ops.jsonl`.
7. `restore`. Record `restore_ok`. Delete the temporary base in a `finally` block even when a step failed.

The per-window scores are kept in memory only long enough for `--sweep`. They are not a column in `results.csv`. After the run, the temporary database is deleted. The feature breakdowns used in [detection_methodology.md](detection_methodology.md) come from a separate live session's `windows` table, not from these deleted evaluation databases.

## Threshold sweep

`run_sweep_from_results` replays the in-memory window scores at thresholds 40, 45, …, 90.

- Detection denominator: ransomware plus the four slow rates. **Mixed is not included.** That is 5 + 3 + 3 + 3 + 3 = 17 runs.
- False-positive denominator: normal and legit. That is 10 runs.
- A run counts when **any** of its window scores is `>=` the threshold.

The sweep does not apply `min_families`. The comment in the source says it is an approximation. Consequences are discussed in [results.md](results.md).

## What this plan does not cover

- Real ransomware binaries. They are not part of the project and must not be introduced to "improve" the test.
- Canary hits during the evaluation. The scenarios do not touch canaries. Coverage is the unit tests and manual runs.
- A statistical claim. Setup uses `random.Random(42)` for file contents and paths. A `run` uses the clock as its seed unless `--seed` is passed, but the workloads are fixed patterns, and the stored runs are almost copies of each other (every legit run peaks at 52.88, every default ransomware run peaks at 100 and analyzes 452 events). Three or five runs of that kind do not estimate a confidence interval. They show that the harness is stable.

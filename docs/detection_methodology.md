# Detection methodology

SafeVault does not recognize malware by name. On each tick (once a second while the queue is idle; a backlog is scored at event time) it looks at the file events from the last 10 seconds and adds up eight weighted indicators, plus a bonus when several kinds of activity are strong at once, plus a floor when a canary file is touched.

Every number in this section is taken from `config/default_config.json` unless it is marked as a measured result. The measured windows are real `windows` rows (their `features_json`), and the campaign numbers are the CSVs in `evaluation/results/`.

## Window

| Knob | Value | Role |
|---|---|---|
| `window_seconds` | 10 | Events older than this are dropped before the score |
| `tick_seconds` | 1 | How often an idle engine scores the window |
| `min_effective_window` | 2 | The divisor for events-per-second is never smaller than 2, and never larger than 10 |
| `baseline.events_per_sec` | 0.5 | Fixed "quiet folder" rate. It is not learned from the user |

`events_per_sec = n_events / clamp(window_end - window_start, 2, 10)`.

`window_start` and `window_end` are not only the first and last event. The code starts both at the tick time, then takes the minimum with each event time and the maximum with each event time. On a normal tick every event is already in the past, so the span runs from the earliest event still in the window up to the tick. If that span is under 2 seconds the divisor is still 2. That is why a short, huge copy looks extremely fast. A span longer than 10 seconds is divided by 10. Events with a timestamp strictly older than the tick minus 10 seconds are pruned first. When the window has no volume events, the span is the full 10 seconds and the counts are zero.

Canary events set `canary_hit` and are then skipped. They do not increase `n_events`, `unique_files`, the rate, or the deletes.

## Entropy

`shannon_entropy` is the usual Shannon entropy in bits per byte over the sample. Empty input returns 0.0. The sample is the first `entropy.sample_bytes` bytes of the file, which is **65536**. A missing, locked, or vanished file makes `read_sample` return `None`. That event has no entropy, and the engine does not crash.

An event counts as an entropy jump when both of these are true:

1. `entropy >= entropy.high_threshold` (**7.0**).
2. Either `entropy - entropy_prev >= entropy.min_jump` (**2.0**), or there is no previous value **and** the extension is not in `entropy.compressed_exts`.

The compressed-extension list is:

`.zip`, `.7z`, `.rar`, `.gz`, `.jpg`, `.jpeg`, `.png`, `.gif`, `.mp3`, `.mp4`, `.mkv`, `.docx`, `.xlsx`, `.pptx`, `.pdf`.

On a rename, entropy is computed from the **new** path, and `entropy_prev` is the cached value of the old path.

The initial scan (at most `max_initial_scan_files` = 2000 files, cache capped at `max_tracked_files` = 50000) fills that cache so the first real write has something to be compared with. The scan does not follow symlinks or junctions.

Unit checks in `tests/test_entropy.py`: 4096 zero bytes score 0, a 64 KB random buffer scores between 7.9 and 8.0, and a block of English text scores between 3.5 and 5.0. So the threshold 7.0 sits above prose and next to encrypted or compressed bytes.

**Caveat for compressed and media files.** A `.zip` or `.jpg` is already near 8 bits/byte. Creating one, with no previous sample, does **not** count as a jump, because the extension is on the list. That is intentional: unzipping an archive must not look like encryption. The exclusion applies only when there is **no** previous entropy. If SafeVault already has a sample and the new sample is still ≥ 7.0 and at least 2.0 higher, the jump counts even for those extensions.

A second caveat is sample length. Entropy of a very short random buffer cannot reach 7.0 (32 distinct bytes top out at 5 bits/byte). The legit workload writes 32-byte and 48-byte `.obj` files. Those are not on the compressed list, and they still did not register as jumps in the stored legit window (`n_entropy_jump` was 0).

A third caveat: only the **first** 65536 bytes are read. Encryption that leaves that prefix low-entropy is invisible to this indicator.

## Indicators

Normalization for every indicator, from `Detector._norm`:

```text
f = clamp( (x - lo) / (hi - lo) , 0, 1 )
points = weight * f
```

`x` below `lo` gives 0. `x` above `hi` gives the full weight. The weights sum to 100 (25+15+15+15+10+10+5+5).

Families used by the bonus and by the alert rule:

| Family | Which indicators feed it |
|---|---|
| entropy | `entropy_jump` |
| volume | `event_rate`, `unique_files`, `baseline_deviation` (the family's `f` is the **max** of those three) |
| rename | `ext_change_renames` |
| delete | `deletes` |

`op_mix` and `dir_spread` add points. They are labeled volume in the reason list, and `count_family=False` keeps them **out** of the family max. They cannot by themselves satisfy the two-family rule or the bonus.

### `entropy_jump` — lo 3, hi 20, weight 25

**Definition.** `x` is `n_entropy_jump`, the count of events in the window that pass the test above.

**Why it correlates with ransomware.** Encryption replaces structured bytes with bytes that look random. A document that used to score like text (about 3.5 to 5) and now scores about 8 has jumped by more than 2.0 and cleared 7.0. Mass encryption does this to many files in one window. This is the heaviest indicator on purpose.

**False positives.** A user saves a long random or encrypted blob under an extension that is not on the compressed list (a `.bin`, a key file, a `.locked` file). A genuine re-encode that moves entropy by ≥ 2.0 also counts. Brand-new compressed files do not, which is the tradeoff above.

### `event_rate` — lo 5, hi 40, weight 15

**Definition.** `x` is `events_per_sec` as defined in the window section.

**Why it correlates.** Ransomware that walks a folder produces many watcher events per second. Quiet editing does not. The band starts at 5 events/second and is full at 40.

**False positives.** Copying a folder, extracting an archive, or a build. The stored legit window below hit 680 events/second and took the full 15 points. The minimum divisor of 2 seconds makes a short burst look faster than it "felt".

### `unique_files` — lo 10, hi 60, weight 15

**Definition.** `x` is the number of distinct paths in the window. A rename contributes its new path only. In the ransomware workload the original path is also present, because the overwrite is a separate modify event, so `file.txt` and `file.txt.locked` are two paths. This number is not the count of original files used in the evaluation.

**Why it correlates.** Ransomware moves from file to file. Editing one document, even many times, stays near one path. The dedupe of 300 ms also collapses repeat modifies of the same file.

**False positives.** Any bulk create. The legit window touched 330 paths and took the full 15 points. The cap is 60, so 61 files and 330 files look the same to this term.

### `ext_change_renames` — lo 3, hi 25, weight 15

**Definition.** `x` is `n_ext_changed`: renames where the old suffix and the new suffix differ. A rename that keeps `.txt` does not count. The simulator's normal mode does those same-extension renames on purpose.

**Why it correlates.** A common ransomware step is to rename `notes.txt` to `notes.txt.locked` (or some other new suffix) after writing the ciphertext.

**False positives.** A person or a tool renaming many files onto a new extension (a photo importer, a "save as" of a whole folder).

### `deletes` — lo 5, hi 30, weight 10

**Definition.** `x` is `n_deleted` in the window.

**Why it correlates.** One simulator variant writes `name.locked` and then deletes the original. Real ransomware often deletes originals or shadow copies. This prototype only sees deletes inside P.

**False positives.** Cleanup and build tools. The legit mode creates 20 temp files and deletes them. That was exactly 20 deletes in the stored window, which is `f = (20-5)/(30-5) = 0.6`, so 6.0 points. The unit test that feeds 40 deletes and nothing else does not alert: run through this same scorer it scores 33.82 (MEDIUM) with two families already active (volume and delete), which is under 60. The family gate is a separate check in that test: a synthetic assessment at score 80 with one family does not alert, and the same score with a canary does.

### `baseline_deviation` — lo 3, hi 20, weight 10

**Definition.** `x = events_per_sec / 0.5`. A window at exactly 0.5 events/second scores `x = 1`, which is below `lo` 3, so 0 points. The full 10 points start at 20 times the baseline, which is 10 events/second.

**Why it correlates.** The same idea as the rate: ransomware is much busier than a quiet folder. It is a second vote for "this is a lot of activity", with a smaller weight, so a pure speed burst cannot carry the score alone.

**False positives.** The baseline is a constant 0.5, not a profile of this user. A developer who always has a busy tree is "above baseline" all day. Any burst that already saturated `event_rate` saturates this term too. In the legit window, 680 / 0.5 = 1360, which is far above 20, so the full 10 points.

### `op_mix` — lo 0, hi 1, weight 5

**Definition.** `x` is (how many of create, modify, delete, rename occurred at least once) / 4. All four types gives `x = 1` and 5 points. One type gives 1.25 points.

**Why it correlates.** The simulator's ransomware uses more than one operation per file (overwrite then rename, or create then delete). A pure copy is mostly creates.

**False positives.** Ordinary work mixes operations too. The weight is only 5, and this term does not count as a family.

### `dir_spread` — lo 2, hi 10, weight 5

**Definition.** `x` is the number of distinct parent directories in the window.

**Why it correlates.** Ransomware often walks more than one folder. One directory scores `f = 0` because `lo` is 2, so a single-folder attack gets nothing from this term.

**False positives.** An unzip that lands in several subfolders. The legit window covered 7 directories: `f = (7-2)/(10-2) = 0.625`, so 3.125 points.

## Canaries

Config: `canary.enabled` true, `canary.count` 3, `canary.floor` 70.

On start, SafeVault writes three small text files with ordinary-looking names (`Budget_Backup.xlsx`, `HR_Salaries_2024.xlsx`, `Client_Contracts.docx`, and the other names in `safevault/canary.py`). It spreads them across the root of P and up to two existing subfolders, sets the Windows hidden attribute if it can, and stores `{path: sha256}` in `D\canaries.json`. They are removed on stop. They are the only files the SafeVault process itself creates inside P.

A canary fires only when:

- the file is **deleted**, or
- it is **renamed** (the old path or the new path is a known canary), or
- a **modify** event arrives and the current SHA-256 differs from the stored hash.

These do not fire: a modify whose hash is unchanged (attribute-only, including our own write), a read, a `created` event, and a modify we cannot hash (the code returns false rather than guess). The tests are in `tests/test_canary.py`.

On a hit, `score = max(score, 70)` and the reason list gains "Canary touched - decoy file was modified, renamed, or deleted". The alert rule treats a canary hit as enough on its own: the two-family requirement is skipped. A new canary hit in the middle of an episode raises another alert even if the level did not rise.

**Canaries only help if the attacker touches them.** A ransomware that encrypts documents and skips hidden decoys, or that only touches files it already knew about, never sets `canary_hit`. The evaluation scenarios walk the simulator manifest and the `legit_workload` folder. They do not touch the decoys. Every row of `evaluation/results/results.csv` has `canary_hit` false. This indicator was checked by the unit tests (`tests/test_canary.py`, `test_canary_alone_alerts` in `tests/test_detector.py`) and by manual runs. It was not checked by the evaluation campaign.

## Bonus, floor, levels, alert, debounce

**Bonus.** `+10` when at least `bonus.families_required` (3) of the four families have `f >= bonus.family_min_norm` (0.5). The reason text calls it a multi-family activity bonus.

**Score.**

```text
score = min( 100, sum(points) + bonus )
if canary_hit:
    score = max(score, canary.floor)    # 70
```

**Levels** (`Detector._level_for`, checked in `test_boundary_levels`):

| Score | Level |
|---|---|
| 0–29 | LOW |
| 30–59 | MEDIUM |
| 60–84 | HIGH |
| 85–100 | CRITICAL |

The boundaries are the config values `levels.medium` 30, `levels.high` 60, `levels.critical` 85. A score of 29 is LOW, 30 is MEDIUM, 59 is MEDIUM, 60 is HIGH, 84 is HIGH, 85 is CRITICAL.

**Alert rule** (`AlertManager.process`):

```text
alert if score >= alert.threshold (60)
      AND ( families with f >= alert.family_min_norm (0.3)  >=  alert.min_families (2)
            OR canary_hit )
```

HIGH starts at the same number as the threshold (60), but the level and the alert are not the same test. The family count (or a canary) is required as well. With the default weights a single family cannot reach 60 on its own (entropy maxes at 25, rename at 15, delete at 10, and the volume indicators plus op-mix and dir-spread max at 50). The gate still matters for a canary, which forces the score to at least 70 with no volume at all, and it matters if someone edits the weights.

**Debounce.** One alert per episode. While the rule stays true, further ticks are silent, except:

- the level goes up (LOW < MEDIUM < HIGH < CRITICAL), which alerts immediately, or
- a canary hit appears that this episode had not seen yet.

The episode re-arms when the rule has been **false** for `alert.rearm_quiet_seconds` (15) seconds, measured from the first quiet tick to a later tick. The code uses the whole rule, not only `score < 60`. A later attack at the same level, before those 15 seconds are up, does not alert again.

## Worked example: a ransomware window

This is a real row from the `windows` table of a live session (protected folder `C:\SafeVaultTest\protected2`). It is the first window of that session that crossed the alert line. The evaluation's default ransomware runs are a separate campaign; all five of them peaked at 100.0 (`summary.csv`). The arithmetic below is the same formula, on a window that has not yet hit the cap, so every term is visible.

Stored features:

| Field | Value |
|---|---|
| `n_events` | 72 |
| `unique_files` | 58 |
| `events_per_sec` | 36.0 |
| `n_created`, `n_modified`, `n_deleted`, `n_renamed` | 14, 29, 14, 15 |
| `n_ext_changed` | 15 |
| `n_entropy_jump` | 15 |
| `dir_spread` | 1 |
| `canary_hit` | false |
| span | `window_end - window_start` ≈ 0.93 s, so the rate divisor is the floor of **2**. 72 / 2 = 36. |

| Indicator | x | f | points |
|---|---|---|---|
| entropy_jump | 15 | (15−3)/(20−3) = 12/17 ≈ 0.706 | 25 × 12/17 ≈ **17.647** |
| unique_files | 58 | (58−10)/(60−10) = 0.96 | **14.4** |
| event_rate | 36 | (36−5)/(40−5) = 31/35 ≈ 0.886 | 15 × 31/35 ≈ **13.286** |
| baseline_deviation | 36/0.5 = 72 | 1 (72 is above 20) | **10** |
| ext_change_renames | 15 | (15−3)/(25−3) = 6/11 ≈ 0.545 | 15 × 6/11 ≈ **8.182** |
| op_mix | 4/4 = 1 | 1 | **5** |
| deletes | 14 | (14−5)/(30−5) = 0.36 | **3.6** |
| dir_spread | 1 | (1−2)/(10−2) < 0, so 0 | **0** |

Family values (the max `f` in each family): entropy ≈ 0.706, volume = 1, rename ≈ 0.545, delete = 0.36.

Three families are ≥ 0.5 (entropy, volume, rename), so the bonus is **+10**. Delete is only 0.36, which is enough for the alert gate (≥ 0.3) and not enough for the bonus (≥ 0.5).

```text
sum = 17.647 + 14.4 + 13.286 + 10 + 8.182 + 5 + 3.6 + 10
    = 82.115
score = min(100, 82.115) = 82.115
```

The stored score is 82.11459129106188, level HIGH. The dashboard rounds the panel to 82/100 and shows the reason strings with one decimal place (`+17.6`, `+13.3`, `+8.2`, …). Those rounded reason lines do not add back to the stored score; the score uses the full floats.

The alert fires: 82.115 ≥ 60, and all four families are ≥ 0.3.

The **next** stored window in that same session is already saturated. Its features include 145 events, 116 paths, 34 entropy jumps, 29 extension-changing renames, 29 deletes, rate 72.5/s. Entropy, rate, unique files, and renames are all at their caps (25+15+15+15), baseline is 10, op_mix is 5, deletes are (29−5)/25 × 10 = 9.6, and all four families clear 0.5 so the bonus is 10. The reasons add up to **104.6**, and `score = min(100, 104.6) = 100`, level CRITICAL. That is why a Critical alert can list reasons whose points sum past 100. The five default evaluation runs all recorded `max_score` 100.0, which is this same cap.

`unique_files` of 58 is a count of paths in that one window, not the evaluation metric "files affected before detection". The evaluation metric counts distinct original manifest files and is reported in [results.md](results.md) (mean 68.2 on the default ransomware runs).

## Worked example: a legit bulk-copy window

This is a real `windows` row from a live legit run (protected folder `C:\SafeVaultTest\protected`). The score is **52.875**. `evaluation/run_experiments.py` stores `round(max_score, 2)`, and every legit row in `summary.csv` is **52.88**. Same window shape: 1360 events, which is also `mean_events_analyzed` for legit.

The simulator's legit mode, with no sleeps between operations, does all of the following under `P\legit_workload\`:

- create 150 text files,
- create 60 files with `.zip`, `.jpg`, or `.png` and random bytes,
- create 100 `.obj` files, rewrite each, then create and delete 20 temp files.

Stored features of the peak window:

| Field | Value |
|---|---|
| `n_events` | 1360 |
| `unique_files` | 330 |
| `n_created`, `n_modified`, `n_deleted`, `n_renamed` | 1010, 330, 20, 0 |
| `n_ext_changed` | 0 |
| `n_entropy_jump` | 0 |
| `dir_spread` | 7 |
| `canary_hit` | false |
| span | ≈ 1.72 s (`1795865957.807` − `1795865956.086`) |

The span is under 2 seconds, so the divisor is 2 and `events_per_sec = 1360 / 2 = 680`.

| Indicator | x | f | points |
|---|---|---|---|
| event_rate | 680 | 1 | **15** |
| unique_files | 330 | 1 | **15** |
| baseline_deviation | 680/0.5 = 1360 | 1 | **10** |
| deletes | 20 | (20−5)/25 = 0.6 | **6** |
| op_mix | 3/4 = 0.75 | 0.75 | **3.75** |
| dir_spread | 7 | (7−2)/8 = 0.625 | **3.125** |
| entropy_jump | 0 | 0 | **0** |
| ext_change_renames | 0 | 0 | **0** |

```text
sum = 15 + 15 + 10 + 6 + 3.75 + 3.125 = 52.875
```

Families: volume = 1, delete = 0.6, entropy = 0, rename = 0. That is only **two** families at ≥ 0.5, so there is **no** +10 bonus. Delete's 0.6 is ≥ 0.3, so the two-family **alert** gate would be satisfied. The score gate is not: 52.875 < 60. Level is MEDIUM (30 ≤ 52.875 < 60). No alert.

The reason strings round 3.75 to `+3.8` and 3.125 to `+3.1`. The stored score keeps 52.875.

Entropy stayed at 0 for the reasons in the entropy section: the random `.zip` / `.jpg` / `.png` files are on the compressed list, and the `.obj` samples are too short to clear 7.0. So this burst looks like "a lot of ordinary file activity plus some deletes", which is what the weights were aimed at, and it lands about 7 points under the alert line. That gap is small. It is the reason the threshold sits at 60 and not at 50. See the sweep in [results.md](results.md).

## Why 2 files/s scores under the bulk copy

The evaluation's slowest ransomware (`--rate 2`, `--max-files 60`) peaked at 44.33, 47.39, and 44.72 (mean **45.48**, level MEDIUM) and alerted **0/3**. The legit burst peaked at **52.88**.

Those two outcomes sit on the same 10-second ruler:

- At 2 files per second, a 10-second window can only contain on the order of 20 file operations (the rate times the window). The heavy terms (entropy count, unique paths, extension changes) stay in the middle of their bands. The measured peak never reached 60, and it never reached the legit peak either. The runs lasted about 40 seconds (`run_duration_s` 40.555, 40.762, 39.508), so this is not a case of "we stopped the clock too soon". The attack finished under the line.
- The legit mode dumps 1360 events and 330 paths into about 1.7 seconds. Rate, unique files, and baseline all hit their caps (40 points) before entropy and renames are even involved, and the 20 temp deletes add 6 more.

So the slow attack scores **below** the legitimate bulk copy. No single threshold on this 10-second score separates them: any cutoff low enough to catch a peak of 44.33 also catches 52.88. Catching even the loudest of the three slow runs (47.39) still sits under 52.88.

The change that would address this is **multi-scale windows** (about 60–120 seconds) with cumulative indicators, so a slow walk can add up after the bulk copy has already fallen out of the long window. That is not implemented. It is future work.

Detection time on the runs that did alert grows as the rate drops: mean 1.9448 s at the default 40 files/s, then 2.9571 s at 20/s, 3.9465 s at 10/s, and 6.7839 s at 5/s. At 2/s there is no detection time, because there is no alert.

## Why rules, not a model

Three reasons, matching the one-day scope of the prototype:

1. **There is no real ransomware dataset in this project.** The only attacks we can run are the ones the simulator writes. Training Isolation Forest or a decision tree on those runs would learn the simulator, and the evaluation would then test the same simulator. The rules are already open to that circularity; a fitted model would hide it inside weights we could not read out in a viva.
2. **The score has to be explainable.** Each alert carries reason strings with the raw value and the points ("Entropy jump on 15 files (+17.6 pts)"). A tree or a forest does not give that sentence for free.
3. **The scope is one prototype with fixed, reviewed numbers.** The weights, the bands, the threshold 60, the two-family gate, and the canary floor are all in one JSON file a reviewer can check. Invalid values fall back to those defaults.

Machine learning is future work, not a missing import. A later project could train an Isolation Forest or a shallow decision tree on features from several window lengths, and keep the rule score beside it so an alert still has a sentence attached. This repository does not do that.

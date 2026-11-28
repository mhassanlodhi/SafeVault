# Results

These tables are the files in `evaluation/results/`. They were not retyped from memory. `summary.csv` is the aggregate. `threshold_sweep.csv` is the score replay. The per-run file counts are from `results.csv`, because the slow scenarios have to be read as absolute counts.

The evaluation setup creates **180** files. The default ransomware mode is allowed to touch all of them, at **40 files/s**. Each slow mode is the same ransomware code with `--max-files 60` and the rate in its name. Mixed is labeled an attack. Normal and legit are labeled benign. Every stored row has `canary_hit` false and `restore_ok` true: the scenarios never touched a canary, and every restore reported success.

## Summary

From `evaluation/results/summary.csv`. An empty cell is empty in the file. For attack rows the empty cell is the false-positive rate. For benign rows the empty cell is the detection rate. A blank detection time or a blank file count means "no alert", not zero.

| scenario | runs | detection_rate | false_positive_rate | mean_detection_time_s | max_detection_time_s | mean_files_before_detection | mean_pct_of_targeted_lost | mean_events_analyzed | mean_max_score |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| normal | 5 | | 0.0 | | | | | 13 | 4.63 |
| ransomware | 5 | 1.0 | | 1.9448 | 1.9601 | 68.2 | 37.89 | 452 | 100.0 |
| mixed | 5 | 0.0 | | | | | | 35 | 12.61 |
| legit | 5 | | 0.0 | | | | | 1360 | 52.88 |
| ransomware_rate20 | 3 | 1.0 | | 2.9571 | 2.9867 | 56.33 | 93.89 | 152 | 100.0 |
| ransomware_rate10 | 3 | 1.0 | | 3.9465 | 4.0268 | 38.67 | 64.44 | 152 | 98.54 |
| ransomware_rate5 | 3 | 1.0 | | 6.7839 | 7.1639 | 33 | 55.0 | 152 | 89.75 |
| ransomware_rate2 | 3 | 0.0 | | | | | | 152 | 45.48 |

Read the rates as counts as well: normal 0 alerts in 5, ransomware 5/5, mixed 0/5, legit 0/5, and the slow rates 3/3, 3/3, 3/3, and 0/3.

## Absolute file counts

`files_before_detection` from `results.csv`. The percentage column in the summary is `files_before_detection / files_targeted`. On the default row, `files_targeted` is 180, so 37.89% is a share of the whole set. On the slow rows, `files_targeted` is **60** and `files_total` is still 180. 56 files out of 60 is 93.89% of the files the slow mode was told to touch, and it is 56 files in a folder of 180. Quote the counts for those rows. The percentage makes a small attack look like a large loss.

Default ransomware, 180 targeted, all five runs alerted at CRITICAL with score 100.0. Detection times and files touched before the alert:

| run | detection_time_s | files_before_detection | pct of 180 |
|---:|---:|---:|---:|
| 1 | 1.9434 | 66 | 36.67 |
| 2 | 1.9526 | 69 | 38.33 |
| 3 | 1.9601 | 71 | 39.44 |
| 4 | 1.9239 | 68 | 37.78 |
| 5 | 1.9442 | 67 | 37.22 |

Mean time **1.9448 s** (max 1.9601). Mean files **68.2** (the five values are 66, 69, 71, 68, 67, all between 60 and 71). Mean share of the 180 targeted files **37.89%**. Events analyzed: 452 on every run.

Slow modes, 60 targeted. Files before the alert, where there was an alert:

| scenario | run | max_score | max_level | detection_time_s | files_before_detection |
|---|---:|---:|---|---:|---:|
| rate 20 | 1 | 100.0 | CRITICAL | 2.9867 | 57 |
| rate 20 | 2 | 100.0 | CRITICAL | 2.9503 | 58 |
| rate 20 | 3 | 100.0 | CRITICAL | 2.9342 | 54 |
| rate 10 | 1 | 99.16 | CRITICAL | 4.0268 | 40 |
| rate 10 | 2 | 98.6 | CRITICAL | 3.915 | 38 |
| rate 10 | 3 | 97.87 | CRITICAL | 3.8976 | 38 |
| rate 5 | 1 | 91.17 | CRITICAL | 6.1208 | 30 |
| rate 5 | 2 | 88.95 | CRITICAL | 7.1639 | 34 |
| rate 5 | 3 | 89.12 | CRITICAL | 7.0669 | 35 |
| rate 2 | 1 | 44.33 | MEDIUM | | |
| rate 2 | 2 | 47.39 | MEDIUM | | |
| rate 2 | 3 | 44.72 | MEDIUM | | |

At 20 files/s the three runs touched 57, 58, and 54 files (mean 56.33) in about 3.0 s. At 10/s they touched 40, 38, and 38 (mean 38.67) in about 3.9 s. At 5/s they touched 30, 34, and 35 (mean 33) in about 6.8 s. At 2/s the file column is blank because there was no alert. The mode still targeted 60 files. It is not "zero files affected".

Benign and mixed peaks, from the same file:

| scenario | the five max scores | level on every run | alerts |
|---|---|---|---|
| normal | 4.38, 5.0, 5.0, 4.38, 4.38 | LOW | 0/5 |
| legit | 52.88, 52.88, 52.88, 52.88, 52.88 | MEDIUM | 0/5 |
| mixed | 12.61, 12.61, 12.6, 12.61, 12.6 | LOW | 0/5 |

Normal's mean peak is 4.63. The highest single normal run is 5.0. Legit's 52.88 is `round(52.875, 2)`; a stored legit window scored exactly 52.875. See the arithmetic in [detection_methodology.md](detection_methodology.md).

## Threshold sweep

From `evaluation/results/threshold_sweep.csv`. A run is "detected" here when any stored window score is at least the threshold. The denominator for detection is the 17 ransomware-family runs (5 default + 4 rates × 3). Mixed is excluded. The denominator for false positives is the 10 benign runs (5 normal + 5 legit).

| threshold | detection_rate | false_positive_rate |
|---:|---:|---:|
| 40 | 1.0 | 0.5 |
| 45 | 0.8824 | 0.5 |
| 50 | 0.8235 | 0.5 |
| 55 | 0.8235 | 0.0 |
| 60 | 0.8235 | 0.0 |
| 65 | 0.8235 | 0.0 |
| 70 | 0.8235 | 0.0 |
| 75 | 0.8235 | 0.0 |
| 80 | 0.8235 | 0.0 |
| 85 | 0.8235 | 0.0 |
| 90 | 0.7059 | 0.0 |

0.8235 is 14/17. 0.8824 is 15/17. 0.7059 is 12/17. 0.5 is 5/10.

The three runs that fall out at threshold 50 are the 2 files/s runs (peaks 44.33, 47.39, 44.72). At threshold 45, the 47.39 run still counts and the other two do not, which is 15/17. At 40, all three count, which is 17/17. At 90, two of the three 5 files/s runs fall out as well (88.95 and 89.12; 91.17 stays), which is 12/17. From 55 through 85 the set does not change: the 14 faster runs all peaked at 88.95 or above, and legit peaked at 52.88.

## Discussion

### Fast ransomware is detected, after dozens of files

At the default rate the alert is reliable on this simulator: 5 out of 5 runs, all CRITICAL, all score 100, all within a band of about 0.04 seconds (1.9239 to 1.9601). "Reliable" here means the harness repeats. It does not mean a field detection rate.

The cost of that speed is the file count. The score needs a window full of entropy jumps, renames, and deletes before it clears 60. By the time the first alert is written, 66 to 71 original files have already had a malicious operation. The mean is 68.2, which is 37.89% of the 180 files the mode was targeting. Detection in under 2 seconds still means more than a third of the folder is already overwritten. Because SafeVault does not block the writer, those files stay damaged. The simulator can put them back. A real victim folder cannot.

### Slower rates take longer, then fall off a cliff

Detection time grows as the rate drops: mean 1.9448 s at 40 files/s, 2.9571 s at 20, 3.9465 s at 10, and 6.7839 s at 5. That is the window filling more slowly. The file counts move the other way: mean 68.2, then 56.33, then 38.67, then 33 files before the alert. A slower attack gives the 10-second window less to look at in the first seconds, so the crossing of 60 happens later in wall time and earlier in the file list. At 5 files/s the score still reaches the high 80s or low 90s (mean max 89.75), which is CRITICAL, so the level is not the thing that fails first.

At 2 files/s the score never crosses 60. The peaks are 44.33, 47.39, and 44.72, mean 45.48, level MEDIUM, 0 alerts out of 3. The runs lasted about 40 seconds, long enough for all 60 targeted files to be processed (60 files at 2 per second is 30 seconds of work, plus the harness). This is a miss of a finished attack, not a timeout.

### The benign ceiling sits just under the threshold

Normal activity peaks at 4.63 on average and at 5.0 in the loudest run. That is LOW, far from 30. There is no false positive on normal, and the margin is large.

Legit activity is the interesting benign case. All five runs peak at 52.88, level MEDIUM, and none alert. The live window behind that number saturates event rate, unique files, and baseline (15+15+10), then adds 6 points for the 20 temp deletes and a few points for mixed operations and directory spread, and it does **not** add entropy or renames. Two families are actually active on that window (volume, and deletes at f = 0.6), so the two-family gate would let it through. The score gate is what stops it: 52.875 is under 60.

The gap between the loudest benign score we measured (52.88) and the quietest fast-ransomware score (88.95 at 5 files/s, or 100 at the default rate) is comfortable. The gap between 52.88 and the slowest attack (mean 45.48, worst case 47.39) goes the wrong way.

### No 10-second threshold separates 2 files/s from the bulk copy

Put the two peaks on one line:

- slowest ransomware: 44.33, 47.39, 44.72
- legit bulk copy: 52.88

Any cutoff that catches all three slow runs has to be at or below 44.33, and 52.88 is above that, so legit alerts too. Any cutoff that catches even the single slow run at 47.39 still sits below 52.88. A cutoff that spares legit (above 52.88, which is what 55 and 60 do) misses every 2 files/s run.

That is the main result of the project. The 10-second score cannot express "this has been going on for a minute". A bulk copy is louder inside ten seconds than a slow encryption. The fix is a second, longer window (on the order of 60–120 seconds) with cumulative counts, so the copy expires and the slow walk keeps adding up. It is not in the detector.

The sweep is the same fact in a table. Thresholds 55 through 85 keep detection at 0.8235 (14 of 17 ransomware-family runs) and false positives at 0. Thresholds 40 through 50 pick up some or all of the slow runs and also pick up every legit run, which is a false-positive rate of 0.5. Threshold 90 starts to drop the 5 files/s runs whose peaks are 88.95 and 89.12. The operating point of 60 sits in the flat region: above the legit peak, below the runs we actually detect, and it does not pretend to detect 2 files/s.

### The sweep overstates false positives for a one-family burst

The sweep replays scores and ignores the two-family gate. A burst that scores 45 on volume alone would count as a false positive at threshold 40, and the real alert rule would reject it. In that sense the low-threshold false-positive rates are an overstatement.

The measured legit window is not that burst. Its delete term is 0.6, which is a second family, and its score is 52.88. At a threshold of 50 the real rule would have alerted on it as well. The 0.5 in the table is "all 5 legit runs, none of the 5 normal runs", and for this legit workload the family gate does not erase it. What the sweep does overstate is any reading of "0.5" as a careful estimate of the shipped detector at threshold 40. The shipped detector was not re-run at threshold 40. Normal's peak of 5 would still be silent. Legit would not.

### Mixed is a false negative, and it is not a near miss

Mixed is built as heavy user activity: edits, extension changes, and deletes, paced over about 20 seconds so that only part of the work sits in any 10-second window. The evaluation counts it as an attack, and it detected 0 of 5 runs. The peaks are about 12.6, and the level on every run is LOW. That is under the MEDIUM line of 30, not a score that almost reached 60. Calling it borderline describes the **design** (the simulator comment says it may or may not alert). The measurement says this particular pacing did not come close. It is a false negative against the label, with a large margin.

### What the numbers do not support

**The runs are nearly the same run.** Every legit row is 52.88 and 1360 events. Every default ransomware row is 100.0 and 452 events. Every slow row analyzes 152 events. Setup places files with seed 42. The run seed defaults to the clock, and the workload shape dominates it. Five repeats, or three, show that the machine did not glitch. They are not a sample size for a confidence interval.

**Testing our simulator with our detector is circular.** The rules were written for entropy jumps, `.locked` renames, deletes, and a high event rate. The simulator does exactly those things, quickly. A 5/5 result shows that the implementation fires on the behavior it was written for. It does not show what happens on a ransomware family nobody in this repository has executed. Real malware was not used, and it should not be added to close that gap.

**The file-count metric used to double-count.** An overwrite and the following rename, or a `.locked` create and the delete of the original, are two operations on one file. The current counter maps both paths back to the manifest key and counts the file once. The figures above are that counter. An older number that counted both paths is not in these CSVs, and it should not be quoted.

**Canaries are not in these rates.** `canary_hit` is false on all 32 runs. A sentence like "the detector, including canaries, caught 5/5" would be false. The canary path was unit-tested and tried in manual runs. This campaign does not speak for it.

**The dashboard score is not the alert.** After the burst leaves the 10-second window the live panel falls back toward Low. In one stored session the windows go 100, then 98.28, 94.69, 76.17, then 5.00. The alerts from the climb stay in the `alerts` table. A demo that looks at the panel a few seconds late and says "it missed" is reading the wrong widget.

# SafeVault

SafeVault is a behavior-based ransomware detection prototype for Windows. It watches one folder the user chooses, scores what the files in that folder do, and raises an alert with the reasons when the score looks like a ransomware burst.

It is a university project (National University of Computer and Emerging Sciences, FAST-NUCES, Department of Computer Science, Lahore). Version `0.1.0`. It is a prototype a student can explain in a viva. It is not a product.

**Authors:** Muhammad Hassan Lodhi (23L-0903), Sarmad Irfan (23L-3002).

## Scope

In scope:

- Monitor create, modify, rename, and delete events inside one protected folder.
- Score those events over a 10-second window with fixed, explainable rules (`config/default_config.json`).
- Raise an alert, keep the evidence in SQLite, and keep a hash-chained audit log.
- Show the live score and the alert reasons on a Tkinter dashboard or on the command line.
- Reproduce ransomware-like file activity with a reversible simulator, then measure detection on that simulator.

## Non-goals

SafeVault is not an antivirus and not an EDR product.

- It does not scan file signatures or quarantine anything.
- It does not stop the process that is changing files. Detection only.
- It does not decrypt or restore user files. The simulator can restore its own test folder. SafeVault cannot.
- It does not look at the network, email, or a file before it is executed.
- It does not see the process id. Every event stores `pid = None`.
- It only watches the one folder it was started on.

A full list of what an attacker can still do is in [docs/limitations_and_evasion.md](docs/limitations_and_evasion.md) and [docs/threat_model.md](docs/threat_model.md). Nothing in this prototype is 100% detection or 100% secure.

## Requirements

- Windows 10 or later (the path checks and the hidden-canary flag are Windows-specific).
- Python 3.11 or newer.
- Packages in `requirements.txt`: `watchdog` and `pytest`. Everything else is the Python standard library, including Tkinter for the dashboard.

## Install

From the project root (the folder that contains `safevault/`, `run_gui.py`, and `requirements.txt`):

```text
pip install -r requirements.txt
```

## Run the dashboard

```text
python run_gui.py
```

Optional flags only prefill the form. Monitoring starts when you press **Start**:

```text
python run_gui.py --dir C:\SafeVaultDemo\P --data-dir C:\SafeVaultDemo\D
```

`--dir` must already exist. Closing the window stops the monitor. The dashboard cannot change thresholds or turn canaries off. Those values come from the config the engine loaded.

The big risk panel is the **live 10-second score**. After a burst leaves that window the panel returns to Low. Alerts stay in the alert list and in the database. A stored session shows this: the score climbed to 100, then a later window in the same attack scored 5.00, while the alerts remained.

## Run the command-line monitor

```text
python -m safevault.cli --dir C:\SafeVaultDemo\P --data-dir C:\SafeVaultDemo\D
```

Optional: `--config path\to\config.json` and `--log-level WARNING` (also `DEBUG`, `INFO`, `ERROR`).

The CLI prints one status line per second (`level`, `score`, `events`, `dropped`, `lag`) and prints an alert block when one fires. Stop it with Ctrl+C. On the way out it prints the final audit-chain hash.

Logs from the engine go through a `QueueHandler` / `QueueListener` onto `D\safevault.log` and the console. The engine thread itself never prints. That split matters: a paused console used to stall detection. See [docs/limitations_and_evasion.md](docs/limitations_and_evasion.md).

## Run the simulator

The simulator is a separate program. It does not import SafeVault. It does not encrypt anything, talk to the network, or install persistence. It overwrites test files with random bytes, renames them, or deletes them, and it can put the originals back.

**Create the parent folder first.** `setup` will create `P` only when `P`'s parent already exists. If the parent is missing, setup stops with `Parent directory does not exist`.

```text
mkdir C:\SafeVaultDemo
python simulator/simulator.py setup --dir C:\SafeVaultDemo\P --files 200
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode normal
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode ransomware --rate 40
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode mixed
python simulator/simulator.py run --dir C:\SafeVaultDemo\P --mode legit
python simulator/simulator.py restore --dir C:\SafeVaultDemo\P
```

`setup` writes the marker `P\.safevault_testdir` and takes every backup immediately, into the sibling folder `C:\SafeVaultDemo\P_sv_sim\backup`. That sibling is outside `P` and is never monitored.

What each command accepts:

| Command | Role | Defaults |
|---|---|---|
| `setup --dir P [--files N]` | Create sample files, the marker, and the backups | `--files` defaults to 200 (hard cap 2000) |
| `run --dir P --mode MODE [--rate R] [--jitter J] [--max-files N] [--seed S]` | Play a workload | `--rate` 30, `--jitter` 0.3, `--max-files` 500 |
| `restore --dir P` | Put the sample files back and check SHA-256 | prints `N files restored, N verified, M failures` |

Modes are `normal`, `ransomware`, `mixed`, and `legit`. Only ransomware mode uses `--rate`. The evaluation called ransomware at `--rate 40` (and the slow runs at 20, 10, 5, and 2 with `--max-files 60`). If you omit `--rate` on a manual run, the simulator uses 30, not 40.

`restore` after `setup --files 200` should print:

```text
200 files restored, 200 verified, 0 failures
```

To stop a run early, create a file named `STOP_SIM` in the **parent** of `P` (for the example above, `C:\SafeVaultDemo\STOP_SIM`).

## Run the tests

From the project root:

```text
pytest -m "not e2e"
pytest -m e2e
```

The first command is the unit tests. They use temporary folders only. The second command is `tests/test_e2e.py`: it starts SafeVault and the simulator, checks that normal mode does not alert, then checks that ransomware mode at `--rate 40` raises a High or Critical alert in under 15 seconds. It is slower.

`tests/manual_backlog_check.py` is a manual script, not a pytest test:

```text
python tests/manual_backlog_check.py
```

## Run the evaluation

```text
python evaluation/run_experiments.py
python evaluation/run_experiments.py --sweep
```

Defaults are `--runs 5` for normal, ransomware, mixed, and legit, and `--slow-runs 3` for the four slow ransomware rates. The runner writes:

- `evaluation/results/results.csv` (one row per run)
- `evaluation/results/summary.csv`
- `evaluation/results/threshold_sweep.csv` (only with `--sweep`)

It creates its own temporary folders, restores them, and deletes them. The stored `run_duration_s` values in `results.csv` add up to 683.5 seconds (about 11.4 minutes), so a fresh run takes at least that long. The numbers discussed in [docs/results.md](docs/results.md) are the CSVs already in the repository.

## Folder layout

```text
SafeVault/
  config/default_config.json
  safevault/          engine package (config, paths, events, canaries,
                      monitor, features, detector, alerts, storage, app, cli)
  ui/dashboard.py     Tkinter window
  run_gui.py          launches the dashboard
  simulator/simulator.py
  tests/              unit tests, one e2e test, one manual script
  evaluation/run_experiments.py
  evaluation/results/ results.csv, summary.csv, threshold_sweep.csv
  docs/               these documents
  requirements.txt
  pytest.ini
  CONTRACT.md         shared module contract
```

`check_db.py` and `check_db3.py` are small local scripts that print rows from `%LOCALAPPDATA%\SafeVault\safevault.db`. They are not part of detection.

## Safety notes

**Never run the simulator outside its marker directory.**

- `validate_target` checks that the path is a real, deep enough, non-system directory. It does **not** look at the marker.
- `setup` writes the marker and is the only command that creates backups.
- `run` and `restore` call `require_marker`. With no valid marker they exit with code 2 and do nothing. They also refuse to continue when the sibling sim folder or `manifest.json` is missing, so a hand-made marker file on its own is not enough.
- `setup` also refuses a folder that already has files and has no marker.
- The path checks reject a drive root, `Windows`, `Program Files`, `ProgramData`, the user home directory, and the Desktop, Documents, and Downloads roots, plus a symlink or junction on the target.
- Backups live in `P_sv_sim`, outside `P`. Do not point SafeVault at `P_sv_sim`.

Use a folder you created for this project, such as `C:\SafeVaultDemo\P`. Do not point `setup` at a folder whose files you cannot afford to have overwritten, even though `restore` is supposed to put them back.

## Where to read next

| Document | What it answers |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Components, threads, directories, database, one-line limits of each module |
| [docs/detection_methodology.md](docs/detection_methodology.md) | Indicators, formula, worked examples with real window numbers |
| [docs/threat_model.md](docs/threat_model.md) | Attacker, assets, and SafeVault's own weaknesses |
| [docs/limitations_and_evasion.md](docs/limitations_and_evasion.md) | What an attacker can still do |
| [docs/test_plan.md](docs/test_plan.md) | Tests, scenarios, metric definitions |
| [docs/results.md](docs/results.md) | The CSV numbers and what they mean |
| [docs/viva_cheatsheet.md](docs/viva_cheatsheet.md) | Short answers to likely questions |
| [docs/demo_script.md](docs/demo_script.md) | Step-by-step viva demo |

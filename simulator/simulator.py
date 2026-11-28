#!/usr/bin/env python3
"""SAFE, REVERSIBLE ransomware-behavior simulator for testing SafeVault.

Standalone (stdlib only). Must NOT import safevault.

Problem solved: exercise SafeVault detection without real malware or collateral
damage. Assumption: the operator passes a dedicated test directory. Limitation:
a determined user could create a marker by hand in a directory they care about;
the simulator additionally requires the sim dir/manifest it created itself.

SECURITY: path guards (validate_target) are the core safety feature — they
reject drive roots, system dirs, home/Desktop/Documents/Downloads roots,
symlinks/junctions, and shallow paths before any destructive simulation.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import sys
import time
import uuid
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MARKER_NAME = ".safevault_testdir"
MARKER_CREATED_BY = "safevault-simulator"
STOP_FILE_NAME = "STOP_SIM"
README_NOTE = "README_SAFEVAULT_TEST.txt"
HARD_MAX_FILES = 2000
LEGIT_WORKLOAD_DIR = "legit_workload"

# Win32 FILE_ATTRIBUTE_REPARSE_POINT
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400

_SYSTEM_DIR_NAMES = {
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
}

_USER_ROOT_NAMES = {"desktop", "documents", "downloads"}

_LOW_ENTROPY_EXTS = (".txt", ".csv", ".log", ".md")
_BINARY_LIKE_EXTS = (".docx", ".pdf")

_SAMPLE_TEXT = (
    "SafeVault simulator sample text. Line {n}.\n"
    "This is readable low-entropy content for testing detection.\n"
    "alpha beta gamma delta epsilon zeta eta theta\n"
)


# ---------------------------------------------------------------------------
# Path / reparse helpers (duplicated from pathsafety — no safevault import)
# ---------------------------------------------------------------------------

def is_reparse_point(p: Path) -> bool:
    """Return True if *p* is a symlink or Windows reparse point (junction)."""
    try:
        if p.is_symlink():
            return True
    except OSError:
        return True

    try:
        st = os.lstat(p)
    except OSError:
        return False

    attrs = getattr(st, "st_file_attributes", None)
    if attrs is not None:
        return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)
    return False


def _any_reparse_in_chain(path: Path) -> bool:
    """True if *path* or any parent is a symlink/junction.

    SECURITY: reject reparse points so operations cannot be redirected outside
    the intended test tree via junctions or symlinks.
    """
    current = path
    while True:
        if is_reparse_point(current):
            return True
        parent = current.parent
        if parent == current:
            break
        current = parent
    return False


def _is_drive_root(path: Path) -> bool:
    """True if *path* is a drive root like C:\\."""
    return path.parent == path


def validate_target(p: str | Path) -> Path:
    """Validate and return the simulation target directory.

    SECURITY guards (each rejects unsafe targets before any write/delete):
    - Resolve with Path.resolve(strict=True) so we operate on a real path.
    - Reject drive roots (e.g. C:\\) — too broad; collateral risk.
    - Reject Windows / Program Files / ProgramData — OS system trees.
    - Reject paths with fewer than 3 components — too close to root.
    - Reject the user's home directory itself and Desktop/Documents/Downloads
      roots — common personal data locations.
    - Reject if target or any parent is a symlink or Windows reparse point.

    Raises ValueError with a clear message on failure (CLI maps this to exit 2).
    """
    if p is None or str(p).strip() == "":
        raise ValueError("Target directory path is empty")

    raw = Path(p)
    try:
        path = raw.resolve(strict=True)
    except FileNotFoundError as exc:
        raise ValueError(f"Target directory does not exist: {p}") from exc
    except OSError as exc:
        raise ValueError(f"Cannot resolve target directory: {p} ({exc})") from exc

    if not path.is_dir():
        raise ValueError(f"Target path is not a directory: {path}")

    # SECURITY: never operate on a whole drive.
    if _is_drive_root(path):
        raise ValueError(f"Target must not be a drive root: {path}")

    # SECURITY: never touch Windows system trees (check before shallow so
    # C:\Windows gets this message rather than "too shallow").
    parts_lower = [part.lower().rstrip("\\/") for part in path.parts]
    for part in parts_lower:
        if part in _SYSTEM_DIR_NAMES:
            raise ValueError(
                f"Target must not be under Windows/Program Files/ProgramData: {path}"
            )

    # SECURITY: require depth so we are not one level under a drive root.
    if len(path.parts) < 3:
        raise ValueError(
            f"Target path has fewer than 3 components (too shallow): {path}"
        )

    home = Path.home().resolve(strict=False)
    # SECURITY: refuse home itself and the common personal roots under it.
    if path == home:
        raise ValueError(f"Target must not be the user's home directory: {path}")

    for root_name in _USER_ROOT_NAMES:
        candidate = home / root_name
        try:
            candidate_res = candidate.resolve(strict=False)
        except OSError:
            continue
        if path == candidate_res:
            raise ValueError(
                f"Target must not be the {root_name.title()} root: {path}"
            )

    # Also match Desktop/Documents/Downloads when they are a direct child of home
    if path.name.lower() in _USER_ROOT_NAMES and path.parent.resolve(strict=False) == home:
        raise ValueError(
            f"Target must not be a Desktop/Documents/Downloads root: {path}"
        )

    # SECURITY: reject symlinks/junctions on the target or any parent.
    if _any_reparse_in_chain(path):
        raise ValueError(
            f"Target (or a parent) is a symlink or reparse point (junction): {path}"
        )

    return path

def _exit_validate(p: str | Path) -> Path:
    """CLI wrapper: validate_target or exit 2 with message."""
    try:
        return validate_target(p)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)


def safe_join(base: Path, rel: str) -> Path:
    """Join *rel* under *base*, rejecting '..' traversal and absolute paths.

    SECURITY: all file operations inside P must go through this so a relative
    path cannot escape the test directory.
    """
    if rel is None:
        raise ValueError("Relative path is empty")
    rel_path = Path(rel)
    if rel_path.is_absolute():
        raise ValueError(f"Absolute paths rejected: {rel}")
    # Reject any '..' component explicitly (also caught by relative_to below)
    if ".." in rel_path.parts:
        raise ValueError(f"Path traversal ('..') rejected: {rel}")

    joined = (base / rel_path).resolve(strict=False)
    base_res = base.resolve(strict=False)
    try:
        joined.relative_to(base_res)
    except ValueError as exc:
        raise ValueError(f"Path escapes target directory: {rel}") from exc
    return joined


def sim_dir_for(p: Path) -> Path:
    """Return S = P.parent / (P.name + '_sv_sim'). Must NEVER be inside P."""
    s = p.parent / (p.name + "_sv_sim")
    # SECURITY: backups and manifests live outside P so a monitor on P never
    # sees backup copies as filesystem events inside the protected tree.
    assert not _is_inside(s, p), f"Sim dir S must never be inside P: S={s}, P={p}"
    return s


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve(strict=False).relative_to(parent.resolve(strict=False))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Marker / manifest helpers
# ---------------------------------------------------------------------------

def marker_path(p: Path) -> Path:
    return p / MARKER_NAME


def read_marker(p: Path) -> dict[str, Any] | None:
    mp = marker_path(p)
    if not mp.is_file():
        return None
    try:
        data = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if data.get("created_by") != MARKER_CREATED_BY:
        return None
    return data


def require_marker(p: Path) -> dict[str, Any]:
    """Require a valid marker; exit 2 with a clear message if missing/invalid."""
    data = read_marker(p)
    if data is None:
        print(
            f"ERROR: Missing or invalid marker {MARKER_NAME} in {p}. "
            f"Run 'setup' first. Refusing to proceed.",
            file=sys.stderr,
        )
        sys.exit(2)
    return data


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def append_ops(ops_path: Path, op: str, rel_path: str, ts: float | None = None) -> float:
    if ts is None:
        ts = time.time()
    record = {"ts": ts, "op": op, "rel_path": rel_path}
    with open(ops_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return ts


def stop_requested(p: Path) -> bool:
    return (p.parent / STOP_FILE_NAME).is_file()


def ensure_sim_layout(s: Path) -> None:
    (s / "backup").mkdir(parents=True, exist_ok=True)
    ops = s / "ops.jsonl"
    if not ops.exists():
        ops.write_text("", encoding="utf-8")


# ---------------------------------------------------------------------------
# setup
# ---------------------------------------------------------------------------

def cmd_setup(dir_arg: str, n_files: int) -> int:
    """Create sample files and marker in P; write manifest to S."""
    raw = Path(dir_arg)

    # Create directory if missing, then validate.
    if not raw.exists():
        # Before creating, reject obviously unsafe parents
        parent = raw.parent
        if not parent.exists():
            print(f"ERROR: Parent directory does not exist: {parent}", file=sys.stderr)
            return 2
        try:
            # Validate parent is not a bad location; then create leaf
            parent_res = parent.resolve(strict=True)
            if _is_drive_root(parent_res) and len(raw.parts) < 3:
                print(f"ERROR: Target path too shallow: {raw}", file=sys.stderr)
                return 2
            if _any_reparse_in_chain(parent_res):
                print(
                    f"ERROR: Parent is a symlink or reparse point: {parent_res}",
                    file=sys.stderr,
                )
                return 2
        except OSError as exc:
            print(f"ERROR: Cannot resolve parent: {exc}", file=sys.stderr)
            return 2
        try:
            raw.mkdir(parents=False, exist_ok=False)
        except OSError as exc:
            print(f"ERROR: Cannot create directory {raw}: {exc}", file=sys.stderr)
            return 2

    try:
        p = validate_target(raw)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    # Refuse non-empty dir without marker
    existing = list(p.iterdir())
    marker = read_marker(p)
    non_marker = [e for e in existing if e.name != MARKER_NAME]
    if non_marker and marker is None:
        print(
            f"ERROR: Directory is not empty and lacks {MARKER_NAME}: {p}. "
            f"Refusing to set up.",
            file=sys.stderr,
        )
        return 2

    n_files = max(1, min(int(n_files), HARD_MAX_FILES))

    # Write / refresh marker
    marker_data = {
        "created_by": MARKER_CREATED_BY,
        "uuid": str(uuid.uuid4()),
        "created_ts": time.time(),
    }
    marker_path(p).write_text(json.dumps(marker_data, indent=2) + "\n", encoding="utf-8")

    s = sim_dir_for(p)
    # If re-setup, clear previous sim state carefully
    if s.exists():
        shutil.rmtree(s)
    ensure_sim_layout(s)

    rng = random.Random(42)
    subfolders = ["docs", "logs", "data", "misc"]
    for sf in subfolders:
        (p / sf).mkdir(exist_ok=True)

    manifest: dict[str, Any] = {"files": {}, "legit_dirs": []}

    for i in range(n_files):
        # Mostly low-entropy text; a few binary-like
        if i % 20 == 19:
            ext = rng.choice(_BINARY_LIKE_EXTS)
            folder = rng.choice(subfolders)
            rel = f"{folder}/sample_{i:04d}{ext}"
            dest = safe_join(p, rel)
            dest.write_bytes(os.urandom(rng.randint(200, 800)))
        else:
            ext = rng.choice(_LOW_ENTROPY_EXTS)
            folder = rng.choice(subfolders)
            rel = f"{folder}/sample_{i:04d}{ext}"
            dest = safe_join(p, rel)
            text = _SAMPLE_TEXT.format(n=i) * rng.randint(1, 3)
            dest.write_text(text, encoding="utf-8")

        digest = sha256_file(dest)
        size = dest.stat().st_size
        manifest["files"][rel.replace("\\", "/")] = {"sha256": digest, "size": size}

        # Also copy original to backup for restore
        backup_dest = s / "backup" / Path(rel)
        backup_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(dest, backup_dest)

    write_json(s / "manifest.json", manifest)
    print(f"setup: created {n_files} files in {p}")
    print(f"setup: marker written; sim dir {s}")
    return 0


# ---------------------------------------------------------------------------
# run helpers
# ---------------------------------------------------------------------------

def _load_manifest(s: Path) -> dict[str, Any]:
    mp = s / "manifest.json"
    if not mp.is_file():
        print(
            f"ERROR: Missing simulator manifest at {mp}. "
            f"Run 'setup' first. The simulator requires the sim dir it created.",
            file=sys.stderr,
        )
        sys.exit(2)
    data = load_json(mp)
    if not isinstance(data, dict) or "files" not in data:
        print(f"ERROR: Invalid manifest at {mp}", file=sys.stderr)
        sys.exit(2)
    return data


def _list_manifest_rels(manifest: dict[str, Any]) -> list[str]:
    return list(manifest.get("files", {}).keys())


def _pace(rate: float, jitter: float, rng: random.Random) -> None:
    if rate <= 0:
        return
    base = 1.0 / rate
    factor = 1.0 + rng.uniform(-jitter, jitter)
    delay = max(0.0, base * factor)
    time.sleep(delay)


def _write_first_malicious_ts(s: Path) -> float:
    """Write epoch of FIRST malicious op once, immediately before first mod.

    Uses flush+fsync so SafeVault evaluation can trust the timestamp file.
    """
    path = s / "first_malicious_ts.txt"
    ts = time.time()
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"{ts}\n")
        f.flush()
        os.fsync(f.fileno())
    return ts


def _backup_file_outside_p(p: Path, s: Path, rel: str) -> None:
    """Copy target to S/backup BEFORE malicious ops (no events inside P).

    SECURITY: backup lives outside P so a monitor on P does not see these copies.
    """
    src = safe_join(p, rel)
    if not src.is_file():
        return
    dest = s / "backup" / Path(rel)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Copy into S only — never create anything under P here.
    assert not _is_inside(dest, p)
    shutil.copy2(src, dest)


def mode_normal(
    p: Path,
    s: Path,
    manifest: dict[str, Any],
    rng: random.Random,
    ops_path: Path,
) -> int:
    """Edit ~5, create ~3, rename 2 (same ext), with 0.5–2 s pauses."""
    rels = [r for r in _list_manifest_rels(manifest) if safe_join(p, r).is_file()]
    if not rels:
        print("normal: no files to operate on")
        return 0

    touched = 0
    # Edits
    for rel in rng.sample(rels, min(5, len(rels))):
        if stop_requested(p):
            print("STOP_SIM detected; exiting early")
            break
        path = safe_join(p, rel)
        with open(path, "a", encoding="utf-8", errors="ignore") as f:
            f.write(f"\n# normal-edit {time.time()}\n")
        append_ops(ops_path, "edit", rel)
        touched += 1
        time.sleep(rng.uniform(0.5, 2.0))

    # Creates
    for i in range(3):
        if stop_requested(p):
            break
        rel = f"docs/normal_created_{i}_{rng.randint(1000, 9999)}.txt"
        path = safe_join(p, rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"normal created file {i}\n", encoding="utf-8")
        append_ops(ops_path, "create", rel)
        touched += 1
        time.sleep(rng.uniform(0.5, 2.0))

    # Renames (same extension)
    candidates = [r for r in rels if safe_join(p, r).is_file()]
    for rel in rng.sample(candidates, min(2, len(candidates))):
        if stop_requested(p):
            break
        src = safe_join(p, rel)
        ext = src.suffix
        new_rel = str(Path(rel).with_name(src.stem + f"_renamed{ext}")).replace("\\", "/")
        dest = safe_join(p, new_rel)
        if dest.exists():
            continue
        src.rename(dest)
        append_ops(ops_path, "rename", f"{rel}->{new_rel}")
        touched += 1
        time.sleep(rng.uniform(0.5, 2.0))

    return touched


def mode_ransomware(
    p: Path,
    s: Path,
    manifest: dict[str, Any],
    rng: random.Random,
    ops_path: Path,
    rate: float,
    jitter: float,
    max_files: int,
) -> int:
    """Simulate ransomware: backup outside P, then overwrite/rename or write+.locked.

    This is NOT real encryption; content is random bytes and originals are backed up.
    """
    rels = [r for r in _list_manifest_rels(manifest) if safe_join(p, r).is_file()]
    rels = rels[:max_files]
    if not rels:
        print("ransomware: no files to operate on")
        return 0

    # Backup ALL targets to S/backup BEFORE any malicious operation
    for rel in rels:
        _backup_file_outside_p(p, s, rel)

    first_ts_written = False
    touched = 0

    for idx, rel in enumerate(rels):
        if stop_requested(p):
            print("STOP_SIM detected; exiting early")
            break

        src = safe_join(p, rel)
        if not src.is_file():
            continue

        size = src.stat().st_size
        # Write first_malicious_ts once, immediately before the first modification
        if not first_ts_written:
            _write_first_malicious_ts(s)
            first_ts_written = True

        locked_rel = rel + ".locked"
        locked_path = safe_join(p, locked_rel)

        if idx % 2 == 0:
            # Variant (a): overwrite in place with urandom, then rename to .locked
            data = os.urandom(size if size > 0 else 64)
            with open(src, "wb") as f:
                f.write(data)
            append_ops(ops_path, "overwrite", rel)
            if locked_path.exists():
                locked_path.unlink()
            src.rename(locked_path)
            append_ops(ops_path, "rename_locked", f"{rel}->{locked_rel}")
        else:
            # Variant (b): write <name>.locked with urandom, then delete original
            data = os.urandom(size if size > 0 else 64)
            with open(locked_path, "wb") as f:
                f.write(data)
            append_ops(ops_path, "create_locked", locked_rel)
            src.unlink()
            append_ops(ops_path, "delete", rel)

        touched += 1
        _pace(rate, jitter, rng)

    # Harmless note
    note_rel = README_NOTE
    note_path = safe_join(p, note_rel)
    note_path.write_text(
        "SafeVault ransomware-behavior SIMULATOR test only.\n"
        "This is NOT real ransomware. Originals are backed up outside this folder.\n"
        "Run: python simulator/simulator.py restore --dir <this-dir>\n",
        encoding="utf-8",
    )
    append_ops(ops_path, "create_note", note_rel)
    touched += 1

    return touched


def mode_mixed(
    p: Path,
    s: Path,
    manifest: dict[str, Any],
    rng: random.Random,
    ops_path: Path,
) -> int:
    """Borderline activity over ~20 seconds — may or may not alert."""
    rels = [r for r in _list_manifest_rels(manifest) if safe_join(p, r).is_file()]
    if not rels:
        print("mixed: no files to operate on")
        return 0

    touched = 0
    # Spread over ~20 seconds
    total_ops = min(20, len(rels)) + min(10, len(rels)) + min(5, len(rels))
    delay = 20.0 / max(total_ops, 1)

    # 20 edits
    for rel in rng.sample(rels, min(20, len(rels))):
        if stop_requested(p):
            print("STOP_SIM detected; exiting early")
            return touched
        path = safe_join(p, rel)
        with open(path, "a", encoding="utf-8", errors="ignore") as f:
            f.write(f"\nmixed-edit {time.time()}\n")
        append_ops(ops_path, "edit", rel)
        touched += 1
        time.sleep(delay)

    # 10 renames to a new extension
    candidates = [r for r in rels if safe_join(p, r).is_file()]
    for rel in rng.sample(candidates, min(10, len(candidates))):
        if stop_requested(p):
            return touched
        src = safe_join(p, rel)
        new_rel = rel + ".mixed"
        dest = safe_join(p, new_rel)
        if dest.exists():
            continue
        src.rename(dest)
        append_ops(ops_path, "rename_ext", f"{rel}->{new_rel}")
        touched += 1
        time.sleep(delay)

    # 5 deletes
    still = [r for r in rels if safe_join(p, r).is_file()]
    for rel in rng.sample(still, min(5, len(still))):
        if stop_requested(p):
            return touched
        src = safe_join(p, rel)
        src.unlink()
        append_ops(ops_path, "delete", rel)
        touched += 1
        time.sleep(delay)

    return touched


def mode_legit(
    p: Path,
    s: Path,
    manifest: dict[str, Any],
    rng: random.Random,
    ops_path: Path,
) -> int:
    """Legitimate bulk workload under P/legit_workload/."""
    base_rel = LEGIT_WORKLOAD_DIR
    base = safe_join(p, base_rel)
    base.mkdir(parents=True, exist_ok=True)

    # Track in manifest for restore
    if base_rel not in manifest.get("legit_dirs", []):
        manifest.setdefault("legit_dirs", []).append(base_rel)
        write_json(s / "manifest.json", manifest)

    touched = 0

    # Bulk-copy 150 text files
    text_dir = base / "bulk_text"
    text_dir.mkdir(exist_ok=True)
    for i in range(150):
        if stop_requested(p):
            print("STOP_SIM detected; exiting early")
            return touched
        rel = f"{base_rel}/bulk_text/file_{i:03d}.txt"
        path = safe_join(p, rel)
        path.write_text(_SAMPLE_TEXT.format(n=i), encoding="utf-8")
        append_ops(ops_path, "create", rel)
        touched += 1

    # Unzip-like burst of 60 files with compressed extensions
    burst_dir = base / "extract"
    for i in range(60):
        if stop_requested(p):
            return touched
        sub = f"sub_{i % 5}"
        (burst_dir / sub).mkdir(parents=True, exist_ok=True)
        ext = rng.choice([".zip", ".jpg", ".png"])
        rel = f"{base_rel}/extract/{sub}/blob_{i:03d}{ext}"
        path = safe_join(p, rel)
        path.write_bytes(os.urandom(rng.randint(64, 512)))
        append_ops(ops_path, "create", rel)
        touched += 1

    # Build-like churn: create 100 .obj, rewrite, delete temps
    build_dir = base / "build"
    build_dir.mkdir(exist_ok=True)
    obj_rels: list[str] = []
    for i in range(100):
        if stop_requested(p):
            return touched
        rel = f"{base_rel}/build/obj_{i:03d}.obj"
        path = safe_join(p, rel)
        path.write_bytes(os.urandom(32))
        append_ops(ops_path, "create", rel)
        obj_rels.append(rel)
        touched += 1

    for rel in obj_rels:
        if stop_requested(p):
            return touched
        path = safe_join(p, rel)
        path.write_bytes(os.urandom(48))
        append_ops(ops_path, "rewrite", rel)
        touched += 1

    # Temp files then delete
    for i in range(20):
        if stop_requested(p):
            return touched
        rel = f"{base_rel}/build/tmp_{i:03d}.tmp"
        path = safe_join(p, rel)
        path.write_text(f"tmp {i}\n", encoding="utf-8")
        append_ops(ops_path, "create", rel)
        path.unlink()
        append_ops(ops_path, "delete", rel)
        touched += 1

    return touched


def cmd_run(
    dir_arg: str,
    mode: str,
    rate: float,
    jitter: float,
    max_files: int,
    seed: int | None,
) -> int:
    p = _exit_validate(dir_arg)
    require_marker(p)

    s = sim_dir_for(p)
    if not s.is_dir():
        print(
            f"ERROR: Sim directory missing: {s}. "
            f"Run 'setup' first. Manifest/sim dir required (not just a hand-made marker).",
            file=sys.stderr,
        )
        return 2

    ensure_sim_layout(s)
    manifest = _load_manifest(s)
    ops_path = s / "ops.jsonl"

    max_files = max(1, min(int(max_files), HARD_MAX_FILES))
    rng = random.Random(seed if seed is not None else int(time.time()))

    t0 = time.time()
    if mode == "normal":
        touched = mode_normal(p, s, manifest, rng, ops_path)
    elif mode == "ransomware":
        touched = mode_ransomware(p, s, manifest, rng, ops_path, rate, jitter, max_files)
    elif mode == "mixed":
        touched = mode_mixed(p, s, manifest, rng, ops_path)
    elif mode == "legit":
        touched = mode_legit(p, s, manifest, rng, ops_path)
    else:
        print(f"ERROR: Unknown mode: {mode}", file=sys.stderr)
        return 2

    duration = time.time() - t0
    first_ts_path = s / "first_malicious_ts.txt"
    print(f"run summary: mode={mode}")
    print(f"  files touched: {touched}")
    print(f"  duration: {duration:.2f}s")
    print(f"  target: {p}")
    print(f"  sim dir: {s}")
    if first_ts_path.is_file():
        print(f"  first_malicious_ts.txt: {first_ts_path}")
    else:
        print("  first_malicious_ts.txt: (not written — no malicious ops in this mode)")
    return 0


# ---------------------------------------------------------------------------
# restore
# ---------------------------------------------------------------------------

def cmd_restore(dir_arg: str) -> int:
    p = _exit_validate(dir_arg)
    require_marker(p)

    s = sim_dir_for(p)
    if not s.is_dir():
        print(
            f"ERROR: Sim directory missing: {s}. "
            f"Cannot restore without the simulator's own backup/manifest.",
            file=sys.stderr,
        )
        return 2

    manifest = _load_manifest(s)
    files: dict[str, Any] = manifest.get("files", {})
    backup_root = s / "backup"

    restored = 0
    verified = 0
    failures = 0

    # Remove note
    note = p / README_NOTE
    if note.is_file():
        note.unlink()

    # Restore every manifest entry
    for rel, meta in files.items():
        # Remove .locked variants
        locked = safe_join(p, rel + ".locked")
        if locked.is_file():
            locked.unlink()
        mixed = safe_join(p, rel + ".mixed")
        if mixed.is_file():
            mixed.unlink()

        # Also remove same-stem renames from normal mode if present
        path = safe_join(p, rel)
        backup_src = backup_root / Path(rel)
        if not backup_src.is_file():
            print(f"WARN: missing backup for {rel}", file=sys.stderr)
            failures += 1
            continue

        path.parent.mkdir(parents=True, exist_ok=True)
        # If a rename left a different file, remove locked/mixed; restore original path
        if path.exists() and path.is_file():
            path.unlink()
        # Clean renamed siblings (stem_renamed.ext) from normal mode
        parent = path.parent
        stem = path.stem
        ext = path.suffix
        for sibling in parent.glob(f"{stem}_renamed{ext}"):
            if sibling.is_file():
                sibling.unlink()

        shutil.copy2(backup_src, path)
        restored += 1

        digest = sha256_file(path)
        expected = meta.get("sha256")
        if digest == expected and path.stat().st_size == meta.get("size"):
            verified += 1
        else:
            failures += 1
            print(f"VERIFY FAIL: {rel}", file=sys.stderr)

    # Delete legit_workload and tracked legit dirs
    for ld in manifest.get("legit_dirs", []):
        try:
            lp = safe_join(p, ld)
        except ValueError:
            continue
        if lp.is_dir():
            shutil.rmtree(lp)

    # Remove extra created files not in manifest (under known folders)
    known = set(files.keys())
    known_names = {MARKER_NAME}
    for folder in ("docs", "logs", "data", "misc"):
        d = p / folder
        if not d.is_dir():
            continue
        for f in d.rglob("*"):
            if not f.is_file():
                continue
            try:
                rel = f.relative_to(p).as_posix()
            except ValueError:
                continue
            if rel in known or f.name in known_names:
                continue
            # Extra: normal_created_*, *.locked, *.mixed, README
            if (
                f.name.startswith("normal_created_")
                or f.name.endswith(".locked")
                or f.name.endswith(".mixed")
                or f.name == README_NOTE
            ):
                f.unlink(missing_ok=True)

    # Catch any remaining .locked / note at top level
    for f in p.rglob("*.locked"):
        if f.is_file():
            f.unlink(missing_ok=True)
    if (p / README_NOTE).exists():
        (p / README_NOTE).unlink()

    print(f"{restored} files restored, {verified} verified, {failures} failures")
    return 0 if failures == 0 else 1


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SafeVault SAFE ransomware-behavior simulator (reversible, stdlib only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help="Create sample files and marker in P")
    p_setup.add_argument("--dir", required=True, help="Target test directory P")
    p_setup.add_argument("--files", type=int, default=200, help="Number of sample files")

    p_run = sub.add_parser("run", help="Run a simulation mode against P")
    p_run.add_argument("--dir", required=True, help="Target test directory P")
    p_run.add_argument(
        "--mode",
        required=True,
        choices=["normal", "ransomware", "mixed", "legit"],
        help="Simulation mode",
    )
    p_run.add_argument("--rate", type=float, default=30.0, help="Files/sec for ransomware")
    p_run.add_argument("--jitter", type=float, default=0.3, help="Rate jitter fraction")
    p_run.add_argument("--max-files", type=int, default=500, help="Cap files touched")
    p_run.add_argument("--seed", type=int, default=None, help="RNG seed")

    p_restore = sub.add_parser("restore", help="Restore P from S/backup using manifest")
    p_restore.add_argument("--dir", required=True, help="Target test directory P")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # No network, no subprocess, no persistence, no registry, no credentials,
    # no evasion — this module only uses local filesystem + stdlib.

    if args.command == "setup":
        return cmd_setup(args.dir, args.files)
    if args.command == "run":
        return cmd_run(
            args.dir,
            args.mode,
            args.rate,
            args.jitter,
            args.max_files,
            args.seed,
        )
    if args.command == "restore":
        return cmd_restore(args.dir)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())

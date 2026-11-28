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


def append_ops(
    ops_path: Path,
    op: str,
    rel_path: str,
    ts: float | None = None,
    *,
    new_rel_path: str | None = None,
) -> float:
    """Append one op to S/ops.jsonl as {ts, op, rel_path} (+ new_rel_path for renames).

    For renames, *rel_path* is the old name and *new_rel_path* is the new name so
    restore can undo without guessing.
    """
    if ts is None:
        ts = time.time()
    record: dict[str, Any] = {"ts": ts, "op": op, "rel_path": rel_path}
    if new_rel_path is not None:
        record["new_rel_path"] = new_rel_path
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

        # Copy pristine original to S/backup (outside P — no monitored events).
        # Manifest hashes are taken from the backup copy so restore always verifies
        # against the same bytes that were saved at creation time.
        backup_dest = s / "backup" / Path(rel)
        backup_dest.parent.mkdir(parents=True, exist_ok=True)
        assert not _is_inside(backup_dest, p)
        shutil.copy2(dest, backup_dest)

        digest = sha256_file(backup_dest)
        size = backup_dest.stat().st_size
        manifest["files"][rel.replace("\\", "/")] = {"sha256": digest, "size": size}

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


def _verify_backups_or_abort(s: Path, manifest: dict[str, Any], rels: list[str]) -> None:
    """Ensure S/backup originals exist and match manifest SHA-256/size.

    Backups are taken only at setup. Modes must never refresh them. Exit code 3
    if a backup is missing or its digest differs from the manifest.
    """
    backup_root = s / "backup"
    files: dict[str, Any] = manifest.get("files", {})
    for rel in rels:
        meta = files.get(rel)
        if not isinstance(meta, dict):
            print(
                f"ERROR: Manifest entry missing for {rel}. "
                f"Refusing to proceed (exit 3).",
                file=sys.stderr,
            )
            sys.exit(3)
        dest = backup_root / Path(rel)
        if not dest.is_file():
            print(
                f"ERROR: Missing backup for {rel} at {dest}. "
                f"Run 'setup' again. Refusing to proceed (exit 3).",
                file=sys.stderr,
            )
            sys.exit(3)
        digest = sha256_file(dest)
        size = dest.stat().st_size
        if digest != meta.get("sha256") or size != meta.get("size"):
            print(
                f"ERROR: Backup for {rel} does not match manifest "
                f"(sha256/size mismatch). Refusing to proceed (exit 3).",
                file=sys.stderr,
            )
            sys.exit(3)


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
        append_ops(ops_path, "rename", rel, new_rel_path=new_rel)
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
    """Simulate ransomware: overwrite/rename or write+.locked (NOT real encryption).

    Originals must already exist in S/backup from setup; this mode never refreshes
    backups (that would capture earlier normal/mixed edits and break restore).
    """
    rels = [r for r in _list_manifest_rels(manifest) if safe_join(p, r).is_file()]
    rels = rels[:max_files]
    if not rels:
        print("ransomware: no files to operate on")
        return 0

    # Verify pristine setup backups; never take or refresh backups here.
    _verify_backups_or_abort(s, manifest, rels)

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
            append_ops(ops_path, "rename_locked", rel, new_rel_path=locked_rel)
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
    """Borderline activity over ~20 seconds — may or may not alert.

    Writes S/first_malicious_ts.txt once, immediately before the first
    modify, rename, or delete, using the same flush+fsync helper as
    ransomware mode so a detection time can be computed if mixed alerts.
    """
    rels = [r for r in _list_manifest_rels(manifest) if safe_join(p, r).is_file()]
    if not rels:
        print("mixed: no files to operate on")
        return 0

    touched = 0
    first_ts_written = False
    # Spread over ~20 seconds
    total_ops = min(20, len(rels)) + min(10, len(rels)) + min(5, len(rels))
    delay = 20.0 / max(total_ops, 1)

    # 20 edits
    for rel in rng.sample(rels, min(20, len(rels))):
        if stop_requested(p):
            print("STOP_SIM detected; exiting early")
            return touched
        path = safe_join(p, rel)
        # Write first_malicious_ts once, immediately before the first
        # modify/rename/delete (same flush+fsync path as ransomware mode).
        if not first_ts_written:
            _write_first_malicious_ts(s)
            first_ts_written = True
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
        if not first_ts_written:
            _write_first_malicious_ts(s)
            first_ts_written = True
        src.rename(dest)
        append_ops(ops_path, "rename_ext", rel, new_rel_path=new_rel)
        touched += 1
        time.sleep(delay)

    # 5 deletes
    still = [r for r in rels if safe_join(p, r).is_file()]
    for rel in rng.sample(still, min(5, len(still))):
        if stop_requested(p):
            return touched
        src = safe_join(p, rel)
        if not first_ts_written:
            _write_first_malicious_ts(s)
            first_ts_written = True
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

def _parse_rename_paths(rel_path: str, new_rel_path: str | None) -> tuple[str | None, str | None]:
    """Return (old_rel, new_rel) from an ops record (supports legacy 'old->new')."""
    if new_rel_path:
        return rel_path, new_rel_path
    if "->" in rel_path:
        old, new = rel_path.split("->", 1)
        return old, new
    return None, rel_path


def _safe_unlink_rel(p: Path, rel: str) -> None:
    """Delete a simulator-created relative path under P; never the marker."""
    if not rel or rel == MARKER_NAME or rel.endswith("/" + MARKER_NAME):
        return
    try:
        path = safe_join(p, rel)
    except ValueError:
        return
    if path.name == MARKER_NAME:
        return
    if path.is_file():
        path.unlink(missing_ok=True)


def _undo_ops(p: Path, s: Path, manifest_files: set[str]) -> None:
    """Undo create/rename/delete recorded in S/ops.jsonl (idempotent).

    Only removes or renames paths the simulator recorded. Never touches the
    marker or unrelated user files. Manifest originals are left for the
    backup-copy step (edits/overwrites/deletes are repaired from S/backup).
    """
    ops_path = s / "ops.jsonl"
    if not ops_path.is_file():
        return

    try:
        lines = ops_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return

    create_ops = {
        "create",
        "create_locked",
        "create_note",
    }
    rename_ops = {
        "rename",
        "rename_ext",
        "rename_locked",
    }

    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        op = rec.get("op")
        rel = rec.get("rel_path")
        if not isinstance(op, str) or not isinstance(rel, str):
            continue

        if op in create_ops:
            # Remove files the simulator created (not manifest originals).
            if rel in manifest_files:
                continue
            _safe_unlink_rel(p, rel)
        elif op in rename_ops:
            _, new_rel = _parse_rename_paths(rel, rec.get("new_rel_path"))
            if new_rel:
                _safe_unlink_rel(p, new_rel)
            # Old path is restored from backup below (content may be stale/missing).
        # edit / overwrite / rewrite / delete: repaired by copying from backup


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
    manifest_rels = set(files.keys())
    backup_root = s / "backup"

    # 1) Undo recorded creates/renames (safe to run twice).
    _undo_ops(p, s, manifest_rels)

    # 2) Remove known simulator artifacts the modes create.
    note = p / README_NOTE
    if note.is_file():
        note.unlink()

    for ld in manifest.get("legit_dirs", [LEGIT_WORKLOAD_DIR]):
        try:
            lp = safe_join(p, ld)
        except ValueError:
            continue
        if lp.is_dir():
            shutil.rmtree(lp, ignore_errors=True)
    # Always clear the standard legit folder if present
    legit = p / LEGIT_WORKLOAD_DIR
    if legit.is_dir():
        shutil.rmtree(legit, ignore_errors=True)

    # Stray .locked / .mixed left by ransomware or mixed (idempotent).
    for f in list(p.rglob("*.locked")) + list(p.rglob("*.mixed")):
        if f.is_file() and f.name != MARKER_NAME:
            f.unlink(missing_ok=True)

    restored = 0
    verified = 0
    failures = 0

    # 3) Copy every manifest file back from S/backup and verify SHA-256.
    for rel, meta in files.items():
        path = safe_join(p, rel)
        backup_src = backup_root / Path(rel)
        if not backup_src.is_file():
            print(f"WARN: missing backup for {rel}", file=sys.stderr)
            failures += 1
            continue

        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.is_file():
            path.unlink()
        elif path.exists() and path.is_dir():
            shutil.rmtree(path, ignore_errors=True)

        shutil.copy2(backup_src, path)
        restored += 1

        digest = sha256_file(path)
        expected = meta.get("sha256")
        if digest == expected and path.stat().st_size == meta.get("size"):
            verified += 1
        else:
            failures += 1
            print(f"VERIFY FAIL: {rel}", file=sys.stderr)

    # Marker must remain untouched; never delete it here.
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

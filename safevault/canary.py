"""Canary (decoy) file deployment and trigger detection.

Canaries only help if the attacker touches them. They do not detect ransomware
that carefully avoids decoy files. Triggers are confirmed by content hash/size
change, never by mere metadata access or reads.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import string
from pathlib import Path

logger = logging.getLogger(__name__)

# Plausible decoy names that look like valuable user documents
_CANARY_NAMES = [
    "Budget_Backup.xlsx",
    "HR_Salaries_2024.xlsx",
    "Client_Contracts.docx",
    "Passwords_Recovery.txt",
    "Invoice_Archive.pdf",
    "Project_Notes.docx",
    "Financial_Summary.xlsx",
    "Board_Minutes.docx",
]


class CanaryManager:
    """Deploy, detect, and remove hidden canary decoy files inside P.

    Canaries only help if the attacker touches them. Attribute-only changes and
    reads must never fire; only delete, rename, or content-changing modify.
    """

    def __init__(self, protected_dir: Path, data_dir: Path, cfg: dict) -> None:
        self.protected_dir = Path(protected_dir)
        self.data_dir = Path(data_dir)
        self.cfg = cfg
        self._enabled = bool(cfg.get("canary", {}).get("enabled", True))
        self._count = int(cfg.get("canary", {}).get("count", 3))
        self._store_path = self.data_dir / "canaries.json"
        # path (resolved str) -> sha256 hex
        self._canaries: dict[str, str] = {}

    def _set_hidden(self, path: Path) -> None:
        """Best-effort Windows hidden attribute via SetFileAttributesW."""
        try:
            import ctypes

            FILE_ATTRIBUTE_HIDDEN = 0x2
            # Keep existing attributes where possible
            GetFileAttributesW = ctypes.windll.kernel32.GetFileAttributesW
            SetFileAttributesW = ctypes.windll.kernel32.SetFileAttributesW
            GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
            GetFileAttributesW.restype = ctypes.c_uint32
            attrs = GetFileAttributesW(str(path))
            if attrs == 0xFFFFFFFF:
                attrs = 0
            SetFileAttributesW(str(path), attrs | FILE_ATTRIBUTE_HIDDEN)
        except Exception:  # noqa: BLE001 — ctypes / non-Windows must never break deploy
            logger.debug("Could not set hidden attribute on %s", path, exc_info=True)

    @staticmethod
    def _plain_content() -> bytes:
        """Generate plausible plain-text-like decoy content."""
        lines = []
        for i in range(random.randint(8, 20)):
            words = [
                "".join(random.choices(string.ascii_letters, k=random.randint(3, 10)))
                for _ in range(random.randint(4, 12))
            ]
            lines.append(f"{i + 1}. " + " ".join(words))
        return ("\r\n".join(lines) + "\r\n").encode("utf-8")

    @staticmethod
    def _sha256_file(path: Path) -> str | None:
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()
        except (OSError, PermissionError, FileNotFoundError):
            return None

    def _pick_dirs(self) -> list[Path]:
        """Root plus up to 2 existing subdirectories (no symlink follow)."""
        dirs = [self.protected_dir]
        subdirs: list[Path] = []
        try:
            with os.scandir(self.protected_dir) as it:
                for entry in it:
                    if len(subdirs) >= 2:
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            p = Path(entry.path)
                            from safevault.pathsafety import is_reparse_point

                            if not is_reparse_point(p):
                                subdirs.append(p)
                    except OSError:
                        continue
        except OSError:
            pass
        dirs.extend(subdirs[:2])
        return dirs

    def deploy(self) -> list[Path]:
        """Create canary decoys and persist {path: sha256} to D/canaries.json."""
        if not self._enabled:
            logger.info("Canaries disabled in config")
            self._canaries = {}
            return []

        # Load existing if present (restart)
        if self._store_path.is_file():
            try:
                with open(self._store_path, encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    # Keep only files that still exist
                    self._canaries = {
                        p: h for p, h in raw.items() if isinstance(h, str) and Path(p).is_file()
                    }
            except (OSError, json.JSONDecodeError):
                self._canaries = {}

        if len(self._canaries) >= self._count:
            self._save()
            return [Path(p) for p in self._canaries]

        dirs = self._pick_dirs()
        names = list(_CANARY_NAMES)
        random.shuffle(names)
        created: list[Path] = []

        for i in range(self._count - len(self._canaries)):
            target_dir = dirs[i % len(dirs)]
            name = names[i % len(names)]
            # Avoid collisions with existing files / already-deployed canaries
            path = target_dir / name
            if path.exists() or str(path) in self._canaries:
                stem = path.stem
                suffix = path.suffix
                path = target_dir / f"{stem}_{random.randint(1000, 9999)}{suffix}"

            content = self._plain_content()
            try:
                with open(path, "wb") as f:
                    f.write(content)
            except OSError as exc:
                logger.warning("Failed to create canary %s: %s", path, exc)
                continue

            self._set_hidden(path)
            digest = hashlib.sha256(content).hexdigest()
            self._canaries[str(path)] = digest
            created.append(path)
            logger.info("Deployed canary: %s", path)

        self._save()
        return created

    def _save(self) -> None:
        try:
            with open(self._store_path, "w", encoding="utf-8") as f:
                json.dump(self._canaries, f, indent=2, sort_keys=True)
        except OSError as exc:
            logger.warning("Failed to write canaries.json: %s", exc)

    def is_canary(self, path: str | Path) -> bool:
        """Return True if *path* is a known canary path."""
        p = str(Path(path))
        if p in self._canaries:
            return True
        # Also try resolved form
        try:
            rp = str(Path(path).resolve(strict=False))
        except OSError:
            return False
        return rp in self._canaries

    def is_trigger(self, raw_type: str, src: str | None, dest: str | None) -> bool:
        """Return True only for delete/rename of a canary, or content-changing modify.

        Modified events with identical hash (attribute-only change, our own
        creation) and any non-write events MUST return False. Canaries fire on
        modify/rename/delete only; never on reads or metadata access.
        """
        if not self._canaries:
            return False

        if raw_type == "deleted":
            return self.is_canary(src) if src else False

        if raw_type == "renamed":
            return (bool(src) and self.is_canary(src)) or (bool(dest) and self.is_canary(dest))

        if raw_type == "modified":
            if not src or not self.is_canary(src):
                return False
            stored = self._canaries.get(str(Path(src)))
            if stored is None:
                try:
                    stored = self._canaries.get(str(Path(src).resolve(strict=False)))
                except OSError:
                    stored = None
            if stored is None:
                return False
            current = self._sha256_file(Path(src))
            if current is None:
                # File vanished or locked mid-modify — treat as potential trigger
                # only if we can confirm size mismatch; otherwise be conservative.
                try:
                    size = Path(src).stat().st_size
                    # Without a stored size we rely on hash; unreadable => no false trigger
                    _ = size
                except OSError:
                    pass
                return False
            # Trigger only when content hash differs from the stored canary hash
            return current != stored

        # created and any other types never trigger
        return False

    def remove(self) -> None:
        """Delete deployed canaries on stop and clear the store."""
        for path_str in list(self._canaries.keys()):
            try:
                Path(path_str).unlink(missing_ok=True)
            except OSError as exc:
                logger.debug("Could not remove canary %s: %s", path_str, exc)
        self._canaries.clear()
        try:
            if self._store_path.is_file():
                self._store_path.unlink()
        except OSError:
            pass
        logger.info("Canaries removed")

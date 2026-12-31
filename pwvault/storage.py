"""The encrypted vault file: create, unlock, edit, save, lock."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable

from . import crypto
from .models import Entry

PAYLOAD_FORMAT = "LocalPasswordVault"
PAYLOAD_VERSION = 1
DEFAULT_SETTINGS = {
    "auto_lock_minutes": 5,
    "clipboard_clear_seconds": 20,
    "lock_on_minimize": False,
}
#: The start of a vault file holds the random nonce of that save, so it differs after every save.
_HEAD_BYTES = 1024
LOCK_TIMEOUT_SECONDS = 15.0


class VaultLockedError(RuntimeError):
    """Raised when an operation needs an unlocked vault."""


class VaultBusyError(OSError):
    """Another program (the app or the browser extension's helper) kept the vault file busy for too long."""


class VaultKeyChangedError(crypto.WrongPasswordError):
    """The vault file was re-encrypted elsewhere (its master password was changed in another program)."""


#: What identifies one saved version of the file: (mtime, size, hash of the first bytes). The hash catches
#: two saves in the same timestamp tick (FAT32 USB sticks keep times to 2 seconds) with the same size.
Stamp = tuple[int, int, bytes]


def _stamp_of(st: os.stat_result, data: bytes) -> Stamp:
    return st.st_mtime_ns, st.st_size, hashlib.sha256(data[:_HEAD_BYTES]).digest()


def _read_file(path: Path) -> tuple[bytes, Stamp]:
    """The file's bytes and the stamp of exactly that version (taken from the same open handle)."""
    with open(path, "rb") as fh:
        st = os.fstat(fh.fileno())
        data = fh.read()
    return data, _stamp_of(st, data)


def _current_stamp(path: Path) -> Stamp | None:
    try:
        with open(path, "rb") as fh:
            st = os.fstat(fh.fileno())
            head = fh.read(_HEAD_BYTES)
    except OSError:
        return None
    return _stamp_of(st, head)


def _atomic_write(path: Path, data: bytes) -> Stamp:
    """Write via a temp file + rename so a crash never leaves a half-written vault. Returns the new stamp.

    The previous version is kept as ``<name>.bak``. The temp file has a unique name, so two programs
    can never write into the same one.
    """
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)  # a new folder is private on Linux
    # mkstemp makes the file readable only by you (on Linux); the rename keeps that, and so does the .bak copy.
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with open(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        # Renaming keeps the file's modification time, so this is the stamp it will have as the vault.
        stamp = _stamp_of(tmp.stat(), data)
        if path.exists():
            shutil.copy2(path, path.with_name(path.name + ".bak"))
        # Antivirus / indexers occasionally hold a brief lock on Windows; retry.
        for attempt in range(10):
            try:
                os.replace(tmp, path)
                return stamp
            except PermissionError:
                if attempt == 9:
                    raise
                time.sleep(0.1)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    raise AssertionError("unreachable")


class _FileLock:
    """Exclusive lock on ``<vault>.lock`` so the app and the browser extension's helper (separate
    programs) take turns: each reads the latest file, applies its change and writes it as one step."""

    def __init__(self, path: Path, timeout: float | None = None):
        self.path = path
        self.timeout = LOCK_TIMEOUT_SECONDS if timeout is None else timeout
        self.fd: int | None = None

    def acquire(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                if sys.platform == "win32":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.fd = fd
                return
            except OSError:
                if time.monotonic() > deadline:
                    os.close(fd)
                    raise VaultBusyError("The vault file is busy (another program is saving it). Try again.") from None
                time.sleep(0.05)

    def release(self) -> None:
        fd, self.fd = self.fd, None
        if fd is None:
            return
        try:
            if sys.platform == "win32":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(fd)


def _parse_payload(plaintext: bytes) -> dict:
    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise crypto.VaultFormatError("The vault contents are corrupted") from exc
    if not isinstance(payload, dict) or payload.get("format") != PAYLOAD_FORMAT:
        raise crypto.VaultFormatError("Unrecognised vault contents")
    if not isinstance(payload.get("version", 0), int) or payload.get("version", 0) > PAYLOAD_VERSION:
        raise crypto.VaultFormatError("This vault was saved by a newer version of the app - update this app "
                                      "to open it")
    return payload


class Vault:
    """An unlocked vault held in memory. Every change is saved immediately."""

    def __init__(self, path: Path, key: bytearray, kdf: dict, payload: dict, stamp: Stamp | None = None):
        self.path = Path(path)
        self._key: bytearray | None = key
        self._kdf = kdf
        self.created: float = payload.get("created", time.time())
        self._load_payload(payload)
        # The version of the file we last read or wrote - to notice saves by another program
        # (the browser extension's helper, or a second copy of the app).
        self._stamp: Stamp | None = stamp
        self._guard = threading.RLock()
        self._lock_depth = 0

    def _load_payload(self, payload: dict) -> None:
        self.settings: dict = {**DEFAULT_SETTINGS, **payload.get("settings", {})}
        self.entries: list[Entry] = [
            Entry.from_dict(e) for e in payload.get("entries", []) if isinstance(e, dict)
        ]

    @contextmanager
    def _exclusive(self):
        """Hold the vault's file lock (re-entrant within this object)."""
        with self._guard:
            file_lock = None
            if self._lock_depth == 0:
                file_lock = _FileLock(self.path.with_name(self.path.name + ".lock"))
                file_lock.acquire()
            self._lock_depth += 1
            try:
                yield
            finally:
                self._lock_depth -= 1
                if file_lock is not None:
                    file_lock.release()

    def changed_on_disk(self) -> bool:
        stamp = _current_stamp(self.path)
        return stamp is not None and stamp != self._stamp

    def reload_if_changed(self, keep_settings: bool = False) -> bool:
        """Re-read the file if another program saved it since; True if anything was reloaded.

        Raises VaultKeyChangedError (a WrongPasswordError) if the file now has a different key (master
        password changed elsewhere), VaultFormatError if it can't be read (e.g. saved by a newer version).
        """
        key = self._require_unlocked()
        if not self.changed_on_disk():
            return False
        blob, stamp = _read_file(self.path)
        document = crypto.read_header(blob)
        try:
            plaintext = crypto.decrypt_vault(blob, key)
        except crypto.WrongPasswordError:
            raise VaultKeyChangedError("The vault file now has a different master password (it was changed "
                                       "in another program)") from None
        payload = _parse_payload(plaintext)
        settings = self.settings
        self._load_payload(payload)
        if keep_settings:
            self.settings = settings
        self._kdf = document["kdf"]
        self._stamp = stamp
        return True

    # -------------------------------------------------------------- lifecycle
    @classmethod
    def create(cls, path: Path | str, master_password: str, kdf_params: dict | None = None) -> "Vault":
        path = Path(path)
        if path.exists():
            raise FileExistsError(f"A file already exists at {path}")
        kdf = crypto.new_kdf_params(kdf_params)
        key = crypto.derive_key(master_password, kdf)
        vault = cls(path, key, kdf, {"created": time.time()})
        vault.save()
        return vault

    @classmethod
    def unlock(cls, path: Path | str, master_password: str) -> "Vault":
        path = Path(path)
        blob, stamp = _read_file(path)  # the stamp of these exact bytes, before the slow key derivation
        document = crypto.read_header(blob)
        return cls._open(path, blob, stamp, document, crypto.derive_key(master_password, document["kdf"]))

    @classmethod
    def unlock_with_key(cls, path: Path | str, key: bytes | bytearray) -> "Vault":
        """Reopen with a key kept by PIN unlock (no Argon2id run).

        Raises WrongPasswordError if the file's key has changed since (e.g. a new master password).
        """
        path = Path(path)
        blob, stamp = _read_file(path)
        return cls._open(path, blob, stamp, crypto.read_header(blob), bytearray(key))

    def key_copy(self) -> bytearray:
        """A copy of the vault key (for PIN unlock); wipe it after use."""
        return bytearray(self._require_unlocked())

    @classmethod
    def _open(cls, path: Path, blob: bytes, stamp: Stamp, document: dict, key: bytearray) -> "Vault":
        try:
            payload = _parse_payload(crypto.decrypt_vault(blob, key))
        except crypto.VaultCryptoError:
            crypto.wipe(key)
            raise
        return cls(path, key, document["kdf"], payload, stamp)

    @property
    def is_locked(self) -> bool:
        return self._key is None

    def lock(self) -> None:
        """Forget the key and the decrypted entries."""
        crypto.wipe(self._key)
        self._key = None
        self.entries = []

    def _require_unlocked(self) -> bytearray:
        if self._key is None:
            raise VaultLockedError("The vault is locked")
        return self._key

    def save(self) -> None:
        """Save the settings (item changes go through add/update/delete, which save by themselves).

        If another program saved meanwhile, its items are loaded first so they aren't overwritten.
        """
        self._require_unlocked()
        with self._exclusive():
            self.reload_if_changed(keep_settings=True)
            self._write()

    def _write(self) -> None:
        """Encrypt and write what's in memory. Call with the file lock held."""
        key = self._require_unlocked()
        payload = {
            "format": PAYLOAD_FORMAT,
            "version": PAYLOAD_VERSION,
            "created": self.created,
            "saved": time.time(),
            "settings": self.settings,
            "entries": [e.to_dict() for e in self.entries],
        }
        plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._stamp = _atomic_write(self.path, crypto.encrypt_vault(plaintext, key, self._kdf))

    # ------------------------------------------------------- master password
    def verify_master_password(self, password: str) -> bool:
        key = self._require_unlocked()
        candidate = crypto.derive_key(password, self._kdf)
        try:
            return crypto.keys_equal(candidate, key)
        finally:
            crypto.wipe(candidate)

    def change_master_password(self, current: str, new: str, kdf_params: dict | None = None) -> None:
        """Raises WrongPasswordError if ``current`` is wrong, VaultKeyChangedError if the file was
        re-encrypted elsewhere meanwhile."""
        if not self.verify_master_password(current):
            raise crypto.WrongPasswordError("The current master password is incorrect")
        new_kdf = crypto.new_kdf_params(kdf_params)  # new salt too
        new_key = crypto.derive_key(new, new_kdf)  # slow - before taking the file lock
        in_use = False
        try:
            with self._exclusive():
                self.reload_if_changed(keep_settings=True)  # with the old key, before re-keying
                old_key, old_kdf = self._key, self._kdf
                self._key, self._kdf = new_key, new_kdf
                try:
                    self._write()
                except BaseException:
                    self._key, self._kdf = old_key, old_kdf
                    raise
                in_use = True
                crypto.wipe(old_key)
                # The .bak file is still encrypted with the old password - replace it.
                shutil.copy2(self.path, self.path.with_name(self.path.name + ".bak"))
        finally:
            if not in_use:  # whatever stopped it - the file staying busy too
                crypto.wipe(new_key)

    # ----------------------------------------------------------------- entries
    def _commit(self, mutate) -> None:
        """Apply a change to the latest file and save it, as one step no other program can interleave with.
        Rolls back the in-memory change if saving fails."""
        self._require_unlocked()
        with self._exclusive():
            self.reload_if_changed()  # apply the change to the latest file, not a stale copy
            snapshot = list(self.entries)
            try:
                mutate()
                self._write()
            except Exception:
                self.entries = snapshot
                raise

    def get_entry(self, entry_id: str) -> Entry | None:
        return next((e for e in self.entries if e.id == entry_id), None)

    def add_entry(self, entry: Entry) -> None:
        self._commit(lambda: self.entries.append(entry))

    def update_entry(self, entry: Entry) -> bool:
        """Save a changed item. Returns False if it had been deleted meanwhile (by another program) -
        it's added back then, so the changes aren't lost."""
        found = []

        def mutate():
            entry.touch()
            for i, existing in enumerate(self.entries):
                if existing.id == entry.id:
                    self.entries[i] = entry
                    found.append(True)
                    return
            self.entries.append(entry)

        self._commit(mutate)
        return bool(found)

    def delete_entry(self, entry_id: str) -> None:
        def mutate():
            self.entries = [e for e in self.entries if e.id != entry_id]

        self._commit(mutate)

    def count_duplicates(self, entries: Iterable[Entry]) -> int:
        existing = {e.fingerprint() for e in self.entries}
        return sum(1 for e in entries if e.fingerprint() in existing)

    def add_entries(self, entries: Iterable[Entry], skip_duplicates: bool = True) -> tuple[int, int]:
        """Bulk add (used by import). Returns ``(added, skipped_duplicates)``."""
        seen = {e.fingerprint() for e in self.entries}
        to_add: list[Entry] = []
        skipped = 0
        for entry in entries:
            fp = entry.fingerprint()
            if skip_duplicates and fp in seen:
                skipped += 1
                continue
            seen.add(fp)
            to_add.append(entry)
        if to_add:
            self._commit(lambda: self.entries.extend(to_add))
        return len(to_add), skipped

    def folders(self) -> list[str]:
        return sorted({e.folder for e in self.entries if e.folder}, key=str.lower)

"""Quick unlock with a short PIN (4-6 digits) - a convenience lock on top of the master password.

How it works (the same idea as Bitwarden's "unlock with PIN"):

* After you unlock with the master password, the vault key is kept **encrypted with a key derived
  from the PIN** (Argon2id). When the app auto-locks, the plain key is wiped; the PIN can decrypt
  the encrypted copy and reopen the vault without the slow master-password derivation.
* That encrypted copy lives **only in memory**. When the app is closed, the master password is
  needed again.
* After **5 wrong PINs** the encrypted copy is wiped and the master password is required.
* So the PIN can be set up again automatically after the next master-password unlock, the PIN is
  stored in config.json **encrypted with the vault key** - unreadable without the master password.

A 4-6 digit PIN has only 10,000-1,000,000 combinations, so it never protects the vault *file*: that is
always the master password's job. The PIN only guards an app that is already running.
"""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from . import appconfig, crypto

MIN_DIGITS = 4
MAX_DIGITS = 6
MAX_ATTEMPTS = 5
#: Argon2id for the PIN: lighter than the vault's (it only has to be quick to unlock), memory-hard all the same.
PIN_KDF = {"memory_cost": 65_536, "iterations": 3, "lanes": 4}
_KEY_AAD = b"LPV-PIN-KEY-v1"
_PIN_AAD = b"LPV-PIN-v1"
_PIN_PAD = 16  # sealed PINs are padded so their length doesn't reveal the number of digits
_CONFIG_KEY = "pin_unlock"


class PinError(Exception):
    """Base class for PIN unlock problems."""


class WrongPinError(PinError):
    def __init__(self, attempts_left: int):
        super().__init__(f"Wrong PIN. {attempts_left} attempt{'s' if attempts_left != 1 else ''} left.")
        self.attempts_left = attempts_left


class PinLockedOutError(PinError):
    def __init__(self):
        super().__init__("Too many wrong PINs. Enter your master password.")


def pin_problem(pin: str, confirm: str | None = None) -> str | None:
    """Why a PIN can't be used (None if it's fine)."""
    if not (pin.isascii() and pin.isdigit()) or not MIN_DIGITS <= len(pin) <= MAX_DIGITS:
        return f"The PIN must be {MIN_DIGITS} to {MAX_DIGITS} digits."
    if len(set(pin)) == 1:
        return "Don't use one digit repeated (like 1111) - it's the first thing anyone tries."
    if pin in "01234567890123456789" or pin in "98765432109876543210":
        return "Don't use a run of digits (like 1234 or 9876) - it's the first thing anyone tries."
    if confirm is not None and confirm != pin:
        return "The two PINs don't match."
    return None


def _pin_key(pin: str, salt: bytes) -> bytes:
    return Argon2id(salt=salt, length=crypto.KEY_LENGTH, iterations=PIN_KDF["iterations"], lanes=PIN_KDF["lanes"],
                    memory_cost=PIN_KDF["memory_cost"]).derive(pin.encode("ascii"))


@dataclass
class PinLock:
    """The vault key, encrypted with the PIN. Lives in memory only."""

    vault_path: Path
    salt: bytes
    nonce: bytes
    wrapped: bytes
    attempts_left: int = MAX_ATTEMPTS
    _wiped: bool = field(default=False, repr=False)

    @classmethod
    def create(cls, pin: str, vault_key: bytes | bytearray, vault_path: Path | str) -> "PinLock":
        salt, nonce = os.urandom(16), os.urandom(crypto.NONCE_LENGTH)
        wrapped = AESGCM(_pin_key(pin, salt)).encrypt(nonce, bytes(vault_key), _KEY_AAD)
        return cls(Path(vault_path).resolve(), salt, nonce, wrapped)

    def matches(self, vault_path: Path | str) -> bool:
        return not self._wiped and self.attempts_left > 0 and Path(vault_path).resolve() == self.vault_path

    def open(self, pin: str) -> bytearray:
        """The vault key. Raises WrongPinError, or PinLockedOutError after too many wrong PINs."""
        if self._wiped or self.attempts_left <= 0:
            raise PinLockedOutError()
        try:
            return bytearray(AESGCM(_pin_key(pin, self.salt)).decrypt(self.nonce, self.wrapped, _KEY_AAD))
        except InvalidTag:
            self.attempts_left -= 1
            if self.attempts_left <= 0:
                self.wipe()
                raise PinLockedOutError() from None
            raise WrongPinError(self.attempts_left) from None

    def wipe(self) -> None:
        self.wrapped = b""
        self._wiped = True
        self.attempts_left = 0


# ----------------------------------------------------- the PIN, sealed with the vault key
def seal_pin(pin: str, vault_key: bytes | bytearray) -> dict:
    nonce = os.urandom(crypto.NONCE_LENGTH)
    data = AESGCM(bytes(vault_key)).encrypt(nonce, pin.encode("ascii").ljust(_PIN_PAD, b"\0"), _PIN_AAD)
    return {"nonce": base64.b64encode(nonce).decode("ascii"), "data": base64.b64encode(data).decode("ascii")}


def unseal_pin(sealed: object, vault_key: bytes | bytearray) -> str | None:
    """The PIN, or None if it can't be read with this key (e.g. the master password was changed elsewhere)."""
    if not isinstance(sealed, dict):
        return None
    try:
        nonce = base64.b64decode(str(sealed.get("nonce", "")), validate=True)
        data = base64.b64decode(str(sealed.get("data", "")), validate=True)
        pin = AESGCM(bytes(vault_key)).decrypt(nonce, data, _PIN_AAD).rstrip(b"\0").decode("ascii")
    except (binascii.Error, ValueError, InvalidTag, UnicodeDecodeError):
        return None
    return pin if pin.isdigit() and MIN_DIGITS <= len(pin) <= MAX_DIGITS else None


def _key_for(vault_path: Path | str) -> str:
    # Config keys are lower-cased full paths: on Windows (the only supported desktop OS) file names
    # are case-insensitive, so C:\Vault.pv and c:\VAULT.PV must share one entry. On a case-sensitive
    # filesystem two distinct files could collide here - acceptable, since the sealed value is
    # per-vault and a collision only means "PIN already armed for a same-named file".
    return str(Path(vault_path).resolve()).lower()


def load_sealed(vault_path: Path | str) -> dict | None:
    value = appconfig.load_section(_CONFIG_KEY).get(_key_for(vault_path))
    return value if isinstance(value, dict) else None


def save_sealed(vault_path: Path | str, sealed: dict) -> None:
    section = appconfig.load_section(_CONFIG_KEY)
    section[_key_for(vault_path)] = sealed
    appconfig.update_config(**{_CONFIG_KEY: section})


def forget(vault_path: Path | str) -> None:
    section = appconfig.load_section(_CONFIG_KEY)
    if section.pop(_key_for(vault_path), None) is not None:
        appconfig.update_config(**{_CONFIG_KEY: section})

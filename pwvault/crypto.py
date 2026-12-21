"""Key derivation and authenticated encryption for the vault file.

Design
------
* The master password is **never stored** - not even as a hash. It is
  stretched with **Argon2id** (a memory-hard key-derivation function that
  makes GPU/ASIC guessing expensive) into a 256-bit key.
* The *entire* vault payload (titles, usernames, URLs, notes and passwords)
  is encrypted with **AES-256-GCM**, an authenticated cipher. A fresh random
  96-bit nonce is generated on every save.
* The file header (format id, cipher name, KDF parameters and salt) is bound
  to the ciphertext as GCM *associated data*, so any tampering with it is
  detected on unlock.
* A wrong master password and a modified/corrupted file both surface as the
  same authentication failure, so the file offers no shortcut to test
  password guesses other than running the full Argon2id derivation.

Passwords inside a password manager must be *encrypted* (reversible with the
key) rather than *hashed* (one-way), because you need to read them back to
log in to websites.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

MAGIC = "LPV1"
CIPHER = "AES-256-GCM"
KEY_LENGTH = 32  # 256-bit key
SALT_LENGTH = 16
NONCE_LENGTH = 12

#: Argon2id cost used for new vaults: 256 MiB of memory, 4 passes, 4 lanes.
#: (Stronger than the OWASP minimum of 19 MiB / 2 passes; still unlocks in
#: well under a second on a modern PC.) The values are stored in the vault
#: header, so they can be raised later without breaking existing vaults.
DEFAULT_KDF_PARAMS = {"memory_cost": 262_144, "iterations": 4, "lanes": 4}

# Sanity limits for parameters read from a file, so a malicious vault file
# cannot make the app try to allocate absurd amounts of memory.
_KDF_LIMITS = {
    "memory_cost": (8, 4 * 1024 * 1024),  # KiB -> up to 4 GiB
    "iterations": (1, 100),
    "lanes": (1, 64),
}


class VaultCryptoError(Exception):
    """Base class for vault encryption errors."""


class WrongPasswordError(VaultCryptoError):
    """The master password is wrong, or the vault file was modified."""


class VaultFormatError(VaultCryptoError):
    """The file is not a vault file, or it uses unsupported parameters."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: object, what: str) -> bytes:
    if not isinstance(text, str):
        raise VaultFormatError(f"Missing or invalid {what}")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultFormatError(f"Invalid {what}") from exc


def normalize_password(password: str) -> bytes:
    """NFC-normalise so the same password typed via different input methods matches."""
    return unicodedata.normalize("NFC", password).encode("utf-8")


def validate_kdf_params(kdf: object) -> None:
    if not isinstance(kdf, dict) or kdf.get("name") != "argon2id":
        raise VaultFormatError("Unsupported key-derivation function")
    for name, (low, high) in _KDF_LIMITS.items():
        value = kdf.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise VaultFormatError(f"Invalid Argon2id parameter: {name}")
    if kdf["memory_cost"] < 8 * kdf["lanes"]:
        raise VaultFormatError("Invalid Argon2id parameters: memory_cost too small for lanes")
    if len(_b64d(kdf.get("salt"), "salt")) < SALT_LENGTH:
        raise VaultFormatError("Salt is too short")


def new_kdf_params(overrides: dict | None = None) -> dict:
    """Fresh Argon2id parameters with a new random salt."""
    params = {"name": "argon2id", **DEFAULT_KDF_PARAMS, **(overrides or {})}
    params["salt"] = _b64e(os.urandom(SALT_LENGTH))
    validate_kdf_params(params)
    return params


def derive_key(password: str, kdf: dict) -> bytearray:
    """Stretch the master password into a 256-bit key (returned as a wipeable bytearray)."""
    validate_kdf_params(kdf)
    argon = Argon2id(
        salt=_b64d(kdf["salt"], "salt"),
        length=KEY_LENGTH,
        iterations=kdf["iterations"],
        lanes=kdf["lanes"],
        memory_cost=kdf["memory_cost"],
    )
    return bytearray(argon.derive(normalize_password(password)))


def wipe(buffer: bytearray | None) -> None:
    """Best-effort overwrite of key material held in a mutable buffer."""
    if buffer is not None:
        for i in range(len(buffer)):
            buffer[i] = 0


def keys_equal(a: bytes | bytearray, b: bytes | bytearray) -> bool:
    return hmac.compare_digest(bytes(a), bytes(b))


def _header(kdf: dict) -> dict:
    return {"magic": MAGIC, "cipher": CIPHER, "kdf": kdf}


def _associated_data(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_vault(plaintext: bytes, key: bytes | bytearray, kdf: dict) -> bytes:
    """Encrypt the serialized vault payload into the on-disk file format."""
    header = _header(kdf)
    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = AESGCM(bytes(key)).encrypt(nonce, plaintext, _associated_data(header))
    document = {**header, "nonce": _b64e(nonce), "ciphertext": _b64e(ciphertext)}
    return json.dumps(document, indent=2).encode("utf-8")


def read_header(blob: bytes) -> dict:
    """Parse and validate a vault file, returning its JSON document."""
    try:
        document = json.loads(blob.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultFormatError("This is not a Local Password Vault file") from exc
    if not isinstance(document, dict) or document.get("magic") != MAGIC:
        raise VaultFormatError("This is not a Local Password Vault file")
    if document.get("cipher") != CIPHER:
        raise VaultFormatError(f"Unsupported cipher: {document.get('cipher')!r}")
    validate_kdf_params(document.get("kdf"))
    return document


def decrypt_vault(blob: bytes, key: bytes | bytearray) -> bytes:
    """Decrypt a vault file. Raises WrongPasswordError if authentication fails."""
    document = read_header(blob)
    nonce = _b64d(document.get("nonce"), "nonce")
    ciphertext = _b64d(document.get("ciphertext"), "ciphertext")
    if len(nonce) != NONCE_LENGTH:
        raise VaultFormatError("Invalid nonce length")
    try:
        return AESGCM(bytes(key)).decrypt(nonce, ciphertext, _associated_data(_header(document["kdf"])))
    except InvalidTag as exc:
        raise WrongPasswordError(
            "Incorrect master password, or the vault file has been modified"
        ) from exc

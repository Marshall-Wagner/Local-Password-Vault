"""Import items from password-manager exports and archives.

Supported inputs
----------------
* **Proton Pass**
    - ``Proton Pass_export_*.zip``  -> ``Proton Pass/data.json``
    - PGP-encrypted export ZIP      -> ``Proton Pass/data.pgp`` (decrypted in memory
      with the export passphrase you chose; also this app's "PGP .zip (for Proton Pass)")
    - a bare ``data.json`` / ``data.pgp``
    - the ``.csv`` export (incl. card/identity details embedded in the note column)
* **Bitwarden** ``.json`` export - unencrypted, or "Password protected" (decrypted with the file
  password you chose; "Account restricted" exports can only be opened by Bitwarden itself). This app's
  "Encrypted .json (for Bitwarden)" export is the password-protected kind.
* This app's own plain JSON export (from Windows or Android).
* **Generic CSV** from Chrome/Edge, Firefox, Bitwarden, LastPass, 1Password,
  KeePass/KeePassXC and others - columns are detected from the header row.
* **Archives** containing any of the above: ``.zip`` (incl. legacy
  password-protected ZIPs), ``.tar``, ``.tar.gz``/``.tgz``, ``.tar.bz2``,
  ``.tar.xz`` and single-file ``.gz``/``.bz2``/``.xz``. Nested archives are
  followed a few levels deep.

Archives are read **entirely in memory**. Nothing is extracted to disk, so the
plaintext passwords inside an export never land in a temp folder, and
path-traversal ("zip slip") tricks have nothing to write to. Size limits guard
against decompression bombs.
"""

from __future__ import annotations

import bz2
import csv
import io
import json
import lzma
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Callable, Optional
from urllib.parse import urlparse

from . import pgp
from .exporters import EXPORT_FORMAT, PROTON_NO_FOLDER_DESCRIPTION
from .models import MAX_PASSWORD_HISTORY, CustomField, Entry

MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_MEMBER_BYTES = 128 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_MEMBERS = 20_000
MAX_DEPTH = 4

#: ``ask_secret(kind, name)`` -> secret or None (cancel). ``kind`` is "zip" or "pgp".
SecretCallback = Callable[[str, str], Optional[str]]

_MEMBER_SUFFIXES = (".json", ".csv", ".tsv", ".pgp", ".gpg", ".zip", ".tar", ".gz", ".tgz",
                    ".bz2", ".tbz2", ".xz", ".txz")
_HIDDEN_HINTS = ("password", "pin", "number", "cvv", "cvc", "verification", "secret", "ssn",
                 "social", "passport", "license", "licence", "private", "token", "iban", "totp")


class ImportFailed(Exception):
    """The file could not be imported (message is shown to the user)."""


class ImportCancelled(ImportFailed):
    """The user cancelled a password/passphrase prompt."""


@dataclass
class ImportResult:
    entries: list[Entry] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    #: True when the file on disk contains readable (unencrypted) passwords.
    plaintext_on_disk: bool = True

    def counts_by_type(self) -> Counter:
        return Counter(e.item_type for e in self.entries)


@dataclass
class _Context:
    ask_secret: SecretCallback | None
    result: ImportResult
    total_bytes: int = 0
    used_encryption: bool = False

    def account(self, size: int) -> None:
        self.total_bytes += size
        if self.total_bytes > MAX_TOTAL_BYTES:
            raise ImportFailed("The archive expands to more than 512 MB - refusing to continue "
                               "(this looks like a decompression bomb).")

    def secret(self, kind: str, name: str) -> str:
        value = self.ask_secret(kind, name) if self.ask_secret else None
        if not value:
            raise ImportCancelled("Import cancelled.")
        self.used_encryption = True
        return value


# =============================================================== entry point
def import_file(path: str | os.PathLike, ask_secret: SecretCallback | None = None) -> ImportResult:
    """Read ``path`` (an export file or an archive) and return the items found."""
    path = Path(path)
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ImportFailed("The file is larger than 512 MB.")
    result = ImportResult()
    ctx = _Context(ask_secret, result)
    _import_blob(path.name, path.name, path.read_bytes(), ctx, depth=0)
    # Encrypted export -> the file on disk is safe; anything else is plaintext.
    result.plaintext_on_disk = not ctx.used_encryption
    if not result.entries and not result.warnings:
        result.warnings.append("No password data was found in this file.")
    return result


def _detect(name: str, data: bytes, depth: int) -> str:
    lower = name.lower()
    head = data[:1024]
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"BZh"):
        return "bz2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if head.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if b"-----BEGIN PGP MESSAGE-----" in head or lower.endswith((".pgp", ".gpg")):
        return "pgp"
    if lower.endswith(".tar"):
        return "tar"
    if lower.endswith(".json") or head.lstrip(b"\xef\xbb\xbf \t\r\n")[:1] in (b"{", b"["):
        return "json"
    if lower.endswith((".csv", ".tsv")) or (depth == 0 and lower.endswith(".txt")):
        return "csv"
    return "unknown"


def _import_blob(display: str, name: str, data: bytes, ctx: _Context, depth: int) -> None:
    if depth > MAX_DEPTH:
        ctx.result.warnings.append(f"{display}: archives nested too deeply - skipped.")
        return
    kind = _detect(name, data, depth)
    if kind == "zip":
        _import_zip(display, data, ctx, depth)
    elif kind == "tar":
        _import_tar(display, data, ctx, depth)
    elif kind in ("gzip", "bz2", "xz"):
        inner = _decompress(kind, data, display)
        ctx.account(len(inner))
        _import_blob(display, _strip_compression_suffix(name), inner, ctx, depth + 1)
    elif kind == "pgp":
        passphrase = ctx.secret("pgp", display)
        plain = decrypt_pgp(data, passphrase)
        ctx.account(len(plain))
        inner_name = re.sub(r"\.(pgp|gpg)$", "", name, flags=re.I)
        if inner_name == name or "." not in PurePosixPath(inner_name).name:
            inner_name += ".json"
        _import_blob(f"{display} (decrypted)", inner_name, plain, ctx, depth + 1)
    elif kind == "json":
        _import_json(display, data, ctx)
    elif kind == "csv":
        _import_csv(display, data, ctx)
    elif kind in ("7z", "rar"):
        ctx.result.warnings.append(
            f"{display}: {kind.upper()} archives are not supported. Extract it (e.g. with 7-Zip) "
            "and import the extracted export file, or re-compress it as .zip.")
    else:
        ctx.result.warnings.append(f"{display}: unrecognised file type - skipped.")


# ================================================================== archives
def _strip_compression_suffix(name: str) -> str:
    lower = name.lower()
    for suffix, replacement in ((".tgz", ".tar"), (".tbz2", ".tar"), (".txz", ".tar"),
                                (".gz", ""), (".bz2", ""), (".xz", "")):
        if lower.endswith(suffix):
            return name[: -len(suffix)] + replacement
    return name


def _decompress(kind: str, data: bytes, display: str) -> bytes:
    if kind == "gzip":
        decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    elif kind == "bz2":
        decompressor = bz2.BZ2Decompressor()
    else:
        decompressor = lzma.LZMADecompressor()
    try:
        out = decompressor.decompress(data, MAX_MEMBER_BYTES + 1)
    except (zlib.error, OSError, EOFError, lzma.LZMAError, ValueError) as exc:
        raise ImportFailed(f"{display}: could not decompress ({exc}).") from exc
    if len(out) > MAX_MEMBER_BYTES:
        raise ImportFailed(f"{display}: decompressed data is larger than 128 MB.")
    return out


def _member_wanted(member: str, proton_roots: set[str]) -> bool:
    path = PurePosixPath(member.replace("\\", "/"))
    if "__MACOSX" in path.parts or path.name.startswith("._"):
        return False
    # Proton Pass puts item attachments in "<root>/files/" next to data.json -
    # they are user files, not password data.
    if any(PurePosixPath(root) / "files" in path.parents for root in proton_roots):
        return False
    return path.name.lower().endswith(_MEMBER_SUFFIXES)


def _proton_roots(names: list[str]) -> set[str]:
    roots = set()
    for name in names:
        path = PurePosixPath(name.replace("\\", "/"))
        if path.name.lower() in ("data.json", "data.pgp"):
            roots.add(str(path.parent))
    return roots


def _import_zip(display: str, data: bytes, ctx: _Context, depth: int) -> None:
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise ImportFailed(f"{display} is not a valid ZIP archive ({exc}).") from exc
    with archive:
        infos = [i for i in archive.infolist() if not i.is_dir()]
        if len(infos) > MAX_MEMBERS:
            raise ImportFailed(f"{display} contains too many files.")
        roots = _proton_roots([i.filename for i in infos])
        wanted = [i for i in infos if _member_wanted(i.filename, roots)]
        if not wanted:
            ctx.result.warnings.append(
                f"{display}: no export files (.json, .csv, .pgp or nested archives) inside.")
            return
        password: bytes | None = None
        for info in wanted:
            member_display = f"{display} > {info.filename}"
            if info.file_size > MAX_MEMBER_BYTES:
                ctx.result.warnings.append(f"{member_display}: larger than 128 MB - skipped.")
                continue
            encrypted = bool(info.flag_bits & 0x1)
            if encrypted and password is None:
                password = ctx.secret("zip", display).encode("utf-8")
            try:
                with archive.open(info, pwd=password if encrypted else None) as fh:
                    content = fh.read(MAX_MEMBER_BYTES + 1)
            except NotImplementedError as exc:
                raise ImportFailed(
                    f"{display} uses AES encryption or a compression method Python cannot read. "
                    "Extract it with 7-Zip and import the extracted file instead.") from exc
            except RuntimeError as exc:
                if "password" in str(exc).lower():
                    raise ImportFailed(f"Incorrect password for {display}.") from exc
                raise ImportFailed(f"{member_display}: {exc}") from exc
            except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
                if encrypted:
                    raise ImportFailed(f"Incorrect password for {display}.") from exc
                raise ImportFailed(f"{member_display} is corrupted ({exc}).") from exc
            if len(content) > MAX_MEMBER_BYTES:
                ctx.result.warnings.append(f"{member_display}: larger than 128 MB - skipped.")
                continue
            ctx.account(len(content))
            _import_blob(member_display, info.filename, content, ctx, depth + 1)


def _import_tar(display: str, data: bytes, ctx: _Context, depth: int) -> None:
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.TarError as exc:
        raise ImportFailed(f"{display} is not a valid TAR archive ({exc}).") from exc
    with archive:
        members = archive.getmembers()
        if len(members) > MAX_MEMBERS:
            raise ImportFailed(f"{display} contains too many files.")
        files = [m for m in members if m.isfile()]  # skip links, devices, directories
        roots = _proton_roots([m.name for m in files])
        wanted = [m for m in files if _member_wanted(m.name, roots)]
        if not wanted:
            ctx.result.warnings.append(
                f"{display}: no export files (.json, .csv, .pgp or nested archives) inside.")
            return
        for member in wanted:
            member_display = f"{display} > {member.name}"
            if member.size > MAX_MEMBER_BYTES:
                ctx.result.warnings.append(f"{member_display}: larger than 128 MB - skipped.")
                continue
            fh = archive.extractfile(member)
            if fh is None:
                continue
            content = fh.read(MAX_MEMBER_BYTES + 1)
            ctx.account(len(content))
            _import_blob(member_display, member.name, content, ctx, depth + 1)


# ====================================================================== PGP
_GPG_FALLBACKS = (
    r"C:\Program Files (x86)\GnuPG\bin\gpg.exe",
    r"C:\Program Files\GnuPG\bin\gpg.exe",
    r"C:\Program Files\Git\usr\bin\gpg.exe",
)


def find_gpg() -> str | None:
    found = shutil.which("gpg")
    if found:
        return found
    return next((c for c in _GPG_FALLBACKS if os.path.isfile(c)), None)


def decrypt_pgp(data: bytes, passphrase: str) -> bytes:
    """Decrypt a passphrase-protected OpenPGP message (Proton Pass ``data.pgp``, this app's own export) in
    memory. GnuPG, if installed, is only needed for unusual variants the built-in code doesn't handle."""
    try:
        return pgp.decrypt(data, passphrase, MAX_MEMBER_BYTES)
    except pgp.WrongPassphrase as exc:
        raise ImportFailed("Incorrect passphrase for the PGP-encrypted export.") from exc
    except pgp.Unsupported as exc:
        if not find_gpg():
            raise ImportFailed(
                f"This PGP file uses {exc}, which this app can't decrypt by itself.\n"
                "Install Gpg4win (gpg4win.org) and import it again, or export it again with a passphrase "
                "(AES).") from exc
        return _decrypt_pgp_with_gnupg(data, passphrase)
    except pgp.PgpError as exc:
        raise ImportFailed(str(exc)) from exc


def _decrypt_pgp_with_gnupg(data: bytes, passphrase: str) -> bytes:
    """GnuPG fallback. Only the *encrypted* message is written to a temporary file (GnuPG reads the
    passphrase from stdin); the decrypted output is read straight from GnuPG's stdout into memory and
    never touches the disk."""
    gpg = find_gpg()
    with tempfile.TemporaryDirectory(prefix="lpv-") as tmp:
        source = os.path.join(tmp, "export.pgp")
        with open(source, "wb") as fh:
            fh.write(data)
        cmd = [gpg, "--batch", "--yes", "--quiet", "--no-tty", "--no-symkey-cache",
               "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--decrypt", source]
        try:
            proc = subprocess.run(
                cmd, input=passphrase.encode("utf-8") + b"\n", capture_output=True, timeout=300,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired as exc:
            raise ImportFailed("GnuPG took too long to decrypt the export.") from exc
        except OSError as exc:
            raise ImportFailed(f"Could not run GnuPG ({exc}).") from exc
    if proc.returncode != 0 or not proc.stdout:
        err = proc.stderr.decode("utf-8", "replace").strip()
        if any(s in err.lower() for s in ("bad session key", "bad passphrase", "decryption failed")):
            raise ImportFailed("Incorrect passphrase for the PGP-encrypted export.")
        raise ImportFailed(f"GnuPG could not decrypt the export:\n{err[-600:]}")
    return proc.stdout


# ================================================================= helpers
def _decode_text(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def _pretty(key: str) -> str:
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(key)).replace("_", " ").strip()
    return words[:1].upper() + words[1:].lower() if words else "Field"


def _is_hidden(name: str) -> bool:
    lower = name.lower().replace(" ", "")
    return any(hint in lower for hint in _HIDDEN_HINTS)


def _timestamp(value) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and value > 0:
        return value / 1000 if value > 1e11 else float(value)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.isdigit():
            return _timestamp(int(text))
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
    return None


def _host(url: str) -> str:
    try:
        host = urlparse(url if "://" in url else f"https://{url}").hostname or ""
    except ValueError:
        return ""
    return host.removeprefix("www.")


def _ensure_title(entry: Entry) -> None:
    if not entry.title.strip():
        entry.title = _host(entry.primary_url) or entry.login_name or entry.email or "Untitled"


def _dedupe(values) -> list[str]:
    return list(dict.fromkeys(str(v).strip() for v in values if v and str(v).strip()))


def _extra_field(item: dict) -> CustomField | None:
    """Proton-style ``{fieldName, type, data: {content | totpUri | timestamp}}``."""
    name = item.get("fieldName") or item.get("name") or "Field"
    data = item.get("data")
    if isinstance(data, dict):
        value = data.get("content") or data.get("totpUri") or data.get("timestamp") or ""
    else:
        value = item.get("value") or ""
    if not value:
        return None
    return CustomField(str(name), str(value), item.get("type") in ("hidden", "totp") or _is_hidden(str(name)))


def _flatten_fields(content: dict, skip: tuple[str, ...] = (), prefix: str = "") -> list[CustomField]:
    """Turn the remaining keys of a card/identity/custom item into custom fields."""
    out: list[CustomField] = []
    for key, value in content.items():
        if key in skip:
            continue
        label = f"{prefix}{_pretty(key)}"
        if isinstance(value, str):
            if value.strip():
                out.append(CustomField(label, value, _is_hidden(key)))
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            if value:
                out.append(CustomField(label, str(value), _is_hidden(key)))
        elif isinstance(value, list):
            for element in value:
                if not isinstance(element, dict):
                    continue
                if "sectionFields" in element:
                    section = str(element.get("sectionName") or "Section")
                    for sub in element.get("sectionFields") or []:
                        cf = _extra_field(sub) if isinstance(sub, dict) else None
                        if cf:
                            cf.name = f"{section}: {cf.name}"
                            out.append(cf)
                elif "fieldName" in element:
                    cf = _extra_field(element)
                    if cf:
                        out.append(cf)
        elif isinstance(value, dict):
            out.extend(_flatten_fields(value, prefix=f"{label}: "))
    return out


def _add(ctx: _Context, display: str, fmt: str, entries: list[Entry], warnings: list[str]) -> None:
    ctx.result.entries.extend(entries)
    ctx.result.warnings.extend(f"{display}: {w}" for w in warnings)
    ctx.result.sources.append(f"{display} - {fmt}, {len(entries)} item(s)")


# ===================================================================== JSON
def _import_json(display: str, data: bytes, ctx: _Context) -> None:
    try:
        doc = json.loads(_decode_text(data))
    except json.JSONDecodeError as exc:
        ctx.result.warnings.append(f"{display}: invalid JSON ({exc.msg}, line {exc.lineno}).")
        return
    if isinstance(doc, dict) and doc.get("format") == EXPORT_FORMAT and isinstance(doc.get("entries"), list):
        # This app's own plain JSON export (from Windows or Android). Fresh ids so re-imports never collide.
        entries = []
        for item in doc["entries"]:
            if isinstance(item, dict):
                entry = Entry.from_dict({k: v for k, v in item.items() if k != "id"})
                entry.source = entry.source or "Local Password Vault export"
                entries.append(entry)
        _add(ctx, display, "Local Password Vault JSON", entries, [])
    elif isinstance(doc, dict) and isinstance(doc.get("vaults"), dict):
        entries, warnings = parse_proton_json(doc)
        _add(ctx, display, "Proton Pass JSON", entries, warnings)
    elif isinstance(doc, dict) and doc.get("encrypted") is True and doc.get("passwordProtected"):
        # Bitwarden "Password protected" export: decrypt with the file password chosen when exporting.
        inner = decrypt_bitwarden_export(doc, ctx.secret("bitwarden", display))
        if not (isinstance(inner, dict) and isinstance(inner.get("items"), list)):
            ctx.result.warnings.append(f"{display}: the decrypted Bitwarden export has no items.")
            return
        entries, warnings = parse_bitwarden_json(inner)
        _add(ctx, display, "Bitwarden JSON (password protected)", entries, warnings)
    elif isinstance(doc, dict) and isinstance(doc.get("items"), list):
        if doc.get("encrypted"):
            ctx.result.warnings.append(
                f"{display}: this Bitwarden export is \"account restricted\" - encrypted with your Bitwarden "
                "account key, which only Bitwarden itself can unlock. In Bitwarden, export again and choose "
                "\"Password protected\" (or unencrypted .json / .csv).")
            return
        entries, warnings = parse_bitwarden_json(doc)
        _add(ctx, display, "Bitwarden JSON", entries, warnings)
    else:
        ctx.result.warnings.append(f"{display}: not a recognised password-manager JSON export.")


# ======================================================= Bitwarden encryption
_BITWARDEN_LIMITS = {"pbkdf2_iterations": (1, 10_000_000), "argon2_iterations": (1, 100),
                     "argon2_memory_mib": (1, 4096), "argon2_parallelism": (1, 64)}


class _BadBitwardenKey(Exception):
    pass


def _bounded(value: object, name: str) -> int:
    low, high = _BITWARDEN_LIMITS[name]
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise ImportFailed("The encrypted Bitwarden export has invalid key-derivation settings.")
    return value


def bitwarden_export_keys(password: str, doc: dict) -> tuple[bytes, bytes]:
    """Bitwarden's password-protected export key: PBKDF2-SHA256 or Argon2id, then HKDF-expanded into
    an AES key ("enc") and an HMAC key ("mac") - the same steps as Bitwarden's own importer."""
    import hashlib

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

    salt = doc.get("salt")
    if not isinstance(salt, str) or not salt:
        raise ImportFailed("The encrypted Bitwarden export is missing its salt.")
    secret = password.encode("utf-8")
    kdf_type = doc.get("kdfType", 0)
    if kdf_type == 0:  # PBKDF2-SHA256
        iterations = _bounded(doc.get("kdfIterations"), "pbkdf2_iterations")
        key = PBKDF2HMAC(hashes.SHA256(), 32, salt.encode("utf-8"), iterations).derive(secret)
    elif kdf_type == 1:  # Argon2id (Bitwarden hashes the salt with SHA-256 first; memory is in MiB)
        iterations = _bounded(doc.get("kdfIterations"), "argon2_iterations")
        memory = _bounded(doc.get("kdfMemory"), "argon2_memory_mib")
        lanes = _bounded(doc.get("kdfParallelism"), "argon2_parallelism")
        key = Argon2id(salt=hashlib.sha256(salt.encode("utf-8")).digest(), length=32, iterations=iterations,
                       lanes=lanes, memory_cost=max(memory * 1024, 8 * lanes)).derive(secret)
    else:
        raise ImportFailed("This Bitwarden export uses an unknown key-derivation type.")
    enc = HKDFExpand(hashes.SHA256(), 32, b"enc").derive(key)
    mac = HKDFExpand(hashes.SHA256(), 32, b"mac").derive(key)
    return enc, mac


def bitwarden_decrypt_string(value: object, enc_key: bytes, mac_key: bytes) -> bytes:
    """Decrypt a Bitwarden "2.iv|data|mac" string (AES-256-CBC + HMAC-SHA256, checked first)."""
    import base64
    import binascii

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, hmac, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if not isinstance(value, str) or not value.startswith("2."):
        raise ImportFailed("This Bitwarden export uses an unsupported encryption type.")
    try:
        iv, ciphertext, tag = (base64.b64decode(part, validate=True) for part in value[2:].split("|"))
    except (ValueError, binascii.Error) as exc:
        raise ImportFailed("The encrypted Bitwarden export is corrupted.") from exc
    check = hmac.HMAC(mac_key, hashes.SHA256())
    check.update(iv + ciphertext)
    try:
        check.verify(tag)
    except InvalidSignature as exc:
        raise _BadBitwardenKey() from exc
    decryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(decryptor.update(ciphertext) + decryptor.finalize()) + unpadder.finalize()
    except ValueError as exc:
        raise ImportFailed("The encrypted Bitwarden export is corrupted.") from exc


def bitwarden_encrypt_string(data: bytes, enc_key: bytes, mac_key: bytes) -> str:
    """A Bitwarden "2.iv|data|mac" string (AES-256-CBC + HMAC-SHA256) - for this app's own exports."""
    import base64

    from cryptography.hazmat.primitives import hashes, hmac, padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padder.update(data) + padder.finalize()) + encryptor.finalize()
    tag = hmac.HMAC(mac_key, hashes.SHA256())
    tag.update(iv + ciphertext)
    return "2." + "|".join(base64.b64encode(part).decode("ascii") for part in (iv, ciphertext, tag.finalize()))


def decrypt_bitwarden_export(doc: dict, password: str) -> object:
    """Decrypt a Bitwarden password-protected export and return the inner (unencrypted) JSON."""
    enc, mac = bitwarden_export_keys(password, doc)
    try:
        if "encKeyValidation_DO_NOT_EDIT" in doc:  # tells a wrong password apart from a damaged file
            bitwarden_decrypt_string(doc["encKeyValidation_DO_NOT_EDIT"], enc, mac)
        data = bitwarden_decrypt_string(doc.get("data"), enc, mac)
    except _BadBitwardenKey as exc:
        raise ImportFailed("Incorrect password for the encrypted Bitwarden export.") from exc
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ImportFailed("The decrypted Bitwarden export isn't valid JSON.") from exc


_PROTON_TYPES = {"login": "login", "note": "note", "creditCard": "card", "identity": "identity",
                 "alias": "alias"}


def parse_proton_json(doc: dict) -> tuple[list[Entry], list[str]]:
    """Parse Proton Pass ``data.json``: ``{"vaults": {shareId: {"name", "items": [...]}}}``."""
    entries: list[Entry] = []
    warnings: list[str] = []
    passkey_items = 0
    for vault in (doc.get("vaults") or {}).values():
        if not isinstance(vault, dict):
            continue
        vault_name = str(vault.get("name") or "Proton Pass").strip()
        if vault.get("description") == PROTON_NO_FOLDER_DESCRIPTION:
            vault_name = ""  # this app's own export: these items had no folder
        for item in vault.get("items") or []:
            if not isinstance(item, dict):
                continue
            try:
                entry, has_passkeys = _proton_item(item, vault_name)
            except (AttributeError, TypeError, ValueError) as exc:
                warnings.append(f"skipped a malformed item in '{vault_name}' ({exc}).")
                continue
            passkey_items += has_passkeys
            entries.append(entry)
    if passkey_items:
        warnings.append(f"{passkey_items} login(s) also have passkeys. Passkeys can't be exported "
                        "from Proton Pass and were not imported; their passwords were.")
    return entries, warnings


def _proton_item(item: dict, vault_name: str) -> tuple[Entry, bool]:
    data = item.get("data") or {}
    meta = data.get("metadata") or {}
    content = data.get("content") or {}
    ptype = data.get("type") or "login"
    entry = Entry(
        title=str(meta.get("name") or "").strip(),
        notes=str(meta.get("note") or ""),
        folder=vault_name if item.get("state", 1) != 2 else f"{vault_name} (Trash)".strip(),
        item_type=_PROTON_TYPES.get(ptype, "other"),
        source="Proton Pass",
    )
    has_passkeys = False
    if ptype == "login":
        entry.username = str(content.get("itemUsername") or content.get("username") or "")
        entry.email = str(content.get("itemEmail") or "")
        entry.password = str(content.get("password") or "")
        autofill = [u.get("url") for u in content.get("autofillUrls") or [] if isinstance(u, dict)]
        entry.urls = _dedupe([*(content.get("urls") or []), *autofill])
        entry.totp = str(content.get("totpUri") or "")
        has_passkeys = bool(content.get("passkeys"))
    elif ptype == "alias":
        entry.email = str(item.get("aliasEmail") or "")
    elif ptype == "wifi":
        entry.password = str(content.get("password") or "")
        entry.custom_fields += _flatten_fields(content, skip=("password",))
    elif ptype != "note":
        entry.custom_fields += _flatten_fields(content)
    for extra in data.get("extraFields") or []:
        cf = _extra_field(extra) if isinstance(extra, dict) else None
        if cf:
            entry.custom_fields.append(cf)
    entry.created = _timestamp(item.get("createTime")) or entry.created
    entry.modified = _timestamp(item.get("modifyTime")) or entry.created
    _ensure_title(entry)
    return entry, has_passkeys


_BITWARDEN_TYPES = {1: "login", 2: "note", 3: "card", 4: "identity", 5: "other"}
_EMAIL_FIELD_NAMES = ("email", "e-mail")


def parse_bitwarden_json(doc: dict) -> tuple[list[Entry], list[str]]:
    folders = {f.get("id"): str(f.get("name") or "") for f in doc.get("folders") or [] if isinstance(f, dict)}
    entries: list[Entry] = []
    for item in doc.get("items") or []:
        if not isinstance(item, dict):
            continue
        login = item.get("login") or {}
        entry = Entry(
            title=str(item.get("name") or "").strip(),
            item_type=_BITWARDEN_TYPES.get(item.get("type"), "other"),
            notes=str(item.get("notes") or ""),
            folder=folders.get(item.get("folderId"), ""),
            username=str(login.get("username") or ""),
            password=str(login.get("password") or ""),
            totp=str(login.get("totp") or ""),
            urls=_dedupe(u.get("uri") for u in login.get("uris") or [] if isinstance(u, dict)),
            source="Bitwarden",
        )
        for key in ("card", "identity", "sshKey"):
            if isinstance(item.get(key), dict):
                entry.custom_fields += _flatten_fields(item[key])
        for f in item.get("fields") or []:
            if isinstance(f, dict) and f.get("value"):
                name = str(f.get("name") or "Field")
                if not entry.email and f.get("type") == 0 and name.strip().lower() in _EMAIL_FIELD_NAMES:
                    entry.email = str(f["value"])  # Bitwarden logins have no email box (this app exports it so)
                    continue
                entry.custom_fields.append(CustomField(name, str(f["value"]), f.get("type") == 1 or _is_hidden(name)))
        entry.created = _timestamp(item.get("creationDate")) or entry.created
        entry.modified = _timestamp(item.get("revisionDate")) or entry.created
        for old in item.get("passwordHistory") or []:
            if isinstance(old, dict) and old.get("password") and len(entry.password_history) < MAX_PASSWORD_HISTORY:
                entry.password_history.append({"password": str(old["password"]),
                                               "retired": _timestamp(old.get("lastUsedDate")) or entry.modified})
        _ensure_title(entry)
        entries.append(entry)
    return entries, []


# ====================================================================== CSV
_CSV_ALIASES = {
    "title": ("name", "title", "account", "item name", "entry", "site name", "label"),
    "username": ("username", "user name", "login_username", "login name", "login", "user", "userid", "user id"),
    "email": ("email", "e-mail", "email address"),
    "password": ("password", "login_password", "pass", "passwd", "pwd"),
    "url": ("url", "urls", "login_uri", "website", "web site", "uri", "site", "hostname"),
    "notes": ("note", "notes", "comments", "comment", "extra", "description"),
    "totp": ("totp", "login_totp", "otpauth", "otp", "otp secret", "one-time password", "2fa"),
    "folder": ("vault", "folder", "group", "grouping", "category", "collection"),
    "type": ("type", "item type", "kind"),
    "created": ("createtime", "created", "creation date", "timecreated", "date created"),
    "modified": ("modifytime", "modified", "last modified", "revision date", "date modified"),
    "autofill": ("autofillurls",),
}
_CSV_IGNORED = {"favorite", "fav", "reprompt", "httprealm", "formactionorigin", "guid", "timelastused",
                "timepasswordchanged", "icon", "archived", "id", "fields"}
_CSV_TYPES = {"login": "login", "note": "note", "securenote": "note", "secure note": "note",
              "creditcard": "card", "card": "card", "identity": "identity", "alias": "alias"}


def _guess_csv_format(headers: list[str]) -> str:
    h = set(headers)
    if {"type", "name", "url", "username", "password", "note", "vault"} <= h:
        return "Proton Pass CSV"
    if "login_password" in h:
        return "Bitwarden CSV"
    if "grouping" in h:
        return "LastPass CSV"
    if "httprealm" in h:
        return "Firefox CSV"
    if "otpauth" in h:
        return "1Password CSV"
    if "group" in h and "title" in h:
        return "KeePass CSV"
    if {"name", "url", "username", "password"} <= h:
        return "Chrome/Edge CSV"
    return "CSV"


def _split_urls(value: str) -> list[str]:
    if not value.strip():
        return []
    return _dedupe(re.split(r"[\r\n]+|,\s*(?=[A-Za-z][A-Za-z0-9+.-]*://)", value))


def parse_csv(text: str) -> tuple[list[Entry], list[str], str]:
    """Parse a password CSV with any common column layout. Returns ``(entries, warnings, format)``."""
    first_line = text.lstrip("\ufeff").split("\n", 1)[0]
    delimiter = max((",", ";", "\t"), key=first_line.count) if first_line else ","
    reader = csv.reader(io.StringIO(text.lstrip("\ufeff"), newline=""), delimiter=delimiter)
    header = next(reader, None)
    if not header:
        return [], ["the CSV file is empty."], "CSV"
    norm = [h.strip().lower() for h in header]
    columns: dict[str, int] = {}
    for name, aliases in _CSV_ALIASES.items():
        for alias in aliases:
            if alias in norm and norm.index(alias) not in columns.values():
                columns[name] = norm.index(alias)
                break
    if "password" not in columns and "notes" not in columns:
        shown = ", ".join(header[:8])
        return [], [f"CSV columns not recognised ({shown}). Expected a header such as "
                    "name,url,username,password."], "CSV"
    fmt = _guess_csv_format(norm)
    is_proton = fmt.startswith("Proton")
    extras = [i for i, h in enumerate(norm) if h and h not in _CSV_IGNORED and i not in columns.values()]

    entries: list[Entry] = []
    warnings: list[str] = []
    for row in reader:
        if not any(cell.strip() for cell in row):
            continue

        def raw(key: str) -> str:
            index = columns.get(key)
            return row[index] if index is not None and index < len(row) else ""

        def get(key: str) -> str:
            return raw(key).strip()

        type_value = get("type")
        item_type = _CSV_TYPES.get(type_value.lower().replace("_", ""), "login" if raw("password") else "note")
        entry = Entry(
            title=get("title"), username=get("username"), email=get("email"), password=raw("password"),
            notes=raw("notes"), totp=get("totp"), folder=get("folder"), item_type=item_type,
            urls=_split_urls(get("url")), source=fmt,
        )
        if get("autofill"):
            try:
                autofill = json.loads(get("autofill"))
                entry.urls = _dedupe([*entry.urls, *(a.get("url") for a in autofill if isinstance(a, dict))])
            except (json.JSONDecodeError, TypeError, AttributeError):
                pass
        # Proton Pass CSV stores card/identity details as JSON in the note column.
        if is_proton and item_type not in ("login", "note") and entry.notes.lstrip().startswith("{"):
            try:
                details = json.loads(entry.notes)
            except json.JSONDecodeError:
                details = None
            if isinstance(details, dict):
                entry.notes = str(details.get("note") or "")
                entry.custom_fields += _flatten_fields(details, skip=("note",))
        for i in extras:
            if i < len(row) and row[i].strip():
                entry.custom_fields.append(CustomField(header[i].strip(), row[i], _is_hidden(header[i])))
        entry.created = _timestamp(get("created")) or entry.created
        entry.modified = _timestamp(get("modified")) or entry.created
        if not (entry.title or entry.login_name or entry.password or entry.urls or entry.notes):
            continue
        _ensure_title(entry)
        entries.append(entry)
    if is_proton:
        warnings.append("Proton Pass CSV exports don't include custom fields or passkeys, and don't "
                        "mark trashed items. The ZIP export (JSON) is more complete.")
    return entries, warnings, fmt


def _import_csv(display: str, data: bytes, ctx: _Context) -> None:
    entries, warnings, fmt = parse_csv(_decode_text(data))
    if entries or fmt != "CSV" or not warnings:
        _add(ctx, display, fmt, entries, warnings)
    else:
        ctx.result.warnings.extend(f"{display}: {w}" for w in warnings)

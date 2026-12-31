"""Exports: plain CSV/JSON, and encrypted files other password managers can import.

* **Encrypted .json (for Bitwarden)** - Bitwarden's "password protected" export (Argon2id, AES-256-CBC +
  HMAC-SHA256). Bitwarden imports it as "Bitwarden (json)"; it keeps folders, notes, extra fields, 2FA keys,
  web addresses and password history.
* **PGP .zip (for Proton Pass)** - Proton Pass's encrypted export: ``Proton Pass/data.pgp`` in a ZIP, an
  OpenPGP message any PGP program can open too. Proton Pass has no password history, cards or identities
  in this form: those become notes with their details as extra fields.

Same formats as the Android app (core/Exporters.kt); everything here can be imported again by this app on
Windows and Android.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from . import pgp
from .models import Entry

EXPORT_FORMAT = "LocalPasswordVault-export"
CSV_HEADER = ("name", "url", "username", "email", "password", "note", "totp", "folder", "type")

# Bitwarden's own Argon2id defaults (memory in MiB), as in its password-protected exports.
BITWARDEN_KDF = {"kdfType": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4}
_BITWARDEN_TYPES = {"login": 1, "note": 2, "card": 3, "identity": 4}
_BITWARDEN_IDENTITY_KEYS = ("title", "firstName", "middleName", "lastName", "address1", "address2", "address3",
                            "city", "state", "postalCode", "country", "company", "email", "phone", "ssn",
                            "username", "passportNumber", "licenseNumber")

PROTON_VERSION = "1.30.0"  # a Proton Pass export format version (1.18.0+: separate email and username)
PROTON_DATA_PATH = "Proton Pass/data.pgp"
PROTON_NO_FOLDER_VAULT = "Local Password Vault"
PROTON_NO_FOLDER_DESCRIPTION = "Items without a folder, exported from Local Password Vault"
_TRASH_SUFFIX = " (Trash)"  # how Proton Pass's trashed items are filed when imported


def _csv_field(value: str) -> str:
    if any(ch in value for ch in ',"\n\r'):
        return '"' + value.replace('"', '""') + '"'
    return value


def to_csv(entries: Iterable[Entry]) -> str:
    """Widely understood columns: name, url, username, email, password, note, totp, folder, type."""
    lines = [",".join(CSV_HEADER)]
    for e in entries:
        row = (e.title, ", ".join(e.urls), e.username, e.email, e.password, e.notes, e.totp, e.folder, e.item_type)
        lines.append(",".join(_csv_field(value) for value in row))
    return "\r\n".join(lines) + "\r\n"


def to_json(entries: Iterable[Entry]) -> str:
    """Everything, including extra fields and password history."""
    document = {"format": EXPORT_FORMAT, "version": 1, "exported": time.time(),
                "entries": [e.to_dict() for e in entries]}
    return json.dumps(document, indent=4, ensure_ascii=False)


# ------------------------------------------------------------------ shared helpers
def _name_uuid(text: str) -> str:
    """A stable id made from a name (like Java's UUID.nameUUIDFromBytes), so both apps export the same."""
    return str(uuid.UUID(bytes=hashlib.md5(text.encode("utf-8")).digest(), version=3))


def _iso_time(seconds: float) -> str:
    """"2023-11-14T22:13:20.500Z", the way Bitwarden writes dates (whole milliseconds)."""
    ms = math.floor(seconds * 1000)
    return datetime.fromtimestamp(ms // 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + f".{ms % 1000:03d}Z"


def _is_login(e: Entry) -> bool:
    """Logins, and other items that carry login details (an alias's address, a Wi-Fi password...)."""
    return e.item_type == "login" or (e.item_type in ("alias", "other") and
                                      bool(e.password or e.username or e.email or e.urls or e.totp))


def _login_details_as_fields(e: Entry) -> list[tuple[str, str, bool]]:
    """(name, value, hidden) for the login details of an item exported as a note, card or identity."""
    fields = [("Username", e.username, False), ("Email", e.email, False), ("Password", e.password, True)]
    fields += [("URL", url, False) for url in e.urls]
    fields.append(("2FA", e.totp, True))
    return [f for f in fields if f[1]]


def _percent(text: str) -> str:
    """Percent-encode everything but unreserved characters (RFC 3986), like urllib.parse.quote(safe="")."""
    safe = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    return "".join(chr(b) if b in safe else f"%{b:02X}" for b in text.encode("utf-8"))


def _otpauth(e: Entry) -> str:
    """The 2FA value as an otpauth:// link (Proton Pass stores links, not bare keys)."""
    value = e.totp.strip()
    if not value or value.lower().startswith(("otpauth://", "steam://")):
        return value
    secret = "".join(ch for ch in value if ch not in " -\t\r\n").upper().rstrip("=")
    return f"otpauth://totp/{_percent(e.title or '2FA')}?secret={secret}"


# ------------------------------------------------------------------------ Bitwarden
def to_bitwarden(entries: Iterable[Entry]) -> dict:
    """Bitwarden's (unencrypted) JSON export document."""
    entries = list(entries)
    folder_ids = {name: _name_uuid("folder:" + name) for name in dict.fromkeys(e.folder for e in entries if e.folder)}
    items = []
    for e in entries:
        login = _is_login(e)
        kind = 1 if login else _BITWARDEN_TYPES.get(e.item_type, 2)
        fields: list[tuple[str, str, bool]] = []
        if login and e.username and e.email:
            fields.append(("Email", e.email, False))  # a Bitwarden login has only one username box
        elif not login:
            fields += _login_details_as_fields(e)
        fields += [(cf.name, cf.value, cf.hidden) for cf in e.custom_fields]
        history = [{"lastUsedDate": _iso_time(old.get("retired") or e.modified), "password": str(old["password"])}
                   for old in e.password_history if isinstance(old, dict) and old.get("password")]
        item = {
            "id": _name_uuid("item:" + e.id),
            "organizationId": None,
            "folderId": folder_ids.get(e.folder),
            "type": kind,
            "reprompt": 0,
            "name": e.title,
            "notes": e.notes or None,
            "favorite": False,
            "fields": [{"name": name, "value": value, "type": 1 if hidden else 0, "linkedId": None}
                       for name, value, hidden in fields],
            "passwordHistory": history or None,
            "revisionDate": _iso_time(e.modified),
            "creationDate": _iso_time(e.created),
            "deletedDate": None,
            "collectionIds": None,
        }
        if kind == 1:
            item["login"] = {"uris": [{"match": None, "uri": url} for url in e.urls],
                             "username": e.username or e.email or None, "password": e.password or None,
                             "totp": e.totp or None, "fido2Credentials": []}
        elif kind == 2:
            item["secureNote"] = {"type": 0}
        elif kind == 3:
            item["card"] = {key: None for key in ("cardholderName", "brand", "number", "expMonth", "expYear", "code")}
        else:
            item["identity"] = {key: None for key in _BITWARDEN_IDENTITY_KEYS}
        items.append(item)
    return {"encrypted": False, "folders": [{"id": i, "name": name} for name, i in folder_ids.items()],
            "items": items}


def to_bitwarden_encrypted(entries: Iterable[Entry], password: str, kdf: dict | None = None) -> str:
    """Bitwarden's "password protected" export (what Bitwarden's own "Encrypted .json" export makes)."""
    from .importers import bitwarden_encrypt_string, bitwarden_export_keys  # (importers imports this module)

    document = {"encrypted": True, "passwordProtected": True,
                "salt": base64.b64encode(os.urandom(16)).decode("ascii"), **(kdf or BITWARDEN_KDF)}
    enc, mac = bitwarden_export_keys(password, document)
    inner = json.dumps(to_bitwarden(entries), indent=2, ensure_ascii=False).encode("utf-8")
    document["encKeyValidation_DO_NOT_EDIT"] = bitwarden_encrypt_string(str(uuid.uuid4()).encode("ascii"), enc, mac)
    document["data"] = bitwarden_encrypt_string(inner, enc, mac)
    return json.dumps(document, indent=2)


# ---------------------------------------------------------------------- Proton Pass
def _proton_field(name: str, value: str, hidden: bool) -> dict:
    return {"fieldName": name, "type": "hidden" if hidden else "text", "data": {"content": value}}


def _proton_item(e: Entry, share_id: str, trashed: bool) -> dict:
    extra = []
    if _is_login(e):
        kind = "login"
        content = {"itemEmail": e.email, "itemUsername": e.username, "password": e.password, "urls": list(e.urls),
                   "autofillUrls": [{"url": url, "mode": 0} for url in e.urls],  # 0 = Proton's default autofill
                   "totpUri": _otpauth(e), "passkeys": []}
    else:  # notes - and cards, identities: Proton's forms for those differ too much to fill safely
        kind, content = "note", {}
        extra += [_proton_field(*f) for f in _login_details_as_fields(e)]
    extra += [_proton_field(cf.name, cf.value, cf.hidden) for cf in e.custom_fields]
    return {
        "itemId": _name_uuid("item:" + e.id),
        "shareId": share_id,
        "state": 2 if trashed else 1,
        "aliasEmail": None,
        "createTime": math.floor(e.created),
        "modifyTime": math.floor(e.modified),
        "pinned": False,
        "data": {"metadata": {"name": e.title, "note": e.notes, "itemUuid": _name_uuid("uuid:" + e.id)[:8]},
                 "extraFields": extra, "type": kind, "content": content},
    }


def to_proton(entries: Iterable[Entry]) -> dict:
    """Proton Pass's export document (data.json): one vault per folder."""
    vaults: dict[str, dict] = {}
    for e in entries:
        folder, trashed = e.folder, False
        if folder.endswith(_TRASH_SUFFIX) and len(folder) > len(_TRASH_SUFFIX):
            folder, trashed = folder[:-len(_TRASH_SUFFIX)], True
        share_id = _name_uuid("vault:" + folder)
        vault = vaults.setdefault(share_id, {
            "name": folder or PROTON_NO_FOLDER_VAULT,
            "description": "" if folder else PROTON_NO_FOLDER_DESCRIPTION,
            "display": {"color": 0, "icon": 0},
            "items": [],
        })
        vault["items"].append(_proton_item(e, share_id, trashed))
    return {"version": PROTON_VERSION, "vaults": vaults}


def to_proton_pgp_zip(entries: Iterable[Entry], passphrase: str) -> bytes:
    """Proton Pass's PGP-encrypted export: a ZIP holding ``Proton Pass/data.pgp``."""
    data = json.dumps(to_proton(entries), ensure_ascii=False).encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:  # stored, as Proton Pass does
        archive.writestr(PROTON_DATA_PATH, pgp.encrypt(data, passphrase))
    return buffer.getvalue()


# ----------------------------------------------------------------------- writing
def _same_file(a: Path, b: Path) -> bool:
    try:
        if a.resolve() == b.resolve():  # Windows paths compare without regard to case (Linux ones with)
            return True
        return a.exists() and b.exists() and os.path.samefile(a, b)
    except OSError:
        return False


def _refuse_vault_files(target: Path, vault_path: str | os.PathLike | None) -> None:
    """Never write an export over the vault or its automatic backup copy (<vault>.bak)."""
    if vault_path is None:
        return
    vault = Path(vault_path)
    if _same_file(target, vault) or _same_file(target, vault.with_name(vault.name + ".bak")):
        raise OSError("Choose a different file name - that is the vault itself.")


def write_file(path: str | os.PathLike, data: bytes | str, vault_path: str | os.PathLike | None = None) -> None:
    """Write via a temp file in the same folder, so a failed export never leaves half a file behind.
    Text is written as UTF-8. With ``vault_path``, refuses to replace that vault file (or its .bak copy)."""
    target = Path(path)
    _refuse_vault_files(target, vault_path)
    content = data.encode("utf-8") if isinstance(data, str) else data
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=target.name + ".", suffix=".tmp")
    try:
        with open(fd, "wb") as fh:
            fh.write(content)
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


write_text_file = write_file  # (the name the plain CSV/JSON exports used)

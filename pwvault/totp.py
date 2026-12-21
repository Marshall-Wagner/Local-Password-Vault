"""Two-factor (2FA) one-time codes - TOTP, RFC 6238 - computed locally from the stored secret.

The secret is what a website shows when you turn on an authenticator app: a QR code containing an
``otpauth://totp/...`` link, or the same key as text ("Can't scan? Enter this key"). Either can be
stored in an item's 2FA field. Codes are made on this computer from the secret and the current time;
nothing is sent anywhere. Steam Guard (``steam://SECRET``) codes are supported as well.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

ALGORITHMS = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY"
DEFAULT_PERIOD = 30
DEFAULT_DIGITS = 6


class TotpError(ValueError):
    """The text isn't a usable 2FA secret (the message says why, in plain words)."""


@dataclass(frozen=True)
class TotpParams:
    secret: bytes
    algorithm: str = "SHA1"
    digits: int = DEFAULT_DIGITS
    period: int = DEFAULT_PERIOD
    issuer: str = ""
    account: str = ""
    steam: bool = False


def decode_base32(text: str) -> bytes:
    """Base32 as websites show it: any case, spaces/dashes allowed, padding optional."""
    clean = "".join(ch for ch in text if ch not in " -\t\r\n").upper().rstrip("=")
    if not clean:
        raise TotpError("The 2FA key is empty.")
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for ch in clean):
        raise TotpError("A 2FA key only contains the letters A-Z and the digits 2-7. Check what you pasted.")
    try:
        data = base64.b32decode(clean + "=" * (-len(clean) % 8))
    except (binascii.Error, ValueError):
        raise TotpError("That 2FA key isn't valid (it may be cut off).") from None
    if not data:
        raise TotpError("That 2FA key is too short.")
    return data


def parse(text: str) -> TotpParams:
    """A stored 2FA value: otpauth://totp/... link, steam://SECRET, or the plain key."""
    value = (text or "").strip()
    if not value:
        raise TotpError("No 2FA key is stored.")
    lower = value.lower()
    if lower.startswith("steam://"):
        return TotpParams(decode_base32(value[8:]), digits=5, steam=True, issuer="Steam")
    if lower.startswith("otpauth://"):
        parts = urlsplit(value)
        kind = parts.netloc.lower()
        if kind == "hotp":
            raise TotpError("This is a counter-based (HOTP) key. Only time-based (TOTP) codes are supported.")
        if kind != "totp":
            raise TotpError("This otpauth:// link isn't a time-based (TOTP) code.")
        query = {k.lower(): v[-1] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}
        label = unquote(parts.path.lstrip("/"))
        issuer, _, account = label.partition(":") if ":" in label else ("", "", label)
        issuer = query.get("issuer", issuer).strip()
        algorithm = query.get("algorithm", "SHA1").upper().replace("-", "")
        if algorithm not in ALGORITHMS:
            raise TotpError(f"Unsupported 2FA algorithm: {algorithm}.")
        try:
            digits = int(query.get("digits", DEFAULT_DIGITS))
            period = int(query.get("period", DEFAULT_PERIOD))
        except ValueError:
            raise TotpError("The otpauth:// link has an invalid number of digits or period.") from None
        if query.get("encoder", "").lower() == "steam":
            return TotpParams(decode_base32(query.get("secret", "")), digits=5, steam=True, issuer=issuer or "Steam",
                              account=account.strip())
        if not 6 <= digits <= 10:
            raise TotpError("The otpauth:// link asks for an unusual code length (6-10 digits are supported).")
        if not 1 <= period <= 3600:
            raise TotpError("The otpauth:// link has an invalid period.")
        if "secret" not in query:
            raise TotpError("The otpauth:// link has no secret in it.")
        return TotpParams(decode_base32(query["secret"]), algorithm, digits, period, issuer, account.strip())
    return TotpParams(decode_base32(value))


MIN_SECRET_BYTES = 10  # 80 bits = 16 base32 characters, the shortest keys websites hand out


def check_new(text: str) -> TotpParams:
    """Stricter check for a key being typed in: plain words can look like base32 ("HELLOWORLD" is valid
    base32), but real setup keys are at least 16 characters long."""
    params = parse(text)
    if len(params.secret) < MIN_SECRET_BYTES:
        raise TotpError("That 2FA key is too short - setup keys are usually 16 or 32 characters "
                        "(letters A-Z and digits 2-7).")
    return params


def is_valid(text: str) -> bool:
    try:
        parse(text)
        return True
    except TotpError:
        return False


def code_at(params: TotpParams, unix_time: float) -> str:
    """The code for the time step containing ``unix_time``."""
    counter = int(unix_time // params.period)
    digest = hmac.new(params.secret, struct.pack(">Q", counter), ALGORITHMS[params.algorithm]).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    if params.steam:
        chars = []
        for _ in range(5):
            number, index = divmod(number, len(STEAM_ALPHABET))
            chars.append(STEAM_ALPHABET[index])
        return "".join(chars)
    return str(number % 10 ** params.digits).zfill(params.digits)


def current_code(text: str, now: float | None = None) -> tuple[str, int, int]:
    """(code, seconds until it changes, period) for a stored 2FA value. Raises TotpError."""
    params = parse(text)
    t = time.time() if now is None else now
    remaining = params.period - int(t) % params.period
    return code_at(params, t), remaining, params.period


def format_code(code: str) -> str:
    """'123456' -> '123 456' (easier to read and type); other lengths unchanged."""
    if code.isdigit() and len(code) in (6, 8):
        half = len(code) // 2
        return f"{code[:half]} {code[half:]}"
    return code

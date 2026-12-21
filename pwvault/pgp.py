"""OpenPGP passphrase encryption (RFC 4880 / RFC 9580) - enough for password-manager exports.

``encrypt`` writes what Proton Pass writes for its encrypted export: an ASCII-armored message, AES-256,
the passphrase stretched with iterated and salted SHA-256 at its strongest setting, and an integrity check
(SEIPD v1 with MDC). GnuPG, Kleopatra, Proton Pass and other OpenPGP programs can open it.

``decrypt`` reads that and the other common passphrase-protected variants: AES-128/192/256, the usual
hashes, a separate session key, Argon2 key derivation (RFC 9580), compressed contents (ZIP, ZLIB,
BZip2), old- and new-format packets with partial lengths, armored or binary. Anything else raises
``Unsupported`` (the importer can still try GnuPG); messages without an integrity check are refused.
Everything happens in memory.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import hashlib
import hmac
import os
import struct
import time
import zlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

try:  # CFB mode, which OpenPGP is built on, lives with the "decrepit" ciphers in newer cryptography versions
    from cryptography.hazmat.decrepit.ciphers import modes
except ImportError:  # pragma: no cover - older cryptography
    from cryptography.hazmat.primitives.ciphers import modes


class PgpError(Exception):
    """Not a usable OpenPGP message (the message says why, in plain words)."""


class WrongPassphrase(PgpError):
    pass


class Unsupported(PgpError):
    """A valid OpenPGP message using something this module doesn't do (GnuPG may)."""


ARMOR_BEGIN = b"-----BEGIN PGP MESSAGE-----"
ARMOR_END = b"-----END PGP MESSAGE-----"
_AES_KEY_BYTES = {7: 16, 8: 24, 9: 32}  # OpenPGP cipher ids: AES-128, AES-192, AES-256
_HASHES = {1: "md5", 2: "sha1", 3: "ripemd160", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224",
           12: "sha3_256", 14: "sha3_512"}
_S2K_COUNT_BYTE = 255  # 65,011,712 bytes hashed per key - the most OpenPGP's iterated S2K allows
_MAX_ARGON2_EXPONENT = 21  # 2 GiB: refuse absurd memory demands from a file
_MAX_NESTING = 4


# ------------------------------------------------------------------------- armor
def _crc24_table() -> list[int]:
    table = []
    for i in range(256):
        crc = i << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
        table.append(crc & 0xFFFFFF)
    return table


_CRC24 = _crc24_table()


def crc24(data: bytes) -> int:
    crc = 0xB704CE
    for byte in data:
        crc = ((crc << 8) & 0xFFFFFF) ^ _CRC24[((crc >> 16) ^ byte) & 0xFF]
    return crc


def armor(data: bytes) -> bytes:
    body = base64.b64encode(data)
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    checksum = b"=" + base64.b64encode(crc24(data).to_bytes(3, "big"))
    return b"\n".join([ARMOR_BEGIN, b"", *lines, checksum, ARMOR_END]) + b"\n"


def dearmor(data: bytes) -> bytes:
    """The binary message inside ASCII armor (binary input is returned as it is)."""
    start = data.find(ARMOR_BEGIN)
    if start < 0:
        return data
    end = data.find(ARMOR_END, start)
    if end < 0:
        raise PgpError("The PGP message is cut off (its END line is missing).")
    lines = data[start + len(ARMOR_BEGIN):end].replace(b"\r", b"").split(b"\n")[1:]
    while lines and b":" in lines[0]:  # armor headers ("Version: ...", "Comment: ...")
        lines.pop(0)
    lines = [line.strip() for line in lines if line.strip()]
    checksum = None
    if lines and lines[-1].startswith(b"=") and len(lines[-1]) == 5:
        checksum = lines.pop()[1:]
    try:
        binary = base64.b64decode(b"".join(lines), validate=True)
        if checksum is not None and int.from_bytes(base64.b64decode(checksum), "big") != crc24(binary):
            raise PgpError("The PGP message is damaged (its checksum doesn't match).")
    except (binascii.Error, ValueError) as exc:
        raise PgpError("The PGP message is damaged (invalid characters in it).") from exc
    return binary


# ----------------------------------------------------------------------- packets
def _packet(tag: int, body: bytes) -> bytes:
    """A new-format packet."""
    n = len(body)
    if n < 192:
        length = bytes([n])
    elif n < 8384:
        length = bytes([((n - 192) >> 8) + 192, (n - 192) & 0xFF])
    else:
        length = b"\xff" + struct.pack(">I", n)
    return bytes([0xC0 | tag]) + length + body


def _take(data: bytes, pos: int, count: int) -> bytes:
    if pos + count > len(data):
        raise PgpError("The PGP message is cut off.")
    return data[pos:pos + count]


def _packets(data: bytes):
    """Yield (tag, body) for each packet; partial body lengths are joined up."""
    pos = 0
    while pos < len(data):
        first = data[pos]
        pos += 1
        if not first & 0x80:
            raise PgpError("This isn't an OpenPGP message.")
        if first & 0x40:  # new format
            tag = first & 0x3F
            body = bytearray()
            while True:
                octet = _take(data, pos, 1)[0]
                pos += 1
                partial = False
                if octet < 192:
                    length = octet
                elif octet < 224:
                    length = ((octet - 192) << 8) + _take(data, pos, 1)[0] + 192
                    pos += 1
                elif octet == 255:
                    length = struct.unpack(">I", _take(data, pos, 4))[0]
                    pos += 4
                else:
                    length, partial = 1 << (octet & 0x1F), True
                body += _take(data, pos, length)
                pos += length
                if not partial:
                    break
            yield tag, bytes(body)
        else:  # old format
            tag, kind = (first >> 2) & 0x0F, first & 3
            if kind == 3:
                length = len(data) - pos  # "until the end"
            else:
                size = (1, 2, 4)[kind]
                length = int.from_bytes(_take(data, pos, size), "big")
                pos += size
            yield tag, _take(data, pos, length)
            pos += length


# --------------------------------------------------------------- key derivation
def _s2k(spec: bytes, passphrase: bytes, key_bytes: int) -> tuple[bytes, int]:
    """Key from a string-to-key specifier; returns (key, length of the specifier)."""
    kind = _take(spec, 0, 1)[0]
    if kind == 4:  # Argon2 (RFC 9580): 16-byte salt, passes, parallelism, memory exponent (KiB)
        salt, passes, lanes, exponent = _take(spec, 1, 16), *_take(spec, 17, 3)
        if passes < 1 or lanes < 1 or not 3 <= exponent <= _MAX_ARGON2_EXPONENT or (1 << exponent) < 8 * lanes:
            raise PgpError("The PGP message has invalid Argon2 settings.")
        key = Argon2id(salt=salt, length=key_bytes, iterations=passes, lanes=lanes,
                       memory_cost=1 << exponent).derive(passphrase)
        return key, 20
    if kind not in (0, 1, 3):
        raise Unsupported(f"string-to-key type {kind}")
    name = _HASHES.get(_take(spec, 1, 1)[0])
    if name is None or name not in hashlib.algorithms_available:
        raise Unsupported(f"hash algorithm {spec[1]}")
    salt = _take(spec, 2, 8) if kind else b""
    used = (2, 10, 0, 11)[kind]
    data = salt + passphrase
    if kind == 3:
        c = _take(spec, 10, 1)[0]
        total = max((16 + (c & 15)) << ((c >> 4) + 6), len(data))
    else:
        total = len(data)
    block = data * max(1, 65536 // max(1, len(data)))  # whole repeats of salt + passphrase
    key = b""
    zeros = 0
    while len(key) < key_bytes:  # more hash contexts, each preloaded with one more zero byte
        h = hashlib.new(name)
        h.update(b"\x00" * zeros)
        remaining = total
        while block and remaining >= len(block):
            h.update(block)
            remaining -= len(block)
        h.update(block[:remaining])
        key += h.digest()
        zeros += 1
    return key[:key_bytes], used


# --------------------------------------------------------------------- encrypt
def encrypt(data: bytes, passphrase: str, armored: bool = True) -> bytes:
    """A passphrase-protected OpenPGP message holding ``data`` (as Proton Pass makes its exports)."""
    spec = bytes([3, 8]) + os.urandom(8) + bytes([_S2K_COUNT_BYTE])  # iterated + salted SHA-256
    key, _ = _s2k(spec, passphrase.encode("utf-8"), 32)
    session = _packet(3, bytes([4, 9]) + spec)  # version 4, AES-256: the derived key is the session key
    literal = _packet(11, b"b\x00" + struct.pack(">I", int(time.time())) + data)  # binary, no file name
    prefix = os.urandom(16)
    plain = prefix + prefix[-2:] + literal + b"\xd3\x14"
    plain += hashlib.sha1(plain).digest()  # the modification detection code (MDC)
    encryptor = Cipher(algorithms.AES(key), modes.CFB(bytes(16))).encryptor()
    message = session + _packet(18, b"\x01" + encryptor.update(plain) + encryptor.finalize())
    return armor(message) if armored else message


# --------------------------------------------------------------------- decrypt
def _session_key(packet: bytes, passphrase: bytes) -> tuple[int, bytes]:
    if _take(packet, 0, 1)[0] != 4:
        raise Unsupported(f"passphrase packet version {packet[0]}")
    cipher = _take(packet, 1, 1)[0]
    if cipher not in _AES_KEY_BYTES:
        raise Unsupported(f"cipher {cipher} (only AES is built in)")
    key, used = _s2k(packet[2:], passphrase, _AES_KEY_BYTES[cipher])
    wrapped = packet[2 + used:]
    if not wrapped:
        return cipher, key
    decryptor = Cipher(algorithms.AES(key), modes.CFB(bytes(16))).decryptor()
    unwrapped = decryptor.update(wrapped) + decryptor.finalize()
    inner = unwrapped[0]
    if inner in _AES_KEY_BYTES and len(unwrapped) - 1 == _AES_KEY_BYTES[inner]:
        return inner, unwrapped[1:]
    raise WrongPassphrase()  # (programs wrap an AES session key; anything else here is a wrong key)


def _open_seipd(body: bytes, key: bytes) -> bytes:
    """Decrypt a version-1 integrity-protected packet and check it; returns the packets inside."""
    ciphertext = body[1:]
    if len(ciphertext) < 16 + 2 + 22:
        raise PgpError("The PGP message is cut off.")
    decryptor = Cipher(algorithms.AES(key), modes.CFB(bytes(16))).decryptor()
    plain = decryptor.update(ciphertext) + decryptor.finalize()
    if plain[14:16] != plain[16:18]:  # the quick check: a wrong key almost never passes
        raise WrongPassphrase()
    content, mdc = plain[:-20], plain[-20:]
    if not content.endswith(b"\xd3\x14") or not hmac.compare_digest(hashlib.sha1(content).digest(), mdc):
        raise PgpError("The PGP message failed its integrity check - it may be damaged or tampered with.")
    return content[18:-2]


def _decompress(algorithm: int, data: bytes, max_size: int) -> bytes:
    if algorithm == 0:
        return data
    if algorithm in (1, 2):  # ZIP = raw deflate, ZLIB
        stream = zlib.decompressobj(-15 if algorithm == 1 else 15)
        try:
            out = stream.decompress(data, max_size + 1)
        except zlib.error as exc:
            raise PgpError("The compressed data inside the PGP message is damaged.") from exc
    elif algorithm == 3:
        try:
            out = bz2.BZ2Decompressor().decompress(data, max_size + 1)
        except (OSError, EOFError) as exc:
            raise PgpError("The compressed data inside the PGP message is damaged.") from exc
    else:
        raise Unsupported(f"compression algorithm {algorithm}")
    if len(out) > max_size:
        raise PgpError("The PGP message unpacks to more data than an export can hold.")
    return out


def _literal(data: bytes, max_size: int, depth: int = 0) -> bytes:
    """The file inside a decrypted message (one-pass signatures and signatures are skipped, not checked)."""
    if depth > _MAX_NESTING:
        raise PgpError("The PGP message is nested too deeply.")
    for tag, body in _packets(data):
        if tag == 8:
            return _literal(_decompress(_take(body, 0, 1)[0], body[1:], max_size), max_size, depth + 1)
        if tag == 11:
            name_length = _take(body, 1, 1)[0]
            content = body[2 + name_length + 4:]
            if len(content) > max_size:
                raise PgpError("The PGP message holds more data than an export can.")
            return content
        if tag in (2, 4, 10):  # signature, one-pass signature, marker
            continue
        raise Unsupported(f"packet type {tag} inside the message")
    raise PgpError("The PGP message is empty.")


def decrypt(data: bytes, passphrase: str, max_size: int = 128 * 1024 * 1024) -> bytes:
    """The file inside a passphrase-protected OpenPGP message (armored or binary)."""
    secret = passphrase.encode("utf-8")
    passphrase_packets, encrypted, keys_only = [], None, False
    for tag, body in _packets(dearmor(data)):
        if tag == 3:
            passphrase_packets.append(body)
        elif tag == 1:
            keys_only = True
        elif tag == 18:
            encrypted = body
            break
        elif tag == 9:
            raise PgpError("This PGP message uses old encryption without an integrity check, so it can't be "
                           "trusted. Export it again with a current program.")
        elif tag == 20:
            raise Unsupported("AEAD-encrypted data (OCB)")
    if encrypted is None:
        raise PgpError("The PGP file isn't an encrypted message.")
    if not passphrase_packets:
        raise PgpError("This PGP file is encrypted to a key, not a passphrase." if keys_only else
                       "The PGP file isn't an encrypted message.")
    if _take(encrypted, 0, 1)[0] != 1:
        raise Unsupported(f"encrypted data version {encrypted[0]}")
    problem: PgpError = WrongPassphrase()
    for packet in passphrase_packets:
        try:
            _, key = _session_key(packet, secret)
            return _literal(_open_seipd(encrypted, key), max_size)
        except (WrongPassphrase, Unsupported) as exc:
            if isinstance(exc, Unsupported):
                problem = exc
    raise problem

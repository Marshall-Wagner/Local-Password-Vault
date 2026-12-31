"""Read a 2FA setup QR code on this PC: from the screen, a copied screenshot, or an image file.

When you turn on two-factor authentication, websites show a QR code with an ``otpauth://`` link in it.
Instead of typing the key, the app can read that code straight off the screen. The screen picture is
only held in memory while it's searched for a QR code; it is never saved or sent anywhere.

Same rules as the Android app (ui/TotpUi.kt interpretQr): only real 2FA setup codes are accepted.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from . import totp

MAX_IMAGE_PIXELS = 80_000_000  # a 4K screen is 8 million; anything far bigger isn't a screenshot


class QrScanError(Exception):
    """No usable 2FA QR code (the message says why, in plain words)."""


@dataclass(frozen=True)
class ScannedKey:
    link: str  # the otpauth:// link, ready for the item's 2FA field
    issuer: str
    account: str


def _has_transparency(image) -> bool:
    return image.mode in ("RGBA", "LA", "PA", "RGBa", "La") or (image.mode in ("P", "L", "RGB")
                                                                and "transparency" in image.info)


def _on_background(image, color: tuple[int, int, int, int]):
    """The picture laid on a solid background, as a viewer shows it (transparent pixels hold no usable colour)."""
    from PIL import Image

    rgba = image.convert("RGBA")
    background = Image.new("RGBA", rgba.size, color)
    background.alpha_composite(rgba)
    return background


def _decode(image) -> list[str]:
    import zxingcpp

    if _has_transparency(image):
        # QR codes saved from websites often have a transparent background: dark modules on white, else
        # (light modules) on black.
        candidates = [_on_background(image, (255, 255, 255, 255)), _on_background(image, (0, 0, 0, 255))]
    else:
        candidates = [image]
    for picture in candidates:
        gray = picture.convert("L")  # faster, and zxing works on brightness anyway
        found = zxingcpp.read_barcodes(gray, formats=zxingcpp.BarcodeFormat.QRCode)
        texts = [b.text for b in found if b.valid and b.text]
        if texts:
            return texts
    return []


def interpret(texts: list[str]) -> ScannedKey:
    """Pick the 2FA setup code among the QR codes found (raises QrScanError with the reason if none)."""
    links = [t.strip() for t in texts if t.strip().lower().startswith("otpauth://")]
    problem = None
    for link in links:
        try:
            params = totp.check_new(link)
        except totp.TotpError as exc:
            problem = problem or str(exc)
            continue
        return ScannedKey(link, params.issuer, params.account)
    if problem:
        raise QrScanError(problem)
    if any(t.strip().lower().startswith("otpauth-migration://") for t in texts):
        raise QrScanError("This is a Google Authenticator export code. Scan the website's own 2FA QR code instead, "
                          "or type its setup key.")
    if texts:
        raise QrScanError("That QR code isn't a 2FA setup code (it should start with otpauth://).")
    raise QrScanError("No QR code was found.")


def from_screen() -> ScannedKey:
    """Look for the QR code anywhere on the screen(s)."""
    from PIL import ImageGrab

    try:
        image = ImageGrab.grab(all_screens=True)
    except (OSError, NotImplementedError) as exc:
        hint = "" if sys.platform == "win32" else (
            " On Wayland desktops apps can't look at the screen: take a screenshot (Print Screen) and use "
            "'Picture file...' (screenshots are saved in Pictures/Screenshots) or 'Copied picture' instead.")
        raise QrScanError(f"Couldn't look at the screen: {exc}.{hint}") from None
    try:
        texts = _decode(image)
    finally:
        image.close()
    try:
        return interpret(texts)
    except QrScanError as exc:
        if texts:
            raise
        raise QrScanError("No QR code was found on the screen. Make sure the website's QR code is fully visible "
                          "(this window is hidden while looking), then try again - or type the setup key "
                          "instead.") from exc


#: How to copy a screenshot, for the messages.
SCREENSHOT_KEYS = "Windows+Shift+S" if sys.platform == "win32" else "Print Screen, then Copy"


def from_clipboard() -> ScannedKey:
    """A screenshot (or an image file) that was copied, e.g. with Windows+Shift+S."""
    from PIL import ImageGrab

    try:
        content = ImageGrab.grabclipboard()
    except NotImplementedError:  # Linux: Pillow reads the clipboard with wl-paste (Wayland) or xclip (X11)
        raise QrScanError("Reading a copied picture needs the wl-clipboard package (Wayland) or xclip (X11): "
                          "sudo apt install wl-clipboard xclip. Or save the screenshot and use 'Picture "
                          "file...'.") from None
    except OSError as exc:
        raise QrScanError(f"Couldn't read the clipboard: {exc}") from None
    if isinstance(content, list):  # files copied in Explorer
        images = [p for p in content if os.path.isfile(p)]
        if not images:
            raise QrScanError("The clipboard has no picture. Copy a screenshot of the QR code first "
                              f"({SCREENSHOT_KEYS}), then try again.")
        return from_file(images[0])
    if content is None:
        raise QrScanError("The clipboard has no picture. Copy a screenshot of the QR code first "
                          f"({SCREENSHOT_KEYS}), then try again.")
    try:
        texts = _decode(content)
    finally:
        content.close()
    try:
        return interpret(texts)
    except QrScanError as exc:
        if texts:
            raise
        raise QrScanError("No QR code was found in the copied picture.") from exc


def from_file(path: str | os.PathLike) -> ScannedKey:
    """An image file: a screenshot or photo of the QR code (PNG, JPEG, BMP, GIF, WebP...)."""
    from PIL import Image, UnidentifiedImageError

    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(path) as image:
            image.load()
            texts = _decode(image)
    except (UnidentifiedImageError, Image.DecompressionBombError):
        raise QrScanError("That file isn't a picture this app can read (or it's far too large).") from None
    except OSError as exc:
        raise QrScanError(f"Couldn't read the picture: {exc}") from None
    try:
        return interpret(texts)
    except QrScanError as exc:
        if texts:
            raise
        raise QrScanError("No QR code was found in that picture. Crop it closer to the code, or type the setup "
                          "key instead.") from exc

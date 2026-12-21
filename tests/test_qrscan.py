import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pwvault import qrscan

try:
    import zxingcpp
    from PIL import Image
except ImportError:  # pragma: no cover - the optional QR libraries aren't installed
    zxingcpp = None

LINK = "otpauth://totp/Example:me%40example.com?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example"


def qr_picture(text: str, scale: int = 6, canvas: tuple[int, int] | None = None, at=(0, 0)) -> "Image.Image":
    code = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode).to_image(scale=scale)
    view = memoryview(code)
    picture = Image.frombytes("L", (view.shape[1], view.shape[0]), view.tobytes())
    if canvas is None:
        return picture.convert("RGB")
    screen = Image.new("RGB", canvas, (30, 41, 59))  # e.g. a dark web page around the code
    screen.paste(picture, at)
    return screen


class InterpretTests(unittest.TestCase):
    def test_picks_the_2fa_code(self):
        scanned = qrscan.interpret(["https://example.com/app", LINK])
        self.assertEqual((scanned.link, scanned.issuer, scanned.account), (LINK, "Example", "me@example.com"))

    def test_explains_what_is_wrong(self):
        cases = {
            (): "No QR code",
            ("https://example.com",): "isn't a 2FA setup code",
            ("otpauth-migration://offline?data=abc",): "Google Authenticator export",
            ("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",): "HOTP",
            ("otpauth://totp/x?secret=HELLO",): "too short",
        }
        for texts, message in cases.items():
            with self.assertRaises(qrscan.QrScanError) as ctx:
                qrscan.interpret(list(texts))
            self.assertIn(message, str(ctx.exception), texts)


@unittest.skipIf(zxingcpp is None, "QR libraries not installed")
class ReadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_from_file(self):
        for name in ("qr.png", "qr.jpg", "qr.bmp"):
            path = self.dir / name
            qr_picture(LINK).save(path)
            self.assertEqual(qrscan.from_file(path).link, LINK, name)

    def test_transparent_background(self):
        # QR codes saved from websites often have a transparent background (whose hidden colour is black).
        gray = qr_picture(LINK).convert("L")
        dark_modules = Image.new("RGBA", gray.size, (0, 0, 0, 0))
        dark_modules.putalpha(gray.point(lambda v: 255 if v < 128 else 0))
        light_modules = Image.new("RGBA", gray.size, (255, 255, 255, 0))
        light_modules.putalpha(gray.point(lambda v: 0 if v < 128 else 255))  # white code for a dark page
        # A palette PNG: colour 0 for the modules, colour 1 (transparent) around them - both black underneath.
        indexed = Image.frombytes("P", gray.size, gray.point(lambda v: 0 if v < 128 else 1).tobytes())
        indexed.putpalette([0, 0, 0, 0, 0, 0])
        indexed.info["transparency"] = 1
        for name, picture in (("dark.png", dark_modules), ("light.png", light_modules), ("indexed.png", indexed)):
            path = self.dir / name
            picture.save(path)
            self.assertEqual(qrscan.from_file(path).link, LINK, name)
        with mock.patch("PIL.ImageGrab.grabclipboard", return_value=dark_modules.copy()):  # "Copy image" in a browser
            self.assertEqual(qrscan.from_clipboard().link, LINK)

    def test_from_file_problems(self):
        not_a_picture = self.dir / "notes.png"
        not_a_picture.write_text("hello")
        with self.assertRaises(qrscan.QrScanError):
            qrscan.from_file(not_a_picture)
        blank = self.dir / "blank.png"
        Image.new("RGB", (300, 300), "white").save(blank)
        with self.assertRaisesRegex(qrscan.QrScanError, "No QR code was found in that picture"):
            qrscan.from_file(blank)

    def test_from_screen(self):
        # A wide two-monitor desktop with a small QR code somewhere on the right.
        screen = qr_picture(LINK, scale=3, canvas=(3840, 1080), at=(2900, 400))
        with mock.patch("PIL.ImageGrab.grab", return_value=screen):
            self.assertEqual(qrscan.from_screen().link, LINK)
        with mock.patch("PIL.ImageGrab.grab", return_value=Image.new("RGB", (1920, 1080), "white")):
            with self.assertRaisesRegex(qrscan.QrScanError, "No QR code was found on the screen"):
                qrscan.from_screen()

    def test_from_clipboard(self):
        with mock.patch("PIL.ImageGrab.grabclipboard", return_value=qr_picture(LINK)):
            self.assertEqual(qrscan.from_clipboard().issuer, "Example")
        path = self.dir / "copied.png"
        qr_picture(LINK).save(path)
        with mock.patch("PIL.ImageGrab.grabclipboard", return_value=[str(path)]):  # a file copied in Explorer
            self.assertEqual(qrscan.from_clipboard().link, LINK)
        with mock.patch("PIL.ImageGrab.grabclipboard", return_value=None):
            with self.assertRaisesRegex(qrscan.QrScanError, "no picture"):
                qrscan.from_clipboard()


if __name__ == "__main__":
    unittest.main()

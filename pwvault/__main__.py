"""Start the app:  python -m pwvault [--vault PATH]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import APP_NAME
from .appconfig import default_vault_path, initial_vault_path


def _window_works() -> bool:
    """Tk and the libraries it draws with (X11 and fonts, on Linux) load, open a hidden window and measure text."""
    import tkinter as tk
    from tkinter import font as tkfont

    root = tk.Tk()
    try:
        root.withdraw()
        label = tk.Label(root, text="Self-test")
        label.pack()
        root.update_idletasks()
        return label.winfo_reqwidth() > 1 and tkfont.nametofont("TkDefaultFont").measure("Self-test") > 0
    finally:
        root.destroy()


def self_test() -> int:
    """Check the bundled crypto, generator, analyser and window toolkit work (used after building the app).

    Creates, saves and re-opens a throwaway vault in a temp folder with the real
    Argon2id settings. Exit code 0 means everything works; otherwise what failed is printed.
    """
    import os
    import tempfile
    import traceback

    from . import sitematch
    from .entropy import analyze_password
    from .generator import generate_password
    from .models import Entry
    from .storage import Vault

    failed: list[str] = []

    def check(name: str, passed: bool) -> None:
        if not passed:
            failed.append(name)

    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "self-test.lpv"
            password = generate_password()
            vault = Vault.create(path, "self-test master password")
            vault.add_entry(Entry(title="self-test", password=password))
            vault.lock()
            reopened = Vault.unlock(path, "self-test master password")
            check("vault", reopened.entries[0].password == password)
            check("strength", analyze_password(password).score >= 3)
            reopened.lock()
        # The Public Suffix List is bundled (the browser extension's site matching needs it).
        check("site matching", sitematch.site_of("https://a.b.example.co.uk") == "example.co.uk"
              and sitematch.site_of("https://alice.github.io") == "alice.github.io")
        # QR code reading works (2FA setup codes).
        import zxingcpp
        from PIL import Image

        from . import qrscan

        link = "otpauth://totp/Self-test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        code = memoryview(zxingcpp.create_barcode(link, zxingcpp.BarcodeFormat.QRCode).to_image(scale=4))
        picture = Image.frombytes("L", (code.shape[1], code.shape[0]), code.tobytes())
        check("QR codes", qrscan.interpret(qrscan._decode(picture)).link == link)
        # The encrypted exports work (PGP for Proton Pass, Bitwarden's format) and import back.
        import json

        from . import exporters, importers, pgp

        check("PGP", pgp.decrypt(pgp.encrypt(b"self-test", "self-test passphrase"), "self-test passphrase")
              == b"self-test")
        bitwarden = exporters.to_bitwarden_encrypted([Entry(title="self-test", password=password)], "self-test passphrase")
        inner = importers.decrypt_bitwarden_export(json.loads(bitwarden), "self-test passphrase")
        check("Bitwarden export", inner["items"][0]["login"]["password"] == password)
        # The window toolkit, wherever there's a screen to open a window on: always on Windows; on Linux when
        # there's an X display (a desktop, XWayland, or xvfb-run), so a build over SSH still checks the rest.
        if sys.platform == "win32" or os.environ.get("DISPLAY"):
            check("window", _window_works())
    except Exception:  # any failure means the build is broken
        if sys.stderr:  # (none in the windowed exe)
            traceback.print_exc()
        return 2
    if failed:
        if sys.stderr:
            print(f"Self-test failed: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> None:
    from .nativehost import is_native_host_call

    args_list = sys.argv[1:] if argv is None else argv
    if is_native_host_call(args_list):  # started by the browser for the extension: no window
        from .nativehost import run as run_native_host

        sys.exit(run_native_host())
    parser = argparse.ArgumentParser(prog="pwvault", description=f"{APP_NAME} - offline encrypted password manager")
    parser.add_argument("--vault", type=Path, default=None,
                        help=f"vault file to open or create (default: the last vault used, else {default_vault_path()})")
    parser.add_argument("--self-test", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.self_test:
        sys.exit(self_test())

    from .gui.app import run

    run(initial_vault_path(args.vault))


if __name__ == "__main__":
    main()

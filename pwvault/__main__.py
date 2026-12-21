"""Start the app:  python -m pwvault [--vault PATH]"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import APP_NAME
from .appconfig import default_vault_path, initial_vault_path


def self_test() -> int:
    """Check the bundled crypto, generator and analyser work (used after building the .exe).

    Creates, saves and re-opens a throwaway vault in a temp folder with the real
    Argon2id settings. Exit code 0 means everything works.
    """
    import tempfile

    from . import sitematch
    from .entropy import analyze_password
    from .generator import generate_password
    from .models import Entry
    from .storage import Vault

    try:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "self-test.lpv"
            password = generate_password()
            vault = Vault.create(path, "self-test master password")
            vault.add_entry(Entry(title="self-test", password=password))
            vault.lock()
            reopened = Vault.unlock(path, "self-test master password")
            ok = reopened.entries[0].password == password and analyze_password(password).score >= 3
            reopened.lock()
        # The Public Suffix List is bundled (the browser extension's site matching needs it).
        ok = ok and sitematch.site_of("https://a.b.example.co.uk") == "example.co.uk" \
            and sitematch.site_of("https://alice.github.io") == "alice.github.io"
        # QR code reading works (2FA setup codes).
        import zxingcpp
        from PIL import Image

        from . import qrscan

        link = "otpauth://totp/Self-test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        code = memoryview(zxingcpp.create_barcode(link, zxingcpp.BarcodeFormat.QRCode).to_image(scale=4))
        picture = Image.frombytes("L", (code.shape[1], code.shape[0]), code.tobytes())
        ok = ok and qrscan.interpret(qrscan._decode(picture)).link == link
        # The encrypted exports work (PGP for Proton Pass, Bitwarden's format) and import back.
        import json

        from . import exporters, importers, pgp

        ok = ok and pgp.decrypt(pgp.encrypt(b"self-test", "self-test passphrase"), "self-test passphrase") == b"self-test"
        bitwarden = exporters.to_bitwarden_encrypted([Entry(title="self-test", password=password)], "self-test passphrase")
        inner = importers.decrypt_bitwarden_export(json.loads(bitwarden), "self-test passphrase")
        ok = ok and inner["items"][0]["login"]["password"] == password
        return 0 if ok else 1
    except Exception:  # any failure means the build is broken
        return 2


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

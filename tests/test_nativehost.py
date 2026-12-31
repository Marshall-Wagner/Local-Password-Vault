import io
import json
import re
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pwvault import appconfig, browser_setup, nativehost, pinlock, sitematch, totp
from pwvault.models import Entry
from pwvault.storage import Vault

FAST_KDF = {"memory_cost": 1024, "iterations": 1, "lanes": 1}
MASTER = "Correct-Horse-Battery-42"
KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"


class FakeClipboard:
    def __init__(self):
        self.copied = []

    def copy(self, text, clear_after):
        self.copied.append((text, clear_after))

    def clear_now(self):
        self.copied.append(("<cleared>", 0))


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def frame(message: dict) -> bytes:
    data = json.dumps(message).encode("utf-8")
    return struct.pack("<I", len(data)) + data


class SiteMatchTests(unittest.TestCase):
    def test_base_domains(self):
        cases = {"https://login.github.com/session": "github.com", "github.com": "github.com",
                 "https://www.bbc.co.uk/x": "bbc.co.uk", "http://localhost:8765/login": "localhost",
                 "https://192.168.1.10/": "192.168.1.10", "androidapp://com.github.android": "", "": "",
                 "about:blank": "", "javascript:void(0)": "", "localhost:8080": "localhost", "ftp://x.example": ""}
        for url, site in cases.items():
            self.assertEqual(sitematch.site_of(url), site, url)

    def test_lookalike_domains_dont_match(self):
        e = Entry(title="GitHub", urls=["https://github.com"], password="x")
        self.assertTrue(sitematch.entry_matches(e, "https://gist.github.com/"))
        self.assertFalse(sitematch.entry_matches(e, "https://github.com.evil.net/login"))
        self.assertFalse(sitematch.entry_matches(e, "https://evil-github.com/"))

    def test_public_suffix_list(self):
        cases = {
            "alice.github.io": "alice.github.io", "www.alice.github.io": "alice.github.io",  # shared hosting
            "myapp.herokuapp.com": "myapp.herokuapp.com", "x.y.azurewebsites.net": "y.azurewebsites.net",
            "login.mybank.co.il": "mybank.co.il", "sklep.com.pl": "sklep.com.pl", "a.b.sklep.com.pl": "sklep.com.pl",
            "www.service.gov.au": "service.gov.au", "www.u-tokyo.ac.jp": "u-tokyo.ac.jp",
            "www.example.com": "example.com", "example.com": "example.com", "a.b.c.example.co.uk": "example.co.uk",
            "github.io": "github.io", "co.uk": "co.uk", "com": "com",  # public suffixes stand for themselves
            "www.ck": "www.ck", "a.b.ck": "a.b.ck", "x.city.kawasaki.jp": "city.kawasaki.jp",  # wildcard + exception
            "WWW.Example.COM.": "example.com", "localhost": "localhost", "10.0.0.1": "10.0.0.1",
            "bücher.de": "xn--bcher-kva.de", "shop.xn--bcher-kva.de": "xn--bcher-kva.de",
            "example.unknowntld": "example.unknowntld", "a.example.unknowntld": "example.unknowntld",
        }
        for host, site in cases.items():
            self.assertEqual(sitematch.base_domain(host), site, host)

    def test_international_names_match_what_browsers_visit(self):
        # Browsers keep ß and ς (UTS #46): straße.de is xn--strae-oqa.de, not strasse.de as in IDNA2003.
        item = Entry(title="Straße", urls=["https://Login.Straße.de/anmelden"], password="x")
        self.assertEqual(sitematch.site_of("https://login.straße.de/"), "xn--strae-oqa.de")
        self.assertTrue(sitematch.entry_matches(item, "https://www.xn--strae-oqa.de/login"))
        self.assertFalse(sitematch.entry_matches(item, "https://strasse.de/"))
        # A capital sigma is always "σ" in browsers - even at the end of a word, where lower-casing makes "ς".
        greek = Entry(title="Σοφος", urls=["https://ΣΟΦΟΣ.gr"], password="x")
        self.assertTrue(sitematch.entry_matches(greek, "https://xn--0xaakcn.gr/"))
        self.assertEqual(sitematch.base_domain("σοφος.gr"), "xn--0xaajbq.gr")
        self.assertEqual(sitematch.base_domain("نامه\u200cای.ir"), "xn--mgba3gch31f060k.ir")  # non-joiner kept
        self.assertEqual(sitematch.base_domain("www．example。co.uk"), "example.co.uk")

    def test_shared_hosting_names_are_separate_sites(self):
        mine = Entry(title="My page", urls=["https://alice.github.io"], password="x")
        self.assertTrue(sitematch.entry_matches(mine, "https://alice.github.io/admin"))
        self.assertFalse(sitematch.entry_matches(mine, "https://evil.github.io/"))
        bank = Entry(title="Bank", urls=["https://mybank.co.il"], password="x")
        self.assertTrue(sitematch.entry_matches(bank, "https://login.mybank.co.il/"))
        self.assertFalse(sitematch.entry_matches(bank, "https://phish.co.il/"))


class NativeHostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(appconfig, "CONFIG_PATH", Path(self.tmp.name) / "config.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "v.lpv"
        vault = Vault.create(self.path, MASTER, kdf_params=FAST_KDF)
        vault.add_entries([
            Entry(title="GitHub", username="octocat", password="gh-secret-1", urls=["https://github.com"], totp=KEY),
            Entry(title="Bank", email="me@example.com", password="bank-secret", urls=["https://bank.example"]),
        ])
        vault.lock()
        self.clock = Clock()
        self.clipboard = FakeClipboard()
        self.session = nativehost.HostSession(self.path, clipboard=self.clipboard, clock=self.clock)

    def call(self, action, **fields):
        return self.session.handle({"id": 7, "action": action, **fields})

    def unlock(self):
        r = self.call("unlock", password=MASTER)
        self.assertTrue(r["ok"], r)

    def test_framing(self):
        out = io.BytesIO()
        nativehost.write_message(out, {"id": 1, "ok": True, "text": "héllo"})
        self.assertEqual(nativehost.read_message(io.BytesIO(out.getvalue())), {"id": 1, "ok": True, "text": "héllo"})
        self.assertIsNone(nativehost.read_message(io.BytesIO(b"")))
        self.assertIsNone(nativehost.read_message(io.BytesIO(b"\x05\x00\x00\x00ab")))  # cut off
        with self.assertRaises(nativehost.HostError):
            nativehost.read_message(io.BytesIO(struct.pack("<I", 50 * 1024 * 1024)))

    def test_unlock_and_status(self):
        self.assertEqual(self.call("status")["state"], "locked")
        r = self.call("list", url="https://github.com")
        self.assertEqual((r["ok"], r["code"]), (False, "locked"))
        r = self.call("unlock", password="wrong")
        self.assertEqual(r["code"], "wrong_password")
        self.unlock()
        self.assertEqual(self.call("status")["state"], "unlocked")
        self.assertEqual(self.call("lock")["state"], "locked")
        self.assertEqual(self.clipboard.copied[-1][0], "<cleared>")

    def test_guessing_slows_down_without_blocking_auto_lock(self):
        waits, lock_free = [], []

        def fake_sleep(seconds):
            waits.append(seconds)
            free = self.session._lock.acquire(blocking=False)  # the watchdog could run meanwhile
            lock_free.append(free)
            if free:
                self.session._lock.release()

        with mock.patch.object(nativehost.time, "sleep", side_effect=fake_sleep):
            for _ in range(3):
                self.assertEqual(self.call("unlock", password="wrong")["code"], "wrong_password")
            self.assertEqual(waits, [])  # the first 3 attempts don't wait
            for _ in range(3):
                self.assertEqual(self.call("unlock", password="wrong")["code"], "wrong_password")
            self.assertEqual(waits, [2, 4, 8])  # every further wrong guess waits longer, before it's checked
            self.unlock()  # the right password still works (after its wait)
        self.assertEqual(waits[-1], 16)
        self.assertTrue(all(lock_free), "the wait must not hold the lock the auto-lock watchdog needs")
        self.call("lock")
        self.assertEqual(self.session._failures, 0)  # reset by the successful unlock

    def test_no_vault(self):
        session = nativehost.HostSession(Path(self.tmp.name) / "missing.lpv", clipboard=self.clipboard)
        self.assertEqual(session.handle({"action": "status"})["state"], "no_vault")

    def test_list_matches_and_search_without_secrets(self):
        self.unlock()
        r = self.call("list", url="https://gist.github.com/x")
        self.assertEqual(r["site"], "github.com")
        self.assertEqual([m["title"] for m in r["matches"]], ["GitHub"])
        self.assertEqual([m["title"] for m in r["items"]], ["Bank"])
        self.assertTrue(r["matches"][0]["has_totp"])
        self.assertNotIn("gh-secret-1", json.dumps(r))
        r = self.call("list", query="bank")
        self.assertEqual([m["title"] for m in r["items"]], ["Bank"])
        self.assertNotIn("bank-secret", json.dumps(self.call("item", item=r["items"][0]["id"])))

    def test_fill_only_for_the_items_site(self):
        self.unlock()
        gh = self.call("list", url="https://github.com")["matches"][0]["id"]
        r = self.call("fill", item=gh, url="https://github.com/login")
        self.assertEqual((r["username"], r["password"]), ("octocat", "gh-secret-1"))
        self.assertEqual(r["totp"], totp.current_code(KEY)[0])
        r = self.call("fill", item=gh, url="https://github.com.evil.net/login")
        self.assertEqual((r["ok"], r["code"]), (False, "needs_confirm"))
        self.assertNotIn("password", r)
        r = self.call("fill", item=gh, url="https://other.example/", confirmed=True)  # the user picked it
        self.assertEqual(r["password"], "gh-secret-1")

    def test_status_carries_the_apps_theme_colours(self):
        from pwvault.gui import theme

        colours = self.call("status")["theme"]  # nothing chosen yet: the default theme, Midnight
        self.assertEqual((colours["bg"], colours["accent"], colours["dark"]), ("#0f172a", "#38bdf8", True))
        self.assertEqual(set(colours), {"dark", *nativehost.THEME_KEYS})
        appconfig.update_config(appearance={"theme": "twilight", "accent": "#db2777"})
        colours = self.call("status")["theme"]
        expected = theme.PALETTES["twilight"].with_accent("#db2777")
        self.assertEqual((colours["bg"], colours["accent"], colours["accent_text"]),
                         (expected.bg, "#db2777", expected.accent_text))
        appconfig.update_config(appearance={"theme": "light", "background": "#e8f1fb"})
        colours = self.call("status")["theme"]
        self.assertEqual((colours["bg"], colours["dark"]), ("#e8f1fb", False))

    def test_add_the_current_website_to_an_item(self):
        self.unlock()
        gh = self.call("list", url="https://github.com")["matches"][0]["id"]
        page = "https://user:pw@login.github-enterprise.example:8443/session?next=/x#top"
        self.assertFalse(self.call("item", item=gh, url=page)["item"]["on_this_site"])
        self.assertTrue(self.call("item", item=gh, url="https://gist.github.com/")["item"]["on_this_site"])
        r = self.call("add_site", item=gh, url=page)
        self.assertEqual((r["ok"], r["added"], r["site"]), (True, True, "github-enterprise.example"))
        self.assertEqual(r["url"], "https://login.github-enterprise.example:8443")  # no path, no user:password@
        item = self.call("item", item=gh, url=page)["item"]
        self.assertTrue(item["on_this_site"])
        self.assertEqual(item["urls"], ["https://github.com", "https://login.github-enterprise.example:8443"])
        # it now fills there without asking, and is listed for the whole site
        self.assertEqual(self.call("fill", item=gh, url="https://github-enterprise.example/")["password"], "gh-secret-1")
        self.assertEqual([i["id"] for i in self.call("list", url=page)["matches"]], [gh])
        # adding again changes nothing; the change is in the vault file
        self.assertEqual(self.call("add_site", item=gh, url="https://www.github-enterprise.example/")["added"], False)
        self.assertIn("https://login.github-enterprise.example:8443",
                      Vault.unlock(self.path, MASTER).get_entry(gh).urls)
        for bad in ("about:blank", "moz-extension://abc/popup.html", "file:///C:/x.html", ""):
            r = self.call("add_site", item=gh, url=bad)
            self.assertEqual(r["ok"], False, bad)
        self.assertEqual(self.call("add_site", item="nope", url=page)["code"], "not_found")
        self.call("lock")
        self.assertEqual(self.call("add_site", item=gh, url=page)["code"], "locked")

    def test_copy_totp_and_generate(self):
        self.unlock()
        gh = self.call("list", url="https://github.com")["matches"][0]["id"]
        self.assertEqual(self.call("copy", item=gh, field="password")["seconds"], 20)
        self.assertEqual(self.clipboard.copied[-1], ("gh-secret-1", 20))
        self.call("copy", item=gh, field="totp")
        self.assertEqual(self.clipboard.copied[-1][0], totp.current_code(KEY)[0])
        self.assertFalse(self.call("copy", item=gh, field="notes")["ok"])
        r = self.call("totp", item=gh)
        self.assertEqual((r["code"], r["period"]), (totp.current_code(KEY)[0], 30))
        r = self.call("generate", options={"length": 40, "symbols": False})
        self.assertEqual(len(r["password"]), 40)
        self.assertTrue(r["password"].isalnum())
        self.call("copy_text", text=r["password"])
        self.assertEqual(self.clipboard.copied[-1][0], r["password"])

    def test_check_and_save_logins(self):
        self.unlock()
        url = "https://github.com/session"
        self.assertEqual(self.call("check_login", url=url, username="octocat", password="gh-secret-1")["status"], "same")
        changed = self.call("check_login", url=url, username="OctoCat", password="new-secret-2")
        self.assertEqual((changed["status"], changed["title"]), ("changed", "GitHub"))
        self.assertEqual(self.call("check_login", url=url, username="someone", password="x")["status"], "new")
        self.assertEqual(self.call("check_login", url="about:blank", username="a", password="b")["status"], "ignore")

        r = self.call("save_login", url=url, username="octocat", password="new-secret-2")
        self.assertTrue(r["updated"])
        r = self.call("save_login", url="https://shop.example.co.uk/login", username="me@example.com", password="shop-pw")
        self.assertFalse(r["updated"])
        reopened = Vault.unlock(self.path, MASTER)
        gh = next(e for e in reopened.entries if e.title == "GitHub")
        self.assertEqual(gh.password, "new-secret-2")
        self.assertEqual(gh.password_history[0]["password"], "gh-secret-1")
        shop = next(e for e in reopened.entries if e.title == "example.co.uk")
        self.assertEqual((shop.email, shop.username, shop.urls), ("me@example.com", "", ["https://shop.example.co.uk"]))

    def test_saved_logins_keep_the_pages_scheme_and_port(self):
        self.unlock()
        self.call("save_login", url="http://admin:pw@192.168.1.1:8080/cgi/login?x=1", username="admin",
                  password="router-pw")
        router = next(e for e in Vault.unlock(self.path, MASTER).entries if e.password == "router-pw")
        self.assertEqual(router.urls, ["http://192.168.1.1:8080"])  # opens again; no path, no user:password@

    def test_theme_colour_names_match_the_extension(self):
        """The extension refuses the whole theme if one colour it expects is missing."""
        common = (Path(__file__).resolve().parent.parent / "browser-extension" / "firefox" / "common.js").read_text(
            encoding="utf-8")
        listed = re.search(r"const THEME_KEYS = \[(.*?)\];", common, re.S).group(1)
        self.assertEqual(tuple(re.findall(r'"(\w+)"', listed)), nativehost.THEME_KEYS)

    def test_auto_lock_and_passive_requests(self):
        self.unlock()
        self.clock.now += 4 * 60
        self.call("list", url="https://github.com", passive=True)  # the badge doesn't count as use
        self.clock.now += 2 * 60
        self.session.check_idle()
        self.assertEqual(self.call("status")["state"], "locked")

    def test_pin_unlock_uses_the_apps_pin(self):
        vault = Vault.unlock(self.path, MASTER)
        key = vault.key_copy()
        pinlock.save_sealed(self.path, pinlock.seal_pin("2580", key))  # as set in the Windows app
        vault.lock()
        self.assertEqual(self.call("unlock_pin", pin="2580")["code"], "pin_unavailable")  # master first
        self.unlock()
        self.call("lock")
        self.assertTrue(self.call("status")["pin"])
        self.assertEqual(self.call("unlock_pin", pin="1397")["code"], "wrong_pin")
        self.assertEqual(self.call("unlock_pin", pin="2580")["state"], "unlocked")

    def test_saves_from_app_and_extension_dont_overwrite_each_other(self):
        app_vault = Vault.unlock(self.path, MASTER)  # the app has the vault open
        self.unlock()
        self.call("save_login", url="https://new.example/login", username="me", password="pw1")
        app_vault.add_entry(Entry(title="Added in the app", password="pw2"))  # reloads before saving
        titles = {e.title for e in Vault.unlock(self.path, MASTER).entries}
        self.assertTrue({"new.example", "Added in the app", "GitHub", "Bank"} <= titles)
        # The extension's helper sees the app's change too.
        self.assertIn("Added in the app", [i["title"] for i in self.call("list", query="added")["items"]])

    def test_failed_save_leaves_the_item_unchanged(self):
        self.unlock()
        url = "https://github.com/session"
        with mock.patch("pwvault.storage._atomic_write", side_effect=PermissionError("file in use")):
            r = self.call("save_login", url=url, username="octocat", password="new-secret-2")
        self.assertFalse(r["ok"])
        # The vault in memory still matches the file, so the update is offered again.
        self.assertEqual(self.call("check_login", url=url, username="octocat", password="new-secret-2")["status"],
                         "changed")
        self.assertTrue(self.call("save_login", url=url, username="octocat", password="new-secret-2")["updated"])

    def test_follows_the_vault_the_app_opened(self):
        other = Path(self.tmp.name) / "second.lpv"
        Vault.create(other, MASTER, kdf_params=FAST_KDF).lock()
        appconfig.remember_vault(self.path)
        session = nativehost.HostSession(clipboard=self.clipboard)  # started by the browser: no fixed path
        r = session.handle({"action": "unlock", "password": MASTER})
        self.assertEqual((r["state"], r["vault"]), ("unlocked", "v.lpv"))
        appconfig.remember_vault(other)  # the user opened another vault file in the app
        r = session.handle({"action": "status"})
        self.assertEqual((r["state"], r["vault"]), ("locked", "second.lpv"))
        session.handle({"action": "unlock", "password": MASTER})
        r = session.handle({"action": "save_login", "url": "https://x.example/", "username": "u", "password": "p"})
        self.assertTrue(r["ok"], r)
        self.assertEqual([e.title for e in Vault.unlock(other, MASTER).entries], ["x.example"])
        self.assertEqual(len(Vault.unlock(self.path, MASTER).entries), 2)  # the first vault is untouched

    def test_run_loop(self):
        stdin = io.BytesIO(frame({"id": 1, "action": "status"}) + frame({"id": 2, "action": "bogus"}))
        stdout = io.BytesIO()
        self.assertEqual(nativehost.run(stdin, stdout, self.session), 0)
        out = io.BytesIO(stdout.getvalue())
        first, second = nativehost.read_message(out), nativehost.read_message(out)
        self.assertEqual((first["id"], first["state"]), (1, "locked"))
        self.assertEqual((second["id"], second["ok"]), (2, False))

    def test_started_by_a_browser(self):
        self.assertTrue(nativehost.is_native_host_call(
            [r"C:\Users\x\AppData\Roaming\Local Password Vault\local_password_vault.json", nativehost.EXTENSION_ID]))
        self.assertTrue(nativehost.is_native_host_call(  # Chrome / Edge
            [f"chrome-extension://{nativehost.CHROME_EXTENSION_ID}/", "--parent-window=0"]))
        self.assertTrue(nativehost.is_native_host_call(["--native-host"]))
        self.assertFalse(nativehost.is_native_host_call(["--vault", "x.lpv"]))
        self.assertFalse(nativehost.is_native_host_call([]))


class FakeWinreg:
    HKEY_CURRENT_USER = "HKCU"
    REG_SZ = 1

    def __init__(self):
        self.values = {}

    class _Key:
        def __init__(self, reg, path):
            self.reg, self.path = reg, path

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def CreateKey(self, root, path):
        return self._Key(self, path)

    def OpenKey(self, root, path):
        if path not in self.values:
            raise OSError("missing")
        return self._Key(self, path)

    def SetValueEx(self, key, name, reserved, kind, value):
        self.values[key.path] = value

    def QueryValueEx(self, key, name):
        return self.values[key.path], self.REG_SZ

    def DeleteKey(self, root, path):
        if self.values.pop(path, None) is None:
            raise OSError("missing")


class BrowserSetupTests(unittest.TestCase):
    """Windows: the registry points to the manifest (a fake registry here, so this runs anywhere)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.reg = FakeWinreg()
        for target, name, value in ((browser_setup, "_registry", lambda: self.reg),
                                    (browser_setup, "IS_WINDOWS", True), (browser_setup, "IS_LINUX", False)):
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(browser_setup, "manifest_path",
                                    lambda browser="firefox": Path(self.tmp.name) / f"{browser}-host.json")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.exe = Path(self.tmp.name) / "Local Password Vault.exe"
        self.exe.write_bytes(b"MZ")

    def test_install_status_uninstall(self):
        with mock.patch.object(browser_setup, "current_program", lambda: self.exe.resolve()):
            self.assertFalse(browser_setup.status()["registered"])
            manifest = browser_setup.install()
            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(data["allowed_extensions"], [nativehost.EXTENSION_ID])
            self.assertEqual((data["name"], data["type"]), (nativehost.HOST_NAME, "stdio"))
            self.assertEqual(Path(data["path"]), self.exe.resolve())
            self.assertEqual(self.reg.values[browser_setup.REG_PATH], str(manifest))
            s = browser_setup.status()
            self.assertTrue(s["registered"] and s["points_here"] and s["program_exists"])
            self.assertFalse(browser_setup.refresh_if_moved())
            browser_setup.uninstall()
            self.assertFalse(browser_setup.status()["registered"])
            self.assertFalse(manifest.exists())

    def test_moved_exe_is_picked_up(self):
        old = Path(self.tmp.name) / "old" / "Local Password Vault.exe"
        old.parent.mkdir()
        old.write_bytes(b"MZ")
        with mock.patch.object(browser_setup, "current_program", lambda: old.resolve()):
            browser_setup.install()
        with mock.patch.object(browser_setup, "current_program", lambda: self.exe.resolve()):
            self.assertFalse(browser_setup.status()["points_here"])
            # Another copy that still exists (e.g. a test build) doesn't take over the connection...
            self.assertFalse(browser_setup.refresh_if_moved())
            self.assertFalse(browser_setup.status()["points_here"])
            # ...but once the connected exe is gone (moved), this one does.
            old.unlink()
            self.assertTrue(browser_setup.refresh_if_moved())
            self.assertTrue(browser_setup.status()["points_here"])

    def test_chrome_and_edge(self):
        with mock.patch.object(browser_setup, "current_program", lambda: self.exe.resolve()), \
                mock.patch.object(browser_setup, "manifest_path",
                                  lambda browser="firefox": Path(self.tmp.name) / f"{browser}.json"):
            manifest = browser_setup.install(browser="chromium")
            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(data["allowed_origins"], [f"chrome-extension://{nativehost.CHROME_EXTENSION_ID}/"])
            self.assertNotIn("allowed_extensions", data)
            for reg_path in browser_setup.CHROMIUM_REG_PATHS:  # Chrome, Edge, Brave, Chromium
                self.assertEqual(self.reg.values[reg_path], str(manifest))
            self.assertNotIn(browser_setup.REG_PATH, self.reg.values)  # Firefox untouched
            self.assertTrue(browser_setup.status("chromium")["points_here"])
            self.assertFalse(browser_setup.status("firefox")["registered"])
            browser_setup.uninstall("chromium")
            self.assertEqual(self.reg.values, {})

    def test_chrome_extension_id_matches_its_key(self):
        import base64
        import hashlib

        manifest = json.loads((Path(__file__).resolve().parent.parent / "browser-extension" / "chrome" /
                               "manifest.json").read_text(encoding="utf-8"))
        digest = hashlib.sha256(base64.b64decode(manifest["key"])).hexdigest()[:32]
        self.assertEqual("".join(chr(ord("a") + int(c, 16)) for c in digest), nativehost.CHROME_EXTENSION_ID)

    def test_source_runs_cant_register(self):
        with mock.patch.object(browser_setup, "current_program", lambda: None):
            with self.assertRaises(OSError):
                browser_setup.install()


class LinuxBrowserSetupTests(unittest.TestCase):
    """Linux: the manifest goes straight into each browser's folder (a temporary home folder here)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name) / "home"
        self.home.mkdir()
        for name, value in (("IS_WINDOWS", False), ("IS_LINUX", True), ("_home", lambda: self.home)):
            patcher = mock.patch.object(browser_setup, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.program = Path(self.tmp.name) / "local-password-vault"
        self.program.write_bytes(b"\x7fELF")

    def _current(self, program):
        return mock.patch.object(browser_setup, "current_program", lambda: program.resolve())

    def test_firefox(self):
        with self._current(self.program):
            self.assertFalse(browser_setup.status()["registered"])
            manifest = browser_setup.install()
            self.assertEqual(manifest, self.home / ".mozilla" / "native-messaging-hosts" / "local_password_vault.json")
            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(data["allowed_extensions"], [nativehost.EXTENSION_ID])
            self.assertEqual(Path(data["path"]), self.program.resolve())
            s = browser_setup.status()
            self.assertTrue(s["registered"] and s["points_here"] and s["can_register"])
            self.assertFalse(browser_setup.status("chromium")["registered"])
            browser_setup.uninstall()
            self.assertFalse(manifest.exists())
            self.assertFalse(browser_setup.status()["registered"])

    def test_chrome_family_goes_to_each_browser_that_is_used(self):
        for profile in (".config/google-chrome", ".config/BraveSoftware/Brave-Browser"):
            (self.home / profile).mkdir(parents=True)
        with self._current(self.program):
            browser_setup.install(browser="chromium")
        written = sorted(str(p.relative_to(self.home)).replace("\\", "/")
                         for p in self.home.rglob("local_password_vault.json"))
        self.assertEqual(written, [".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/local_password_vault.json",
                                   ".config/google-chrome/NativeMessagingHosts/local_password_vault.json"])
        for path in written:
            data = json.loads((self.home / path).read_text(encoding="utf-8"))
            self.assertEqual(data["allowed_origins"], [f"chrome-extension://{nativehost.CHROME_EXTENSION_ID}/"])
        self.assertFalse((self.home / ".mozilla").exists())  # Firefox untouched
        browser_setup.uninstall("chromium")
        self.assertEqual(list(self.home.rglob("local_password_vault.json")), [])

    def test_with_no_chrome_family_browser_used_yet_chrome_gets_it(self):
        with self._current(self.program):
            manifest = browser_setup.install(browser="chromium")
        self.assertEqual(manifest, self.home / ".config/google-chrome/NativeMessagingHosts/local_password_vault.json")

    def test_moved_program_is_picked_up_and_old_copies_are_replaced(self):
        old = Path(self.tmp.name) / "old" / "local-password-vault"
        old.parent.mkdir()
        old.write_bytes(b"\x7fELF")
        with self._current(old):
            browser_setup.install()
        with self._current(self.program):
            self.assertFalse(browser_setup.refresh_if_moved())  # the old copy still exists
            old.unlink()
            self.assertTrue(browser_setup.refresh_if_moved())
            self.assertTrue(browser_setup.status()["points_here"])
        self.assertEqual(len(list(self.home.rglob("local_password_vault.json"))), 1)

    def test_appimage_registers_the_appimage_not_its_temporary_copy(self):
        appimage = Path(self.tmp.name) / "Local-Password-Vault.AppImage"
        appimage.write_bytes(b"\x7fELF")
        with mock.patch.object(appconfig, "is_frozen", lambda: True), \
                mock.patch.dict("os.environ", {"APPIMAGE": str(appimage)}):
            self.assertEqual(browser_setup.current_program(), appimage.resolve())
        with mock.patch.object(appconfig, "is_frozen", lambda: True), mock.patch.dict("os.environ", {"APPIMAGE": ""}):
            self.assertEqual(browser_setup.current_program(), Path(__import__("sys").executable).resolve())


class ClipboardErrorTests(unittest.TestCase):
    def test_a_copy_that_fails_tells_the_extension_why(self):
        class BrokenClipboard:
            def copy(self, text, clear_after):
                raise OSError("no display")

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "v.lpv"
        vault = Vault.create(path, MASTER, kdf_params=FAST_KDF)
        vault.add_entry(Entry(title="Example", password="secret-1", urls=["https://example.com"]))
        vault.lock()
        with mock.patch.object(appconfig, "CONFIG_PATH", Path(tmp.name) / "config.json"):
            session = nativehost.HostSession(path, clipboard=BrokenClipboard())
            self.assertTrue(session.handle({"id": 1, "action": "unlock", "password": MASTER})["ok"])
            reply = session.handle({"id": 2, "action": "copy_text", "text": "secret-1"})
            session.close()
        self.assertFalse(reply["ok"])
        self.assertIn("no display", reply["error"])


if __name__ == "__main__":
    unittest.main()

"""Check the Chrome / Edge extension in Opera GX, driven over the Chrome DevTools Protocol.

* throwaway Opera profile (--user-data-dir in this folder), test vault + config - never the real ones
* the native-messaging host is registered for the test build, and unregistered at the end

Setup (once): a Python environment with the project's requirements plus `pip install selenium websocket-client`,
and a test build of the exe:  python packaging/build.py --dist build/e2e
Run:  python tools/e2e/opera_e2e.py
Everything (vault, config, browser profile, screenshots) goes to a new temp folder; the browser's
registry entry for the helper is removed at the end, and the test refuses to run if the real app is
connected to that browser.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request
from pathlib import Path

import websocket

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
sys.path.insert(0, str(PROJECT))
WORK = Path(tempfile.mkdtemp(prefix="lpv-e2e-"))
os.environ["LOCAL_PASSWORD_VAULT_CONFIG"] = str(WORK / "config.json")

from pwvault import appconfig, browser_setup, nativehost, totp  # noqa: E402
from pwvault.models import Entry  # noqa: E402
from pwvault.storage import Vault  # noqa: E402

OPERA = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Opera GX" / "opera.exe"
EXT_DIR = PROJECT / "browser-extension" / "chrome"
EXE = Path(os.environ.get("LPV_TEST_EXE") or PROJECT / "build" / "e2e" / "Local Password Vault.exe")
PORT = 9339
MASTER = "Correct-Horse-Battery-42"
KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
EXT = nativehost.CHROME_EXTENSION_ID

appconfig.CONFIG_PATH = WORK / "config.json"
vault_path = WORK / "e2e.lpv"
v = Vault.create(vault_path, MASTER)
v.add_entries([Entry(title="Test site", username="alice", password="Plum-Kayak-Orbit-7741",
                     urls=["http://localhost:8765"], totp=KEY)])
v.lock()
appconfig.remember_vault(vault_path)
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def http(path, method="GET"):
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", method=method)
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


class Page:
    """One tab, driven with Runtime.evaluate."""

    def __init__(self, target):
        self.ws = websocket.create_connection(target["webSocketDebuggerUrl"], timeout=30, suppress_origin=True)
        self.id = target["id"]
        self.n = 0

    def call(self, method, **params):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.n:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg["result"]

    def js(self, expression):
        r = self.call("Runtime.evaluate", expression=expression, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"].get("exception", {}).get("description", r["exceptionDetails"]))
        return r["result"].get("value")

    def wait_for(self, expression, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            try:
                value = self.js(expression)
                if value:
                    return value
            except RuntimeError:
                pass
            time.sleep(0.3)
        return None

    def go(self, url):
        self.call("Page.navigate", url=url)
        time.sleep(0.8)


if browser_setup.registered_manifest("chromium") is not None:
    sys.exit("A Chromium browser is connected to the real app - not touching that registration. Test not run.")
browser_setup.install(program=EXE, manifest=WORK / "host_chromium.json", browser="chromium")
server = subprocess.Popen([sys.executable, "-m", "http.server", "8765", "--bind", "127.0.0.1", "--directory",
                           str(HERE / "site")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
opera = subprocess.Popen([str(OPERA), f"--user-data-dir={WORK / 'profile'}", f"--remote-debugging-port={PORT}",
                          "--no-first-run", "--no-default-browser-check", f"--load-extension={EXT_DIR}",
                          "--disable-features=DisableLoadExtensionCommandLineSwitch", "--window-size=1000,800",
                          "--window-position=40,40", "about:blank"])
try:
    for _ in range(60):
        try:
            version = http("/json/version")
            break
        except OSError:
            time.sleep(0.5)
    print("Browser:", version.get("Browser"), "|", version.get("User-Agent", "").split(") ")[-1])
    time.sleep(2)
    login = Page(http("/json/new?http://localhost:8765/login.html", "PUT"))
    login.wait_for("document.readyState === 'complete'")
    popup = Page(http(f"/json/new?chrome-extension://{EXT}/popup/popup.html", "PUT"))
    loaded = popup.wait_for("typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id", 15)
    check("the extension loaded in Opera GX", loaded == EXT, loaded)
    name = popup.wait_for("typeof BROWSER_NAME === 'string' && BROWSER_NAME", 10)
    check("the popup knows it's in Opera (for its 'Connect to the app' steps)", name == "Opera", name)
    print("tabs:", popup.js("chrome.tabs.query({}).then(ts => ts.map(t => [t.id, t.url, t.pendingUrl, t.title]))"))
    tab_id = popup.wait_for("chrome.tabs.query({}).then(ts => (ts.find(t => (t.url || t.pendingUrl || '')"
                            ".startsWith('http://localhost:8765/')) || {}).id)", 10)
    popup.js("chrome.storage.local.set({autoCopyTotp: false}).then(() => true)")
    popup.go(f"chrome-extension://{EXT}/popup/popup.html?tab={tab_id}")
    form = popup.wait_for("document.querySelector('input[type=password]') ? 'unlock form' : "
                          "(document.querySelector('h2') || {}).textContent", 20)
    check("the extension reached the app (no 'connect' screen)", form == "unlock form", form)
    popup.js(f"""(() => {{ const f = document.querySelector('input[type=password]');
        f.value = {json.dumps(MASTER)}; f.dispatchEvent(new Event('input', {{bubbles: true}}));
        f.form.requestSubmit(); return true; }})()""")
    suggested = popup.wait_for("[...document.querySelectorAll('.item .title')].map(e => e.textContent).join(',')", 40)
    check("unlocked; the page's login is suggested", suggested and suggested.startswith("Test site"), suggested)
    popup.js("document.querySelector('.item button.primary').click(), true")
    time.sleep(1.5)
    values = login.js("[document.getElementById('username').value, document.getElementById('password').value]")
    check("Fill put the username and password into the page", values == ["alice", "Plum-Kayak-Orbit-7741"],
          values and values[0])
    login.go("http://localhost:8765/otp.html")
    # The popup closed itself after filling (as it should): open it again.
    popup = Page(http(f"/json/new?chrome-extension://{EXT}/popup/popup.html?tab={tab_id}", "PUT"))
    popup.wait_for("document.querySelector('.item .title')", 20)
    popup.js("window.close = () => {}, true")
    popup.js("document.querySelector('.item .title').click(), true")
    popup.wait_for("document.querySelector('.code') && !document.querySelector('.code').textContent.includes('-')")
    popup.js("[...document.querySelectorAll('.card button')].find(b => b.textContent === 'Fill').click(), true")
    time.sleep(1.5)
    code = login.js("document.getElementById('app_totp').value")
    expected = {totp.current_code(KEY, now=time.time() + d)[0] for d in (-30, 0, 30)}
    check("2FA code filled", code in expected, code)
    popup.js("document.getElementById('lock-button').click(), true")
    check("Lock works", popup.wait_for("document.querySelector('input[type=password]') !== null", 10))
except Exception:
    traceback.print_exc()
    check("test ran to the end", False)
finally:
    try:
        http("/json/version")
        browser_ws = websocket.create_connection(http("/json/version")["webSocketDebuggerUrl"], suppress_origin=True)
        browser_ws.send(json.dumps({"id": 1, "method": "Browser.close"}))
        time.sleep(2)
    except Exception:
        pass
    if opera.poll() is None:
        opera.terminate()
    server.terminate()
    browser_setup.uninstall("chromium")
    print("registry entries removed:", browser_setup.registered_manifest("chromium") is None)
    print(f"\n{sum(results)}/{len(results)} checks passed")

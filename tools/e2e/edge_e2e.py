"""End-to-end test of the Chrome / Edge extension in real (headless) Edge with a throwaway profile.

Same steps as firefox_e2e.py (they're read from that file), only the browser setup differs.
* fresh test vault + config in host_e2e_edge/ (LOCAL_PASSWORD_VAULT_CONFIG) - never the real ones
* the native-messaging host is registered for the test build, and unregistered at the end

Setup (once): a Python environment with the project's requirements plus `pip install selenium websocket-client`,
and a test build of the exe:  python packaging/build.py --dist build/e2e
Run:  python tools/e2e/edge_e2e.py
Everything (vault, config, browser profile, screenshots) goes to a new temp folder; the browser's
registry entry for the helper is removed at the end, and the test refuses to run if the real app is
connected to that browser.
"""

import json  # noqa: F401 - used by the shared steps from firefox_e2e.py
import os
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
sys.path.insert(0, str(PROJECT))
WORK = Path(tempfile.mkdtemp(prefix="lpv-e2e-"))
os.environ["LOCAL_PASSWORD_VAULT_CONFIG"] = str(WORK / "config.json")
os.environ["SE_AVOID_STATS"] = "true"  # no usage statistics from Selenium Manager

from selenium import webdriver  # noqa: E402
from selenium.webdriver.common.action_chains import ActionChains  # noqa: E402,F401
from selenium.webdriver.common.by import By  # noqa: E402
from selenium.webdriver.common.keys import Keys  # noqa: E402,F401
from selenium.webdriver.support.ui import WebDriverWait  # noqa: E402

from pwvault import appconfig, browser_setup, nativehost, totp  # noqa: E402,F401
from pwvault.models import Entry  # noqa: E402
from pwvault.storage import Vault  # noqa: E402

MASTER = "Correct-Horse-Battery-42"
KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
EXT_DIR = PROJECT / "browser-extension" / "chrome"
EXE = Path(os.environ.get("LPV_TEST_EXE") or PROJECT / "build" / "e2e" / "Local Password Vault.exe")
SHOTS = WORK / "shots"
SHOTS.mkdir()

appconfig.CONFIG_PATH = WORK / "config.json"
vault_path = WORK / "e2e.lpv"
v = Vault.create(vault_path, MASTER)  # the real 256 MiB settings
v.add_entries([
    Entry(title="Test site", username="alice", password="Plum-Kayak-Orbit-7741", urls=["http://localhost:8765"], totp=KEY),
    Entry(title="GitHub", username="octocat", password="gh-secret", urls=["https://github.com"]),
])
v.lock()
appconfig.remember_vault(vault_path)

results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)


if browser_setup.registered_manifest("chromium") is not None:
    sys.exit("Chrome/Edge is connected to the real app - not touching that registration. Test not run.")
browser_setup.install(program=EXE, manifest=WORK / "host_chromium.json", browser="chromium")
server = subprocess.Popen([sys.executable, "-m", "http.server", "8765", "--bind", "127.0.0.1", "--directory",
                           str(HERE / "site")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
steps = (HERE / "firefox_e2e.py").read_text(encoding="utf-8")
steps = steps[steps.index("    # 1. locked -> unlock with the master password"):steps.index("except Exception:")]
steps = "\n".join(line[4:] for line in steps.splitlines())  # dedent out of the try block
driver = None
try:
    options = webdriver.EdgeOptions()
    options.add_argument("--headless=new")
    options.add_argument(f"--load-extension={EXT_DIR}")
    options.add_argument("--disable-features=DisableLoadExtensionCommandLineSwitch")
    options.add_argument("--window-size=1100,900")
    driver = webdriver.Edge(options=options)
    wait = WebDriverWait(driver, 20)
    ext_id = nativehost.CHROME_EXTENSION_ID
    popup = f"chrome-extension://{ext_id}/popup/popup.html"

    def worker_running():
        targets = driver.execute_cdp_cmd("Target.getTargets", {})["targetInfos"]
        return any(t["type"] == "service_worker" and t["url"].startswith(f"chrome-extension://{ext_id}/")
                   for t in targets)

    # 0. Sign in on a page that stays put, before the extension has talked to the app: then nothing keeps the
    #    service worker running, and Edge stops it after ~30 s. The login waiting to be saved must survive that.
    driver.get("http://localhost:8765/spa_login.html")
    first_tab = driver.current_window_handle
    driver.find_element(By.ID, "username").send_keys("waiting-user")
    driver.find_element(By.ID, "password").send_keys("Waiting-Login-5591")
    driver.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
    WebDriverWait(driver, 5).until(lambda d: d.find_element(By.ID, "result").text)
    deadline = time.time() + 120
    while worker_running() and time.time() < deadline:
        time.sleep(2)
    check("Edge stopped the idle service worker", not worker_running())
    driver.switch_to.new_window("tab")
    driver.get(popup)  # wakes the worker, which now connects to the app (locked)
    field = WebDriverWait(driver, 20).until(lambda d: d.find_element(By.CSS_SELECTOR, "input[type=password]"))
    name = driver.execute_script("return BROWSER_NAME")
    check("the popup knows it's in Edge (for its 'Connect to the app' steps)", name == "Edge", name)
    field.send_keys(MASTER + Keys.ENTER)
    WebDriverWait(driver, 30).until(lambda d: d.find_element(By.ID, "lock-button").is_displayed())
    waiting_tab = driver.execute_async_script("""
        const done = arguments[arguments.length - 1];
        chrome.tabs.query({}).then(ts => done(ts.filter(t => (t.url || '').includes('/spa_login.html'))[0].id));""")
    driver.get(f"{popup}?tab={waiting_tab}")
    banner = WebDriverWait(driver, 20).until(lambda d: d.find_elements(By.CSS_SELECTOR, ".banner"))[0]
    check("the waiting login survived the worker restart (offered in the popup)",
          "Save the login you just used?" in banner.text and "waiting-user" in banner.text, banner.text)
    next(b for b in banner.find_elements(By.TAG_NAME, "button") if b.text == "Not now").click()
    driver.find_element(By.ID, "lock-button").click()  # the shared steps start locked
    WebDriverWait(driver, 10).until(lambda d: d.find_element(By.CSS_SELECTOR, "input[type=password]"))
    driver.close()
    driver.switch_to.window(first_tab)

    driver.get("http://localhost:8765/login.html")
    login_tab = driver.current_window_handle
    driver.switch_to.new_window("tab")
    popup_tab = driver.current_window_handle
    driver.get(popup)
    WebDriverWait(driver, 10).until(lambda d: d.execute_script("return document.readyState") == "complete")
    check("the extension loaded in Edge", driver.execute_script("return typeof chrome.runtime.id") == "string")
    tab_id = driver.execute_async_script("""
        const done = arguments[arguments.length - 1];
        chrome.tabs.query({}).then(ts => done(ts.filter(t => (t.url || '').startsWith('http://localhost:8765/'))[0].id));""")
    driver.execute_async_script("chrome.storage.local.set({autoCopyTotp: false}).then(arguments[0]);")

    def open_popup():
        global popup_tab
        if popup_tab not in driver.window_handles:  # the popup closes itself after filling (as it should)
            driver.switch_to.window(login_tab)
            driver.switch_to.new_window("tab")
            popup_tab = driver.current_window_handle
        driver.switch_to.window(popup_tab)
        driver.get(f"{popup}?tab={tab_id}&t={time.time()}")
        time.sleep(0.5)
        driver.execute_script("window.close = () => {};")  # keep this test tab open after a fill

    exec(steps)  # noqa: S102 - the shared steps from firefox_e2e.py
except Exception:
    traceback.print_exc()
    check("test ran to the end", False)
    if driver:
        try:
            driver.save_screenshot(str(SHOTS / "error.png"))
        except Exception:
            pass
finally:
    if driver:
        driver.quit()
    server.terminate()
    browser_setup.uninstall("chromium")
    print("registry entries removed:", browser_setup.registered_manifest("chromium") is None)
    print(f"\n{sum(ok for _, ok in results)}/{len(results)} checks passed")

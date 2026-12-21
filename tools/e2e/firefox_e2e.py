"""End-to-end test of the Firefox extension in real (headless) Firefox with a throwaway profile.

* fresh test vault + config in host_e2e/ (LOCAL_PASSWORD_VAULT_CONFIG) - never the real ones
* the native-messaging host is registered for the test build, and unregistered at the end

Setup (once): a Python environment with the project's requirements plus `pip install selenium websocket-client`,
and a test build of the exe:  python packaging/build.py --dist build/e2e
Run:  python tools/e2e/firefox_e2e.py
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
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
sys.path.insert(0, str(PROJECT))
WORK = Path(tempfile.mkdtemp(prefix="lpv-e2e-"))
os.environ["LOCAL_PASSWORD_VAULT_CONFIG"] = str(WORK / "config.json")
os.environ["SE_AVOID_STATS"] = "true"  # no usage statistics from Selenium Manager

from selenium import webdriver  # noqa: E402
from selenium.webdriver.common.action_chains import ActionChains  # noqa: E402
from selenium.webdriver.common.by import By  # noqa: E402
from selenium.webdriver.common.keys import Keys  # noqa: E402
from selenium.webdriver.firefox.options import Options  # noqa: E402
from selenium.webdriver.support.ui import WebDriverWait  # noqa: E402

from pwvault import appconfig, browser_setup, nativehost, totp  # noqa: E402
from pwvault.models import Entry  # noqa: E402
from pwvault.storage import Vault  # noqa: E402

MASTER = "Correct-Horse-Battery-42"
KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
UUID = "6f1b2c3d-1111-4222-8333-944455556666"
EXT_DIR = PROJECT / "browser-extension" / "firefox"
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


if browser_setup.registered_manifest() is not None:
    sys.exit("Firefox is connected to the real app - not touching that registration. Test not run.")
browser_setup.install(program=EXE, manifest=WORK / "local_password_vault.json")
server = subprocess.Popen([sys.executable, "-m", "http.server", "8765", "--bind", "127.0.0.1", "--directory",
                           str(HERE / "site")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
driver = None
try:
    options = Options()
    options.binary_location = r"C:\Program Files\Mozilla Firefox\firefox.exe"
    options.add_argument("-headless")
    options.set_preference("extensions.webextensions.uuids", json.dumps({nativehost.EXTENSION_ID: UUID}))
    # --allow-system-access lets the test open the extension's own page in a tab.
    from selenium.webdriver.firefox.service import Service
    driver = webdriver.Firefox(options=options, service=Service(service_args=["--allow-system-access"]))
    driver.set_window_size(1100, 900)
    driver.install_addon(str(EXT_DIR), temporary=True)
    wait = WebDriverWait(driver, 20)
    popup = f"moz-extension://{UUID}/popup/popup.html"

    driver.get("http://localhost:8765/login.html")
    login_tab = driver.current_window_handle
    before = set(driver.window_handles)
    with driver.context(driver.CONTEXT_CHROME):  # WebDriver can't navigate to moz-extension:// itself
        driver.execute_script("""
            const tab = gBrowser.addTab(arguments[0], {
                triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal()});
            gBrowser.selectedTab = tab;""", popup)
    WebDriverWait(driver, 10).until(lambda d: set(d.window_handles) - before)
    popup_tab = (set(driver.window_handles) - before).pop()
    driver.switch_to.window(popup_tab)
    WebDriverWait(driver, 10).until(lambda d: d.execute_script("return document.readyState") == "complete")
    # The popup names the browser from its own address (Chrome-based browsers have a "browser" object too now).
    # Its constant isn't visible to WebDriver scripts in Firefox, so check what it's based on.
    protocol = driver.execute_script("return location.protocol")
    check("the popup can tell it's in Firefox (its moz-extension: address)", protocol == "moz-extension:", protocol)
    tab_id = driver.execute_async_script("""
        const done = arguments[arguments.length - 1];
        browser.tabs.query({}).then(ts => done(ts.filter(t => t.url.startsWith('http://localhost:8765/'))[0].id));""")

    # Don't put 2FA codes on this PC's real clipboard during the test.
    driver.execute_async_script("browser.storage.local.set({autoCopyTotp: false}).then(arguments[0]);")

    def open_popup():
        driver.switch_to.window(popup_tab)
        driver.execute_script("location.href = arguments[0]", f"{popup}?tab={tab_id}&t={time.time()}")
        time.sleep(0.5)

    # 1. locked -> unlock with the master password (the app is set to the Twilight theme: the popup matches it)
    appconfig.update_config(appearance={"theme": "twilight"})
    open_popup()
    field = wait.until(lambda d: d.find_element(By.CSS_SELECTOR, "input[type=password]"))
    driver.save_screenshot(str(SHOTS / "1_locked.png"))
    check("popup shows the unlock form", field.get_attribute("placeholder") == "Master password")
    background = driver.execute_script("return getComputedStyle(document.body).backgroundColor")
    check("popup uses the app's theme colours (Twilight)", background == "rgb(27, 27, 40)", background)
    field.send_keys(MASTER + Keys.ENTER)
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".item"))
    time.sleep(0.3)
    driver.save_screenshot(str(SHOTS / "2_list.png"))
    sections = [e.text for e in driver.find_elements(By.CSS_SELECTOR, ".section")]
    titles = [e.text for e in driver.find_elements(By.CSS_SELECTOR, ".item .title")]
    check("unlocked; the page's login is suggested", sections and sections[0].lower() == "for localhost"
          and titles[:1] == ["Test site"], f"{sections} {titles}")
    versions = driver.find_element(By.CSS_SELECTOR, ".versions").text
    manifest = json.loads((PROJECT / "browser-extension" / "firefox" / "manifest.json").read_text(encoding="utf-8"))
    from pwvault import __version__ as app_version
    check("the popup shows the extension's and the app's versions",
          versions == f"extension v{manifest['version']} · app v{app_version}", versions)

    # 2. fill
    driver.find_element(By.CSS_SELECTOR, ".item button.primary").click()
    time.sleep(1.0)
    driver.switch_to.window(login_tab)
    values = driver.execute_script("return [document.getElementById('username').value, document.getElementById('password').value]")
    check("Fill put the username and password into the page", values == ["alice", "Plum-Kayak-Orbit-7741"], str(values[0]))

    # 3. sign in with a changed password -> save bar -> Update
    pw = driver.find_element(By.ID, "password")
    pw.clear()
    pw.send_keys("Brand-New-Pass-5523")
    driver.find_element(By.CSS_SELECTOR, "button[type=submit]").click()
    bar = WebDriverWait(driver, 15).until(lambda d: d.find_elements(By.TAG_NAME, "lpv-save-bar"))[0]
    time.sleep(0.4)
    driver.save_screenshot(str(SHOTS / "3_save_bar.png"))
    rect = driver.execute_script("const r = arguments[0].getBoundingClientRect(); return [r.right, r.bottom];", bar)
    check("save bar appeared after signing in", rect[1] > 20, str(rect))
    actions = ActionChains(driver)
    actions.w3c_actions.pointer_action.move_to_location(int(rect[0] - 40), int(rect[1] - 26))
    actions.w3c_actions.pointer_action.click()
    actions.perform()
    time.sleep(1.5)
    driver.save_screenshot(str(SHOTS / "4_saved.png"))
    reopened = Vault.unlock(vault_path, MASTER)
    site = next(e for e in reopened.entries if e.title == "Test site")
    check("Update saved the new password (old one kept in history)",
          site.password == "Brand-New-Pass-5523" and site.password_history[:1]
          and site.password_history[0]["password"] == "Plum-Kayak-Orbit-7741", site.password)
    reopened.lock()

    # 4. 2FA code: item details -> Fill code
    driver.get("http://localhost:8765/otp.html")
    open_popup()
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".item"))
    driver.find_element(By.CSS_SELECTOR, ".item .title").click()
    code_el = wait.until(lambda d: d.find_element(By.CSS_SELECTOR, ".code"))
    WebDriverWait(driver, 5).until(lambda d: "-" not in code_el.text)
    time.sleep(0.3)
    driver.save_screenshot(str(SHOTS / "5_detail.png"))
    expected = {totp.current_code(KEY, now=time.time() + d)[0] for d in (-30, 0, 30)}
    check("details show the live 2FA code", code_el.text.replace(" ", "") in expected, code_el.text)
    countdown = driver.find_element(By.CSS_SELECTOR, ".code + span")
    before = countdown.text
    time.sleep(2.2)
    check("the 2FA countdown in the details keeps running", countdown.text != before, f"{before} -> {countdown.text}")
    fill_code = [b for b in driver.find_elements(By.CSS_SELECTOR, ".card button") if b.text == "Fill"][0]
    fill_code.click()
    time.sleep(1.0)
    driver.switch_to.window(login_tab)
    otp_value = driver.find_element(By.ID, "app_totp").get_attribute("value")
    check("Fill put the 2FA code into the code box", otp_value in expected, otp_value)

    # 5. generator, then lock
    open_popup()
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".item"))
    driver.find_element(By.ID, "generator-button").click()
    gen = wait.until(lambda d: d.find_element(By.CSS_SELECTOR, ".gen-password"))
    WebDriverWait(driver, 5).until(lambda d: len(gen.text) >= 15)
    driver.save_screenshot(str(SHOTS / "6_generator.png"))
    check("generator made a 24-character password", len(gen.text) == 24, f"{len(gen.text)} chars")
    driver.find_element(By.ID, "lock-button").click()
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, "input[type=password]"))
    check("Lock returns to the unlock form", True)

    # 6. a page on another site gets no suggestion and no auto-fill
    driver.switch_to.window(login_tab)
    driver.get("http://127.0.0.1:8765/login.html")  # different site (an IP, not localhost)
    tab2 = driver.execute_script("return 0")
    open_popup()
    field = wait.until(lambda d: d.find_element(By.CSS_SELECTOR, "input[type=password]"))
    field.send_keys(MASTER + Keys.ENTER)
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".item") or d.find_elements(By.CSS_SELECTOR, "p.muted"))
    time.sleep(0.5)
    sections = [e.text.lower() for e in driver.find_elements(By.CSS_SELECTOR, ".section")]
    check("no suggestions on an unrelated site", not any(s.startswith("for ") for s in sections), str(sections))
    driver.save_screenshot(str(SHOTS / "7_other_site.png"))

    # 6b. add this website to an item from its details: from then on it's suggested here
    next(t for t in driver.find_elements(By.CSS_SELECTOR, ".item .title") if t.text == "GitHub").click()
    add = wait.until(lambda d: [b for b in d.find_elements(By.TAG_NAME, "button") if b.text.startswith("Add ")])[0]
    check("details offer to add this website", add.text == "Add 127.0.0.1 to this item", add.text)
    add.click()
    wait.until(lambda d: "http://127.0.0.1:8765" in d.find_element(By.ID, "view").text)
    added_view = driver.find_element(By.ID, "view").text
    check("the website was added to the item (and the offer is gone)",
          "Add 127.0.0.1" not in added_view, added_view.replace("\n", " | ")[:200])
    driver.find_element(By.XPATH, "//button[contains(., 'Back')]").click()
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".section"))
    time.sleep(0.5)
    suggested = [e.text for e in driver.find_elements(By.CSS_SELECTOR, ".section")]
    titles = [e.text for e in driver.find_elements(By.CSS_SELECTOR, ".item .title")]
    check("the item is now suggested on this site", suggested[:1] == ["FOR 127.0.0.1"] and titles[:1] == ["GitHub"],
          f"{suggested} {titles[:2]}")
    reopened = Vault.unlock(vault_path, MASTER)
    github = next(e for e in reopened.entries if e.title == "GitHub")
    check("the website is saved in the vault file", github.urls == ["https://github.com", "http://127.0.0.1:8765"],
          github.urls)
    reopened.lock()

    # 7. a page with frames: its own site's frames are filled, another site's frame never is
    driver.switch_to.window(login_tab)
    driver.get("http://localhost:8765/frames.html")
    time.sleep(1.5)

    def frame_values(frame_id):
        driver.switch_to.window(login_tab)
        driver.switch_to.frame(driver.find_element(By.ID, frame_id))
        values = driver.execute_script(
            "const $ = (id) => document.getElementById(id);"
            "return [$('username').value, $('password').value, $('code').value, $('trust_2fa_device').value,"
            " $('trust_2fa_device').checked]")
        driver.switch_to.default_content()
        return values

    def page_values():
        driver.switch_to.window(login_tab)
        return driver.execute_script("return ['username', 'password', 'code'].map(i => document.getElementById(i).value)")

    open_popup()
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".item button.primary"))
    driver.find_element(By.CSS_SELECTOR, ".item button.primary").click()
    time.sleep(1.0)
    check("frames: the page itself was filled", page_values()[:2] == ["alice", "Brand-New-Pass-5523"])
    check("frames: the same site's frame was filled", frame_values("same")[:2] == ["alice", "Brand-New-Pass-5523"])
    other = frame_values("other")
    check("frames: the other site's frame got nothing", other[:3] == ["", "", ""], str(other[:3]))

    open_popup()
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".item"))
    driver.find_element(By.CSS_SELECTOR, ".item .title").click()
    wait.until(lambda d: "-" not in d.find_element(By.CSS_SELECTOR, ".code").text)
    [b for b in driver.find_elements(By.CSS_SELECTOR, ".card button") if b.text == "Fill"][0].click()
    time.sleep(1.0)
    expected = {totp.current_code(KEY, now=time.time() + d)[0] for d in (-30, 0, 30)}
    check("frames: 2FA code filled on the page", page_values()[2] in expected, page_values()[2])
    other = frame_values("other")
    check("frames: the other site's frame got no 2FA code", other[2] == "", other[2])
    same = frame_values("same")
    check("frames: a 2FA checkbox is never 'filled'", same[3] == "on" and same[4] is False and same[2] in expected,
          str(same[2:]))

    # "Fill anyway" with an item saved for another site: still never into the other site's frame.
    open_popup()
    wait.until(lambda d: d.find_elements(By.CSS_SELECTOR, ".item"))
    next(e for e in driver.find_elements(By.CSS_SELECTOR, ".item .title") if e.text == "GitHub").click()
    wait.until(lambda d: [b for b in d.find_elements(By.CSS_SELECTOR, "button") if b.text.startswith("Fill on ")])
    [b for b in driver.find_elements(By.CSS_SELECTOR, "button") if b.text.startswith("Fill on ")][0].click()
    anyway = wait.until(lambda d: [b for b in d.find_elements(By.CSS_SELECTOR, "button") if b.text == "Fill anyway"])
    driver.save_screenshot(str(SHOTS / "8_confirm.png"))
    anyway[0].click()
    time.sleep(1.0)
    check("Fill anyway filled the page itself", page_values()[:2] == ["octocat", "gh-secret"], page_values()[0])
    other = frame_values("other")
    check("Fill anyway didn't reach the other site's frame", other[:2] == ["", ""], str(other[:2]))

    # 8. a sign-in faked by a script on the page (not something you did) is never offered for saving
    driver.switch_to.window(login_tab)
    driver.get("http://localhost:8765/login.html")
    driver.execute_script("""
        document.getElementById('username').value = 'fake-user';
        document.getElementById('password').value = 'Fake-Pass-0000';
        const form = document.querySelector('form');
        form.addEventListener('submit', (e) => e.preventDefault());
        form.dispatchEvent(new Event('submit', {bubbles: true, cancelable: true}));""")
    time.sleep(2.5)  # a real sign-in shows the save bar after about 1.2 s
    check("a script's fake sign-in gets no save bar", driver.execute_script(
        "return document.querySelector('lpv-save-bar') === null"))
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
    browser_setup.uninstall()
    print("registry entry removed:", browser_setup.registered_manifest() is None)
    print(f"\n{sum(ok for _, ok in results)}/{len(results)} checks passed")

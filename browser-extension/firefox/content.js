"use strict";

/* Runs in web pages. It never reads the vault: it fills fields only when the extension sends a fill
   (after you chose an item or pressed Ctrl+Shift+L), only into frames of the page's own site (never an
   advert's or another company's frame), and it reports submitted sign-in forms so the extension can offer
   to save them. */

if (typeof LPV_CONTENT_LOADED === "undefined") {
  var LPV_CONTENT_LOADED = true; // eslint-disable-line no-var

  const USER_RE = /user|e-?mail|login|account|identifier|uname/i;
  const OTP_RE = /otp|totp|2fa|mfa|one.?time|verif|auth.?code|security.?code|twofactor|two.?factor|passcode|token/i;
  const CARD_RE = /cvv|cvc|csc|card|cc-/i;

  const describe = (el) => [el.name, el.id, el.getAttribute("autocomplete"), el.placeholder,
    el.getAttribute("aria-label")].filter(Boolean).join(" ");

  function visible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 2 || r.height < 2) return false;
    const s = getComputedStyle(el);
    return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0.05;
  }

  const textLike = (el) => el instanceof HTMLInputElement && ["text", "email", "tel", "", "search"].includes(el.type);

  function isOtp(el) {
    if (!(el instanceof HTMLInputElement) || el.type === "password") return false;
    const d = describe(el);
    if (CARD_RE.test(d)) return false;
    if ((el.getAttribute("autocomplete") || "").includes("one-time-code")) return true;
    const max = el.maxLength;
    return OTP_RE.test(d) || (/code/i.test(d) && max >= 4 && max <= 10);
  }

  function inputs(scope) {
    return Array.from((scope || document).querySelectorAll("input"));
  }

  function passwordFields(scope) {
    return inputs(scope).filter((i) => i.type === "password" && visible(i));
  }

  /** The username box that goes with a password box: the last text/email box before it in its form. */
  function usernameFor(pw, includeHidden) {
    const scope = pw.form || document;
    const all = inputs(scope);
    const before = all.slice(0, all.indexOf(pw)).filter((i) =>
      textLike(i) && !isOtp(i) && (visible(i) || (includeHidden && /username|email/.test(i.getAttribute("autocomplete") || ""))));
    const named = before.filter((i) => /username|email/.test(i.getAttribute("autocomplete") || "") || i.type === "email" || USER_RE.test(describe(i)));
    return named.pop() || before.pop() || null;
  }

  /** A username box on its own (sign-in pages that ask for the password on the next step). */
  function standaloneUsername() {
    const candidates = inputs().filter((i) => textLike(i) && visible(i) && !isOtp(i));
    return candidates.find((i) => /username|email/.test(i.getAttribute("autocomplete") || "")) ||
      candidates.find((i) => i.type === "email") ||
      candidates.find((i) => USER_RE.test(describe(i))) || null;
  }

  function setValue(el, value) {
    el.focus();
    el.value = value; // the native setter (content scripts don't see the page's overrides)
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  /** Only frames of the tab's own site are filled - never an advert or another company's frame on the page. */
  function siteIsOk(msg) {
    if (location.protocol !== "https:" && location.protocol !== "http:") return false;
    return LPV.hostIsOnSite(location.hostname, msg.check);
  }

  /** Boxes a code can be typed into (not checkboxes, buttons, e-mail or search boxes). */
  const codeLike = (el) => el instanceof HTMLInputElement && ["text", "tel", "number"].includes(el.type);

  function fillLogin(msg) {
    if (!siteIsOk(msg)) return null;
    const focused = document.activeElement;
    const scope = focused && focused.form ? focused.form : null;
    const pw = (scope && passwordFields(scope)[0]) || passwordFields()[0];
    if (pw) {
      if (msg.password) setValue(pw, msg.password);
      const user = usernameFor(pw, false);
      if (user && msg.username) setValue(user, msg.username);
      if (msg.password) pw.focus();
      return { filled: true };
    }
    const user = (focused && textLike(focused) && visible(focused) && !isOtp(focused)) ? focused : standaloneUsername();
    if (user && msg.username) {
      setValue(user, msg.username);
      return { filled: true };
    }
    return null;
  }

  function fillOtp(msg) {
    if (!siteIsOk(msg)) return null;
    const code = String(msg.code || "");
    if (!code) return null;
    const boxes = inputs().filter((i) => visible(i) && codeLike(i));
    // One box per digit (common on 2FA pages).
    const singles = boxes.filter((i) => i.maxLength === 1);
    if (singles.length >= code.length && singles.length <= code.length + 2) {
      code.split("").forEach((digit, k) => setValue(singles[k], digit));
      return { filled: true };
    }
    const focused = document.activeElement;
    const target = boxes.find(isOtp) || (boxes.includes(focused) ? focused : null);
    if (!target) return null;
    setValue(target, code);
    return { filled: true };
  }

  function fillNewPassword(msg) {
    if (!siteIsOk(msg)) return null;
    const password = String(msg.password || "");
    if (!password) return null;
    const fields = passwordFields();
    if (!fields.length) return null;
    const fresh = fields.filter((f) => (f.getAttribute("autocomplete") || "") === "new-password");
    const targets = fresh.length ? fresh
      : fields.length === 3 ? fields.slice(1) // current, new, confirm
        : fields.filter((f) => !/current|old/i.test(describe(f)));
    (targets.length ? targets : fields).forEach((f) => setValue(f, password));
    return { filled: true };
  }

  webext.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return false;
    let result = null;
    if (msg.type === "fill") result = fillLogin(msg);
    else if (msg.type === "fill_otp") result = fillOtp(msg);
    else if (msg.type === "fill_new_password") result = fillNewPassword(msg);
    else if (msg.type === "save_bar" && window === window.top) {
      showSaveBar(msg);
      result = { shown: true }; // an answer, so no browser can mistake "no reply" for "not delivered"
    }
    // Only frames that filled something answer, so the extension hears about the one that worked.
    if (result) sendResponse(result);
    return false;
  });

  // ------------------------------------------------------------- noticing sign-ins
  let lastSent = "";
  let lastSentAt = 0;

  /** A short digest of a string (FNV-1a, 32-bit). The dedup key below holds no plaintext password:
   * the content script shares its world with the page, and a weak non-cryptographic hash is enough
   * to tell "the same sign-in twice" from "another one" - a page that wants to brute-force it would
   * have to guess the host, username and password length too, and only within 5 s. */
  function digest(text) {
    let h = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    return h.toString(16).padStart(8, "0");
  }

  function capture(scope) {
    const fields = passwordFields(scope).filter((f) => f.value);
    if (!fields.length) return;
    let pw = fields[0];
    const fresh = fields.filter((f) => (f.getAttribute("autocomplete") || "") === "new-password");
    if (fresh.length) pw = fresh[0];
    else if (fields.length === 3) pw = fields[1];
    else if (fields.length === 2) pw = fields[1]; // sign-up (same twice) or current + new
    const user = usernameFor(pw, true);
    const username = user ? user.value.trim() : "";
    const key = `${location.host}|${username}|${digest(pw.value)}`;
    if (key === lastSent && Date.now() - lastSentAt < 5000) return;
    lastSent = key;
    lastSentAt = Date.now();
    webext.runtime.sendMessage({ type: "login_submitted", url: location.href, username, password: pw.value })
      .catch(() => {});
  }

  // Only what the person really did counts (e.isTrusted): a script on the page can't fake a sign-in to
  // replace the login the extension offers to save.
  document.addEventListener("submit", (e) => {
    if (e.isTrusted) capture(e.target instanceof HTMLFormElement ? e.target : document);
  }, true);
  const SUBMIT_TEXT = /log\s*in|sign\s*in|continue|next|submit|save|register|sign\s*up|create|update|change|confirm/i;
  document.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    const button = e.target instanceof Element && e.target.closest("button, input[type=submit], input[type=button], [role=button]");
    if (!button) return;
    // Real "Sign in"-type buttons only - not "show password" toggles clicked halfway through typing. (A <button>
    // without a type attribute counts as type "submit" even when it's only an eye toggle, so it needs the label.)
    const label = `${button.textContent || ""} ${button.value || ""} ${button.getAttribute("aria-label") || ""}`;
    if (button.getAttribute("type") === "submit" || SUBMIT_TEXT.test(label)) {
      capture(button.form || button.closest("form") || document);
    }
  }, true);
  document.addEventListener("keydown", (e) => {
    if (!e.isTrusted) return;
    if (e.key === "Enter" && e.target instanceof HTMLInputElement && (e.target.type === "password" || e.target.form)) {
      capture(e.target.form || document);
    }
  }, true);

  // ---------------------------------------------------------------- the save bar
  function showSaveBar(info) {
    const old = document.querySelector("lpv-save-bar");
    if (old) old.remove();
    const host = document.createElement("lpv-save-bar");
    host.style.cssText = "all: initial; display: block; position: fixed; top: 12px; right: 12px; z-index: 2147483647;";
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    // The app's theme colours (checked to be plain "#rrggbb"), else Midnight, the app's default.
    const c = LPV.themeColors(info.theme) || { dark: true, bg: "#0f172a", surface: "#1e293b", text: "#e2e8f0",
      muted: "#94a3b8", border: "#334155", accent: "#38bdf8", accent_text: "#0f172a" };
    style.textContent = `
      .bar { font: 14px/1.4 "Segoe UI", system-ui, sans-serif; color: ${c.text}; background: ${c.bg};
             border: 1px solid ${c.border}; border-radius: 0; box-shadow: 0 6px 24px rgba(0,0,0,.35);
             padding: 12px 14px; max-width: 360px; color-scheme: ${c.dark ? "dark" : "light"}; }
      .title { font-weight: 600; margin-bottom: 4px; display: flex; align-items: center; gap: 8px; }
      .muted { color: ${c.muted}; overflow-wrap: anywhere; }
      .buttons { display: flex; gap: 8px; margin-top: 10px; justify-content: flex-end; }
      button { font: inherit; border-radius: 0; padding: 5px 12px; cursor: pointer; border: 1px solid ${c.border};
               background: ${c.surface}; color: ${c.text}; }
      button.primary { background: ${c.accent}; border-color: ${c.accent}; color: ${c.accent_text}; font-weight: 600; }`;
    const bar = document.createElement("div");
    bar.className = "bar";
    const title = document.createElement("div");
    title.className = "title";
    title.textContent = info.status === "changed" ? "Update password in Local Password Vault?" : "Save login in Local Password Vault?";
    const detail = document.createElement("div");
    detail.className = "muted";
    detail.textContent = info.status === "changed"
      ? `${info.title || info.site}${info.username ? ` (${info.username})` : ""} - the old password is kept in its history.`
      : `${info.site}${info.username ? ` - ${info.username}` : ""}`;
    const buttons = document.createElement("div");
    buttons.className = "buttons";
    const no = document.createElement("button");
    no.textContent = "Not now";
    const yes = document.createElement("button");
    yes.className = "primary";
    yes.textContent = info.status === "changed" ? "Update" : "Save";
    buttons.append(no, yes);
    bar.append(title, detail, buttons);
    root.append(style, bar);
    document.documentElement.append(host);
    const close = () => host.remove();
    const timer = setTimeout(close, 60000);
    const answer = async (accept) => {
      clearTimeout(timer);
      yes.disabled = no.disabled = true;
      const r = await webext.runtime.sendMessage({ type: "save_bar_answer", accept }).catch(() => null);
      if (accept) {
        detail.textContent = r && r.saved ? (r.updated ? "Password updated." : "Login saved.")
          : `Couldn't save: ${(r && r.error) || "open the extension to unlock the vault first."}`;
        buttons.remove();
        setTimeout(close, 2500);
      } else {
        close();
      }
    };
    yes.addEventListener("click", () => answer(true));
    no.addEventListener("click", () => answer(false));
  }
}

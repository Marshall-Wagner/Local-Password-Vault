"use strict";

/* Toolbar popup. Everything is built with DOM calls (never HTML strings), so item titles or notes can't
   inject anything. All requests go through the background page to the Local Password Vault app. */

const view = document.getElementById("view");
const lockButton = document.getElementById("lock-button");
const generatorButton = document.getElementById("generator-button");
const toastBox = document.getElementById("toast");

const state = { status: null, tab: null, site: "", query: "", usePin: true, timers: [], startTimers: [] };

// ---------------------------------------------------------------------------- helpers
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  for (const child of children.flat()) if (child !== null && child !== undefined && child !== false) node.append(child);
  return node;
}

/** The page this popup works on (fills always go to this tab, even if you switch tabs meanwhile). */
function tabId() {
  return state.tab ? state.tab.id : undefined;
}

function hostCall(request) {
  return webext.runtime.sendMessage({ type: "host", request });
}

function clearTimers() {
  state.timers.forEach((t) => clearInterval(t));
  state.timers = [];
}

/** Repeat `fn` every `ms` while the view being built is shown: starts when show() puts it on screen
 * (show() stops the previous view's timers first). */
function everyWhileShown(fn, ms) {
  state.startTimers.push(() => state.timers.push(setInterval(fn, ms)));
}

function show(...nodes) {
  clearTimers();
  view.replaceChildren(...nodes);
  const starts = state.startTimers;
  state.startTimers = [];
  starts.forEach((start) => start());
}

let toastTimer = null;
function toast(text, cls) {
  toastBox.textContent = text;
  toastBox.className = cls || "";
  toastBox.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { toastBox.hidden = true; }, 3500);
}

function formatCode(code) {
  return /^\d{6}$|^\d{8}$/.test(code) ? `${code.slice(0, code.length / 2)} ${code.slice(code.length / 2)}` : code;
}

async function copyField(item, field, label) {
  const r = await hostCall({ action: "copy", item, field });
  if (r.ok) toast(r.seconds ? `${label} copied - the clipboard clears in ${r.seconds} s.` : `${label} copied.`, "success");
  else handleError(r);
}

function handleError(r) {
  if (r && (r.code === "locked" || r.code === "no_host")) {
    start();
    return;
  }
  toast((r && r.error) || "Something went wrong.", "danger");
}

// ---------------------------------------------------------------------------- routing
async function start() {
  // Normally the active tab; "?tab=<id>" when the popup is opened as a page for another tab.
  const wanted = Number(new URLSearchParams(location.search).get("tab"));
  let tab;
  if (Number.isInteger(wanted) && wanted > 0) tab = await webext.tabs.get(wanted).catch(() => undefined);
  else [tab] = await webext.tabs.query({ active: true, currentWindow: true });
  state.tab = tab || null;
  state.site = LPV.siteOf(tab && tab.url);
  // The app's colours from last time straight away; the app's answer brings the current ones.
  applyTheme((await webext.storage.local.get({ theme: null }).catch(() => ({}))).theme);
  show(el("p", { class: "muted", text: "Connecting to Local Password Vault..." }));
  route(await hostCall({ action: "status" }));
}

/** Use the app's theme colours (checked to be plain "#rrggbb" first). */
function applyTheme(raw) {
  const colors = LPV.themeColors(raw);
  if (!colors) return;
  const root = document.documentElement.style;
  for (const key of LPV.THEME_KEYS) root.setProperty(`--${key.replace("_", "-")}`, colors[key]);
  root.colorScheme = colors.dark ? "dark" : "light"; // scrollbars and check boxes to match
}

function route(status) {
  state.status = status;
  if (status && status.theme) applyTheme(status.theme);
  const unlocked = Boolean(status && status.ok && status.state === "unlocked");
  lockButton.hidden = !unlocked;
  generatorButton.hidden = !unlocked;
  if (!status || !status.ok) {
    if (status && status.code === "no_host") return renderNoHost(status.error);
    return renderProblem((status && status.error) || "Unknown error.");
  }
  if (status.state === "no_vault") return renderNoVault();
  if (status.state === "locked") return renderLocked(status);
  return renderMain();
}

lockButton.addEventListener("click", async () => {
  route(await hostCall({ action: "lock" }));
  toast("Locked.");
});
generatorButton.addEventListener("click", () => renderGenerator());

// ----------------------------------------------------------------------- no app / no vault
// By the extension's own address: Chrome-based browsers now have a "browser" object too, so that can't tell them apart.
const BROWSER_NAME = location.protocol === "moz-extension:" ? "Firefox"
  : / OPR\//.test(navigator.userAgent) ? "Opera" : / Edg\//.test(navigator.userAgent) ? "Edge" : "Chrome";

function renderNoHost(error) {
  const menuItem = BROWSER_NAME === "Firefox" ? "Firefox extension..." : "Chrome / Edge / Opera extension...";
  show(el("div", { class: "stack" },
    el("h2", { text: "Connect to the app" }),
    el("p", { text: "This extension works together with the Local Password Vault app on this PC. To connect them:" }),
    el("ol", { class: "small" },
      el("li", { text: "Open Local Password Vault.exe." }),
      el("li", { text: `Choose Tools > ${menuItem} and click Connect.` }),
      el("li", { text: "Come back here and click Try again." })),
    el("p", { class: "muted small", text: error ? `${BROWSER_NAME} says: ${error}` : "" }),
    el("button", { class: "primary", text: "Try again", onclick: start })), versionLine());
}

function renderNoVault() {
  show(el("div", { class: "stack" },
    el("h2", { text: "No vault yet" }),
    el("p", { text: "Open the Local Password Vault app and create your vault, then come back here." }),
    el("button", { text: "Try again", onclick: start })), versionLine());
}

function renderProblem(message) {
  show(el("div", { class: "stack" },
    el("p", { class: "danger", text: message }),
    el("button", { text: "Try again", onclick: start })), versionLine());
}

// ------------------------------------------------------------------------------ locked
function renderLocked(status, notice) {
  const usePin = status.pin && state.usePin;
  const input = el("input", usePin
    ? { type: "password", class: "pin", inputMode: "numeric", maxLength: 6, autocomplete: "off", placeholder: "PIN" }
    : { type: "password", autocomplete: "off", placeholder: "Master password" });
  const message = el("p", { class: notice ? "warning small" : "muted small",
    text: notice || `Unlock ${status.vault} to fill logins on this page.` });
  const button = el("button", { class: "primary", text: "Unlock", type: "submit" });
  const form = el("form", { class: "stack", onsubmit: async (e) => {
    e.preventDefault();
    if (!input.value) return;
    button.disabled = true;
    button.textContent = "Unlocking...";
    const request = usePin ? { action: "unlock_pin", pin: input.value } : { action: "unlock", password: input.value };
    input.value = "";
    const r = await hostCall(request);
    if (r.ok) return route(r);
    if (r.code === "pin_unavailable") {
      state.usePin = false;
      return renderLocked({ ...status, pin: false }, r.error);
    }
    button.disabled = false;
    button.textContent = "Unlock";
    message.className = "danger small";
    message.textContent = r.error || "Could not unlock.";
    input.focus();
  } }, el("h2", { text: usePin ? "Unlock with PIN" : "Unlock your vault" }), message, input, button);
  const nodes = [form];
  if (status.pin) {
    nodes.push(el("button", { class: "link", text: usePin ? "Use master password instead" : "Use PIN instead",
      onclick: () => { state.usePin = !usePin; renderLocked(status); } }));
  }
  nodes.push(versionLine());
  show(...nodes);
  input.focus();
}

// -------------------------------------------------------------------------------- main
async function renderMain() {
  const search = el("input", { type: "search", placeholder: "Search your vault", value: state.query,
    autocomplete: "off" });
  const list = el("div");
  const banner = el("div");
  show(banner, search, list, footer(), versionLine());
  let debounce = null;
  search.addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => { state.query = search.value; fillList(list); }, 150);
  });
  search.focus();
  renderPendingSave(banner, list);
  fillList(list);
}

async function renderPendingSave(container, list) {
  const info = await webext.runtime.sendMessage({ type: "pending", tabId: tabId() });
  if (!info) return;
  const changed = info.status === "changed";
  const answer = async (accept) => {
    const r = await webext.runtime.sendMessage({ type: "pending_answer", accept, tabId: tabId() });
    container.replaceChildren();
    if (accept) toast(r && r.saved ? (r.updated ? "Password updated." : "Login saved.") : (r && r.error) || "Not saved.",
      r && r.saved ? "success" : "danger");
    if (accept) fillList(list);
  };
  container.append(el("div", { class: "banner stack" },
    el("div", { text: changed ? "Update the saved password?" : "Save the login you just used?" }),
    el("div", { class: "muted small", text: `${changed ? info.title || info.site : info.site}${info.username ? ` - ${info.username}` : ""}` }),
    el("div", { class: "row" },
      el("button", { class: "primary", text: changed ? "Update" : "Save", onclick: () => answer(true) }),
      el("button", { text: "Not now", onclick: () => answer(false) }))));
}

async function fillList(list) {
  const r = await hostCall({ action: "list", url: state.tab ? state.tab.url : "", query: state.query });
  if (!r.ok) return handleError(r);
  const rows = [];
  if (r.matches.length) {
    rows.push(el("div", { class: "section", text: `For ${r.site}` }));
    r.matches.forEach((item) => rows.push(itemRow(item, true)));
  } else if (state.site && !state.query) {
    rows.push(el("p", { class: "muted small", text: `Nothing saved for ${state.site} yet. Search below to fill another item.` }));
  }
  if (r.items.length) {
    rows.push(el("div", { class: "section", text: state.query ? "Search results" : "All items" }));
    r.items.forEach((item) => rows.push(itemRow(item, false)));
  } else if (state.query) {
    rows.push(el("p", { class: "muted", text: "Nothing matches your search." }));
  }
  if (!r.total) rows.push(el("p", { class: "muted", text: "Your vault is empty. Add items in the app, or sign in to a site and save the login." }));
  list.replaceChildren(...rows);
}

function itemRow(item, matchesSite) {
  const sub = [item.username, item.site].filter(Boolean).join(" - ");
  const row = el("div", { class: "item", title: "Show details", onclick: () => renderDetail(item.id) },
    el("div", { class: "text" },
      el("div", { class: "title", text: item.title || "(untitled)" }),
      el("div", { class: "sub", text: sub || item.type })),
    item.has_totp ? el("span", { class: "badge", text: "2FA" }) : null);
  if (matchesSite && (item.has_password || item.username)) {
    row.append(el("button", { class: "primary", text: "Fill", onclick: (e) => { e.stopPropagation(); fill(item.id, false); } }));
  }
  return row;
}

function footer() {
  const box = el("input", { type: "checkbox" });
  webext.runtime.sendMessage({ type: "settings" }).then((s) => { box.checked = s.autoCopyTotp; });
  box.addEventListener("change", () => webext.runtime.sendMessage({ type: "settings", set: { autoCopyTotp: box.checked } }));
  return el("div", { class: "footer small" },
    el("label", { class: "check" }, box, el("span", { text: "Copy the 2FA code after filling" })));
}

/** "extension v1.1.5 · app v1.12.3": which versions are running, to tell when something needs updating. */
function versionLine() {
  const parts = [`extension v${webext.runtime.getManifest().version}`];
  if (state.status && state.status.version) parts.push(`app v${state.status.version}`);
  return el("p", { class: "muted small versions", text: parts.join(" \u00b7 ") });
}

// ---------------------------------------------------------------------------- filling
async function fill(itemId, confirmed) {
  const r = await webext.runtime.sendMessage({ type: "fill", item: itemId, confirmed, tabId: tabId() });
  if (!r.ok && r.code === "needs_confirm") return renderConfirmFill(itemId, r.error);
  if (!r.ok) return handleError(r);
  if (!r.filled) return toast("No login form found on this page.", "warning");
  toast(r.totpCopied ? "Filled. The 2FA code is copied - paste it when the site asks." : "Filled.", "success");
  setTimeout(() => window.close(), r.totpCopied ? 1800 : 500);
}

function renderConfirmFill(itemId, reason) {
  show(el("div", { class: "stack" },
    el("h2", { text: "Fill on a different site?" }),
    el("p", { class: "warning", text: `${reason}` }),
    el("p", { class: "small muted", text: `You're on ${state.site}. Only fill if you're sure this site should get these details - phishing sites copy real ones.` }),
    el("div", { class: "row" },
      el("button", { class: "primary", text: "Fill anyway", onclick: () => fill(itemId, true) }),
      el("button", { text: "Cancel", onclick: () => renderDetail(itemId) }))));
}

// ----------------------------------------------------------------------------- details
async function renderDetail(itemId) {
  const r = await hostCall({ action: "item", item: itemId, url: state.tab ? state.tab.url : "" });
  if (!r.ok) return handleError(r);
  const item = r.item;
  const fields = el("div", { class: "card" });
  const addField = (label, value, copyKey, opts = {}) => {
    fields.append(el("div", { class: "field" },
      el("div", { class: "value" },
        el("div", { class: "label", text: label }),
        el("div", { class: opts.mono ? "mono" : "", text: value })),
      copyKey ? el("button", { class: "icon", text: "Copy", onclick: () => copyField(item.id, copyKey, label) }) : null,
      opts.extra || null));
  };
  if (item.username) addField("Username", item.username, "username");
  if (item.email && item.email !== item.username) addField("Email", item.email, "email");
  if (item.has_password) addField("Password", "•".repeat(10), "password", { mono: true });
  item.fields.forEach((f, i) => addField(f.name || "Field", f.hidden ? "•".repeat(8) : f.value, `field:${i}`));
  item.urls.forEach((u) => addField("Website", u, null));

  const nodes = [
    el("div", { class: "row" },
      el("button", { class: "icon", text: "← Back", onclick: renderMain }),
      el("span", { class: "spacer" })),
    el("h2", { text: item.title || "(untitled)" }),
    fields,
  ];
  if (item.has_totp) nodes.push(totpCard(item.id));
  if (item.notes) nodes.push(el("div", { class: "card small", style: "white-space: pre-wrap; margin-top: 8px" }, el("div", { class: "label muted", text: "Notes" }), item.notes));
  if (state.site && (item.has_password || item.username)) {
    nodes.push(el("div", { class: "row", style: "margin-top: 10px" },
      el("button", { class: "primary", text: `Fill on ${state.site}`, onclick: () => fill(item.id, false) })));
  }
  if (state.site && !item.on_this_site) {
    nodes.push(el("div", { class: "stack", style: "margin-top: 10px" },
      el("button", { text: `Add ${state.site} to this item`, onclick: () => addSite(item.id) }),
      el("p", { class: "muted small", text: `Saves this website in the item, so it's suggested and filled on ${state.site} ` +
        "from now on. Only do this if you're sure the site is the real one." })));
  }
  show(...nodes);
}

async function addSite(itemId) {
  const r = await webext.runtime.sendMessage({ type: "add_site", item: itemId, tabId: tabId() });
  if (!r.ok) return handleError(r);
  toast(r.added ? `Added ${r.site} to the item.` : `This item is already saved for ${r.site}.`, "success");
  renderDetail(itemId);
}

function totpCard(itemId) {
  const code = el("span", { class: "code", text: "------" });
  const left = el("span", { class: "muted small" });
  const bar = el("div");
  const card = el("div", { class: "card", style: "margin-top: 8px" },
    el("div", { class: "label muted small", text: "2FA code" }),
    el("div", { class: "row" }, code, left, el("span", { class: "spacer", style: "flex:1" }),
      el("button", { class: "icon", text: "Copy", onclick: () => copyField(itemId, "totp", "2FA code") }),
      state.site ? el("button", { class: "icon", text: "Fill", onclick: async () => {
        const r = await webext.runtime.sendMessage({ type: "fill_otp", item: itemId, tabId: tabId() });
        if (!r.ok) return handleError(r);
        toast(r.filled ? "2FA code filled." : "No code box found on this page - use Copy.", r.filled ? "success" : "warning");
      } }) : null),
    el("div", { class: "bar" }, bar));
  // The refresh every second is "passive": leaving the popup open doesn't stop the vault from auto-locking.
  const tick = async (passive) => {
    const r = await hostCall({ action: "totp", item: itemId, passive });
    if (!r.ok) return;
    code.textContent = formatCode(r.code);
    left.textContent = `${r.remaining} s`;
    left.className = r.remaining <= 5 ? "warning small" : "muted small";
    bar.style.width = `${(100 * r.remaining) / r.period}%`;
  };
  tick(false);
  everyWhileShown(() => tick(true), 1000);
  return card;
}

// --------------------------------------------------------------------------- generator
async function renderGenerator() {
  const stored = (await webext.storage.local.get({ genOptions: {} })).genOptions;
  const opts = Object.assign({ length: 24, lowercase: true, uppercase: true, digits: true, symbols: true,
    exclude_ambiguous: false }, stored);
  const output = el("div", { class: "gen-password", text: "" });
  const info = el("div", { class: "muted small" });
  const lengthLabel = el("span");
  let current = "";

  const regenerate = async () => {
    await webext.storage.local.set({ genOptions: opts });
    const r = await hostCall({ action: "generate", options: opts });
    if (!r.ok) return handleError(r);
    current = r.password;
    output.textContent = current;
    info.textContent = `About ${Math.round(r.bits)} bits of entropy - made by the app with Windows' secure random generator.`;
  };
  const check = (key, label) => {
    const box = el("input", { type: "checkbox", checked: Boolean(opts[key]) });
    box.addEventListener("change", () => { opts[key] = box.checked; regenerate(); });
    return el("label", { class: "check" }, box, el("span", { text: label }));
  };
  const slider = el("input", { type: "range", min: 15, max: 64, value: opts.length });
  lengthLabel.textContent = `Length: ${opts.length}`;
  slider.addEventListener("input", () => { opts.length = Number(slider.value); lengthLabel.textContent = `Length: ${opts.length}`; });
  slider.addEventListener("change", regenerate);

  show(
    el("div", { class: "row" }, el("button", { class: "icon", text: "← Back", onclick: renderMain })),
    el("h2", { text: "Password generator", style: "margin-top: 8px" }),
    output, info,
    el("div", { class: "row", style: "margin: 8px 0" },
      el("button", { text: "New password", onclick: regenerate }),
      el("button", { text: "Copy", onclick: async () => {
        const r = await hostCall({ action: "copy_text", text: current });
        if (r.ok) toast(`Copied - the clipboard clears in ${r.seconds} s.`, "success"); else handleError(r);
      } }),
      state.site ? el("button", { class: "primary", text: "Fill on page", onclick: async () => {
        const r = await webext.runtime.sendMessage({ type: "fill_password", password: current, tabId: tabId() });
        toast(r.ok && r.filled ? "Filled into the password boxes. Save the login after you sign up." : "No password box found on this page.",
          r.ok && r.filled ? "success" : "warning");
      } }) : null),
    el("div", { class: "card stack" },
      el("div", {}, lengthLabel, slider),
      check("lowercase", "Lowercase (a-z)"), check("uppercase", "Uppercase (A-Z)"), check("digits", "Digits (0-9)"),
      check("symbols", "Symbols"), check("exclude_ambiguous", "Avoid look-alikes (I l 1 | O 0 o)")));
  regenerate();
}

start();

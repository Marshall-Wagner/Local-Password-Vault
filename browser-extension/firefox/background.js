"use strict";

/* Background page (Firefox) / service worker (Chrome, Edge): the only part of the extension that talks to
   the Local Password Vault app ("native messaging"). The popup asks it for things; content scripts in web
   pages may only report a submitted sign-in form and answer the save bar - they can never request a
   password. */

const HOST = "local_password_vault";
const toolbarButton = webext.action || webext.browserAction; // Manifest V3 (Chrome, Edge) / V2 (Firefox)
const PENDING_SAVE_MS = 5 * 60 * 1000;
const POPUP_ACTIONS = new Set(["status", "unlock", "unlock_pin", "lock", "list", "item", "copy", "copy_text", "totp",
  "generate"]);

let port = null;
let nextId = 1;
let hostError = "";
let lastState = ""; // the vault's state in the last answer from the app ("unlocked", "locked", ...)
const waiting = new Map();
const pendingSaves = new Map(); // tabId -> {url, site, username, password, status, title, time, shown}

// Chrome, Edge and Opera stop this service worker after about 30 s without work (only an open connection to the
// app keeps it running), and that wipes its memory. So logins waiting to be saved are also kept in the browser's
// session storage: held in memory only, cleared when the browser closes, and not readable by web pages or
// content scripts. (Firefox's background page keeps running; there it's simply a second copy.)
const sessionStore = webext.storage && webext.storage.session;
const PENDING_KEY = "pendingSaves";
let pendingRestored = null;

/** Wait for this before using pendingSaves: after a restart it brings back what was waiting. */
function restorePending() {
  if (!pendingRestored) {
    pendingRestored = (async () => {
      if (!sessionStore) return;
      try {
        const stored = (await sessionStore.get(PENDING_KEY))[PENDING_KEY];
        for (const [id, info] of Object.entries(stored || {})) {
          const tabId = Number(id);
          if (Number.isInteger(tabId) && info && typeof info === "object" && !pendingSaves.has(tabId)) {
            pendingSaves.set(tabId, info);
          }
        }
      } catch (e) {
        /* no session storage: memory only */
      }
    })();
  }
  return pendingRestored;
}

/** Call after every change to pendingSaves (or to one of its entries). */
function storePending() {
  if (!sessionStore) return;
  sessionStore.set({ [PENDING_KEY]: Object.fromEntries(pendingSaves) }).catch(() => {});
}

restorePending();

// ------------------------------------------------------------------ talking to the app
function connect() {
  if (port) return port;
  hostError = "";
  port = webext.runtime.connectNative(HOST);
  port.onMessage.addListener((msg) => {
    if (msg && typeof msg.state === "string") lastState = msg.state;
    else if (msg && msg.code === "locked") lastState = "locked";
    const w = waiting.get(msg && msg.id);
    if (w) {
      waiting.delete(msg.id);
      w(msg);
    }
  });
  port.onDisconnect.addListener((p) => {
    hostError = (p.error && p.error.message) || "The Local Password Vault app closed the connection.";
    port = null;
    lastState = "";
    for (const w of waiting.values()) w({ ok: false, code: "no_host", error: hostError });
    waiting.clear();
    setBadge("");
  });
  return port;
}

function host(request, timeoutMs = 90000) {
  return new Promise((resolve) => {
    let p;
    try {
      p = connect();
    } catch (e) {
      resolve({ ok: false, code: "no_host", error: String(e) });
      return;
    }
    const id = nextId++;
    const timer = setTimeout(() => {
      waiting.delete(id);
      resolve({ ok: false, code: "timeout", error: "The Local Password Vault app didn't answer." });
    }, timeoutMs);
    waiting.set(id, (msg) => {
      clearTimeout(timer);
      if (msg && msg.theme) rememberTheme(msg.theme);
      resolve(msg);
    });
    try {
      p.postMessage(Object.assign({}, request, { id }));
    } catch (e) {
      waiting.delete(id);
      clearTimeout(timer);
      resolve({ ok: false, code: "no_host", error: String(e) });
    }
  });
}

async function settings() {
  const s = await webext.storage.local.get({ autoCopyTotp: true });
  return s;
}

// ----------------------------------------------------------------------------- badge
function setBadge(text) {
  toolbarButton.setBadgeText({ text: text || "" });
}
toolbarButton.setBadgeBackgroundColor({ color: "#0284c7" });

/** "1+" while a login on the active tab waits to be saved, else the number of logins saved for its site (only
 * while connected to the app). */
async function refreshBadge() {
  try {
    await restorePending();
    const [tab] = await webext.tabs.query({ active: true, currentWindow: true });
    if (!tab) return setBadge("");
    const info = pendingSaves.get(tab.id);
    if (info && Date.now() - info.time <= PENDING_SAVE_MS) return setBadge("1+");
    if (!port || !LPV.siteOf(tab.url)) return setBadge("");
    const r = await host({ action: "list", url: tab.url, passive: true });
    setBadge(r.ok && r.matches.length ? String(r.matches.length) : "");
  } catch (e) {
    setBadge("");
  }
}
webext.tabs.onActivated.addListener(refreshBadge);
webext.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.status === "complete") {
    if (tab.active) refreshBadge();
    showSaveBar(tabId);
  }
});
webext.tabs.onRemoved.addListener(async (tabId) => {
  await restorePending();
  if (pendingSaves.delete(tabId)) storePending();
});

// ------------------------------------------------------------------------ filling
/** The tab the popup was opened for (it says which), else the active tab. */
async function activeTab(tabId) {
  if (Number.isInteger(tabId)) {
    try {
      return await webext.tabs.get(tabId);
    } catch (e) {
      return undefined;
    }
  }
  const [tab] = await webext.tabs.query({ active: true, currentWindow: true });
  return tab;
}

/** Add the content script to every frame of a tab that was open before the extension was installed. */
async function injectContentScript(tabId) {
  if (webext.scripting) { // Manifest V3 (Chrome, Edge)
    await webext.scripting.executeScript({ target: { tabId, allFrames: true }, files: ["common.js", "content.js"] });
  } else {
    await webext.tabs.executeScript(tabId, { file: "/common.js", allFrames: true });
    await webext.tabs.executeScript(tabId, { file: "/content.js", allFrames: true });
  }
}

/** The frames of the tab that belong to the page's site (`check`): the page itself and its own site's frames,
 * never an advert's or another company's frame. Their addresses come from the browser, not from the page. */
async function framesOnSite(tabId, check) {
  let frames;
  try {
    frames = await webext.webNavigation.getAllFrames({ tabId });
  } catch (e) {
    // The frame list is unknown (tab closed, or webNavigation unavailable): send to nothing rather
    // than to frame 0, whose site we can't confirm is `check`. The caller re-tries after injecting
    // the content script; if the page truly belongs to `check`, the next getAllFrames works.
    return [];
  }
  const ids = (frames || []).filter((f) => {
    try {
      const u = new URL(f.url);
      return (u.protocol === "https:" || u.protocol === "http:") && LPV.hostIsOnSite(u.hostname, check);
    } catch (e) {
      return false;
    }
  }).map((f) => f.frameId);
  return ids; // none: the tab went to another site meanwhile - send nothing
}

/** Send a fill to the frames of the page's own site only - a password or code never even reaches another
 * site's frame (and with it that site's process). Content scripts answer only if they filled something. */
async function sendToPage(tabId, message) {
  const attempt = async () => {
    const answers = await Promise.all((await framesOnSite(tabId, message.check)).map((frameId) =>
      webext.tabs.sendMessage(tabId, message, { frameId }).catch(() => undefined)));
    return answers.find(Boolean);
  };
  let result = await attempt();
  if (result === undefined) {
    // The page was open before the extension was installed/updated: add the content script now.
    try {
      await injectContentScript(tabId);
      result = await attempt();
    } catch (e) {
      /* pages like addons.mozilla.org can't be scripted */
    }
  }
  return result;
}

/** The tab's site, as frames need it to check they belong to it (see LPV.hostIsOnSite). */
function pageCheck(tab) {
  const site = tab ? LPV.siteOf(tab.url) : "";
  return site ? LPV.siteCheck(site) : null;
}

async function fillLogin(itemId, confirmed, tabId) {
  const tab = await activeTab(tabId);
  const check = pageCheck(tab);
  if (!check) return { ok: false, error: "This page can't be filled." };
  const r = await host({ action: "fill", item: itemId, url: tab.url, confirmed: Boolean(confirmed) });
  if (!r.ok) return r;
  // Even when you chose to fill an item saved for another site, only this page's own frames get it.
  const filled = await sendToPage(tab.id, { type: "fill", check, username: r.username, password: r.password });
  let totpCopied = false;
  if (r.totp && (await settings()).autoCopyTotp) {
    const c = await host({ action: "copy", item: itemId, field: "totp" });
    totpCopied = Boolean(c.ok);
  }
  return { ok: true, filled: Boolean(filled && filled.filled), totpCopied };
}

/** Save the tab's own address in an item (the address comes from the browser, not from the popup). */
async function addSite(itemId, tabId) {
  const tab = await activeTab(tabId);
  if (!tab || !LPV.siteOf(tab.url)) return { ok: false, error: "This page isn't a website, so there's nothing to add." };
  const r = await host({ action: "add_site", item: itemId, url: tab.url });
  if (r.ok) refreshBadge();
  else if (/Unknown request/.test(r.error || "")) r.error = "Update the Local Password Vault app to add websites from here.";
  return r;
}

async function fillOtp(itemId, tabId) {
  const tab = await activeTab(tabId);
  const check = pageCheck(tab);
  if (!check) return { ok: false, error: "This page can't be filled." };
  const r = await host({ action: "totp", item: itemId });
  if (!r.ok) return r;
  const filled = await sendToPage(tab.id, { type: "fill_otp", check, code: r.code });
  return { ok: true, filled: Boolean(filled && filled.filled) };
}

async function fillPassword(password, tabId) {
  const tab = await activeTab(tabId);
  const check = pageCheck(tab);
  if (!check) return { ok: false, error: "This page can't be filled." };
  const filled = await sendToPage(tab.id, { type: "fill_new_password", check, password });
  return { ok: true, filled: Boolean(filled && filled.filled) };
}

/** The toolbar popup; if the browser won't open it from here, the same page in a small window. */
function openPopupFor(tabId) {
  const fallback = async () => {
    const id = Number.isInteger(tabId) ? tabId : ((await activeTab().catch(() => undefined)) || {}).id;
    await webext.windows.create({
      url: webext.runtime.getURL(`popup/popup.html${Number.isInteger(id) ? `?tab=${id}` : ""}`),
      type: "popup", width: 400, height: 620,
    }).catch(() => {});
  };
  try {
    return Promise.resolve(toolbarButton.openPopup()).catch(fallback);
  } catch (e) {
    return fallback();
  }
}

/** Ctrl+Shift+L: fill the first login saved for this site (or open the popup to unlock / choose). */
webext.commands.onCommand.addListener(async (command) => {
  if (command !== "fill-login") return;
  // Opening the popup only works straight away (while the key press counts as a user action), so
  // decide before waiting for anything.
  if (!port || lastState !== "unlocked") {
    openPopupFor();
    return;
  }
  const tab = await activeTab();
  const r = tab && LPV.siteOf(tab.url) ? await host({ action: "list", url: tab.url }) : null;
  const first = r && r.ok && r.matches.find((m) => m.has_password || m.username);
  if (first) await fillLogin(first.id, false, tab.id);
  else openPopupFor(tab && tab.id);
});

// --------------------------------------------------------------------- saving logins
async function checkPending(tabId) {
  await restorePending();
  const info = pendingSaves.get(tabId);
  if (!info) return null;
  if (Date.now() - info.time > PENDING_SAVE_MS) {
    pendingSaves.delete(tabId);
    storePending();
    return null;
  }
  // Not connected: don't start the app just for this - the popup offers it once it connects and unlocks.
  if (info.status === "unknown" && port) {
    const st = await host({ action: "status" });
    if (pendingSaves.get(tabId) !== info) return null; // replaced (or answered) meanwhile
    if (st.ok && st.state === "unlocked") {
      const r = await host({ action: "check_login", url: info.url, username: info.username, password: info.password, passive: true });
      if (pendingSaves.get(tabId) !== info) return null;
      if (!r.ok || r.status === "same" || r.status === "ignore") {
        pendingSaves.delete(tabId);
        storePending();
        return null;
      }
      info.status = r.status;
      info.title = r.title || "";
      storePending();
    }
  }
  return info;
}

// ------------------------------------------------------------------------------- colours
// The app sends its current theme's colours with every status answer; the popup and the save bar use them.
let rememberedTheme = "";

function rememberTheme(raw) {
  const colors = LPV.themeColors(raw);
  const text = colors ? JSON.stringify(colors) : "";
  if (!colors || text === rememberedTheme) return;
  rememberedTheme = text;
  webext.storage.local.set({ theme: colors }).catch(() => {});
}

async function storedTheme() {
  try {
    return LPV.themeColors((await webext.storage.local.get({ theme: null })).theme);
  } catch (e) {
    return null;
  }
}

async function showSaveBar(tabId) {
  const info = await checkPending(tabId);
  if (!info || info.shown || info.status === "unknown") return;
  info.shown = true;
  storePending();
  webext.tabs.sendMessage(tabId, {
    type: "save_bar", site: info.site, username: info.username, status: info.status, title: info.title,
    theme: await storedTheme(),
  }, { frameId: 0 }).catch(() => {
    info.shown = false;
    storePending();
  });
}

async function answerSave(tabId, accept) {
  const info = await checkPending(tabId);
  if (!info || !accept) {
    if (pendingSaves.delete(tabId)) storePending();
    refreshBadge();
    return { ok: true, saved: false };
  }
  const r = await host({ action: "save_login", url: info.url, username: info.username, password: info.password });
  // Only forget the login once it's saved: if saving failed (the vault locked, the file busy...), the popup
  // offers it again after you unlock.
  if (r.ok && pendingSaves.get(tabId) === info) {
    pendingSaves.delete(tabId);
    storePending();
  }
  refreshBadge();
  return r.ok ? { ok: true, saved: true, updated: r.updated } : r;
}

async function onLoginSubmitted(msg, sender) {
  const tabId = sender.tab && sender.tab.id;
  // The frame's address as the browser reports it (not what the page says). Frames of another site - an
  // advert, a third-party widget - can't replace the login waiting to be saved for this tab.
  const url = typeof sender.url === "string" ? sender.url : "";
  const site = LPV.siteOf(url);
  if (tabId === undefined || !site || !msg.password || typeof msg.password !== "string") return;
  if (sender.frameId !== 0) {
    const pageSite = LPV.siteOf(sender.tab.url);
    let frameHost = "";
    try {
      frameHost = new URL(url).hostname;
    } catch (e) {
      return;
    }
    if (!pageSite || !LPV.hostIsOnSite(frameHost, LPV.siteCheck(pageSite))) return;
  }
  await restorePending();
  pendingSaves.set(tabId, {
    url, site, username: String(msg.username || "").slice(0, 500), password: msg.password.slice(0, 1000),
    status: "unknown", title: "", time: Date.now(), shown: false,
  });
  storePending();
  if (!port) {
    setBadge("1+"); // offer it in the popup once the vault is unlocked
    return;
  }
  const info = await checkPending(tabId);
  if (!info) return;
  if (info.status === "unknown") setBadge("1+");
  setTimeout(() => showSaveBar(tabId), 1200); // pages that don't navigate after signing in
}

// -------------------------------------------------------------------------- messages
/** The answer to a message, as a promise (or undefined if there is none). */
function handleMessage(msg, sender) {
  if (!msg || typeof msg !== "object") return undefined;
  // Our own pages (the popup, also when opened in a tab) have the extension's address; content scripts
  // always report the web page's address, so they can never use the popup's requests.
  const fromExtensionPage = typeof sender.url === "string" && sender.url.startsWith(webext.runtime.getURL(""));
  if (fromExtensionPage) return fromPopupMessage(msg);
  if (sender.tab && sender.id === webext.runtime.id) {
    if (msg.type === "login_submitted") {
      onLoginSubmitted(msg, sender);
      return undefined;
    }
    if (msg.type === "save_bar_answer") return answerSave(sender.tab.id, Boolean(msg.accept));
  }
  return undefined;
}

// sendResponse + "return true" works in every browser (Chrome doesn't accept a returned promise).
webext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const answer = handleMessage(msg, sender);
  if (!answer) return false;
  answer.then(sendResponse, (e) => sendResponse({ ok: false, error: String((e && e.message) || e) }));
  return true;
});

async function fromPopupMessage(msg) {
  switch (msg.type) {
    case "host": {
      const request = msg.request || {};
      if (!POPUP_ACTIONS.has(request.action)) return { ok: false, error: "Not allowed." };
      const r = await host(request);
      if (request.action === "unlock" || request.action === "unlock_pin" || request.action === "lock") refreshBadge();
      return r;
    }
    case "host_error":
      return { error: hostError };
    case "fill":
      return fillLogin(msg.item, msg.confirmed, msg.tabId);
    case "fill_otp":
      return fillOtp(msg.item, msg.tabId);
    case "fill_password":
      return fillPassword(String(msg.password || ""), msg.tabId);
    case "add_site":
      return addSite(msg.item, msg.tabId);
    case "pending": {
      const tab = await activeTab(msg.tabId);
      const info = tab ? await checkPending(tab.id) : null;
      return info && info.status !== "unknown"
        ? { site: info.site, username: info.username, status: info.status, title: info.title } : null;
    }
    case "pending_answer": {
      const tab = await activeTab(msg.tabId);
      return tab ? answerSave(tab.id, Boolean(msg.accept)) : { ok: false };
    }
    case "settings":
      if (msg.set) await webext.storage.local.set(msg.set);
      return settings();
    default:
      return { ok: false, error: "Unknown request." };
  }
}

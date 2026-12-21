"use strict";

/* Shared by the background page, the popup and the content script.
   Site matching follows the app exactly (pwvault/sitematch.py): pages match on their registrable domain from
   the Public Suffix List (psl.js, loaded by the background page and the popup only), so a login saved for
   login.example.co.uk fills on www.example.co.uk, but never on example.co.uk.evil.net - and alice.github.io
   and bob.github.io are two different sites. */

/** The extension API: "browser" in Firefox (newer Chrome-based browsers have it too), else "chrome" - promise-based
 * in both here. Don't use it to tell which browser this is. */
var webext = globalThis.browser || globalThis.chrome; // eslint-disable-line no-var

var LPV = (() => { // eslint-disable-line no-var
  const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

  function makeRules(list) {
    const rules = { normal: new Set(), wildcard: new Set(), exception: new Set() };
    for (const line of list) {
      const rule = String(line).trim();
      if (!rule || rule.startsWith("//")) continue;
      if (rule.startsWith("!")) rules.exception.add(rule.slice(1));
      else if (rule.startsWith("*.")) rules.wildcard.add(rule.slice(2));
      else rules.normal.add(rule);
    }
    return rules;
  }

  let allRules = null;
  function publicSuffixRules() {
    if (!allRules) {
      // eslint-disable-next-line no-undef
      allRules = makeRules(typeof LPV_PUBLIC_SUFFIXES === "string" ? LPV_PUBLIC_SUFFIXES.split("\n") : []);
    }
    return allRules;
  }

  function normalHost(host) {
    return String(host || "").trim().toLowerCase().replace(/\.+$/, "");
  }

  /** "co.uk" for "www.example.co.uk" (the standard Public Suffix List algorithm). */
  function publicSuffix(host) {
    const { normal, wildcard, exception } = publicSuffixRules();
    const labels = host.split(".");
    for (let i = 0; i < labels.length; i++) {
      const candidate = labels.slice(i).join(".");
      if (exception.has(candidate)) return labels.slice(i + 1).join(".");
      if (normal.has(candidate) || (i + 1 < labels.length && wildcard.has(labels.slice(i + 1).join(".")))) {
        return candidate;
      }
    }
    return labels[labels.length - 1]; // the default rule: any top-level domain
  }

  /** The registrable domain of a host; IP addresses, single names and public suffixes stand for themselves. */
  function baseDomain(host) {
    const h = normalHost(host);
    if (!h || h.includes(":") || h.startsWith("[") || IPV4.test(h) || !h.includes(".")) return h;
    const labels = h.split(".");
    if (labels.includes("")) return h;
    const suffix = publicSuffix(h);
    if (suffix === h) return h;
    return labels.slice(-(suffix.split(".").length + 1)).join(".");
  }

  /** "https://login.github.com/x" -> "github.com"; "" for non-web pages. */
  function siteOf(url) {
    try {
      const u = new URL(url);
      if (u.protocol !== "https:" && u.protocol !== "http:") return "";
      return baseDomain(u.hostname);
    } catch (e) {
      return "";
    }
  }

  /** What a page's frames need to know to tell whether they belong to `site` (see hostIsOnSite). */
  function siteCheck(site) {
    const { normal, wildcard, exception } = publicSuffixRules();
    const exact = !site.includes(".") || site.startsWith("[") || IPV4.test(site) || publicSuffix(site) === site;
    const tail = "." + site;
    const rules = [];
    if (!exact) { // public suffixes *below* the site (rare, e.g. s3.amazonaws.com under amazonaws.com)
      for (const r of normal) if (r.endsWith(tail)) rules.push(r);
      for (const r of wildcard) if (r === site || r.endsWith(tail)) rules.push("*." + r);
      for (const r of exception) if (r.endsWith(tail)) rules.push("!" + r);
    }
    return { site, exact, rules };
  }

  /** In a frame: is `host` part of the site described by `check` (from siteCheck)? It is when it's the site
   * itself, or a name under it with no public suffix in between (which would make it another site). */
  function hostIsOnSite(host, check) {
    const h = normalHost(host);
    const site = check && typeof check.site === "string" ? check.site : "";
    if (!h || !site) return false;
    if (h === site) return true;
    if (check.exact || !h.endsWith("." + site)) return false;
    const { normal, wildcard, exception } = makeRules(Array.isArray(check.rules) ? check.rules : []);
    const labels = h.split(".");
    const below = labels.length - site.split(".").length; // labels in front of the site
    for (let i = 0; i < below; i++) {
      const candidate = labels.slice(i).join(".");
      if (normal.has(candidate) || exception.has(candidate) || wildcard.has(labels.slice(i + 1).join("."))) {
        return false;
      }
    }
    return true;
  }

  // The app's colours (pwvault/nativehost.py theme_colors), so the popup and save bar look like the app.
  const THEME_KEYS = ["bg", "surface", "field", "text", "muted", "border", "hover", "accent", "accent_text",
    "danger", "warning", "success"];

  /** Only the known colours, each exactly "#rrggbb" (they go into style rules), or null. */
  function themeColors(raw) {
    if (!raw || typeof raw !== "object") return null;
    const colors = { dark: raw.dark === true };
    for (const key of THEME_KEYS) {
      const value = raw[key];
      if (typeof value !== "string" || !/^#[0-9a-fA-F]{6}$/.test(value)) return null;
      colors[key] = value.toLowerCase();
    }
    return colors;
  }

  return { baseDomain, siteOf, siteCheck, hostIsOnSite, THEME_KEYS, themeColors };
})();

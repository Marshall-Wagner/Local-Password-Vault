"use strict";

/* Checks the browser extension's site matching (common.js + psl.js) against the Windows app's answers.

     python tools/make_site_cases.py
     node tools/check_extension_sites.js

   Also checks LPV.hostIsOnSite, which frames use to decide whether a fill is meant for them. */

const fs = require("fs");
const path = require("path");
const vm = require("vm");

const root = path.resolve(__dirname, "..");
const ext = path.join(root, "browser-extension", "firefox");
const context = vm.createContext({ URL });
for (const file of ["psl.js", "common.js"]) {
  vm.runInContext(fs.readFileSync(path.join(ext, file), "utf8"), context, { filename: file });
}
const LPV = vm.runInContext("LPV", context);

let failures = 0;
function expect(what, got, want) {
  if (got !== want) {
    failures++;
    if (failures <= 20) console.log(`FAIL ${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
  }
}

const cases = JSON.parse(fs.readFileSync(
  path.join(root, "android", "app", "src", "test", "resources", "fixtures", "site_cases.json"), "utf8"));
const hosts = Object.keys(cases);
for (const host of hosts) {
  if (/^[\x00-\x7f]*$/.test(host)) expect(`baseDomain(${host})`, LPV.baseDomain(host), cases[host]);
  // International names: Node's URL parser converts them like browsers do (UTS #46), so the apps'
  // ASCII form must be the one browsers visit.
  else expect(`siteOf(https://${host}/)`, LPV.siteOf(`https://${host}/`), cases[host]);
}

// Frames: [frame host, page url, should the frame get the fill?]
const frames = [
  ["login.example.com", "https://www.example.com/", true],
  ["example.com", "https://login.example.com/", true],
  ["ads.tracker.net", "https://shop.example/", false],
  ["evil.github.io", "https://alice.github.io/", false],
  ["alice.github.io", "https://alice.github.io/x", true],
  ["phish.co.il", "https://login.mybank.co.il/", false],
  ["www.mybank.co.il", "https://login.mybank.co.il/", true],
  ["bucket.s3.amazonaws.com", "https://amazonaws.com/", false], // a public suffix lies in between
  ["console.amazonaws.com", "https://amazonaws.com/", true],
  ["evil.github.io", "https://github.io/", false], // the page's host is itself a public suffix
  ["10.0.0.2", "https://10.0.0.1/", false],
  ["example.com.evil.net", "https://example.com/", false],
];
for (const [frameHost, pageUrl, want] of frames) {
  const check = LPV.siteCheck(LPV.siteOf(pageUrl));
  expect(`hostIsOnSite(${frameHost} on ${pageUrl})`, LPV.hostIsOnSite(frameHost, check), want);
}

// The app's theme colours end up in style rules (popup, save bar): only exact "#rrggbb" values get through.
const good = Object.fromEntries(LPV.THEME_KEYS.map((k) => [k, "#1B1B28"]));
const ok = LPV.themeColors({ ...good, dark: true, extra: "ignored" });
expect("theme colours: valid ones are kept (lower-case)", JSON.stringify(ok),
       JSON.stringify({ dark: true, ...Object.fromEntries(LPV.THEME_KEYS.map((k) => [k, "#1b1b28"])) }));
const nasty = ["#fff", "red", "#1b1b28; } body { display: none", "#1b1b28\n", "url(x)", "", null, 123];
for (const value of nasty) {
  expect(`theme colours: refuses ${JSON.stringify(value)}`, LPV.themeColors({ ...good, accent: value }), null);
}
expect("theme colours: a missing colour refuses all", LPV.themeColors({ ...good, bg: undefined }), null);
expect("theme colours: not an object", LPV.themeColors("#ffffff"), null);

console.log(failures ? `${failures} failure(s)` : `OK: ${hosts.length} sites, ${frames.length} frame checks and the theme colour checks match`);
process.exit(failures ? 1 : 0);

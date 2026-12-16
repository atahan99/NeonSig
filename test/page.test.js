"use strict";
// Guards the CSP: the page must stay free of inline code and third-party resources,
// and every local file it loads must actually be deployed.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..");
const read = (f) => fs.readFileSync(path.join(root, f), "utf8");
const page = read("index.html");

test("no inline scripts, styles or event handlers", () => {
  assert.doesNotMatch(page, /<script(?![^>]*\bsrc=)[^>]*>/i, "inline <script>");
  assert.doesNotMatch(page, /<style/i, "inline <style>");
  assert.doesNotMatch(page, /\sstyle=/i, "style attribute");
  assert.doesNotMatch(page, /\son[a-z]+=/i, "inline event handler");
});

test("no third-party scripts or stylesheets", () => {
  const external = [...page.matchAll(/<(?:script|link)[^>]+(?:src|href)="(https?:)?\/\//gi)];
  assert.deepEqual(external.map((m) => m[0]), []);
});

test("every local asset the page loads is deployed", () => {
  const allowed = read(".assetsignore").split("\n").filter((l) => l.startsWith("!")).map((l) => l.slice(1));
  const local = [...page.matchAll(/(?:src|href)="([^":#]+)"/g)].map((m) => m[1]);
  assert.ok(local.length > 0);
  for (const f of local) {
    assert.ok(allowed.includes(f), f + " is missing from .assetsignore");
    assert.ok(fs.existsSync(path.join(root, f)), f + " does not exist");
  }
});

const headers = read("_headers");
const csp = Object.fromEntries(
  headers.match(/Content-Security-Policy: (.*)/)[1].split(";").map((d) => d.trim()).filter(Boolean)
    .map((d) => { const [name, ...v] = d.split(/\s+/); return [name, v.join(" ")]; })
);

test("CSP applies to every path", () => {
  assert.match(headers, /^\/\*\n(?:[ \t]+.+\n)*?[ \t]+Content-Security-Policy: /m);
});

test("CSP directives have exact values", () => {
  assert.equal(csp["default-src"], "'none'");
  assert.equal(csp["script-src"], "'self'");
  assert.equal(csp["style-src"], "'self'");
  assert.equal(csp["img-src"], "'self'");
  assert.equal(csp["connect-src"], "'none'");
  assert.equal(csp["base-uri"], "'none'");
  assert.equal(csp["form-action"], "'none'");
  assert.equal(csp["frame-ancestors"], "'none'");
  assert.equal(csp["require-trusted-types-for"], "'script'");
  // Policy name/value may change (e.g. to 'none'); only require the directive.
  assert.ok("trusted-types" in csp, "missing trusted-types");
  assert.doesNotMatch(Object.values(csp).join(" "), /unsafe-inline|unsafe-eval|https?:/);
});

test("scripts and styles contain no network or extra HTML sinks", () => {
  const sinks = [/\bfetch\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /EventSource/, /new\s+Image/, /importScripts/, /@import/, /url\(\s*["']?(?:https?:)?\/\//];
  for (const f of ["app.js", "detect.js", "app.css"]) {
    for (const re of sinks) assert.doesNotMatch(read(f), re, f + " matches " + re);
  }
  assert.equal(read("app.js").match(/\.innerHTML\s*=/g).length, 1, "exactly one innerHTML assignment in app.js");
});

test("index.html has no frames, forms, meta overrides or external resources", () => {
  assert.doesNotMatch(page, /<iframe/i);
  assert.doesNotMatch(page, /<form/i);
  assert.doesNotMatch(page, /<meta[^>]+http-equiv/i);
  const urls = [...page.matchAll(/<(\w+)[^>]*?\s(?:src|href)="((?:https?:)?\/\/[^"]*)"/g)];
  for (const [, tag, url] of urls) {
    assert.equal(tag, "a", "external URL on <" + tag + ">");
    assert.ok(url.startsWith("https://github.com/atahan99/NeonSig"), "unexpected link " + url);
  }
});

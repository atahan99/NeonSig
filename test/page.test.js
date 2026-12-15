"use strict";
// Guards the CSP: the page must stay free of inline code and third-party resources,
// and every local file it loads must actually be deployed.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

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
  local.push(page.match(/og:image" content="https:\/\/neonsig\.cybrsmr\.xyz\/([^"]+)"/)[1]);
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
  assert.equal(csp["trusted-types"], "'none'");
  // A more specific directive, such as script-src-elem, would override the ones above.
  assert.equal(Object.keys(csp).length, 10, "unexpected CSP directive");
  assert.doesNotMatch(Object.values(csp).join(" "), /unsafe-inline|unsafe-eval|https?:/);
});

test("scripts and styles contain no network or extra HTML sinks", () => {
  const sinks = [/\.(?:inner|outer)HTML/, /insertAdjacentHTML/, /document\.write/, /\bfetch\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /EventSource/, /new\s+Image/, /importScripts/, /@import/, /url\(\s*["']?(?:https?:)?\/\//];
  for (const f of ["app.js", "theme.js", "detect.js", "app.css"]) {
    for (const re of sinks) assert.doesNotMatch(read(f), re, f + " matches " + re);
  }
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

test("colours are only written in the theme tokens", () => {
  const rules = read("app.css").replace(/^:root[^{]*\{[^}]*\}/gm, "");
  assert.doesNotMatch(rules, /#[0-9a-f]{3,8}\b|\brgba?\(|\bhsla?\(/i);
});

test("theme.js and app.css agree on the page background", () => {
  const backgrounds = [...read("app.css").matchAll(/--bg: (#\w+)/g)].map((m) => m[1]);
  assert.deepEqual([...read("theme.js").matchAll(/(?:neon|light): "(#\w+)"/g)].map((m) => m[1]), backgrounds);
});

test("expected bytes are found for plain, container and ZIP-based extensions", () => {
  // A stand-in page: every lookup returns an object that accepts any call.
  const stub = new Proxy(function () {}, {
    get: (_, key) => (key === Symbol.iterator ? function* () {} : key === Symbol.toPrimitive ? () => "" : stub),
    set: () => true, apply: () => stub, construct: () => stub
  });
  const context = vm.createContext({ document: stub, window: stub, console });
  vm.runInContext(read("detect.js") + "\n" + read("app.js"), context);
  const ids = (ext) => vm.runInContext("expectedSignatures(" + JSON.stringify(ext) + ").map((s) => s.id).join()", context);
  assert.equal(ids("png"), "png");
  assert.equal(ids("docx"), "zip");
  assert.equal(ids("webp"), "riff");
  assert.equal(ids("mp4"), "isobmff");
  assert.equal(ids("md"), "");
});

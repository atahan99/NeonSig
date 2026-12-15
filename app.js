"use strict";

const HEX_PREVIEW_BYTES = 128;
const STATUS_LABELS = { mismatch: "Mismatch", error: "Unreadable", ambiguous: "Ambiguous", unknown: "Unknown", match: "Match" };

const el = (id) => document.getElementById(id);
const dropEl = el("drop");
const inputEl = el("fileInput");
const themeBtn = el("themeBtn");
const filterBtns = [...document.querySelectorAll("[data-filter]")];
const groups = [...document.querySelectorAll("[data-status]")];

let reports = [];

// Builds an element. Children are added as text, so file-derived values can never become HTML.
function h(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children);
  return node;
}

function formatSize(bytes) {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.floor(Math.log(bytes) / Math.log(1024));
  const val = bytes / Math.pow(1024, i);
  return (i === 0 ? val : val.toFixed(2)) + " " + units[i];
}

const plural = (n, word) => n + " " + word + (n === 1 ? "" : "s");
const hex = (byte) => byte.toString(16).padStart(2, "0").toUpperCase();
const printable = (byte) => (byte > 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : "");

// Formats whose extension isn't on a signature because they share a container's first bytes.
const CONTAINER_EXTENSIONS = {
  riff: ["webp", "wav", "avi"],
  isobmff: ["avif", "heic", "heif", "m4a", "m4b", "mp4", "m4v", "mov", "3gp", "3g2"]
};

// The signatures a file with this extension should start with. Empty when the format has no fixed bytes.
function expectedSignatures(ext) {
  const own = SIGNATURES.filter((s) => s.extensions.includes(ext));
  if (own.length) return own;
  if (ZIP_FAMILY.has(ext)) return SIGNATURES.filter((s) => s.id === "zip");
  return SIGNATURES.filter((s) => CONTAINER_EXTENSIONS[s.id]?.includes(ext));
}

function byteRow(bytes, isLit) {
  return h("div", "bytes", ...Array.from(bytes, (b, i) =>
    h("span", isLit(i) ? "byte lit" : "byte", hex(b), h("small", "", printable(b)))));
}

function definitions(className, pairs) {
  return h("dl", className, ...pairs.flatMap(([term, value]) => [h("dt", "", term), h("dd", "", value)]));
}

// First bytes of the file, next to the ones its extension promised when the two disagree.
function compareBytes(report, header) {
  const expected = expectedSignatures(report.extension);
  const keepsPromise = expected.some((s) => s._patterns.some((p) => bytesMatchAt(header, p.bytes, s.offset)));
  const contradiction = report.status === "mismatch" && expected.length > 0 && !keepsPromise;

  const promisedAt = contradiction ? expected[0].offset : 0;
  // A file too short to reach the promised offset (a tiny ".tar") is shown from its start.
  const start = contradiction ? (promisedAt < header.length ? promisedAt : 0) : report.offset || 0;
  const promised = contradiction ? expected[0]._patterns[0].bytes : [];
  const found = header.subarray(start, start + Math.max(8, promised.length));
  if (found.length === 0) return "";

  const signature = hexToBytes(/^[\dA-F]{2}( [\dA-F]{2})*$/.test(report.signature) ? report.signature : "");
  const inSignature = (i) => start + i >= report.offset && start + i < report.offset + signature.length;
  const at = (offset) => (offset ? " at byte " + offset : "");
  const rows = [["Found" + at(start), byteRow(found, inSignature)]];
  if (contradiction) rows.unshift(["Expected for ." + report.extension + at(promisedAt), byteRow(promised, () => false)]);
  return definitions("compare", rows);
}

function hexDump(bytes) {
  const rows = [];
  for (let base = 0; base < bytes.length; base += 16) {
    const row = [...bytes.subarray(base, base + 16)];
    rows.push(base.toString(16).padStart(8, "0").toUpperCase() + "  " +
      row.map(hex).join(" ").padEnd(47) + "  " + row.map((b) => (b === 0x20 ? " " : printable(b) || ".")).join(""));
  }
  return rows.join("\n");
}

// revealName marks hidden characters as "[U+202E]". Style those so they don't read as part of the name.
function nameParts(filename) {
  return revealName(filename).split(/(\[U\+[0-9A-F]{4}\])/).map((part, i) => {
    if (i % 2 === 0) return part;
    const chip = h("span", "hidden-char", part.slice(1, -1));
    chip.title = "Hidden character in the file name";
    return chip;
  });
}

function renderCard(report, header) {
  const card = h("article", "card",
    h("div", "card-head", h("h3", "", ...nameParts(report.filename)), h("span", "badge", STATUS_LABELS[report.status])),
    h("p", "detected", report.detectedType + ", " + formatSize(report.size)));
  if (report.warning) card.append(h("p", "reason", report.warning));
  if (!header) return card;

  const preview = header.subarray(0, HEX_PREVIEW_BYTES);
  const dump = h("pre", "hex", hexDump(preview));
  dump.tabIndex = 0; // Scrolls sideways on small screens, so the keyboard must reach it.
  dump.setAttribute("role", "region");
  dump.setAttribute("aria-label", "First " + plural(preview.length, "byte"));
  card.append(compareBytes(report, header), h("details", "",
    h("summary", "", "Details and hex dump"),
    definitions("facts", [
      ["Detected MIME type", report.detectedMime || "None"],
      ["MIME type from browser", report.browserMime || "None"],
      ["Confidence", report.confidence],
      ["Signature", report.signature],
      ["Offset", report.offset === null ? "None" : String(report.offset)],
      ["Evidence", report.notes || "None"]
    ]), dump));
  return card;
}

function countOf(status) {
  return status === "all" ? reports.length : reports.filter((r) => r.status === status).length;
}

function setFilter(status) {
  for (const btn of filterBtns) btn.setAttribute("aria-pressed", String(btn.dataset.filter === status));
  for (const group of groups) group.hidden = status !== "all" && group.dataset.status !== status;
}

function updateSummary() {
  for (const btn of filterBtns) {
    const count = countOf(btn.dataset.filter);
    btn.querySelector("b").textContent = count;
    btn.hidden = count === 0;
  }
  const hasResults = reports.length > 0;
  el("main").classList.toggle("has-results", hasResults);
  el("resultsTitle").hidden = !hasResults;
  el("toolbar").hidden = !hasResults;
}

async function scanFile(file) {
  const base = {
    filename: file.name, size: file.size, extension: getExtension(file.name), browserMime: file.type || "",
    detectedType: "Not analysed", detectedMime: null, status: "error",
    confidence: "n/a", signature: "(none)", offset: null, notes: ""
  };
  let header;
  try {
    header = await readHeader(file);
  } catch (err) {
    return [{ ...base, warning: "The browser couldn't read this file. If it is a folder, open it and drop the files inside. (" + err.message + ")" }];
  }
  try {
    const detection = detectType(file, header);
    const { status, warning } = evaluate(detection, file.name);
    return [{
      ...base, status, warning,
      detectedType: detection.label, detectedMime: detection.mime || null, confidence: detection.confidence,
      signature: detection.signature, offset: detection.offset, notes: detection.notes || ""
    }, header];
  } catch (err) {
    console.error(err);
    return [{ ...base, warning: "NeonSig failed while analysing this file. Please report it as an issue. (" + err.message + ")" }, header];
  }
}

async function scanFiles(fileList) {
  const files = Array.from(fileList);
  if (files.length === 0) return;
  const batch = reports; // Clearing swaps the array, which ends scans still running.
  const before = batch.length;
  setFilter("all");
  el("status").textContent = "Scanning " + plural(files.length, "file") + "…";
  for (const file of files) {
    const [report, header] = await scanFile(file);
    if (batch !== reports) return;
    reports.push(report);
    groups.find((g) => g.dataset.status === report.status).append(renderCard(report, header));
  }
  updateSummary();
  const mismatches = batch.slice(before).filter((r) => r.status === "mismatch").length;
  el("status").textContent = plural(files.length, "file") + " scanned. " +
    (mismatches === 0 ? "No mismatches found." : mismatches === 1 ? "1 mismatch found." : mismatches + " mismatches found.");
}

function buildReport() {
  return reports.map((r) => ({
    ...r,
    filename: revealName(r.filename),
    extension: r.extension || null,
    browserMime: r.browserMime || null,
    notes: r.notes || null,
    warning: r.warning || null
  }));
}

async function copyReport() {
  try {
    await navigator.clipboard.writeText(JSON.stringify(buildReport(), null, 2));
    el("status").textContent = "Copied a JSON report of " + plural(reports.length, "file") + ".";
  } catch (err) {
    console.error(err);
    el("status").textContent = "The browser blocked the copy. Allow clipboard access and try again.";
  }
}

function clearResults() {
  reports = [];
  for (const group of groups) group.replaceChildren();
  setFilter("all");
  updateSummary();
  el("status").textContent = "Results cleared.";
  el("pickBtn").focus(); // The button that had focus is now hidden.
}

function updateThemeButton() {
  const other = document.documentElement.dataset.theme === "light" ? "neon" : "light";
  themeBtn.title = "Switch to " + other + " theme";
  themeBtn.setAttribute("aria-label", themeBtn.title);
}

themeBtn.addEventListener("click", () => {
  const theme = document.documentElement.dataset.theme === "light" ? "neon" : "light";
  applyTheme(theme);
  updateThemeButton();
  try { localStorage.setItem("theme", theme); } catch { /* Storage is blocked: the choice lasts until reload. */ }
});

// Dropping anywhere on the page scans, so a near miss doesn't make the browser open the file.
for (const evt of ["dragenter", "dragover", "dragleave", "drop"]) {
  window.addEventListener(evt, (e) => {
    e.preventDefault();
    dropEl.classList.toggle("drag", evt === "dragenter" || evt === "dragover");
    if (evt === "drop") scanFiles(e.dataTransfer.files);
  });
}

// The button inside the drop zone is the keyboard path; its clicks bubble up to here.
dropEl.addEventListener("click", () => inputEl.click());
inputEl.addEventListener("change", () => {
  scanFiles(inputEl.files);
  inputEl.value = "";
});

for (const btn of filterBtns) btn.addEventListener("click", () => setFilter(btn.dataset.filter));
el("copyBtn").addEventListener("click", copyReport);
el("clearBtn").addEventListener("click", clearResults);

el("exampleBytes").replaceWith(byteRow(expectedSignatures("png")[0]._patterns[0].bytes, () => true));
updateThemeButton();

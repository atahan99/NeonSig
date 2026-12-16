"use strict";
// Loaded in <head> before the stylesheet so a saved theme applies before first paint.
// Neon is the default; "light" is only ever the visitor's own choice.
const THEME_COLORS = { neon: "#05060a", light: "#edf2f9" };

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  document.querySelector('meta[name="theme-color"]').content = THEME_COLORS[theme];
}

function savedTheme() {
  try { return localStorage.getItem("theme") === "light" ? "light" : "neon"; }
  catch { return "neon"; } // Storage can be blocked by the browser.
}

applyTheme(savedTheme());

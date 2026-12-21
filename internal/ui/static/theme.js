// Light or dark. Runs before the page is drawn, so it never flashes the wrong
// one. Until the user picks, the window follows the system setting. The choice
// is kept in a cookie because the window's port (and so its localStorage)
// changes every time the agent starts.
"use strict";

const systemDark = matchMedia("(prefers-color-scheme: dark)");
function chosenTheme() {
  const m = /(?:^|; )theme=(light|dark)(?:;|$)/.exec(document.cookie);
  return m ? m[1] : "";
}
function applyTheme() {
  const theme = chosenTheme() || (systemDark.matches ? "dark" : "light");
  document.documentElement.dataset.theme = theme;
  const b = document.getElementById("theme");
  if (b) b.setAttribute("aria-checked", String(theme === "dark"));
}
systemDark.addEventListener("change", applyTheme);
applyTheme();
document.addEventListener("DOMContentLoaded", () => {
  applyTheme();
  document.getElementById("theme").addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.cookie = `theme=${next}; path=/; max-age=31536000; samesite=strict`;
    applyTheme();
  });
});

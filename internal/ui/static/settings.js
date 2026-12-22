// Settings page, and the messages the agent sends to an open window.
"use strict";

const switches = document.querySelectorAll("[data-setting]");
loadSettings().catch(() => {}); // the agent answers this even when the service is stopped
function renderSettings(v) {
  switches.forEach((i) => (i.checked = v[i.dataset.setting]));
  $("stop-hint").textContent = v.stop_hint || "";
}
async function loadSettings() { renderSettings(await api("/api/settings")); }
pages.settings = loadSettings;
switches.forEach((i) => i.addEventListener("change", async () => {
  const err = $("settings-error");
  err.hidden = true;
  try {
    renderSettings(await api("/api/settings", { post: true, body: { [i.dataset.setting]: i.checked } }));
  } catch (e) {
    i.checked = !i.checked;
    err.textContent = e.message;
    err.hidden = false;
  }
}));

// The agent's messages. While this is open, the agent knows a window is open.
const events = new EventSource("/api/events");
events.addEventListener("goto", (e) => show(e.data));
events.addEventListener("settings", () => loadSettings().catch(() => {}));
events.addEventListener("quit", () => {
  events.close();
  $("quit").hidden = false; // seen only if the browser won't let us close it
  window.close();
});

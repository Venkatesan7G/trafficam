// trafficam window. Plain JavaScript, no libraries, no network access beyond
// this page's own server. All text from the network is inserted with
// textContent, never as HTML.
"use strict";

const STAGES = [
  ["Listening", 0, "Learning how your programs normally use the network. Only the always-alert rules (known-bad and your watch list) can alert."],
  ["Settling in", 4, "Habits are forming. New programs and new destinations for quiet programs can alert."],
  ["Watching", 11, "The model now judges new behaviour against each program's own habits."],
  ["Guarding", 30, "A full month of habits is known. This is trafficam at full strength."],
];

const $ = (id) => document.getElementById(id);
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

async function api(path, opts = {}) {
  const init = { credentials: "same-origin", headers: {} };
  if (opts.post) {
    init.method = "POST";
    init.headers["X-Trafficam"] = "1";
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body || {});
  }
  const r = await fetch(path, init);
  if (!r.ok) throw new Error((await r.text()).trim() || r.statusText);
  return r.json();
}

// ---- tabs
let current = "progress";
let lastAlerts = ""; // what the alert list was last drawn from
function show(tab) {
  current = tab;
  document.querySelectorAll(".tabs button").forEach((b) => {
    if (b.dataset.tab === tab) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  document.querySelectorAll(".tab").forEach((s) => (s.hidden = s.id !== "tab-" + tab));
  $("main").scrollTop = 0;
  lastAlerts = ""; // draw afresh, which also clears an old error
  refresh();
}
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));

$("review").addEventListener("click", () => show("alerts"));

// ---- overview
function renderStatus(st) {
  $("offline").hidden = $("nap").hidden = true;
  $("overview").hidden = false;
  $("live-dot").classList.add("on");
  $("live-text").textContent = "Watching";
  $("summary").textContent = st.unread
    ? `${st.unread.toLocaleString()} alert${st.unread === 1 ? "" : "s"} to review`
    : "Nothing needs your attention";
  $("summary-sub").textContent = st.unread
    ? "A program did something worth a look."
    : "trafficam will notify you when a program does something worth a look.";
  $("review").hidden = !st.unread;
  const r = st.ramp || {};
  $("stage").textContent = r.stage || "Listening";
  const meaning = STAGES.find((s) => s[0] === r.stage);
  $("stage-meaning").textContent = meaning ? meaning[2] : "";
  // One bar per stage, filled by how much of that stage has passed.
  $("ramp").replaceChildren(...STAGES.map(([name, from], i) => {
    const li = el("li", i === r.index ? "now" : "");
    if (i === r.index) li.setAttribute("aria-current", "step");
    const next = STAGES[i + 1];
    const part = i < r.index || !next ? Number(i <= r.index) : (r.day - from) / (next[1] - from);
    const bar = el("span", "bar");
    const fill = el("span");
    fill.style.width = 100 * Math.min(1, Math.max(0, part)) + "%";
    bar.append(fill);
    li.append(bar, name);
    return li;
  }));
  $("day").textContent = r.next_name
    ? `${r.next_name} starts in ${r.next_in} day${r.next_in === 1 ? "" : "s"}`
    : `Day ${r.day}`;
  $("s-flows").textContent = (st.flows || 0).toLocaleString();
  const u = $("unread");
  u.hidden = !st.unread;
  u.textContent = st.unread || "";
  document.title = st.unread ? `(${st.unread}) trafficam` : "trafficam";
  $("tamper").hidden = !st.tamper;
  $("tamper-text").textContent = st.tamper ? st.tamper.split("\n")[0].trim().replace(/[^.!?]$/, "$&.") : "";
  // Never say all is well next to a tamper warning.
  $("summary-box").hidden = Boolean(st.tamper) && !st.unread;
}

async function loadProgress() {
  const l = await api("/api/learning");
  $("s-programs").textContent = l.programs.toLocaleString();
  $("s-dests").textContent = l.destinations.toLocaleString();
  $("s-week").textContent = l.alerts_week.toLocaleString();
}

// ---- alerts
function when(t) {
  const d = new Date(t);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

// Alerts whose details are open, so a refresh does not close them.
const opened = new Set();

function renderAlert(a) {
  const card = el("article", "alert");
  const prog = a.program + (a.service ? ` (${a.service})` : "");
  const top = el("div", "top");
  const time = el("time", "", when(a.last_at && a.count > 1 ? a.last_at : a.at));
  top.append(el("div", "what", a.dir === "in" ? `${prog} accepted a connection from ${a.host || a.ip}` : `${prog} contacted ${a.host || a.ip}`), time);
  card.append(top);
  const reasons = a.reasons || [];
  reasons.forEach((r) => card.append(el("p", "why" + (/known-bad list/.test(r) ? " bad" : ""), r.replace(/^destination /, "Destination "))));

  const details = el("details");
  details.open = opened.has(a.id);
  details.addEventListener("toggle", () => (details.open ? opened.add(a.id) : opened.delete(a.id)));
  const dl = el("dl");
  const fact = (k, v) => v && dl.append(el("dt", "", k), el("dd", "", v));
  fact("Program", a.path);
  fact("Address", a.ip + (a.country ? ` (${a.country})` : ""));
  fact("Port", `${a.port} ${(a.proto || "").toUpperCase()}`);
  if (a.count > 1) fact("Seen", `${a.count.toLocaleString()} times since ${when(a.at)}`);
  details.append(el("summary", "", "Details"), dl);

  const foot = el("div", "foot");
  foot.append(details);
  const right = el("div", "actions");
  if (a.state === "new") {
    // Known-bad and watch-list alerts can't be silenced by the ignore list.
    if (!reasons.some((r) => /known-bad list|your watch list/.test(r))) {
      const mute = el("button", "", "Don't show again");
      mute.title = "Add this program and destination to the ignore list";
      mute.addEventListener("click", () => act(a.id, "mute", card));
      right.append(mute);
    }
    const ok = el("button", "primary", "OK");
    ok.title = "I know about this";
    ok.addEventListener("click", () => act(a.id, "ok", card));
    right.append(ok);
  } else {
    right.append(el("span", "state", a.state === "muted" ? "Won't show again" : "Marked OK"));
  }
  foot.append(right);
  card.append(foot);
  return card;
}

async function act(id, action, card) {
  card.querySelectorAll("button").forEach((b) => (b.disabled = true));
  try {
    await api(`/api/alerts/${id}/${action}`, { post: true });
  } catch (e) {
    card.querySelector(".error")?.remove();
    card.append(el("p", "error", e.message));
    card.querySelectorAll("button").forEach((b) => (b.disabled = false));
    return; // keep the message on screen
  }
  refresh();
}

async function loadAlerts() {
  const all = $("show-all").checked;
  const list = await api("/api/alerts" + (all ? "?show=all" : ""));
  // Redraw only on a change, so a refresh never steals focus from a button.
  const drawn = JSON.stringify(list);
  if (drawn !== lastAlerts) {
    lastAlerts = drawn;
    list.reverse(); // newest first
    $("alerts").replaceChildren(...list.map(renderAlert));
  }
  $("alerts").hidden = $("alerts-hint").hidden = list.length === 0;
  $("alerts-empty").hidden = list.length > 0;
}
$("show-all").addEventListener("change", () => loadAlerts().catch(offline));

// ---- lists
function ruleItem(r, removable) {
  const li = el("li");
  const t = el("span", "", r.pattern === "*" ? `Every destination of ${r.program}` : r.pattern + (r.program ? ` (only ${r.program})` : ""));
  if (r.note) t.append(el("span", "note", r.note));
  li.append(t);
  if (removable) {
    const b = el("button", "", "Remove");
    b.addEventListener("click", async () => {
      b.disabled = true;
      try { renderLists(await api("/api/lists/ignore/remove", { post: true, body: { pattern: r.pattern, program: r.program || "" } })); }
      catch (e) { li.append(el("span", "error", e.message)); b.disabled = false; }
    });
    li.append(b);
  }
  return li;
}
function renderLists(l) {
  const fill = (ul, rules, removable) => {
    ul.replaceChildren(...rules.map((r) => ruleItem(r, removable)));
    if (!rules.length) ul.append(el("li", "none", "Empty"));
  };
  fill($("watch"), l.watch, false);
  fill($("ignore"), l.ignore, true);
}
$("watch-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const err = $("watch-error");
  err.hidden = true;
  try {
    const program = $("w-program").value.trim();
    // An empty destination with a program means "everything this program does".
    const pattern = $("w-pattern").value.trim() || (program ? "*" : "");
    renderLists(await api("/api/lists/watch/add", { post: true, body: { pattern, program } }));
    $("w-pattern").value = "";
    $("w-program").value = "";
  } catch (e) {
    err.textContent = e.message;
    err.hidden = false;
  }
});

// ---- self-check
const CHECK_ICONS = {
  pass: ["OK", "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M8 12.5l2.7 2.7L16 9.5"],
  warn: ["Warning", "M12 4 2.8 20h18.4zM12 10v4.5M12 17.2v.1"],
  fail: ["Problem", "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M9 9l6 6M15 9l-6 6"],
};
function checkIcon(level) {
  const [name, d] = CHECK_ICONS[level] || CHECK_ICONS.warn;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", name);
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", d);
  svg.append(path);
  return svg;
}
async function loadCheck() {
  const rs = await api("/api/check");
  $("checks").replaceChildren(...rs.map((r) => {
    const li = el("li", r.level);
    li.append(checkIcon(r.level));
    const body = el("div");
    body.append(el("b", "", r.name), el("p", "", r.detail));
    if (r.fix) body.append(el("p", "fix", r.fix));
    li.append(body);
    return li;
  }));
}
$("recheck").addEventListener("click", () => loadCheck().catch(offline));

// Pages in files of their own register how to load themselves: pages.model = ...
const pages = {};

// ---- refresh loop
function offline() {
  $("offline").hidden = $("nap").hidden = false;
  $("live-dot").classList.remove("on");
  $("live-text").textContent = "Not connected";
  $("overview").hidden = true; // old numbers would look current
}
async function refresh() {
  try {
    const st = await api("/api/status");
    const model = current === "progress" ? await api("/api/model").catch(() => null) : null;
    renderStatus(st);
    if (current === "progress") {
      overviewModel(st, model);
      await loadProgress();
    }
    if (pages[current]) await pages[current]();
    if (current === "alerts") await loadAlerts();
    if (current === "lists") renderLists(await api("/api/lists"));
    if (current === "check") await loadCheck();
    if (pages[current]) await pages[current]();
  } catch (e) {
    if (current === "check") loadCheck().catch(() => {}); // the check explains what's wrong
    offline();
  }
}
document.addEventListener("DOMContentLoaded", () => { // once every page's file has run
  const hash = location.hash.slice(1);
  const known = [...document.querySelectorAll(".tabs button")].some((b) => b.dataset.tab === hash);
  show(known ? hash : "progress");
});
// Refresh every 10 s, but not while the user is reading an error or typing.
setInterval(() => {
  if (document.hidden || current === "lists" || document.querySelector(".alert .error")) return;
  refresh();
}, 10000);

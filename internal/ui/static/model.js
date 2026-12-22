// The Model page and the doodle on the Overview page. Both show the state the
// service reports (GET /api/model), never made-up progress.
"use strict";

// ---- doodle: one drawing, whose mood is set by data-mood (see model.css)
const MOODS = {
  listening: "A small round watcher with headphones, listening to passing traffic",
  learning: "A small round watcher reading a book",
  watching: "A small round watcher looking at passing traffic",
  alert: "A small round watcher, surprised, with an exclamation mark",
  asleep: "A small round watcher, asleep",
};
document.querySelectorAll(".doodle").forEach((d) => d.append($("doodle").content.cloneNode(true)));
function setMood(id, mood) {
  const d = $(id);
  if (d.dataset.mood === mood) return; // don't restart the animation
  d.dataset.mood = mood;
  d.setAttribute("aria-label", MOODS[mood]);
}
const moodOf = (m) => ({ training: "learning", trained: "watching" }[m.stage] || "listening");

// ---- texts
const count = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many || one + "s"}`;
const nightHour = (m) => new Date(2000, 0, 1, m.run_hour).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });

function describe(m) {
  switch (m.stage) {
    case "training":
      return ["Learning now", "Training on the records it collected. This takes a minute at most, and alerts keep working."];
    case "trained":
      return ["Trained and watching", "Compares every new connection with the habits below and alerts when one doesn't fit."];
    case "ready":
      return ["Ready to learn", `It has enough records. The first training runs after ${nightHour(m)}, or once this computer has been on for half an hour if it missed that.`];
  }
  return ["Listening", "Collecting examples of normal traffic. It has not been trained yet, so only the fixed rules can alert."];
}

function lastRunText(r) {
  if (r.too_few) return `${when(r.at)}: not enough records yet`;
  if (r.accepted) return `${when(r.at)}: new version in use, took ${Math.max(1, Math.round(r.seconds))} s`;
  return `${when(r.at)}: kept the version before. Reason: ${r.reason}`;
}

// A program is known by its path (or name), then "|" and its service, if any.
function programName(key) {
  const [path, service] = key.split("|");
  return path.split(/[\\/]/).pop() + (service ? ` (${service})` : "");
}

const openPrograms = new Set(); // rows whose details are open, kept over refreshes
let lastModel = "";

function programRow(p) {
  const li = el("li");
  const d = el("details");
  d.open = openPrograms.has(p.program);
  d.addEventListener("toggle", () => (d.open ? openPrograms.add(p.program) : openPrograms.delete(p.program)));
  const s = el("summary");
  s.append(el("b", "", programName(p.program)), el("span", "num", count(p.destinations, "destination")));
  const dl = el("dl", "facts");
  dl.append(el("dt", "", "Program"), el("dd", "", p.program.split("|")[0]));
  dl.append(el("dt", "", "Latest"), el("dd", "", (p.recent || []).join(", ") + (p.destinations > (p.recent || []).length ? ", …" : "")));
  dl.append(el("dt", "", "Habits"), el("dd", "", p.samples
    ? `Learned from ${count(p.samples, "record")} of its own`
    : "Too few records in training so far to have its own"));
  d.append(s, dl);
  li.append(d);
  return li;
}

function renderModel(m) {
  setMood("model-doodle", moodOf(m));
  const [title, text] = describe(m);
  $("model-title").textContent = title;
  $("model-text").textContent = text;
  const collecting = m.stage === "collecting";
  $("model-progress").hidden = !collecting;
  if (collecting) {
    const pct = Math.min(100, (100 * m.usable) / m.needed);
    $("model-fill").style.width = pct + "%";
    $("model-bar").setAttribute("aria-valuenow", String(Math.floor(pct)));
    $("model-count").textContent = `${m.usable.toLocaleString()} of ${m.needed.toLocaleString()} records needed.` +
      (m.rows > m.usable ? ` ${count(m.rows - m.usable, "record")} from the last 24 hours will count tomorrow.` : "");
  }
  const facts = [["Records collected, last 30 days", m.rows.toLocaleString()]];
  if (m.trained_at) {
    facts.push(["Last trained", when(m.trained_at)], ["Trained on", count(m.trained_on, "record")]);
  }
  if (m.last_run) facts.push(["Last attempt", lastRunText(m.last_run)]);
  facts.push(["Next training", m.stage === "training" ? "Running now" : `Nightly after ${nightHour(m)}, or later if this computer was off`]);
  facts.push(["Aims for", `About ${m.alerts_per_day} alerts a day`]);
  facts.push(["Size", `${m.parameters.toLocaleString()} adjustable numbers`]);
  $("model-facts").replaceChildren(...facts.map(([k, v]) => {
    const row = el("div", "row");
    row.append(el("span", "", k), el("span", "num", v));
    return row;
  }));
  const learned = m.learned || [];
  const drawn = JSON.stringify(learned);
  if (drawn !== lastModel) { // redraw only on a change, so focus stays put
    lastModel = drawn;
    $("model-learned").replaceChildren(...learned.map(programRow));
  }
  $("model-learned").hidden = !learned.length;
  $("model-none").hidden = learned.length > 0;
  $("model-total").textContent = learned.length
    ? `${count(m.programs, "program")} and the ${count(m.destinations, "place")} they contacted in the last 30 days.` +
      (m.programs > learned.length ? ` The ${learned.length} it knows best are listed.` : "")
    : "";
}

let polling = 0;
pages.model = async () => {
  const m = await api("/api/model");
  renderModel(m);
  // A training can be over in seconds, so this page looks more often than the
  // others. The service answers from memory.
  clearTimeout(polling);
  polling = setTimeout(() => current === "model" && !document.hidden && refresh(), 2000);
};

// The overview: called by app.js right after it is drawn. m is null when the
// service is too old to report its model.
const MOOD_TEXT = {
  listening: "Listening to learn what is normal on this computer.",
  learning: "Learning from what it has heard, right now.",
  watching: "Watching for anything out of character.",
};
function overviewModel(st, m) {
  setMood("home-doodle", st.unread || st.tamper ? "alert" : m ? moodOf(m) : "listening");
  if (!m) return;
  if (!st.unread) $("summary-sub").textContent = MOOD_TEXT[moodOf(m)];
  if (!m.trained_at && st.ramp && st.ramp.index >= 2) {
    $("stage-meaning").textContent = "The model has not been trained yet, so only the fixed rules can alert. The Model page shows what it is waiting for.";
  }
}
setMood("nap", "asleep");

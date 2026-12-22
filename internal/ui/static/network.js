// The Network page: who uses the network, and captured text. Everything here
// comes from the network, so it is only ever inserted with textContent.
"use strict";

(() => {
  const FEW = 5; // programs shown before "Show all"
  const POLL = 1500;
  const KINDS = {
    encrypted: "Encrypted",
    handshake: "Start of an encrypted connection",
    lookup: "Name lookup",
    text: "Readable",
    binary: "Not text",
  };

  function size(n) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1000 && i < units.length - 1) { n /= 1000; i++; }
    return `${i && n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
  }
  const traffic = (x) => (x.bin + x.bout ? `↓ ${size(x.bin)}  ↑ ${size(x.bout)}` : "");
  const label = (p) => p.name + (p.service ? ` (${p.service})` : "");
  const plural = (n, word) => `${n.toLocaleString()} ${word}${n === 1 ? "" : "s"}`;
  function ago(t) {
    const min = Math.floor((Date.now() - new Date(t)) / 60000);
    if (min < 3) return "just now";
    return min < 60 ? `${min} min ago` : `${Math.floor(min / 60)} h ago`;
  }

  // ---- programs
  const openProgs = new Set();
  let all = false;
  let programs = [];

  function renderProgram(p) {
    const d = el("details", "prog");
    d.open = openProgs.has(p.key);
    d.addEventListener("toggle", () => (d.open ? openProgs.add(p.key) : openProgs.delete(p.key)));
    const name = el("span", "name", label(p));
    name.append(el("small", "", `${plural(p.hosts_all, "destination")}, ${ago(p.last)}`));
    const summary = el("summary");
    summary.append(name, el("span", "traffic", traffic(p)));
    const inside = el("div", "inside");
    if (p.path) inside.append(el("div", "path", p.path));
    const hosts = el("ul", "hosts");
    p.hosts.forEach((h) => {
      const li = el("li");
      const addr = h.port ? `${h.host}, port ${h.port}` : h.host;
      li.append(el("span", "", h.dir === "in" ? `from ${h.host}` : addr), el("span", "traffic", traffic(h)));
      hosts.append(li);
    });
    if (p.hosts_all > p.hosts.length) hosts.append(el("li", "muted", `and ${(p.hosts_all - p.hosts.length).toLocaleString()} more`));
    inside.append(hosts);
    d.append(summary, inside);
    return d;
  }

  let drawn = "";
  function renderPrograms() {
    const shown = all ? programs : programs.slice(0, FEW);
    const now = JSON.stringify([shown, shown.map((p) => ago(p.last))]);
    if (now !== drawn) { // redraw only on a change, to keep focus and scrolling
      drawn = now;
      $("net-programs").replaceChildren(...shown.map(renderProgram));
    }
    $("net-programs").hidden = !programs.length;
    $("net-empty").hidden = programs.length > 0;
    $("net-more").hidden = programs.length <= FEW;
    $("net-more").textContent = all ? "Show fewer" : `Show all ${programs.length}`;

    const sel = $("text-program");
    const keys = programs.map((p) => p.key).join("\n");
    if (sel.dataset.keys !== keys && document.activeElement !== sel) {
      const chosen = sel.selectedOptions[0];
      const opts = [new Option("All programs", ""), ...programs.map((p) => new Option(label(p), p.key))];
      if (chosen && chosen.value && !programs.some((p) => p.key === chosen.value)) opts.push(new Option(chosen.text, chosen.value));
      const value = sel.value;
      sel.replaceChildren(...opts);
      sel.value = value;
      sel.dataset.keys = keys;
    }
  }
  $("net-more").addEventListener("click", () => { all = !all; renderPrograms(); });

  pages.network = async () => {
    programs = (await api("/api/network")).programs;
    renderPrograms();
  };

  // ---- captured text
  // off: not asked for. asking: waiting for an administrator. on: showing.
  let mode = "off";
  let paused = false;
  let timer = 0;
  let round = 0; // replies to an older request are ignored

  function setMode(m) {
    mode = m;
    round++;
    clearTimeout(timer);
    $("text-intro").hidden = m === "on";
    $("text-live").hidden = m !== "on";
    $("text-start").textContent = m === "asking" ? "Ask again" : "Show text";
    if (m !== "on") {
      paused = false;
      $("text-pause").textContent = "Pause";
      $("messages").replaceChildren();
    }
  }
  function textError(msg, justInfo) {
    $("text-error").classList.toggle("info", Boolean(justInfo));
    $("text-error").textContent = msg;
    $("text-error").hidden = !msg;
  }

  function renderMessage(m) {
    const node = el("article", "msg" + (m.kind === "text" || m.kind === "lookup" ? " readable" : ""));
    const top = el("div", "top");
    top.append(el("span"), el("span", "meta"));
    node.append(top, el("pre"));
    return node;
  }
  function fillMessage(node, m) {
    const who = m.program ? label({ name: m.program, service: m.service }) : "Unknown program";
    const where = m.port ? `${m.host}, port ${m.port}` : m.host;
    node.firstChild.firstChild.textContent = m.dir === "out" ? `${who} sent to ${where}` : `${who} received from ${where}`;
    node.firstChild.lastChild.textContent = `${KINDS[m.kind] || m.kind}, ${size(m.bytes)}, ${new Date(m.t).toLocaleTimeString()}`;
    const pre = node.lastChild;
    if (pre.textContent !== m.text) pre.textContent = m.text;
  }

  // Newest first. Nodes are reused, so selecting or scrolling a message is
  // not undone by the next update.
  const nodes = new Map();
  function renderMessages(list) {
    const box = $("messages");
    if (!box.firstChild) nodes.clear();
    const keep = new Set(list.map((m) => m.id));
    for (const [id, n] of nodes) if (!keep.has(id)) { n.remove(); nodes.delete(id); }
    let before = null;
    list.forEach((m) => { // oldest first: each goes above the one before it
      let n = nodes.get(m.id);
      if (!n) { n = renderMessage(m); nodes.set(m.id, n); }
      fillMessage(n, m);
      if (n.nextSibling !== before || !n.parentNode) box.insertBefore(n, before);
      before = n;
    });
    $("text-waiting").hidden = list.length > 0;
  }

  const visible = () => current === "network" && !document.hidden;

  async function poll() {
    clearTimeout(timer);
    if (mode === "off") return;
    const mine = round;
    if (visible()) {
      try {
        const r = await api("/api/text", { post: true, body: { program: $("text-program").value } });
        if (mine !== round) return;
        if (r.state === "on") {
          if (mode !== "on") { setMode("on"); textError(""); }
          const min = Math.max(1, Math.ceil((new Date(r.until) - Date.now()) / 60000));
          $("text-until").textContent = `Allowed for ${min} more min`;
          if (!paused) renderMessages(r.messages);
        } else if (r.state === "locked") {
          if (mode === "on") { setMode("off"); textError("The permission ran out. Press Show text to allow it again."); return; }
        } else {
          setMode("off");
          textError("This watcher can't show captured text.");
          return;
        }
      } catch (e) {
        if (mine !== round) return;
        setMode("off");
        textError("Captured text stopped working. The trafficam log says why.");
        return;
      }
    }
    timer = setTimeout(poll, POLL);
  }

  $("text-start").addEventListener("click", async () => {
    textError("");
    $("text-start").disabled = true;
    try {
      const r = await api("/api/text", { post: true, body: {} });
      if (r.state === "locked") {
        try {
          await api("/api/text/allow", { post: true });
          textError("Waiting for an administrator to say yes in the prompt that opened.", true);
        } catch (e) {
          textError(e.message, true); // says what to run instead; keep waiting for that
        }
      }
      setMode("asking");
      await poll();
    } catch (e) {
      setMode("off");
      textError(e.message);
    } finally {
      $("text-start").disabled = false;
    }
  });
  $("text-pause").addEventListener("click", () => {
    paused = !paused;
    $("text-pause").textContent = paused ? "Continue" : "Pause";
    if (!paused) poll();
  });
  $("text-stop").addEventListener("click", async () => {
    setMode("off");
    try { await api("/api/text/stop", { post: true }); } catch (e) { textError(e.message); }
  });
  $("text-program").addEventListener("change", () => { $("messages").replaceChildren(); round++; poll(); });
  document.addEventListener("visibilitychange", () => { if (visible()) poll(); });
  if (current === "network") refresh();
})();

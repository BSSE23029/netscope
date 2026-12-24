import "./style.css";

// Wails injects these globals into the webview. Typed loose on purpose.
declare global {
  interface Window {
    go: any;
    runtime: any;
  }
}
const App = () => window.go?.main?.App;
const rt = () => window.runtime;

// ---- schema (mirror of core.Exchange JSON tags) ----
type Field = { name: string; value: string };
type Block = { title: string; len: number; fields: Field[] };
type Packet = { blocks: Block[]; payloadOffset: number; payloadNote?: string };
type Layer = { name: string; kind: "cipher" | "json" | "raw"; text?: string; json?: any; note?: string };
type Finding = { analyzer: string; severity: string; title: string; detail: string };
type Exchange = {
  v: number; id: string; time: string;
  srcIP: string; srcPort: number; dstIP: string; dstPort: number;
  host?: string; method?: string; url?: string; proto?: string; status?: string;
  reqSize?: number; respSize?: number; durationNs?: number;
  reqHeaders?: Record<string, string[]>; respHeaders?: Record<string, string[]>;
  reqPacket?: Packet; respPacket?: Packet;
  reqLayers?: Layer[]; respLayers?: Layer[]; findings?: Finding[];
  meta?: Record<string, string>;
};

const LLAMA = `<svg viewBox="0 0 64 64" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <ellipse cx="36" cy="42" rx="16" ry="11"/>
  <line x1="25" y1="52" x2="24" y2="59"/><line x1="32" y1="53" x2="32" y2="60"/>
  <line x1="40" y1="53" x2="41" y2="60"/><line x1="47" y1="51" x2="48" y2="58"/>
  <path d="M24 34 C 20 28 18 24 19 19"/><path d="M30 33 C 28 27 27 23 25 19"/>
  <ellipse cx="21" cy="15" rx="6.5" ry="5.5"/>
  <line x1="16" y1="11" x2="14" y2="6"/><line x1="24" y1="10" x2="24" y2="5"/>
  <circle cx="19" cy="15" r="1.2" fill="currentColor" stroke="none"/>
  <path d="M15 17 q-3 1 -3 3"/><path d="M50 36 q4 -1 4 4"/>
</svg>`;

// ---- state ----
const MAX = 6000;
let all: Exchange[] = [];
let selected: string | null = null;
let filter = "";
let activeTab: "req" | "resp" | "detail" = "req";

// ---- shell ----
const app = document.getElementById("app")!;
app.innerHTML = `
  <header class="topbar">
    <div class="brand">${LLAMA}<span class="name">netscope</span><span class="badge" id="schema">v?</span></div>
    <div class="controls">
      <input id="iface" class="pill" placeholder="iface (lo0/en0)" />
      <button id="start" class="pill primary">Start</button>
      <button id="stop" class="pill" disabled>Stop</button>
      <button id="open" class="pill ghost">Open .pcap</button>
      <button id="settings" class="pill ghost">⚙ Settings</button>
      <span class="spacer"></span>
      <input id="search" class="pill search" placeholder="filter path / method / status" />
      <span id="status" class="status-dot"><i></i><span id="statusText">idle</span></span>
    </div>
  </header>
  <div class="split">
    <section class="list">
      <div class="list-head"><span>Method</span><span>Path</span><span>Status</span><span class="num">Size</span><span class="num">Time</span></div>
      <div class="rows" id="rows"><div class="empty" id="empty">No traffic yet — Start a capture or Open a .pcap.</div></div>
    </section>
    <div class="splitter" id="splitter"></div>
    <section class="detail" id="detail">
      <div class="tab-body"><div class="empty">Select a request to inspect its layers.</div></div>
    </section>
  </div>
  <div class="modal" id="modal" hidden>
    <div class="card">
      <div class="card-title">Settings</div>
      <p class="hint">Stored in <code>~/.netscope/config.json</code> — no .env or rebuild needed.</p>
      <label>Interface<input id="s-iface" class="pill" placeholder="lo0 / en0" /></label>
      <label>Server port<input id="s-port" class="pill" placeholder="3030" /></label>
      <label>SECRET_KEY<input id="s-secret" class="pill" placeholder="backend SECRET_KEY" /></label>
      <label>Platform keys (JSON: "Name|Version" → key)
        <textarea id="s-pkeys" class="area" spellcheck="false" placeholder='{"Web_App|1.0.0":"demo-key"}'></textarea></label>
      <label class="row-check"><input type="checkbox" id="s-analyzers" /> Run security analyzers</label>
      <div class="card-actions">
        <button id="s-cancel" class="pill ghost">Cancel</button>
        <button id="s-save" class="pill primary">Save</button>
      </div>
      <div id="s-err" class="hint err"></div>
    </div>
  </div>`;

const $ = (id: string) => document.getElementById(id)!;
const rowsEl = $("rows"), detailEl = $("detail"), statusText = $("statusText"), statusDot = $("status");
const ifaceEl = $("iface") as HTMLInputElement, searchEl = $("search") as HTMLInputElement;

// ---- helpers ----
const esc = (s: any) =>
  String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]!));
function humanSize(n?: number) {
  if (!n || n <= 0) return "0b";
  if (n < 1024) return n + "b";
  if (n < 1048576) return (n / 1024).toFixed(1) + "kb";
  return (n / 1048576).toFixed(1) + "mb";
}
function humanDur(ns?: number) {
  if (!ns || ns <= 0) return "-";
  if (ns < 1e3) return ns + "ns";
  if (ns < 1e6) return Math.round(ns / 1e3) + "µs";
  if (ns < 1e9) return Math.round(ns / 1e6) + "ms";
  return (ns / 1e9).toFixed(1) + "s";
}
function statusNum(s?: string) { return parseInt((s || "").trim(), 10) || 0; }
function statusClass(s?: string) {
  const n = statusNum(s);
  if (n >= 400) return "strong";
  if (n >= 300) return "soft";
  return "";
}
function matches(ex: Exchange) {
  if (!filter) return true;
  const f = filter.toLowerCase();
  return (ex.url || "").toLowerCase().includes(f) ||
    (ex.method || "").toLowerCase().includes(f) ||
    (ex.status || "").toLowerCase().includes(f) ||
    (ex.host || "").toLowerCase().includes(f);
}

// ---- flow list ----
function rowHTML(ex: Exchange) {
  const method = ex.method || (ex.proto ? ex.proto.split("/")[0] : "?");
  const path = ex.url || "(unpaired response)";
  return `<div class="row" data-id="${esc(ex.id)}">
    <span><span class="tag soft">${esc(method)}</span></span>
    <span class="path" title="${esc((ex.host || "") + path)}">${esc(path)}</span>
    <span><span class="tag ${statusClass(ex.status)}">${esc(statusNum(ex.status) || ex.status || "-")}</span></span>
    <span class="num">${humanSize(ex.respSize)}</span>
    <span class="num">${humanDur(ex.durationNs)}</span>
  </div>`;
}
function addRow(ex: Exchange) {
  all.push(ex);
  if (all.length > MAX) all.splice(0, all.length - MAX);
  const emptyEl = document.getElementById("empty");
  if (emptyEl) emptyEl.remove();
  if (!matches(ex)) return;
  const nearBottom = rowsEl.scrollHeight - rowsEl.scrollTop - rowsEl.clientHeight < 60;
  rowsEl.insertAdjacentHTML("beforeend", rowHTML(ex));
  if (nearBottom) rowsEl.scrollTop = rowsEl.scrollHeight;
}
function rerenderList() {
  const shown = all.filter(matches);
  rowsEl.innerHTML = shown.length
    ? shown.map(rowHTML).join("")
    : `<div class="empty">No matches.</div>`;
  markSelected();
}
function markSelected() {
  rowsEl.querySelectorAll(".row").forEach((r) =>
    r.classList.toggle("sel", (r as HTMLElement).dataset.id === selected));
}

rowsEl.addEventListener("click", (e) => {
  const row = (e.target as HTMLElement).closest(".row") as HTMLElement | null;
  if (!row) return;
  selected = row.dataset.id!;
  markSelected();
  renderDetail();
});

// ---- detail ----
function layerHTML(l: Layer) {
  const head = `<div class="lname">${esc(l.name)}${l.note ? `<span class="lnote">${esc(l.note)}</span>` : ""}</div>`;
  let body = "";
  if (l.kind === "json") body = `<pre>${esc(JSON.stringify(l.json, null, 2))}</pre>`;
  else if (l.kind === "cipher") body = `<code class="hex">${esc(l.text || "")}</code>`;
  else body = `<pre>${esc(l.text || "")}</pre>`;
  return `<div class="layer">${head}${body}</div>`;
}
function headersHTML(h?: Record<string, string[]>) {
  const keys = h ? Object.keys(h) : [];
  if (!keys.length) return `<div class="empty">none</div>`;
  return `<div class="kv">${keys.map((k) => `<span class="k">${esc(k)}</span><span class="v">${esc((h![k] || []).join(", "))}</span>`).join("")}</div>`;
}
function packetHTML(p?: Packet) {
  if (!p || !p.blocks?.length) return `<div class="empty">no packet captured</div>`;
  return p.blocks.map((b) =>
    `<div class="section-title">${esc(b.title)}</div><div class="kv">${(b.fields || []).map((f) => `<span class="k">${esc(f.name)}</span><span class="v">${esc(f.value)}</span>`).join("")}</div>`
  ).join("") + (p.payloadNote ? `<div class="section-title">Payload</div><div>${esc(p.payloadNote)}</div>` : "");
}
function renderDetail() {
  const ex = all.find((e) => e.id === selected);
  if (!ex) { detailEl.innerHTML = `<div class="tab-body"><div class="empty">Select a request.</div></div>`; return; }
  const sum = `<div class="sumline">
      <span class="tag soft">${esc(ex.method || "-")}</span>
      <span class="tag ${statusClass(ex.status)}">${esc(ex.status || "-")}</span>
      <span>${humanSize(ex.respSize)}</span><span>${humanDur(ex.durationNs)}</span>
    </div><div class="sub">${esc((ex.host || "") + (ex.url || ""))}</div>`;

  let body = "";
  if (activeTab === "req") {
    body = `<div class="section-title">Request</div>
      <div class="kv"><span class="k">line</span><span class="v">${esc(ex.method || "")} ${esc(ex.url || "")} ${esc(ex.proto || "")}</span></div>
      <div class="section-title">Headers</div>${headersHTML(ex.reqHeaders)}
      <div class="section-title">Layers</div>${(ex.reqLayers || []).map(layerHTML).join("") || `<div class="empty">no encrypted layers</div>`}`;
  } else if (activeTab === "resp") {
    body = `<div class="section-title">Status</div><div>${esc(ex.status || "-")}</div>
      <div class="section-title">Headers</div>${headersHTML(ex.respHeaders)}
      <div class="section-title">Layers</div>${(ex.respLayers || []).map(layerHTML).join("") || `<div class="empty">no encrypted layers</div>`}`;
  } else {
    const findings = (ex.findings || []).map((f) =>
      `<div class="finding"><span class="sev ${f.severity === "high" ? "high" : ""}">${esc(f.severity)}</span>
        <div><div class="ftitle">${esc(f.title)} <span class="lnote">[${esc(f.analyzer)}]</span></div><div class="fdetail">${esc(f.detail)}</div></div></div>`).join("");
    const meta = ex.meta ? `<div class="kv">${Object.keys(ex.meta).map((k) => `<span class="k">${esc(k)}</span><span class="v">${esc(ex.meta![k])}</span>`).join("")}</div>` : "";
    body = `<div class="section-title">Connection</div>
      <div class="kv">
        <span class="k">source</span><span class="v">${esc(ex.srcIP)}:${ex.srcPort}</span>
        <span class="k">destination</span><span class="v">${esc(ex.dstIP)}:${ex.dstPort}</span>
        <span class="k">proto</span><span class="v">${esc(ex.proto || "")}</span>
        <span class="k">id</span><span class="v">${esc(ex.id)}</span>
      </div>
      <div class="section-title">Findings</div>${findings || `<div class="empty">none</div>`}
      ${meta ? `<div class="section-title">Decrypt meta</div>${meta}` : ""}
      <div class="section-title">Request packet</div>${packetHTML(ex.reqPacket)}
      <div class="section-title">Response packet</div>${packetHTML(ex.respPacket)}`;
  }

  detailEl.innerHTML = `
    <div class="detail-head">${sum}
      <div class="tabs">
        <button class="tab ${activeTab === "req" ? "active" : ""}" data-tab="req">Request</button>
        <button class="tab ${activeTab === "resp" ? "active" : ""}" data-tab="resp">Response</button>
        <button class="tab ${activeTab === "detail" ? "active" : ""}" data-tab="detail">Details</button>
      </div>
    </div>
    <div class="tab-body">${body}</div>`;
  detailEl.querySelectorAll(".tab").forEach((t) =>
    t.addEventListener("click", () => { activeTab = (t as HTMLElement).dataset.tab as any; renderDetail(); }));
}

// ---- capture controls ----
function setRunning(on: boolean, label: string) {
  ($("start") as HTMLButtonElement).disabled = on;
  ($("stop") as HTMLButtonElement).disabled = !on;
  statusText.textContent = label;
  statusDot.classList.toggle("live", on);
}
$("start").addEventListener("click", async () => {
  const err = await App()?.StartLive(ifaceEl.value.trim());
  if (err) statusText.textContent = err;
});
$("stop").addEventListener("click", () => App()?.Stop());
$("open").addEventListener("click", async () => {
  const err = await App()?.PickPcap();
  if (err) statusText.textContent = err;
});
searchEl.addEventListener("input", () => { filter = searchEl.value.trim(); rerenderList(); });

// ---- settings modal ----
let cur: any = {};
function openSettings() {
  ($("s-iface") as HTMLInputElement).value = cur.iface || "";
  ($("s-port") as HTMLInputElement).value = cur.serverPort || 3030;
  ($("s-secret") as HTMLInputElement).value = cur.secretKey || "";
  ($("s-pkeys") as HTMLTextAreaElement).value = JSON.stringify(cur.platformKeys || {}, null, 2);
  ($("s-analyzers") as HTMLInputElement).checked = cur.analyzers !== false;
  $("s-err").textContent = "";
  ($("modal") as HTMLElement).hidden = false;
}
function closeSettings() { ($("modal") as HTMLElement).hidden = true; }
$("settings").addEventListener("click", openSettings);
$("s-cancel").addEventListener("click", closeSettings);
$("modal").addEventListener("click", (e) => { if (e.target === $("modal")) closeSettings(); });
$("s-save").addEventListener("click", async () => {
  let pkeys: Record<string, string> = {};
  const raw = ($("s-pkeys") as HTMLTextAreaElement).value.trim();
  if (raw) {
    try { pkeys = JSON.parse(raw); } catch { $("s-err").textContent = "Platform keys must be valid JSON."; return; }
  }
  const input = {
    iface: ($("s-iface") as HTMLInputElement).value.trim(),
    serverPort: parseInt(($("s-port") as HTMLInputElement).value, 10) || 3030,
    secretKey: ($("s-secret") as HTMLInputElement).value.trim(),
    platformKeys: pkeys,
    analyzers: ($("s-analyzers") as HTMLInputElement).checked,
  };
  const err = await App()?.SaveConfig(input);
  if (err) { $("s-err").textContent = err; return; }
  closeSettings();
  refreshSettings();
});
function refreshSettings() {
  App()?.GetSettings().then((s: any) => {
    cur = s;
    ifaceEl.value = s.iface || "";
    $("schema").textContent = "v" + s.schemaVersion;
    const where = s.userCfgSet ? "settings" : (s.envPath || "");
    if (s.hasKeys) statusText.textContent = "idle · keys loaded" + (where ? " (" + (s.userCfgSet ? "saved settings" : where) + ")" : "");
    else statusText.textContent = "no keys — open ⚙ Settings to add SECRET_KEY + platform keys";
  });
}

// ---- splitter (fluid resize) ----
(() => {
  const sp = $("splitter"), list = document.querySelector(".list") as HTMLElement, det = detailEl;
  let dragging = false;
  sp.addEventListener("mousedown", () => { dragging = true; document.body.style.cursor = "col-resize"; });
  window.addEventListener("mouseup", () => { dragging = false; document.body.style.cursor = ""; });
  window.addEventListener("mousemove", (e) => {
    if (!dragging) return;
    const split = document.querySelector(".split") as HTMLElement;
    const rect = split.getBoundingClientRect();
    const ratio = Math.min(0.8, Math.max(0.2, (e.clientX - rect.left) / rect.width));
    list.style.flex = `${ratio} 1 0`;
    det.style.flex = `${1 - ratio} 1 0`;
  });
})();

// ---- wire Wails events + init ----
function wire() {
  if (!rt()) { setTimeout(wire, 60); return; } // runtime injects slightly after load
  rt().EventsOn("exchange", (ex: Exchange) => addRow(ex));
  rt().EventsOn("capture-started", (s: string) => setRunning(true, "capturing " + s));
  rt().EventsOn("capture-stopped", () => setRunning(false, "stopped"));
  rt().EventsOn("capture-error", (m: string) => { setRunning(false, "error: " + m); });

  App()?.GetSettings().then((s: any) => setRunning(!!s.running, s.running ? "capturing" : "idle"));
  refreshSettings();
  App()?.LoadHistory("", 500).then((hist: Exchange[]) => {
    (hist || []).forEach(addRow);
  });
}
wire();

(function(){const t=document.createElement("link").relList;if(t&&t.supports&&t.supports("modulepreload"))return;for(const i of document.querySelectorAll('link[rel="modulepreload"]'))r(i);new MutationObserver(i=>{for(const l of i)if(l.type==="childList")for(const d of l.addedNodes)d.tagName==="LINK"&&d.rel==="modulepreload"&&r(d)}).observe(document,{childList:!0,subtree:!0});function s(i){const l={};return i.integrity&&(l.integrity=i.integrity),i.referrerPolicy&&(l.referrerPolicy=i.referrerPolicy),i.crossOrigin==="use-credentials"?l.credentials="include":i.crossOrigin==="anonymous"?l.credentials="omit":l.credentials="same-origin",l}function r(i){if(i.ep)return;i.ep=!0;const l=s(i);fetch(i.href,l)}})();const o=()=>{var e,t;return(t=(e=window.go)==null?void 0:e.main)==null?void 0:t.App},f=()=>window.runtime,I=`<svg viewBox="0 0 64 64" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <ellipse cx="36" cy="42" rx="16" ry="11"/>
  <line x1="25" y1="52" x2="24" y2="59"/><line x1="32" y1="53" x2="32" y2="60"/>
  <line x1="40" y1="53" x2="41" y2="60"/><line x1="47" y1="51" x2="48" y2="58"/>
  <path d="M24 34 C 20 28 18 24 19 19"/><path d="M30 33 C 28 27 27 23 25 19"/>
  <ellipse cx="21" cy="15" rx="6.5" ry="5.5"/>
  <line x1="16" y1="11" x2="14" y2="6"/><line x1="24" y1="10" x2="24" y2="5"/>
  <circle cx="19" cy="15" r="1.2" fill="currentColor" stroke="none"/>
  <path d="M15 17 q-3 1 -3 3"/><path d="M50 36 q4 -1 4 4"/>
</svg>`,L=6e3;let v=[],b=null,g="",p="req";const K=document.getElementById("app");K.innerHTML=`
  <header class="topbar">
    <div class="brand">${I}<span class="name">netscope</span><span class="badge" id="schema">v?</span></div>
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
  </div>`;const n=e=>document.getElementById(e),c=n("rows"),h=n("detail"),y=n("statusText"),B=n("status"),M=n("iface"),S=n("search"),a=e=>String(e??"").replace(/[&<>"]/g,t=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"})[t]);function q(e){return!e||e<=0?"0b":e<1024?e+"b":e<1048576?(e/1024).toFixed(1)+"kb":(e/1048576).toFixed(1)+"mb"}function T(e){return!e||e<=0?"-":e<1e3?e+"ns":e<1e6?Math.round(e/1e3)+"µs":e<1e9?Math.round(e/1e6)+"ms":(e/1e9).toFixed(1)+"s"}function O(e){return parseInt((e||"").trim(),10)||0}function P(e){const t=O(e);return t>=400?"strong":t>=300?"soft":""}function H(e){if(!g)return!0;const t=g.toLowerCase();return(e.url||"").toLowerCase().includes(t)||(e.method||"").toLowerCase().includes(t)||(e.status||"").toLowerCase().includes(t)||(e.host||"").toLowerCase().includes(t)}function j(e){const t=e.method||(e.proto?e.proto.split("/")[0]:"?"),s=e.url||"(unpaired response)";return`<div class="row" data-id="${a(e.id)}">
    <span><span class="tag soft">${a(t)}</span></span>
    <span class="path" title="${a((e.host||"")+s)}">${a(s)}</span>
    <span><span class="tag ${P(e.status)}">${a(O(e.status)||e.status||"-")}</span></span>
    <span class="num">${q(e.respSize)}</span>
    <span class="num">${T(e.durationNs)}</span>
  </div>`}function E(e){v.push(e),v.length>L&&v.splice(0,v.length-L);const t=document.getElementById("empty");if(t&&t.remove(),!H(e))return;const s=c.scrollHeight-c.scrollTop-c.clientHeight<60;c.insertAdjacentHTML("beforeend",j(e)),s&&(c.scrollTop=c.scrollHeight)}function D(){const e=v.filter(H);c.innerHTML=e.length?e.map(j).join(""):'<div class="empty">No matches.</div>',N()}function N(){c.querySelectorAll(".row").forEach(e=>e.classList.toggle("sel",e.dataset.id===b))}c.addEventListener("click",e=>{const t=e.target.closest(".row");t&&(b=t.dataset.id,N(),z())});function w(e){const t=`<div class="lname">${a(e.name)}${e.note?`<span class="lnote">${a(e.note)}</span>`:""}</div>`;let s="";return e.kind==="json"?s=`<pre>${a(JSON.stringify(e.json,null,2))}</pre>`:e.kind==="cipher"?s=`<code class="hex">${a(e.text||"")}</code>`:s=`<pre>${a(e.text||"")}</pre>`,`<div class="layer">${t}${s}</div>`}function x(e){const t=e?Object.keys(e):[];return t.length?`<div class="kv">${t.map(s=>`<span class="k">${a(s)}</span><span class="v">${a((e[s]||[]).join(", "))}</span>`).join("")}</div>`:'<div class="empty">none</div>'}function C(e){var t;return!e||!((t=e.blocks)!=null&&t.length)?'<div class="empty">no packet captured</div>':e.blocks.map(s=>`<div class="section-title">${a(s.title)}</div><div class="kv">${(s.fields||[]).map(r=>`<span class="k">${a(r.name)}</span><span class="v">${a(r.value)}</span>`).join("")}</div>`).join("")+(e.payloadNote?`<div class="section-title">Payload</div><div>${a(e.payloadNote)}</div>`:"")}function z(){const e=v.find(r=>r.id===b);if(!e){h.innerHTML='<div class="tab-body"><div class="empty">Select a request.</div></div>';return}const t=`<div class="sumline">
      <span class="tag soft">${a(e.method||"-")}</span>
      <span class="tag ${P(e.status)}">${a(e.status||"-")}</span>
      <span>${q(e.respSize)}</span><span>${T(e.durationNs)}</span>
    </div><div class="sub">${a((e.host||"")+(e.url||""))}</div>`;let s="";if(p==="req")s=`<div class="section-title">Request</div>
      <div class="kv"><span class="k">line</span><span class="v">${a(e.method||"")} ${a(e.url||"")} ${a(e.proto||"")}</span></div>
      <div class="section-title">Headers</div>${x(e.reqHeaders)}
      <div class="section-title">Layers</div>${(e.reqLayers||[]).map(w).join("")||'<div class="empty">no encrypted layers</div>'}`;else if(p==="resp")s=`<div class="section-title">Status</div><div>${a(e.status||"-")}</div>
      <div class="section-title">Headers</div>${x(e.respHeaders)}
      <div class="section-title">Layers</div>${(e.respLayers||[]).map(w).join("")||'<div class="empty">no encrypted layers</div>'}`;else{const r=(e.findings||[]).map(l=>`<div class="finding"><span class="sev ${l.severity==="high"?"high":""}">${a(l.severity)}</span>
        <div><div class="ftitle">${a(l.title)} <span class="lnote">[${a(l.analyzer)}]</span></div><div class="fdetail">${a(l.detail)}</div></div></div>`).join(""),i=e.meta?`<div class="kv">${Object.keys(e.meta).map(l=>`<span class="k">${a(l)}</span><span class="v">${a(e.meta[l])}</span>`).join("")}</div>`:"";s=`<div class="section-title">Connection</div>
      <div class="kv">
        <span class="k">source</span><span class="v">${a(e.srcIP)}:${e.srcPort}</span>
        <span class="k">destination</span><span class="v">${a(e.dstIP)}:${e.dstPort}</span>
        <span class="k">proto</span><span class="v">${a(e.proto||"")}</span>
        <span class="k">id</span><span class="v">${a(e.id)}</span>
      </div>
      <div class="section-title">Findings</div>${r||'<div class="empty">none</div>'}
      ${i?`<div class="section-title">Decrypt meta</div>${i}`:""}
      <div class="section-title">Request packet</div>${C(e.reqPacket)}
      <div class="section-title">Response packet</div>${C(e.respPacket)}`}h.innerHTML=`
    <div class="detail-head">${t}
      <div class="tabs">
        <button class="tab ${p==="req"?"active":""}" data-tab="req">Request</button>
        <button class="tab ${p==="resp"?"active":""}" data-tab="resp">Response</button>
        <button class="tab ${p==="detail"?"active":""}" data-tab="detail">Details</button>
      </div>
    </div>
    <div class="tab-body">${s}</div>`,h.querySelectorAll(".tab").forEach(r=>r.addEventListener("click",()=>{p=r.dataset.tab,z()}))}function m(e,t){n("start").disabled=e,n("stop").disabled=!e,y.textContent=t,B.classList.toggle("live",e)}n("start").addEventListener("click",async()=>{var t;const e=await((t=o())==null?void 0:t.StartLive(M.value.trim()));e&&(y.textContent=e)});n("stop").addEventListener("click",()=>{var e;return(e=o())==null?void 0:e.Stop()});n("open").addEventListener("click",async()=>{var t;const e=await((t=o())==null?void 0:t.PickPcap());e&&(y.textContent=e)});S.addEventListener("input",()=>{g=S.value.trim(),D()});let u={};function F(){n("s-iface").value=u.iface||"",n("s-port").value=u.serverPort||3030,n("s-secret").value=u.secretKey||"",n("s-pkeys").value=JSON.stringify(u.platformKeys||{},null,2),n("s-analyzers").checked=u.analyzers!==!1,n("s-err").textContent="",n("modal").hidden=!1}function $(){n("modal").hidden=!0}n("settings").addEventListener("click",F);n("s-cancel").addEventListener("click",$);n("modal").addEventListener("click",e=>{e.target===n("modal")&&$()});n("s-save").addEventListener("click",async()=>{var i;let e={};const t=n("s-pkeys").value.trim();if(t)try{e=JSON.parse(t)}catch{n("s-err").textContent="Platform keys must be valid JSON.";return}const s={iface:n("s-iface").value.trim(),serverPort:parseInt(n("s-port").value,10)||3030,secretKey:n("s-secret").value.trim(),platformKeys:e,analyzers:n("s-analyzers").checked},r=await((i=o())==null?void 0:i.SaveConfig(s));if(r){n("s-err").textContent=r;return}$(),R()});function R(){var e;(e=o())==null||e.GetSettings().then(t=>{u=t,M.value=t.iface||"",n("schema").textContent="v"+t.schemaVersion;const s=t.userCfgSet?"settings":t.envPath||"";t.hasKeys?y.textContent="idle · keys loaded"+(s?" ("+(t.userCfgSet?"saved settings":s)+")":""):y.textContent="no keys — open ⚙ Settings to add SECRET_KEY + platform keys"})}(()=>{const e=n("splitter"),t=document.querySelector(".list"),s=h;let r=!1;e.addEventListener("mousedown",()=>{r=!0,document.body.style.cursor="col-resize"}),window.addEventListener("mouseup",()=>{r=!1,document.body.style.cursor=""}),window.addEventListener("mousemove",i=>{if(!r)return;const d=document.querySelector(".split").getBoundingClientRect(),k=Math.min(.8,Math.max(.2,(i.clientX-d.left)/d.width));t.style.flex=`${k} 1 0`,s.style.flex=`${1-k} 1 0`})})();function A(){var e,t;if(!f()){setTimeout(A,60);return}f().EventsOn("exchange",s=>E(s)),f().EventsOn("capture-started",s=>m(!0,"capturing "+s)),f().EventsOn("capture-stopped",()=>m(!1,"stopped")),f().EventsOn("capture-error",s=>{m(!1,"error: "+s)}),(e=o())==null||e.GetSettings().then(s=>m(!!s.running,s.running?"capturing":"idle")),R(),(t=o())==null||t.LoadHistory("",500).then(s=>{(s||[]).forEach(E)})}A();

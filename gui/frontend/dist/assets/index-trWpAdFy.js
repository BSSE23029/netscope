(function(){const e=document.createElement("link").relList;if(e&&e.supports&&e.supports("modulepreload"))return;for(const i of document.querySelectorAll('link[rel="modulepreload"]'))o(i);new MutationObserver(i=>{for(const n of i)if(n.type==="childList")for(const l of n.addedNodes)l.tagName==="LINK"&&l.rel==="modulepreload"&&o(l)}).observe(document,{childList:!0,subtree:!0});function s(i){const n={};return i.integrity&&(n.integrity=i.integrity),i.referrerPolicy&&(n.referrerPolicy=i.referrerPolicy),i.crossOrigin==="use-credentials"?n.credentials="include":i.crossOrigin==="anonymous"?n.credentials="omit":n.credentials="same-origin",n}function o(i){if(i.ep)return;i.ep=!0;const n=s(i);fetch(i.href,n)}})();const f=()=>{var t,e;return(e=(t=window.go)==null?void 0:t.main)==null?void 0:e.App},v=()=>window.runtime,A=`<svg viewBox="0 0 64 64" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <ellipse cx="36" cy="42" rx="16" ry="11"/>
  <line x1="25" y1="52" x2="24" y2="59"/><line x1="32" y1="53" x2="32" y2="60"/>
  <line x1="40" y1="53" x2="41" y2="60"/><line x1="47" y1="51" x2="48" y2="58"/>
  <path d="M24 34 C 20 28 18 24 19 19"/><path d="M30 33 C 28 27 27 23 25 19"/>
  <ellipse cx="21" cy="15" rx="6.5" ry="5.5"/>
  <line x1="16" y1="11" x2="14" y2="6"/><line x1="24" y1="10" x2="24" y2="5"/>
  <circle cx="19" cy="15" r="1.2" fill="currentColor" stroke="none"/>
  <path d="M15 17 q-3 1 -3 3"/><path d="M50 36 q4 -1 4 4"/>
</svg>`,b=6e3;let p=[],$=null,h="",d="req";const R=document.getElementById("app");R.innerHTML=`
  <header class="topbar">
    <div class="brand">${A}<span class="name">netscope</span><span class="badge" id="schema">v?</span></div>
    <div class="controls">
      <input id="iface" class="pill" placeholder="iface (lo0/en0)" />
      <button id="start" class="pill primary">Start</button>
      <button id="stop" class="pill" disabled>Stop</button>
      <button id="open" class="pill ghost">Open .pcap</button>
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
  </div>`;const r=t=>document.getElementById(t),c=r("rows"),y=r("detail"),u=r("statusText"),I=r("status"),S=r("iface"),L=r("search"),a=t=>String(t??"").replace(/[&<>"]/g,e=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"})[e]);function M(t){return!t||t<=0?"0b":t<1024?t+"b":t<1048576?(t/1024).toFixed(1)+"kb":(t/1048576).toFixed(1)+"mb"}function q(t){return!t||t<=0?"-":t<1e3?t+"ns":t<1e6?Math.round(t/1e3)+"µs":t<1e9?Math.round(t/1e6)+"ms":(t/1e9).toFixed(1)+"s"}function C(t){return parseInt((t||"").trim(),10)||0}function H(t){const e=C(t);return e>=400?"strong":e>=300?"soft":""}function T(t){if(!h)return!0;const e=h.toLowerCase();return(t.url||"").toLowerCase().includes(e)||(t.method||"").toLowerCase().includes(e)||(t.status||"").toLowerCase().includes(e)||(t.host||"").toLowerCase().includes(e)}function P(t){const e=t.method||(t.proto?t.proto.split("/")[0]:"?"),s=t.url||"(unpaired response)";return`<div class="row" data-id="${a(t.id)}">
    <span><span class="tag soft">${a(e)}</span></span>
    <span class="path" title="${a((t.host||"")+s)}">${a(s)}</span>
    <span><span class="tag ${H(t.status)}">${a(C(t.status)||t.status||"-")}</span></span>
    <span class="num">${M(t.respSize)}</span>
    <span class="num">${q(t.durationNs)}</span>
  </div>`}function k(t){p.push(t),p.length>b&&p.splice(0,p.length-b);const e=document.getElementById("empty");if(e&&e.remove(),!T(t))return;const s=c.scrollHeight-c.scrollTop-c.clientHeight<60;c.insertAdjacentHTML("beforeend",P(t)),s&&(c.scrollTop=c.scrollHeight)}function z(){const t=p.filter(T);c.innerHTML=t.length?t.map(P).join(""):'<div class="empty">No matches.</div>',j()}function j(){c.querySelectorAll(".row").forEach(t=>t.classList.toggle("sel",t.dataset.id===$))}c.addEventListener("click",t=>{const e=t.target.closest(".row");e&&($=e.dataset.id,j(),O())});function w(t){const e=`<div class="lname">${a(t.name)}${t.note?`<span class="lnote">${a(t.note)}</span>`:""}</div>`;let s="";return t.kind==="json"?s=`<pre>${a(JSON.stringify(t.json,null,2))}</pre>`:t.kind==="cipher"?s=`<code class="hex">${a(t.text||"")}</code>`:s=`<pre>${a(t.text||"")}</pre>`,`<div class="layer">${e}${s}</div>`}function E(t){const e=t?Object.keys(t):[];return e.length?`<div class="kv">${e.map(s=>`<span class="k">${a(s)}</span><span class="v">${a((t[s]||[]).join(", "))}</span>`).join("")}</div>`:'<div class="empty">none</div>'}function x(t){var e;return!t||!((e=t.blocks)!=null&&e.length)?'<div class="empty">no packet captured</div>':t.blocks.map(s=>`<div class="section-title">${a(s.title)}</div><div class="kv">${(s.fields||[]).map(o=>`<span class="k">${a(o.name)}</span><span class="v">${a(o.value)}</span>`).join("")}</div>`).join("")+(t.payloadNote?`<div class="section-title">Payload</div><div>${a(t.payloadNote)}</div>`:"")}function O(){const t=p.find(o=>o.id===$);if(!t){y.innerHTML='<div class="tab-body"><div class="empty">Select a request.</div></div>';return}const e=`<div class="sumline">
      <span class="tag soft">${a(t.method||"-")}</span>
      <span class="tag ${H(t.status)}">${a(t.status||"-")}</span>
      <span>${M(t.respSize)}</span><span>${q(t.durationNs)}</span>
    </div><div class="sub">${a((t.host||"")+(t.url||""))}</div>`;let s="";if(d==="req")s=`<div class="section-title">Request</div>
      <div class="kv"><span class="k">line</span><span class="v">${a(t.method||"")} ${a(t.url||"")} ${a(t.proto||"")}</span></div>
      <div class="section-title">Headers</div>${E(t.reqHeaders)}
      <div class="section-title">Layers</div>${(t.reqLayers||[]).map(w).join("")||'<div class="empty">no encrypted layers</div>'}`;else if(d==="resp")s=`<div class="section-title">Status</div><div>${a(t.status||"-")}</div>
      <div class="section-title">Headers</div>${E(t.respHeaders)}
      <div class="section-title">Layers</div>${(t.respLayers||[]).map(w).join("")||'<div class="empty">no encrypted layers</div>'}`;else{const o=(t.findings||[]).map(n=>`<div class="finding"><span class="sev ${n.severity==="high"?"high":""}">${a(n.severity)}</span>
        <div><div class="ftitle">${a(n.title)} <span class="lnote">[${a(n.analyzer)}]</span></div><div class="fdetail">${a(n.detail)}</div></div></div>`).join(""),i=t.meta?`<div class="kv">${Object.keys(t.meta).map(n=>`<span class="k">${a(n)}</span><span class="v">${a(t.meta[n])}</span>`).join("")}</div>`:"";s=`<div class="section-title">Connection</div>
      <div class="kv">
        <span class="k">source</span><span class="v">${a(t.srcIP)}:${t.srcPort}</span>
        <span class="k">destination</span><span class="v">${a(t.dstIP)}:${t.dstPort}</span>
        <span class="k">proto</span><span class="v">${a(t.proto||"")}</span>
        <span class="k">id</span><span class="v">${a(t.id)}</span>
      </div>
      <div class="section-title">Findings</div>${o||'<div class="empty">none</div>'}
      ${i?`<div class="section-title">Decrypt meta</div>${i}`:""}
      <div class="section-title">Request packet</div>${x(t.reqPacket)}
      <div class="section-title">Response packet</div>${x(t.respPacket)}`}y.innerHTML=`
    <div class="detail-head">${e}
      <div class="tabs">
        <button class="tab ${d==="req"?"active":""}" data-tab="req">Request</button>
        <button class="tab ${d==="resp"?"active":""}" data-tab="resp">Response</button>
        <button class="tab ${d==="detail"?"active":""}" data-tab="detail">Details</button>
      </div>
    </div>
    <div class="tab-body">${s}</div>`,y.querySelectorAll(".tab").forEach(o=>o.addEventListener("click",()=>{d=o.dataset.tab,O()}))}function m(t,e){r("start").disabled=t,r("stop").disabled=!t,u.textContent=e,I.classList.toggle("live",t)}r("start").addEventListener("click",async()=>{var e;const t=await((e=f())==null?void 0:e.StartLive(S.value.trim()));t&&(u.textContent=t)});r("stop").addEventListener("click",()=>{var t;return(t=f())==null?void 0:t.Stop()});r("open").addEventListener("click",async()=>{var e;const t=await((e=f())==null?void 0:e.PickPcap());t&&(u.textContent=t)});L.addEventListener("input",()=>{h=L.value.trim(),z()});(()=>{const t=r("splitter"),e=document.querySelector(".list"),s=y;let o=!1;t.addEventListener("mousedown",()=>{o=!0,document.body.style.cursor="col-resize"}),window.addEventListener("mouseup",()=>{o=!1,document.body.style.cursor=""}),window.addEventListener("mousemove",i=>{if(!o)return;const l=document.querySelector(".split").getBoundingClientRect(),g=Math.min(.8,Math.max(.2,(i.clientX-l.left)/l.width));e.style.flex=`${g} 1 0`,s.style.flex=`${1-g} 1 0`})})();function N(){var t,e;if(!v()){setTimeout(N,60);return}v().EventsOn("exchange",s=>k(s)),v().EventsOn("capture-started",s=>m(!0,"capturing "+s)),v().EventsOn("capture-stopped",()=>m(!1,"stopped")),v().EventsOn("capture-error",s=>{m(!1,"error: "+s)}),(t=f())==null||t.GetSettings().then(s=>{S.value=s.iface||"",r("schema").textContent="v"+s.schemaVersion,m(!!s.running,s.running?"capturing":"idle"),s.envPath?s.hasKeys?u.textContent="idle · keys loaded":u.textContent="loaded "+s.envPath+" (no keys — bodies won't decode)":u.textContent="no .env found — type an iface to capture (keys needed to decode)"}),(e=f())==null||e.LoadHistory("",500).then(s=>{(s||[]).forEach(k)})}N();

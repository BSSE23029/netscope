(function(){const s=document.createElement("link").relList;if(s&&s.supports&&s.supports("modulepreload"))return;for(const i of document.querySelectorAll('link[rel="modulepreload"]'))r(i);new MutationObserver(i=>{for(const n of i)if(n.type==="childList")for(const l of n.addedNodes)l.tagName==="LINK"&&l.rel==="modulepreload"&&r(l)}).observe(document,{childList:!0,subtree:!0});function e(i){const n={};return i.integrity&&(n.integrity=i.integrity),i.referrerPolicy&&(n.referrerPolicy=i.referrerPolicy),i.crossOrigin==="use-credentials"?n.credentials="include":i.crossOrigin==="anonymous"?n.credentials="omit":n.credentials="same-origin",n}function r(i){if(i.ep)return;i.ep=!0;const n=e(i);fetch(i.href,n)}})();const v=()=>{var t,s;return(s=(t=window.go)==null?void 0:t.main)==null?void 0:s.App},u=()=>window.runtime,A=`<svg viewBox="0 0 64 64" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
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
  </div>`;const o=t=>document.getElementById(t),c=o("rows"),m=o("detail"),y=o("statusText"),I=o("status"),S=o("iface"),L=o("search"),a=t=>String(t??"").replace(/[&<>"]/g,s=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"})[s]);function M(t){return!t||t<=0?"0b":t<1024?t+"b":t<1048576?(t/1024).toFixed(1)+"kb":(t/1048576).toFixed(1)+"mb"}function q(t){return!t||t<=0?"-":t<1e3?t+"ns":t<1e6?Math.round(t/1e3)+"µs":t<1e9?Math.round(t/1e6)+"ms":(t/1e9).toFixed(1)+"s"}function C(t){return parseInt((t||"").trim(),10)||0}function H(t){const s=C(t);return s>=400?"strong":s>=300?"soft":""}function T(t){if(!h)return!0;const s=h.toLowerCase();return(t.url||"").toLowerCase().includes(s)||(t.method||"").toLowerCase().includes(s)||(t.status||"").toLowerCase().includes(s)||(t.host||"").toLowerCase().includes(s)}function j(t){const s=t.method||(t.proto?t.proto.split("/")[0]:"?"),e=t.url||"(unpaired response)";return`<div class="row" data-id="${a(t.id)}">
    <span><span class="tag soft">${a(s)}</span></span>
    <span class="path" title="${a((t.host||"")+e)}">${a(e)}</span>
    <span><span class="tag ${H(t.status)}">${a(C(t.status)||t.status||"-")}</span></span>
    <span class="num">${M(t.respSize)}</span>
    <span class="num">${q(t.durationNs)}</span>
  </div>`}function k(t){p.push(t),p.length>b&&p.splice(0,p.length-b);const s=document.getElementById("empty");if(s&&s.remove(),!T(t))return;const e=c.scrollHeight-c.scrollTop-c.clientHeight<60;c.insertAdjacentHTML("beforeend",j(t)),e&&(c.scrollTop=c.scrollHeight)}function z(){const t=p.filter(T);c.innerHTML=t.length?t.map(j).join(""):'<div class="empty">No matches.</div>',O()}function O(){c.querySelectorAll(".row").forEach(t=>t.classList.toggle("sel",t.dataset.id===$))}c.addEventListener("click",t=>{const s=t.target.closest(".row");s&&($=s.dataset.id,O(),P())});function w(t){const s=`<div class="lname">${a(t.name)}${t.note?`<span class="lnote">${a(t.note)}</span>`:""}</div>`;let e="";return t.kind==="json"?e=`<pre>${a(JSON.stringify(t.json,null,2))}</pre>`:t.kind==="cipher"?e=`<code class="hex">${a(t.text||"")}</code>`:e=`<pre>${a(t.text||"")}</pre>`,`<div class="layer">${s}${e}</div>`}function E(t){const s=t?Object.keys(t):[];return s.length?`<div class="kv">${s.map(e=>`<span class="k">${a(e)}</span><span class="v">${a((t[e]||[]).join(", "))}</span>`).join("")}</div>`:'<div class="empty">none</div>'}function x(t){var s;return!t||!((s=t.blocks)!=null&&s.length)?'<div class="empty">no packet captured</div>':t.blocks.map(e=>`<div class="section-title">${a(e.title)}</div><div class="kv">${(e.fields||[]).map(r=>`<span class="k">${a(r.name)}</span><span class="v">${a(r.value)}</span>`).join("")}</div>`).join("")+(t.payloadNote?`<div class="section-title">Payload</div><div>${a(t.payloadNote)}</div>`:"")}function P(){const t=p.find(r=>r.id===$);if(!t){m.innerHTML='<div class="tab-body"><div class="empty">Select a request.</div></div>';return}const s=`<div class="sumline">
      <span class="tag soft">${a(t.method||"-")}</span>
      <span class="tag ${H(t.status)}">${a(t.status||"-")}</span>
      <span>${M(t.respSize)}</span><span>${q(t.durationNs)}</span>
    </div><div class="sub">${a((t.host||"")+(t.url||""))}</div>`;let e="";if(d==="req")e=`<div class="section-title">Request</div>
      <div class="kv"><span class="k">line</span><span class="v">${a(t.method||"")} ${a(t.url||"")} ${a(t.proto||"")}</span></div>
      <div class="section-title">Headers</div>${E(t.reqHeaders)}
      <div class="section-title">Layers</div>${(t.reqLayers||[]).map(w).join("")||'<div class="empty">no encrypted layers</div>'}`;else if(d==="resp")e=`<div class="section-title">Status</div><div>${a(t.status||"-")}</div>
      <div class="section-title">Headers</div>${E(t.respHeaders)}
      <div class="section-title">Layers</div>${(t.respLayers||[]).map(w).join("")||'<div class="empty">no encrypted layers</div>'}`;else{const r=(t.findings||[]).map(n=>`<div class="finding"><span class="sev ${n.severity==="high"?"high":""}">${a(n.severity)}</span>
        <div><div class="ftitle">${a(n.title)} <span class="lnote">[${a(n.analyzer)}]</span></div><div class="fdetail">${a(n.detail)}</div></div></div>`).join(""),i=t.meta?`<div class="kv">${Object.keys(t.meta).map(n=>`<span class="k">${a(n)}</span><span class="v">${a(t.meta[n])}</span>`).join("")}</div>`:"";e=`<div class="section-title">Connection</div>
      <div class="kv">
        <span class="k">source</span><span class="v">${a(t.srcIP)}:${t.srcPort}</span>
        <span class="k">destination</span><span class="v">${a(t.dstIP)}:${t.dstPort}</span>
        <span class="k">proto</span><span class="v">${a(t.proto||"")}</span>
        <span class="k">id</span><span class="v">${a(t.id)}</span>
      </div>
      <div class="section-title">Findings</div>${r||'<div class="empty">none</div>'}
      ${i?`<div class="section-title">Decrypt meta</div>${i}`:""}
      <div class="section-title">Request packet</div>${x(t.reqPacket)}
      <div class="section-title">Response packet</div>${x(t.respPacket)}`}m.innerHTML=`
    <div class="detail-head">${s}
      <div class="tabs">
        <button class="tab ${d==="req"?"active":""}" data-tab="req">Request</button>
        <button class="tab ${d==="resp"?"active":""}" data-tab="resp">Response</button>
        <button class="tab ${d==="detail"?"active":""}" data-tab="detail">Details</button>
      </div>
    </div>
    <div class="tab-body">${e}</div>`,m.querySelectorAll(".tab").forEach(r=>r.addEventListener("click",()=>{d=r.dataset.tab,P()}))}function f(t,s){o("start").disabled=t,o("stop").disabled=!t,y.textContent=s,I.classList.toggle("live",t)}o("start").addEventListener("click",async()=>{var s;const t=await((s=v())==null?void 0:s.StartLive(S.value.trim()));t&&(y.textContent=t)});o("stop").addEventListener("click",()=>{var t;return(t=v())==null?void 0:t.Stop()});o("open").addEventListener("click",async()=>{var s;const t=await((s=v())==null?void 0:s.PickPcap());t&&(y.textContent=t)});L.addEventListener("input",()=>{h=L.value.trim(),z()});(()=>{const t=o("splitter"),s=document.querySelector(".list"),e=m;let r=!1;t.addEventListener("mousedown",()=>{r=!0,document.body.style.cursor="col-resize"}),window.addEventListener("mouseup",()=>{r=!1,document.body.style.cursor=""}),window.addEventListener("mousemove",i=>{if(!r)return;const l=document.querySelector(".split").getBoundingClientRect(),g=Math.min(.8,Math.max(.2,(i.clientX-l.left)/l.width));s.style.flex=`${g} 1 0`,e.style.flex=`${1-g} 1 0`})})();function N(){var t,s;if(!u()){setTimeout(N,60);return}u().EventsOn("exchange",e=>k(e)),u().EventsOn("capture-started",e=>f(!0,"capturing "+e)),u().EventsOn("capture-stopped",()=>f(!1,"stopped")),u().EventsOn("capture-error",e=>{f(!1,"error: "+e)}),(t=v())==null||t.GetSettings().then(e=>{S.value=e.iface||"",o("schema").textContent="v"+e.schemaVersion,f(!!e.running,e.running?"capturing":"idle"),e.hasKeys||(y.textContent="no keys in .env — encrypted bodies won't decode")}),(s=v())==null||s.LoadHistory("",500).then(e=>{(e||[]).forEach(k)})}N();

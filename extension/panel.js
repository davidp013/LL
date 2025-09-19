const API = "http://localhost:8000";

let state = {
  resp: null,
  bundle: null,
  breakdown: null
};

function $(sel){ return document.querySelector(sel); }
function el(tag,cls,text){ const e=document.createElement(tag); if(cls) e.className=cls; if(text) e.textContent=text; return e; }

function setScore(val){ $("#ll-score").textContent = String(val ?? "–"); }
function setVerdict(txt){ $("#ll-verdict").textContent = txt || "–"; }

function chip(label, cls){ const c=el("span","ll-chip "+(cls||"")); c.textContent=label; return c; }
function setChips(bundle){
  const box=$("#ll-chips"); box.innerHTML="";
  if(!bundle) return;
  const t=bundle.transport||{};
  box.appendChild(chip(t.https ? "HTTPS" : "HTTP", t.https ? "ll-chip--ok" : "ll-chip--bad"));
  box.appendChild(chip(t.hsts ? "HSTS: on" : "HSTS: off", t.hsts ? "ll-chip--ok" : "ll-chip--bad"));
  box.appendChild(chip(t.mixed_content ? "Mixed content" : "No mixed content", t.mixed_content ? "ll-chip--warn" : "ll-chip--ok"));
}

function setReasons(list){
  const ul=$("#ll-reasons"); ul.innerHTML="";
  (list||[]).forEach(r => { const li=el("li"); li.textContent=r; ul.appendChild(li); });
}

function setBreakdown(rows){
  const wrap=$("#ll-breakdown"); wrap.innerHTML="";
  if(!rows || !rows.length){ wrap.appendChild(el("div","ll-muted","No breakdown available.")); return; }
  rows.forEach(r=>{
    const row=el("div","row");
    const left=el("div");
    left.appendChild(el("div","label", r.label || r.id));
    if(r.note){ const n=el("div","ll-muted"); n.textContent=r.note; left.appendChild(n); }
    const right=el("div","points", `+${r.points}`);
    row.appendChild(left); row.appendChild(right);
    wrap.appendChild(row);
  });
}

function selectTab(name){
  document.querySelectorAll(".ll-tab").forEach(b=>{
    b.classList.toggle("ll-tab--active", b.dataset.tab===name);
  });
  document.querySelectorAll(".ll-pane").forEach(p=>{
    p.classList.toggle("ll-pane--active", p.id===`pane-${name}`);
  });
}

function attachTabHandlers(){
  document.querySelectorAll(".ll-tab").forEach(btn=>{
    btn.addEventListener("click", ()=>{
      const tab = btn.dataset.tab;
      selectTab(tab);
      if (tab === "details" && !state.breakdown && state.bundle){
        fetch(`${API}/score_explain`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(state.bundle)
        })
        .then(r=>r.json())
        .then(data=>{
          state.breakdown = data.breakdown || [];
          setBreakdown(state.breakdown);
        })
        .catch(()=> setBreakdown(null));
      }
    });
  });
}

// Receive data from content script
window.addEventListener("message", (e)=>{
  const msg = e?.data;
  if(!msg || msg.type !== "LL_RENDER") return;
  const payload = msg.payload || {};
  state.resp   = payload.resp || null;
  state.bundle = payload.bundle || null;   // we need the bundle for /score_explain

  // Summary
  setScore(state.resp?.score);
  setVerdict(state.resp?.verdict || "safe");
  setChips(state.bundle);
  setReasons(state.resp?.top_reasons || []);

  // Reset breakdown (will be fetched on-demand when user opens the Details tab)
  state.breakdown = null;
  setBreakdown([{id:"loading",label:"Loading…",points:0,note:""}]);
});

document.addEventListener("DOMContentLoaded", ()=>{
  attachTabHandlers();
  $("#ll-close").addEventListener("click", ()=> window.parent.postMessage({ type:"LL_CLOSE" },"*"));
  // default to Summary tab
  selectTab("summary");
});

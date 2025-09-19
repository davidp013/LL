// ========= Mixed-content detection =========
function detectMixedContent() {
  if (location.protocol !== "https:") return false;
  const sels = [
    'img[src^="http:"]','script[src^="http:"]','link[href^="http:"]',
    'iframe[src^="http:"]','audio[src^="http:"]','video[src^="http:"]','source[src^="http:"]'
  ];
  return sels.some((s) => document.querySelector(s));
}

// ========= Bundle collection =========
function collectBundle(hstsVal) {
  const ctas = Array.from(document.querySelectorAll("a,button"))
    .slice(0, 50)
    .map((el) => ({
      text: (el.innerText || el.getAttribute("aria-label") || "").trim().slice(0, 120),
      href: el.href || ""
    }));

  const policyLinks = Array.from(
    document.querySelectorAll('a[href*="privacy"], a[href*="terms"], a[href*="policy"]')
  ).slice(0,10).map((a) => a.href);

  return {
    url: location.href,
    transport: {
      https: location.protocol === "https:",
      hsts: hstsVal,
      mixed_content: detectMixedContent()
    },
    page: {
      title: document.title || "",
      h1: document.querySelector("h1")?.innerText?.trim().slice(0,200) || "",
      favicon_url: (() => {
        const link = document.querySelector('link[rel~="icon"]');
        return link ? new URL(link.getAttribute("href"), location.href).href : "";
      })()
    },
    dom: {
      primary_ctas: ctas,
      paths: [location.pathname],
      payments: [],
      identity_blocks: [],
      policy_links: policyLinks
    },
    net: { redirect_count: 0 }
  };
}

// ========= Soft-block interstitial =========
function showLLInterstitial(data) {
  if (document.getElementById("__ll_interstitial__")) return;

  const shade = document.createElement("div");
  shade.id = "__ll_interstitial__";
  shade.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:2147483646";

  const card = document.createElement("div");
  card.style.cssText =
    "position:fixed;left:50%;top:20%;transform:translateX(-50%);max-width:560px;padding:18px 20px;background:#fff;border-radius:12px;box-shadow:0 10px 30px rgba(0,0,0,.3);z-index:2147483647;font:14px/1.4 system-ui,Segoe UI,Roboto";

  card.innerHTML = `
    <div style="display:flex;gap:10px;align-items:center;margin-bottom:8px;">
      <div style="width:10px;height:10px;border-radius:50%;background:#d32f2f;"></div>
      <div style="font-weight:600">Known malicious URL in redirect chain</div>
    </div>
    <div style="margin-bottom:12px;color:#333">
      ${data?.reason || "This page loaded through a URL known for phishing/malware."}<br>
      ${data?.hop_url ? `<small style="color:#666">Hop: ${data.hop_url}</small>` : ""}
    </div>
    <div style="display:flex;gap:10px;justify-content:flex-end">
      <button id="ll-stop" style="padding:8px 12px;border:1px solid #ddd;border-radius:8px;background:#f5f5f5;cursor:pointer">Go back</button>
      <button id="ll-continue" style="padding:8px 12px;border:0;border-radius:8px;background:#1976d2;color:white;cursor:pointer">Continue anyway</button>
    </div>
  `;

  shade.addEventListener("click", (e) => {
    if (e.target === shade) document.body.removeChild(shade);
  });
  card.querySelector("#ll-stop").addEventListener("click", () => {
    try { history.back(); } catch {}
    document.body.removeChild(shade);
  });
  card.querySelector("#ll-continue").addEventListener("click", () => {
    document.body.removeChild(shade);
  });

  shade.appendChild(card);
  document.body.appendChild(shade);
}

// ========= Isolated UI via web-accessible iframe =========
let __ll_frameHost = null;
let __ll_frame = null;
let __ll_panelReady = false;

function ensurePanelFrame() {
  if (__ll_frameHost) return __ll_frameHost;

  const host = document.createElement("div");
  host.id = "__ll_iframe_host__";
  host.style.position = "fixed";
  host.style.zIndex = "2147483647";
  host.style.right = "12px";
  host.style.bottom = "12px";
  host.style.pointerEvents = "none";
  (document.body || document.documentElement).appendChild(host);

  const frame = document.createElement("iframe");
  frame.title = "LegalLens";
  frame.src = chrome.runtime.getURL("panel.html");
  frame.style.width = "360px";
  frame.style.height = "120px";
  frame.style.border = "0";
  frame.style.borderRadius = "12px";
  frame.style.boxShadow = "0 8px 24px rgba(0,0,0,.45)";
  frame.style.pointerEvents = "auto";
  frame.referrerPolicy = "no-referrer";

  // NEW: mark ready after load as a fallback in case panel.js never sends LL_READY
  frame.addEventListener("load", () => {
    __ll_panelReady = true;
    // Give panel a nudge (some setups wait for first message to initialize)
    sendToPanel("LL_BOOT", { ts: Date.now() });
  });

  host.appendChild(frame);
  __ll_frameHost = host;
  __ll_frame = frame;
  __ll_panelReady = false;

  return host;
}

function removePanel() {
  __ll_frameHost?.remove();
  __ll_frameHost = null;
  __ll_frame = null;
  __ll_panelReady = false;
}

function sendToPanel(type, payload) {
  if (!__ll_frame) return;
  try {
    __ll_frame.contentWindow.postMessage({ type, payload }, "*");
  } catch {}
}

// Receive resize + ready events from panel.html
window.addEventListener("message", (e) => {
  if (!e || !e.data) return;
  if (e.data.type === "LL_READY") {
    __ll_panelReady = true;
  } else if (e.data.type === "LL_RESIZE" && __ll_frame) {
    const h = Math.min(420, Math.max(100, Number(e.data.height) || 100));
    __ll_frame.style.height = h + "px";
  } else if (e.data.type === "LL_CLOSE") {
    removePanel();
  }
});

// ========= Normalization for panel =========
function normalizeForPanel(serverResp) {
  if (!serverResp) {
    return { verdict: "UNKNOWN", score: 0, top_reasons: ["No response"] };
  }
  const score =
    typeof serverResp.total === "number" ? serverResp.total :
    typeof serverResp.score === "number" ? serverResp.score : 0;

  const reasons = Array.isArray(serverResp.reasons)
    ? serverResp.reasons
    : Array.isArray(serverResp.top_reasons) ? serverResp.top_reasons : [];

  const verdict = serverResp.verdict || scoreToVerdict(score, reasons);
  return { verdict, score, top_reasons: reasons.slice(0, 3) };
}

function scoreToVerdict(score, reasons = []) {
  const joined = reasons.join(" ").toLowerCase();
  if (/\b(tls fatal|invalid cert|phishing)\b/.test(joined)) return "RED";
  if (score >= 50) return "RED";
  if (score >= 20) return "YELLOW";
  return "GREEN";
}

// ========= Orchestration =========
function scoreAndRender() {
  chrome.runtime.sendMessage({ kind: "LL_GET_HSTS" }, (h) => {
    const hstsVal = h?.hsts ?? null;
    const bundle = collectBundle(hstsVal);

    chrome.runtime.sendMessage({ kind: "LL_SCORE", bundle }, (resp) => {
      if (!resp) return;

      if (resp.interstitial && resp.interstitial.type === "threat_feed_exact_hop") {
        showLLInterstitial(resp.interstitial);
      }

      ensurePanelFrame();

      const ui = normalizeForPanel(resp);

      // Wait for panel, but don't hang forever — hard timeout fallback.
      const start = Date.now();
      (function sendWhenReady() {
        if (__ll_panelReady || Date.now() - start > 2000) {
          // Send both normalized UI and raw for Details tab
          sendToPanel("LL_RENDER", { ui, resp, bundle });
        } else {
          setTimeout(sendWhenReady, 50);
        }
      })();

      console.log("LegalLens verdict:", { ui, raw: resp });
    });
  });
}

// Toggle on command from toolbar click
chrome.runtime.onMessage.addListener((msg) => {
  if (msg?.kind === "LL_TOGGLE_PANEL") {
    if (__ll_frameHost) removePanel();
    else {
      ensurePanelFrame();
      scoreAndRender();
    }
  }
});

// Debug hotkey: Ctrl+Alt+L toggles
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey && e.altKey && e.key.toLowerCase() === "l") {
    if (__ll_frameHost) removePanel(); else { ensurePanelFrame(); scoreAndRender(); }
  }
});

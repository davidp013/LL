/* LegalLens content script — robust scan with retries/dedup to avoid resummarizing,
   plus probing common paths and manual controls.
*/

console.log("[LegalLens] content script loaded on", location.href);

const BACKEND_URL = "http://localhost:8000/summarize"; // change if needed

// Broader SK/CZ/EN hints
const POLICY_HINTS = [
  // English
  "privacy policy","privacy","data protection","gdpr","cookie policy","cookies",
  // Slovak
  "zásady ochrany osobných údajov","ochrana osobných údajov","spracovanie osobných údajov",
  "ochrana súkromia","súkromie","sukromie","podmienky ochrany súkromia",
  "cookies","súbory cookie","subory cookie","zásady používania súborov cookie","zasady pouzivania suborov cookie",
  // Czech
  "zásady ochrany osobních údajů","ochrana osobních údajů","ochrana soukromí","soukromí",
  "souborů cookie","zpracování osobních údajů",
  // slugs
  "privacy-policy","privacy","gdpr","ochrana-osobnych-udajov","zasady-ochrany-osobnych-udajov",
  "ochrana-osobnich-udaju","ochrana-soukromi","cookies","cookie-policy","policy/privacy"
].map(s => s.toLowerCase());

// Probe when no link found
const PROBE_PATHS = [
  "/privacy","/privacy-policy","/policy/privacy","/gdpr",
  "/ochrana-osobnych-udajov","/zasady-ochrany-osobnych-udajov","/ochrana-sukromia","/sukromie",
  "/ochrana-osobnich-udaju","/ochrana-soukromi",
  "/cookies","/cookie-policy","/zasady-pouzivania-suborov-cookie"
];

// --- state & utils ---
const state = {
  runSeq: 0,
  inFlightSeq: 0,
  summarizedUrls: new Set(),   // per-page session
  autoDone: false,
  observer: null
};

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

async function pingSW() {
  try { await chrome.runtime.sendMessage({ type: "PING" }); } catch {}
}

async function sendBg(msg, retries = 2) {
  for (let i = 0; i <= retries; i++) {
    try {
      return await chrome.runtime.sendMessage(msg);
    } catch (e) {
      const m = String(e?.message || e);
      // Handles MV3 worker sleep or reload: wake & retry
      if (m.includes("Extension context invalidated") || m.includes("The message port closed")) {
        await sleep(200);
        await pingSW();
        await sleep(200);
        continue;
      }
      throw e;
    }
  }
  throw new Error("Background unavailable");
}

function createPanel() {
  if (document.getElementById("legallens-root")) return;

  const host = document.createElement("div");
  host.id = "legallens-root";
  document.documentElement.appendChild(host);

  const shadow = host.attachShadow({ mode: "open" });
  const wrapper = document.createElement("div");
  wrapper.className = "ll-wrapper";
  wrapper.innerHTML = `
    <div class="ll-panel ll-hidden" id="ll-panel">
      <div class="ll-header">
        <span>LegalLens · Privacy Summary</span>
        <button class="ll-close" id="ll-close">×</button>
      </div>
      <div class="ll-body" id="ll-body">
        <div class="ll-status">Scanning for Privacy/Cookie Policy…</div>
      </div>
      <div class="ll-footer" id="ll-footer">
        <input class="ll-input" id="ll-url" placeholder="Paste policy URL (https://…)" />
        <button class="ll-btn" id="ll-fetch">Fetch</button>
        <button class="ll-btn" id="ll-select">Summarize selection</button>
        <button class="ll-btn" id="ll-rescan">Rescan</button>
      </div>
    </div>
    <button class="ll-fab" id="ll-toggle" title="LegalLens">LL</button>
  `;

  const style = document.createElement("style");
  style.textContent = `
    .ll-wrapper { all: initial; }
    .ll-panel { position: fixed; bottom: 90px; right: 24px; width: 420px; max-height: 70vh;
      box-shadow: 0 10px 30px rgba(0,0,0,0.25); border-radius: 12px; background: #fff; color: #111;
      font: 14px/1.45 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;
      display: flex; flex-direction: column; overflow: hidden; z-index: 2147483647; }
    .ll-hidden { display: none; }
    .ll-header { display:flex; align-items:center; justify-content: space-between;
      padding: 10px 12px; background: #f5f5f5; border-bottom: 1px solid #e7e7e7; font-weight: 600; }
    .ll-close { all: unset; cursor: pointer; font-size: 18px; padding: 2px 6px; }
    .ll-body { padding: 12px; overflow: auto; white-space: pre-wrap; }
    .ll-footer { border-top: 1px solid #eee; padding: 8px 12px; display:flex; gap: 8px; align-items: center; }
    .ll-btn { all: unset; background: #111; color: #fff; padding: 6px 10px; border-radius: 8px; cursor: pointer; }
    .ll-input { all: unset; flex: 1 1 auto; border: 1px solid #ddd; border-radius: 8px; padding: 6px 8px; }
    .ll-fab { all: unset; position: fixed; bottom: 24px; right: 24px; width: 48px; height: 48px; border-radius: 50%;
      background: #111; color: #fff; display: grid; place-items: center; font-weight: 700; cursor: pointer;
      box-shadow: 0 8px 20px rgba(0,0,0,0.2); z-index: 2147483647; }
    .ll-chip { display:inline-block; padding: 2px 6px; border-radius: 999px; font-size: 12px; background:#eee; margin-right: 6px; }
    .ll-section { margin-bottom: 10px; }
    .ll-h { font-weight: 700; margin-bottom: 6px; }
    .ll-error { color: #b00020; }
  `;

  shadow.appendChild(style);
  shadow.appendChild(wrapper);

  const panelEl = shadow.getElementById("ll-panel");
  const panelContentEl = shadow.getElementById("ll-body");
  const urlInputEl = shadow.getElementById("ll-url");

  // expose to outer scope via dataset (so handlers can access)
  host.dataset.panel = "1";

  shadow.getElementById("ll-toggle").addEventListener("click", () => {
    panelEl.classList.toggle("ll-hidden");
  });
  shadow.getElementById("ll-close").addEventListener("click", () => {
    panelEl.classList.add("ll-hidden");
  });
  shadow.getElementById("ll-rescan").addEventListener("click", () => {
    state.autoDone = false; // allow another auto run
    panelContentEl.innerHTML = '<div class="ll-status">Rescanning…</div>';
    findAndSummarize({ force: true });
  });
  shadow.getElementById("ll-fetch").addEventListener("click", async () => {
    const u = (urlInputEl.value || "").trim();
    if (!u) return;
    await fetchAndSummarize(u, null, { force: true });
  });
  shadow.getElementById("ll-select").addEventListener("click", async () => {
    const sel = getSelection()?.toString() || "";
    if (!sel || sel.length < 40) {
      panelContentEl.innerHTML = `<div class="ll-error">Select some policy text on the page, then click "Summarize selection".</div>`;
      return;
    }
    const html = `<html><body><main>${sel.replaceAll("<","&lt;")}</main></body></html>`;
    await fetchAndSummarize(location.href + "#selection", html, { force: true });
  });

  // store refs for helpers
  createPanel.panelEl = panelEl;
  createPanel.panelContentEl = panelContentEl;
  createPanel.urlInputEl = urlInputEl;
}

function normalizeText(s) { return (s || "").toLowerCase().trim(); }

function sameOrigin(u) {
  try { return new URL(u, location.href).origin === location.origin; }
  catch { return false; }
}

function guessPolicyLink() {
  const anchors = Array.from(document.querySelectorAll("a[href]"));
  let best = null;
  let bestScore = 0;

  for (const a of anchors) {
    const href = (a.getAttribute("href") || "").trim();
    if (!href || href.startsWith("javascript:") || href === "#") continue;

    const text = normalizeText(a.textContent || a.getAttribute("aria-label") || "");
    const hay = (text + " " + href.toLowerCase());

    let score = 0;
    for (const hint of POLICY_HINTS) {
      if (hay.includes(hint)) score += (hint.length > 8 ? 3 : 1);
    }

    // Prefer same-origin links; prefer privacy over cookies if tied
    if (sameOrigin(href)) score += 1.5;
    if (text.includes("privacy")) score += 1;

    if (a.closest("footer")) score += 1;
    if (a.closest("header")) score += 0.5;

    if (score > bestScore) { bestScore = score; best = a; }
  }

  if (!best) return null;
  try { return new URL(best.href, window.location.href).toString(); }
  catch { return null; }
}

function abs(u) { try { return new URL(u, location.origin).toString(); } catch { return null; } }

async function probeCommonPolicyPaths() {
  for (const p of PROBE_PATHS) {
    const url = abs(p);
    if (!url) continue;
    try {
      const html = await sendBg({ type: "FETCH_POLICY_HTML", url });
      if (!html || typeof html !== "string") continue;

      const hay = (html.slice(0, 6000) || "").toLowerCase();
      const hasPrivacyish = ["privacy","gdpr","ochrana","súkrom","sukrom","osobn","cookie","soukrom"].some(k => hay.includes(k));
      if (hasPrivacyish && html.length > 800) {
        console.log("[LegalLens] probe hit:", url, "len:", html.length);
        return { url, html };
      }
    } catch (e) {
      // keep trying others
    }
  }
  return null;
}

async function fetchAndSummarize(url, providedHtml = null, opts = {}) {
  const panelContentEl = createPanel.panelContentEl;
  const runSeq = ++state.runSeq;
  state.inFlightSeq = runSeq;

  try {
    panelContentEl.innerHTML = `<div class="ll-section"><span class="ll-chip">Policy</span> ${url}</div><div class="ll-status">Fetching & summarizing…</div>`;

    const html = providedHtml ?? await sendBg({ type: "FETCH_POLICY_HTML", url });
    if (state.inFlightSeq !== runSeq) return; // a newer run started; ignore this result
    if (!html || typeof html !== "string") throw new Error("Empty HTML returned");

    const resp = await fetch(BACKEND_URL /* + "?debug=1" */, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ policy_url: url, html })
    });
    if (state.inFlightSeq !== runSeq) return; // newer run superseded
    if (!resp.ok) throw new Error(`Backend error: ${resp.status}`);

    const data = await resp.json();
    if (state.inFlightSeq !== runSeq) return;

    const { summary, risk, detected_language, extracted_preview } = data;
    panelContentEl.innerHTML = `
      <div class="ll-section"><span class="ll-chip">Policy</span> ${url}</div>
      <div class="ll-section"><span class="ll-chip">Language</span> ${detected_language || "n/a"}</div>
      <div class="ll-section"><span class="ll-chip">Risk</span> ${risk || "n/a"}</div>
      <div class="ll-section">
        <div class="ll-h">Quick Summary</div>
        <div>${(summary || "").replace(/\n/g, "<br/>")}</div>
      </div>
      ${extracted_preview ? `<div class="ll-section"><div class="ll-h">Debug: extracted preview</div><div>${extracted_preview.replace(/\n/g,"<br/>")}</div></div>` : "" }
    `;

    state.summarizedUrls.add(url);
    state.autoDone = true; // prevent auto re-scan loop
  } catch (err) {
    const m = (err && err.message) || String(err) || "Unknown error";
    let tip = "";
    if (/Extension context invalidated|message port closed/i.test(m)) {
      tip = " (service worker slept — refresh the page and try again)";
    }
    panelContentEl.innerHTML = `<div class="ll-error">${m}${tip}</div>`;
  } finally {
    if (state.inFlightSeq === runSeq) {
      state.inFlightSeq = 0;
    }
  }
}

async function findAndSummarize({ force = false } = {}) {
  const panelContentEl = createPanel.panelContentEl;
  const urlInputEl = createPanel.urlInputEl;

  try {
    urlInputEl && (urlInputEl.value = "");
    if (state.inFlightSeq && !force) return; // don't stack runs
    if (state.autoDone && !force) return;    // only one auto run per page; use Rescan to force

    let url = guessPolicyLink();
    let html = null;

    if (!url) {
      panelContentEl.innerHTML = `<div class="ll-status">No link found, probing common paths…</div>`;
      const probe = await probeCommonPolicyPaths();
      if (probe) { url = probe.url; html = probe.html; }
    }

    if (!url) {
      panelContentEl.innerHTML = `
        <div class="ll-section">
          <div class="ll-h">No Privacy/Cookie Policy found</div>
          <div>Paste a policy URL below, or select text on the page and click <b>Summarize selection</b>.</div>
        </div>`;
      return;
    }

    if (state.summarizedUrls.has(url) && !force) {
      panelContentEl.innerHTML = `
        <div class="ll-section"><span class="ll-chip">Policy</span> ${url}</div>
        <div class="ll-status">Already summarized. Click <b>Rescan</b> to force re-check.</div>`;
      return;
    }

    await fetchAndSummarize(url, html, { force });
  } catch (err) {
    panelContentEl.innerHTML = `<div class="ll-error">${(err && err.message) || err}</div>`;
  }
}

function boot() {
  createPanel();
  // Debounced single auto-run; further auto runs disabled until user clicks Rescan
  let t = null;
  const schedule = () => { clearTimeout(t); t = setTimeout(() => findAndSummarize({ force: false }), 800); };
  schedule();

  // Observe but do not spam; only first auto run executes unless user forces Rescan
  state.observer = new MutationObserver(() => {
    if (!state.autoDone && !state.inFlightSeq) schedule();
  });
  state.observer.observe(document.documentElement, { subtree: true, childList: true });
}

// Toolbar icon / hotkey toggler
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  try {
    if (msg?.type === "LL_TOGGLE_PANEL") {
      createPanel();
      const panelEl = createPanel.panelEl;
      const panelContentEl = createPanel.panelContentEl;
      panelEl.classList.toggle("ll-hidden");
      if (!panelEl.classList.contains("ll-hidden")) {
        panelContentEl.innerHTML = '<div class="ll-status">Scanning…</div>';
        findAndSummarize({ force: false });
      }
      sendResponse(true);
      return true;
    }
  } catch (e) {
    sendResponse(false);
  }
  return false;
});

boot();
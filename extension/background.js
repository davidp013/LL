// ===== HSTS tracking per tab =====
const hstsByTab = new Map();      // tabId -> true/false
const scoreCache = new Map();     // cacheKey -> score response
const redirectChains = new Map(); // tabId -> [url, ...]

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.type !== "main_frame" || details.tabId < 0) return;
    const h = (details.responseHeaders || []).find(
      (x) => x.name && x.name.toLowerCase() === "strict-transport-security"
    );
    hstsByTab.set(details.tabId, !!h);
  },
  { urls: ["<all_urls>"], types: ["main_frame"] },
  ["responseHeaders", "extraHeaders"]
);

chrome.tabs.onRemoved.addListener((tabId) => {
  hstsByTab.delete(tabId);
  redirectChains.delete(tabId);
});

// ===== Redirect chain tracking per tab =====
function initChain(tabId, url) {
  if (tabId < 0) return;
  redirectChains.set(tabId, [url]);
}

function pushHop(tabId, url) {
  if (tabId < 0) return;
  const arr = redirectChains.get(tabId) || [];
  if (!arr.length || arr[arr.length - 1] !== url) arr.push(url);
  if (arr.length > 10) arr.shift();
  redirectChains.set(tabId, arr);
}

chrome.webNavigation.onBeforeNavigate.addListener(({ tabId, url, frameId }) => {
  if (frameId === 0) initChain(tabId, url);
});

chrome.webRequest.onBeforeRedirect.addListener(
  (info) => {
    if (info.type === "main_frame") pushHop(info.tabId, info.redirectUrl);
  },
  { urls: ["<all_urls>"] }
);

chrome.webNavigation.onCommitted.addListener(({ tabId, url, frameId }) => {
  if (frameId === 0) pushHop(tabId, url);
});

// ===== Messaging from content.js =====
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // HSTS getter
  if (msg?.kind === "LL_GET_HSTS") {
    const tabId = sender?.tab?.id ?? -1;
    sendResponse({ hsts: hstsByTab.get(tabId) ?? null });
    return; // sync
  }

  // Redirect chain getter (debug)
  if (msg?.kind === "LL_GET_REDIRECT_CHAIN") {
    const tabId = sender?.tab?.id ?? -1;
    sendResponse({ chain: redirectChains.get(tabId) || [] });
    return; // sync
  }

  // Score request
  if (msg?.kind === "LL_SCORE") {
    const bundle = msg.bundle || {};
    const tabId = sender?.tab?.id ?? -1;
    const chain = redirectChains.get(tabId) || [];

    if (!bundle.transport) bundle.transport = {};
    if (bundle.transport.hsts === undefined || bundle.transport.hsts === null) {
      bundle.transport.hsts = hstsByTab.get(tabId) ?? null;
    }

    const finalUrl = bundle.url;
    const originalUrl = chain.length ? chain[0] : finalUrl;
    bundle.original_url = bundle.original_url || originalUrl;
    bundle.redirect_chain = bundle.redirect_chain || chain;
    if (!bundle.net) bundle.net = {};
    bundle.net.redirect_count = Math.max(0, chain.length - 1);

    const cacheKey = `${finalUrl}::${originalUrl}::${chain.length}`;
    if (scoreCache.has(cacheKey)) {
      sendResponse(scoreCache.get(cacheKey));
      return true;
    }

    // Try localhost first, then 127.0.0.1 as fallback
    (async () => {
      try {
        const data = await postJSON("http://localhost:8000/score", bundle);
        scoreCache.set(cacheKey, data);
        sendResponse(data);
      } catch (e1) {
        try {
          const data2 = await postJSON("http://127.0.0.1:8000/score", bundle);
          scoreCache.set(cacheKey, data2);
          sendResponse(data2);
        } catch (e2) {
          console.warn("LL /score error", e1, e2);
          sendResponse(null);
        }
      }
    })();

    return true; // keep channel open
  }
});

// Toolbar click toggles the panel on the active tab
chrome.action.onClicked.addListener((tab) => {
  if (!tab || !tab.id || !tab.url || !/^https?:\/\//i.test(tab.url)) return;
  chrome.tabs.sendMessage(tab.id, { kind: "LL_TOGGLE_PANEL" }, () => {
    if (chrome.runtime.lastError) {
      console.debug("LL_TOGGLE_PANEL no receiver:", chrome.runtime.lastError.message);
    }
  });
});

// ===== helpers =====
async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body)
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);
  return res.json();
}

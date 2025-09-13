const cache = new Map(); // key: url -> response

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.kind !== "LL_SCORE") return;
  const { bundle } = msg;
  const key = bundle.url;
  if (cache.has(key)) { sendResponse(cache.get(key)); return true; }

  fetch("http://localhost:8000/score", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(bundle)
  })
  .then(r => r.json())
  .then(data => { cache.set(key, data); sendResponse(data); })
  .catch(err => { console.warn("LL /score error", err); sendResponse(null); });

  return true; // keeps the message channel open for async sendResponse
});

// (Optional) Only scan once per navigation:
chrome.webNavigation.onCommitted.addListener(({ tabId, url }) => {
  chrome.tabs.sendMessage(tabId, { kind: "LL_TRIGGER", url });
});

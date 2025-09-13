/* LegalLens background service worker — fetches cross-origin HTML
   + handles toolbar icon click and keyboard shortcut to toggle the panel
*/

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (msg?.type === "PING") {
        sendResponse({ ok: true, ts: Date.now() });
        return;
      }
      if (msg?.type === "FETCH_POLICY_HTML" && msg.url) {
        const res = await fetch(msg.url, { credentials: "omit", cache: "no-store" });
        const text = await res.text();
        sendResponse(text);
        return;
      }
      sendResponse(null);
    } catch (e) {
      console.debug("LL background error:", e?.message || e);
      sendResponse(null);
    }
  })();
  return true; // keep channel open for async sendResponse
});

// Toolbar icon -> toggle panel in the active tab
chrome.action.onClicked.addListener(async (tab) => {
  try {
    if (!tab?.id) return;
    await chrome.tabs.sendMessage(tab.id, { type: "LL_TOGGLE_PANEL" });
  } catch (e) {
    console.debug("LL toggle via action failed:", e?.message || e);
  }
});

// Keyboard shortcut (Ctrl+Shift+L) -> toggle panel
chrome.commands?.onCommand.addListener(async (cmd) => {
  if (cmd !== "toggle-legallens") return;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id) {
      await chrome.tabs.sendMessage(tab.id, { type: "LL_TOGGLE_PANEL" });
    }
  } catch (e) {
    console.debug("LL toggle via command failed:", e?.message || e);
  }
});

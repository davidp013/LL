(function () {
  if (window.__ll_scanned__) return;          // simple scan lock
  window.__ll_scanned__ = true;

  const bundle = {
    url: location.href,
    transport: { https: location.protocol === "https:" },
    page: { title: document.title, h1: document.querySelector("h1")?.innerText || "" },
    dom: {
      primary_ctas: [...document.querySelectorAll('a,button')].slice(0,20)
        .map(e => ({ text: (e.innerText||"").trim().slice(0,80), href: e.href || "" })),
      paths: [location.pathname],
      payments: [], identity_blocks: [], policy_links: []
    },
    net: { redirect_count: 0 }
  };

  chrome.runtime.sendMessage({ kind: "LL_SCORE", bundle }, (resp) => {
    if (!resp) return;
    console.log("LegalLens verdict:", resp);
    // TODO: render your UI badge here if you want (or let background do it)
  });
})();

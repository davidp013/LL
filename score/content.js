(async () => {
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
  try {
    const r = await fetch("http://localhost:8000/score", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify(bundle)
    });
    const data = await r.json();
    console.log("LegalLens verdict:", data);
  } catch(e){ console.warn("LL score error", e); }
})();

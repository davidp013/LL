# url_utils.py
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode
import idna, hashlib

# strip noisy trackers; extend as needed
TRACKERS = {
    "utm_source","utm_medium","utm_campaign","utm_term","utm_content",
    "gclid","fbclid","msclkid","yclid","mc_eid","igshid","vero_id"
}

def _registrable(host_puny: str) -> str:
    # Try reusing your helper from domaininfo.py
    try:
        from domaininfo import _registrable_domain as _regdom
        return _regdom(host_puny) or host_puny
    except Exception:
        return host_puny

def canonicalize_url(raw: str):
    """
    Returns (canonical_url, url_hash, host_punycode, registrable_domain)
    """
    u = urlparse((raw or "").strip())
    scheme = (u.scheme or "https").lower()
    host = (u.hostname or "").lower()

    if host:
        try:
            host_puny = idna.encode(host).decode("ascii")
        except Exception:
            host_puny = host
    else:
        host_puny = ""

    # drop default ports
    port = u.port
    netloc = host_puny
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host_puny}:{port}"

    # clean/sort query and drop known trackers
    params = []
    for k, v in parse_qsl(u.query, keep_blank_values=True):
        if k.lower() in TRACKERS:
            continue
        params.append((k, v))
    params.sort()
    q = urlencode(params, doseq=True)

    path = u.path or "/"
    canonical = urlunparse((scheme, netloc, path, "", q, ""))
    url_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    registrable = _registrable(host_puny)
    return canonical, url_hash, host_puny, registrable

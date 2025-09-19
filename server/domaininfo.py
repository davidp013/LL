# server/domaininfo.py
# LegalLens — Domain age & WHOIS (RDAP) with fallbacks:
# 1) RDAP via rdap.org
# 2) RDAP via IANA RDAP bootstrap (per-TLD servers)
# 3) Legacy WHOIS (port 43) using IANA WHOIS referral to TLD server
# 4) Certificate Transparency "first seen" (crt.sh) as approximate creation
#
# Results are cached in-memory with TTL.

from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple, List
from urllib.parse import urlparse

import httpx

log = logging.getLogger("domaininfo")

# -------------------- Utils --------------------

def _now_utc() -> datetime:
    return datetime.now(timezone.utc)

def _parse_rfc3339(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        return datetime.fromisoformat(ts)
    except Exception:
        return None

# Try a bunch of common WHOIS date formats
_DATE_FORMATS = [
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S%z",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
    "%d-%b-%Y",              # 09-Aug-2023
    "%d.%m.%Y %H:%M:%S",
    "%d.%m.%Y",
    "%d/%m/%Y",
    "%d %b %Y",              # 09 Aug 2023
    "%b %d %Y",              # Aug 09 2023
]

def _try_parse_date(s: str) -> Optional[datetime]:
    s = s.strip()
    # Normalize UTC "Z"
    if s.endswith("Z") and "T" in s and "+" not in s:
        try:
            return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except Exception:
            pass
    for fmt in _DATE_FORMATS:
        try:
            dt = datetime.strptime(s, fmt)
            # Assume UTC if no tzinfo
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            continue
    return None

# Minimal public suffix fallback (use tldextract if present)
_COMMON_SLD_UNDER_CCTLD = {
    ("co", "uk"), ("org", "uk"), ("ac", "uk"),
    ("com", "au"), ("net", "au"), ("org", "au"),
    ("com", "br"), ("com", "ar"), ("com", "mx"),
    ("co", "jp"), ("ne", "jp"), ("or", "jp"),
    ("com", "cn"), ("com", "tw"), ("com", "tr"),
    ("com", "pl"), ("com", "sa"), ("com", "sg"),
    ("co", "nz"),
}

def _registrable_domain(host: str) -> Optional[str]:
    host = host.strip(".").lower()
    if not host or host.replace(".", "") == "":
        return None
    try:
        import tldextract  # optional
        ext = tldextract.extract(host)
        if ext.registered_domain:
            return ext.registered_domain.lower()
    except Exception:
        pass
    parts = host.split(".")
    if len(parts) < 2:
        return host
    if len(parts) >= 3 and (parts[-3], parts[-2]) in _COMMON_SLD_UNDER_CCTLD:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

# -------------------- Data models --------------------

@dataclass
class RDAPResult:
    domain: str
    created: Optional[datetime]
    expires: Optional[datetime]
    changed: Optional[datetime]
    registrar: Optional[str]
    source: str           # which source we used (rdap.org, rdap:<server>, whois:<server>, ct:crt.sh)
    raw: Any

# -------------------- Client with fallbacks --------------------

class DomainIntel:
    def __init__(self, ttl_sec: int = 24 * 60 * 60):
        self._ttl = int(os.getenv("RDAP_TTL_SEC", ttl_sec))
        self._timeout = float(os.getenv("RDAP_TIMEOUT_SEC", "15"))
        self._rdap_org = os.getenv("RDAP_BASE", "https://rdap.org")
        self._lock = asyncio.Lock()
        self._cache: Dict[str, Tuple[float, Optional[RDAPResult], Optional[str]]] = {}
        self._iana_bootstrap_cache: Optional[Tuple[float, Dict[str, List[str]]]] = None  # (ts, map)

    # ---------- Public ----------

    async def lookup(self, registrable_domain: str) -> Tuple[Optional[RDAPResult], Optional[StringError]]:
        """
        Returns (RDAPResult|None, error|None)
        """
        now = time.time()
        async with self._lock:
            cached = self._cache.get(registrable_domain)
            if cached and (now - cached[0] < self._ttl):
                return cached[1], cached[2]

        # 1) RDAP via rdap.org aggregator
        res, err = await self._rdap_query(self._rdap_org, registrable_domain)
        if res:
            await self._store(registrable_domain, res, None)
            return res, None

        # 2) RDAP via IANA RDAP bootstrap mapping
        tld = registrable_domain.rsplit(".", 1)[-1]
        base = await self._iana_rdap_for_tld(tld)
        if base:
            res2, err2 = await self._rdap_query(base, registrable_domain)
            if res2:
                await self._store(registrable_domain, res2, None)
                return res2, None
            err = err or err2

        # 3) WHOIS fallback (port 43)
        res3, err3 = await self._whois_fallback(registrable_domain, tld)
        if res3:
            await self._store(registrable_domain, res3, None)
            return res3, None
        err = err or err3

        # 4) Certificate Transparency first-seen (approximate)
        res4, err4 = await self._ct_first_seen(registrable_domain)
        if res4:
            await self._store(registrable_domain, res4, None)
            return res4, None

        # Give up
        final_err = err or err4 or "No RDAP/WHOIS/CT data available"
        await self._store(registrable_domain, None, final_err)
        return None, final_err

    # ---------- Internals ----------

    async def _store(self, domain: str, res: Optional[RDAPResult], err: Optional[str]) -> None:
        self._cache[domain] = (time.time(), res, err)

    async def _rdap_query(self, base: str, domain: str) -> Tuple[Optional[RDAPResult], Optional[str]]:
        url = f"{base.rstrip('/')}/domain/{domain}"
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=self._timeout, headers={
                "User-Agent": "LegalLens/0.1 (+rdap)"
            }) as client:
                r = await client.get(url)
                if r.status_code == 404:
                    return None, "RDAP 404"
                r.raise_for_status()
                data = r.json()
        except Exception as e:
            return None, f"RDAP fetch failed: {e}"

        created = expires = changed = None
        registrar = None

        events = data.get("events", []) or []
        for ev in events:
            action = (ev.get("eventAction") or "").lower()
            ts = _parse_rfc3339(ev.get("eventDate"))
            if action in ("registration", "registered"):
                created = ts
            elif action in ("expiration", "expire"):
                expires = ts
            elif action in ("last changed", "last update of rdap database", "last update"):
                changed = changed or ts

        # registrar entity
        entities = data.get("entities", []) or []
        for ent in entities:
            roles = [x.lower() for x in (ent.get("roles") or [])]
            if "registrar" in roles:
                v = ent.get("vcardArray")
                if isinstance(v, list) and len(v) == 2 and isinstance(v[1], list):
                    for item in v[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3]); break
                registrar = registrar or ent.get("handle") or ent.get("name")
                break

        return RDAPResult(
            domain=domain,
            created=created,
            expires=expires,
            changed=changed,
            registrar=registrar,
            source=f"rdap:{base}",
            raw=data,
        ), None

    async def _iana_rdap_for_tld(self, tld: str) -> Optional[str]:
        # cache bootstrap for a week
        now = time.time()
        if self._iana_bootstrap_cache and (now - self._iana_bootstrap_cache[0] < 7*24*3600):
            mapping = self._iana_bootstrap_cache[1]
        else:
            try:
                async with httpx.AsyncClient(follow_redirects=True, timeout=self._timeout) as client:
                    r = await client.get("https://data.iana.org/rdap/dns.json")
                    r.raise_for_status()
                    j = r.json()
            except Exception as e:
                log.debug("IANA RDAP bootstrap fetch failed: %s", e)
                mapping = {}
            else:
                mapping = {}
                for svc in j.get("services", []):
                    tlds, urls = svc
                    for label in tlds:
                        mapping[label.lower()] = urls
            self._iana_bootstrap_cache = (now, mapping)

        urls = mapping.get(tld.lower())
        if not urls:
            return None
        # prefer https
        for u in urls:
            if u.startswith("https://"):
                return u.rstrip("/")
        return urls[0].rstrip("/")

    async def _whois_fallback(self, domain: str, tld: str) -> Tuple[Optional[RDAPResult], Optional[str]]:
        # 1) discover WHOIS server for TLD using whois.iana.org
        whois_server = await self._whois_discover_server(tld)
        if not whois_server:
            return None, "WHOIS TLD server not found"

        # 2) query the authoritative WHOIS for the domain
        text = await self._whois_query(whois_server, domain)
        if text is None:
            return None, "WHOIS query failed"

        created = self._whois_extract_created(text)
        expires = self._whois_extract_expires(text)
        registrar = self._whois_extract_registrar(text)

        # If nothing useful, bail
        if created is None and expires is None:
            return None, "WHOIS had no usable dates"

        return RDAPResult(
            domain=domain,
            created=created,
            expires=expires,
            changed=None,
            registrar=registrar,
            source=f"whois:{whois_server}",
            raw=text,
        ), None

    async def _whois_discover_server(self, tld: str) -> Optional[str]:
        # Query whois.iana.org with the TLD to get the 'whois:' referral
        try:
            text = await self._whois_query("whois.iana.org", tld)
            if not text:
                return None
            for line in text.splitlines():
                if line.lower().startswith("whois:"):
                    return line.split(":", 1)[1].strip()
        except Exception as e:
            log.debug("IANA WHOIS discover failed for %s: %s", tld, e)
        return None

    async def _whois_query(self, server: str, query: str) -> Optional[str]:
        # Raw TCP port 43
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(server, 43),
                timeout=self._timeout,
            )
            writer.write((query + "\r\n").encode("utf-8", "ignore"))
            await writer.drain()
            data = await asyncio.wait_for(reader.read(-1), timeout=self._timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return data.decode("utf-8", "ignore")
        except Exception as e:
            log.debug("WHOIS query to %s failed: %s", server, e)
            return None

    def _whois_extract_created(self, text: str) -> Optional[datetime]:
        keys = [
            "creation date", "created on", "created:", "registered on", "registration time",
            "domain create date", "created-date", "created",
        ]
        return self._whois_search_date(text, keys)

    def _whois_extract_expires(self, text: str) -> Optional[datetime]:
        keys = [
            "registry expiry date", "expiration date", "expiry date", "expires", "paid-till",
            "expire", "paid till",
        ]
        return self._whois_search_date(text, keys)

    def _whois_extract_registrar(self, text: str) -> Optional[str]:
        for k in ["registrar:", "registrar name:", "sponsoring registrar:" ]:
            for line in text.splitlines():
                if line.lower().startswith(k):
                    return line.split(":", 1)[1].strip()
        return None

    def _whois_search_date(self, text: str, keys: List[str]) -> Optional[datetime]:
        for line in text.splitlines():
            low = line.lower()
            for k in keys:
                if k in low:
                    # take the part after the key
                    rhs = line.split(":", 1)[-1].strip() if ":" in line else line
                    # sometimes date is at the end of the line
                    dt = _try_parse_date(rhs)
                    if dt:
                        return dt
        return None

    async def _ct_first_seen(self, domain: str) -> Tuple[Optional[RDAPResult], Optional[str]]:
        # crt.sh JSON: entries with "not_before" field
        url = f"https://crt.sh/?q={domain}&output=json"
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=self._timeout) as client:
                r = await client.get(url)
                if r.status_code == 429:
                    return None, "crt.sh rate limited"
                r.raise_for_status()
                data = r.json()
        except Exception as e:
            return None, f"CT fetch failed: {e}"

        if not isinstance(data, list) or not data:
            return None, "CT has no entries"

        earliest: Optional[datetime] = None
        for row in data:
            nb = row.get("not_before") or row.get("not_before_timestamp") or row.get("not_before_date")
            if not nb:
                continue
            dt = _try_parse_date(str(nb))
            if dt and (earliest is None or dt < earliest):
                earliest = dt

        if earliest is None:
            return None, "CT no parsable 'not_before'"

        return RDAPResult(
            domain=domain,
            created=earliest,
            expires=None,
            changed=None,
            registrar=None,
            source="ct:crt.sh",
            raw={"count": len(data)},
        ), None


domain_intel = DomainIntel()

# -------------------- Public criterion --------------------

async def domain_age_check(target_url: str) -> Dict[str, Any]:
    """
    Returns a criterion dict:
      id: "domain_age_whois"
      passed: bool
      severity: "info"|"warning"|"high"
      reason: str
      details: {...}
    """
    try:
        host = (urlparse(target_url).hostname or "").lower()
    except Exception:
        host = ""
    reg_dom = _registrable_domain(host) if host else None

    if not reg_dom:
        return {
            "id": "domain_age_whois",
            "passed": True,
            "severity": "info",
            "reason": "No hostname to evaluate.",
            "details": {"url": target_url},
        }

    res, err = await domain_intel.lookup(reg_dom)
    if err or res is None:
        return {
            "id": "domain_age_whois",
            "passed": True,  # do not penalize if we couldn't get data at all
            "severity": "info",
            "reason": "Domain age unavailable.",
            "details": {"domain": reg_dom, "error": err},
        }

    now = _now_utc()
    age_days = (now - res.created).days if res.created else None
    exp_days = (res.expires - now).days if res.expires else None

    # Thresholds (env-tunable)
    AGE_FAIL_14 = int(os.getenv("AGE_FAIL_LT14", "14"))
    AGE_FAIL_30 = int(os.getenv("AGE_FAIL_LT30", "30"))
    AGE_WARN_90 = int(os.getenv("AGE_WARN_LT90", "90"))
    EXP_WARN_7 = int(os.getenv("EXP_WARN_LT7", "7"))
    EXP_WARN_30 = int(os.getenv("EXP_WARN_LT30", "30"))

    passed = True
    severity = "info"
    reasons: List[str] = []

    if age_days is None:
        reasons.append("Creation date missing.")
    else:
        if age_days < AGE_FAIL_14:
            passed = False; severity = "high"
            reasons.append(f"Very young domain ({age_days} days).")
        elif age_days < AGE_FAIL_30:
            passed = False; severity = "high"
            reasons.append(f"Young domain ({age_days} days, <{AGE_FAIL_30}).")
        elif age_days < AGE_WARN_90:
            severity = "warning"
            reasons.append(f"Recently registered ({age_days} days, <{AGE_WARN_90}).")
        else:
            reasons.append(f"Established domain ({age_days} days).")

    if exp_days is not None:
        if exp_days < EXP_WARN_7:
            severity = "high" if not passed else "warning"
            reasons.append(f"Registration expires very soon ({exp_days} days).")
        elif exp_days < EXP_WARN_30:
            if severity != "high":
                severity = "warning"
            reasons.append(f"Registration expires soon ({exp_days} days).")

    return {
        "id": "domain_age_whois",
        "passed": passed,
        "severity": severity,
        "reason": "; ".join(reasons) if reasons else "No anomalies detected.",
        "details": {
            "domain": res.domain,
            "created": res.created.isoformat() if res.created else None,
            "expires": res.expires.isoformat() if res.expires else None,
            "registrar": res.registrar,
            "age_days": age_days,
            "days_to_expiry": exp_days,
            "source": res.source,
        },
    }

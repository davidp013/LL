# server/reputation.py
# LegalLens — Threat-feed reputation loader & matcher
# Loads multiple community feeds, caches results, exposes match()/stats()/reload()

from __future__ import annotations
import asyncio
import csv
import logging
import os
import random
from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Set, Tuple, List
from urllib.parse import urlparse

import httpx

log = logging.getLogger("reputation")

# ---------------- Feeds ---------------- #

@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    kind: str         # "urls" | "hosts"
    parser: str       # name of parser in _PARSERS


def _phishtank_url() -> Optional[str]:
    """
    PhishTank: CSV of currently 'online-valid' phish.
    If env PHISHTANK_API_KEY is set, use authenticated CSV; else fall back to public CSV.
    Docs: https://phishtank.org/developer_info.php
    """
    key = os.getenv("PHISHTANK_API_KEY", "").strip()
    base = "https://data.phishtank.com/data"
    if key:
        return f"{base}/{key}/online-valid.csv"
    return f"{base}/online-valid.csv"  # unauthenticated (rate-limited but fine as best-effort)


FEEDS: Tuple[Feed, ...] = (
    # OpenPhish Community feed (URLs) — curated & widely trusted.
    Feed(
        name="OpenPhish (urls)",
        url="https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
        kind="urls",
        parser="parse_simple_urls",
    ),
    # Phishing Army blocklist (domains + some URLs) — community maintained.
    Feed(
        name="Phishing Army (urls/domains)",
        url="https://phishing.army/download/phishing_army_blocklist.txt",
        kind="urls",
        parser="parse_simple_urls",
    ),
    # URLhaus hostfile (hosts only) — from abuse.ch (active malware infrastructure).
    Feed(
        name="URLhaus (hosts)",
        url="https://urlhaus.abuse.ch/downloads/hostfile/",
        kind="hosts",
        parser="parse_urlhaus_hosts",
    ),
    # URLhaus CSV of online URLs (active campaigns).
    Feed(
        name="URLhaus (csv_online urls)",
        url="https://urlhaus.abuse.ch/downloads/csv_online/",
        kind="urls",
        parser="parse_urlhaus_csv_urls",
    ),
    # PhishTank CSV (urls) — optional API key improves reliability (rate limits).
    Feed(
        name="PhishTank (csv urls)",
        url=_phishtank_url() or "",
        kind="urls",
        parser="parse_phishtank_csv",
    ),
)

# -------------- Parsers --------------- #

def parse_simple_urls(text: str) -> Tuple[Set[str], Set[str]]:
    """
    Accepts newline-delimited URLs or plain domains.
    Returns (hosts, urls). Lines starting with '#' are ignored.
    """
    hosts, urls = set(), set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # Strip typical hostfile IP prefix if someone mixes formats
        if line.startswith(("0.0.0.0 ", "127.0.0.1 ")):
            line = line.split(maxsplit=1)[1].strip() if " " in line else ""
            if not line:
                continue

        if line.startswith(("http://", "https://")):
            urls.add(line)
            try:
                p = urlparse(line)
                if p.hostname:
                    hosts.add(p.hostname.lower().rstrip("."))
            except Exception:
                pass
        else:
            # bare domain
            host = line.split()[0].lower().rstrip(".")
            if host:
                hosts.add(host)
    return hosts, urls


def parse_urlhaus_hosts(text: str) -> Tuple[Set[str], Set[str]]:
    """
    Parses URLhaus hostfile (usually '0.0.0.0 domain.tld' lines).
    Returns (hosts, empty_urls_set).
    """
    hosts = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("0.0.0.0", "127.0.0.1")):
            parts = line.split()
            if len(parts) >= 2:
                hosts.add(parts[1].lower().rstrip("."))
        else:
            hosts.add(line.lower().rstrip("."))
    return hosts, set()


def parse_urlhaus_csv_urls(text: str) -> Tuple[Set[str], Set[str]]:
    """
    Parses URLhaus CSV (e.g., /downloads/csv_online/).
    Columns: id, dateadded, url, url_status, threat, tags, urlhaus_link, reporter
    We extract the 'url' column.
    """
    hosts, urls = set(), set()
    filtered_lines: List[str] = [ln for ln in text.splitlines() if ln and not ln.startswith("#")]
    if not filtered_lines:
        return hosts, urls

    reader = csv.reader(filtered_lines)
    header = next(reader, None)
    url_idx = 2
    if header and "url" in [h.strip().lower() for h in header]:
        for i, h in enumerate(header):
            if h.strip().lower() == "url":
                url_idx = i
                break
    else:
        # header might actually be a row; handle it
        if header and len(header) > url_idx:
            u0 = header[url_idx].strip()
            if u0.startswith(("http://", "https://")):
                urls.add(u0)
                try:
                    ph = urlparse(u0).hostname
                    if ph:
                        hosts.add(ph.lower().rstrip("."))
                except Exception:
                    pass
        header = None

    for row in reader:
        try:
            if len(row) <= url_idx:
                continue
            u = row[url_idx].strip()
            if not u or not u.startswith(("http://", "https://")):
                continue
            urls.add(u)
            p = urlparse(u)
            if p.hostname:
                hosts.add(p.hostname.lower().rstrip("."))
        except Exception:
            continue
    return hosts, urls


def parse_phishtank_csv(text: str) -> Tuple[Set[str], Set[str]]:
    """
    Parses PhishTank online-valid.csv (optionally authenticated).
    CSV columns: phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target
    We extract 'url'.
    """
    hosts, urls = set(), set()
    reader = csv.reader(text.splitlines())
    header_checked = False
    for row in reader:
        if not header_checked:
            header_checked = True
            if row and any(cell.lower() == "url" for cell in row):
                continue  # skip header
        try:
            # Heuristic: if at least 2 cols, column 1 is 'url'
            u = row[1].strip() if len(row) >= 2 else (row[0].strip() if row else "")
            if not u or not u.startswith(("http://", "https://")):
                continue
            urls.add(u)
            p = urlparse(u)
            if p.hostname:
                hosts.add(p.hostname.lower().rstrip("."))
        except Exception:
            continue
    return hosts, urls


_PARSERS = {
    "parse_simple_urls": parse_simple_urls,
    "parse_urlhaus_hosts": parse_urlhaus_hosts,
    "parse_urlhaus_csv_urls": parse_urlhaus_csv_urls,
    "parse_phishtank_csv": parse_phishtank_csv,
}

# --------- ThreatFeedReputation -------- #

class ThreatFeedReputation:
    """
    Periodically loads reputation feeds and offers O(1) lookups with
    subdomain-aware host matching and exact URL matching.

    Policy implemented in match():
      - Exact URL match → harmful (decision='url_block')
      - Host match + (young domain OR forms/mixed OR lookalike) → harmful (decision='host_escalated')
      - Host match only → caution (decision='host_warn')
    """
    def __init__(
        self,
        feeds: Iterable[Feed] = FEEDS,
        refresh_seconds: Optional[int] = None,
    ):
        # Filter out disabled/empty feeds (e.g., PhishTank URL couldn't be built)
        self._feeds: Tuple[Feed, ...] = tuple(f for f in feeds if f.url)

        # Configurable refresh (default 6h) + small jitter to avoid synch refetches.
        base_refresh = refresh_seconds or int(os.getenv("THREAT_REFRESH_SEC", 6 * 60 * 60))
        jitter = random.uniform(0.85, 1.15)  # ±15%
        self._refresh_seconds = max(300, int(base_refresh * jitter))

        self._hosts: Set[str] = set()
        self._urls: Set[str] = set()
        self._errors: Dict[str, str] = {}
        self._lock = asyncio.Lock()
        self._bg_task: Optional[asyncio.Task] = None

        # Policy dials (env-tunable)
        self._young_days_thresh = int(os.getenv("AGE_FAIL_LT30", "30"))

    # ----- Public API -----

    async def start(self) -> None:
        """Initial load + start background refresher."""
        await self.reload()
        if self._bg_task is None:
            self._bg_task = asyncio.create_task(self._refresher())
            log.info("Reputation refresher started (interval ~%ss)", self._refresh_seconds)

    async def stop(self) -> None:
        if self._bg_task:
            self._bg_task.cancel()
            try:
                await self._bg_task
            except asyncio.CancelledError:
                pass
            self._bg_task = None

    async def reload(self) -> None:
        """Force a reload now."""
        async with self._lock:
            hosts, urls, errors = await self._load_all()
            self._hosts, self._urls, self._errors = hosts, urls, errors
            log.info(
                "[TOTAL] %d hosts, %d urls aggregated from %d feeds",
                len(self._hosts), len(self._urls), len(self._feeds)
            )

    def match(self, url: str, context: Optional[Dict[str, object]] = None) -> Dict[str, Optional[object]]:
        """
        Check a URL against loaded reputation data and apply product policy.

        Args:
          url: page URL to check
          context (optional): lightweight signals to enable host-hit escalation:
              {
                "domain_age_days": int|None,
                "forms": {"has_forms": bool, "has_sensitive": bool} | None,
                "transport": {
                    "mixed_content": bool,
                    "mixed_active": bool,
                    "mixed_passive": bool
                } | None,
                "lookalike": bool | {"severity": "high"|"warning"|...}
              }

        Returns dict with:
          bad: bool
          matched_host: str|None
          matched_url: str|None
          reason: str|None
          decision: "url_block" | "host_escalated" | "host_warn" | None
          signals: { "url_listed": bool, "host_listed": bool, "escalated": bool }
        """
        # Parse URL safely
        try:
            p = urlparse(url)
        except Exception:
            return {"bad": False, "matched_host": None, "matched_url": None, "reason": None,
                    "decision": None, "signals": {"url_listed": False, "host_listed": False, "escalated": False}}

        host = (p.hostname or "").lower()
        if not host:
            return {"bad": False, "matched_host": None, "matched_url": None, "reason": None,
                    "decision": None, "signals": {"url_listed": False, "host_listed": False, "escalated": False}}

        # 1) Exact URL match → immediate harmful
        if url in self._urls:
            return {
                "bad": True,
                "matched_host": host,
                "matched_url": url,
                "reason": "Listed URL in threat feeds",
                "decision": "url_block",
                "signals": {"url_listed": True, "host_listed": False, "escalated": True},
            }

        # 2) Host / subdomain match
        host_listed = self._host_is_listed(host)
        if not host_listed:
            return {"bad": False, "matched_host": None, "matched_url": None, "reason": None,
                    "decision": None, "signals": {"url_listed": False, "host_listed": False, "escalated": False}}

        # 3) Host is listed — evaluate escalation based on context
        escalated = self._should_escalate_host_hit(context or {})
        if escalated:
            return {
                "bad": True,
                "matched_host": host,
                "matched_url": None,
                "reason": "Listed host in threat feeds (escalated by risk signals)",
                "decision": "host_escalated",
                "signals": {"url_listed": False, "host_listed": True, "escalated": True},
            }
        else:
            # soft/warn
            return {
                "bad": False,  # keep overall 'bad' False so caller can show interstitial/warn, not hard block
                "matched_host": host,
                "matched_url": None,
                "reason": "Listed host in threat feeds",
                "decision": "host_warn",
                "signals": {"url_listed": False, "host_listed": True, "escalated": False},
            }

    def stats(self) -> Dict[str, object]:
        return {
            "hosts": len(self._hosts),
            "urls": len(self._urls),
            "feeds": [f.name for f in self._feeds],
            "errors": self._errors,
        }

    # ----- Internals -----

    def _should_escalate_host_hit(self, ctx: Dict[str, object]) -> bool:
        """
        Decide if a host-only feed hit should escalate to 'harmful'.
        Escalate if ANY of:
          - Young domain: domain_age_days is not None and < self._young_days_thresh
          - Forms on page (especially has_sensitive)
          - Mixed content (active/passive flag true)
          - Lookalike flag present (bool True or severity 'high'/'warning')
        """
        # domain age
        try:
            age_days = ctx.get("domain_age_days", None)
            if isinstance(age_days, int) and age_days < self._young_days_thresh:
                return True
        except Exception:
            pass

        # forms
        try:
            forms = ctx.get("forms") or {}
            if bool(forms.get("has_sensitive")) or bool(forms.get("has_forms")):
                return True
        except Exception:
            pass

        # mixed content
        try:
            tr = ctx.get("transport") or {}
            if bool(tr.get("mixed_active")) or bool(tr.get("mixed_content")) or bool(tr.get("mixed_passive")):
                return True
        except Exception:
            pass

        # lookalike
        try:
            lk = ctx.get("lookalike")
            if isinstance(lk, bool) and lk:
                return True
            if isinstance(lk, dict):
                sev = str(lk.get("severity", "")).lower()
                if sev in ("high", "warning"):
                    return True
        except Exception:
            pass

        return False

    async def _refresher(self) -> None:
        while True:
            try:
                await asyncio.sleep(self._refresh_seconds)
                await self.reload()
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.error("Periodic refresh failed: %s", e)

    async def _load_all(self) -> Tuple[Set[str], Set[str], Dict[str, str]]:
        hosts: Set[str] = set()
        urls: Set[str] = set()
        errors: Dict[str, str] = {}

        headers = {
            "User-Agent": "LegalLens/0.1 (+https://legallens.local)",
            "Accept-Encoding": "gzip, deflate, br",
        }
        timeout = httpx.Timeout(30.0, read=30.0, connect=10.0)
        async with httpx.AsyncClient(follow_redirects=True, timeout=timeout, headers=headers) as client:
            for feed in self._feeds:
                try:
                    txt = await self._fetch_text(client, feed.url)
                    parser = _PARSERS[feed.parser]
                    h, u = parser(txt)
                    hosts |= h
                    urls |= u
                    log.info("Loaded %d hosts, %d urls from %s (%s)", len(h), len(u), feed.name, feed.url)
                except Exception as e:
                    msg = str(e)
                    log.error("Fetch/parse failed for %s: %s", feed.name, msg)
                    errors[feed.name] = msg

        # Normalize
        hosts = {h.rstrip(".").lower() for h in hosts if h}
        urls = {u.strip() for u in urls if u}
        return hosts, urls, errors

    async def _fetch_text(self, client: httpx.AsyncClient, url: str) -> str:
        r = await client.get(url)
        r.raise_for_status()
        return r.text

    def _host_is_listed(self, host: str) -> bool:
        """
        True if host or any parent domain is in the block set.
        Example: 'a.b.bad.com' → checks 'a.b.bad.com', 'b.bad.com', 'bad.com'
        """
        if host in self._hosts:
            return True
        parts = host.split(".")
        for i in range(1, len(parts)):
            candidate = ".".join(parts[i:])
            if candidate in self._hosts:
                return True
        return False


# Singleton instance to import in app
reputation = ThreatFeedReputation()

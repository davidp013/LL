# server/redirect_policy.py
# LegalLens — Redirect-chain threat policy
#
# Rules (simple words):
# - Final page decides verdict/score.
# - If FINAL url/host is in feeds -> harmful (hard-fail).
# - If ANY HOP has an EXACT-URL match in feeds -> soft-block interstitial (user can continue).
# - If ANY HOP has only a HOST match in feeds -> warn only (no block, no score).
# - Known benign redirectors (allowlist) don't warn on host-only hits.
#
# This module inspects an optional redirect_chain: [url0 (original), url1, ..., urlN (final)].

from __future__ import annotations
from dataclasses import dataclass
from typing import List, Dict, Optional
from urllib.parse import urlparse

from .reputation import reputation

# Conservative allowlist for benign redirectors/parking/CDNs.
ALLOWLIST_HOSTS = {
    # Social/shorteners
    "t.co", "bit.ly", "tinyurl.com", "l.facebook.com", "lm.facebook.com", "lnkd.in", "linktr.ee",
    # Parking/marketplaces
    "godaddy.com", "www.godaddy.com", "sedo.com", "afternic.com", "dan.com", "namecheapmarketplace.com",
    # Common CDNs / IDPs / edges (host-only warnings would be noisy)
    "cdn.cloudflare.net", "cloudfront.net", "akamaihd.net", "akamai.net", "edgesuite.net",
    "fastly.net", "edgekey.net", "azureedge.net", "gstatic.com", "googleusercontent.com",
}

@dataclass
class HopHit:
    url: str
    host: str
    match_type: str  # "url" or "host"
    reason: str

@dataclass
class RedirectAssessment:
    decision: str  # "ok" | "final_block" | "hop_soft_block"
    reason: str
    hop_exact: Optional[HopHit]
    hop_host_warnings: List[HopHit]

def _host(u: str) -> str:
    try:
        return (urlparse(u).hostname or "").lower().strip(".")
    except Exception:
        return ""

def evaluate_redirect_chain(final_url: str, redirect_chain: Optional[List[str]]) -> RedirectAssessment:
    """
    Evaluate the redirect chain according to policy. This does NOT handle domain age;
    it only evaluates threat-feed matches.

    Returns RedirectAssessment with:
      - decision: "ok" | "final_block" | "hop_soft_block"
      - reason: short text
      - hop_exact: the hop with exact-URL hit (if any)
      - hop_host_warnings: list of host-only hits on hops (filtered by allowlist)
    """
    # Normalize chain
    chain = list(redirect_chain or [])
    if not chain:
        chain = [final_url]
    if chain[-1] != final_url:
        chain.append(final_url)

    # --- 1) Final page decides verdict (hard-fail on host or url) ---
    f_hit = reputation.match(final_url)
    if f_hit.get("bad"):
        return RedirectAssessment(
            decision="final_block",
            reason=f"Final page listed in threat feeds: {f_hit.get('reason')}",
            hop_exact=None,
            hop_host_warnings=[],
        )

    # --- 2) Intermediates: look for exact-URL hits (soft-block) and host-only warnings ---
    hop_exact: Optional[HopHit] = None
    hop_host_warnings: List[HopHit] = []

    # All but the final
    for hop_url in chain[:-1]:
        h = reputation.match(hop_url)
        if not h.get("bad"):
            continue

        host = _host(hop_url)
        # Exact URL hit?
        if h.get("matched_url"):
            hop_exact = HopHit(
                url=hop_url,
                host=host,
                match_type="url",
                reason="Exact malicious URL in redirect chain",
            )
            # We still finish scanning to collect warnings, but decision becomes soft-block.
        else:
            # Host-only hit: warn unless allowlisted
            if host and host not in ALLOWLIST_HOSTS:
                hop_host_warnings.append(
                    HopHit(
                        url=hop_url,
                        host=host,
                        match_type="host",
                        reason="Redirect passed through a listed host",
                    )
                )

    if hop_exact:
        return RedirectAssessment(
            decision="hop_soft_block",
            reason=f"Redirect chain includes an exact malicious URL: {hop_exact.url}",
            hop_exact=hop_exact,
            hop_host_warnings=hop_host_warnings,
        )

    # No blocking conditions
    return RedirectAssessment(
        decision="ok",
        reason="No blocking matches in redirect chain",
        hop_exact=None,
        hop_host_warnings=hop_host_warnings,
    )

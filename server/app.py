# app.py
import os
import json
import time
import logging
from typing import List, Optional, Dict, Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

# --- Local modules (same package) ---
# DB/CACHE IMPORTS — DISABLED
# from .db import DB
# from .cache_lru import LRUCache
# from .versions import get_versions
# from .url_utils import canonicalize_url

from .models import SignalBundle, ScoreResponse
from .score_engine import score as score_fn
from .reputation import reputation
from .domaininfo import domain_age_check, _registrable_domain
from .redirect_policy import evaluate_redirect_chain
from .lookalike import LookalikeIndex  # ← NEW

# ---------- Logging ----------
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger("app")

# ---------- FastAPI ----------
app = FastAPI(title="LegalLens Server")

# ---------- Singletons ----------
# DB / CACHE SINGLETONS — DISABLED
# DBH = DB("data/ll.db")
# LRU = LRUCache(maxsize=int(os.getenv("LL_LRU_SIZE", "3000")))
# VERS = get_versions()

LOOK = LookalikeIndex()  # ← NEW

# Rules/version: if you already have RULE_VERSION, use it; else set 1
try:
    RULE_VERSION = int(os.environ.get("LL_RULE_VERSION", "1"))
except Exception:
    RULE_VERSION = 1

# --- CORS for local dev (tighten later) ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# =============================
# Env-tunable weights & caps
# =============================
# Bucket caps (guard-rails)
HIGH_CAP = int(os.getenv("HIGH_BUCKET_CAP", "60"))
MED_CAP  = int(os.getenv("MED_BUCKET_CAP",  "40"))
LOW_CAP  = int(os.getenv("LOW_BUCKET_CAP",  "15"))

# HTTP + forms
HTTP_SENSITIVE_FORM = int(os.getenv("HTTP_SENSITIVE_FORM", "60"))  # no HTTPS & sensitive forms
HTTP_INFO_ONLY      = int(os.getenv("HTTP_INFO_ONLY", "20"))       # no HTTPS & no sensitive forms

# Mixed content (active vs passive)
MIXED_ACTIVE  = int(os.getenv("MIXED_ACTIVE",  "20"))  # script/iframe over http on https page
MIXED_PASSIVE = int(os.getenv("MIXED_PASSIVE", "10"))  # images/audio/video/link over http on https

# HSTS
NO_HSTS = int(os.getenv("NO_HSTS", "5"))               # keep light; common on legit sites

# Domain age / expiry (WHOIS/RDAP)
AGE_SCORE_LT14    = int(os.getenv("AGE_SCORE_LT14",   "35"))  # <14 days (High)
AGE_SCORE_14_29   = int(os.getenv("AGE_SCORE_14_29",  "25"))  # 14–29 (Med)
AGE_SCORE_30_89   = int(os.getenv("AGE_SCORE_30_89",  "10"))  # 30–89 (Low)
AGE_SCORE_EXP_LT7 = int(os.getenv("AGE_SCORE_EXP_LT7","5"))   # expires <7d (Low)
AGE_SCORE_EXP_LT30= int(os.getenv("AGE_SCORE_EXP_LT30","3"))  # expires <30d (Low)

# Lookalike weight (added to High bucket when detected)
LOOKALIKE_POINTS = int(os.getenv("LOOKALIKE_POINTS", "20"))

# Thresholds (domain/expiry)
AGE_FAIL_LT14 = int(os.getenv("AGE_FAIL_LT14", "14"))
AGE_FAIL_LT30 = int(os.getenv("AGE_FAIL_LT30", "30"))
AGE_WARN_LT90 = int(os.getenv("AGE_WARN_LT90", "90"))
EXP_WARN_LT7  = int(os.getenv("EXP_WARN_LT7",  "7"))
EXP_WARN_LT30 = int(os.getenv("EXP_WARN_LT30", "30"))

# Verdict thresholds
YELLOW_MIN = int(os.getenv("YELLOW_MIN", "20"))
RED_MIN    = int(os.getenv("RED_MIN",    "50"))

# =============================
# Startup / Shutdown
# =============================
@app.on_event("startup")
async def startup_event():
    await reputation.start()
    app.state.rep = reputation
    # Start lookalike index
    try:
        await LOOK.start()
        app.state.look = LOOK
        log.info("Lookalike index started.")
    except Exception as e:
        log.error("Lookalike start failed: %s", e)
        app.state.look = None
    log.info("Startup complete.")

@app.on_event("shutdown")
async def shutdown_event():
    await reputation.stop()
    try:
        if getattr(app.state, "look", None):
            await app.state.look.stop()
    except Exception:
        pass
    log.info("Shutdown complete.")

# =============================
# Debug/admin endpoints
# =============================
@app.get("/reputation/status")
def reputation_status():
    rep = getattr(app.state, "rep", None)
    return rep.stats() if rep else {"error": "rep service not ready"}

@app.post("/reputation/reload")
async def reputation_reload():
    rep = getattr(app.state, "rep", None)
    if rep is None:
        return {"error": "rep service not ready"}
    await rep.reload()
    return {"ok": True, **rep.stats()}

# ---- NEW: lookalike admin ----
@app.get("/lookalike/status")
def lookalike_status():
    lk = getattr(app.state, "look", None)
    return lk.stats() if lk else {"error": "lookalike not ready"}

@app.post("/lookalike/reload")
async def lookalike_reload():
    lk = getattr(app.state, "look", None)
    if lk is None:
        return {"error": "lookalike not ready"}
    await lk.reload()
    return {"ok": True, **lk.stats()}

@app.get("/domaininfo/check")
async def domaininfo_check(url: str):
    return await domain_age_check(url)

# =============================
# Helpers
# =============================
def _bool(val, default=False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    s = str(val).strip().lower()
    return s in ("1", "true", "yes", "y")

def _getattr_safe(obj, path: str, default=None):
    cur = obj
    for part in path.split("."):
        if cur is None:
            return default
        cur = getattr(cur, part, None)
    return default if cur is None else cur

def _cap(value: int, cap: int) -> int:
    return value if value <= cap else cap

def _score_to_verdict(score: int, reasons: List[str]) -> str:
    joined = " ".join(reasons).lower()
    if "tls fatal" in joined or "invalid cert" in joined or "phishing" in joined:
        return "harmful"
    if score >= RED_MIN:
        return "harmful"
    if score >= YELLOW_MIN:
        return "caution"
    return "safe"

def _ttl_from_criteria(criteria: list[dict]) -> int:
    # Defaults
    CLEAN_TTL = 24 * 3600
    ttl = CLEAN_TTL
    for c in (criteria or []):
        txt = json.dumps(c).lower()
        if ("threat" in txt or "feed" in txt or "urlhaus" in txt or "openphish" in txt or "phishtank" in txt):
            ttl = min(ttl, 15 * 60)
        if ("recently bad" in txt or "recent" in txt):
            ttl = min(ttl, 14 * 24 * 3600)
        if ("domain_age" in txt or "whois" in txt):
            if any(k in txt for k in ["<14", "young", "new", "30"]):
                ttl = min(ttl, 1 * 3600)
            else:
                ttl = min(ttl, 6 * 3600)
        if ("tls" in txt or "certificate" in txt or "hsts" in txt or "mixed" in txt):
            ttl = min(ttl, 12 * 3600)
        if ("lookalike" in txt):
            ttl = min(ttl, 24 * 3600)
        if isinstance(c, dict) and "ttl_hint_sec" in c:
            try:
                ttl = min(ttl, int(c["ttl_hint_sec"]))
            except Exception:
                pass
    return max(ttl, 5 * 60)  # never below 5m

def _dedupe(items: List[str]) -> List[str]:
    seen = set()
    out = []
    for s in items:
        if not s:
            continue
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out

def domain_rit_source(crit: dict) -> Optional[str]:
    try:
        return (crit.get("details") or {}).get("source")
    except Exception:
        return None

def domain_rit_reason(crit: dict) -> str:
    try:
        return crit.get("reason") or ""
    except Exception:
        return ""

def _breakdown_from_cached(criteria: List[Dict[str, Any]], bundle: SignalBundle) -> List[Dict[str, Any]]:
    """
    Build a lightweight 'Details' breakdown for cache hits using current bundle
    transport flags + cached criteria (no external calls).
    NOTE: with DB/cache disabled, this helper is effectively unused on hot path.
    """
    rows: List[Dict[str, Any]] = []

    https = _bool(_getattr_safe(bundle, "transport.https"), False)
    cert  = _getattr_safe(bundle, "transport.cert", {}) or {}
    cert_valid = True if not isinstance(cert, dict) else _bool(cert.get("valid"), True)
    mixed = _bool(_getattr_safe(bundle, "transport.mixed_content"), False)
    mixed_active  = _bool(_getattr_safe(bundle, "transport.mixed_active"), False)
    mixed_passive = _bool(_getattr_safe(bundle, "transport.mixed_passive"), False)
    hsts = _getattr_safe(bundle, "transport.hsts", None)

    if not https:
        rows.append({"id":"transport_http","label":"No HTTPS","points":10,"note":"Page not loaded over HTTPS."})
    if https and not cert_valid:
        rows.append({"id":"cert_invalid","label":"Invalid certificate","points":10,"note":"TLS certificate invalid."})
    if https and (mixed or mixed_active or mixed_passive):
        rows.append({"id":"mixed_content","label":"Mixed content","points":5,"note":"HTTP subresources on HTTPS page."})
    if https and (hsts is False):
        rows.append({"id":"no_hsts","label":"No HSTS","points":5,"note":"Strict-Transport-Security header not present."})

    for c in criteria or []:
        cid = c.get("id","")
        if not cid:
            continue
        if any(r["id"] == cid for r in rows):
            continue
        rows.append({
            "id": cid,
            "label": (c.get("label") or cid.replace("_"," ").title()),
            "points": 0,
            "note": c.get("reason","")
        })
    return rows

# =============================
# Core scoring with buckets
# =============================
async def _compute_full_score(bundle: SignalBundle, request: Request) -> Dict[str, Any]:
    # Optional fields the extension may send:
    try:
        raw = await request.json()
    except Exception:
        raw = {}
    original_url: Optional[str] = raw.get("original_url")
    redirect_chain: Optional[List[str]] = raw.get("redirect_chain")

    final_url = bundle.url
    chain = redirect_chain or ([original_url, final_url] if original_url else [final_url])

    # ---- DB/CACHE READ-THROUGH — DISABLED ----
    # canonical_url, url_hash, host_puny, registrable = canonicalize_url(final_url)
    # dep_versions = VERS.copy() if isinstance(VERS, dict) else get_versions()
    # dep_versions["rule"] = RULE_VERSION
    #
    # cached = LRU.get(url_hash, dep_versions)
    # if cached:
    #     log.debug("LRU cache HIT for %s", canonical_url)
    #     basic_rows = _breakdown_from_cached(cached.get("criteria", []), bundle)
    #     return {
    #         "verdict": cached["verdict"],
    #         "score": cached["score"],
    #         "top_reasons": cached.get("top_reasons", []),
    #         "criteria": cached.get("criteria", []),
    #         "interstitial": None,
    #         "breakdown": basic_rows,
    #         "buckets": {"high": 0, "medium": 0, "low": 0},
    #     }
    #
    # row = DBH.get_score_cache(url_hash)
    # if row and row.get("dep_versions") == dep_versions:
    #     log.debug("SQLite cache HIT for %s", canonical_url)
    #     LRU.set(url_hash, row, row["expires_at"], dep_versions)
    #     basic_rows = _breakdown_from_cached(row.get("criteria", []), bundle)
    #     return {
    #         "verdict": row["verdict"],
    #         "score": row["score"],
    #         "top_reasons": row.get("top_reasons", []),
    #         "criteria": row.get("criteria", []),
    #         "interstitial": None,
    #         "breakdown": basic_rows,
    #         "buckets": {"high": 0, "medium": 0, "low": 0},
    #     }

    # -------- Redirect-chain policy (feeds) --------
    chain_result = evaluate_redirect_chain(final_url, chain)

    # Final hard-fail (block immediately)
    if chain_result.decision == "final_block":
        breakdown = [{
            "id": "threat_feed_final",
            "label": "Threat feed (final destination)",
            "points": 100,
            "note": chain_result.reason,
        }]
        payload = {
            "verdict": "harmful",
            "score": 100,
            "top_reasons": [chain_result.reason],
            "criteria": [{
                "id": "threat_feed_final",
                "passed": False,
                "severity": "hard-fail",
                "reason": chain_result.reason,
                "details": {"url": final_url},
            }],
            "interstitial": None,
            "breakdown": breakdown,
            "buckets": {"high": 60, "medium": 40, "low": 0},
        }
        log.info("[score] %s total=%s breakdown=%s reasons=%s",
                 final_url, payload["score"],
                 [(i["id"], i["points"]) for i in payload["breakdown"]],
                 payload["top_reasons"][:3])
        return payload

    # Soft-block interstitial for exact-URL hop hit (no points)
    interstitial: Optional[Dict[str, Any]] = None
    criteria: List[Dict[str, Any]] = []
    top_reasons: List[str] = []

    if chain_result.decision == "hop_soft_block" and chain_result.hop_exact:
        interstitial = {
            "type": "threat_feed_exact_hop",
            "allow_continue": True,
            "reason": chain_result.reason,
            "hop_url": chain_result.hop_exact.url,
            "hop_host": chain_result.hop_exact.host,
        }
        criteria.append({
            "id": "threat_feed_hop_exact",
            "passed": False,
            "severity": "hard-fail",
            "reason": chain_result.reason,
            "details": {"hop_url": chain_result.hop_exact.url, "hop_host": chain_result.hop_exact.host},
        })
        top_reasons.append(chain_result.reason)

    # Host-only hop hits -> WARN (no score)
    for w in chain_result.hop_host_warnings:
        criteria.append({
            "id": "threat_feed_hop_host",
            "passed": True,
            "severity": "warning",
            "reason": w.reason,
            "details": {"hop_url": w.url, "hop_host": w.host},
        })

    # -------- TLS fatal reflection (treat as hard-fail in UI) --------
    https = _bool(_getattr_safe(bundle, "transport.https"), False)
    cert  = _getattr_safe(bundle, "transport.cert", {}) or {}
    cert_valid = True if not isinstance(cert, dict) else _bool(cert.get("valid"), True)
    if https and cert and not cert_valid:
        reason = "TLS fatal: invalid/expired certificate"
        payload = {
            "verdict": "harmful",
            "score": 100,
            "top_reasons": [reason],
            "criteria": criteria + [{
                "id": "tls_fatal",
                "passed": False,
                "severity": "hard-fail",
                "reason": reason,
                "details": {"https": https, "cert_valid": cert_valid},
            }],
            "interstitial": interstitial,
            "breakdown": [{
                "id": "tls_fatal",
                "label": "TLS fatal (invalid/expired certificate)",
                "points": 100,
                "note": reason,
            }],
            "buckets": {"high": 60, "medium": 40, "low": 0},
        }
        log.info("[score] %s total=%s breakdown=%s reasons=%s",
                 final_url, payload["score"],
                 [(i["id"], i["points"]) for i in payload["breakdown"]],
                 payload["top_reasons"][:3])
        return payload

    # -------- Domain age (FINAL only; compute age/expiry first) --------
    domain_crit_final = await domain_age_check(final_url)
    criteria.append(domain_rit := domain_crit_final)
    if domain_rit.get("severity") in ("warning", "high"):
        top_reasons.append(domain_rit_reason(domain_rit))

    # Extract values for bucketing
    details = domain_crit_final.get("details") or {}
    age_days = details.get("age_days")
    exp_days = details.get("days_to_expiry")

    # -------- Lookalike detection (Stage A+B) --------
    look = getattr(app.state, "look", None)
    if look is not None:
        try:
            lk = look.match(final_url)
            if lk.get("is_lookalike"):
                # Score contribution (high bucket) + criterion
                # Tunable via LOOKALIKE_POINTS (default 20)
                top_reasons.append(f"Possible lookalike of {lk.get('target')}")
                criteria.append({
                    "id": "lookalike",
                    "passed": False,
                    "severity": "warning",  # keep as warning; score bump pushes verdict if other issues exist
                    "reason": f"Looks like {lk.get('target')} (score {lk.get('score')})",
                    "details": {"candidates": lk.get("candidates", [])},
                })
                # Defer bucket sums until we compute them below
                lookalike_bump = LOOKALIKE_POINTS
            else:
                lookalike_bump = 0
        except Exception as e:
            log.warning("lookalike match failed: %s", e)
            lookalike_bump = 0
    else:
        lookalike_bump = 0

    # -------- Bucketed scoring --------
    bucket_high = 0
    bucket_med  = 0
    bucket_low  = 0

    # (1) HTTP + forms
    if not https:
        forms = _getattr_safe(bundle, "dom.forms")
        has_forms = _bool(getattr(forms, "has_forms", False), False) if forms is not None else False
        has_sensitive = _bool(getattr(forms, "has_sensitive", False), False) if forms is not None else False

        if has_sensitive:
            bucket_high += HTTP_SENSITIVE_FORM
            top_reasons.append("Forms over HTTP (sensitive fields)")
        else:
            bucket_high += HTTP_INFO_ONLY
            top_reasons.append("No HTTPS on page")

    # (2) Mixed content (active vs passive) — only meaningful if https main page
    if https:
        mixed_active  = _bool(_getattr_safe(bundle, "transport.mixed_active"), False)
        mixed_passive = _bool(_getattr_safe(bundle, "transport.mixed_passive"), False)
        mixed_flag    = _bool(_getattr_safe(bundle, "transport.mixed_content"), False)

        if mixed_active or (mixed_flag and not mixed_passive):
            bucket_med += MIXED_ACTIVE
            top_reasons.append("Mixed content (active)")
        elif mixed_passive or mixed_flag:
            bucket_med += MIXED_PASSIVE
            top_reasons.append("Mixed content (passive)")

    # (3) HSTS (only check on https pages)
    hsts = _getattr_safe(bundle, "transport.hsts", None)
    if https and hsts is False:
        bucket_low += NO_HSTS
        top_reasons.append("No HSTS policy")

    # (4) Domain age — bucketed
    if isinstance(age_days, int):
        if age_days < AGE_FAIL_LT14:
            bucket_high += AGE_SCORE_LT14
        elif age_days < AGE_FAIL_LT30:
            bucket_med += AGE_SCORE_14_29
        elif age_days < AGE_WARN_LT90:
            bucket_low += AGE_SCORE_30_89

    # (5) Expiry soon — low bucket only
    if isinstance(exp_days, int):
        if exp_days < EXP_WARN_LT7:
            bucket_low += AGE_SCORE_EXP_LT7
        elif exp_days < EXP_WARN_LT30:
            bucket_low += AGE_SCORE_EXP_LT30

    # (6) Lookalike bump (if present)
    if lookalike_bump:
        bucket_high += lookalike_bump

    # Apply per-bucket caps
    bucket_high_c = _cap(bucket_high, HIGH_CAP)
    bucket_med_c  = _cap(bucket_med,  MED_CAP)
    bucket_low_c  = _cap(bucket_low,  LOW_CAP)

    # Total (overall still capped at 100 implicitly by thresholds)
    total = bucket_high_c + bucket_med_c + bucket_low_c
    if total > 100:
        total = 100

    # Derive verdict from total and reasons
    verdict = _score_to_verdict(total, top_reasons)

    # Build breakdown
    breakdown = [
        {"id": "bucket_high",  "label": "High-impact signals", "points": bucket_high_c,
         "note": "HTTP+forms, very young domain, lookalike (if present)"},
        {"id": "bucket_med",   "label": "Medium signals",       "points": bucket_med_c,
         "note": "Domain age 14–29d, mixed active, linkage (if present)"},
        {"id": "bucket_low",   "label": "Low signals",          "points": bucket_low_c,
         "note": "No HSTS, expiry soon, domain age 30–89d"},
    ]

    payload = {
        "verdict": verdict,
        "score": total,
        "top_reasons": _dedupe(top_reasons)[:4],
        "criteria": criteria,
        "interstitial": interstitial,
        "breakdown": breakdown,
        "buckets": {"high": bucket_high_c, "medium": bucket_med_c, "low": bucket_low_c},
    }

    # ---- DB/CACHE WRITE-THROUGH — DISABLED ----
    # ttl = _ttl_from_criteria(criteria)
    # now_s = int(time.time())
    # expires_at = now_s + ttl
    # # resp = {...}
    # # try:
    # #     DBH.upsert_score_cache(resp)
    # #     LRU.set(url_hash, resp, expires_at, dep_versions)
    # # except Exception as e:
    # #     log.warning("cache write failed: %s", e)

    log.info("[score] %s total=%s breakdown=%s reasons=%s",
             final_url, total, [(i["id"], i["points"]) for i in breakdown],
             payload["top_reasons"][:3])

    return payload

# =============================
# /score endpoint
# =============================
@app.post("/score", response_model=ScoreResponse)
async def score_endpoint(bundle: SignalBundle, request: Request):
    data = await _compute_full_score(bundle, request)

    # If harmful due to threat-feed or TLS fatal, return minimal right away
    if data["verdict"] == "harmful" and data["score"] == 100 and data["criteria"]:
        return ScoreResponse(
            verdict=data["verdict"],
            score=data["score"],
            top_reasons=data["top_reasons"],
        )

    # Otherwise, start from base model but override with our totals/verdict/reasons
    base = score_fn(bundle)  # kept for compatibility
    try:
        base.verdict = data["verdict"]
        base.score = data["score"]
        base.top_reasons = data["top_reasons"]
        # Attach extras if your model allows them; response_model will drop them on /score
        existing_criteria = getattr(base, "criteria", None) or []
        setattr(base, "criteria", existing_criteria + data["criteria"])
        setattr(base, "interstitial", data["interstitial"])
        setattr(base, "breakdown", data["breakdown"])
        setattr(base, "buckets", data.get("buckets"))
        return base
    except Exception:
        # Fallback minimal response
        return ScoreResponse(
            verdict=data["verdict"],
            score=data["score"],
            top_reasons=data["top_reasons"],
        )

# =============================
# /score_explain (for UI/details)
# =============================
@app.post("/score_explain")
async def score_explain(bundle: SignalBundle, request: Request):
    """
    Returns JSON with:
      - verdict, score, top_reasons
      - criteria (full list)
      - interstitial (if suggested)
      - breakdown: [{id,label,points,note,...}]
      - buckets: {high, medium, low}
    """
    return await _compute_full_score(bundle, request)

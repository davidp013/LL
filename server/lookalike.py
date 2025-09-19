# server/lookalike.py
# LegalLens — Brand-lookalike detector (2-stage: fast candidate gen + precise scoring)
#
# - Ingests multiple public “trusted canon” sources (Tranco/Umbrella/Majestic/Wikidata).
# - Normalizes to registrable domains (uses domaininfo._registrable_domain).
# - Stage A: Bloom filter + trigram + skeleton indices to get a tiny candidate set.
# - Stage B: Score candidates (edit distance + homoglyph bonuses + small TLD/weight bonuses).
#
# Public API:
#   index = LookalikeIndex()
#   await index.start()           # or await index.reload()
#   result = index.match(url)     # -> dict {is_lookalike, target, score, reasons, candidates:[...]}

from __future__ import annotations
import asyncio
import csv
import io
import logging
import os
import random
import re
import zipfile
from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Set, Tuple, List, DefaultDict
from urllib.parse import urlparse

import httpx

from .domaininfo import _registrable_domain
from .confusables import to_skeleton

log = logging.getLogger("lookalike")

# =========================
# Feed definitions (optional)
# =========================

@dataclass(frozen=True)
class CanonFeed:
    name: str
    url: str
    parser: str    # "csv_domain_col", "zip_csv_domain_col", "wikidata_sparql"
    notes: str = ""

def _env_or(default: str, env: str) -> str:
    return os.getenv(env, default).strip()

# NOTE: Some vendors change URLs; we allow overriding via env:
# - TRANCO_CSV_URL
# - UMBRELLA_ZIP_URL
# - MAJESTIC_CSV_URL
# - WIKIDATA_SPARQL_URL  (normally fixed)
FEEDS: Tuple[CanonFeed, ...] = (
    # Tranco Top 1M (CSV: rank, domain) – set a permanent link or daily list via env
    CanonFeed(
        name="Tranco Top1M",
        url=_env_or("", "TRANCO_CSV_URL"),  # e.g., https://tranco-list.eu/top-1m.csv
        parser="csv_domain_col",
        notes="rank,domain",
    ),
    # Cisco Umbrella Top 1M (ZIP of CSV: rank,domain)
    CanonFeed(
        name="Umbrella Top1M",
        url=_env_or("https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip", "UMBRELLA_ZIP_URL"),
        parser="zip_csv_domain_col",
        notes="zip contains top-1m.csv -> rank,domain",
    ),
    # Majestic Million (CSV: GlobalRank, TldRank, Domain, TLD, ...); may require registration
    CanonFeed(
        name="Majestic Million",
        url=_env_or("", "MAJESTIC_CSV_URL"),  # e.g., https://downloads.majestic.com/majestic_million.csv
        parser="csv_domain_col",
        notes="GlobalRank,Domain,...",
    ),
    # Wikidata P856 “official website” – SPARQL TSV with ?site
    CanonFeed(
        name="Wikidata P856",
        url=_env_or("https://query.wikidata.org/sparql?format=tsv&query=" +
                    "SELECT%20DISTINCT%20%3Fsite%20WHERE%20%7B%20%3Fitem%20wdt%3AP856%20%3Fsite%20.%20%7D", "WIKIDATA_SPARQL_URL"),
        parser="wikidata_sparql",
        notes="TSV with ?site",
    ),
)

# =========================
# Helpers: hashing & bloom
# =========================

def _sha_bits(s: str, seed: int) -> int:
    # simple seeded sha256 bit index
    import hashlib
    h = hashlib.sha256((str(seed) + "|" + s).encode("utf-8")).digest()
    # Use first 4 bytes as an integer index
    return int.from_bytes(h[:4], "big")

class Bloom:
    def __init__(self, n_items: int, fp_rate: float = 0.01):
        # m = - (n * ln(fp)) / (ln(2)^2); k = (m/n) * ln(2)
        import math
        m = int(-(n_items * math.log(fp_rate)) / (math.log(2) ** 2)) or 1
        k = max(1, int((m / max(1, n_items)) * math.log(2)))
        self.m = m
        self.k = k
        self.bits = bytearray((m + 7) // 8)

    def _setbit(self, idx: int) -> None:
        b = idx // 8
        off = idx % 8
        self.bits[b] |= (1 << off)

    def _getbit(self, idx: int) -> bool:
        b = idx // 8
        off = idx % 8
        return bool(self.bits[b] & (1 << off))

    def add(self, s: str) -> None:
        for i in range(self.k):
            idx = _sha_bits(s, i) % self.m
            self._setbit(idx)

    def __contains__(self, s: str) -> bool:
        for i in range(self.k):
            idx = _sha_bits(s, i) % self.m
            if not self._getbit(idx):
                return False
        return True

# =========================
# Core index structure
# =========================

def _trigrams(label: str) -> List[str]:
    return [label[i:i+3] for i in range(len(label)-2)] if len(label) >= 3 else [label]

def _label_from_registrable(reg: str) -> str:
    # second-level part before first dot
    return reg.split(".")[0]

def _tld_from_registrable(reg: str) -> str:
    parts = reg.split(".")
    return parts[-1] if len(parts) >= 2 else ""

def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a: return len(b)
    if not b: return len(a)
    prev = list(range(len(b)+1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            ins = prev[j] + 1
            dele = curr[j-1] + 1
            sub = prev[j-1] + (ca != cb)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]

# Small keyboard adjacency (QWERTY) for one-off swaps
_ADJ = {
    'q':'w','w':'qe','e':'wr','r':'et','t':'ry','y':'tu','u':'yi','i':'uo','o':'ip','p':'o',
    'a':'s','s':'ad','d':'sf','f':'dg','g':'fh','h':'gj','j':'hk','k':'jl','l':'k',
    'z':'x','x':'zc','c':'xv','v':'cb','b':'vn','n':'bm','m':'n'
}

def _adjacent_key_bonus(a: str, b: str) -> int:
    # +1 bonus if single char difference and it's adjacent on keyboard
    if len(a) != len(b):
        return 0
    diffs = [(i, (ca, cb)) for i, (ca, cb) in enumerate(zip(a, b)) if ca != cb]
    if len(diffs) != 1:
        return 0
    i, (ca, cb) = diffs[0]
    return 1 if cb in _ADJ.get(ca, "") else 0

# =========================
# LookalikeIndex
# =========================

class LookalikeIndex:
    """
    Build and query a brand canon of registrable domains.
    Stage A: fast candidate generation (Bloom + trigram + skeleton + small buckets).
    Stage B: score a tiny candidate set (<=200) using edit distance + homoglyph bonuses.
    """
    def __init__(self, feeds: Iterable[CanonFeed] = FEEDS, refresh_seconds: Optional[int] = None,
                 target_size_hint: int = 400_000):
        self._feeds = tuple(f for f in feeds if f.url)
        self._refresh_seconds = max(1_800, int((refresh_seconds or 24*3600) * random.uniform(0.85, 1.15)))
        self._bg_task: Optional[asyncio.Task] = None
        self._lock = asyncio.Lock()

        # Indices
        self.canon_set: Set[str] = set()               # set of registrable domains
        self.label_to_regs: Dict[str, Set[str]] = {}   # label -> registrables
        self.trigram_to_labels: DefaultDict[str, Set[str]] = None  # trigram -> labels
        self.skeleton_to_labels: Dict[str, Set[str]] = {}   # skeleton -> labels
        self.length_buckets: DefaultDict[int, Set[str]] = None
        self.first_buckets: DefaultDict[str, Set[str]] = None
        self.bloom: Optional[Bloom] = None

        self._target_size_hint = target_size_hint
        self._errors: Dict[str, str] = {}
        self._weight: Dict[str, float] = {}            # registrable -> weight (more sources/higher rank)

        # Scoring thresholds (tune later)
        self.MAX_CANDIDATES = int(os.getenv("LL_LK_MAX_CAND", "200"))
        self.EDIT_MAX = 2
        self.MIN_SCORE = 3  # minimal score to call "lookalike"

    # ---------- Lifecycle ----------

    async def start(self):
        await self.reload()
        if not self._bg_task:
            self._bg_task = asyncio.create_task(self._refresher())

    async def stop(self):
        if self._bg_task:
            self._bg_task.cancel()
            try:
                await self._bg_task
            except asyncio.CancelledError:
                pass
            self._bg_task = None

    async def reload(self):
        async with self._lock:
            regs, weights, errors = await self._load_feeds()
            self._errors = errors
            if not regs:
                log.warning("Lookalike: no data loaded; keeping previous index")
                return
            # Cap to target size: keep top-N registrables by weight
            regs_sorted = sorted(regs, key=lambda r: weights.get(r, 0.0), reverse=True)
            regs_keep = regs_sorted[: self._target_size_hint]

            # Build indices
            self._build_indices(regs_keep, weights)
            log.info("Lookalike index ready: %d regs, %d labels, bloom m=%s k=%s",
                     len(self.canon_set), len(self.label_to_regs),
                     getattr(self.bloom, "m", "?"), getattr(self.bloom, "k", "?"))

    def stats(self) -> Dict[str, object]:
        return {
            "registrables": len(self.canon_set),
            "labels": len(self.label_to_regs),
            "feeds": [f.name for f in self._feeds],
            "errors": self._errors,
        }

    # ---------- Query ----------

    def match(self, url: str) -> Dict[str, object]:
        """
        Returns:
          {
            "is_lookalike": bool,
            "target": str|None,            # best-matching brand registrable
            "score": int,
            "reasons": [str],
            "candidates": [{"brand":..., "score":..., "why":[...]}]   # top few
          }
        """
        try:
            p = urlparse(url)
        except Exception:
            return {"is_lookalike": False, "target": None, "score": 0, "reasons": ["parse-failed"], "candidates": []}

        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            return {"is_lookalike": False, "target": None, "score": 0, "reasons": ["no-host"], "candidates": []}

        reg = _registrable_domain(host) or host
        label = _label_from_registrable(reg)
        tld = _tld_from_registrable(reg)
        skel = to_skeleton(label)

        # If registrable is itself in canon -> not a lookalike (it IS a known brand)
        if reg in self.canon_set:
            return {"is_lookalike": False, "target": reg, "score": 0, "reasons": ["is-canon"], "candidates": []}

        # Quick bloom negative (if present)
        if self.bloom and reg not in self.bloom:
            # Likely not a known brand; still try small candidate set via skeleton/trigram
            pass

        # Stage A: candidates
        cand_labels: Set[str] = set()

        # skeleton collisions (very strong)
        labels_by_skel = self.skeleton_to_labels.get(skel, set())
        cand_labels |= labels_by_skel

        # trigrams, bounded per trigram
        tri = _trigrams(label)
        for g in tri:
            if len(cand_labels) > self.MAX_CANDIDATES:
                break
            lbls = self.trigram_to_labels.get(g, set())
            # cap per-gram contribution to avoid hot labels
            for lb in list(lbls)[:50]:
                cand_labels.add(lb)
                if len(cand_labels) > self.MAX_CANDIDATES:
                    break

        # length ±2 and first-letter buckets
        L = len(label)
        for k in range(L-2, L+3):
            cand_labels |= self.length_buckets.get(k, set())
        if label:
            cand_labels |= self.first_buckets.get(label[0], set())

        if not cand_labels:
            return {"is_lookalike": False, "target": None, "score": 0, "reasons": ["no-candidates"], "candidates": []}

        # Stage B: score candidates (label-level first)
        scored: List[Tuple[int, str, str, List[str]]] = []  # (score, brand_reg, brand_label, reasons)

        for lb in list(cand_labels)[: self.MAX_CANDIDATES]:
            # Score label similarity
            dist = _levenshtein(label, lb)
            if dist > self.EDIT_MAX:
                # too far to be credible
                continue

            reasons = []
            score = 0

            # Base score from edit distance (closer -> higher)
            score += max(0, 3 - dist)  # dist 0→3, 1→2, 2→1

            # Homoglyph/skeleton exact → boost
            if to_skeleton(lb) == skel:
                score += 2
                reasons.append("skeleton-match")

            # Adjacent-key single-diff bonus
            score += _adjacent_key_bonus(label, lb)

            # For each registrable using that label, compute small TLD/weight bonuses
            regs = self.label_to_regs.get(lb, set())
            for brand_reg in regs:
                brand_tld = _tld_from_registrable(brand_reg)
                local_score = score
                if brand_tld != tld:
                    # common TLD confusions get +1
                    if (tld, brand_tld) in {("com","co"),("co","com"),("net","ne"),("org","or")}:
                        local_score += 1
                # brand weight (popularity) scaled lightly
                local_score += 1 if self._weight.get(brand_reg, 0.0) > 0 else 0
                scored.append((local_score, brand_reg, lb, reasons.copy()))

        if not scored:
            return {"is_lookalike": False, "target": None, "score": 0, "reasons": ["no-scored"], "candidates": []}

        scored.sort(reverse=True, key=lambda x: x[0])
        best_score, best_brand, best_label, best_reasons = scored[0]
        is_lookalike = best_score >= self.MIN_SCORE

        # Top 3 for UI
        top = [
            {"brand": b, "score": sc, "why": rs or []}
            for (sc, b, lb, rs) in scored[:3]
        ]

        reasons = ["edit-distance<=2"] + best_reasons
        return {
            "is_lookalike": is_lookalike,
            "target": best_brand if is_lookalike else None,
            "score": int(best_score),
            "reasons": reasons,
            "candidates": top
        }

    # ---------- Build ----------

    async def _refresher(self):
        while True:
            try:
                await asyncio.sleep(self._refresh_seconds)
                await self.reload()
            except asyncio.CancelledError:
                break
            except Exception as e:
                log.error("Lookalike periodic refresh failed: %s", e)

    async def _load_feeds(self) -> Tuple[Set[str], Dict[str, float], Dict[str, str]]:
        regs: Set[str] = set()
        weights: Dict[str, float] = {}
        errors: Dict[str, str] = {}

        headers = {
            "User-Agent": "LegalLens/0.1 (+https://legallens.local)",
            "Accept-Encoding": "gzip, deflate, br",
        }
        timeout = httpx.Timeout(40.0, read=40.0, connect=10.0)
        async with httpx.AsyncClient(follow_redirects=True, timeout=timeout, headers=headers) as client:
            for feed in self._feeds:
                try:
                    text_or_bytes = await self._fetch(client, feed.url)
                    fregs, fweights = self._parse_feed(feed, text_or_bytes)
                    for r in fregs:
                        regs.add(r)
                        weights[r] = weights.get(r, 0.0) + fweights.get(r, 0.5)  # default small credit
                    log.info("Lookalike: loaded %s → %d regs", feed.name, len(fregs))
                except Exception as e:
                    msg = str(e)
                    log.warning("Lookalike: feed failed %s: %s", feed.name, msg)
                    errors[feed.name] = msg

        # Normalize
        regs = {r.lower().rstrip(".") for r in regs if r}
        return regs, weights, errors

    async def _fetch(self, client: httpx.AsyncClient, url: str):
        r = await client.get(url)
        r.raise_for_status()
        ct = r.headers.get("content-type", "")
        if "zip" in ct or url.endswith(".zip"):
            return r.content
        return r.text

    def _parse_feed(self, feed: CanonFeed, blob) -> Tuple[Set[str], Dict[str, float]]:
        if feed.parser == "csv_domain_col":
            return self._parse_csv_domains(str(blob))
        if feed.parser == "zip_csv_domain_col":
            return self._parse_zip_csv_domains(bytes(blob))
        if feed.parser == "wikidata_sparql":
            return self._parse_wikidata_tsv(str(blob))
        raise ValueError(f"unknown parser {feed.parser}")

    def _parse_csv_domains(self, text: str) -> Tuple[Set[str], Dict[str, float]]:
        """
        Accept CSV with columns (rank, domain) or (...,Domain,...) — tries both.
        """
        regs: Set[str] = set()
        weights: Dict[str, float] = {}
        reader = csv.reader(io.StringIO(text))
        header = next(reader, None)
        domain_col = None
        rank_col = None

        def use_row(row: List[str]):
            try:
                dom = row[domain_col].strip().lower()
                reg = _registrable_domain(dom) or dom
                regs.add(reg)
                # weight: inverse log of rank if available
                if rank_col is not None:
                    try:
                        rk = int(row[rank_col])
                        if rk > 0:
                            weights[reg] = weights.get(reg, 0.0) + 1.0 / (1.0 + (rk**0.5))
                    except Exception:
                        pass
                else:
                    weights[reg] = weights.get(reg, 0.0) + 0.5
            except Exception:
                pass

        if header:
            # detect columns
            low = [h.strip().lower() for h in header]
            if "domain" in low:
                domain_col = low.index("domain")
            elif len(header) >= 2:
                domain_col = 1  # common: rank,domain
            else:
                domain_col = 0
            if "rank" in low:
                rank_col = low.index("rank")
            elif "globalrank" in low:
                rank_col = low.index("globalrank")
            elif len(header) >= 1:
                # first column often rank
                rank_col = 0

            # if header might actually be a data row (Tranco variant), handle it
            if not re.match(r"^[a-z]", header[0], re.I):
                # header looked numeric, likely rank; do nothing (already set)
                pass
        else:
            # No header – assume rank,domain
            domain_col = 1
            rank_col = 0

        if header:
            # Maybe the header was actually a data row in some dumps; check
            try:
                int(header[0])
                # treat as data row
                row0 = header
                if len(row0) > domain_col:
                    use_row(row0)
            except Exception:
                pass

        for row in reader:
            if not row:
                continue
            if len(row) <= max(0, domain_col):
                continue
            use_row(row)
        return regs, weights

    def _parse_zip_csv_domains(self, data: bytes) -> Tuple[Set[str], Dict[str, float]]:
        regs: Set[str] = set()
        weights: Dict[str, float] = {}
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            # Pick first CSV in archive
            name = next((n for n in z.namelist() if n.endswith(".csv")), None)
            if not name:
                return regs, weights
            with z.open(name) as f:
                text = f.read().decode("utf-8", errors="ignore")
                r, w = self._parse_csv_domains(text)
                regs |= r
                for k, v in w.items():
                    weights[k] = weights.get(k, 0.0) + v
        return regs, weights

    def _parse_wikidata_tsv(self, text: str) -> Tuple[Set[str], Dict[str, float]]:
        """
        SPARQL result as TSV with a ?site column that contains URLs.
        """
        regs: Set[str] = set()
        weights: Dict[str, float] = {}
        lines = text.splitlines()
        if not lines:
            return regs, weights
        header = lines[0].split("\t")
        try:
            idx = header.index("site") if "site" in header else header.index("?site")
        except Exception:
            # autodetect
            idx = 0
        for ln in lines[1:]:
            if not ln.strip():
                continue
            parts = ln.split("\t")
            if len(parts) <= idx:
                continue
            val = parts[idx].strip()
            try:
                u = urlparse(val)
                host = (u.hostname or "").lower()
                if not host:
                    continue
                reg = _registrable_domain(host) or host
                regs.add(reg)
                weights[reg] = weights.get(reg, 0.0) + 2.0  # Wikidata gets strong weight
            except Exception:
                continue
        return regs, weights

    def _build_indices(self, registrables: List[str], weights: Dict[str, float]) -> None:
        from collections import defaultdict

        self.canon_set = set(registrables)
        self._weight = {r: weights.get(r, 0.0) for r in registrables}

        # label → regs
        label_to_regs: DefaultDict[str, Set[str]] = defaultdict(set)
        for r in registrables:
            label_to_regs[_label_from_registrable(r)].add(r)
        self.label_to_regs = dict(label_to_regs)

        # trigram → labels
        trigram_to_labels: DefaultDict[str, Set[str]] = defaultdict(set)
        # skeleton → labels
        skeleton_to_labels: DefaultDict[str, Set[str]] = defaultdict(set)
        # length buckets, first letter buckets
        length_buckets: DefaultDict[int, Set[str]] = defaultdict(set)
        first_buckets: DefaultDict[str, Set[str]] = defaultdict(set)

        for lb in self.label_to_regs.keys():
            for g in _trigrams(lb):
                trigram_to_labels[g].add(lb)
            skeleton_to_labels[to_skeleton(lb)].add(lb)
            length_buckets[len(lb)].add(lb)
            first_buckets[lb[0]].add(lb)

        self.trigram_to_labels = trigram_to_labels
        self.skeleton_to_labels = dict(skeleton_to_labels)
        self.length_buckets = length_buckets
        self.first_buckets = first_buckets

        # Bloom over registrables
        self.bloom = Bloom(n_items=max(1, len(self.canon_set)), fp_rate=0.01)
        for r in self.canon_set:
            self.bloom.add(r)

# db.py
import json, os, sqlite3, time
from contextlib import contextmanager

DEFAULT_DB_PATH = os.environ.get("LL_SQLITE_PATH", "data/ll.db")

DDL = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS score_cache (
  url_hash TEXT PRIMARY KEY,
  canonical_url TEXT NOT NULL,
  host TEXT NOT NULL,
  registrable_domain TEXT NOT NULL,
  rule_version INTEGER NOT NULL,
  dep_versions TEXT NOT NULL,
  score INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  top_reasons TEXT NOT NULL,
  criteria TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS reputation_recent (
  host TEXT PRIMARY KEY,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  sources_count INTEGER NOT NULL,
  reason TEXT
);
CREATE TABLE IF NOT EXISTS feed_snapshots (
  source TEXT PRIMARY KEY,
  last_success INTEGER,
  last_etag TEXT,
  last_modified TEXT
);
"""

def _ensure_dir(p: str):
    d = os.path.dirname(p)
    if d and not os.path.exists(d):
        os.makedirs(d, exist_ok=True)

class DB:
    def __init__(self, path: str = DEFAULT_DB_PATH):
        _ensure_dir(path)
        self.path = path
        with self.connect() as cx:
            cx.executescript(DDL)

    @contextmanager
    def connect(self):
        cx = sqlite3.connect(self.path, timeout=10)
        cx.row_factory = sqlite3.Row
        try:
            yield cx
            cx.commit()
        finally:
            cx.close()

    # ---- score cache
    def get_score_cache(self, url_hash: str):
        now_s = int(time.time())
        with self.connect() as cx:
            r = cx.execute(
                "SELECT * FROM score_cache WHERE url_hash=? AND expires_at>?",
                (url_hash, now_s)
            ).fetchone()
        if not r:
            return None
        return {
            "url_hash": r["url_hash"],
            "canonical_url": r["canonical_url"],
            "host": r["host"],
            "registrable_domain": r["registrable_domain"],
            "rule_version": r["rule_version"],
            "dep_versions": json.loads(r["dep_versions"]),
            "score": r["score"],
            "verdict": r["verdict"],
            "top_reasons": json.loads(r["top_reasons"]),
            "criteria": json.loads(r["criteria"]),
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
        }

    def upsert_score_cache(self, row: dict):
        with self.connect() as cx:
            cx.execute("""
            INSERT INTO score_cache(
              url_hash, canonical_url, host, registrable_domain,
              rule_version, dep_versions, score, verdict, top_reasons,
              criteria, created_at, expires_at
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(url_hash) DO UPDATE SET
              canonical_url=excluded.canonical_url,
              host=excluded.host,
              registrable_domain=excluded.registrable_domain,
              rule_version=excluded.rule_version,
              dep_versions=excluded.dep_versions,
              score=excluded.score,
              verdict=excluded.verdict,
              top_reasons=excluded.top_reasons,
              criteria=excluded.criteria,
              created_at=excluded.created_at,
              expires_at=excluded.expires_at
            """, (
                row["url_hash"], row["canonical_url"], row["host"], row["registrable_domain"],
                int(row["rule_version"]), json.dumps(row["dep_versions"]),
                int(row["score"]), row["verdict"],
                json.dumps(row["top_reasons"]), json.dumps(row["criteria"]),
                int(row["created_at"]), int(row["expires_at"])
            ))

    # ---- recent bad hosts
    def upsert_recent(self, host: str, sources_count: int, reason: str | None, ts: int | None = None):
        ts = ts or int(time.time())
        with self.connect() as cx:
            r = cx.execute("SELECT host, first_seen FROM reputation_recent WHERE host=?", (host,)).fetchone()
            if r:
                cx.execute("""UPDATE reputation_recent SET last_seen=?, sources_count=?, reason=? WHERE host=?""",
                           (ts, sources_count, reason, host))
            else:
                cx.execute("""INSERT INTO reputation_recent(host, first_seen, last_seen, sources_count, reason)
                              VALUES (?,?,?,?,?)""",
                           (host, ts, ts, sources_count, reason))

    # ---- housekeeping
    def cleanup_score_cache(self, older_than_days: int = 7):
        cutoff = int(time.time()) - older_than_days * 86400
        with self.connect() as cx:
            cx.execute("DELETE FROM score_cache WHERE expires_at<?", (cutoff,))

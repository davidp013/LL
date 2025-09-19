# cache_lru.py
import time
from collections import OrderedDict

class LRUCache:
    def __init__(self, maxsize: int = 3000):
        self.maxsize = maxsize
        self.od = OrderedDict()

    def _evict(self):
        while len(self.od) > self.maxsize:
            self.od.popitem(last=False)

    def get(self, key: str, current_dep_versions: dict):
        item = self.od.get(key)
        if not item:
            return None
        value, expires_at, dep_versions = item
        if expires_at <= time.time():
            self.od.pop(key, None)
            return None
        # simple version match (exact equality)
        if dep_versions != current_dep_versions:
            self.od.pop(key, None)
            return None
        # bump recency
        self.od.move_to_end(key)
        return value

    def set(self, key: str, value, expires_at: int, dep_versions: dict):
        self.od[key] = (value, expires_at, dep_versions)
        self.od.move_to_end(key)
        self._evict()

# versions.py
import json, os, time

_PATH = os.environ.get("LL_VERSIONS_PATH", "data/versions.json")
_DEFAULT = {"rule": 1, "threatfeed": 1, "lookalike": 1, "overrides": 1}

def _ensure_dir(p: str):
    d = os.path.dirname(p)
    if d and not os.path.exists(d):
        os.makedirs(d, exist_ok=True)

def get_versions() -> dict:
    _ensure_dir(_PATH)
    if not os.path.exists(_PATH):
        save_versions(_DEFAULT.copy())
        return _DEFAULT.copy()
    try:
        with open(_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        for k, v in _DEFAULT.items():
            data.setdefault(k, v)
        return data
    except Exception:
        return _DEFAULT.copy()

def save_versions(v: dict):
    _ensure_dir(_PATH)
    with open(_PATH, "w", encoding="utf-8") as f:
        json.dump(v, f, ensure_ascii=False, indent=2)

def bump(name: str) -> dict:
    v = get_versions()
    v[name] = int(v.get(name, 1)) + 1
    v[f"{name}_bumped_at"] = int(time.time())
    save_versions(v)
    return v

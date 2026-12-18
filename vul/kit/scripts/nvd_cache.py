#!/usr/bin/env python3
"""Persistent NVD response cache (stdlib only, versioned, corruption-safe).

Cache directory: $VUL_NVD_CACHE_DIR or ${XDG_CACHE_HOME:-$HOME/.cache}/vul-nvd-cache
TTL: $VUL_NVD_CACHE_TTL seconds (default 86400; 0 disables caching; invalid → default)
Disable: VUL_NVD_CACHE_DISABLE=1/true/yes

Entries are keyed by sha256(URL). The NVD API key is only ever sent in a
request header, never in the URL, and no request headers are stored in the
cache. Writes are atomic (temp file + fsync + os.replace).
"""
import datetime
import hashlib
import json
import os
import tempfile
import time

CACHE_VERSION = 2
LEGACY_VERSION = 1
DEFAULT_TTL_SECS = 86400


def cache_dir():
    explicit = os.environ.get("VUL_NVD_CACHE_DIR", "").strip()
    if explicit:
        return os.path.expanduser(explicit)
    xdg = os.environ.get("XDG_CACHE_HOME") or os.path.join(
        os.path.expanduser("~"), ".cache")
    return os.path.join(xdg, "vul-nvd-cache")


def cache_ttl():
    raw = os.environ.get("VUL_NVD_CACHE_TTL")
    if raw is None or not str(raw).strip():
        return DEFAULT_TTL_SECS
    try:
        n = int(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_TTL_SECS
    return n


def enabled():
    if os.environ.get("VUL_NVD_CACHE_DISABLE", "").strip().casefold() in (
            "1", "true", "yes", "on"):
        return False
    return cache_ttl() > 0


def cache_key(url):
    return hashlib.sha256(str(url).encode("utf-8")).hexdigest()


def cache_path(url):
    return os.path.join(cache_dir(), cache_key(url) + ".json")


def _discard(path):
    try:
        os.unlink(path)
    except OSError:
        pass


def _parse_ts(v):
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str) and v.strip():
        s = v.strip()
        try:
            return float(s)
        except ValueError:
            pass
        try:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return datetime.datetime.fromisoformat(s).timestamp()
        except ValueError:
            return None
    return None


def _entry_from_data(data, url, now, path):
    """Validate/migrate a parsed cache document. Returns entry or None."""
    if not isinstance(data, dict):
        _discard(path)
        return None
    ver = data.get("cache_version")
    if ver is None:
        ver = data.get("version")
    if ver == LEGACY_VERSION:
        entry = _migrate_legacy(data, url, now)
        if entry is None:
            _discard(path)
            return None
        _write_entry(path, entry)
        return entry
    if ver != CACHE_VERSION:
        # Unknown/future version: treat as a miss but keep the file (may be
        # written by a newer compatible version).
        return None
    body = data.get("body")
    if not isinstance(body, str) or data.get("url") != url:
        _discard(path)
        return None
    fetched_at = _parse_ts(data.get("fetched_at"))
    expires_at = _parse_ts(data.get("expires_at"))
    if fetched_at is None or expires_at is None:
        _discard(path)
        return None
    expect_sha = data.get("sha256")
    actual_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
    if expect_sha is not None and str(expect_sha) != actual_sha:
        _discard(path)
        return None
    etag = data.get("etag")
    last_modified = data.get("last_modified")
    return {
        "cache_version": CACHE_VERSION,
        "url": url,
        "fetched_at": fetched_at,
        "expires_at": expires_at,
        "etag": etag if isinstance(etag, str) else "",
        "last_modified": last_modified if isinstance(last_modified, str) else "",
        "body": body,
        "sha256": actual_sha,
        "fresh": now < expires_at,
    }


def _migrate_legacy(data, url, now):
    """Upgrade a v1 entry ({cache_version:1, url, body, fetched_at?}) to v2."""
    if data.get("url") != url:
        return None
    body = data.get("body")
    if not isinstance(body, str):
        return None
    fetched = _parse_ts(data.get("fetched_at"))
    if fetched is None:
        fetched = now
    expires = _parse_ts(data.get("expires_at"))
    if expires is None:
        expires = fetched + cache_ttl()
    etag = data.get("etag")
    lm = data.get("last_modified")
    return {
        "cache_version": CACHE_VERSION,
        "url": url,
        "fetched_at": fetched,
        "expires_at": expires,
        "etag": etag if isinstance(etag, str) else "",
        "last_modified": lm if isinstance(lm, str) else "",
        "body": body,
        "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
        "fresh": now < expires,
    }


def _write_entry(path, entry):
    d = os.path.dirname(path) or "."
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        payload = {
            "cache_version": CACHE_VERSION,
            "url": entry["url"],
            "fetched_at": entry["fetched_at"],
            "expires_at": entry["expires_at"],
            "etag": entry.get("etag", ""),
            "last_modified": entry.get("last_modified", ""),
            "sha256": entry["sha256"],
            "body": entry["body"],
        }
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return True
    except OSError:
        return False


def lookup(url, now=None):
    """Return cached entry dict with `fresh` flag, or None on miss/corruption."""
    if not enabled():
        return None
    if now is None:
        now = time.time()
    path = cache_path(url)
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, UnicodeDecodeError):
        _discard(path)
        return None
    return _entry_from_data(data, url, now, path)


def conditional_headers(entry):
    h = {}
    etag = (entry or {}).get("etag") or ""
    lm = (entry or {}).get("last_modified") or ""
    if etag:
        h["If-None-Match"] = etag
    if lm:
        h["If-Modified-Since"] = lm
    return h


def save(url, body, etag="", last_modified="", now=None, ttl=None):
    """Store a message body. Returns True on success; cache errors never break callers."""
    if not enabled() or not isinstance(body, str):
        return False
    if now is None:
        now = time.time()
    if ttl is None:
        ttl = cache_ttl()
    entry = {
        "cache_version": CACHE_VERSION,
        "url": url,
        "fetched_at": float(now),
        "expires_at": float(now) + float(ttl),
        "etag": etag if isinstance(etag, str) else "",
        "last_modified": last_modified if isinstance(last_modified, str) else "",
        "body": body,
        "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
    }
    return _write_entry(cache_path(url), entry)


def refresh(url, entry, etag=None, last_modified=None, now=None, ttl=None):
    """Revalidate an existing entry (304): keep body, update TTL/validators."""
    if not enabled() or not entry:
        return False
    if now is None:
        now = time.time()
    if ttl is None:
        ttl = cache_ttl()
    new_entry = {
        "cache_version": CACHE_VERSION,
        "url": url,
        "fetched_at": float(now),
        "expires_at": float(now) + float(ttl),
        "etag": entry.get("etag", "") if etag is None else str(etag),
        "last_modified": (entry.get("last_modified", "")
                          if last_modified is None else str(last_modified)),
        "body": entry["body"],
        "sha256": entry["sha256"],
    }
    return _write_entry(cache_path(url), new_entry)

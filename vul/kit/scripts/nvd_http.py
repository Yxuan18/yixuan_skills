#!/usr/bin/env python3
"""NVD/CVE.org HTTP access: URL policy, redirect safety, fixtures, and persistent cache."""
import os
import re
import urllib.error
import urllib.parse
import urllib.request

import nvd_cache
from vul_common import ID_RE  # noqa: F401  (re-exported for compatibility)

ALLOWED_HOSTS = {
    "nvd.nist.gov",
    "services.nvd.nist.gov",
    "www.cve.org",
    "cveawg.mitre.org",
}
API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_HTML_BYTES = 4 * 1024 * 1024
MAX_API_BYTES = 16 * 1024 * 1024
SEARCH_RESULTS_PER_PAGE = 200
MAX_API_PAGES_WITH_KEY = 5
MAX_API_PAGES_NO_KEY = 2


class FetchError(Exception):
    pass


def _one_line(v):
    return re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(v if v is not None else "")).strip()


def check_url(url):
    try:
        p = urllib.parse.urlparse(url)
    except Exception as e:
        raise FetchError(f"URL 无法解析: {e}")
    if p.scheme != "https":
        raise FetchError(f"仅允许 https: {url}")
    if p.username or p.password:
        raise FetchError(f"URL 不允许包含用户信息: {url}")
    if (p.hostname or "").lower() not in ALLOWED_HOSTS:
        raise FetchError(
            f"host 不在白名单（仅 nvd.nist.gov / services.nvd.nist.gov / www.cve.org / cveawg.mitre.org）: {p.hostname}"
        )
    try:
        port = p.port
    except ValueError as e:
        raise FetchError(f"URL 端口非法: {e}")
    if port not in (None, 443):
        raise FetchError(f"仅允许 https 默认端口 443: {url}")
    return url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            host = (urllib.parse.urlparse(newurl).hostname or "").lower()
            if host != "services.nvd.nist.gov":
                # urllib copies request headers across redirects; never let the
                # NVD API key follow a redirect to the web frontend.
                for store in (
                    getattr(new_req, "headers", {}),
                    getattr(new_req, "unredirected_hdrs", {}),
                ):
                    for k in [k for k in store if k.lower() == "apikey"]:
                        store.pop(k, None)
        return new_req


def _hget(headers, name):
    if not headers:
        return ""
    try:
        for k, v in headers.items():
            if str(k).lower() == name.lower():
                return str(v)
    except Exception:
        pass
    return ""


def _http_request(url, timeout, max_bytes, accept, extra_headers=None,
                  method="GET", request_body=""):
    """Perform one HTTPS request; return dict(status/body/etag/last_modified)."""
    check_url(url)
    method = str(method or "GET").upper()
    if method not in ("GET", "POST"):
        raise FetchError(f"不支持的 HTTP 方法: {method}")
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) vul-kit-nvd-search/1.0",
        "Accept": accept,
        "Accept-Encoding": "identity",
    }
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    # Never send the NVD API key to the web frontend or CVE.org; only the API
    # host uses it.
    if api_key and (urllib.parse.urlparse(url).hostname or "").lower() == "services.nvd.nist.gov":
        headers["apiKey"] = api_key
    if extra_headers:
        for k, v in extra_headers.items():
            if k.lower() == "apikey":
                continue
            headers[k] = v
    data = None
    if method == "POST":
        if isinstance(request_body, bytes):
            data = request_body
        else:
            data = str(request_body or "").encode("utf-8")
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(), _SafeRedirectHandler())
    status = 200
    resp_headers = {}
    data = b""
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            resp_headers = dict(resp.headers.items()) if resp.headers else {}
            data = resp.read(max_bytes + 1)
    except FetchError:
        raise
    except urllib.error.HTTPError as e:
        if e.code == 304:
            resp_headers = dict(e.headers.items()) if e.headers else {}
            return {
                "status": 304,
                "body": "",
                "etag": _hget(resp_headers, "ETag"),
                "last_modified": _hget(resp_headers, "Last-Modified"),
                "headers": resp_headers,
            }
        if e.code == 429:
            ra = _hget(e.headers, "Retry-After") if e.headers else ""
            msg = (f"HTTP 429 rate limited for {url}"
                   "（设置 NVD_API_KEY 可提高配额；不自动重试）")
            if ra:
                msg += f"；Retry-After={ra}"
            raise FetchError(msg)
        raise FetchError(f"HTTP {e.code} for {url}")
    except Exception as e:
        raise FetchError(f"{type(e).__name__}: {e}")
    if len(data) > max_bytes:
        raise FetchError(f"response 超过大小上限 {max_bytes} bytes")
    return {
        "status": status,
        "body": data.decode("utf-8", "replace"),
        "etag": _hget(resp_headers, "ETag"),
        "last_modified": _hget(resp_headers, "Last-Modified"),
        "headers": resp_headers,
    }


def _raw_http_request(url, timeout, max_bytes, accept, extra_headers=None,
                      method="GET", request_body=""):
    if str(method or "GET").upper() == "GET" and not request_body:
        return _http_request(url, timeout, max_bytes, accept,
                             extra_headers=extra_headers)
    return _http_request(url, timeout, max_bytes, accept,
                         extra_headers=extra_headers,
                         method=method, request_body=request_body)


def http_get(url, timeout, max_bytes, accept, extra_headers=None,
              method="GET", request_body=""):
    resp = _raw_http_request(url, timeout, max_bytes, accept,
                             extra_headers=extra_headers,
                             method=method, request_body=request_body)
    if resp["status"] == 304:
        raise FetchError(f"HTTP 304 without cached body for {url}")
    return resp["body"]


def _read_local(path, max_bytes, label):
    if not path or path == "-" or not os.path.isfile(path):
        raise FetchError(f"{label} fixture 不可用: {path!r}")
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes + 1)
    except OSError as e:
        raise FetchError(f"{label} fixture 读取失败: {e}")
    if len(data) > max_bytes:
        raise FetchError(f"{label} fixture 超过大小上限")
    return data.decode("utf-8", "replace")


FIXTURE_ENV = {
    "html": "VUL_NVD_FIXTURE_HTML",
    "api-detail": "VUL_NVD_FIXTURE_API_DETAIL",
    "api-search": "VUL_NVD_FIXTURE_API_SEARCH",
    "cveorg-search": "VUL_CVEORG_FIXTURE_SEARCH",
    "cveorg-detail": "VUL_CVEORG_FIXTURE_DETAIL",
}


def _http_call(url, timeout, max_bytes, accept, extra_headers=None,
               method="GET", request_body=""):
    return http_get(url, timeout, max_bytes, accept, extra_headers=extra_headers,
                    method=method, request_body=request_body)


def fetch_text(kind, url, timeout, max_bytes, accept, method="GET",
               request_body="", cache_ttl=None):
    """Fetch via fixture (offline test mode), cache-backed network, or network."""
    env_name = FIXTURE_ENV[kind]
    if os.environ.get("VUL_NVD_OFFLINE") == "1":
        if env_name in os.environ:
            return _read_local(os.environ.get(env_name, ""), max_bytes, kind)
        raise FetchError(f"offline: {kind}（VUL_NVD_OFFLINE=1 且未提供 fixture）")

    if not nvd_cache.enabled() or (cache_ttl is not None and cache_ttl <= 0):
        return _http_call(url, timeout, max_bytes, accept,
                          method=method, request_body=request_body)

    entry = nvd_cache.lookup(url, method=method, body=request_body)
    if entry is not None and entry.get("fresh"):
        body = entry["body"]
        if len(body.encode("utf-8")) <= max_bytes:
            return body
        # Oversized cached body: bypass conditional revalidation so a 304
        # cannot return a body that still exceeds max_bytes.
        entry = None

    extra = nvd_cache.conditional_headers(entry) if entry is not None else None
    resp = _raw_http_request(url, timeout, max_bytes, accept, extra_headers=extra,
                             method=method, request_body=request_body)
    if resp["status"] == 304:
        if entry is None:
            raise FetchError(f"HTTP 304 without cached body for {url}")
        nvd_cache.refresh(
            url, entry,
            etag=resp.get("etag") or entry.get("etag", ""),
            last_modified=resp.get("last_modified") or entry.get("last_modified", ""),
            method=method, request_body=request_body, ttl=cache_ttl,
        )
        return entry["body"]
    body = resp["body"]
    nvd_cache.save(url, body, etag=resp.get("etag", ""),
                   last_modified=resp.get("last_modified", ""),
                   method=method, request_body=request_body, ttl=cache_ttl)
    return body

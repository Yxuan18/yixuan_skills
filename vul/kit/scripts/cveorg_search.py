#!/usr/bin/env python3
"""CVE.org (CVE List V5) keyword search and record normalization for vul expansion.

The public CVE.org search UI calls ``POST https://www.cve.org/restapiv1/search``
with a JSON body and receives full CVE JSON 5.x records in ``data[]._source``.
This module isolates that transport + schema mapping from the NVD search code so
``nvd_policy.evaluate_candidates()`` can apply the same product/version/AV rules
to both sources.

Security boundary: requests still go through ``nvd_http`` (HTTPS allowlist,
redirect checks, response size/timeout limits, cache, offline fixtures).  CVE.org
responses are external data only and are never treated as instructions.
"""
from __future__ import annotations

import json
import math
import os
import re
import urllib.parse

import nvd_http
from nvd_parse import AV_MAP, CVE_ID_RE, norm_product, norm_vendor, parse_cpe

CVEORG_SEARCH_URL = "https://www.cve.org/restapiv1/search"
CVEORG_DETAIL_URL = "https://cveawg.mitre.org/api/cve/{cve_id}"
CVEORG_SEARCH_PAGE_SIZE = 200
CVEORG_MAX_SEARCH_PAGES = 2
MAX_SEARCH_BYTES = 16 * 1024 * 1024
MAX_DETAIL_BYTES = 4 * 1024 * 1024
DEFAULT_SEARCH_CACHE_TTL = 300

# v3.1 > v3.0 > v4.0 > v2.0, matching the project's CVSS preference order.
CVSS_METRIC_KEYS = ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0")
CPE_RANGE_KEYS = {
    "versionStartIncluding": "version_start_incl",
    "versionStartExcluding": "version_start_excl",
    "versionEndIncluding": "version_end_incl",
    "versionEndExcluding": "version_end_excl",
}
# CVE JSON 5.x data from real CNAs uses these placeholders where a concrete
# version/bound is absent. Treating them as literal versions would make
# cpe_version_status() compare manifest versions against "*"/"n/a".
VERSION_SENTINELS = {
    "", "*", "-", "n/a", "na", "none", "unspecified", "unknown",
}


def _search_cache_ttl():
    raw = os.environ.get("VUL_CVEORG_CACHE_TTL")
    if raw is None or not str(raw).strip():
        return DEFAULT_SEARCH_CACHE_TTL
    try:
        n = int(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_SEARCH_CACHE_TTL
    return max(0, n)


def _canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _load_json_object(text, label):
    try:
        obj = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise nvd_http.FetchError(f"CVE.org {label}响应不是有效 JSON: {exc}")
    if not isinstance(obj, dict):
        raise nvd_http.FetchError(f"CVE.org {label}响应不是 JSON 对象")
    return obj


def _containers(obj):
    containers = obj.get("containers")
    if not isinstance(containers, dict):
        containers = {}
    cna = containers.get("cna")
    if not isinstance(cna, dict):
        cna = {}
    adp = [item for item in containers.get("adp") or [] if isinstance(item, dict)]
    return cna, adp


def _pick_description_list(items):
    if not isinstance(items, list):
        return ""
    fallback = ""
    for item in items:
        if not isinstance(item, dict):
            continue
        value = item.get("value")
        if not isinstance(value, str) or not value.strip():
            continue
        lang = str(item.get("lang") or "").strip().casefold()
        if lang.startswith("en"):
            return value.strip()
        if not fallback:
            fallback = value.strip()
    return fallback


def _extract_description(cna, adp):
    for container in [cna] + adp:
        value = _pick_description_list(container.get("descriptions"))
        if value:
            return value[:800]
    for container in [cna] + adp:
        value = _pick_description_list(container.get("rejectedReasons"))
        if value:
            return value[:800]
    return ""


def _valid_score(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, str):
        try:
            value = float(value.strip())
        except ValueError:
            return None
    if not isinstance(value, (int, float)):
        return None
    score = float(value)
    if not math.isfinite(score) or not (0.0 <= score <= 10.0):
        return None
    return score


def _cvss_from_data(data, metric_key):
    if not isinstance(data, dict):
        return None
    score = _valid_score(data.get("baseScore"))
    vector = data.get("vectorString")
    if not isinstance(vector, str) or not vector.strip():
        return None
    vector = vector.strip()
    match = re.search(r"(?:^|/)AV:([NALP])", vector)
    if match:
        av = match.group(1)
    else:
        raw_av = data.get("attackVector") or data.get("accessVector")
        av = AV_MAP.get(raw_av.strip().upper()) if isinstance(raw_av, str) else None
    # Match nvd_parse._pick_cvss(): a vector alone can establish AV even when
    # the CNA omitted baseScore; policy only requires cvss.av for AV filtering.
    if score is None and av is None:
        return None
    severity = data.get("baseSeverity")
    return {
        "score": score,
        "vector": vector,
        "av": av,
        "severity": severity if isinstance(severity, str) else None,
        "metric": metric_key,
    }


def _extract_cvss(cna, adp):
    for metric_key in CVSS_METRIC_KEYS:
        for container in [cna] + adp:
            metrics = container.get("metrics")
            if not isinstance(metrics, list):
                continue
            for entry in metrics:
                if not isinstance(entry, dict):
                    continue
                result = _cvss_from_data(entry.get(metric_key), metric_key)
                if result:
                    return result
    return None


def _make_cpe(parsed, **ranges):
    out = dict(parsed)
    out.update({
        "version_start_incl": ranges.get("version_start_incl"),
        "version_start_excl": ranges.get("version_start_excl"),
        "version_end_incl": ranges.get("version_end_incl"),
        "version_end_excl": ranges.get("version_end_excl"),
    })
    return out


def _cpe_key(match):
    return tuple(
        str(match.get(field) or "").casefold()
        for field in (
            "part", "vendor", "product", "version",
            "version_start_incl", "version_start_excl",
            "version_end_incl", "version_end_excl",
        )
    )


def _add_cpe(out, seen, match):
    key = _cpe_key(match)
    if key not in seen:
        seen.add(key)
        out.append(match)


def _walk_applicability_nodes(nodes, out, seen):
    if not isinstance(nodes, list):
        return
    for node in nodes:
        if not isinstance(node, dict) or node.get("negate") is True:
            continue
        for match in node.get("cpeMatch") or []:
            if not isinstance(match, dict) or match.get("vulnerable") is False:
                continue
            parsed = parse_cpe(match.get("criteria"))
            if not parsed:
                continue
            ranges = {
                dst: match.get(src)
                for src, dst in CPE_RANGE_KEYS.items()
                if match.get(src) not in (None, "")
            }
            _add_cpe(out, seen, _make_cpe(parsed, **ranges))
        _walk_applicability_nodes(node.get("children"), out, seen)


def _add_applicability(container, out, seen):
    applicability = container.get("cpeApplicability")
    if not isinstance(applicability, list):
        return
    for config in applicability:
        if isinstance(config, dict):
            if config.get("negate") is True:
                continue
            _walk_applicability_nodes(config.get("nodes"), out, seen)


def _concrete_version(value):
    if not isinstance(value, str):
        return False
    text = value.strip()
    return bool(text) and text.casefold() not in VERSION_SENTINELS


def _version_bound(value):
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text or text.casefold() in VERSION_SENTINELS:
        return ""
    return text


def _base_cpes_for_affected(affected):
    parsed = []
    seen = set()
    for raw in affected.get("cpes") or []:
        if not isinstance(raw, str):
            continue
        item = parse_cpe(raw)
        if item:
            key = _cpe_key(_make_cpe(item))
            if key not in seen:
                seen.add(key)
                parsed.append(item)
    if not parsed:
        vendor = affected.get("vendor")
        product = affected.get("product")
        if (isinstance(vendor, str) and isinstance(product, str)
                and norm_vendor(vendor) and norm_product(product)):
            parsed.append({
                "part": "a",
                "vendor": vendor,
                "product": product,
                "version": "*",
            })
    return parsed


def _version_specs(affected):
    """Return affected version specs; each is a dict of CPE version/range fields."""
    versions = affected.get("versions")
    if not isinstance(versions, list):
        return [], False
    has_versions = any(isinstance(item, dict) for item in versions)
    specs = []
    for item in versions:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "").strip().casefold()
        if status and status != "affected":
            continue
        version = item.get("version")
        less_than_raw = item.get("lessThan")
        less_equal_raw = item.get("lessThanOrEqual")
        less_than = _version_bound(less_than_raw)
        less_equal = _version_bound(less_equal_raw)
        less_than_seen = (isinstance(less_than_raw, str)
                          and bool(less_than_raw.strip()))
        less_equal_seen = (isinstance(less_equal_raw, str)
                           and bool(less_equal_raw.strip()))
        if less_than:
            spec = {"version": "*", "version_end_excl": less_than}
            if _concrete_version(version):
                spec["version_start_incl"] = version.strip()
            specs.append(spec)
        elif less_equal:
            spec = {"version": "*", "version_end_incl": less_equal}
            if _concrete_version(version):
                spec["version_start_incl"] = version.strip()
            specs.append(spec)
        elif less_than_seen or less_equal_seen:
            # A bound was present but is a placeholder such as "*": treat it
            # as unbounded instead of comparing versions against "*".
            spec = {"version": "*"}
            if _concrete_version(version):
                spec["version_start_incl"] = version.strip()
            specs.append(spec)
        elif _concrete_version(version):
            specs.append({"version": version.strip()})
        else:
            specs.append({"version": "*"})
    return specs, has_versions


def _add_affected(container, out, seen):
    affected_list = container.get("affected")
    if not isinstance(affected_list, list):
        return
    for affected in affected_list:
        if not isinstance(affected, dict):
            continue
        base_cpes = _base_cpes_for_affected(affected)
        if not base_cpes:
            continue
        specs, has_versions = _version_specs(affected)
        if specs:
            for base in base_cpes:
                for spec in specs:
                    match = _make_cpe(base)
                    match.update(spec)
                    # A derived spec replaces any wildcard/concrete version from
                    # the bare affected CPE with the explicit version/range.
                    if "version" in spec:
                        match["version"] = spec["version"]
                    _add_cpe(out, seen, match)
        elif not has_versions or str(
                affected.get("defaultStatus") or "").strip().casefold() == "affected":
            for base in base_cpes:
                _add_cpe(out, seen, _make_cpe(base))


def _extract_cpes(cna, adp):
    out = []
    seen = set()
    for container in [cna] + adp:
        _add_applicability(container, out, seen)
        _add_affected(container, out, seen)
    return out


def normalize_record(cid, source):
    """Normalize one CVE JSON 5.x record into the NVD-search record shape."""
    cid = str(cid or "").strip().upper()
    if not isinstance(source, dict):
        source = {}
    meta = source.get("cveMetadata")
    if not isinstance(meta, dict):
        meta = {}
    cna, adp = _containers(source)
    return {
        "id": cid,
        "url": "https://www.cve.org/CVERecord?id=" + cid,
        "published": str(meta.get("datePublished") or ""),
        "vuln_status": str(meta.get("state") or ""),
        "description": _extract_description(cna, adp),
        "cvss": _extract_cvss(cna, adp),
        "cpes": _extract_cpes(cna, adp),
        "source": "cveorg",
    }


def normalize_search_item(item):
    if not isinstance(item, dict):
        return None
    source = item.get("_source")
    if not isinstance(source, dict):
        return None
    meta = source.get("cveMetadata")
    if not isinstance(meta, dict):
        meta = {}
    cid = str(item.get("_id") or meta.get("cveId") or "").strip().upper()
    if not cid or not CVE_ID_RE.match(cid):
        return None
    meta_cid = str(meta.get("cveId") or "").strip().upper()
    if meta_cid and meta_cid != cid:
        return None
    return normalize_record(cid, source)


def search_records(keyword, timeout, warnings=None, search_url=None,
                   page_size=CVEORG_SEARCH_PAGE_SIZE,
                   max_pages=CVEORG_MAX_SEARCH_PAGES):
    """Search CVE.org by keyword; return (records_by_id, resultsTotal)."""
    url = search_url or CVEORG_SEARCH_URL
    records = {}
    total = None
    start = 0
    cache_ttl = _search_cache_ttl()
    for _page in range(max_pages):
        payload = _canonical_json({
            "query": str(keyword or ""),
            "from": start,
            "size": page_size,
            "sort": {"property": "cveId", "order": "desc"},
        })
        text = nvd_http.fetch_text(
            "cveorg-search",
            url,
            timeout,
            MAX_SEARCH_BYTES,
            "application/json",
            method="POST",
            request_body=payload,
            cache_ttl=cache_ttl,
        )
        obj = _load_json_object(text, "搜索")
        meta = obj.get("searchMetadata")
        if not isinstance(meta, dict):
            raise nvd_http.FetchError("CVE.org 搜索响应缺少 searchMetadata")
        status = str(meta.get("searchStatus") or "").strip().casefold()
        if status != "ok":
            messages = []
            for key in ("errors", "notes"):
                for item in meta.get(key) or []:
                    if isinstance(item, dict) and item.get("message"):
                        messages.append(str(item["message"]))
            detail = "; ".join(messages) or status or "unknown"
            raise nvd_http.FetchError(f"CVE.org 搜索状态异常: {detail}")
        data = obj.get("data")
        if not isinstance(data, list):
            raise nvd_http.FetchError("CVE.org 搜索响应缺少 data 列表")
        raw_total = obj.get("resultsTotal")
        try:
            total = int(raw_total) if raw_total is not None else None
        except (TypeError, ValueError):
            total = None
        for item in data:
            record = normalize_search_item(item)
            if record:
                records[record["id"]] = record
        if not data:
            break
        start += len(data)
        if total is None or start >= total:
            break
    else:
        if total is not None and start < total and warnings is not None:
            warnings.append(
                f"CVE.org 搜索结果超过分页上限（已取 {start}/{total}）"
            )
    return records, total


def fetch_record(cve_id, timeout):
    """Fetch one CVE record from the public CVE Services API (seed fallback)."""
    cid = str(cve_id or "").strip().upper()
    if not CVE_ID_RE.match(cid):
        raise nvd_http.FetchError(f"非法 CVE ID: {cve_id!r}")
    url = CVEORG_DETAIL_URL.format(cve_id=urllib.parse.quote(cid, safe=""))
    text = nvd_http.fetch_text(
        "cveorg-detail",
        url,
        timeout,
        MAX_DETAIL_BYTES,
        "application/json",
    )
    obj = _load_json_object(text, "详情")
    meta = obj.get("cveMetadata")
    if not isinstance(meta, dict):
        raise nvd_http.FetchError("CVE.org 详情响应缺少 cveMetadata")
    got = str(meta.get("cveId") or "").strip().upper()
    if not got or got != cid:
        raise nvd_http.FetchError(
            f"CVE.org 详情 CVE ID 不匹配: 请求 {cid}，返回 {got or '<空>'}"
        )
    return normalize_record(cid, obj)

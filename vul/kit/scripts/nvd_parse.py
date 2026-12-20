#!/usr/bin/env python3
"""NVD response parsing and CPE/version normalization helpers."""
import re
import urllib.parse

from nvd_http import API_BASE, FetchError, SEARCH_RESULTS_PER_PAGE

SEED_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")
CVE_ID_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.I)
CVE_LINK_RE = re.compile(
    r"""href\s*=\s*["'](?:https?://nvd\.nist\.gov)?/vuln/detail/(CVE-[0-9]{4}-[0-9]{4,})(?:[^"']*)["']""",
    re.I,
)
AV_MAP = {
    "NETWORK": "N",
    "ADJACENT_NETWORK": "A",
    "ADJACENT": "A",
    "LOCAL": "L",
    "PHYSICAL": "P",
}


def parse_web_ids(html):
    seen = set()
    out = []
    for m in CVE_LINK_RE.finditer(html or ""):
        cid = m.group(1).upper()
        if cid not in seen:
            seen.add(cid)
            out.append(cid)
    return out


def api_detail_url(cid):
    return API_BASE + "?" + urllib.parse.urlencode({"cveId": cid})


def api_search_url(keyword, start_index=0):
    # 不传 sortBy/sortOrder：NVD API 2.0 对 keywordSearch 的排序支持不稳定，
    # 降级通道由 evaluate_candidates 在本地统一按 published 倒序排序。
    return API_BASE + "?" + urllib.parse.urlencode(
        {
            "keywordSearch": keyword,
            "resultsPerPage": SEARCH_RESULTS_PER_PAGE,
            "startIndex": start_index,
        }
    )


def parse_cpe(criteria):
    if not isinstance(criteria, str):
        return None
    c = criteria.strip()
    if c.startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", c)
        if len(parts) < 6:
            return None
        return {
            "part": parts[2],
            "vendor": parts[3],
            "product": parts[4],
            "version": parts[5],
        }
    if c.startswith("cpe:/"):
        parts = re.split(r"(?<!\\):", c[5:])
        if len(parts) < 3:
            return None
        return {
            "part": parts[0],
            "vendor": parts[1] if len(parts) > 1 else "",
            "product": parts[2] if len(parts) > 2 else "",
            "version": parts[3] if len(parts) > 3 else "",
        }
    return None


def _clean_cpe_token(v):
    v = (v or "").strip().casefold()
    if v in ("", "*", "-"):
        return ""
    return v.replace("\\", "")


def norm_product(p):
    p = _clean_cpe_token(p)
    if p.endswith("_firmware"):
        p = p[: -len("_firmware")]
    p = re.sub(r"[\s_]+", "-", p).strip("-")
    return p


def norm_vendor(v):
    v = _clean_cpe_token(v)
    return re.sub(r"[\s_]+", "-", v).strip("-")


def norm_version(v):
    v = str(v or "").strip().casefold()
    if re.match(r"^v\d", v):
        v = v[1:]
    return v


def _vtoks(s):
    return re.findall(r"[0-9]+|[a-z]+|[^0-9a-z]+", s)


def ver_cmp(a, b):
    ta, tb = _vtoks(norm_version(a)), _vtoks(norm_version(b))
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if x.isdigit() and y.isdigit():
            ix, iy = int(x), int(y)
            if ix != iy:
                return -1 if ix < iy else 1
        else:
            return -1 if x < y else 1
    if len(ta) == len(tb):
        return 0
    return -1 if len(ta) < len(tb) else 1


def cpe_version_status(match, target_ver):
    """Return match / mismatch / unknown for one CPE match vs target version."""
    if not target_ver:
        return "unknown"
    rng = {
        k: match.get(k)
        for k in (
            "version_start_incl",
            "version_start_excl",
            "version_end_incl",
            "version_end_excl",
        )
        if match.get(k)
    }
    if rng:
        ok = True
        if rng.get("version_start_incl") and ver_cmp(target_ver, rng["version_start_incl"]) < 0:
            ok = False
        if rng.get("version_start_excl") and ver_cmp(target_ver, rng["version_start_excl"]) <= 0:
            ok = False
        if rng.get("version_end_incl") and ver_cmp(target_ver, rng["version_end_incl"]) > 0:
            ok = False
        if rng.get("version_end_excl") and ver_cmp(target_ver, rng["version_end_excl"]) >= 0:
            ok = False
        return "match" if ok else "mismatch"
    v = _clean_cpe_token(match.get("version"))
    if v:
        return "match" if ver_cmp(v, target_ver) == 0 else "mismatch"
    return "unknown"


def _pick_cvss(metrics):
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        arr = metrics.get(key)
        if not isinstance(arr, list) or not arr:
            continue
        entries = sorted(
            [x for x in arr if isinstance(x, dict)],
            key=lambda x: 0 if str(x.get("type", "")).casefold() == "primary" else 1,
        )
        for m in entries:
            cd = m.get("cvssData") if isinstance(m.get("cvssData"), dict) else {}
            vector = cd.get("vectorString")
            if not isinstance(vector, str) or not vector:
                continue
            av = None
            mm = re.search(r"(?:^|/)AV:([NALP])", vector)
            if mm:
                av = mm.group(1)
            else:
                raw_av = cd.get("attackVector") or cd.get("accessVector")
                if isinstance(raw_av, str):
                    av = AV_MAP.get(raw_av.strip().upper())
            score = cd.get("baseScore")
            try:
                score = float(score) if score is not None else None
            except (TypeError, ValueError):
                score = None
            return {
                "score": score,
                "vector": vector,
                "av": av,
                "severity": cd.get("baseSeverity") or m.get("baseSeverity"),
                "metric": key,
            }
    return None


def _walk_cpe_matches(nodes, out):
    if not isinstance(nodes, list):
        return
    for node in nodes:
        if not isinstance(node, dict):
            continue
        for cm in node.get("cpeMatch") or []:
            if not isinstance(cm, dict) or cm.get("vulnerable") is False:
                continue
            parsed = parse_cpe(cm.get("criteria"))
            if not parsed:
                continue
            parsed["version_start_incl"] = cm.get("versionStartIncluding")
            parsed["version_start_excl"] = cm.get("versionStartExcluding")
            parsed["version_end_incl"] = cm.get("versionEndIncluding")
            parsed["version_end_excl"] = cm.get("versionEndExcluding")
            out.append(parsed)
        _walk_cpe_matches(node.get("children"), out)


def _extract_cpes(cve):
    out = []
    cfgs = cve.get("configurations")
    if not isinstance(cfgs, list):
        return out
    for cfg in cfgs:
        if isinstance(cfg, dict):
            _walk_cpe_matches(cfg.get("nodes"), out)
    return out


def extract_record(cid, cve):
    desc = ""
    for d in cve.get("descriptions") or []:
        if isinstance(d, dict) and str(d.get("lang", "")).lower().startswith("en"):
            val = d.get("value")
            if isinstance(val, str) and val.strip():
                desc = val.strip()
                break
    if not desc:
        for d in cve.get("descriptions") or []:
            if isinstance(d, dict) and isinstance(d.get("value"), str) and d["value"].strip():
                desc = d["value"].strip()
                break
    return {
        "id": cid,
        "url": "https://nvd.nist.gov/vuln/detail/" + cid,
        "published": str(cve.get("published") or ""),
        "vuln_status": str(cve.get("vulnStatus") or ""),
        "description": desc[:800],
        "cvss": _pick_cvss(cve.get("metrics")),
        "cpes": _extract_cpes(cve),
    }


def parse_api_response(obj):
    if not isinstance(obj, dict):
        raise FetchError("API 响应不是 JSON 对象")
    vulns = obj.get("vulnerabilities", [])
    if vulns is None:
        vulns = []
    if not isinstance(vulns, list):
        raise FetchError("API 响应缺少 vulnerabilities 列表")
    out = {}
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cve = v.get("cve")
        if not isinstance(cve, dict):
            continue
        cid = str(cve.get("id") or "").strip().upper()
        if not cid or not CVE_ID_RE.match(cid):
            continue
        out[cid] = extract_record(cid, cve)
    return out

#!/usr/bin/env python3
"""Project scanning and candidate filtering policy for NVD expansion."""
import json
import os
import re

from vul_common import ID_RE
from nvd_parse import cpe_version_status, norm_product, norm_vendor

PLACEHOLDER_MARKS = ("<", "待核实", "占位")


def _compact_token(value):
    return re.sub(r"[^0-9a-z]+", "", str(value or "").casefold())


def keyword_tokens(keyword):
    """Split an application keyword into compact ASCII tokens for fallback matching."""
    tokens = []
    for raw in re.split(r"[\s,;|/]+", str(keyword or "").strip()):
        tok = _compact_token(raw)
        if len(tok) >= 2 and tok not in tokens:
            tokens.append(tok)
    return tokens


def cpe_matches_keyword(match, tokens):
    """True when every compact keyword token appears in CPE vendor+product."""
    if not tokens:
        return False
    blob = _compact_token(f"{match.get('vendor', '')} {match.get('product', '')}")
    return all(tok in blob for tok in tokens)


def description_matches_keyword(description, tokens):
    """True when every compact keyword token appears in the CVE description."""
    if not tokens:
        return False
    blob = _compact_token(description)
    return all(tok in blob for tok in tokens)


def _looks_placeholder(v):
    s = str(v or "").strip()
    if not s:
        return True
    return any(m in s for m in PLACEHOLDER_MARKS)


def _add_ids_from_text(text, existing):
    for mm in ID_RE.finditer(text or ""):
        existing.add(mm.group(0).upper())


def scan_project(root):
    """Return (existing_ids, manifest_software, manifest_version, warnings, discovered_ids)."""
    existing = set()
    discovered = set()
    warnings = []
    software = ""
    version = ""
    mp = os.path.join(root, "MANIFEST.json")
    if os.path.isfile(mp):
        try:
            with open(mp, "r", encoding="utf-8") as f:
                m = json.load(f)
            if isinstance(m, dict):
                raw_sw = str(m.get("software") or "").strip()
                raw_ver = str(m.get("version") or "").strip()
                software = "" if _looks_placeholder(raw_sw) else raw_sw
                version = "" if _looks_placeholder(raw_ver) else raw_ver
                cves = m.get("cves")
                if isinstance(cves, list):
                    for c in cves:
                        if isinstance(c, dict):
                            cid = str(c.get("id") or "").strip().upper()
                            if cid:
                                existing.add(cid)
                            df = c.get("discovered_from")
                            if cid and isinstance(df, str) and df.strip():
                                discovered.add(cid)
        except Exception as e:
            warnings.append(f"MANIFEST.json 解析失败: {e}")

    def scan_dir(sub):
        d = os.path.join(root, sub)
        if not os.path.isdir(d):
            return
        for dirpath, dirnames, filenames in os.walk(d):
            dirnames[:] = sorted(x for x in dirnames if x not in (".git", "__pycache__"))
            for fn in sorted(filenames):
                _add_ids_from_text(fn, existing)

    for sub in ("poc", "evidence", "docs", "report", "reports", "analysis"):
        scan_dir(sub)
    try:
        for fn in sorted(os.listdir(root)):
            if fn.endswith(".md"):
                _add_ids_from_text(fn, existing)
    except OSError:
        pass
    return existing, software, version, warnings, discovered


def evaluate_candidates(ordered_ids, api_records, ctx):
    """Return (candidates, selected_ids). ordered_ids is channel-ordered unique IDs."""
    seed = ctx["seed"]
    existing = ctx["existing_ids"]
    seed_products = ctx["seed_products"]
    kw_tokens = ctx.get("keyword_tokens") or []
    manifest_version = ctx["manifest_version"]
    same_product_only = ctx["same_product_only"]
    av_only = ctx["av_network_only"]
    max_candidates = ctx["max_candidates"]
    degraded = ctx["degraded"]

    candidates = []
    eligible = []  # (priority, channel_index, entry)

    for idx, cid in enumerate(ordered_ids):
        if cid == seed:
            continue
        rec = api_records.get(cid) if api_records else None
        cv = rec.get("cvss") if rec else None
        entry = {
            "id": cid,
            "url": ((rec or {}).get("url")
                    or "https://nvd.nist.gov/vuln/detail/" + cid),
            "published": rec.get("published", "") if rec else "",
            "cvss": cv.get("score") if cv else None,
            "vector": cv.get("vector", "") if cv else "",
            "av": cv.get("av", "") if cv else "",
            "vuln_status": rec.get("vuln_status", "") if rec else "",
            "version_match": "",
            "priority": None,
            "decision": "skipped",
            "reason": "",
            "eligible_reason": "",
            "description": rec.get("description", "") if rec else "",
        }
        candidates.append(entry)

        def skip(reason):
            entry["decision"] = "skipped"
            entry["reason"] = reason

        if cid in existing:
            skip("already-present")
            continue
        if rec is None:
            skip("api-enrichment-failed" if degraded else "no-api-record")
            continue
        if str(rec.get("vuln_status", "")).strip().casefold() == "rejected":
            skip("rejected")
            continue
        if av_only:
            if not cv or not cv.get("av"):
                skip("no-cvss")
                continue
            if cv["av"] != "N":
                skip("av-not-network")
                continue

        rec_cpes = rec.get("cpes") or []
        matched_cpes = []
        product_tag = ""
        if same_product_only:
            if seed_products:
                if not rec_cpes:
                    skip("no-cpe")
                    continue
                matched_cpes = [
                    m
                    for m in rec_cpes
                    if (norm_vendor(m.get("vendor")), norm_product(m.get("product")))
                    in seed_products
                ]
                if not matched_cpes:
                    skip("other-product")
                    continue
                product_tag = "same-product"
            elif kw_tokens:
                # Seed has no CPE (e.g. VulDB-only / unanalyzed CVE). Fall back to
                # the application keyword, but never silently claim an exact CPE
                # match: CPEs must carry every keyword token, or description must
                # when the candidate has no CPE.
                if rec_cpes:
                    matched_cpes = [
                        m for m in rec_cpes
                        if cpe_matches_keyword(m, kw_tokens)
                    ]
                    if not matched_cpes:
                        skip("other-product")
                        continue
                    product_tag = "keyword-match"
                else:
                    if not description_matches_keyword(
                            rec.get("description", ""), kw_tokens):
                        skip("no-cpe")
                        continue
                    product_tag = "keyword-match-desc"
            else:
                skip("no-seed-cpe")
                continue
        else:
            matched_cpes = rec_cpes
            product_tag = "product-unfiltered"

        if manifest_version and matched_cpes:
            statuses = [cpe_version_status(m, manifest_version) for m in matched_cpes]
            if "match" in statuses:
                vm = "match"
            elif "unknown" in statuses:
                vm = "unknown"
            else:
                vm = "mismatch"
        else:
            vm = "unknown"
        entry["version_match"] = vm
        if vm == "mismatch":
            skip("version-mismatch")
            continue

        priority = 1 if vm == "match" else 2
        av_tag = "av:N" if av_only else "av:any"
        entry["priority"] = priority
        entry["reason"] = f"{product_tag},{av_tag},version={vm}"
        entry["eligible_reason"] = entry["reason"]
        eligible.append((priority, idx, entry))

    # Deterministic order independent of which channel produced the IDs:
    # priority asc, published desc, CVE ID desc.
    eligible.sort(key=lambda t: t[2]["id"], reverse=True)
    eligible.sort(key=lambda t: t[2].get("published", "") or "", reverse=True)
    eligible.sort(key=lambda t: t[0])
    selected = []
    for i, (_prio, _idx, entry) in enumerate(eligible):
        if i < max_candidates:
            entry["decision"] = "selected"
            selected.append(entry["id"])
        else:
            entry["decision"] = "skipped"
            entry["reason"] = "over-limit"
    return candidates, selected

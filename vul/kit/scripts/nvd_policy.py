#!/usr/bin/env python3
"""Project scanning and candidate filtering policy for NVD expansion."""
import json
import os

from vul_common import ID_RE
from nvd_parse import cpe_version_status, norm_product, norm_vendor

PLACEHOLDER_MARKS = ("<", "待核实", "占位")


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
            "url": "https://nvd.nist.gov/vuln/detail/" + cid,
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
        if same_product_only:
            if not seed_products:
                skip("no-seed-cpe")
                continue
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
        else:
            matched_cpes = rec_cpes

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
        prod_tag = "same-product" if same_product_only else "product-unfiltered"
        av_tag = "av:N" if av_only else "av:any"
        entry["priority"] = priority
        entry["reason"] = f"{prod_tag},{av_tag},version={vm}"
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

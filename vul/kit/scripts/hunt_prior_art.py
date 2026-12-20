#!/usr/bin/env python3
"""Prior-art / duplicate check for hunt findings against NVD.

Reads a hunt report, a records.json mapping, or explicit keywords, queries the
NVD CVE API keywordSearch endpoint through nvd_http (same host allowlist,
TLS/redirect safety, cache/offline fixture behaviour as nvd-search), and prints
candidate CVE IDs for manual review.  A match is not automatically proof of
duplication; record the search scope and outcome in hunt/SUMMARY.md.

CLI:
  hunt_prior_art.py (--report FILE | --records FILE | --keyword TEXT ...)
                    [--limit N] [--timeout SEC] [--fail-on-match]
Exit codes: 0 query OK; 1 query failed or --fail-on-match found matches;
            2 usage error; 3 config/environment error.
Sentinel: HUNT_PRIOR_ART: OK matches=N queries=M  or  HUNT_PRIOR_ART: FAIL ...
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import hunt_report_check  # noqa: E402
import nvd_http  # noqa: E402


def _cna_list_from_records(path: Path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("containers"), dict):
        return [data["containers"].get("cna", data)]
    if isinstance(data, dict):
        out = []
        for v in data.values():
            if isinstance(v, dict):
                if isinstance(v.get("containers"), dict):
                    out.append(v["containers"].get("cna", v))
                else:
                    out.append(v)
        return out
    raise ValueError("records file must contain a CNA object or mapping")


def _queries_from_cnas(cnas):
    queries = []
    for cna in cnas:
        if not isinstance(cna, dict):
            continue
        for aff in cna.get("affected", []) or []:
            if not isinstance(aff, dict):
                continue
            product = str(aff.get("product") or "").strip()
            vendor = str(aff.get("vendor") or "").strip()
            if product:
                q = product if not vendor or vendor.lower() in product.lower() else f"{vendor} {product}"
                if q not in queries:
                    queries.append(q)
        title = str(cna.get("title") or "").strip()
        if not queries and title:
            queries.append(" ".join(title.split()[:6]))
    return queries


def _extract_match(vuln):
    if not isinstance(vuln, dict):
        return None
    cve = vuln.get("cve") if isinstance(vuln.get("cve"), dict) else vuln
    cve_id = cve.get("id")
    if not isinstance(cve_id, str) or not cve_id.startswith("CVE-"):
        return None
    desc = ""
    for d in cve.get("descriptions", []) or []:
        if isinstance(d, dict) and d.get("lang") == "en" and d.get("value"):
            desc = str(d["value"])
            break
    cwes = []
    for w in cve.get("weaknesses", []) or []:
        if not isinstance(w, dict):
            continue
        for d in w.get("descriptions", []) or []:
            if isinstance(d, dict) and d.get("value"):
                val = str(d["value"])
                if val not in cwes:
                    cwes.append(val)
    score = None
    severity = None
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if isinstance(arr, list) and arr:
            data = arr[0].get("cvssData", {}) if isinstance(arr[0], dict) else {}
            score = data.get("baseScore")
            severity = data.get("baseSeverity")
            break
    return {
        "id": cve_id,
        "description": desc[:240],
        "cwe": cwes,
        "score": score,
        "severity": severity,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="hunt_prior_art.py",
        description="Query NVD keywordSearch for prior art / duplicate CVEs.",
    )
    src = parser.add_mutually_exclusive_group()
    src.add_argument("--report", help="hunt report Markdown (CVE_SUBMISSION_JSON block)")
    src.add_argument("--records", help="records.json produced by hunt-check --records-out")
    parser.add_argument("--keyword", action="append", default=[],
                        help="explicit keyword query (repeatable)")
    parser.add_argument("--limit", type=int, default=5, help="max matches to display per query (1-50)")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--fail-on-match", action="store_true",
                        help="exit 1 when any candidate matches are found")
    args = parser.parse_args(argv)

    if args.limit < 1 or args.limit > 50:
        print("HUNT_PRIOR_ART: FAIL --limit must be 1-50")
        return 2
    if args.timeout <= 0:
        print("HUNT_PRIOR_ART: FAIL --timeout must be positive")
        return 2

    queries = list(args.keyword or [])
    if args.report:
        try:
            cnas = [hunt_report_check._extract_cna(Path(args.report))]
            queries.extend(_queries_from_cnas(cnas))
        except Exception as exc:  # noqa: BLE001
            print(f"HUNT_PRIOR_ART: FAIL cannot read report: {exc}")
            return 1
    elif args.records:
        try:
            cnas = _cna_list_from_records(Path(args.records))
            queries.extend(_queries_from_cnas(cnas))
        except Exception as exc:  # noqa: BLE001
            print(f"HUNT_PRIOR_ART: FAIL cannot read records: {exc}")
            return 1

    # de-duplicate while preserving order
    uniq = []
    for q in queries:
        q = q.strip()
        if q and q not in uniq:
            uniq.append(q)
    if not uniq:
        print("HUNT_PRIOR_ART: FAIL no query (provide --keyword or a report/records with product)")
        return 2

    seen = set()
    matches = []
    for query in uniq:
        url = nvd_http.API_BASE + "?" + urllib.parse.urlencode({
            "keywordSearch": query,
            "resultsPerPage": max(args.limit, 5),
        })
        try:
            text = nvd_http.fetch_text(
                "api-search", url, args.timeout, nvd_http.MAX_API_BYTES,
                "application/json",
            )
            obj = json.loads(text)
        except Exception as exc:  # noqa: BLE001
            print(f"HUNT_PRIOR_ART: FAIL query {query!r}: {exc}")
            return 1
        vulns = obj.get("vulnerabilities", []) if isinstance(obj, dict) else []
        shown = 0
        for vuln in vulns:
            m = _extract_match(vuln)
            if not m or m["id"] in seen:
                continue
            seen.add(m["id"])
            matches.append(m)
            print(
                f"[match] {m['id']} | score={m['score']} | "
                f"cwe={','.join(m['cwe']) or '-'} | {m['description']}"
            )
            shown += 1
            if shown >= args.limit:
                break
        total = obj.get("totalResults") if isinstance(obj, dict) else None
        if isinstance(total, int) and total > shown:
            print(f"[info] query {query!r}: showing {shown}/{total} (raise --limit to inspect)")

    print(f"HUNT_PRIOR_ART: OK matches={len(matches)} queries={len(uniq)}")
    if args.fail_on_match and matches:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

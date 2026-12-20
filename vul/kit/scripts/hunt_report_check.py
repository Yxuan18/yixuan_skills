#!/usr/bin/env python3
"""Validate vul hunt Markdown reports for CVE submission readiness.

A CVE-ready hunt report is Markdown containing:
  * a fenced JSON block between CVE_SUBMISSION_JSON:BEGIN/END markers holding
    the CNA fields accepted by MITRE CVE JSON 5.x / the CNA-LR portal;
  * required human-readable sections (technical details, verification evidence,
    impact, remediation, disclosure, attack surface trace);
  * a CONFIRMED verification status and no template placeholders.

Checks include CVE field shape/lengths, CWE format and portal rule (description
must start with the CWE id), CVSS 3.1 consistency (components <-> vector <->
score <-> severity), reference URL shape/tags, credits/timeline/source enums,
supported report ID in filename, and configured forbidden literals.

CLI:
  hunt_report_check.py [--json] [--root DIR] [--check-urls]
                       [--records-out FILE] <report.md|dir> [<report.md|dir> ...]
Exit codes: 0 PASS, 1 validation failure, 2 usage error, 3 config error.
Sentinel (human mode): HUNT_CHECK: PASS n=n  or  HUNT_CHECK: FAIL pass=p total=t
"""
import argparse
import json
import math
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import hunt_evidence  # noqa: E402
import vul_common  # noqa: E402
import vul_config  # noqa: E402

CWE_DATA_PATH = HERE.parent / "data" / "cwe-mappable.json"
_CWE_NAMES = None

ALLOWED_X_ACK = {"YES", "NO"}
ALLOWED_X_OTHER_CNA = {
    "YES-NO-RESPONSE",
    "YES-DID-NOT-GET-CVE-ID",
    "YES-COMMUNICATION-FAILED",
    "NO",
    "IN-CNA-LR-SCOPE",
}
ALLOWED_X_PUBLICATION = {"YES", "NO"}

DATA_BEGIN = "<!-- CVE_SUBMISSION_JSON:BEGIN -->"
DATA_END = "<!-- CVE_SUBMISSION_JSON:END -->"

PLACEHOLDER_RE = re.compile(
    r"__TBD[A-Z0-9_]*__|<TBD>|\[TBD\]|CVE-XXXX", re.IGNORECASE
)
CWE_ID_RE = re.compile(r"^CWE-[1-9][0-9]+$")
URL_RE = re.compile(r"^(ftp|http)s?://\S+$")
ISO_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
)
ALLOWED_REFERENCE_TAGS = {
    "broken-link", "customer-entitlement", "exploit", "government-resource",
    "issue-tracking", "mailing-list", "not-applicable", "patch",
    "permission-required", "media-coverage", "product", "related",
    "release-notes", "signature", "technical-description",
    "third-party-advisory", "vendor-advisory", "vdb-entry",
}
ALLOWED_CREDIT_TYPES = {
    "finder", "reporter", "tool", "sponsor", "analyst", "coordinator",
    "remediation-developer", "remediation-reviewer", "remediation-verifier",
    "other",
}
ALLOWED_AFFECTED_STATUS = {"affected", "unaffected", "unknown"}
ALLOWED_DISCOVERY = {"EXTERNAL", "INTERNAL", "UNKNOWN"}
REQUIRED_SECTIONS = (
    "technical details",
    "verification evidence",
    "impact",
    "remediation",
    "disclosure",
    "attack surface trace",
)

# ---------------------------------------------------------------- CVSS 3.1

CVSS31_ENUMS = {
    "attackVector": {"NETWORK": "N", "ADJACENT_NETWORK": "A", "LOCAL": "L", "PHYSICAL": "P"},
    "attackComplexity": {"LOW": "L", "HIGH": "H"},
    "privilegesRequired": {"NONE": "N", "LOW": "L", "HIGH": "H"},
    "userInteraction": {"NONE": "N", "REQUIRED": "R"},
    "scope": {"UNCHANGED": "U", "CHANGED": "C"},
    "confidentialityImpact": {"HIGH": "H", "LOW": "L", "NONE": "N"},
    "integrityImpact": {"HIGH": "H", "LOW": "L", "NONE": "N"},
    "availabilityImpact": {"HIGH": "H", "LOW": "L", "NONE": "N"},
}
VECTOR_ORDER = [
    ("AV", "attackVector"),
    ("AC", "attackComplexity"),
    ("PR", "privilegesRequired"),
    ("UI", "userInteraction"),
    ("S", "scope"),
    ("C", "confidentialityImpact"),
    ("I", "integrityImpact"),
    ("A", "availabilityImpact"),
]
AV_W = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC_W = {"L": 0.77, "H": 0.44}
UI_W = {"N": 0.85, "R": 0.62}
CIA_W = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup1(x):
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss31_from_components(comp):
    codes = {}
    for field, mapping in CVSS31_ENUMS.items():
        v = comp.get(field)
        if v not in mapping:
            raise ValueError("invalid or missing %s: %r" % (field, v))
        codes[field] = mapping[v]
    vector = "CVSS:3.1/" + "/".join(
        "%s:%s" % (code, codes[field]) for code, field in VECTOR_ORDER
    )
    scope_changed = codes["scope"] == "C"
    iss = 1 - (
        (1 - CIA_W[codes["confidentialityImpact"]])
        * (1 - CIA_W[codes["integrityImpact"]])
        * (1 - CIA_W[codes["availabilityImpact"]])
    )
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    pr = codes["privilegesRequired"]
    if scope_changed:
        pr_w = {"N": 0.85, "L": 0.68, "H": 0.5}[pr]
    else:
        pr_w = {"N": 0.85, "L": 0.62, "H": 0.27}[pr]
    exploitability = (
        8.22 * AV_W[codes["attackVector"]] * AC_W[codes["attackComplexity"]]
        * pr_w * UI_W[codes["userInteraction"]]
    )
    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = _roundup1(min(1.08 * (impact + exploitability), 10))
    else:
        score = _roundup1(min(impact + exploitability, 10))
    if score == 0:
        sev = "NONE"
    elif score < 4.0:
        sev = "LOW"
    elif score < 7.0:
        sev = "MEDIUM"
    elif score < 9.0:
        sev = "HIGH"
    else:
        sev = "CRITICAL"
    return vector, score, sev


def parse_cvss31_vector(vector):
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise ValueError("vectorString must start with CVSS:3.1/")
    code_to_field = {code: field for code, field in VECTOR_ORDER}
    out = {}
    for part in vector.split("/")[1:]:
        if ":" not in part:
            raise ValueError("bad vector segment: %r" % part)
        code, val = part.split(":", 1)
        field = code_to_field.get(code)
        if not field:
            raise ValueError("unknown vector metric: %r" % code)
        rev = {v: k for k, v in CVSS31_ENUMS[field].items()}
        if val not in rev:
            raise ValueError("invalid value %r for %s" % (val, code))
        out[field] = rev[val]
    return out


# ---------------------------------------------------------------- helpers

def _err(errors, msg):
    errors.append(str(msg))


def _check_placeholders(value, path, errors):
    if isinstance(value, str):
        m = PLACEHOLDER_RE.search(value)
        if m:
            _err(errors, "%s: template placeholder %r" % (path, m.group(0)))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            _check_placeholders(v, "%s[%d]" % (path, i), errors)
    elif isinstance(value, dict):
        for k, v in value.items():
            _check_placeholders(v, "%s.%s" % (path, k) if path else str(k), errors)


def _nonempty_str(v):
    return isinstance(v, str) and bool(v.strip())


def _extract_json_block(text):
    start = text.find(DATA_BEGIN)
    if start == -1:
        raise ValueError("missing %s marker" % DATA_BEGIN)
    end = text.find(DATA_END, start)
    if end == -1:
        raise ValueError("missing %s marker" % DATA_END)
    block = text[start + len(DATA_BEGIN):end].strip()
    if block.startswith("```"):
        lines = block.splitlines()
        if lines and lines[0].strip().startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        block = "\n".join(lines).strip()
    if not block:
        raise ValueError("empty CVE_SUBMISSION_JSON block")
    return json.loads(block)


def _check_affected(cna, errors):
    affected = cna.get("affected")
    if not isinstance(affected, list) or not affected:
        _err(errors, "affected: must be a non-empty array")
        return
    for i, item in enumerate(affected):
        p = "affected[%d]" % i
        if not isinstance(item, dict):
            _err(errors, p + ": must be an object")
            continue
        for key in ("vendor", "product"):
            if not _nonempty_str(item.get(key)):
                _err(errors, "%s.%s: non-empty string required" % (p, key))
        versions = item.get("versions")
        if not isinstance(versions, list) or not versions:
            _err(errors, p + ".versions: non-empty array required")
        else:
            for j, ver in enumerate(versions):
                vp = "%s.versions[%d]" % (p, j)
                if not isinstance(ver, dict):
                    _err(errors, vp + ": must be an object")
                    continue
                if not _nonempty_str(ver.get("version")):
                    _err(errors, vp + ".version: non-empty string required")
                if ver.get("status") not in ALLOWED_AFFECTED_STATUS:
                    _err(errors, vp + ".status: must be one of %s" %
                         sorted(ALLOWED_AFFECTED_STATUS))
        if "defaultStatus" in item and item["defaultStatus"] not in ALLOWED_AFFECTED_STATUS:
            _err(errors, p + ".defaultStatus: must be one of %s" %
                 sorted(ALLOWED_AFFECTED_STATUS))


def _load_cwe_names():
    global _CWE_NAMES
    if _CWE_NAMES is not None:
        return _CWE_NAMES
    names = {}
    try:
        data = json.loads(CWE_DATA_PATH.read_text(encoding="utf-8"))
        for line in data.get("examples", []):
            if not isinstance(line, str):
                continue
            m = re.match(r"^(CWE-\d+)\s+(.+)$", line.strip())
            if m:
                names[m.group(1)] = m.group(2).strip()
    except (OSError, json.JSONDecodeError):
        names = {}
    _CWE_NAMES = names
    return names


def _norm_cwe_name(name):
    return re.sub(r"[\s'\"`’]+", " ", name).strip().casefold()


def _check_problem_types(cna, errors):
    pts = cna.get("problemTypes")
    if not isinstance(pts, list) or not pts:
        _err(errors, "problemTypes: non-empty array required")
        return
    cwe_names = _load_cwe_names()
    found = False
    for i, pt in enumerate(pts):
        if not isinstance(pt, dict):
            _err(errors, "problemTypes[%d]: must be an object" % i)
            continue
        descs = pt.get("descriptions")
        if not isinstance(descs, list) or not descs:
            _err(errors, "problemTypes[%d].descriptions: non-empty array required" % i)
            continue
        for j, d in enumerate(descs):
            p = "problemTypes[%d].descriptions[%d]" % (i, j)
            if not isinstance(d, dict):
                _err(errors, p + ": must be an object")
                continue
            cwe = d.get("cweId")
            if not isinstance(cwe, str) or not CWE_ID_RE.match(cwe):
                _err(errors, p + ".cweId: must match ^CWE-[1-9][0-9]+$")
                continue
            text = d.get("description")
            if not isinstance(text, str) or not re.match(
                    r"^%s\s+\S" % re.escape(cwe), text):
                _err(errors, p + ".description: must start with '%s <CWE name>'" % cwe)
            elif cwe in cwe_names:
                rest = text[len(cwe):].strip()
                if _norm_cwe_name(rest) != _norm_cwe_name(cwe_names[cwe]):
                    _err(errors, p + ".description: CWE name should match official "
                         "%r" % cwe_names[cwe])
            if d.get("type") != "CWE":
                _err(errors, p + ".type: must be 'CWE'")
            found = True
    if not found:
        _err(errors, "problemTypes: at least one valid CWE entry required")


def _check_cvss(cna, errors):
    metrics = cna.get("metrics")
    if not isinstance(metrics, list) or not metrics:
        _err(errors, "metrics: non-empty array required")
        return
    cvss_entry = None
    for m in metrics:
        if isinstance(m, dict) and isinstance(m.get("cvssV3_1"), dict):
            cvss_entry = m
            break
    if cvss_entry is None:
        _err(errors, "metrics: no cvssV3_1 entry found")
        return
    if cvss_entry.get("format") != "CVSS":
        _err(errors, "metrics[].format: must be 'CVSS'")
    if not isinstance(cvss_entry.get("scenarios"), list) or not cvss_entry["scenarios"]:
        _err(errors, "metrics[].scenarios: non-empty array required")
    cv = cvss_entry["cvssV3_1"]
    if cv.get("version") != "3.1":
        _err(errors, "cvssV3_1.version: must be '3.1'")
    try:
        vector, score, sev = cvss31_from_components(cv)
    except ValueError as exc:
        _err(errors, "cvssV3_1: %s" % exc)
        vector = score = sev = None
    if vector is not None:
        if cv.get("vectorString") != vector:
            _err(errors, "cvssV3_1.vectorString: expected %s, got %r" %
                 (vector, cv.get("vectorString")))
        if isinstance(cv.get("baseScore"), bool) or not isinstance(
                cv.get("baseScore"), (int, float)):
            _err(errors, "cvssV3_1.baseScore: number required (expected %.1f)" % score)
        elif abs(float(cv["baseScore"]) - score) > 1e-6:
            _err(errors, "cvssV3_1.baseScore: expected %.1f, got %r" %
                 (score, cv.get("baseScore")))
        if cv.get("baseSeverity") != sev:
            _err(errors, "cvssV3_1.baseSeverity: expected %s, got %r" %
                 (sev, cv.get("baseSeverity")))
    vs = cv.get("vectorString")
    if isinstance(vs, str) and vs.startswith("CVSS:3.1/"):
        try:
            parsed = parse_cvss31_vector(vs)
            for field in CVSS31_ENUMS:
                if field in cv and cv.get(field) != parsed.get(field):
                    _err(errors, "cvssV3_1.%s: disagrees with vectorString" % field)
        except ValueError as exc:
            _err(errors, "cvssV3_1.vectorString: %s" % exc)


def _check_references(cna, errors):
    refs = cna.get("references")
    if not isinstance(refs, list) or not refs:
        _err(errors, "references: non-empty array required")
        return
    for i, ref in enumerate(refs):
        p = "references[%d]" % i
        if not isinstance(ref, dict):
            _err(errors, p + ": must be an object")
            continue
        url = ref.get("url")
        if not isinstance(url, str) or not URL_RE.match(url):
            _err(errors, p + ".url: must match ^(ftp|http)s?://\\S+$")
        if not _nonempty_str(ref.get("name")):
            _err(errors, p + ".name: non-empty string required")
        tags = ref.get("tags")
        if not isinstance(tags, list) or not tags:
            _err(errors, p + ".tags: non-empty array required")
        else:
            for tag in tags:
                if tag not in ALLOWED_REFERENCE_TAGS:
                    _err(errors, p + ".tags: unknown tag %r" % (tag,))


def _check_credits(cna, errors):
    credits = cna.get("credits")
    if not isinstance(credits, list) or not credits:
        _err(errors, "credits: non-empty array required")
        return
    for i, credit in enumerate(credits):
        p = "credits[%d]" % i
        if not isinstance(credit, dict):
            _err(errors, p + ": must be an object")
            continue
        if not _nonempty_str(credit.get("value")):
            _err(errors, p + ".value: non-empty string required")
        if credit.get("type") not in ALLOWED_CREDIT_TYPES:
            _err(errors, p + ".type: must be one of %s" %
                 sorted(ALLOWED_CREDIT_TYPES))


def _check_timeline(cna, errors):
    timeline = cna.get("timeline")
    if not isinstance(timeline, list) or not timeline:
        _err(errors, "timeline: non-empty array required")
        return
    for i, item in enumerate(timeline):
        p = "timeline[%d]" % i
        if not isinstance(item, dict):
            _err(errors, p + ": must be an object")
            continue
        t = item.get("time")
        if not isinstance(t, str) or not ISO_TIME_RE.match(t):
            _err(errors, p + ".time: must be ISO time with timezone")
        if not _nonempty_str(item.get("lang")):
            _err(errors, p + ".lang: non-empty string required")
        if not _nonempty_str(item.get("value")):
            _err(errors, p + ".value: non-empty string required")


def _check_portal_fields(cna, errors):
    rl = cna.get("x_Read_Landing")
    if not isinstance(rl, dict) or rl.get("x_Acknowledge") not in ALLOWED_X_ACK:
        _err(errors, "x_Read_Landing.x_Acknowledge: must be one of %s" %
             sorted(ALLOWED_X_ACK))
    oc = cna.get("x_Other_CNA")
    if not isinstance(oc, dict) or oc.get("x_CNA_Contact") not in ALLOWED_X_OTHER_CNA:
        _err(errors, "x_Other_CNA.x_CNA_Contact: must be one of %s" %
             sorted(ALLOWED_X_OTHER_CNA))
    rt = cna.get("x_Request_Type")
    if not isinstance(rt, dict) or rt.get("x_Publication_Request") not in ALLOWED_X_PUBLICATION:
        _err(errors, "x_Request_Type.x_Publication_Request: must be one of %s" %
             sorted(ALLOWED_X_PUBLICATION))


def _check_url_reachability(cna, errors):
    refs = cna.get("references")
    if not isinstance(refs, list):
        return
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for i, ref in enumerate(refs):
        if not isinstance(ref, dict):
            continue
        url = ref.get("url")
        if not isinstance(url, str) or not url.lower().startswith(("http://", "https://")):
            continue
        req = urllib.request.Request(url, method="GET", headers={
            "User-Agent": "vul-hunt-url-check/1",
        })
        try:
            with opener.open(req, timeout=8) as resp:
                status = resp.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        except Exception as exc:  # noqa: BLE001
            _err(errors, "references[%d].url unreachable: %s" % (i, exc))
            continue
        if not 200 <= status < 400:
            _err(errors, "references[%d].url returned HTTP %s" % (i, status))


def _check_cna(cna, filename_id, errors, check_urls=False):
    title = cna.get("title")
    if not _nonempty_str(title):
        _err(errors, "title: non-empty string required")
    elif len(title) > 256:
        _err(errors, "title: must be <= 256 chars")

    descs = cna.get("descriptions")
    if not isinstance(descs, list) or not descs:
        _err(errors, "descriptions: non-empty array required")
    else:
        en = [d for d in descs if isinstance(d, dict) and d.get("lang") == "en"]
        if not en:
            _err(errors, "descriptions: an English (lang=en) entry is required")
        for i, d in enumerate(descs):
            p = "descriptions[%d]" % i
            if not isinstance(d, dict):
                _err(errors, p + ": must be an object")
                continue
            val = d.get("value")
            if not _nonempty_str(val):
                _err(errors, p + ".value: non-empty string required")
            elif len(val) > 4096:
                _err(errors, p + ".value: must be <= 4096 chars")

    _check_affected(cna, errors)
    _check_problem_types(cna, errors)
    _check_cvss(cna, errors)
    _check_references(cna, errors)
    _check_credits(cna, errors)
    _check_timeline(cna, errors)

    source = cna.get("source")
    if not isinstance(source, dict) or source.get("discovery") not in ALLOWED_DISCOVERY:
        _err(errors, "source.discovery: must be one of %s" % sorted(ALLOWED_DISCOVERY))

    _check_portal_fields(cna, errors)
    if check_urls:
        _check_url_reachability(cna, errors)

    if filename_id.upper().startswith("VULN-"):
        info = cna.get("x_additionalInformation")
        if not isinstance(info, str) or (
                "naming anchor" not in info.casefold()
                and "not an assigned cve" not in info.casefold()):
            _err(errors, "x_additionalInformation: for VULN-* reports state that the "
                         "filename/id is a naming anchor, not an assigned CVE ID")


def _check_sections(text, errors):
    headings = list(re.finditer(r"^##\s+(.+?)\s*$", text, re.MULTILINE))
    lowered = [m.group(1).strip().casefold() for m in headings]
    for required in REQUIRED_SECTIONS:
        idx = next((i for i, h in enumerate(lowered) if required in h), None)
        if idx is None:
            _err(errors, "missing required human section: ## ...%s..." % required)
            continue
        start = headings[idx].end()
        end = headings[idx + 1].start() if idx + 1 < len(headings) else len(text)
        body = text[start:end].strip()
        if not body:
            _err(errors, "required section %r has empty body" % required)
        elif PLACEHOLDER_RE.search(body):
            _err(errors, "required section %r still contains template placeholder" % required)


def _resolve_manifest(raw, root, report_path):
    p = Path(raw)
    if p.is_absolute():
        return p if p.is_file() else None
    candidates = [
        Path(root).resolve() / p,
        report_path.resolve().parent.parent.parent / p,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def validate_report(path, forbidden_literals=None, root=".", check_urls=False):
    path = Path(path)
    errors = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [f"cannot read report: {exc}"]

    m = vul_common.ID_RE.search(path.name)
    if not m:
        _err(errors, "filename must contain a valid ID (VULN-<slug> / CVE-YYYY-NNNN+)")
        filename_id = None
    else:
        filename_id = m.group(0)

    if not re.search(r"^\*\*Verification status:\*\*\s*CONFIRMED\s*$",
                     text, re.MULTILINE):
        _err(errors, "must contain '**Verification status:** CONFIRMED'")
    if filename_id:
        rid = re.search(r"^\*\*Report ID:\*\*\s*([A-Za-z0-9_-]+)\s*$",
                        text, re.MULTILINE)
        if not rid:
            _err(errors, "must contain '**Report ID:** <id>'")
        elif rid.group(1).casefold() != filename_id.casefold():
            _err(errors, "Report ID %r does not match filename ID %r" %
                 (rid.group(1), filename_id))

    secret_hits = hunt_evidence.find_secret_matches(text)
    if secret_hits:
        _err(errors, "contains unredacted secret pattern(s): %s" %
             ", ".join(secret_hits))

    m_ev = re.search(r"^\*\*Evidence manifest:\*\*\s*(\S+)\s*$", text, re.MULTILINE)
    if not m_ev:
        _err(errors, "must contain '**Evidence manifest:** <path>'")
    else:
        manifest_path = _resolve_manifest(m_ev.group(1), root, path)
        if manifest_path is None:
            _err(errors, "evidence manifest not found: %r" % m_ev.group(1))
        else:
            for ev_err in hunt_evidence.verify(manifest_path):
                _err(errors, "evidence manifest: %s" % ev_err)
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                manifest = None
            if isinstance(manifest, dict) and filename_id:
                mid = manifest.get("report_id")
                if isinstance(mid, str) and mid.casefold() != filename_id.casefold():
                    _err(errors, "evidence manifest report_id %r does not match "
                         "filename ID %r" % (mid, filename_id))

    m_ph = PLACEHOLDER_RE.search(text)
    if m_ph:
        _err(errors, "document contains template placeholder %r" % m_ph.group(0))

    try:
        data = _extract_json_block(text)
    except Exception as exc:  # noqa: BLE001
        _err(errors, "CVE_SUBMISSION_JSON block: %s" % exc)
        data = None
    if data is not None:
        cna = data
        if isinstance(data, dict) and isinstance(data.get("containers"), dict):
            cna = data["containers"].get("cna", data)
        if not isinstance(cna, dict):
            _err(errors, "CVE_SUBMISSION_JSON block must be a JSON object")
        else:
            _check_placeholders(cna, "cna", errors)
            _check_cna(cna, filename_id or "", errors, check_urls=check_urls)

    _check_sections(text, errors)

    if forbidden_literals:
        lowered_text = text.casefold()
        for lit in forbidden_literals:
            if lit and lit.casefold() in lowered_text:
                _err(errors, "contains forbidden literal %r" % lit)
    return errors


def _collect(paths):
    files = []
    missing = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            found = sorted(pp.rglob("*.md"))
            files.extend(found)
        elif pp.is_file():
            files.append(pp)
        else:
            missing.append(str(pp))
    return files, missing


def _extract_cna(path):
    text = Path(path).read_text(encoding="utf-8")
    data = _extract_json_block(text)
    if isinstance(data, dict) and isinstance(data.get("containers"), dict):
        return data["containers"].get("cna", data)
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate vul hunt CVE-submission Markdown reports")
    parser.add_argument("--json", action="store_true", help="emit JSON result")
    parser.add_argument("--root", default=".", help="project root for relative evidence paths")
    parser.add_argument("--check-urls", action="store_true",
                        help="fetch reference URLs and require HTTP 2xx/3xx")
    parser.add_argument("--records-out", default=None,
                        help="write {report_filename: cna} JSON for CVE submission tooling")
    parser.add_argument("paths", nargs="+", help="report markdown files or directories")
    args = parser.parse_args(argv)

    files, missing = _collect(args.paths)
    try:
        cfg = vul_config.load_config()
        forbidden = cfg.get("forbidden_literals", [])
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 3

    results = {}
    failed = 0
    for miss in missing:
        results[miss] = [f"path not found: {miss}"]
        failed += 1
    if not files and not missing:
        results["<none>"] = ["no Markdown report files found"]
        failed += 1
    for path in files:
        errs = validate_report(path, forbidden, root=args.root,
                               check_urls=args.check_urls)
        results[str(path)] = errs
        if errs:
            failed += 1

    total = len(results)
    passed = total - failed
    records_written = None
    if args.records_out and failed == 0 and total > 0 and files:
        try:
            records = {Path(path).name: _extract_cna(path) for path in files}
            out = Path(args.records_out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                json.dumps(records, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            records_written = str(out)
        except Exception as exc:  # noqa: BLE001
            results["<records>"] = [f"cannot write records: {exc}"]
            failed += 1
            total = len(results)
            passed = total - failed

    if args.json:
        payload = {
            "ok": failed == 0 and total > 0,
            "passed": passed,
            "total": total,
            "results": results,
        }
        if records_written:
            payload["records_out"] = records_written
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for path, errs in results.items():
            if errs:
                print("[FAIL] %s" % path)
                for e in errs:
                    print("       - %s" % e)
            else:
                print("[PASS] %s" % path)
        if records_written:
            print("HUNT_RECORDS: WROTE %d -> %s" % (len(files), records_written))
        if failed == 0 and total > 0:
            print("HUNT_CHECK: PASS %d/%d" % (passed, total))
        else:
            print("HUNT_CHECK: FAIL %d/%d" % (passed, total))
    return 0 if failed == 0 and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Seal and verify hunt evidence bundles.

Evidence files are JSON events produced by hunt_probe.py (or hand-written
structured records for non-HTTP findings).  `seal` creates a sha256 manifest;
`verify` checks that every manifest entry matches its file, no unsealed event
was added, and no obvious secret patterns remain in the evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# Patterns are intentionally conservative: false positives are preferable to
# leaking a credential into a CVE submission or worker transcript.
REDACTIONS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)(['\"]?\b(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)"
            r"\b['\"]?\s*[:=]\s*['\"]?)(?!\[REDACTED\])[^\s'\"\r\n,}][^'\"\r\n,}]*"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)(['\"]?\b(?:password|passwd|pwd|secret|token|api[_-]?key|"
            r"access[_-]?token|refresh[_-]?token|client[_-]?secret)"
            r"\b['\"]?\s*[:=]\s*['\"]?)(?!\[REDACTED\])[^'\"\s&,}\r\n]+"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.S,
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED KEY]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED JWT]",
    ),
]

SCAN_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)['\"]?\b(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)"
            r"\b['\"]?\s*[:=]\s*['\"]?(?!\[REDACTED\])[^\s'\"\r\n,}][^'\"\r\n,}]*"
        ),
        "sensitive header",
    ),
    (
        re.compile(
            r"(?i)['\"]?\b(?:password|passwd|pwd|secret|token|api[_-]?key|"
            r"access[_-]?token|refresh[_-]?token|client[_-]?secret)"
            r"\b['\"]?\s*[:=]\s*['\"]?(?!\[REDACTED\])[A-Za-z0-9._~+/=-]{4,}"
        ),
        "credential value",
    ),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "github token"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws key"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "jwt",
    ),
]

EVIDENCE_DIR_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class EvidenceError(Exception):
    """Evidence sealing/verification failure."""


def redact_text(text: str) -> str:
    if not isinstance(text, str):
        return text
    out = text
    for pat, repl in REDACTIONS:
        out = pat.sub(repl, out)
    return out


def find_secret_matches(text: str) -> list[str]:
    if not isinstance(text, str):
        return []
    labels: list[str] = []
    for pat, label in SCAN_PATTERNS:
        if pat.search(text) and label not in labels:
            labels.append(label)
    return labels


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_child(directory: Path, name: str) -> Path:
    if not isinstance(name, str) or not name or Path(name).name != name:
        raise EvidenceError(f"invalid evidence file name: {name!r}")
    p = (directory / name).resolve()
    if p.parent != directory.resolve():
        raise EvidenceError(f"evidence file escapes directory: {name!r}")
    return p


def _atomic_write_json(path: Path, payload: dict) -> None:
    data = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=".manifest-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def seal(directory: str | Path, report_id: str) -> Path:
    d = Path(directory)
    if not d.is_dir():
        raise EvidenceError(f"evidence directory not found: {d}")
    if not isinstance(report_id, str) or not report_id.strip():
        raise EvidenceError("report_id is required")
    events = sorted(p for p in d.glob("event-*.json") if p.is_file())
    if not events:
        raise EvidenceError(f"no event-*.json files in {d}")
    files: list[dict] = []
    scope_hashes: set[str] = set()
    for ev in events:
        try:
            text = ev.read_text(encoding="utf-8")
        except OSError as exc:
            raise EvidenceError(f"cannot read {ev.name}: {exc}") from exc
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise EvidenceError(f"{ev.name} is not valid JSON: {exc}") from exc
        if (
            not isinstance(obj, dict)
            or not obj.get("run_id")
            or not obj.get("case")
            or not isinstance(obj.get("request"), dict)
            or not isinstance(obj.get("response"), dict)
        ):
            raise EvidenceError(
                f"{ev.name} must be an object with run_id, case, request, response"
            )
        hits = find_secret_matches(text)
        if hits:
            raise EvidenceError(
                f"{ev.name} contains unredacted secret pattern(s): {', '.join(hits)}"
            )
        if isinstance(obj.get("scope_sha256"), str) and obj["scope_sha256"]:
            scope_hashes.add(obj["scope_sha256"])
        files.append(
            {"name": ev.name, "sha256": _sha256_file(ev), "size": ev.stat().st_size}
        )
    if len(scope_hashes) > 1:
        raise EvidenceError(
            "events were captured against different scope.json contents; "
            "re-capture evidence against the current scope"
        )
    manifest = {
        "schema": 1,
        "report_id": report_id.strip(),
        "sealed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files,
    }
    if scope_hashes:
        manifest["scope_sha256"] = next(iter(scope_hashes))
    out = d / "manifest.json"
    _atomic_write_json(out, manifest)
    return out


def verify(manifest_path: str | Path) -> list[str]:
    errors: list[str] = []
    mp = Path(manifest_path)
    if not mp.is_file():
        return [f"manifest not found: {mp}"]
    try:
        manifest = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"cannot parse manifest {mp}: {exc}"]
    if not isinstance(manifest, dict):
        return ["manifest must be a JSON object"]
    if manifest.get("schema") != 1:
        errors.append(f"unsupported manifest schema: {manifest.get('schema')!r}")
    if not isinstance(manifest.get("report_id"), str) or not manifest["report_id"].strip():
        errors.append("manifest report_id is missing")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        errors.append("manifest files must be a non-empty list")
        return errors
    directory = mp.parent
    listed: set[str] = set()
    for i, entry in enumerate(files):
        if not isinstance(entry, dict):
            errors.append(f"files[{i}] is not an object")
            continue
        name = entry.get("name")
        try:
            fp = _safe_child(directory, name)
        except EvidenceError as exc:
            errors.append(str(exc))
            continue
        if name in listed:
            errors.append(f"duplicate manifest entry: {name}")
            continue
        listed.add(name)
        if not fp.is_file():
            errors.append(f"manifest file missing: {name}")
            continue
        if not isinstance(entry.get("size"), int) or fp.stat().st_size != entry["size"]:
            errors.append(f"size mismatch: {name}")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64:
            errors.append(f"invalid sha256 in manifest: {name}")
        elif _sha256_file(fp) != digest:
            errors.append(f"sha256 mismatch: {name}")
        try:
            text = fp.read_text(encoding="utf-8")
            obj = json.loads(text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"cannot parse evidence {name}: {exc}")
            continue
        if (
            not isinstance(obj, dict)
            or not obj.get("run_id")
            or not obj.get("case")
            or not isinstance(obj.get("request"), dict)
            or not isinstance(obj.get("response"), dict)
        ):
            errors.append(
                f"{name}: evidence must be an object with run_id, case, request, response"
            )
        manifest_scope = manifest.get("scope_sha256")
        if isinstance(manifest_scope, str) and manifest_scope:
            if obj.get("scope_sha256") != manifest_scope:
                errors.append(f"{name}: scope_sha256 does not match manifest scope")
        hits = find_secret_matches(text)
        if hits:
            errors.append(
                f"{name}: unredacted secret pattern(s): {', '.join(hits)}"
            )
    # Evidence added after sealing is not covered by the manifest.
    actual = {p.name for p in directory.glob("event-*.json") if p.is_file()}
    extra = sorted(actual - listed)
    if extra:
        errors.append(f"unsealed evidence file(s): {', '.join(extra)}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hunt_evidence.py",
        description="Seal or verify hunt evidence bundles (sha256 manifest + secret scan).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    seal_p = sub.add_parser("seal", help="seal event-*.json files into manifest.json")
    seal_p.add_argument("--report-id", required=True)
    seal_p.add_argument("directory")
    verify_p = sub.add_parser("verify", help="verify an evidence manifest and its files")
    verify_p.add_argument("manifest")
    args = parser.parse_args(argv)

    if args.cmd == "seal":
        try:
            out = seal(args.directory, args.report_id)
        except EvidenceError as exc:
            print(f"HUNT_EVIDENCE: FAIL {exc}")
            return 1
        count = len(json.loads(out.read_text(encoding="utf-8"))["files"])
        print(
            f"HUNT_EVIDENCE: SEALED report_id={args.report_id} "
            f"files={count} manifest={out}"
        )
        return 0

    errors = verify(args.manifest)
    if errors:
        for err in errors:
            print(f"HUNT_EVIDENCE: FAIL {err}")
        return 1
    try:
        count = len(json.loads(Path(args.manifest).read_text(encoding="utf-8"))["files"])
    except Exception:
        count = 0
    print(f"HUNT_EVIDENCE: PASS files={count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

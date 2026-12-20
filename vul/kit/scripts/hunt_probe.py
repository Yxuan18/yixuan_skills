#!/usr/bin/env python3
"""Scope-controlled HTTP probe with redacted evidence capture.

All network probes in hunt mode should go through this script (or an equivalent
tested wrapper).  It enforces hunt/scope.json before the request, re-checks
redirect targets against the same scope, disables environment proxies, stores a
redacted request/response event under hunt/evidence/<tag>/, and stamps the
request with the run id so evidence can be tied to a reproducible attempt.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

SELF_DIR = Path(__file__).resolve().parent
if str(SELF_DIR) not in sys.path:
    sys.path.insert(0, str(SELF_DIR))

import hunt_evidence  # noqa: E402
import hunt_scope  # noqa: E402

HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
}


class _ScopeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, scope: dict):
        super().__init__()
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Redirects can escape an allowlist; validate every hop before following.
        hunt_scope.validate_url(newurl, self.scope)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _parse_headers(raw_headers: list[str]) -> list[tuple[str, str]]:
    headers: list[tuple[str, str]] = []
    for raw in raw_headers:
        if "\r" in raw or "\n" in raw:
            raise ValueError("header contains newline")
        if ":" not in raw:
            raise ValueError(f"header must be 'Name: Value': {raw!r}")
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name or not HEADER_NAME_RE.match(name):
            raise ValueError(f"invalid header name: {name!r}")
        headers.append((name, value))
    return headers


def _store_value(name: str, value: str) -> str:
    lower = name.lower()
    if lower in SENSITIVE_HEADER_NAMES or any(
        marker in lower for marker in ("token", "secret", "key", "auth", "cookie", "password")
    ):
        return "[REDACTED]"
    return hunt_evidence.redact_text(value)


def _redact_request_body(data: bytes | None) -> dict | None:
    if data is None:
        return None
    text = data.decode("utf-8", errors="replace")
    redacted = hunt_evidence.redact_text(text)
    return {
        "length": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "text": redacted,
    }


def _atomic_write_event(path: Path, payload: dict) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=".event-", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def probe(args: argparse.Namespace) -> tuple[int, str]:
    if not hunt_evidence.EVIDENCE_DIR_RE.match(args.tag) or args.tag in (".", ".."):
        return 2, f"HUNT_PROBE: DENIED invalid --tag {args.tag!r}"
    if not hunt_evidence.EVIDENCE_DIR_RE.match(args.case):
        return 2, f"HUNT_PROBE: DENIED invalid --case {args.case!r}"
    method = args.method.upper()
    if not HEADER_NAME_RE.match(method):
        return 2, f"HUNT_PROBE: DENIED invalid --method {args.method!r}"
    if args.timeout <= 0 or args.max_body <= 0:
        return 2, "HUNT_PROBE: DENIED timeout/max-body must be positive"

    try:
        scope = hunt_scope.load_scope(args.scope)
        hunt_scope.validate_url(args.url, scope)
        headers = _parse_headers(args.header or [])
    except (hunt_scope.ScopeError, ValueError) as exc:
        return 3, f"HUNT_PROBE: DENIED {exc}"

    project_root = hunt_scope.project_root_for(args.scope)
    hunt_res = (project_root / "hunt").resolve()
    evidence_root = (project_root / "hunt" / "evidence").resolve()
    if evidence_root != hunt_res and hunt_res not in evidence_root.parents:
        return 3, (
            f"HUNT_PROBE: DENIED evidence directory resolves outside workspace "
            f"({evidence_root})"
        )
    out_candidate = (Path(args.out_dir) / args.tag).resolve()
    if evidence_root != out_candidate and evidence_root not in out_candidate.parents:
        return 3, (
            f"HUNT_PROBE: DENIED evidence directory must be under "
            f"{evidence_root} (got {out_candidate})"
        )

    rate_limit = scope.get("max_requests_per_minute")
    if rate_limit:
        cutoff = time.time() - 60.0
        recent = 0
        if evidence_root.is_dir():
            for evp in evidence_root.rglob("event-*.json"):
                try:
                    if evp.stat().st_mtime >= cutoff:
                        recent += 1
                except OSError:
                    pass
        if recent >= rate_limit:
            return 3, (
                f"HUNT_PROBE: DENIED rate limit "
                f"({recent}/{rate_limit} requests in last 60s)"
            )

    run_id = "HP-" + secrets.token_hex(8)
    started = datetime.now(timezone.utc)
    stamp = started.strftime("%Y%m%dT%H%M%SZ")
    data_bytes = args.data.encode("utf-8") if args.data is not None else None

    send_headers = list(headers)
    send_headers.append(("X-Hunt-Run-Id", run_id))
    req = urllib.request.Request(
        args.url,
        data=data_bytes,
        headers={k: v for k, v in send_headers},
        method=method,
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _ScopeRedirectHandler(scope)
    )

    response_status: int | None = None
    response_headers: list[tuple[str, str]] = []
    body_bytes = b""
    body_truncated = False
    error_text: str | None = None
    final_url = args.url
    try:
        with opener.open(req, timeout=args.timeout) as resp:
            response_status = resp.status
            response_headers = list(resp.headers.items())
            final_url = resp.geturl()
            body_bytes = resp.read(args.max_body + 1)
            if len(body_bytes) > args.max_body:
                body_bytes = body_bytes[: args.max_body]
                body_truncated = True
    except urllib.error.HTTPError as exc:
        # HTTP errors are still responses worth recording as evidence.
        response_status = exc.code
        response_headers = list(exc.headers.items()) if exc.headers else []
        final_url = exc.geturl() or args.url
        try:
            body_bytes = exc.read(args.max_body + 1)
            if len(body_bytes) > args.max_body:
                body_bytes = body_bytes[: args.max_body]
                body_truncated = True
        except Exception:
            body_bytes = b""
    except hunt_scope.ScopeError as exc:
        # A redirect left the allowlist; never log the out-of-scope response.
        return 3, f"HUNT_PROBE: DENIED redirect {exc}"
    except Exception as exc:  # noqa: BLE001 - record network/TLS/timeout failures
        error_text = hunt_evidence.redact_text(f"{type(exc).__name__}: {exc}")

    body_text = body_bytes.decode("utf-8", errors="replace")
    event = {
        "schema": 1,
        "run_id": run_id,
        "started_at": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tag": args.tag,
        "case": args.case,
        "scope_path": scope["_path"],
        "scope_sha256": scope["_sha256"],
        "request": {
            "method": method,
            "url": hunt_evidence.redact_text(args.url),
            "headers": {k: _store_value(k, v) for k, v in send_headers},
            "body": _redact_request_body(data_bytes),
        },
        "response": {
            "final_url": hunt_evidence.redact_text(final_url),
            "status": response_status,
            "headers": {k: _store_value(k, v) for k, v in response_headers},
            "body_text": hunt_evidence.redact_text(body_text),
            "body_length": len(body_bytes),
            "body_sha256": hashlib.sha256(body_bytes).hexdigest(),
            "truncated": body_truncated,
        },
        "error": error_text,
    }
    out_dir = Path(args.out_dir) / args.tag
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return 2, f"HUNT_PROBE: ERROR cannot create evidence dir: {exc}"
    event_path = out_dir / f"event-{stamp}-{run_id}.json"
    try:
        _atomic_write_event(event_path, event)
    except OSError as exc:
        return 2, f"HUNT_PROBE: ERROR cannot write evidence: {exc}"

    if error_text:
        return 1, f"HUNT_PROBE: ERROR {error_text} event={event_path}"
    return 0, (
        f"HUNT_PROBE: OK status={response_status} run_id={run_id} "
        f"event={event_path} body_sha256={event['response']['body_sha256']}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hunt_probe.py",
        description="Scope-enforced HTTP probe that writes redacted evidence events.",
    )
    parser.add_argument("--scope", default="hunt/scope.json")
    parser.add_argument("--out-dir", default="hunt/evidence")
    parser.add_argument("--tag", required=True, help="evidence subdirectory / report ID")
    parser.add_argument("--case", required=True, help="control | trigger | context")
    parser.add_argument("--url", required=True)
    parser.add_argument("--method", default="GET")
    parser.add_argument("--header", action="append", default=[])
    parser.add_argument("--data", default=None)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--max-body", type=int, default=65536)
    args = parser.parse_args(argv)

    rc, message = probe(args)
    print(message)
    return rc


if __name__ == "__main__":
    sys.exit(main())

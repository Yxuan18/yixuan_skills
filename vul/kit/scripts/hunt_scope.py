#!/usr/bin/env python3
"""Load and enforce hunt scope allowlists.

First principles: an authorized hunt must have an explicit, machine-checkable
network boundary.  This module is the single source of truth for URL checks
used by hunt_probe.py, guard-bash.py, and hunt_plan_check.py.  It is
fail-closed: missing/invalid scope or authorization means no probing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_SCHEMES = ["http", "https"]
SUPPORTED_SCHEMES = {"http", "https"}


class ScopeError(Exception):
    """Invalid or missing hunt scope."""


def project_root_for(scope_path: str | Path) -> Path:
    p = Path(scope_path).resolve()
    if p.parent.name == "hunt":
        return p.parent.parent
    return p.parent


def load_scope(path: str | Path) -> dict:
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ScopeError(f"cannot read scope file {p}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScopeError(f"scope file is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ScopeError("scope must be a JSON object")
    if data.get("authorization_confirmed") is not True:
        raise ScopeError("authorization_confirmed must be true")

    hosts = data.get("allowed_hosts")
    if not isinstance(hosts, list) or not hosts or not all(
        isinstance(h, str) and h.strip() for h in hosts
    ):
        raise ScopeError("allowed_hosts must be a non-empty list of strings")

    ports = data.get("allowed_ports")
    if not isinstance(ports, list) or not ports:
        raise ScopeError("allowed_ports must be a non-empty list of integers")
    norm_ports: list[int] = []
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ScopeError(f"invalid allowed_ports entry: {port!r}")
        norm_ports.append(port)
    if len(set(norm_ports)) != len(norm_ports):
        raise ScopeError("allowed_ports contains duplicates")

    schemes = data.get("allowed_schemes", DEFAULT_SCHEMES)
    if not isinstance(schemes, list) or not schemes or not all(
        isinstance(s, str) and s.lower() in SUPPORTED_SCHEMES for s in schemes
    ):
        raise ScopeError("allowed_schemes must be a non-empty subset of http/https")
    norm_schemes = sorted({s.lower() for s in schemes}, key=schemes.index)

    read_roots = data.get("allowed_read_roots", [])
    if not isinstance(read_roots, list) or not all(
        isinstance(r, str) and r.strip() for r in read_roots
    ):
        raise ScopeError("allowed_read_roots must be a list of non-empty strings")

    rate_limit = data.get("max_requests_per_minute")
    if rate_limit is not None:
        if isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or not 1 <= rate_limit <= 6000:
            raise ScopeError("max_requests_per_minute must be an integer 1-6000")

    return {
        "version": data.get("version", 1),
        "authorization_confirmed": True,
        "allowed_hosts": [h.strip().lower().strip(".").strip("[]") for h in hosts],
        "allowed_ports": norm_ports,
        "allowed_schemes": norm_schemes,
        "allowed_read_roots": read_roots,
        "max_requests_per_minute": rate_limit,
        "target": data.get("target", ""),
        "_path": str(p.resolve()),
        "_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }


def host_allowed(host: str, allowed_hosts: list[str]) -> bool:
    h = host.strip().lower().strip(".").strip("[]")
    for pattern in allowed_hosts:
        p = pattern.strip().lower().strip(".").strip("[]")
        if p == h:
            return True
        if p.startswith("*.") and h.endswith(p[1:]) and h != p[2:]:
            return True
    return False


def validate_url(url: str, scope: dict) -> dict:
    if not isinstance(url, str) or not url.strip():
        raise ScopeError("URL must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 0x20 for ch in url):
        raise ScopeError("URL contains whitespace/control characters")
    parts = urlsplit(url)
    scheme = (parts.scheme or "").lower()
    if scheme not in scope["allowed_schemes"]:
        raise ScopeError(f"scheme {scheme or '(none)'} is not allowed")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("userinfo in URL is not allowed; pass credentials via header/env")
    host = parts.hostname
    if not host:
        raise ScopeError("URL has no host")
    if not host_allowed(host, scope["allowed_hosts"]):
        raise ScopeError(f"host {host} is not in allowed_hosts")
    try:
        port = parts.port
    except ValueError as exc:
        raise ScopeError(f"invalid port: {exc}") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if port not in scope["allowed_ports"]:
        raise ScopeError(f"port {port} is not in allowed_ports")
    return {"scheme": scheme, "host": host.lower(), "port": port}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hunt_scope.py",
        description="Validate hunt scope file and check target URLs against it.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    check_p = sub.add_parser("check", help="check one URL against scope")
    check_p.add_argument("--scope", default="hunt/scope.json")
    check_p.add_argument("url")
    val_p = sub.add_parser("validate", help="validate scope file shape/authorization")
    val_p.add_argument("--scope", default="hunt/scope.json")
    args = parser.parse_args(argv)

    try:
        scope = load_scope(args.scope)
    except ScopeError as exc:
        print(f"HUNT_SCOPE: ERROR {exc}")
        return 3

    if args.cmd == "validate":
        print(
            "HUNT_SCOPE: OK "
            f"hosts={','.join(scope['allowed_hosts'])} "
            f"ports={','.join(str(p) for p in scope['allowed_ports'])}"
        )
        return 0

    try:
        info = validate_url(args.url, scope)
    except ScopeError as exc:
        print(f"HUNT_SCOPE: DENY {exc}")
        return 1
    print(
        f"HUNT_SCOPE: ALLOW scheme={info['scheme']} "
        f"host={info['host']} port={info['port']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

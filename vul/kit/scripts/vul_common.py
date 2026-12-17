#!/usr/bin/env python3
"""Shared Python helpers for the vul kit (single source of truth).

Used by shell scripts (via lib.sh) and by embedded Python blocks so that ID
matching, PCAP parsing and SHA256SUMS parsing do not drift between scripts.
"""
import hashlib
import os
import re
import secrets
import shutil
import struct
import subprocess
import sys

# Keep this in sync with the bash-visible ID_ERE (lib.sh reads it via `id-ere`).
ID_PATTERN = (
    r"(CVE-[0-9]{4}-[0-9]{4,}|"
    r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|"
    r"VULN-[A-Za-z0-9][A-Za-z0-9_-]*)"
)
ID_RE = re.compile(ID_PATTERN, re.I)
ID_RE_ANCHORED = re.compile(r"^" + ID_PATTERN + r"$", re.I)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_nonce():
    """Random marker that a PoC must put into its request so the PCAP can be
    tied to this specific verification run."""
    return "RV-" + secrets.token_hex(12)


def _pcap_packets_builtin(path):
    """Count packets in classic pcap or pcapng without external tools."""
    try:
        f = open(path, "rb")
    except OSError:
        return None
    with f:
        head = f.read(24)
        if len(head) < 24:
            return None
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        else:
            endian = None
        if endian is not None:
            n = 0
            while True:
                rec = f.read(16)
                if len(rec) < 16:
                    break
                try:
                    _, _, incl, _ = struct.unpack(endian + "IIII", rec)
                except struct.error:
                    break
                if incl > (1 << 31):
                    break
                f.seek(incl, os.SEEK_CUR)
                n += 1
            return n
        if magic == b"\x0a\x0d\x0d\x0a":  # pcapng Section Header Block
            # Re-read from start and walk blocks.
            f.seek(0)
            first = f.read(12)
            if len(first) < 12:
                return None
            bom = first[8:12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                return None
            # First block header was 8 bytes + 4 bytes BOM; remaining bytes in
            # the block are block_total_length - 12 (incl. trailing length).
            _, total = struct.unpack(endian + "II", first[:8])
            if total < 12 or total % 4 != 0:
                return None
            f.seek(total, os.SEEK_SET)
            n = 0
            while True:
                bh = f.read(8)
                if len(bh) < 8:
                    break
                btype, blen = struct.unpack(endian + "II", bh)
                if blen < 12 or blen % 4 != 0:
                    break
                if btype == 0x0A0D0D0A:  # new section: update endianness
                    body = f.read(4)
                    if len(body) == 4:
                        if body == b"\x4d\x3c\x2b\x1a":
                            endian = "<"
                        elif body == b"\x1a\x2b\x3c\x4d":
                            endian = ">"
                        else:
                            return None
                    f.seek(blen - 12, os.SEEK_CUR)
                    continue
                # Enhanced Packet Block (6) and Simple Packet Block (3) carry packets.
                if btype in (6, 3):
                    n += 1
                f.seek(blen - 8, os.SEEK_CUR)
            return n
    return None


def pcap_packets(path):
    """Return packet count (int) or None if unparseable."""
    if shutil.which("capinfos"):
        try:
            r = subprocess.run(["capinfos", "-c", path], capture_output=True,
                               text=True, timeout=120)
            m = re.search(r"Number of packets:\s*(\d+)", r.stdout or "")
            if m:
                return int(m.group(1))
        except Exception:
            pass
    if shutil.which("tshark"):
        try:
            r = subprocess.run(
                ["tshark", "-r", path, "-T", "fields", "-e", "frame.number"],
                capture_output=True, text=True, timeout=120)
            if r.returncode == 0:
                return len([ln for ln in r.stdout.splitlines() if ln.strip()])
        except Exception:
            pass
    return _pcap_packets_builtin(path)


def pcap_contains(path, needle):
    """True if the ASCII/UTF-8 needle occurs in the raw PCAP bytes."""
    if isinstance(needle, str):
        needle = needle.encode("utf-8")
    if not needle:
        return False
    overlap = len(needle) - 1
    tail = b""
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    return False
                buf = tail + chunk
                if needle in buf:
                    return True
                tail = buf[-overlap:] if overlap > 0 else b""
    except OSError:
        return False


def parse_sums(path):
    """Parse a SHA256SUMS file into {filename: lowercase_hex}.

    Handles both `hash  file` and `hash *file`, and ignores malformed lines.
    """
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for ln in f:
                m = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", ln.strip())
                if m:
                    name = m.group(2).strip()
                    if name.startswith("./"):
                        name = name[2:]
                    out[name] = m.group(1).lower()
    except OSError:
        pass
    return out


def _cli(argv):
    if len(argv) < 2:
        print("usage: vul_common.py <id-ere|nonce|pcap-packets|pcap-contains|"
              "sums-get|sha256> ...", file=sys.stderr)
        return 2
    cmd = argv[1]
    if cmd == "id-ere":
        print(ID_PATTERN)
        return 0
    if cmd == "nonce":
        print(generate_nonce())
        return 0
    if cmd == "sha256":
        if len(argv) != 3:
            return 2
        print(sha256_file(argv[2]))
        return 0
    if cmd == "pcap-packets":
        if len(argv) != 3:
            return 2
        n = pcap_packets(argv[2])
        if n is None:
            return 1
        print(n)
        return 0
    if cmd == "pcap-contains":
        if len(argv) != 4:
            return 2
        return 0 if pcap_contains(argv[2], argv[3]) else 1
    if cmd == "sums-get":
        if len(argv) != 4:
            return 2
        sums = parse_sums(argv[2])
        key = argv[3]
        base = os.path.basename(key)
        for k, v in sums.items():
            if k == key or os.path.basename(k) == base:
                print(v)
                return 0
        return 1
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(_cli(sys.argv))

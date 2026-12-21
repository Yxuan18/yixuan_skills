#!/usr/bin/env python3
"""Shared Python helpers for the vul kit (single source of truth).

Used by shell scripts (via lib.sh) and by embedded Python blocks so that ID
matching, PCAP parsing and SHA256SUMS parsing do not drift between scripts.
"""
import hashlib
import json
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
    # In-process callers keep Python's OpenSSL SHA-256: spawning the native
    # binary adds process startup and measured slower at every file size.
    # The native CLI serves shell scripts that otherwise pay Python startup.
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_nonce():
    """Random marker that a PoC must put into its request so the PCAP can be
    tied to this specific verification run."""
    return "RV-" + secrets.token_hex(12)


class _PcapCounter:
    """Streaming packet counter for classic pcap and pcapng.

    Consumes bytes fed from the single read pass used by pcap_probe; never
    seeks backwards and keeps only tiny header buffers in memory.
    """

    def __init__(self):
        self.state = "init"
        self.buf = bytearray()
        self.need = 24
        self.endian = None
        self.skip = 0
        self.packets = 0
        self.parsed = False

    def feed(self, data):
        i = 0
        n = len(data)
        while i < n and self.state != "stop":
            if self.skip:
                k = min(self.skip, n - i)
                self.skip -= k
                i += k
                continue
            if len(self.buf) < self.need:
                take = min(self.need - len(self.buf), n - i)
                self.buf.extend(data[i:i + take])
                i += take
                if len(self.buf) < self.need:
                    break
            if not self._consume_header():
                self.state = "stop"
                self.buf.clear()
                return

    def _consume_header(self):
        buf = bytes(self.buf)
        if self.state == "init":
            if len(buf) < 24:
                return False
            magic = buf[:4]
            if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
                self.endian = "<"
                self.parsed = True
                self.state = "classic_rec"
                self.need = 16
                self.buf.clear()
                return True
            if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
                self.endian = ">"
                self.parsed = True
                self.state = "classic_rec"
                self.need = 16
                self.buf.clear()
                return True
            if magic == b"\x0a\x0d\x0d\x0a":
                bom = buf[8:12]
                if bom == b"\x4d\x3c\x2b\x1a":
                    self.endian = "<"
                elif bom == b"\x1a\x2b\x3c\x4d":
                    self.endian = ">"
                else:
                    return False
                _, total = struct.unpack(self.endian + "II", buf[:8])
                if total < 12 or total % 4 != 0:
                    return False
                self.parsed = True
                # init consumed 24 bytes from the stream; skip the rest of SHB.
                self.skip = max(total - 24, 0)
                self.state = "pcapng_block"
                self.need = 8
                self.buf.clear()
                return True
            return False
        if self.state == "classic_rec":
            try:
                _, _, incl, _ = struct.unpack(self.endian + "IIII", buf[:16])
            except struct.error:
                return False
            if incl > (1 << 31):
                return False
            self.packets += 1
            self.skip = incl
            self.need = 16
            self.buf.clear()
            return True
        if self.state == "pcapng_block":
            if len(buf) < 8:
                return False
            btype, blen = struct.unpack(self.endian + "II", buf[:8])
            if btype == 0x0A0D0D0A:
                # Read BOM (4 more bytes) before deciding new endianness; the
                # block length is encoded in the new section's endianness.
                self.state = "pcapng_shb"
                self.need = 12
                return True
            if blen < 12 or blen % 4 != 0:
                return False
            if btype in (6, 3):  # Enhanced Packet Block / Simple Packet Block
                self.packets += 1
            self.skip = blen - 8
            self.need = 8
            self.buf.clear()
            return True
        if self.state == "pcapng_shb":
            if len(buf) < 12:
                return False
            bom = buf[8:12]
            if bom == b"\x4d\x3c\x2b\x1a":
                self.endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                self.endian = ">"
            else:
                return False
            _, blen = struct.unpack(self.endian + "II", buf[:8])
            if blen < 12 or blen % 4 != 0:
                return False
            self.skip = blen - 12
            self.state = "pcapng_block"
            self.need = 8
            self.buf.clear()
            return True
        return False


def pcap_probe(path, needles=None):
    """Single streaming pass: sha256 + packet count + raw-byte needle hits.

    Returns {"sha256", "packets", "contains"} or None on open error.
    packets is None if the file is not a parseable classic pcap/pcapng.
    """
    if needles is None:
        needles = []
    elif isinstance(needles, (str, bytes)):
        needles = [needles]
    scans = []
    for orig in needles:
        raw = orig if isinstance(orig, bytes) else str(orig).encode("utf-8")
        scans.append([orig, raw, False, b""])
    h = hashlib.sha256()
    counter = _PcapCounter()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
                counter.feed(chunk)
                for item in scans:
                    orig, raw, found, tail = item
                    if found or not raw:
                        continue
                    buf = tail + chunk
                    if raw in buf:
                        item[2] = True
                        item[3] = b""
                    else:
                        ov = len(raw) - 1
                        item[3] = buf[-ov:] if ov > 0 else b""
    except OSError:
        return None
    return {
        "sha256": h.hexdigest(),
        "packets": counter.packets if counter.parsed else None,
        "contains": {orig: found for orig, raw, found, tail in scans},
    }


def _pcap_packets_builtin(path):
    """Count packets in classic pcap or pcapng without external tools."""
    res = pcap_probe(path)
    return res["packets"] if res else None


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
              "pcap-probe|sums-get|sha256> ...", file=sys.stderr)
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
    if cmd == "pcap-probe":
        if len(argv) < 3:
            return 2
        import json
        res = pcap_probe(argv[2], argv[3:])
        if res is None:
            return 1
        print(json.dumps(res, ensure_ascii=False))
        return 0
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

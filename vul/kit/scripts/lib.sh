#!/bin/bash
# Shared helpers for the docker-image-builder agent scripts. Source it; do not run it.
#
# Exit code contract (all kit scripts):
#   0  PASS / OK
#   1  FAIL        verification failed (honest negative result)
#   2  USAGE       bad arguments
#   3  ENV         missing tool / precondition / environment cannot support the check
#   4  UNVERIFIED  could not determine (repro-verify only)

EX_OK=0
EX_FAIL=1
EX_USAGE=2
EX_ENV=3
EX_UNVERIFIED=4

err()  { printf '%s\n' "$*" >&2; }
warn() { printf '⚠ %s\n' "$*" >&2; }
note() { printf '%s\n' "$*"; }

have_cmd() { command -v "$1" >/dev/null 2>&1; }

require_cmd() {
  local missing=0 c
  for c in "$@"; do
    if ! have_cmd "$c"; then
      err "✗ 缺少依赖命令: $c（先跑 scripts/preflight.sh 看环境）"
      missing=1
    fi
  done
  if [ "$missing" -ne 0 ]; then return "$EX_ENV"; fi
  return 0
}

# Print the leading '#' comment block of a script as usage text.
usage_from_header() {
  local f="$1"
  sed -n '2,/^[^#]/{/^#/p}' "$f" | sed 's/^# \{0,1\}//'
}

sha256_of() {
  sha256sum "$1" | awk '{print $1}'
}

# pcap_packets FILE -> print packet count on stdout.
# Uses capinfos when available, then tshark, then a minimal built-in parser
# (classic pcap + pcapng Enhanced Packet Blocks). Returns 1 if unparseable.
pcap_packets() {
  local f="$1" n
  if have_cmd capinfos; then
    n=$(capinfos -c "$f" 2>/dev/null | awk -F: '/^Number of packets:/{gsub(/[ \t]/,"",$2); print $2; found=1} END{if(!found) print ""}')
    if [ -n "$n" ]; then printf '%s\n' "$n"; return 0; fi
  fi
  if have_cmd tshark; then
    n=$(tshark -r "$f" -T fields -e frame.number 2>/dev/null | wc -l | tr -d ' ')
    printf '%s\n' "$n"
    return 0
  fi
  python3 - "$f" <<'PY' 2>/dev/null || return 1
import struct, sys
p = sys.argv[1]
try:
    b = open(p, "rb").read()
except OSError:
    sys.exit(1)
if len(b) < 24:
    sys.exit(1)
m = b[:4]
endian = None
if m in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
    endian = "<"
elif m in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
    endian = ">"
if endian is None:
    if m == b"\x0a\x0d\x0d\x0a":  # pcapng
        i = 0
        n = 0
        while i + 12 <= len(b):
            t, ln = struct.unpack("<II", b[i:i+8])
            if ln < 12:
                break
            if t == 6:
                n += 1
            i += ln
        print(n)
        sys.exit(0)
    sys.exit(1)
off = 24
n = 0
while off + 16 <= len(b):
    _, _, incl, _ = struct.unpack(endian + "IIII", b[off:off+16])
    if off + 16 + incl > len(b):
        break
    off += 16 + incl
    n += 1
print(n)
PY
}

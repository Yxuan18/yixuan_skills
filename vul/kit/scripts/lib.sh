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

VUL_LIB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
VUL_PLUGIN_ROOT=$(cd "$VUL_LIB_DIR/../.." && pwd)
export PYTHONDONTWRITEBYTECODE=1

err()  { printf '%s\n' "$*" >&2; }
warn() { printf '⚠ %s\n' "$*" >&2; }
note() { printf '%s\n' "$*"; }

have_cmd() { command -v "$1" >/dev/null 2>&1; }

require_cmd() {
  local missing=0 c
  for c in "$@"; do
    if ! have_cmd "$c"; then
      err "✗ 缺少依赖命令: ${c}（先跑 scripts/preflight.sh 看环境）"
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

file_size() {
  wc -c < "$1" | tr -d '[:space:]'
}

realpath_m() {
  python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

# Single source of truth for supported ID formats is vul_common.py's ID_PATTERN.
# Kept as a literal here to avoid a Python startup on every lib.sh source;
# tests/run-tests.sh asserts this string equals vul_common.ID_PATTERN.
ID_ERE='(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)'

# pcap_packets FILE -> print packet count on stdout.
# One implementation for all scripts (vul_common.py): capinfos, tshark, then a
# built-in parser covering classic pcap and pcapng. Returns 1 if unparseable.
pcap_packets() {
  have_cmd python3 || return 1
  python3 "$VUL_LIB_DIR/vul_common.py" pcap-packets "$1" 2>/dev/null
}

# Configuration accessors (vul_config.py). These honour plugin config.json,
# user config and $VUL_CONFIG; see kit/references/config.md.
vul_config_get() {
  python3 "$VUL_LIB_DIR/vul_config.py" get "$1"
}

vul_forbidden_literals() {
  python3 "$VUL_LIB_DIR/vul_config.py" forbidden
}

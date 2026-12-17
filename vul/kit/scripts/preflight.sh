#!/bin/bash
# usage: preflight.sh [--help]
# 检查本机是否具备 docker-image-builder 流程的运行条件（docker / dumpcap / tshark / python3 / 磁盘 / 权限）。
# 退出码：0 必需项全部可用；1 有必需项缺失；2 用法错误。
# 末行哨兵：PREFLIGHT: PASS|FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

FAILS=0
WARNS=0
row() { # state name detail
  local st="$1" name="$2" detail="${3:-}"
  case "$st" in
    ok)   printf '  [ OK ]  %-16s %s\n' "$name" "$detail" ;;
    warn) printf '  [WARN]  %-16s %s\n' "$name" "$detail"; WARNS=$((WARNS + 1)) ;;
    fail) printf '  [FAIL]  %-16s %s\n' "$name" "$detail"; FAILS=$((FAILS + 1)) ;;
    info) printf '  [INFO]  %-16s %s\n' "$name" "$detail" ;;
  esac
}

echo "== docker-image-builder 环境预检 ($(date -Iseconds)) =="

if have_cmd python3; then row ok python3 "$(python3 --version 2>&1)"; else row fail python3 "未安装"; fi

if have_cmd docker; then
  if timeout 10 docker info >/dev/null 2>&1; then
    row ok docker "daemon 可达"
  else
    row fail docker "daemon 不可达（docker info 失败）"
  fi
else
  row fail docker "未安装 docker CLI"
fi

if have_cmd dumpcap; then
  if timeout 5 dumpcap -D >/dev/null 2>&1; then
    row ok dumpcap "免提权可用"
  else
    row fail dumpcap "无法列接口（检查用户是否在 wireshark 组: $(id -Gn 2>/dev/null)）"
  fi
else
  row fail dumpcap "未安装"
fi

if have_cmd capinfos; then
  row ok capinfos "$(capinfos --version 2>/dev/null | head -1 | cut -c1-60)"
else
  row fail capinfos "未安装（pcap 校验需要）"
fi
if have_cmd tshark; then
  row ok tshark "$(tshark --version 2>/dev/null | head -1 | cut -c1-60)"
else
  row fail tshark "未安装（抓包摘要需要）"
fi

for c in curl sha256sum timeout find grep awk sed; do
  if have_cmd "$c"; then row ok "$c" "$(command -v "$c")"; else row fail "$c" "未安装"; fi
done

if timeout 5 sudo -n true >/dev/null 2>&1; then
  row ok sudo "免密可用"
else
  row warn sudo "无免密 sudo（需要 root 的操作交给用户用 ! <命令> 执行）"
fi

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}"
mkdir -p "$CACHE" 2>/dev/null || true
avail_cache=$(df -Pm "$CACHE" 2>/dev/null | awk 'NR==2{print $4}')
if [ -n "${avail_cache:-}" ] && [ "$avail_cache" -ge 500 ]; then
  row ok cache-disk "${avail_cache}MB 可用（$CACHE）"
elif [ -n "${avail_cache:-}" ]; then
  row warn cache-disk "${avail_cache}MB 可用，偏低（$CACHE）"
else
  row warn cache-disk "无法读取（$CACHE）"
fi

avail_tmp=$(df -Pm /tmp 2>/dev/null | awk 'NR==2{print $4}')
if [ -n "${avail_tmp:-}" ] && [ "$avail_tmp" -lt 100 ]; then
  row warn /tmp "${avail_tmp}MB 可用 —— 本流程不把抓包放 /tmp"
else
  row ok /tmp "${avail_tmp:-?}MB 可用"
fi

row info proxy "http_proxy=${http_proxy:-<none>} no_proxy=${no_proxy:-<none>}"

echo
if [ "$FAILS" -eq 0 ]; then
  echo "PREFLIGHT: PASS (warnings=$WARNS)"
  exit "$EX_OK"
fi
echo "PREFLIGHT: FAIL (fails=$FAILS warnings=$WARNS)"
exit "$EX_FAIL"

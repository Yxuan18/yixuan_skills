#!/bin/bash
# usage: preflight.sh [--profile repro|image|full] [--help]
#
# 检查本机是否具备 vul 流程的运行条件。profile：
#   repro（默认/full）  漏洞复现全流程：docker + 抓包工具 + GNU 工具链
#   image              仅镜像构建/验证/导出：不需要 dumpcap/tshark/capinfos
# 同时检查 Linux/GNU 依赖、配置可解析。退出码：0 必需项全部可用；1 有必需项缺失；2 用法错误。
# 末行哨兵：PREFLIGHT: PASS|FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

PROFILE="repro"
while [ $# -gt 0 ]; do
  case "$1" in
    --profile) PROFILE="${2:-}"; shift 2 ;;
    --help|-h) usage_from_header "$0"; exit "$EX_OK" ;;
    *) err "未知参数: $1"; exit "$EX_USAGE" ;;
  esac
done
case "$PROFILE" in
  repro|full) PROFILE="repro" ;;
  image) ;;
  *) err "--profile 必须是 repro|image|full"; exit "$EX_USAGE" ;;
esac

FAILS=0
WARNS=0
row() { # state name detail
  local st="$1" name="$2" detail="${3:-}"
  case "$st" in
    ok)   printf '  [ OK ]  %-16s %s\n' "$name" "$detail" ;;
    warn) printf '  [WARN]  %-16s %s\n' "$name" "$detail"; WARNS=$((WARNS + 1)) ;;
    fail) printf '  [FAIL]  %-16s %s\n' "$name" "$detail"; FAILS=$((FAILS + 1)) ;;
    info) printf '  [INFO]  %-16s %s\n' "$name" "$detail" ;;
    skip) printf '  [SKIP]  %-16s %s\n' "$name" "$detail" ;;
  esac
}

echo "== vul 环境预检 (profile=$PROFILE, $(date -u '+%Y-%m-%dT%H:%M:%SZ')) =="

# ── 平台与解释器 ────────────────────────────────────────────────────────
if [ "$(uname -s 2>/dev/null)" = "Linux" ]; then
  row ok os "Linux $(uname -m)"
else
  row fail os "仅支持 Linux（当前 $(uname -s 2>/dev/null)）；macOS/Windows 未验证"
fi

bash_major=${BASH_VERSINFO[0]:-0}
bash_minor=${BASH_VERSINFO[1]:-0}
if [ "$bash_major" -gt 4 ] || { [ "$bash_major" -eq 4 ] && [ "$bash_minor" -ge 4 ]; }; then
  row ok bash "$BASH_VERSION"
else
  row fail bash "需要 bash >= 4.4（当前 ${BASH_VERSION:-未知}）"
fi

if have_cmd python3; then
  if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)' 2>/dev/null; then
    row ok python3 "$(python3 --version 2>&1)"
  else
    row fail python3 "需要 python3 >= 3.8（当前 $(python3 --version 2>&1)）"
  fi
else
  row fail python3 "未安装"
fi

# 配置可解析（顺带展示关键配置）
if have_cmd python3; then
  if cfg_out=$(python3 "$SELF_DIR/vul_config.py" dump 2>&1 >/dev/null); then
    prefix=$(python3 "$SELF_DIR/vul_config.py" get image_prefix 2>/dev/null || echo "?")
    forbidden=$(python3 "$SELF_DIR/vul_config.py" forbidden 2>/dev/null | tr '\n' ',' | sed 's/,$//')
    mirror=$(python3 "$SELF_DIR/vul_config.py" get registry_mirror 2>/dev/null || echo "?")
    expand=$(python3 "$SELF_DIR/vul_config.py" get expand.enabled 2>/dev/null || echo "?")
    row ok config "image_prefix=$prefix forbidden=$forbidden registry_mirror=$mirror expand=$expand"
  else
    row fail config "配置文件解析失败：$(printf '%s' "$cfg_out" | head -1)"
  fi
fi

# 核心工具（脚本依赖 timeout / sha256sum / sort -h）
gnu_missing=""
timeout 2 true >/dev/null 2>&1 || gnu_missing="$gnu_missing timeout"
sha256sum /dev/null >/dev/null 2>&1 || gnu_missing="$gnu_missing sha256sum"
printf '1K\n' | sort -h >/dev/null 2>&1 || gnu_missing="$gnu_missing sort"
if [ -z "$gnu_missing" ]; then
  row ok core-tools "timeout / sha256sum / sort -h 可用"
else
  row fail core-tools "缺少/不兼容:${gnu_missing}"
fi

# ── 通用命令 ────────────────────────────────────────────────────────────
if have_cmd docker; then
  if timeout 10 docker info >/dev/null 2>&1; then
    row ok docker "daemon 可达"
  else
    row fail docker "daemon 不可达（docker info 失败）"
  fi
else
  row fail docker "未安装 docker CLI"
fi

for c in curl sha256sum grep awk sed; do
  if have_cmd "$c"; then row ok "$c" "$(command -v "$c")"; else row fail "$c" "未安装"; fi
done

# ── 抓包工具（仅 repro profile 需要）────────────────────────────────────
if [ "$PROFILE" = "repro" ]; then
  if have_cmd dumpcap; then
    if timeout 5 dumpcap -D >/dev/null 2>&1; then
      row ok dumpcap "免提权可用"
    else
      row fail dumpcap "无法列接口（检查用户是否在 wireshark 组: $(id -Gn 2>/dev/null)）"
    fi
  else
    row fail dumpcap "未安装（抓包必需）"
  fi
  if have_cmd capinfos; then
    row ok capinfos "$(capinfos --version 2>/dev/null | head -1 | cut -c1-60)"
  else
    row warn capinfos "未安装（pcap 计数有 python 回退，但建议安装 wireshark-cli）"
  fi
  if have_cmd tshark; then
    row ok tshark "$(tshark --version 2>/dev/null | head -1 | cut -c1-60)"
  else
    row warn tshark "未安装（capture-pcap --summary / gettoken 不可用）"
  fi
else
  row skip dumpcap "profile=image：不需要"
  row skip capinfos "profile=image：不需要"
  row skip tshark "profile=image：不需要"
fi

# ── 权限与磁盘 ──────────────────────────────────────────────────────────
if timeout 5 sudo -n true >/dev/null 2>&1; then
  row ok sudo "免密可用"
else
  row warn sudo "无免密 sudo（需要 root 的操作交给用户用 ! <命令> 执行）"
fi

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}"
mkdir -p "$CACHE" 2>/dev/null || true
avail_cache=$(df -Pm "$CACHE" 2>/dev/null | awk 'NR==2{print $4}')
if [ -n "${avail_cache:-}" ] && [ "$avail_cache" -ge 500 ]; then
  row ok cache-disk "${avail_cache}MB 可用（${CACHE}）"
elif [ -n "${avail_cache:-}" ]; then
  row warn cache-disk "${avail_cache}MB 可用，偏低（${CACHE}）"
else
  row warn cache-disk "无法读取（${CACHE}）"
fi

avail_tmp=$(df -Pm /tmp 2>/dev/null | awk 'NR==2{print $4}')
if [ -n "${avail_tmp:-}" ] && [ "$avail_tmp" -lt 100 ]; then
  row warn /tmp "${avail_tmp}MB 可用 —— 本流程不把抓包放 /tmp"
else
  row ok /tmp "${avail_tmp:-?}MB 可用"
fi

row info proxy "http_proxy=${http_proxy:-<none>} no_proxy=${no_proxy:-<none>}"
if have_cmd python3; then
  probe_proxy=$(python3 "$SELF_DIR/vul_config.py" get proxy.probe_proxy 2>/dev/null || true)
  probe_url=$(python3 "$SELF_DIR/vul_config.py" get proxy.probe_url 2>/dev/null || true)
  [ -n "$probe_proxy" ] && row info probe "config proxy=$probe_proxy url=$probe_url"
fi

echo
if [ "$FAILS" -eq 0 ]; then
  echo "PREFLIGHT: PASS (profile=$PROFILE warnings=$WARNS)"
  exit "$EX_OK"
fi
echo "PREFLIGHT: FAIL (profile=$PROFILE fails=$FAILS warnings=$WARNS)"
exit "$EX_FAIL"

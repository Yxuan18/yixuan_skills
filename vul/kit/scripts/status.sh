#!/bin/bash
# usage: status.sh [project-root] [--write-readme] [--init] [--force] [--help]
#
# 从 MANIFEST.json 渲染每条 CVE 的状态表（结论/帧数/PCAP/POC/报告/证据）。
#   --write-readme  把表格写入 README.md 的 <!-- STATUS:BEGIN --> ... <!-- STATUS:END --> 区块
#                   （没有区块则追加一节；README 不存在则新建）。
#   --init          扫描现有文件生成 MANIFEST.json 骨架（全部 UNVERIFIED，必须逐条核实改写）；
#                   已有 MANIFEST.json 时不覆盖，除非同时给 --force。
#
# 退出码：0 OK；1 FAIL（缺 MANIFEST 等）；2 用法错误；3 环境缺依赖
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

for arg in "$@"; do
  case "$arg" in
    --help|-h) usage; exit 0 ;;
    -*) break ;;
  esac
done

. "$SELF_DIR/lib.sh"
NATIVE=$(vul_native_bin || true)
if [ -n "$NATIVE" ]; then
  exec "$NATIVE" status "$@"
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf '%s\n' "✗ 缺少依赖命令: python3（先跑 scripts/preflight.sh 看环境）" >&2
  exit 3
fi
exec python3 "$SELF_DIR/vulctl.py" status "$@"

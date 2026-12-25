#!/bin/bash
# usage: clean-delivery.sh <project-root> [--archive DIR] [--tar-dir DIR] [--dry-run] [--force] [--help]
#
# 把交付目录里的非交付物「移动」到归档目录（默认 sibling：<project>_build），不删除、可逆。
# 只保留：poc/ evidence/ docs/ report/ reports/ analysis/、顶层 *.md、SHA256SUMS、MANIFEST.json。
# 交付目录内的 *.tar 一律视为非交付物移到归档（外部 tar 目录不受影响）；--tar-dir 原样传给门禁。
# 隐藏项（.git/.env/.DS_Store 等）也要移出归档，不留在交付目录。
# 结束后自动运行 delivery-check.sh，退出码与门禁一致（0 PASS / 1 FAIL）。
# 同名归档冲突默认报错；--force 时先把旧归档改名为 <name>.old.<ts> 再移入。
#
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境问题
# 哨兵：CLEAN_DELIVERY: PASS|FAIL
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
  exec "$NATIVE" clean-delivery "$@"
fi
if ! command -v python3 >/dev/null 2>&1; then
  printf '%s\n' "✗ 缺少依赖命令: python3（先跑 scripts/preflight.sh 看环境）" >&2
  exit 3
fi
exec python3 "$SELF_DIR/vulctl.py" clean-delivery "$@"

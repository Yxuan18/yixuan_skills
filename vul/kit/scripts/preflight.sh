#!/bin/bash
# usage: preflight.sh [--profile repro|image|firmware|full] [--help]
#
# 检查本机是否具备 vul 流程的运行条件。profile：
#   repro（默认/full）  漏洞复现全流程：docker + 抓包工具 + GNU 工具链
#   image              仅镜像构建/验证/导出：不需要 dumpcap/tshark/capinfos
#   firmware           固件拟真镜像流程：image 检查 + 固件解包/qemu-user 工具检查
# 同时检查 Linux/GNU 依赖、配置可解析。退出码：0 必需项全部可用；1 有必需项缺失；2 用法错误。
# 末行哨兵：PREFLIGHT: PASS|FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

for arg in "$@"; do
  case "$arg" in
    --help|-h) usage; exit 0 ;;
  esac
done

export VUL_BASH_VERSION="${BASH_VERSION:-}"
. "$SELF_DIR/lib.sh"
NATIVE=$(vul_native_bin || true)
if [ -n "$NATIVE" ]; then
  exec "$NATIVE" preflight "$@"
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "  [FAIL]  python3          未安装"
  echo "PREFLIGHT: FAIL (profile=repro fails=1 warnings=0)"
  exit 1
fi
exec python3 "$SELF_DIR/vulctl.py" preflight "$@"

#!/bin/bash
# usage: firmware-verify.sh <image> --project <dir> [--role firmware] [--wait 60] [--keep] [--update-manifest] [--json] [--help]
#
# 固件拟真镜像验收：读取 MANIFEST.json 中 role=firmware 的 checks（HTTP/TCP 多端口探测），
# 启动临时容器（docker run -itdP），核对容器镜像 ID 与 MANIFEST digest 一致，
# 逐条探测直到全部通过或 --wait 超时；可选 docker restart 后复测（firmware.restart=true）。
# 成功后用 --update-manifest 原子回写 image.verification（含 image_digest、results、restart_ok）。
# 探测支持：protocol=tcp 仅连通；protocol=http 时 method/headers/body/path/expect_code/expect_body。
#
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境缺依赖
# 哨兵：FIRMWARE_VERIFY: PASS checks=N | FAIL <原因>（--json 输出纯 JSON）
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

for arg in "$@"; do
  case "$arg" in
    --help|-h) usage; exit 0 ;;
    --) break ;;
    -*) ;;
  esac
done

. "$SELF_DIR/lib.sh"
if ! command -v python3 >/dev/null 2>&1; then
  printf '%s\n' "✗ 缺少依赖命令: python3（先跑 scripts/preflight.sh 看环境）" >&2
  exit 3
fi
exec python3 "$SELF_DIR/vulctl.py" firmware-verify "$@"

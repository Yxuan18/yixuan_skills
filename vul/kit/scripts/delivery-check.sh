#!/bin/bash
# usage: delivery-check.sh [project-root] [--tar-dir DIR] [--help]
#
# 交付结构门禁（9 项）：命名按 ID + 目录不带 ID + 敏感字面量扫描
#   + MANIFEST.json 契约（镜像 role/digest、slimming 瘦身审计、多镜像 verified_on、
#   固件溯源/emulation/checks/verification/FIRMWARE.md、tar_sha256/tar_bytes 与外部 tar 匹配、nonce）
#   + 三件套与报告一致性 + SHA256SUMS/pcap/manifest 三方一致 + POC 协议静态检查
#   + 交付目录清洁（交付目录内不允许 *.tar；外部 tar 默认 sibling <project>_artifacts，可用 --tar-dir 指定）。
# 外部 tar 目录解析优先级：--tar-dir DIR > 环境变量 VUL_TAR_DIR > sibling <project>_artifacts；
# 目录不得位于交付目录内，必须含与 MANIFEST tar_sha256/tar_bytes 精确匹配的非符号链接 .tar。
#
# 敏感字面量来自配置（默认 = config 的 image_prefix，出厂 config.json 为 topsec）。
# 环境变量：DELIVERY_ALLOW_FORBIDDEN=1（旧名 DELIVERY_ALLOW_TOPSEC=1 仍兼容）——
#            仅当目标本身就是该命名空间产品且用户明确同意时，
#            把敏感字面量泄漏从失败降为警告（其余检查不变）。
#
# 退出码：0 = 结构门禁全部通过；1 = 有违规；2 = 用法/路径错误；3 = 环境问题。
# 末行哨兵：DELIVERY_CHECK: PASS|FAIL
# 注意：本脚本只做「结构」门禁；动态复现结论由 repro-verify.sh 负责，两者都过才算可交付。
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
  exec "$NATIVE" gate "$@"
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "✗ 需要 python3（>= 3.8）" >&2
  exit 3
fi

exec python3 "$SELF_DIR/vulctl.py" gate "$@"

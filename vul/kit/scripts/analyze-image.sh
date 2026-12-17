#!/bin/bash
# usage: analyze-image.sh <image> [路径，默认 /] [条数，默认 15] [--help]
#
# 分析镜像体积构成，找出瘦身靶点：
#   1. 镜像总大小与按层大小排序（哪一层最肥）
#   2. 指定路径下的目录占用排行
#   3. 自动诊断（PHPIZE_DEPS 层、install 与 rm 分层、独立 chown -R 层等）
#
# 退出码：0 OK；1 FAIL；2 用法错误；3 环境缺依赖
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

IMAGE="${1:-}"
TARGET="${2:-/}"
TOPN="${3:-15}"

if [ -z "$IMAGE" ]; then
  usage_from_header "$0" >&2
  exit "$EX_USAGE"
fi
case "$TOPN" in ''|*[!0-9]*) err "条数必须是数字: $TOPN"; exit "$EX_USAGE" ;; esac

require_cmd docker || exit "$EX_ENV"

if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  err "✗ 镜像不存在: $IMAGE"
  exit "$EX_FAIL"
fi

echo "═══ 镜像总大小 ═══"
REPO_TAG=$(docker image inspect "$IMAGE" --format '{{index .RepoTags 0}}' 2>/dev/null || true)
if [ -n "$REPO_TAG" ]; then
  docker images --format '{{.Repository}}:{{.Tag}}	{{.Size}}' 2>/dev/null \
    | awk -F'\t' -v img="$REPO_TAG" '$1==img {print $1"  "$2}' || true
fi
docker image inspect "$IMAGE" --format 'Size: {{.Size}} bytes' 2>/dev/null || true

echo
echo "═══ 按大小排序的层（前 ${TOPN}）═══"
docker history "$IMAGE" --format '{{.Size}}\t{{.CreatedBy}}' 2>/dev/null \
    | sort -rh \
    | head -"$TOPN" \
    | cut -c1-150 \
    | nl -w2 -s'. '

echo
echo "═══ 路径 $TARGET 下的目录占用（前 ${TOPN}）═══"
docker run --rm --entrypoint sh "$IMAGE" -c \
    'du -sh "$1"* 2>/dev/null | sort -rh | head -n "$2"' sh "$TARGET" "$TOPN" 2>/dev/null || \
    echo "  (镜像内无 sh 或无权限，跳过)"

echo
echo "═══ 自动诊断 ═══"
BASES=$(docker history "$IMAGE" --format '{{.CreatedBy}}' --no-trunc 2>/dev/null)

if echo "$BASES" | grep -q 'PHPIZE_DEPS\|autoconf'; then
  echo "  ⚠ 检测到 PHPIZE_DEPS/autoconf 层 —— 这是 ~347MB 的编译工具链。"
  echo "    多为 FROM php:*-apache 直接继承而来，purge 无法消除。"
  echo "    → 改多阶段构建：builder 里编译扩展，运行镜像用 debian-slim + COPY 产物。"
fi

if echo "$BASES" | grep -qE 'apt-get.*install'; then
  if ! echo "$BASES" | grep -q 'rm -rf /var/lib/apt/lists'; then
    echo "  ⚠ apt-get install 所在层没有清理 /var/lib/apt/lists。"
    echo "    → 必须在同一个 RUN 里 rm，否则清单文件永久占几十 MB。"
  fi
fi

INSTALL_LINES=$(echo "$BASES" | grep -c 'apt-get.*install' || true)
RM_LINES=$(echo "$BASES" | grep -cE 'apt-get.*(purge|remove)|rm -rf' || true)
if [ "$INSTALL_LINES" -gt 0 ] && [ "$RM_LINES" -gt 0 ]; then
  echo "  ⚠ 既有 install 层也有 remove/purge 层 —— overlay2 经典陷阱："
  echo "    分开写时 du 会显示降了，但 docker images 体积不变（下面那层仍占空间）。"
  echo "    → 把 rm/purge 合并进 install 的那个 RUN。"
fi

if echo "$BASES" | grep -qE 'chown -R'; then
  echo "  ⚠ 检测到独立的 chown -R 层 —— 它会把被 chown 的整个目录再复制一份。"
  echo "    → 改用 COPY --chown=user:group 或 RUN 里合并。"
fi

if echo "$BASES" | grep -q 'COPY'; then
  echo "  · 提示：COPY 大目录前先加 .dockerignore，剔除 .git / node_modules / 安装包 zip / 测试集。"
fi

echo
echo "═══ 通用靶点清单 ═══"
cat <<'EOF'
  1. 多阶段构建（收益最大，通常 -300MB 以上）
  2. --no-install-recommends + 同层清理 apt lists
  3. 用 -core / -slim 变体包（如 mariadb-server-core 替代 mariadb-server）
  4. 删 /usr/share/doc /usr/share/man /usr/share/locale
  5. COPY --chown 替代 chown -R
  6. .dockerignore 剔除源码树里的大文件
  7. strip 通常无收益（官方二进制已 -g0），别浪费时间
EOF
exit "$EX_OK"

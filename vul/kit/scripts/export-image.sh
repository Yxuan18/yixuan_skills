#!/bin/bash
# usage: export-image.sh <image> [输出目录] [包名] [--help]
#
# 把镜像打包成 tar + sha256，并做回环校验：保存时流式算 sha256 → docker load（tar 校验）→ 镜像 ID 一致。
# 默认包名：<仓库路径>-<tag 去点>.tar（例：<prefix>/cmseasy:7.7.7 → <prefix>-cmseasy-777.tar）
# 镜像名前缀约定由配置 image_prefix 控制（默认 topsec）；不符只警告。
# 输出目录默认 ${HOME}。已存在的 tar 会被覆盖。
#
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境缺依赖
# 哨兵：EXPORT_IMAGE: PASS|FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

IMAGE="${1:-}"
OUTDIR="${2:-$HOME}"
NAME="${3:-}"

if [ -z "$IMAGE" ]; then
  usage_from_header "$0" >&2
  exit "$EX_USAGE"
fi

require_cmd docker sha256sum tee tar || exit "$EX_ENV"

# One inspect call for existence + Id + RepoTags + Size.
INSPECT_FMT='{{.Id}}|{{if .RepoTags}}{{index .RepoTags 0}}{{end}}|{{.Size}}'
if ! META=$(docker image inspect "$IMAGE" --format "$INSPECT_FMT" 2>/dev/null) || [ -z "$META" ]; then
  err "✗ 镜像不存在: $IMAGE"
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
fi
IFS='|' read -r SRC_ID REPO SIZE <<< "$META"
[ -n "$REPO" ] || REPO="$IMAGE"
PREFIX=$(vul_config_get image_prefix 2>/dev/null || true)
if [ -n "$PREFIX" ]; then
  case "$REPO" in
    "${PREFIX}/"*) ;;
    *) warn "镜像名不是 ${PREFIX}/ 开头（config image_prefix 约定，要求 ${PREFIX}/<应用>:<版本>）: $REPO" ;;
  esac
fi

if [ -z "$NAME" ]; then
  local_repo=$(printf '%s' "$REPO" | sed 's/:[^:/]*$//' | tr '/' '-')
  local_tag=$(printf '%s' "$REPO" | sed 's/.*:\([^:]*\)$/\1/')
  NAME="${local_repo}-$(printf '%s' "$local_tag" | tr -d '.')"
fi

TAR="$OUTDIR/$NAME.tar"
SHA="$TAR.sha256"

mkdir -p "$OUTDIR" || { err "✗ 无法创建输出目录: $OUTDIR"; exit "$EX_ENV"; }

SIZE_H=$(numfmt --to=iec "$SIZE" 2>/dev/null || echo "$SIZE")

echo "[export] 镜像: $IMAGE ($SIZE_H)"
echo "[export] 打包中 -> $TAR"
# Stream docker save through tee: write tar and hash in one pass (no re-read
# for checksum). Docker load below validates the tar/image structure.
if ! HASH=$(docker save "$IMAGE" | tee "$TAR" | sha256sum | awk '{print $1}'); then
  err "✗ docker save 失败"
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
fi
if [ "${#HASH}" -ne 64 ]; then
  err "✗ sha256sum 失败"
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
fi
printf '%s  %s\n' "$HASH" "$(basename "$TAR")" > "$SHA" || {
  err "✗ 写 sha256 文件失败"
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
}

echo "[export] docker load 验证 ..."
load_log=$(mktemp)
if docker load -i "$TAR" >"$load_log" 2>&1; then
  tail -1 "$load_log"
  rm -f "$load_log"
  LOADED_ID=$(docker image inspect "$REPO" --format '{{.Id}}' 2>/dev/null || true)
  if [ -n "$SRC_ID" ] && [ "$LOADED_ID" != "$SRC_ID" ]; then
    err "✗ docker load 后镜像 ID 不一致（src=$SRC_ID loaded=${LOADED_ID:-<未知>}）"
    echo "EXPORT_IMAGE: FAIL"
    exit "$EX_FAIL"
  fi
  echo "[export] docker load 回环 ID 一致: ${SRC_ID:-<未知>}"
else
  err "✗ docker load 失败："
  tail -5 "$load_log" >&2
  rm -f "$load_log"
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
fi

echo
echo "[export] ✓ 完成"
ls -lh "$TAR" "$SHA"
echo "sha256: $HASH"
echo "EXPORT_IMAGE: PASS"
exit "$EX_OK"

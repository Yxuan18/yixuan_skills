#!/bin/bash
# usage: export-image.sh <image> [输出目录] [包名] [--out-dir DIR] [--name NAME] [--manifest DIR] [--role repro|firmware] [--no-sidecar|--sidecar] [--help]
#
# 把镜像打包成 tar（原子发布）并做回环校验：保存到临时文件时流式计算 sha256 → docker load（tar 校验）
# → 镜像 ID 一致 → rename 到最终 tar。失败不会覆盖旧 tar，也不会留下半成品。
# 包名默认：<仓库路径>-<tag 去点>；显式包名只允许字母数字 ._-（防止路径穿越）。
# 输出目录：tar 必须放在交付目录之外。传 --out-dir DIR（或第 2 个位置参数）可放自定义目录；
#          带 --manifest DIR 且未指定输出目录时默认 sibling <交付目录>_artifacts；拒绝写入交付目录内。
# 位置参数：无 --out-dir 时 <image> [输出目录] [包名]；有 --out-dir 时 <image> [包名]；--name 显式指定包名。
# 镜像名前缀约定由配置 image_prefix 控制（默认 topsec）；不符只警告。
# --manifest DIR：导出成功后原子回写 MANIFEST.json 的镜像 digest/tar_sha256/tar_bytes
#                （默认不写 .tar.sha256 伴生文件；校验和以 MANIFEST 为准；可用 --sidecar 强制写）。
# --no-sidecar：不写 <tar>.sha256（外部目录可用 --sidecar 生成伴生文件）。
#
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境缺依赖
# 哨兵：EXPORT_IMAGE: PASS|FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

IMAGE=""
OUTDIR=""
NAME=""
MANIFEST_DIR=""
OUTDIR_FLAG=""
NAME_FLAG=""
ROLE=""
WRITE_SHA=1
SIDECAR_EXPLICIT=0
POSARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h) usage_from_header "$0"; exit "$EX_OK" ;;
    --manifest)
      [ $# -ge 2 ] || { err "--manifest 需要一个目录参数"; exit "$EX_USAGE"; }
      MANIFEST_DIR="${2:-}"; shift 2 ;;
    --out-dir)
      [ $# -ge 2 ] || { err "--out-dir 需要一个目录参数"; exit "$EX_USAGE"; }
      OUTDIR_FLAG="${2:-}"; shift 2 ;;
    --name)
      [ $# -ge 2 ] || { err "--name 需要一个包名参数"; exit "$EX_USAGE"; }
      NAME_FLAG="${2:-}"; shift 2 ;;
    --role)
      [ $# -ge 2 ] || { err "--role 需要 repro 或 firmware"; exit "$EX_USAGE"; }
      ROLE="${2:-}"; shift 2 ;;
    --no-sidecar) WRITE_SHA=0; SIDECAR_EXPLICIT=1; shift ;;
    --sidecar) WRITE_SHA=1; SIDECAR_EXPLICIT=1; shift ;;
    -*) err "未知参数: $1"; exit "$EX_USAGE" ;;
    *) POSARGS+=("$1"); shift ;;
  esac
done

if [ "${#POSARGS[@]}" -lt 1 ]; then
  usage_from_header "$0" >&2
  exit "$EX_USAGE"
fi
IMAGE="${POSARGS[0]}"
if [ -n "$OUTDIR_FLAG" ]; then
  if [ "${#POSARGS[@]}" -gt 2 ]; then
    err "多余参数: ${POSARGS[2]}（使用 --out-dir 时位置参数为 <image> [包名]）"
    exit "$EX_USAGE"
  fi
  OUTDIR="$OUTDIR_FLAG"
  NAME="${POSARGS[1]:-}"
else
  if [ "${#POSARGS[@]}" -gt 3 ]; then
    err "多余参数: ${POSARGS[3]}"
    exit "$EX_USAGE"
  fi
  OUTDIR="${POSARGS[1]:-}"
  NAME="${POSARGS[2]:-}"
fi
if [ -n "$NAME_FLAG" ]; then
  if [ -n "$NAME" ]; then
    err "包名同时由位置参数和 --name 指定；只保留一个"
    exit "$EX_USAGE"
  fi
  NAME="$NAME_FLAG"
fi
if [ -n "$ROLE" ]; then
  case "$ROLE" in repro|firmware) ;; *) err "--role 必须是 repro 或 firmware: $ROLE"; exit "$EX_USAGE" ;; esac
fi
if [ -n "$MANIFEST_DIR" ] && [ "$SIDECAR_EXPLICIT" -eq 0 ]; then
  WRITE_SHA=0
fi

require_cmd docker sha256sum tee tar || exit "$EX_ENV"
if [ -n "$MANIFEST_DIR" ]; then require_cmd python3 || exit "$EX_ENV"; fi
if [ -n "$MANIFEST_DIR" ]; then
  MANIFEST_DIR=$(python3 -c 'import os,sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$MANIFEST_DIR") || {
    err "✗ 无法解析交付目录: $MANIFEST_DIR"; exit "$EX_ENV"; }
  if [ -z "$OUTDIR" ]; then
    OUTDIR="${MANIFEST_DIR}_artifacts"
  else
    OUTDIR=$(python3 -c 'import os,sys; print(os.path.realpath(os.path.abspath(sys.argv[1])))' "$OUTDIR") || {
      err "✗ 无法解析输出目录: $OUTDIR"; exit "$EX_ENV"; }
    case "$OUTDIR" in
      "$MANIFEST_DIR"|"$MANIFEST_DIR"/*)
        err "✗ tar 输出目录不能位于交付目录内: ${OUTDIR}（请用 --out-dir 指定交付目录之外的目录）"
        exit "$EX_USAGE" ;;
    esac
  fi
fi
if [ -z "$OUTDIR" ]; then OUTDIR="$PWD"; fi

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

case "$NAME" in
  ''|.*|*/*|*\\*|*..*)
    err "✗ 非法包名（只允许字母数字 ._-，不得含路径/..）: $NAME"
    exit "$EX_USAGE" ;;
esac
if ! printf '%s' "$NAME" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]*$'; then
  err "✗ 非法包名（只允许字母数字 ._-，且不能以符号开头）: $NAME"
  exit "$EX_USAGE"
fi

mkdir -p "$OUTDIR" || { err "✗ 无法创建输出目录: $OUTDIR"; exit "$EX_ENV"; }
TAR="$OUTDIR/$NAME.tar"
SHA="$TAR.sha256"
TMP_TAR=""
TMP_SHA=""
LOAD_LOG=""

cleanup() {
  [ -n "$TMP_TAR" ] && rm -f "$TMP_TAR" 2>/dev/null || true
  [ -n "$TMP_SHA" ] && rm -f "$TMP_SHA" 2>/dev/null || true
  [ -n "$LOAD_LOG" ] && rm -f "$LOAD_LOG" 2>/dev/null || true
}
trap cleanup EXIT

TMP_TAR=$(mktemp "$OUTDIR/.${NAME}.tar.tmp.XXXXXX") || { err "✗ 无法创建临时 tar"; echo "EXPORT_IMAGE: FAIL"; exit "$EX_ENV"; }
LOAD_LOG=$(mktemp) || { err "✗ 无法创建临时日志"; echo "EXPORT_IMAGE: FAIL"; exit "$EX_ENV"; }

SIZE_H=$(numfmt --to=iec "$SIZE" 2>/dev/null || echo "$SIZE")

echo "[export] 镜像: $IMAGE ($SIZE_H)"
echo "[export] 打包中 -> $TAR"
# Stream docker save through tee: write temp tar and hash in one pass (no re-read
# for checksum). Docker load below validates the tar/image structure.
if ! HASH=$(docker save "$IMAGE" | tee "$TMP_TAR" | sha256sum | awk '{print $1}'); then
  err "✗ docker save 失败"
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
fi
if [ "${#HASH}" -ne 64 ]; then
  err "✗ sha256sum 失败"
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
fi
BYTES=$(file_size "$TMP_TAR")
case "$BYTES" in ''|*[!0-9]*|0) err "✗ tar 大小异常: ${BYTES:-?}"; echo "EXPORT_IMAGE: FAIL"; exit "$EX_FAIL" ;; esac

echo "[export] docker load 验证 ..."
if docker load -i "$TMP_TAR" >"$LOAD_LOG" 2>&1; then
  tail -1 "$LOAD_LOG"
  LOADED_ID=$(docker image inspect "$REPO" --format '{{.Id}}' 2>/dev/null || true)
  if [ -n "$SRC_ID" ] && [ "$LOADED_ID" != "$SRC_ID" ]; then
    err "✗ docker load 后镜像 ID 不一致（src=$SRC_ID loaded=${LOADED_ID:-<未知>}）"
    echo "EXPORT_IMAGE: FAIL"
    exit "$EX_FAIL"
  fi
  echo "[export] docker load 回环 ID 一致: ${SRC_ID:-<未知>}"
else
  err "✗ docker load 失败："
  tail -5 "$LOAD_LOG" >&2
  echo "EXPORT_IMAGE: FAIL"
  exit "$EX_FAIL"
fi
rm -f "$LOAD_LOG"; LOAD_LOG=""

# Publish atomically only after the tar passed load + ID checks.
mv -f "$TMP_TAR" "$TAR" || { err "✗ 发布 tar 失败: $TAR"; echo "EXPORT_IMAGE: FAIL"; exit "$EX_FAIL"; }
TMP_TAR=""

if [ -n "$MANIFEST_DIR" ]; then
  if ! python3 "$SELF_DIR/vulctl.py" register-image --project "$MANIFEST_DIR" \
        --role "$ROLE" --tag "$REPO" --digest "$SRC_ID" \
        --tar-sha256 "$HASH" --tar-bytes "$BYTES"; then
    err "✗ 回写 MANIFEST 失败（tar 已生成但未登记；门禁会失败）"
    echo "EXPORT_IMAGE: FAIL"
    exit "$EX_FAIL"
  fi
fi

if [ "$WRITE_SHA" -eq 1 ]; then
  TMP_SHA=$(mktemp "$OUTDIR/.${NAME}.sha256.tmp.XXXXXX") || { err "✗ 无法创建临时 sha256 文件"; echo "EXPORT_IMAGE: FAIL"; exit "$EX_FAIL"; }
  printf '%s  %s\n' "$HASH" "$(basename "$TAR")" > "$TMP_SHA" || {
    err "✗ 写 sha256 文件失败"
    echo "EXPORT_IMAGE: FAIL"
    exit "$EX_FAIL"
  }
  mv -f "$TMP_SHA" "$SHA" || { err "✗ 发布 sha256 文件失败"; echo "EXPORT_IMAGE: FAIL"; exit "$EX_FAIL"; }
  TMP_SHA=""
fi

echo
echo "[export] ✓ 完成"
if [ "$WRITE_SHA" -eq 1 ]; then
  ls -lh "$TAR" "$SHA"
else
  ls -lh "$TAR"
  echo "[export] 校验和: tar_sha256=$HASH tar_bytes=${BYTES}（见 MANIFEST.json）"
fi
echo "sha256: $HASH"
echo "EXPORT_IMAGE: PASS"
exit "$EX_OK"

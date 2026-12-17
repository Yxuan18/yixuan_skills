#!/bin/bash
# usage: clean-delivery.sh <project-root> [--archive DIR] [--dry-run] [--force] [--help]
#
# 把交付目录里的非交付物「移动」到归档目录（默认 sibling：<project>_build），不删除、可逆。
# 只保留：poc/ evidence/ docs/ report/ reports/ analysis/、顶层 *.md、SHA256SUMS、MANIFEST.json。
# 隐藏项（.git/.env/.DS_Store 等）也要移出归档，不留在交付目录。
# 结束后自动运行 delivery-check.sh，退出码与门禁一致（0 PASS / 1 FAIL）。
# 同名归档冲突默认报错；--force 时先把旧归档改名为 <name>.old.<ts> 再移入。
#
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境问题
# 哨兵：CLEAN_DELIVERY: PASS|FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

ROOT=""
ARCHIVE=""
DRY=0
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --archive) ARCHIVE="${2:-}"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    --force)   FORCE=1; shift ;;
    --help|-h) usage_from_header "$0"; exit "$EX_OK" ;;
    -*) err "未知参数: $1"; exit "$EX_USAGE" ;;
    *)
      if [ -z "$ROOT" ]; then ROOT="$1"; shift; else err "多余参数: $1"; exit "$EX_USAGE"; fi ;;
  esac
done

[ -n "$ROOT" ] || { usage_from_header "$0" >&2; exit "$EX_USAGE"; }
[ -d "$ROOT" ] || { err "✗ 目录不存在: $ROOT"; exit "$EX_USAGE"; }
ROOT_ABS=$(cd "$ROOT" && pwd)
ROOT_BASE=$(basename "$ROOT_ABS")
case "$ROOT_ABS" in
  /|"$HOME") err "✗ 拒绝在 $ROOT_ABS 上执行清理"; exit "$EX_USAGE" ;;
esac
if [ -z "$ARCHIVE" ]; then
  ARCHIVE="$(dirname "$ROOT_ABS")/${ROOT_BASE}_build"
fi
ARCHIVE_ABS=$(realpath_m "$ARCHIVE")
case "$ARCHIVE_ABS" in
  "$ROOT_ABS"|"$ROOT_ABS"/*) err "✗ 归档目录不能放在项目目录内（否则又变成交付残留）: $ARCHIVE"; exit "$EX_USAGE" ;;
esac

is_allowed() {
  local e="$1"
  case "$e" in
    poc|evidence|docs|report|reports|analysis) return 0 ;;
    *.md|SHA256SUMS|MANIFEST.json) return 0 ;;
  esac
  return 1
}

moved=0
conflicts=0
while IFS= read -r e; do
  [ -n "$e" ] || continue
  if is_allowed "$e"; then continue; fi
  if [ "$DRY" -eq 1 ]; then
    echo "  [dry-run] 将移动: $e -> $ARCHIVE/$e"
    moved=$((moved + 1))
    continue
  fi
  if [ -e "$ARCHIVE/$e" ]; then
    if [ "$FORCE" -eq 1 ]; then
      ts=$(date +%s)
      if ! mv "$ARCHIVE/$e" "$ARCHIVE/$e.old.$ts"; then
        err "✗ 备份旧归档失败: $ARCHIVE/$e"
        exit "$EX_FAIL"
      fi
    else
      err "✗ 归档目标已存在: $ARCHIVE/${e}（--force 先备份旧归档再覆盖）"
      conflicts=$((conflicts + 1))
      continue
    fi
  fi
  mkdir -p "$ARCHIVE" || { err "✗ 无法创建归档目录: $ARCHIVE"; exit "$EX_ENV"; }
  if ! mv "$ROOT_ABS/$e" "$ARCHIVE/$e"; then
    err "✗ 移动失败: $e"
    exit "$EX_FAIL"
  fi
  echo "  已归档: $e -> $ARCHIVE/$e"
  moved=$((moved + 1))
done < <(find "$ROOT_ABS" -mindepth 1 -maxdepth 1 -print 2>/dev/null | sed 's|^.*/||' | sort)

if [ "$conflicts" -ne 0 ]; then
  err "✗ 有 $conflicts 项因归档冲突未移动；处理后重跑"
  echo "CLEAN_DELIVERY: FAIL"
  exit "$EX_FAIL"
fi

if [ "$DRY" -eq 1 ]; then
  echo "[clean] dry-run：将移动 $moved 项到 ${ARCHIVE}（未执行）"
  echo "CLEAN_DELIVERY: PASS (dry-run)"
  exit "$EX_OK"
fi

if [ "$moved" -eq 0 ]; then
  echo "[clean] 没有需要移动的非交付物"
fi
echo "[clean] 运行 delivery-check.sh ..."
"$SELF_DIR/delivery-check.sh" "$ROOT_ABS"
rc=$?
if [ "$rc" -eq 0 ]; then
  echo "CLEAN_DELIVERY: PASS"
else
  echo "CLEAN_DELIVERY: FAIL"
fi
exit "$rc"

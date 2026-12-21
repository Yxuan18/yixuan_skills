#!/bin/bash
# usage: config.sh show|get <key>|forbidden|paths [--help]
#
# 查看 vul 插件解析后的配置（默认配置 + 插件 config.json + 用户配置 + ${VUL_CONFIG}）。
#   show       打印合并后的 JSON
#   get KEY    打印单个键（agent.instructions、image_prefix 等）
#   forbidden  打印交付脱敏要扫描的字面量（每行一个）
#   paths      打印已搜索的配置文件及是否存在
# 配置文件说明见 kit/references/config.md。
#
# 退出码：0 OK；1 键不存在/配置错误；2 用法错误；3 环境缺依赖
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

cmd="${1:-show}"
shift || true

NATIVE=$(vul_native_bin || true)
if [ -z "$NATIVE" ]; then
  require_cmd python3 || exit "$EX_ENV"
fi

case "$cmd" in
  show)
    if [ -n "$NATIVE" ]; then "$NATIVE" config dump; else python3 "$SELF_DIR/vul_config.py" dump; fi ;;
  get)
    [ $# -eq 1 ] || { err "用法: config.sh get <key>"; exit "$EX_USAGE"; }
    if [ -n "$NATIVE" ]; then
      "$NATIVE" config get "$1" || exit "$EX_FAIL"
    else
      python3 "$SELF_DIR/vul_config.py" get "$1" || exit "$EX_FAIL"
    fi
    ;;
  forbidden)
    if [ -n "$NATIVE" ]; then "$NATIVE" config forbidden || exit "$EX_FAIL"; else python3 "$SELF_DIR/vul_config.py" forbidden || exit "$EX_FAIL"; fi ;;
  paths)
    if [ -n "$NATIVE" ]; then "$NATIVE" config paths || exit "$EX_FAIL"; else python3 "$SELF_DIR/vul_config.py" paths || exit "$EX_FAIL"; fi ;;
  *) err "未知动作: ${cmd}（show|get|forbidden|paths）"; exit "$EX_USAGE" ;;
esac

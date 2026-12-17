#!/bin/bash
# usage: verify-image.sh <image> [--port 80] [--path /] [--expect-title X]
#           [--expect-code N] [--path2 /admin] [--expect-title2 Y] [--expect-code2 N]
#           [--probe http|tcp] [--wait 40] [--keep] [--strict-logs] [--help]
#
# 起临时容器 → 轮询就绪（最多 --wait 秒，不是固定 sleep）→ 断言服务可用 → 清理容器。
#   --probe http（默认）：期望状态码（默认 200，可用 --expect-code/--expect-code2 改成 301/302/401 等）
#                          + 可选关键字（--expect-title 是 body 关键字，不限于 <title>）；--probe tcp：仅断言 TCP 可连接。
#   --port 是容器内端口（默认 80），宿主端口从 docker port 现查。
#   访问宿主机端口一律加 --noproxy '*'（否则被全局代理劫持）。
#   日志里的失败信号默认只警告；--strict-logs 才判失败。
#
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境缺依赖
# 哨兵：VERIFY_IMAGE: PASS|FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

IMAGE="${1:-}"
if [ -z "$IMAGE" ]; then
  usage_from_header "$0" >&2
  exit "$EX_USAGE"
fi
shift

PORT_IN=80
PATH1="/"
PATH2=""
TITLE1=""
TITLE2=""
CODE1=200
CODE2=200
PROBE="http"
WAIT=40
KEEP=0
STRICT_LOGS=0

while [ $# -gt 0 ]; do
  case "$1" in
    --port)          PORT_IN="${2:-}"; shift 2 ;;
    --path)          PATH1="${2:-}"; shift 2 ;;
    --expect-title)  TITLE1="${2:-}"; shift 2 ;;
    --expect-code)   CODE1="${2:-}"; shift 2 ;;
    --path2)         PATH2="${2:-}"; shift 2 ;;
    --expect-title2) TITLE2="${2:-}"; shift 2 ;;
    --expect-code2)  CODE2="${2:-}"; shift 2 ;;
    --probe)         PROBE="${2:-}"; shift 2 ;;
    --wait)          WAIT="${2:-}"; shift 2 ;;
    --keep)          KEEP=1; shift ;;
    --strict-logs)   STRICT_LOGS=1; shift ;;
    --help|-h)       usage_from_header "$0"; exit "$EX_OK" ;;
    -*) err "未知参数: $1"; exit "$EX_USAGE" ;;
    *) err "多余参数: $1"; exit "$EX_USAGE" ;;
  esac
done

case "$PROBE" in http|tcp) ;; *) err "--probe 必须是 http 或 tcp"; exit "$EX_USAGE" ;; esac
case "$WAIT" in ''|*[!0-9]*) err "--wait 必须是非负整数"; exit "$EX_USAGE" ;; esac
case "$PORT_IN" in ''|*[!0-9]*) err "--port 必须是数字"; exit "$EX_USAGE" ;; esac
case "$CODE1" in [1-5][0-9][0-9]) ;; *) err "--expect-code 必须是 3 位 HTTP 状态码: $CODE1"; exit "$EX_USAGE" ;; esac
case "$CODE2" in [1-5][0-9][0-9]) ;; *) err "--expect-code2 必须是 3 位 HTTP 状态码: $CODE2"; exit "$EX_USAGE" ;; esac

require_cmd docker || exit "$EX_ENV"
if [ "$PROBE" = "http" ]; then require_cmd curl || exit "$EX_ENV"; fi

CNAME="verify-$$-$(date +%s)"
FAIL=0

cleanup() {
  if [ "$KEEP" -eq 1 ]; then
    echo "[verify] 容器保留: ${CNAME}（清理: docker rm -f ${CNAME}）"
    return
  fi
  docker rm -f "$CNAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[verify] 启动 $IMAGE ..."
if ! docker run -itdP --name "$CNAME" "$IMAGE" >/dev/null; then
  err "[verify] ✗ docker run 失败"
  echo "VERIFY_IMAGE: FAIL"
  exit "$EX_FAIL"
fi

PATHS=("$PATH1")
EXPECTS=("$TITLE1")
CODES=("$CODE1")
if [ -n "$PATH2" ]; then
  PATHS+=("$PATH2")
  EXPECTS+=("$TITLE2")
  CODES+=("$CODE2")
fi

container_alive() { docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$CNAME"; }

HOSTPORT=""
probe_once() {
  if [ -z "$HOSTPORT" ]; then
    HOSTPORT=$(docker port "$CNAME" "$PORT_IN/tcp" 2>/dev/null | head -1 | sed 's/.*://' | tr -d '[:space:]')
    case "$HOSTPORT" in ''|*[!0-9]*) HOSTPORT=""; return 1 ;; esac
  fi
  if [ "$PROBE" = "tcp" ]; then
    timeout 2 bash -c "exec 3<>/dev/tcp/127.0.0.1/$HOSTPORT" 2>/dev/null
    return $?
  fi
  local i code
  for i in "${!PATHS[@]}"; do
    code=$(curl --noproxy '*' -sS -m 5 -o /dev/null -w '%{http_code}' \
             "http://127.0.0.1:${HOSTPORT}${PATHS[$i]}" 2>/dev/null) || return 1
    [ "$code" = "${CODES[$i]}" ] || return 1
    if [ -n "${EXPECTS[$i]}" ]; then
      curl --noproxy '*' -sS -m 5 "http://127.0.0.1:${HOSTPORT}${PATHS[$i]}" 2>/dev/null \
        | grep -qF "${EXPECTS[$i]}" || return 1
    fi
  done
  return 0
}

echo "[verify] 等待就绪（最多 ${WAIT}s，probe=${PROBE}，容器端口 ${PORT_IN}）..."
deadline=$(( $(date +%s) + WAIT ))
ready=0
while :; do
  if ! container_alive; then
    err "[verify] ✗ 容器已退出，最后 30 行日志："
    docker logs "$CNAME" 2>&1 | tail -30 >&2
    echo "VERIFY_IMAGE: FAIL"
    exit "$EX_FAIL"
  fi
  if probe_once; then ready=1; break; fi
  if [ "$(date +%s)" -ge "$deadline" ]; then break; fi
  sleep 1
done

if [ "$ready" -ne 1 ]; then
  err "[verify] ✗ ${WAIT}s 内未就绪（probe=$PROBE 容器端口=$PORT_IN 宿主端口=${HOSTPORT:-?}）"
  docker port "$CNAME" >&2 2>/dev/null || true
  if [ "$PROBE" = "http" ] && [ -n "$HOSTPORT" ]; then
    local_i=0
    for p in "${PATHS[@]}"; do
      code=$(curl --noproxy '*' -sS -m 5 -o /dev/null -w '%{http_code}' \
               "http://127.0.0.1:${HOSTPORT}${p}" 2>/dev/null || true)
      echo "[verify]   ${p} -> HTTP ${code:-000}" >&2
      local_i=$((local_i + 1))
    done
  fi
  echo "VERIFY_IMAGE: FAIL"
  exit "$EX_FAIL"
fi

echo "[verify] 宿主机端口: $HOSTPORT"

if [ "$PROBE" = "tcp" ]; then
  echo "[verify] TCP 127.0.0.1:${HOSTPORT} -> 可连接"
else
  check() {
    local path="$1" expect="$2" label="$3" want="$4"
    local url="http://127.0.0.1:${HOSTPORT}${path}"
    local body code size title
    body=$(mktemp)
    code=$(curl --noproxy '*' -sS -m 30 -o "$body" -w '%{http_code}' "$url" 2>/dev/null)
    size=$(wc -c < "$body" | tr -d ' ')
    title=$(sed -n 's:.*<title>\(.*\)</title>.*:\1:p' "$body" 2>/dev/null | head -1 || true)
    echo "[verify] $label  $path -> HTTP $code  ${size}B  标题: ${title:-<无>}（期望 ${want}）"
    if [ "$code" != "$want" ]; then
      echo "[verify]   ✗ 期望 $want" >&2
      head -c 300 "$body" >&2; echo >&2
      FAIL=1
    elif [ -n "$expect" ] && ! grep -qF "$expect" "$body"; then
      echo "[verify]   ✗ 页面里找不到预期关键字（body）: $expect" >&2
      FAIL=1
    fi
    rm -f "$body"
  }
  check "$PATH1" "$TITLE1" "首页" "$CODE1"
  [ -n "$PATH2" ] && check "$PATH2" "$TITLE2" "路径2" "$CODE2"
fi

LOG_FAIL=$(docker logs "$CNAME" 2>&1 \
    | grep -iE 'die |未就绪|Fatal error|failed to start|Traceback|exit 1' \
    | grep -viE 'SQL 失败|Warning|已移除|skip' \
    | grep -vE '^\s*inflating:|\.pyc?$|__pycache__' || true)
if [ -n "$LOG_FAIL" ]; then
  if [ "$STRICT_LOGS" -eq 1 ]; then
    err "[verify] ✗ 日志里有失败信号（--strict-logs）："
    printf '%s\n' "$LOG_FAIL" | tail -5 >&2
    FAIL=1
  else
    warn "日志里有疑似失败信号（仅警告；--strict-logs 可改为失败）："
    printf '%s\n' "$LOG_FAIL" | tail -3 >&2
  fi
fi

if [ "$FAIL" -eq 0 ]; then
  echo "[verify] ✓ 通过"
  echo "VERIFY_IMAGE: PASS"
  exit "$EX_OK"
fi
echo "[verify] ✗ 存在问题，见上方输出" >&2
echo "VERIFY_IMAGE: FAIL"
exit "$EX_FAIL"

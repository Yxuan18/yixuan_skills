#!/bin/bash
# usage: run-app.sh <image> [容器名] [--env K=V ...] [--mount 宿主路径:容器路径] [--help]
#
# 起一个应用容器（-itdP 随机端口）并打印访问地址（按容器端口推断协议）。
#   - 默认 -P 随机端口；端口每次重建都变，必须 docker port 现查
#   - 不自动删除已存在的同名容器，会提示
#   - 访问宿主机映射端口记得加 --noproxy '*'（本脚本打印的命令已带）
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
if [ -z "$IMAGE" ]; then
  usage_from_header "$0" >&2
  exit "$EX_USAGE"
fi
shift
NAME=""
if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then
  NAME="$1"
  shift
fi

if [ -z "$NAME" ]; then NAME="app-$(date +%s)"; fi

EXTRA=()
while [ $# -gt 0 ]; do
  case "$1" in
    --env)   EXTRA+=(-e "${2:-}"); shift 2 ;;
    --mount) EXTRA+=(-v "${2:-}"); shift 2 ;;
    --help|-h) usage_from_header "$0"; exit "$EX_OK" ;;
    *) err "未知参数: $1"; exit "$EX_USAGE" ;;
  esac
done

require_cmd docker || exit "$EX_ENV"

if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
  err "✗ 已存在同名容器: $NAME"
  err "  先执行: docker rm -f $NAME"
  exit "$EX_FAIL"
fi

echo "[run] 启动 $IMAGE  as  $NAME ..."
if ! docker run -itdP --name "$NAME" ${EXTRA[@]+"${EXTRA[@]}"} "$IMAGE" >/dev/null; then
  err "✗ 启动失败"
  exit "$EX_FAIL"
fi

PORTS=""
for _ in $(seq 1 10); do
  if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$NAME"; then
    break
  fi
  PORTS=$(docker port "$NAME" 2>/dev/null || true)
  [ -n "$PORTS" ] && break
  sleep 1
done
if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$NAME"; then
  status=$(docker inspect --format '{{.State.Status}}' "$NAME" 2>/dev/null || echo "unknown")
  err "✗ 容器没有在运行（状态: ${status}），不是可用的复现环境: $NAME"
  docker logs "$NAME" 2>&1 | tail -20 >&2 || true
  echo "RUN_APP: FAIL name=$NAME status=$status"
  exit "$EX_FAIL"
fi

echo
echo "[run] 端口映射："
printf '%s\n' "${PORTS:-<无>}" | sed 's/^/        /'
echo
echo "[run] 访问地址："
if [ -n "$PORTS" ]; then
  while IFS= read -r line; do
    case "$line" in *"->"*) ;; *) continue ;; esac
    cport=$(printf '%s' "$line" | sed -E 's|^([0-9]+)/.*|\1|')
    hport=$(printf '%s' "$line" | sed -E 's/.*:([0-9]+)$/\1/')
    case "$cport" in
      80|8080|8000|8001|3000|5000|8081|8888) scheme=http ;;
      443|8443) scheme=https ;;
      554) scheme=rtsp ;;
      *) scheme=tcp ;;
    esac
    if [ "$scheme" = "tcp" ]; then
      echo "        tcp://127.0.0.1:$hport  (容器端口 $cport/tcp)"
      echo "        curl --noproxy '*' telnet://127.0.0.1:$hport  # 通用 TCP 探测示例"
    else
      echo "        $scheme://127.0.0.1:$hport/  (容器端口 $cport/tcp)"
      if [ "$scheme" = "http" ] || [ "$scheme" = "https" ]; then
        echo "        curl --noproxy '*' $scheme://127.0.0.1:$hport/"
      fi
    fi
  done <<< "$PORTS"
fi

echo
echo "[run] 查看日志: docker logs -f $NAME"
echo "[run] 清理容器: docker rm -f $NAME"
echo "RUN_APP: OK name=$NAME"

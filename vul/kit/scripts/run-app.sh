#!/bin/bash
# usage: run-app.sh <image> [容器名] [--env K=V ...] [--mount 宿主路径:容器路径[:ro|rw]] [--help]
#
# 起一个应用容器（-itdP 随机端口）并打印访问地址（按容器端口推断协议）。
#   - 默认 -P 随机端口；端口每次重建都变，必须 docker port 现查
#   - 不自动删除已存在的同名容器，会提示
#   - 访问宿主机映射端口记得加 --noproxy '*'（本脚本打印的命令已带）
#
# --mount 安全边界（防宿主逃逸）：
#   - 宿主路径必须在当前工作目录内（先解析符号链接再判断），只允许普通文件或目录
#   - 禁止挂载 /、系统目录、$HOME、docker.sock；容器内路径必须是绝对路径且不能是 /
#   - 只接受 src:dst[:ro|rw]；不满足则退出 2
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

# 当前目录是否是可信的挂载根（不能是系统根/家目录/系统目录）
safe_mount_root() {
  local cwd="$1" home
  home=$(realpath_m "$HOME" 2>/dev/null || printf '%s' "$HOME")
  case "$cwd" in
    /|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/var/run|/var/tmp|/Users|/Volumes|"$home")
      return 1 ;;
    /etc/*|/proc/*|/sys/*|/dev/*|/boot/*|/usr/*|/var/run/*|/run/*)
      return 1 ;;
  esac
  return 0
}

# validate_mount SPEC -> sets MOUNT_VALIDATE_RESULT to a --volume=... argument
# returns 0 OK, returns 1 with MOUNT_VALIDATE_RESULT holding the error message
validate_mount() {
  local spec="$1" src rest dst opt src_abs src_real cwd
  case "$spec" in
    "") MOUNT_VALIDATE_RESULT="--mount 参数为空"; return 1 ;;
  esac
  src="${spec%%:*}"
  rest="${spec#*:}"
  if [ "$rest" = "$spec" ] || [ -z "$src" ] || [ -z "$rest" ]; then
    MOUNT_VALIDATE_RESULT="--mount 格式应为 宿主路径:容器路径[:ro|rw]"
    return 1
  fi
  dst="${rest%%:*}"
  case "$rest" in *:) MOUNT_VALIDATE_RESULT="--mount 选项不能为空（去掉末尾冒号）"; return 1 ;; esac
  if [ "$rest" = "$dst" ]; then opt=""; else opt="${rest#*:}"; fi
  case "$opt" in
    ""|ro|rw) ;;
    *:*) MOUNT_VALIDATE_RESULT="--mount 选项非法（只允许 ro|rw）: $spec"; return 1 ;;
    *)   MOUNT_VALIDATE_RESULT="--mount 选项非法（只允许 ro|rw）: $spec"; return 1 ;;
  esac
  case "$dst" in
    /*) ;;
    *) MOUNT_VALIDATE_RESULT="--mount 容器路径必须是绝对路径: $dst"; return 1 ;;
  esac
  if [ "$dst" = "/" ]; then
    MOUNT_VALIDATE_RESULT="--mount 容器路径不能是 /"
    return 1
  fi
  case "/$dst/" in
    *"/../"*|*"/./"*) MOUNT_VALIDATE_RESULT="--mount 容器路径不能含 . 或 .. 组件: $dst"; return 1 ;;
  esac

  cwd=$(realpath_m "$PWD" 2>/dev/null || true)
  if [ -z "$cwd" ] || ! safe_mount_root "$cwd"; then
    MOUNT_VALIDATE_RESULT="当前工作目录不是允许的挂载根（禁止从 /、系统目录或 \$HOME 直接挂载）: ${cwd:-$PWD}"
    return 1
  fi
  src_abs="$src"
  case "$src_abs" in
    /*) ;;
    *) src_abs="$cwd/$src_abs" ;;
  esac
  if [ ! -e "$src_abs" ]; then
    MOUNT_VALIDATE_RESULT="--mount 宿主路径不存在: $src"
    return 1
  fi
  if [ ! -f "$src_abs" ] && [ ! -d "$src_abs" ]; then
    MOUNT_VALIDATE_RESULT="--mount 只允许挂载普通文件或目录: $src"
    return 1
  fi
  src_real=$(realpath_m "$src_abs" 2>/dev/null || true)
  if [ -z "$src_real" ]; then
    MOUNT_VALIDATE_RESULT="--mount 无法解析宿主路径: $src"
    return 1
  fi
  if [ "$src_real" != "$cwd" ]; then
    case "$src_real" in
      "$cwd"/*) ;;
      *) MOUNT_VALIDATE_RESULT="--mount 宿主路径必须在当前工作目录内: $src"; return 1 ;;
    esac
  fi
  case "$src_real" in
    */docker.sock|*/docker.sock.*)
      MOUNT_VALIDATE_RESULT="--mount 禁止挂载 docker.sock: $src"
      return 1 ;;
  esac
  MOUNT_VALIDATE_RESULT="--volume=${src_real}:${dst}${opt:+:$opt}"
  return 0
}

EXTRA=()
while [ $# -gt 0 ]; do
  case "$1" in
    --env)
      if [ $# -lt 2 ] || [ -z "${2:-}" ]; then
        err "--env 需要一个 K=V 参数"
        exit "$EX_USAGE"
      fi
      EXTRA+=("--env=${2}")
      shift 2 ;;
    --mount)
      if [ $# -lt 2 ]; then
        err "--mount 需要一个 宿主路径:容器路径[:ro|rw] 参数"
        exit "$EX_USAGE"
      fi
      if ! validate_mount "${2:-}"; then
        err "✗ $MOUNT_VALIDATE_RESULT"
        exit "$EX_USAGE"
      fi
      EXTRA+=("$MOUNT_VALIDATE_RESULT")
      shift 2 ;;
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
for _ in $(seq 1 100); do
  if ! docker ps --format '{{.Names}}' 2>/dev/null | grep -qx "$NAME"; then
    break
  fi
  PORTS=$(docker port "$NAME" 2>/dev/null || true)
  [ -n "$PORTS" ] && break
  sleep 0.1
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

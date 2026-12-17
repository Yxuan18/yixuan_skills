#!/bin/bash
# usage: capture-pcap.sh <action> <tag> [options]
#   start <tag> (--port N | --filter "BPF") [--iface any] [--max-secs 300]
#   stop <tag> [--summary]
#   status <tag>
#   gettoken <tag>
#   archive <tag> <dest.pcap> [--force]
#   discard <tag> [--force]
#   --help
#
# 在宿主机用 dumpcap 抓包（无需 sudo；tcpdump 在本机无 CAP_NET_RAW，不可用）。
# 状态目录在 ~/.cache/vuln-repro-capture/<tag>/（可用 CAPTURE_STATE_DIR 覆盖），不放 /tmp。
# start 必须显式给 --port 或 --filter 之一，不提供隐式默认端口。
# start 会生成 nonce 并打印在哨兵行里（也存入 meta.json / MAP.tsv），PoC 应把
#   REPRO_NONCE=<nonce> 带进请求，repro-verify.sh --nonce <nonce> 用它绑定 PCAP。
# stop 是 fail-closed：0 帧或 pcap 不可解析时退出码 1，不静默成功。
# archive 会把 pcap 拷到交付目录，并更新同目录 SHA256SUMS 与 MAP.tsv（抓包溯源）。
#
# 退出码：0 OK；1 FAIL；2 用法错误；3 环境缺依赖
# 哨兵：CAPTURE_PCAP: STARTED|OK|FAIL|DISCARDED ...
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

ACTION="${1:-}"
if [ "$ACTION" = "--help" ] || [ "$ACTION" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi
if [ -z "$ACTION" ]; then
  usage_from_header "$0" >&2
  exit "$EX_USAGE"
fi
shift
TAG="${1:-}"
if [ -z "$TAG" ]; then
  err "✗ 缺少 tag"
  usage_from_header "$0" >&2
  exit "$EX_USAGE"
fi
shift
case "$TAG" in
  *[!A-Za-z0-9._-]*|.*) err "✗ tag 只允许 [A-Za-z0-9._-] 且不能以 . 开头: $TAG"; exit "$EX_USAGE" ;;
esac

PORT=""
IFACE="any"
FILTER=""
MAX_SECS=$(vul_config_get capture.default_max_secs 2>/dev/null || echo 300)
SUMMARY=0
FORCE=0
DEST=""
NONCE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --port)     PORT="${2:-}"; shift 2 ;;
    --iface)    IFACE="${2:-}"; shift 2 ;;
    --filter)   FILTER="${2:-}"; shift 2 ;;
    --max-secs) MAX_SECS="${2:-}"; shift 2 ;;
    --summary)  SUMMARY=1; shift ;;
    --force)    FORCE=1; shift ;;
    -*) err "未知参数: $1"; exit "$EX_USAGE" ;;
    *) DEST="$1"; shift ;;
  esac
done

case "$MAX_SECS" in ''|*[!0-9]*|0) err "--max-secs 必须是正整数: $MAX_SECS"; exit "$EX_USAGE" ;; esac
if [ -n "$PORT" ]; then
  case "$PORT" in *[!0-9]*) err "--port 必须是数字: $PORT"; exit "$EX_USAGE" ;; esac
fi
if [ "$ACTION" != "archive" ] && [ -n "$DEST" ]; then
  err "多余参数: $DEST"
  exit "$EX_USAGE"
fi

BASE="${CAPTURE_STATE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/vuln-repro-capture}"
STATE="$BASE/$TAG"
PCAP="$STATE/capture.pcap"
PIDF="$STATE/dumpcap.pid"
META="$STATE/meta.json"
DLOG="$STATE/dumpcap.log"

# 只把确实是「本次 tag 的 dumpcap」的存活进程当作抓包进程（防 PID 复用/误杀别的抓包）
current_pid() {
  [ -f "$PIDF" ] || return 1
  local p
  p=$(cat "$PIDF" 2>/dev/null || true)
  case "$p" in ''|*[!0-9]*) return 1 ;; esac
  [ -r "/proc/$p/comm" ] || return 1
  [ "$(cat "/proc/$p/comm" 2>/dev/null)" = "dumpcap" ] || return 1
  tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | grep -Fq -- "$PCAP" || return 1
  printf '%s\n' "$p"
  return 0
}

do_start() {
  if [ -n "$PORT" ] && [ -n "$FILTER" ]; then
    err "✗ --port 与 --filter 只能给一个"
    exit "$EX_USAGE"
  fi
  if [ -z "$PORT" ] && [ -z "$FILTER" ]; then
    err "✗ start 必须显式给 --port N 或 --filter \"BPF\" 之一（没有默认端口）"
    exit "$EX_USAGE"
  fi
  if [ -n "$PORT" ]; then FILTER="tcp port $PORT"; fi

  require_cmd dumpcap || exit "$EX_ENV"
  if ! timeout 5 dumpcap -D >/dev/null 2>&1; then
    err "✗ dumpcap 无法列接口（检查当前用户是否在 wireshark 组: $(id -Gn 2>/dev/null)）"
    exit "$EX_ENV"
  fi
  if [ -e "$STATE" ]; then
    err "✗ 状态目录已存在: ${STATE}（先 archive <tag> <dest.pcap> 或 discard <tag>）"
    exit "$EX_FAIL"
  fi

  mkdir -p "$STATE" || { err "✗ 无法创建状态目录: $STATE"; exit "$EX_ENV"; }
  local started ver pid
  started=$(date -u +%FT%TZ)
  ver=$(dumpcap --version 2>/dev/null | head -1 || true)
  if have_cmd python3; then
    NONCE=$(python3 "$SELF_DIR/vul_common.py" nonce 2>/dev/null || true)
  fi
  [ -n "$NONCE" ] || NONCE="RV-$(date +%s)-$$"
  echo "[pcap] tag=$TAG iface=$IFACE filter=\"$FILTER\" max=${MAX_SECS}s"
  echo "[pcap] 输出: $PCAP"
  echo "[pcap] nonce: $NONCE (PoC 把 REPRO_NONCE 带进请求，repro-verify --nonce 用它绑定)"

  # dumpcap 自己按 -a duration 到点退出并 flush；PID 就是 dumpcap 本身，没有 timeout 包装层
  nohup dumpcap -i "$IFACE" -f "$FILTER" -w "$PCAP" -q -a "duration:$MAX_SECS" >>"$DLOG" 2>&1 &
  pid=$!
  echo "$pid" > "$PIDF"
  python3 - "$META" "$TAG" "$FILTER" "$IFACE" "$MAX_SECS" "$pid" "$PCAP" "$started" "$ver" "$NONCE" <<'PY'
import json, sys
meta, tag, filt, iface, mx, pid, pcap, started, ver, nonce = sys.argv[1:11]
with open(meta, "w", encoding="utf-8") as f:
    json.dump({
        "tag": tag, "filter": filt, "iface": iface, "max_secs": int(mx),
        "pid": int(pid), "pcap": pcap, "started_at": started,
        "dumpcap_version": ver, "nonce": nonce, "status": "capturing",
    }, f, ensure_ascii=False, indent=2)
PY

  local i ready=0
  for i in $(seq 1 50); do
    if ! kill -0 "$pid" 2>/dev/null; then
      err "✗ dumpcap 启动后立即退出："
      tail -5 "$DLOG" >&2 || true
      rm -rf "$STATE"
      exit "$EX_ENV"
    fi
    if grep -qi 'Capturing on' "$DLOG" 2>/dev/null; then ready=1; break; fi
    sleep 0.1
  done
  [ "$ready" -eq 1 ] || warn "5 秒内未见 'Capturing on'（dumpcap 仍在运行 pid=${pid}，看 ${DLOG}）"
  echo "CAPTURE_PCAP: STARTED pid=$pid tag=$TAG nonce=$NONCE pcap=$PCAP filter=\"$FILTER\""
}

do_stop() {
  if [ ! -d "$STATE" ]; then
    err "✗ 无此抓包状态: ${TAG}（${STATE}）"
    echo "CAPTURE_PCAP: FAIL no-state"
    exit "$EX_FAIL"
  fi
  local pid i
  pid=$(current_pid || true)
  if [ -n "$pid" ]; then
    kill -INT "$pid" 2>/dev/null || true
    for i in $(seq 1 80); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    if kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      for i in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    fi
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
      sleep 0.2
    fi
    echo "[pcap] 已停止 dumpcap (pid $pid)"
  else
    echo "[pcap] 没有存活的 dumpcap（可能已因 --max-secs 自动结束）"
  fi
  rm -f "$PIDF"

  if [ ! -f "$PCAP" ]; then
    err "✗ 没有生成 pcap 文件: $PCAP"
    [ -f "$DLOG" ] && tail -5 "$DLOG" >&2
    echo "CAPTURE_PCAP: FAIL no-pcap"
    exit "$EX_FAIL"
  fi
  local n
  n=$(pcap_packets "$PCAP" 2>/dev/null || true)
  case "$n" in ''|*[!0-9]*) n=0 ;; esac
  if [ "$n" -lt 1 ]; then
    err "✗ pcap 为 0 帧：请求可能尚未落盘，或过滤器不匹配未抓到流量（${PCAP}）"
    [ -f "$DLOG" ] && tail -5 "$DLOG" >&2
    echo "CAPTURE_PCAP: FAIL packets=0"
    exit "$EX_FAIL"
  fi

  local bytes sha stopped
  bytes=$(file_size "$PCAP")
  sha=$(sha256_of "$PCAP")
  stopped=$(date -u +%FT%TZ)
  python3 - "$META" "$stopped" "$n" "$bytes" "$sha" <<'PY'
import json, sys
meta, stopped, packets, nbytes, sha = sys.argv[1:6]
try:
    d = json.load(open(meta, encoding="utf-8"))
except Exception:
    d = {}
d.update({"stopped_at": stopped, "packets": int(packets), "bytes": int(nbytes),
          "sha256": sha, "status": "ok"})
with open(meta, "w", encoding="utf-8") as f:
    json.dump(d, f, ensure_ascii=False, indent=2)
PY

  echo "[pcap] 文件: $PCAP ($bytes 字节, $n 包)"
  echo "[pcap] sha256: $sha"
  if [ "$SUMMARY" -eq 1 ]; then
    if have_cmd tshark; then
      echo "--- TCP 会话摘要 ---"
      tshark -r "$PCAP" -q -z conv,tcp 2>/dev/null | sed -n '1,20p' || true
      local httpreq
      httpreq=$(tshark -r "$PCAP" -Y http.request -T fields -e frame.number -e tcp.stream -e http.request.method -e http.request.uri 2>/dev/null | head -20 || true)
      if [ -n "$httpreq" ]; then
        echo "--- HTTP 请求 ---"
        printf '%s\n' "$httpreq"
      fi
    else
      warn "未安装 tshark，跳过摘要"
    fi
  fi
  echo "CAPTURE_PCAP: OK packets=$n bytes=$bytes sha256=$sha"
}

do_status() {
  if [ ! -d "$STATE" ]; then
    err "✗ 无此抓包状态: ${TAG}（${STATE}）"
    exit "$EX_FAIL"
  fi
  local pid
  pid=$(current_pid || true)
  if [ -n "$pid" ]; then echo "状态: 运行中 pid=$pid"; else echo "状态: 已停止"; fi
  if [ -f "$PCAP" ]; then
    local n
    n=$(pcap_packets "$PCAP" 2>/dev/null || true)
    case "$n" in ''|*[!0-9]*) n="?" ;; esac
    echo "文件: $PCAP ($(file_size "$PCAP") 字节, 包数=$n)"
    if [ "$n" != "?" ] && [ "$n" -ge 1 ]; then echo "sha256: $(sha256_of "$PCAP")"; fi
  else
    echo "文件: 尚未生成"
  fi
}

do_gettoken() {
  require_cmd tshark || exit "$EX_ENV"
  [ -s "$PCAP" ] || { err "✗ 没有 pcap: $PCAP"; exit "$EX_FAIL"; }
  local n
  n=$(pcap_packets "$PCAP" 2>/dev/null || true)
  echo "packets=${n:-?} sha256=$(sha256_of "$PCAP")"
  echo "--- TCP 会话 ---"
  tshark -r "$PCAP" -q -z conv,tcp 2>/dev/null | sed -n '1,40p' || true
  local httpreq
  httpreq=$(tshark -r "$PCAP" -Y http.request -T fields -e frame.number -e tcp.stream -e http.request.method -e http.request.uri 2>/dev/null | head -40 || true)
  if [ -n "$httpreq" ]; then
    echo "--- HTTP 请求 ---"
    printf '%s\n' "$httpreq"
  fi
}

do_archive() {
  if [ -z "$DEST" ]; then
    err "✗ archive 需要目标路径: capture-pcap.sh archive <tag> <dest.pcap>"
    exit "$EX_USAGE"
  fi
  local pid
  pid=$(current_pid || true)
  if [ -n "$pid" ]; then
    err "✗ 仍在抓包（pid ${pid}），先 stop <tag>"
    exit "$EX_FAIL"
  fi
  [ -s "$PCAP" ] || { err "✗ 没有可归档的 pcap: $PCAP"; exit "$EX_FAIL"; }
  local n
  n=$(pcap_packets "$PCAP" 2>/dev/null || true)
  case "$n" in ''|*[!0-9]*) n=0 ;; esac
  if [ "$n" -lt 1 ]; then
    err "✗ 源 pcap 为 0 帧或不可解析，拒绝归档: $PCAP"
    echo "CAPTURE_PCAP: FAIL packets=0"
    exit "$EX_FAIL"
  fi
  local dest_dir base
  dest_dir=$(dirname "$DEST")
  base=$(basename "$DEST")
  case "$base" in *.pcap) ;; *) err "✗ 目标文件应以 .pcap 结尾: $DEST"; exit "$EX_USAGE" ;; esac
  mkdir -p "$dest_dir" || { err "✗ 无法创建目录: $dest_dir"; exit "$EX_ENV"; }
  if [ -e "$DEST" ] && [ "$FORCE" -ne 1 ]; then
    err "✗ 目标已存在: ${DEST}（确认覆盖用 --force）"
    exit "$EX_FAIL"
  fi
  local tmp="$dest_dir/.$base.$$.tmp"
  cp "$PCAP" "$tmp" && mv -f "$tmp" "$DEST" || { rm -f "$tmp"; err "✗ 复制失败: $DEST"; exit "$EX_FAIL"; }
  local src_sha dst_sha dn
  src_sha=$(sha256_of "$PCAP")
  dst_sha=$(sha256_of "$DEST")
  if [ "$src_sha" != "$dst_sha" ]; then
    err "✗ 归档后 sha256 不一致（src=$src_sha dst=${dst_sha}）"
    exit "$EX_FAIL"
  fi
  dn=$(pcap_packets "$DEST" 2>/dev/null || true)
  case "$dn" in ''|*[!0-9]*) dn=0 ;; esac
  if [ "$dn" -lt 1 ]; then
    err "✗ 归档后 pcap 不可解析或 0 帧: $DEST"
    exit "$EX_FAIL"
  fi

  python3 - "$DEST" "$dst_sha" "$dn" "$META" <<'PY'
import json, os, sys
dest, sha, packets, meta = sys.argv[1:5]
d = os.path.dirname(os.path.abspath(dest))
base = os.path.basename(dest)
sums = os.path.join(d, "SHA256SUMS")
lines = []
if os.path.isfile(sums):
    for ln in open(sums, encoding="utf-8").read().splitlines():
        parts = ln.split(None, 1)
        if len(parts) == 2 and parts[1].strip() == base:
            continue
        if ln.strip():
            lines.append(ln)
lines.append(f"{sha}  {base}")
lines.sort(key=lambda l: (l.split(None, 1)[1] if len(l.split(None, 1)) == 2 else l))
with open(sums, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")

m = {}
if os.path.isfile(meta):
    try:
        m = json.load(open(meta, encoding="utf-8"))
    except Exception:
        m = {}
mapf = os.path.join(d, "MAP.tsv")
header = "file\tsha256\tpackets\tiface\tfilter\tstarted_at\tstopped_at\ttag\tnonce\n"
rows = []
if os.path.isfile(mapf):
    raw = open(mapf, encoding="utf-8").read().splitlines()
    if raw and raw[0].startswith("file\t"):
        rows = [r for r in raw[1:] if r.strip() and r.split("\t", 1)[0] != base]
row = "\t".join([
    base, sha, str(packets),
    str(m.get("iface", "")), str(m.get("filter", "")),
    str(m.get("started_at", "")), str(m.get("stopped_at", "")),
    str(m.get("tag", "")), str(m.get("nonce", "")),
])
rows.append(row)
with open(mapf, "w", encoding="utf-8") as f:
    f.write(header + "\n".join(rows) + "\n")
PY

  if ! ( cd "$dest_dir" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ); then
    err "✗ 更新后的 SHA256SUMS 校验失败: $dest_dir/SHA256SUMS"
    exit "$EX_FAIL"
  fi
  echo "CAPTURE_PCAP: OK archived=$DEST packets=$dn sha256=$dst_sha"
}

do_discard() {
  local pid
  pid=$(current_pid || true)
  if [ -n "$pid" ] && [ "$FORCE" -ne 1 ]; then
    err "✗ 仍在抓包（pid ${pid}），先 stop <tag>（或 --force 强杀并丢弃）"
    exit "$EX_FAIL"
  fi
  if [ -n "$pid" ]; then kill -KILL "$pid" 2>/dev/null || true; fi
  if [ ! -d "$STATE" ]; then
    echo "CAPTURE_PCAP: DISCARDED no-state tag=$TAG"
    exit "$EX_OK"
  fi
  local base_real state_real
  base_real=$(realpath_m "$BASE")
  state_real=$(realpath_m "$STATE")
  case "$state_real" in
    "$base_real"/*) rm -rf -- "$STATE" ;;
    *) err "✗ 拒绝删除状态目录之外: $STATE"; exit "$EX_FAIL" ;;
  esac
  echo "CAPTURE_PCAP: DISCARDED tag=$TAG"
}

case "$ACTION" in
  start)   do_start ;;
  stop)    do_stop ;;
  status)  do_status ;;
  gettoken) do_gettoken ;;
  archive) do_archive ;;
  discard) do_discard ;;
  *) err "未知动作: ${ACTION}（start|stop|status|gettoken|archive|discard）"; exit "$EX_USAGE" ;;
esac

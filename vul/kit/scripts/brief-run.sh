#!/bin/bash
# usage: brief-run.sh [--max-lines N] [--] <command> [args...]
#
# Agent 信号层执行器：原样运行命令（参数、stdin、退出码不变），把完整 stdout+stderr
# 落到交付目录之外的私有日志（目录 0700 / 文件 0600），stdout 只打印紧凑信号：
#   VUL_BRIEF: rc=<rc> bytes=<n> sha256=<hex> detail=<log>
#   [警告/错误摘录，最多 --max-lines 行，默认 40；截断显式标注]
#   <原命令末行哨兵（若有，保持为最后一行）>
# 退出码以原命令为准；命令非 0 时摘录错误行与兜底尾部，不吞错误。
# 日志目录：$VUL_BRIEF_LOG_DIR > ${XDG_CACHE_HOME:-$HOME/.cache}/vul/logs；
# 不得把日志目录指向交付目录内。日志创建失败时 fail-open 原样透传命令输出。
# 不要用本包装器处理需要机器解析的 --json 输出；需要完整证据时读 detail 路径。
# 详细协议见 references/agent-protocol.md。
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

MAX_LINES=40
while [ "$#" -gt 0 ]; do
  case "$1" in
    --help|-h) usage; exit 0 ;;
    --max-lines)
      [ "$#" -ge 2 ] || { printf '%s\n' "✗ --max-lines 需要一个正整数" >&2; exit 2; }
      MAX_LINES="$2"; shift 2 ;;
    --max-lines=*)
      MAX_LINES="${1#*=}"; shift ;;
    --)
      shift; break ;;
    -*)
      printf '%s\n' "✗ 未知选项: $1（用 -- 分隔命令）" >&2
      usage >&2
      exit 2 ;;
    *)
      break ;;
  esac
done

case "$MAX_LINES" in
  ''|*[!0-9]*)
    printf '%s\n' "✗ --max-lines 必须是正整数: $MAX_LINES" >&2
    exit 2 ;;
esac
if [ "$MAX_LINES" -lt 1 ]; then
  printf '%s\n' "✗ --max-lines 必须是正整数: $MAX_LINES" >&2
  exit 2
fi

if [ "$#" -lt 1 ]; then
  usage >&2
  exit 2
fi

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v python3 >/dev/null 2>&1; then
    python3 - "$1" <<'PY'
import hashlib, sys
h = hashlib.sha256()
with open(sys.argv[1], "rb") as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        h.update(chunk)
print(h.hexdigest())
PY
  else
    printf '%s\n' "unavailable"
  fi
}

# 日志目录：默认用户缓存目录，永远不在交付目录（项目目录）内。
CACHE_BASE="${XDG_CACHE_HOME:-}"
if [ -z "$CACHE_BASE" ]; then
  if [ -n "${HOME:-}" ]; then
    CACHE_BASE="$HOME/.cache"
  else
    CACHE_BASE="${TMPDIR:-/tmp}"
  fi
fi
LOGDIR="${VUL_BRIEF_LOG_DIR:-$CACHE_BASE/vul/logs}"

if ! (umask 077; mkdir -p "$LOGDIR" 2>/dev/null); then
  printf '%s\n' "⚠ brief-run: 无法创建日志目录 ${LOGDIR}；按原样运行命令（无摘要）" >&2
  exec "$@"
fi
chmod 700 "$LOGDIR" 2>/dev/null || true
LOG=$(umask 077; mktemp "$LOGDIR/brief-$(date +%Y%m%d-%H%M%S)-XXXXXX.log" 2>/dev/null) || LOG=""
if [ -z "$LOG" ]; then
  printf '%s\n' "⚠ brief-run: 无法创建日志文件（${LOGDIR}）；按原样运行命令（无摘要）" >&2
  exec "$@"
fi
chmod 600 "$LOG" 2>/dev/null || true

# 原样运行：stdin 继承，stdout/stderr 合流入日志；退出码最后原样返回。
"$@" >"$LOG" 2>&1
RC=$?

BYTES=$(wc -c < "$LOG" 2>/dev/null | tr -d '[:space:]')
[ -n "$BYTES" ] || BYTES=0
HASH=$(hash_file "$LOG" 2>/dev/null || printf '%s' "unavailable")
[ -n "$HASH" ] || HASH="unavailable"

# 末行哨兵：非空末行且匹配大写标记前缀，长度受限以免超大行灌入摘要。
SENTINEL=$(awk 'NF { line=$0 } END { if (line != "") print line }' "$LOG" 2>/dev/null || true)
if [ -n "$SENTINEL" ]; then
  if [ "${#SENTINEL}" -gt 512 ] || ! printf '%s\n' "$SENTINEL" | grep -Eq '^[A-Z][A-Z0-9_]*: '; then
    SENTINEL=""
  fi
fi

printf 'VUL_BRIEF: rc=%s bytes=%s sha256=%s detail=%s\n' "$RC" "$BYTES" "$HASH" "$LOG"

TMP_SUMMARY=$(umask 077; mktemp "${LOGDIR}/summary-XXXXXX" 2>/dev/null) || TMP_SUMMARY=""
if [ -z "$TMP_SUMMARY" ]; then
  TMP_SUMMARY=$(umask 077; mktemp "${LOG}.summary.XXXXXX" 2>/dev/null) || TMP_SUMMARY=""
fi
cleanup_summary() { [ -n "${TMP_SUMMARY:-}" ] && rm -f "$TMP_SUMMARY" "${TMP_SUMMARY}.tail" 2>/dev/null || true; }
trap cleanup_summary EXIT
if [ -z "$TMP_SUMMARY" ]; then
  printf '⚠ VUL_BRIEF: 无法创建摘要临时文件；错误/警告与完整输出见 detail=%s\n' "$LOG"
fi

cap_lines() {
  awk '{
    if (length($0) > 500) print substr($0, 1, 500) "... (行过长已截断；完整见 detail)"
    else print
  }'
}

print_capped() {
  local file="$1" total="$2" shown="$3" more="$4"
  if [ "$total" -le 0 ]; then return 0; fi
  if [ "$shown" -gt 0 ]; then
    sed -n "1,${shown}p" "$file" | cap_lines
  fi
  if [ "$more" -gt 0 ]; then
    printf '... (省略 %s 行；完整详见 detail=%s)\n' "$more" "$LOG"
  fi
}

if [ "$RC" -eq 0 ]; then
  # 成功路径只保留警告，避免把进度/表格/大段输出灌进上下文。
  WARN_FILE="${TMP_SUMMARY:-$LOG}"
  if [ -n "$TMP_SUMMARY" ]; then
    awk -v sent="$SENTINEL" '
      sent != "" && $0 == sent { next }
      index($0, "⚠") || tolower($0) ~ /(^|[^a-z0-9_])warn(ing)?([^a-z0-9_]|$)/ { print }
    ' "$LOG" > "$WARN_FILE" 2>/dev/null || true
    TOTAL_WARN=$(wc -l < "$WARN_FILE" 2>/dev/null | tr -d '[:space:]')
    [ -n "$TOTAL_WARN" ] || TOTAL_WARN=0
    if [ "$TOTAL_WARN" -gt 0 ]; then
      SHOWN="$MAX_LINES"; [ "$SHOWN" -gt "$TOTAL_WARN" ] && SHOWN="$TOTAL_WARN"
      print_capped "$WARN_FILE" "$TOTAL_WARN" "$SHOWN" "$((TOTAL_WARN - SHOWN))"
    fi
  fi
else
  # 失败路径：优先摘录错误/警告行；没有匹配时兜底保留尾部原始行。
  ERR_FILE="${TMP_SUMMARY:-$LOG}"
  if [ -n "$TMP_SUMMARY" ]; then
    awk -v sent="$SENTINEL" '
      sent != "" && $0 == sent { next }
      index($0, "✗") || index($0, "⚠") ||
      tolower($0) ~ /(^|[^a-z0-9_])(error|fatal|failed|failure|panic|traceback|exception|denied|refused|unbound variable|cannot|can.t|no such file|not found|missing)([^a-z0-9_]|$)/ ||
      $0 ~ /失败|错误|不存在|缺少|拒绝|非法/ { print }
    ' "$LOG" > "$ERR_FILE" 2>/dev/null || true
    TOTAL_ERR=$(wc -l < "$ERR_FILE" 2>/dev/null | tr -d '[:space:]')
    [ -n "$TOTAL_ERR" ] || TOTAL_ERR=0
    if [ "$TOTAL_ERR" -gt 0 ]; then
      SHOWN="$MAX_LINES"; [ "$SHOWN" -gt "$TOTAL_ERR" ] && SHOWN="$TOTAL_ERR"
      print_capped "$ERR_FILE" "$TOTAL_ERR" "$SHOWN" "$((TOTAL_ERR - SHOWN))"
    else
      # 无关键词可提炼：取末尾最多 MAX_LINES 条非空非哨兵行，仍保留 detail 指针。
      TAIL_FILE="${TMP_SUMMARY}.tail"
      awk -v sent="$SENTINEL" 'NF && (sent == "" || $0 != sent) { print }' "$LOG" 2>/dev/null \
        | tail -n "$MAX_LINES" > "$TAIL_FILE" 2>/dev/null || true
      TAIL_TOTAL=$(awk -v sent="$SENTINEL" 'NF && (sent == "" || $0 != sent) { n++ } END { print n+0 }' "$LOG" 2>/dev/null || echo 0)
      [ -n "$TAIL_TOTAL" ] || TAIL_TOTAL=0
      TAIL_SHOWN=$(wc -l < "$TAIL_FILE" 2>/dev/null | tr -d '[:space:]')
      [ -n "$TAIL_SHOWN" ] || TAIL_SHOWN=0
      if [ "$TAIL_SHOWN" -gt 0 ]; then
        cap_lines < "$TAIL_FILE"
        if [ "$TAIL_TOTAL" -gt "$TAIL_SHOWN" ]; then
          printf '... (省略前 %s 行；完整详见 detail=%s)\n' "$((TAIL_TOTAL - TAIL_SHOWN))" "$LOG"
        fi
      fi
      rm -f "$TAIL_FILE" 2>/dev/null || true
    fi
  fi
fi

# 退出码与哨兵矛盾时显式提示，退出码仍是权威。
if [ "$RC" -ne 0 ]; then
  case "$SENTINEL" in
    *": PASS"*|*": OK"*|*": PASS"|*": OK")
      printf '⚠ VUL_BRIEF: rc=%s 与末行哨兵不一致，以退出码为准（详情见 detail）\n' "$RC" ;;
  esac
else
  case "$SENTINEL" in
    *": FAIL"*|*": ERROR"*|*": UNVERIFIED"*)
      printf '⚠ VUL_BRIEF: rc=0 与末行哨兵不一致，以退出码为准（详情见 detail）\n' ;;
  esac
fi

if [ -n "$SENTINEL" ]; then
  printf '%s\n' "$SENTINEL"
fi

exit "$RC"

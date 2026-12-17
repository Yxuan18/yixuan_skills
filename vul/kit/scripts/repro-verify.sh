#!/bin/bash
# usage: repro-verify.sh <poc.py> [--target URL] [--cve ID] [--pcap FILE] [--report FILE]
#                        [--project DIR] [--capture-port PORT | --capture-filter "BPF"]
#                        [--iface NAME] [--max-secs N] [--nonce VALUE] [--force]
#                        [--update-manifest] [--json] [--timeout 60] [--help]
#
# 跑 PoC、严格解析其最后一行 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`、校验退出码，
# 并在 PASS 时校验 PCAP 证据（存在、非空、SHA256SUMS 一致、包含本次运行的 nonce、与 MANIFEST 可关联）。
#
# 证据绑定（nonce）：每次运行生成 nonce，通过环境变量 REPRO_NONCE 传给 PoC；PoC 必须把它
# 放进实际请求（HTTP 模板自动加 X-Repro-Nonce 头；其他协议放进 payload）。PASS 要求 PCAP
# 原始字节里能找到该 nonce，否则判 FAIL —— 这样抓包必须来自本次 PoC 运行。
#
# 抓包一体化（推荐）：给 --capture-port <宿主端口> 或 --capture-filter "<BPF>"，验证器会在
# 跑 PoC 前后自动 start/stop/archive（调用 capture-pcap.sh），把 PCAP 写到 evidence/<CVE>.pcap
# （或用 --pcap 指定目标；已存在需 --force 覆盖）。也可以先用 capture-pcap.sh 手工抓包，
# 把 start 打印的 nonce 用 --nonce 传入本脚本。
#
# 判定规则（严格，不做子串匹配）：
#   - 输出最后一行必须是 `REPRO_VERDICT: <PASS|FAIL|UNVERIFIED> [证据]`
#   - PASS 必须带非空证据说明、退出码 0、并有可验证且包含本次 nonce 的 PCAP
#   - 退出码非 0 却自称 PASS → FAIL；超时 → FAIL；没有协议行 → UNVERIFIED
#
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境缺依赖；4 UNVERIFIED
# 人类可读模式末行哨兵：REPRO_VERIFY: PASS|FAIL|UNVERIFIED
# --json 模式只输出一个 JSON 对象（verdict 等字段），不追加哨兵行。
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

POC=""
TARGET=""
CVE=""
PCAP_ARG=""
REPORT_ARG=""
PROJECT="."
UPDATE_MANIFEST=0
JSON=0
TIMEOUT=60
CAPTURE_PORT=""
CAPTURE_FILTER=""
CAPTURE_IFACE="any"
CAPTURE_MAX_SECS=""
NONCE_ARG=""
FORCE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --target)  TARGET="${2:-}"; shift 2 ;;
    --cve)     CVE="${2:-}"; shift 2 ;;
    --pcap)    PCAP_ARG="${2:-}"; shift 2 ;;
    --report)  REPORT_ARG="${2:-}"; shift 2 ;;
    --project) PROJECT="${2:-}"; shift 2 ;;
    --capture-port)   CAPTURE_PORT="${2:-}"; shift 2 ;;
    --capture-filter) CAPTURE_FILTER="${2:-}"; shift 2 ;;
    --iface)          CAPTURE_IFACE="${2:-}"; shift 2 ;;
    --max-secs)       CAPTURE_MAX_SECS="${2:-}"; shift 2 ;;
    --nonce)          NONCE_ARG="${2:-}"; shift 2 ;;
    --force)          FORCE=1; shift ;;
    --update-manifest) UPDATE_MANIFEST=1; shift ;;
    --json)    JSON=1; shift ;;
    --timeout) TIMEOUT="${2:-}"; shift 2 ;;
    --help|-h) usage_from_header "$0"; exit "$EX_OK" ;;
    -*) err "未知参数: $1"; exit "$EX_USAGE" ;;
    *)
      if [ -z "$POC" ]; then POC="$1"; shift; else err "多余参数: $1"; exit "$EX_USAGE"; fi ;;
  esac
done

[ -n "$POC" ] || { usage_from_header "$0" >&2; exit "$EX_USAGE"; }
case "$TIMEOUT" in ''|*[!0-9]*) err "--timeout 必须是整数秒"; exit "$EX_USAGE" ;; esac
[ "$TIMEOUT" -ge 1 ] || { err "--timeout 必须 >= 1"; exit "$EX_USAGE"; }
[ -d "$PROJECT" ] || { err "✗ 项目目录不存在: $PROJECT"; exit "$EX_USAGE"; }
PROJECT_ABS=$(cd "$PROJECT" && pwd)

if [ -n "$CAPTURE_PORT" ] && [ -n "$CAPTURE_FILTER" ]; then
  err "--capture-port 与 --capture-filter 只能给一个"
  exit "$EX_USAGE"
fi
if [ -n "$CAPTURE_PORT" ]; then
  case "$CAPTURE_PORT" in ''|*[!0-9]*) err "--capture-port 必须是数字"; exit "$EX_USAGE" ;; esac
fi
if [ -z "$CAPTURE_MAX_SECS" ]; then
  CAPTURE_MAX_SECS=$(vul_config_get capture.default_max_secs 2>/dev/null || echo 300)
fi
case "$CAPTURE_MAX_SECS" in ''|*[!0-9]*|0) err "--max-secs 必须是正整数: $CAPTURE_MAX_SECS"; exit "$EX_USAGE" ;; esac
if [ -n "$NONCE_ARG" ]; then
  case "$NONCE_ARG" in
    *[!A-Za-z0-9._-]*) err "--nonce 只允许 [A-Za-z0-9._-]"; exit "$EX_USAGE" ;;
  esac
fi
CAPTURE_MODE=0
if [ -n "$CAPTURE_PORT" ] || [ -n "$CAPTURE_FILTER" ]; then
  CAPTURE_MODE=1
  if [ -z "$CVE" ] && [ -z "$PCAP_ARG" ]; then
    err "抓包模式需要 --cve <ID>（默认归档到 evidence/<ID>.pcap）或 --pcap <目标.pcap>"
    exit "$EX_USAGE"
  fi
fi

if [ -f "$POC" ]; then
  POC_ABS="$(cd "$(dirname "$POC")" && pwd)/$(basename "$POC")"
elif [ -f "$PROJECT_ABS/$POC" ]; then
  POC_ABS="$PROJECT_ABS/$POC"
else
  err "✗ 找不到 PoC: $POC"
  exit "$EX_USAGE"
fi

require_cmd python3 || exit "$EX_ENV"
require_cmd sha256sum || exit "$EX_ENV"

resolve_opt() {
  local v="$1"
  [ -n "$v" ] || return 0
  if [ -f "$v" ]; then
    printf '%s\n' "$(cd "$(dirname "$v")" && pwd)/$(basename "$v")"
  elif [ -f "$PROJECT_ABS/$v" ]; then
    printf '%s\n' "$PROJECT_ABS/$v"
  else
    case "$v" in
      /*) printf '%s\n' "$v" ;;
      *)  printf '%s\n' "$PROJECT_ABS/$v" ;;
    esac
  fi
}

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/vuln-repro"
mkdir -p "$CACHE" 2>/dev/null || true
RUN_LOG=$(mktemp "$CACHE/repro-verify.XXXXXX")
CAP_LOG=$(mktemp "$CACHE/repro-verify-capture.XXXXXX")
trap 'rm -f "$RUN_LOG" "$CAP_LOG"' EXIT

# ── nonce：绑本次运行到 PCAP ─────────────────────────────────────────────
NONCE="${NONCE_ARG:-${_VUL_TEST_NONCE:-}}"
if [ -z "$NONCE" ]; then
  NONCE=$(python3 "$SELF_DIR/vul_common.py" nonce)
fi
case "$NONCE" in
  *[!A-Za-z0-9._-]*|'') err "✗ 生成的 nonce 非法: $NONCE"; exit "$EX_ENV" ;;
esac

# ── 抓包启动（如启用）────────────────────────────────────────────────────
CAPTURE_TAG=""
CAPTURE_ACTIVE=0
CAPTURE_ERR=""
if [ "$CAPTURE_MODE" -eq 1 ]; then
  safe_cve=$(printf '%s' "${CVE:-poc}" | tr -c 'A-Za-z0-9._-' '_')
  CAPTURE_TAG="rv-${safe_cve}-$(date +%s)-$$"
  cap_args=()
  if [ -n "$CAPTURE_PORT" ]; then
    cap_args=(--port "$CAPTURE_PORT")
  else
    cap_args=(--filter "$CAPTURE_FILTER")
  fi
  if bash "$SELF_DIR/capture-pcap.sh" start "$CAPTURE_TAG" "${cap_args[@]}" \
       --iface "$CAPTURE_IFACE" --max-secs "$CAPTURE_MAX_SECS" >"$CAP_LOG" 2>&1; then
    CAPTURE_ACTIVE=1
  else
    CAPTURE_ERR="抓包启动失败（见 capture 日志；先跑 preflight）"
  fi
fi

# ── 运行 PoC ─────────────────────────────────────────────────────────────
START=$(date +%s)
RC=127
if [ -z "$CAPTURE_ERR" ]; then
  if [ -n "$TARGET" ]; then
    REPRO_NONCE="$NONCE" timeout -k 5 "$TIMEOUT" python3 "$POC_ABS" --target "$TARGET" >"$RUN_LOG" 2>&1
  else
    REPRO_NONCE="$NONCE" timeout -k 5 "$TIMEOUT" python3 "$POC_ABS" >"$RUN_LOG" 2>&1
  fi
  RC=$?
fi
ELAPSED=$(( $(date +%s) - START ))

# ── 停止/归档抓包（如启用）───────────────────────────────────────────────
PCAP_PATH=""
if [ "$CAPTURE_ACTIVE" -eq 1 ]; then
  if bash "$SELF_DIR/capture-pcap.sh" stop "$CAPTURE_TAG" >>"$CAP_LOG" 2>&1; then
    DEST=""
    if [ -n "$PCAP_ARG" ]; then
      DEST=$(resolve_opt "$PCAP_ARG")
    else
      DEST="$PROJECT_ABS/evidence/$CVE.pcap"
    fi
    arch_args=("$DEST")
    [ "$FORCE" -eq 1 ] && arch_args+=(--force)
    if bash "$SELF_DIR/capture-pcap.sh" archive "$CAPTURE_TAG" "${arch_args[@]}" >>"$CAP_LOG" 2>&1; then
      PCAP_PATH="$DEST"
      bash "$SELF_DIR/capture-pcap.sh" discard "$CAPTURE_TAG" >>"$CAP_LOG" 2>&1 || true
    else
      CAPTURE_ERR="抓包归档失败: ${DEST}（见 capture 日志；已存在时加 --force）"
    fi
  else
    CAPTURE_ERR="抓包停止/校验失败（0 帧或不可解析；见 capture 日志）"
  fi
fi

# ── 严格解析 PoC 协议行（最后一条非空行）───────────────────────────────
LAST_LINE=$(awk 'NF{last=$0} END{print last}' "$RUN_LOG")
VERDICT="UNVERIFIED"
DETAIL="PoC 未输出合法的 REPRO_VERDICT 行"
if [[ "$LAST_LINE" =~ ^REPRO_VERDICT:[[:space:]]+(PASS|FAIL|UNVERIFIED)([[:space:]]+(.*))?$ ]]; then
  VERDICT="${BASH_REMATCH[1]}"
  DETAIL="${BASH_REMATCH[3]:-}"
  DETAIL="${DETAIL%"${DETAIL##*[![:space:]]}"}"
  DETAIL="${DETAIL#"${DETAIL%%[![:space:]]*}"}"
else
  DETAIL="最后一行不是 REPRO_VERDICT: PASS|FAIL|UNVERIFIED 协议行（实际：$(printf '%s' "$LAST_LINE" | cut -c1-120)）"
fi

if [ -n "$CAPTURE_ERR" ]; then
  if [ "$CAPTURE_ACTIVE" -eq 0 ]; then
    VERDICT="UNVERIFIED"
    DETAIL="$CAPTURE_ERR"
  elif [ "$VERDICT" = "PASS" ]; then
    VERDICT="FAIL"
    DETAIL="$CAPTURE_ERR"
  fi
fi
if [ "$VERDICT" = "PASS" ] && [ -z "$DETAIL" ]; then
  VERDICT="FAIL"
  DETAIL="PASS 缺少证据说明（必须写 REPRO_VERDICT: PASS <一句话证据>）"
fi
if [ "$RC" -eq 124 ] || [ "$RC" -eq 137 ] || [ "$RC" -eq 143 ]; then
  VERDICT="FAIL"
  DETAIL="PoC 超时（${TIMEOUT}s）或被 timeout 终止（exit ${RC}）"
elif [ "$RC" -ne 0 ] && [ "$VERDICT" = "PASS" ]; then
  VERDICT="FAIL"
  DETAIL="PoC 自称 PASS 但退出码 ${RC}，不可信"
fi

# ── PCAP 路径与校验 ──────────────────────────────────────────────────────
if [ -z "$PCAP_PATH" ] && [ "$CAPTURE_MODE" -eq 0 ]; then
  if [ -n "$PCAP_ARG" ]; then
    PCAP_PATH=$(resolve_opt "$PCAP_ARG")
  elif [ -n "$CVE" ] && [ -f "$PROJECT_ABS/evidence/$CVE.pcap" ]; then
    PCAP_PATH="$PROJECT_ABS/evidence/$CVE.pcap"
  fi
fi

PCAP_SHA=""
PCAP_PACKETS=""
pcap_errs=()
if [ -n "$CAPTURE_ERR" ]; then
  pcap_errs+=("$CAPTURE_ERR")
fi
if [ -n "$PCAP_PATH" ]; then
  if [ ! -f "$PCAP_PATH" ]; then
    pcap_errs+=("PCAP 不存在: $PCAP_PATH")
  else
    n=$(pcap_packets "$PCAP_PATH" 2>/dev/null || true)
    case "$n" in ''|*[!0-9]*) n="" ;; esac
    if [ -z "$n" ] || [ "$n" -lt 1 ]; then
      pcap_errs+=("PCAP 0 帧或不可解析: $PCAP_PATH")
    else
      PCAP_PACKETS="$n"
      PCAP_SHA=$(sha256_of "$PCAP_PATH")
      pdir=$(dirname "$PCAP_PATH")
      pbase=$(basename "$PCAP_PATH")
      if [ ! -f "$pdir/SHA256SUMS" ]; then
        pcap_errs+=("PCAP 所在目录缺 SHA256SUMS: $pdir")
      elif ! ( cd "$pdir" && sha256sum -c SHA256SUMS >/dev/null 2>&1 ); then
        pcap_errs+=("SHA256SUMS 校验失败: $pdir/SHA256SUMS")
      elif ! python3 "$SELF_DIR/vul_common.py" sums-get "$pdir/SHA256SUMS" "$pbase" >/dev/null 2>&1; then
        pcap_errs+=("SHA256SUMS 未登记 $pbase")
      fi
      if [ "$VERDICT" = "PASS" ] && ! python3 "$SELF_DIR/vul_common.py" pcap-contains "$PCAP_PATH" "$NONCE" >/dev/null 2>&1; then
        pcap_errs+=("PCAP 不包含本次 nonce=${NONCE}（PoC 必须把 REPRO_NONCE 带进请求，抓包须覆盖本次运行）")
      fi
    fi
  fi
fi

if [ "${#pcap_errs[@]}" -gt 0 ]; then
  if [ "$VERDICT" = "PASS" ]; then
    VERDICT="FAIL"
    DETAIL="${pcap_errs[0]}"
  else
    for e in "${pcap_errs[@]}"; do warn "PCAP/抓包问题: $e"; done
  fi
fi
if [ "$VERDICT" = "PASS" ] && [ -z "$PCAP_SHA" ]; then
  VERDICT="FAIL"
  DETAIL="PASS 必须有可验证的 PCAP 证据（--capture-port/--capture-filter 或 --pcap 或 evidence/<CVE>.pcap）"
fi

# ── 报告存在性（仅警告；结构门禁会强制）────────────────────────────────
REPORT_PATH=""
if [ -n "$REPORT_ARG" ]; then
  REPORT_PATH=$(resolve_opt "$REPORT_ARG")
elif [ -n "$CVE" ] && [ -f "$PROJECT_ABS/REPORT-$CVE.md" ]; then
  REPORT_PATH="$PROJECT_ABS/REPORT-$CVE.md"
fi
if [ "$VERDICT" = "PASS" ] && { [ -z "$REPORT_PATH" ] || [ ! -f "$REPORT_PATH" ]; }; then
  warn "PASS 但还没有报告文件（交付前需补 REPORT-${CVE:-<CVE>}.md）"
fi

# ── MANIFEST 更新 ───────────────────────────────────────────────────────
if [ "$UPDATE_MANIFEST" -eq 1 ]; then
  if [ -z "$CVE" ]; then
    err "✗ --update-manifest 需要 --cve <ID>"
    exit "$EX_USAGE"
  fi
  if [ ! -f "$PROJECT_ABS/MANIFEST.json" ]; then
    err "✗ 找不到 $PROJECT_ABS/MANIFEST.json（用 scripts/status.sh --init 生成骨架）"
    exit "$EX_USAGE"
  fi
  if ! python3 - "$PROJECT_ABS" "$CVE" "$VERDICT" "$DETAIL" "$POC_ABS" "$PCAP_PATH" "$PCAP_SHA" "$PCAP_PACKETS" "$REPORT_PATH" "$NONCE" <<'PY'
import json, os, sys, time
root, cve, verdict, detail, poc, pcap, psha, ppackets, report, nonce = sys.argv[1:11]
mp = os.path.join(root, "MANIFEST.json")
try:
    m = json.load(open(mp, encoding="utf-8"))
except Exception as e:
    print(f"✗ MANIFEST.json 解析失败: {e}", file=sys.stderr)
    sys.exit(1)
if not isinstance(m, dict) or m.get("schema") != 1:
    print("✗ MANIFEST.json 不是 schema=1 的对象", file=sys.stderr)
    sys.exit(1)

def relp(x):
    if not x:
        return None
    return os.path.relpath(os.path.abspath(x), root).replace(os.sep, "/")

entry = None
for c in m.setdefault("cves", []):
    if isinstance(c, dict) and str(c.get("id", "")).upper() == cve.upper():
        entry = c
        break
if entry is None:
    entry = {"id": cve}
    m["cves"].append(entry)
entry["verdict"] = verdict
entry["evidence"] = detail
if verdict == "PASS":
    entry["verified_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    entry["nonce"] = nonce
else:
    entry.pop("verified_at", None)
    entry.pop("nonce", None)
entry["poc"] = relp(poc)
if report and os.path.isfile(report):
    entry["report"] = relp(report)
if pcap and os.path.isfile(pcap):
    entry["pcap"] = relp(pcap)
    entry["pcap_sha256"] = psha
    if ppackets.isdigit():
        entry["pcap_packets"] = int(ppackets)
    else:
        entry.pop("pcap_packets", None)
else:
    for k in ("pcap", "pcap_sha256", "pcap_packets"):
        entry.pop(k, None)
tmp = mp + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(m, f, ensure_ascii=False, indent=2)
    f.write("\n")
os.replace(tmp, mp)
print(f"manifest updated: {cve} -> {verdict}", file=sys.stderr)
PY
  then
    err "✗ 更新 MANIFEST.json 失败"
    exit "$EX_FAIL"
  fi
fi

# ── 输出 ────────────────────────────────────────────────────────────────
if [ "$JSON" -eq 1 ]; then
  python3 - "$VERDICT" "$DETAIL" "$RC" "$ELAPSED" "$POC" "$PCAP_PATH" "$PCAP_SHA" "$PCAP_PACKETS" "$NONCE" <<'PY'
import json, sys
v, d, rc, el, poc, pcap, psha, pp, nonce = sys.argv[1:10]
print(json.dumps({
    "poc": poc,
    "verdict": v,
    "detail": d,
    "exit_code": int(rc),
    "elapsed_sec": int(el),
    "pcap": pcap or None,
    "pcap_sha256": psha or None,
    "pcap_packets": int(pp) if pp.isdigit() else None,
    "nonce": nonce or None,
}, ensure_ascii=False, indent=2))
PY
else
  echo "==================== 复现结论 ===================="
  echo "  PoC      : $POC"
  echo "  结论     : $VERDICT"
  echo "  说明     : $DETAIL"
  echo "  退出码   : $RC"
  echo "  耗时     : ${ELAPSED}s"
  echo "  nonce    : $NONCE"
  if [ -n "$PCAP_PATH" ]; then
    echo "  PCAP     : $PCAP_PATH"
    echo "  PCAP 帧数: ${PCAP_PACKETS:-<未知>}"
    echo "  PCAP sha : ${PCAP_SHA:-<未知>}"
  fi
  echo "=================================================="
  echo "--- PoC 输出（全量，不要只贴摘要）---"
  cat "$RUN_LOG"
  if [ -n "$CAPTURE_ERR" ] && [ -s "$CAP_LOG" ]; then
    echo
    echo "--- capture 日志（失败时）---"
    cat "$CAP_LOG"
  fi
  echo
  echo "REPRO_VERIFY: $VERDICT"
fi

case "$VERDICT" in
  PASS) exit "$EX_OK" ;;
  FAIL) exit "$EX_FAIL" ;;
  *)    exit "$EX_UNVERIFIED" ;;
esac

#!/bin/bash
# usage: delivery-check.sh [project-root] [--help]
#
# 交付结构门禁（9 项）：命名按 ID + 目录不带 ID + 敏感字面量扫描
#   + MANIFEST.json 契约（含镜像 digest / nonce）+ 三件套与报告一致性
#   + SHA256SUMS/pcap/manifest 三方一致 + POC 协议静态检查 + 交付目录清洁。
#
# 敏感字面量来自配置（默认 = config 的 image_prefix，出厂 config.json 为 topsec）。
# 环境变量：DELIVERY_ALLOW_FORBIDDEN=1（旧名 DELIVERY_ALLOW_TOPSEC=1 仍兼容）——
#            仅当目标本身就是该命名空间产品且用户明确同意时，
#            把敏感字面量泄漏从失败降为警告（其余检查不变）。
#
# 退出码：0 = 结构门禁全部通过；1 = 有违规；2 = 用法/路径错误；3 = 环境问题。
# 末行哨兵：DELIVERY_CHECK: PASS|FAIL
# 注意：本脚本只做「结构」门禁；动态复现结论由 repro-verify.sh 负责，两者都过才算可交付。
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

ROOT="."
while [ $# -gt 0 ]; do
  case "$1" in
    --help|-h) usage_from_header "$0"; exit "$EX_OK" ;;
    -*) err "未知参数: $1"; exit "$EX_USAGE" ;;
    *) ROOT="$1"; shift ;;
  esac
done

[ -d "$ROOT" ] || { err "✗ 目录不存在: $ROOT"; exit "$EX_USAGE"; }
cd "$ROOT" || exit "$EX_USAGE"
ROOT_ABS=$(pwd)
ROOT_BASE=$(basename "$ROOT_ABS")

require_cmd python3 || exit "$EX_ENV"

PRUNE=( -name .git -o -name __pycache__ -o -name node_modules -o -name build-qemu -o -name .venv )
bad=0

# ── 1) 敏感字面量泄漏 ────────────────────────────────────────────────────
echo "== [1/9] 敏感字面量泄漏扫描（文本文件，不分大小写）=="
bad1=0
tmp_err=$(mktemp)
if ! FORBIDDEN_LIST=$(python3 "$SELF_DIR/vul_config.py" forbidden 2>"$tmp_err"); then
  err "✗ 读取配置失败（无法完成扫描，按失败处理）:"
  sed -n '1,5p' "$tmp_err" >&2
  bad1=1
  FORBIDDEN_LIST=""
fi
ALLOW_FORBIDDEN="${DELIVERY_ALLOW_FORBIDDEN:-${DELIVERY_ALLOW_TOPSEC:-0}}"
if [ "$bad1" -eq 0 ]; then
  if [ -z "$FORBIDDEN_LIST" ]; then
    err "✗ 配置里没有可扫描的 forbidden_literals（检查 config.json）"
    bad1=1
  else
    tmp_hits=$(mktemp)
    if ! python3 - "$ROOT_ABS" "$FORBIDDEN_LIST" >"$tmp_hits" 2>"$tmp_err" <<'PY'
import os, sys
root = sys.argv[1]
lits = [x for x in sys.argv[2].splitlines() if x]
if not lits:
    sys.exit(0)
EXCLUDE = {".git", "__pycache__", "node_modules", "build-qemu", ".venv"}
for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE)
    for fn in sorted(filenames):
        p = os.path.join(dirpath, fn)
        if not os.path.isfile(p) or os.path.islink(p):
            continue
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError as e:
            print(f"✗ 无法读取 {p}: {e}", file=sys.stderr)
            sys.exit(2)
        if b"\x00" in data[:8192]:
            continue
        text = data.decode("utf-8", "replace").casefold()
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        for lit in lits:
            if lit.casefold() in text:
                print(f"{rel}\t{lit}")
PY
    then
      err "✗ 扫描过程出错（无法完成检查，按失败处理）:"
      sed -n '1,5p' "$tmp_err" >&2
      bad1=1
    else
      any_hit=0
      while IFS=$'\t' read -r f lit; do
        [ -n "$f" ] || continue
        any_hit=1
        if [ "$ALLOW_FORBIDDEN" = "1" ]; then
          warn "含敏感字面量 ${lit}（DELIVERY_ALLOW_FORBIDDEN=1 放行，需用户明确同意）: $f"
        else
          err "✗ 含敏感字面量 ${lit}: $f"
        fi
      done < "$tmp_hits"
      if [ "$any_hit" -ne 0 ] && [ "$ALLOW_FORBIDDEN" != "1" ]; then
        err "  （目标本身就是该命名空间产品时，经用户明确同意可设 DELIVERY_ALLOW_FORBIDDEN=1）"
        bad1=1
      fi
    fi
    rm -f "$tmp_hits"
  fi
fi
rm -f "$tmp_err"
if [ "$bad1" -eq 0 ]; then echo "  ok"; else bad=1; fi

# ── 2) 目录名不带 ID；项目目录 <软件>_<版本> ────────────────────────────
echo "== [2/9] 目录名不带 ID；工作目录 <软件>_<版本>（_ 分隔）=="
badd=0
if printf '%s' "$ROOT_BASE" | grep -qiE "$ID_ERE"; then
  err "✗ 项目目录名含 ID: $ROOT_BASE — 应为 <软件>_<版本>（_ 分隔），如 dlink_dir816l_2.06b01"
  badd=1
elif ! printf '%s' "$ROOT_BASE" | grep -qE '^[A-Za-z0-9]+(_[A-Za-z0-9.+]+)+$'; then
  warn "项目目录名不符 <软件>_<版本>（_ 分隔）: ${ROOT_BASE}（仅提示）"
fi
while IFS= read -r d; do
  [ -n "$d" ] || continue
  err "✗ 目录名含 ID: ${d#./}"
  badd=1
done < <(find . \( "${PRUNE[@]}" \) -prune -o -type d -print 2>/dev/null \
         | sed 's|^\./||' | grep -iE "$ID_ERE" || true)
if [ "$badd" -eq 0 ]; then echo "  ok"; else bad=1; fi

# ── 3) POC / PCAP 以 ID 命名 ────────────────────────────────────────────
echo "== [3/9] POC / PCAP 以 ID 命名 =="
bad3=0
while IFS= read -r f; do
  [ -n "$f" ] || continue
  base=$(basename "$f")
  case "$base" in __init__.py|_*) continue ;; esac
  if ! printf '%s' "$base" | grep -qiE "$ID_ERE"; then
    err "✗ POC 文件名缺 ID: ${f#./}"
    bad3=1
  fi
done < <(find poc -type f -name '*.py' 2>/dev/null | sort)
while IFS= read -r f; do
  [ -n "$f" ] || continue
  base=$(basename "$f")
  case "$base" in CVE-batch-*) continue ;; esac
  if ! printf '%s' "$base" | grep -qiE "$ID_ERE"; then
    err "✗ PCAP 文件名缺 ID: ${f#./}"
    bad3=1
  fi
done < <(find . \( "${PRUNE[@]}" \) -prune -o -type f -name '*.pcap' -print 2>/dev/null)
if [ "$bad3" -eq 0 ]; then echo "  ok"; else bad=1; fi

# ── 4) 文档以 ID 命名（索引文件除外）────────────────────────────────────
echo "== [4/9] 文档以 ID 命名（README/INDEX/LICENSE/CHANGELOG 除外）=="
bad4=0
while IFS= read -r f; do
  [ -n "$f" ] || continue
  base=$(basename "$f")
  case "$base" in README.md|INDEX.md|LICENSE.md|CHANGELOG.md) continue ;; esac
  if ! printf '%s' "$base" | grep -qiE "$ID_ERE"; then
    err "✗ 文档文件名缺 ID: ${f#./}"
    bad4=1
  fi
done < <({ find . -maxdepth 1 -type f -name '*.md'; \
           for d in docs report reports analysis; do [ -d "$d" ] && find "$d" -type f -name '*.md'; done; } 2>/dev/null | sort -u)
if [ "$bad4" -eq 0 ]; then echo "  ok"; else bad=1; fi

# ── 5) MANIFEST.json schema ─────────────────────────────────────────────
echo "== [5/9] MANIFEST.json 契约（schema / 镜像 digest / 三态 / evidence / nonce）=="
if python3 - "$ROOT_ABS" "$SELF_DIR" <<'PY'
import json, os, re, sys
root, scripts_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, scripts_dir)
from vul_common import ID_RE_ANCHORED

PLACEHOLDERS = [
    "CVE-XXXX-XXXXX", "PASS | FAIL | UNVERIFIED", "<产品", "<版本",
    "<一句话", "<镜像 digest", "<产品/型号", "<二进制", "<一句话描述",
    "<64 位 hex", "待核实（骨架自动生成",
]
def has_placeholder(s):
    return any(p in s for p in PLACEHOLDERS)

mp = os.path.join(root, "MANIFEST.json")
if not os.path.isfile(mp):
    print("✗ 缺少 MANIFEST.json（交付契约）。用 scripts/status.sh --init 生成骨架并逐条核实。", file=sys.stderr)
    sys.exit(1)
try:
    m = json.load(open(mp, encoding="utf-8"))
except Exception as e:
    print(f"✗ MANIFEST.json 不是合法 JSON: {e}", file=sys.stderr)
    sys.exit(1)
if not isinstance(m, dict):
    print("✗ MANIFEST.json 顶层必须是对象", file=sys.stderr)
    sys.exit(1)
errs = []
if m.get("schema") != 1:
    errs.append(f"schema 必须为 1（实际 {m.get('schema')!r}）")
for key in ("software", "version"):
    v = m.get(key)
    if not isinstance(v, str) or not v.strip():
        errs.append(f"{key} 必须是非空字符串")
    elif has_placeholder(v):
        errs.append(f"{key} 仍是模板占位符: {v!r}")
img = m.get("image")
if not isinstance(img, dict):
    errs.append("image 必须是对象（含 tag/digest）")
else:
    digest = img.get("digest")
    if not isinstance(digest, str) or not re.match(r"^sha256:[0-9a-f]{64}$", digest):
        errs.append(f"image.digest 必须是 sha256:<64 位小写 hex>（实际 {digest!r}）")
cves = m.get("cves")
if not isinstance(cves, list) or not cves:
    errs.append("cves 必须是非空数组")
    cves = []
seen = set()
counts = {"PASS": 0, "FAIL": 0, "UNVERIFIED": 0}
for i, c in enumerate(cves):
    if not isinstance(c, dict):
        errs.append(f"cves[{i}] 不是对象")
        continue
    cid = str(c.get("id", ""))
    if not ID_RE_ANCHORED.match(cid):
        errs.append(f"非法 ID: {cid!r}（支持 CVE-YYYY-NNNN+ / GHSA-xxxx-xxxx-xxxx / VULN-<slug>）")
    key = cid.upper()
    if key in seen:
        errs.append(f"重复 ID: {cid}")
    seen.add(key)
    v = c.get("verdict")
    if v not in counts:
        errs.append(f"{cid}: verdict 必须为 PASS/FAIL/UNVERIFIED（实际 {v!r}）")
    else:
        counts[v] += 1
    title = c.get("title")
    if not isinstance(title, str) or not title.strip():
        errs.append(f"{cid}: title 必须是非空字符串")
    elif has_placeholder(title):
        errs.append(f"{cid}: title 仍是模板占位符: {title!r}")
    ev = c.get("evidence")
    if not isinstance(ev, str) or not ev.strip():
        errs.append(f"{cid}: evidence 必须是非空字符串（一句话证据）")
    elif has_placeholder(ev):
        errs.append(f"{cid}: evidence 仍是模板/骨架占位符: {ev!r}")
    if v == "PASS":
        va = c.get("verified_at")
        if not isinstance(va, str) or not re.match(r"^\d{4}-\d{2}-\d{2}([T ].*)?$", va):
            errs.append(f"{cid}: PASS 必须登记 verified_at（ISO 日期/时间；repro-verify --update-manifest 会写入）")
        nonce = c.get("nonce")
        if not isinstance(nonce, str) or not re.match(r"^[A-Za-z0-9._-]{8,128}$", nonce):
            errs.append(f"{cid}: PASS 必须登记 nonce（8-128 位 [A-Za-z0-9._-]，用于把 PCAP 绑定到本次运行）")
for e in errs:
    print("✗ " + e, file=sys.stderr)
if errs:
    sys.exit(1)
print(f"  ok — {len(cves)} 条: PASS={counts['PASS']} FAIL={counts['FAIL']} UNVERIFIED={counts['UNVERIFIED']}")
PY
then :; else bad=1; fi

# ── 6) 三件套与文件对应 ─────────────────────────────────────────────────
echo "== [6/9] 每条 CVE 的 POC/PCAP/报告与 MANIFEST 一致（PASS 必须三件套齐全）=="
if python3 - "$ROOT_ABS" "$SELF_DIR" <<'PY'
import json, os, re, sys
root, scripts_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, scripts_dir)
from vul_common import ID_RE

PLACEHOLDERS = [
    "CVE-XXXX-XXXXX", "PASS | FAIL | UNVERIFIED", "<产品", "<版本",
    "<一句话", "<镜像 digest", "<产品/型号", "<二进制", "<一句话描述",
    "<64 位 hex", "<待核实",
]
def has_placeholder(s):
    return any(p in s for p in PLACEHOLDERS)

mp = os.path.join(root, "MANIFEST.json")
if not os.path.isfile(mp):
    print("✗ 缺少 MANIFEST.json", file=sys.stderr)
    sys.exit(1)
try:
    m = json.load(open(mp, encoding="utf-8"))
except Exception as e:
    print(f"✗ MANIFEST.json 解析失败: {e}", file=sys.stderr)
    sys.exit(1)
errs = []
declared = set()

def rel(field, p, cid):
    if not isinstance(p, str) or not p or p.startswith("/") or ".." in p.split("/"):
        errs.append(f"{cid}: {field} 路径非法: {p!r}")
        return None
    if not re.search(re.escape(cid), os.path.basename(p), re.I):
        errs.append(f"{cid}: {field} 文件名不含该 ID: {p}")
    full = os.path.join(root, p)
    if not os.path.isfile(full):
        errs.append(f"{cid}: {field} 不存在: {p}")
        return None
    return full

for c in m.get("cves", []):
    if not isinstance(c, dict):
        continue
    cid = str(c.get("id", ""))
    if not cid:
        continue
    v = c.get("verdict")
    declared.add(cid.upper())
    rel("poc", c.get("poc"), cid)
    rp = rel("report", c.get("report"), cid)
    if rp:
        try:
            txt = open(rp, encoding="utf-8", errors="replace").read()
        except OSError as e:
            errs.append(f"{cid}: 无法读取报告 {c.get('report')}: {e}")
            txt = ""
        verdicts = re.findall(r"复现结果[：:]\s*\**\s*(PASS|FAIL|UNVERIFIED)", txt)
        if not verdicts:
            errs.append(f"{cid}: 报告缺少 `复现结果：<VERDICT>` 判定行")
        else:
            wrong = sorted({x for x in verdicts if x != v})
            if wrong:
                errs.append(f"{cid}: 报告里的复现结果 {','.join(wrong)} 与 MANIFEST verdict={v} 不一致")
        bad_ph = [p for p in PLACEHOLDERS if p in txt]
        if bad_ph:
            errs.append(f"{cid}: 报告仍含模板占位符: {bad_ph[0]}")
    pcap = c.get("pcap")
    if v == "PASS":
        if not pcap:
            errs.append(f"{cid}: PASS 必须有 pcap")
        else:
            pf = rel("pcap", pcap, cid)
            if pf and os.path.getsize(pf) <= 24:
                errs.append(f"{cid}: pcap 是空文件（{os.path.getsize(pf)}B）")
            if not c.get("pcap_sha256"):
                errs.append(f"{cid}: PASS 必须登记 pcap_sha256")
            if not isinstance(c.get("pcap_packets"), int) or c.get("pcap_packets") < 1:
                errs.append(f"{cid}: PASS 必须登记 pcap_packets（>=1 的整数）")
    elif pcap:
        rel("pcap", pcap, cid)

found = {}
def scan(fn, relpath):
    for mm in ID_RE.finditer(fn):
        found.setdefault(mm.group(0).upper(), relpath)
for sub in ("poc", "evidence"):
    d = os.path.join(root, sub)
    if os.path.isdir(d):
        for dirpath, dirnames, filenames in os.walk(d):
            dirnames[:] = [x for x in dirnames if x not in (".git", "__pycache__")]
            for fn in filenames:
                scan(fn, os.path.relpath(os.path.join(dirpath, fn), root))
for fn in os.listdir(root):
    if fn.endswith(".md"):
        scan(fn, fn)
for dname in ("docs", "report", "reports", "analysis"):
    d = os.path.join(root, dname)
    if os.path.isdir(d):
        for dirpath, _, filenames in os.walk(d):
            for fn in filenames:
                scan(fn, os.path.relpath(os.path.join(dirpath, fn), root))
for k in sorted(set(found) - declared):
    errs.append(f"文件 {found[k]} 含 ID {k}，但 MANIFEST.json 未登记")
for k in sorted(declared - set(found)):
    errs.append(f"MANIFEST.json 登记了 {k}，但文件里找不到同 ID 的命名文件")
for e in errs:
    print("✗ " + e, file=sys.stderr)
if errs:
    sys.exit(1)
print(f"  ok — {len(declared)} 条均已登记、命名匹配且报告一致")
PY
then :; else bad=1; fi

# ── 7) 证据完整性 ───────────────────────────────────────────────────────
echo "== [7/9] 证据完整性（SHA256SUMS / pcap 可解析且非空 / nonce 绑定 / 与 MANIFEST 一致）=="
if python3 - "$ROOT_ABS" "$SELF_DIR" <<'PY'
import json, os, sys
root, scripts_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, scripts_dir)
from vul_common import sha256_file, pcap_packets, pcap_contains, parse_sums

errs = []
allp = {}

def check_dir(d):
    pcaps = sorted(f for f in os.listdir(d)
                   if f.endswith(".pcap") and os.path.isfile(os.path.join(d, f)))
    if not pcaps:
        return
    sums_path = os.path.join(d, "SHA256SUMS")
    if not os.path.isfile(sums_path):
        errs.append(f"{os.path.relpath(d, root)}: 有 pcap 但缺 SHA256SUMS")
        sums = {}
    else:
        sums = parse_sums(sums_path)
        # every listed file must exist and match
        for name, h in sums.items():
            p = os.path.join(d, name)
            if not os.path.isfile(p):
                errs.append(f"{os.path.relpath(sums_path, root)}: 登记了不存在的文件 {name}")
            elif sha256_file(p) != h:
                errs.append(f"{os.path.relpath(p, root)}: 实际 sha256 与 SHA256SUMS 不一致")
    for f in pcaps:
        p = os.path.join(d, f)
        h = sha256_file(p)
        n = pcap_packets(p)
        relp = os.path.relpath(p, root).replace(os.sep, "/")
        if n is None or n < 1:
            errs.append(f"{relp}: pcap 0 帧或无法解析")
        if sums:
            listed = sums.get(f) or sums.get("./" + f)
            if listed is None:
                errs.append(f"{relp}: 未在 {os.path.relpath(sums_path, root)} 中登记")
            elif listed != h:
                errs.append(f"{relp}: 实际 sha256 与 SHA256SUMS 不一致")
        allp[relp] = (h, n, p)

ev = os.path.join(root, "evidence")
if os.path.isdir(ev):
    for dirpath, dirnames, _ in os.walk(ev):
        # skip .git/__pycache__ if any
        dirnames[:] = [x for x in dirnames if x not in (".git", "__pycache__")]
        check_dir(dirpath)

mp = os.path.join(root, "MANIFEST.json")
if os.path.isfile(mp):
    try:
        m = json.load(open(mp, encoding="utf-8"))
    except Exception:
        m = {}
    for c in (m.get("cves", []) if isinstance(m, dict) else []):
        if not isinstance(c, dict):
            continue
        cid = c.get("id")
        p = c.get("pcap")
        if not p:
            continue
        pn = os.path.normpath(str(p)).replace(os.sep, "/")
        if pn not in allp:
            errs.append(f"{cid}: manifest pcap 未通过校验或不在 evidence/ 下: {p}")
            continue
        h, n, full = allp[pn]
        if c.get("pcap_sha256") and str(c["pcap_sha256"]).lower() != h:
            errs.append(f"{cid}: manifest pcap_sha256 与实际不一致")
        if isinstance(c.get("pcap_packets"), int) and c["pcap_packets"] != n:
            errs.append(f"{cid}: manifest pcap_packets={c['pcap_packets']} 与实际 {n} 不一致")
        if c.get("verdict") == "PASS":
            nonce = c.get("nonce")
            if not isinstance(nonce, str) or not nonce:
                errs.append(f"{cid}: PASS 缺少 nonce，无法把 PCAP 绑定到本次运行")
            elif not pcap_contains(full, nonce):
                errs.append(f"{cid}: PCAP 中找不到 manifest nonce={nonce!r}（证据不是本次运行的流量）")
for e in errs:
    print("✗ " + e, file=sys.stderr)
if errs:
    sys.exit(1)
print(f"  ok — {len(allp)} 个 pcap 校验通过、nonce 绑定一致并与 MANIFEST 一致")
PY
then :; else bad=1; fi

# ── 8) POC 协议静态检查 ─────────────────────────────────────────────────
echo "== [8/9] POC 协议静态检查（语法可编译 + 含 REPRO_VERDICT 输出）=="
bad8=0
if [ -d poc ]; then
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    base=$(basename "$f")
    case "$base" in _*|__init__.py) continue ;; esac
    if ! python3 - "$f" <<'PY'
import sys
p = sys.argv[1]
try:
    src = open(p, encoding="utf-8", errors="replace").read()
    compile(src, p, "exec")
except SyntaxError as e:
    print(f"✗ POC 语法错误 {p}: {e}", file=sys.stderr)
    sys.exit(1)
except OSError as e:
    print(f"✗ 无法读取 {p}: {e}", file=sys.stderr)
    sys.exit(1)
if "REPRO_VERDICT" not in src:
    print(f"✗ POC 未包含 REPRO_VERDICT 输出协议: {p}", file=sys.stderr)
    sys.exit(1)
PY
    then bad8=1; fi
  done < <(find poc -type f -name '*.py' 2>/dev/null | sort)
fi
if [ "$bad8" -eq 0 ]; then echo "  ok"; else bad=1; fi

# ── 9) 清洁度 ───────────────────────────────────────────────────────────
echo "== [9/9] 交付目录清洁（只保留 PCAP/POC/文档/清单；无隐藏项 / .log / .pcap.sha256）=="
bad9=0
while IFS= read -r f; do
  [ -n "$f" ] || continue
  err "✗ 不应保留日志文件: ${f#./}（证据原文写进报告正文）"
  bad9=1
done < <(find . \( "${PRUNE[@]}" \) -prune -o -type f -name '*.log' -print 2>/dev/null)
while IFS= read -r f; do
  [ -n "$f" ] || continue
  err "✗ 不要 .pcap.sha256 单文件: ${f#./}（校验和统一写 SHA256SUMS）"
  bad9=1
done < <(find . \( "${PRUNE[@]}" \) -prune -o -type f -name '*.pcap.sha256' -print 2>/dev/null)
while IFS= read -r e; do
  [ -n "$e" ] || continue
  case "$e" in
    poc|evidence|docs|report|reports|analysis) ;;
    *.md|SHA256SUMS|MANIFEST.json) ;;
    *)
      if [ "${e#.}" != "$e" ]; then
        err "✗ 隐藏项不得留在交付目录: $e — 用 clean-delivery.sh 归档"
      else
        err "✗ 非交付物残留: $e — 只保留 PCAP/POC/文档；用 clean-delivery.sh 归档"
      fi
      bad9=1 ;;
  esac
done < <(find . -mindepth 1 -maxdepth 1 -print 2>/dev/null | sed 's|^\./||' | sort)
if [ -d evidence ]; then
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "$(basename "$f")" in
      *.pcap|*.md|SHA256SUMS|MAP.tsv) ;;
      *) err "✗ evidence/ 下非交付物: ${f#./}（只留 .pcap / .md / SHA256SUMS / MAP.tsv）"; bad9=1 ;;
    esac
  done < <(find evidence -type f 2>/dev/null | sort)
fi
if [ -d poc ]; then
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "$(basename "$f")" in
      *.py|*.md|SHA256SUMS) ;;
      *) err "✗ poc/ 下非交付物: ${f#./}"; bad9=1 ;;
    esac
  done < <(find poc -type f 2>/dev/null | sort)
fi
for d in docs report reports analysis; do
  [ -d "$d" ] || continue
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    case "$(basename "$f")" in
      *.md) ;;
      *) err "✗ $d/ 下非交付物: ${f#./}（只留 *.md）"; bad9=1 ;;
    esac
  done < <(find "$d" -type f 2>/dev/null | sort)
done
if [ "$bad9" -eq 0 ]; then echo "  ok"; else bad=1; fi

# ── 汇总 ────────────────────────────────────────────────────────────────
echo
echo "== 汇总 =="
echo "  范围：结构门禁（命名/清单/校验和/证据可解析/nonce 绑定/清洁度）；动态复现由 repro-verify.sh 负责"
if [ "$bad" -eq 0 ]; then
  echo "DELIVERY_CHECK: PASS"
  exit "$EX_OK"
fi
echo "DELIVERY_CHECK: FAIL — 修完重跑，未通过不许宣称完成" >&2
exit "$EX_FAIL"

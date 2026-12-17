#!/bin/bash
# usage: delivery-check.sh [project-root] [--help]
#
# 交付结构门禁（9 项）：命名按 ID + 目录不带 ID + POC/文档不含 topsec
#   + MANIFEST.json 契约 + 三件套齐备 + SHA256SUMS/pcap/manifest 三方一致
#   + POC 协议静态检查 + 交付目录清洁（无 .log / .pcap.sha256 / 构建残留）。
#
# 环境变量：DELIVERY_ALLOW_TOPSEC=1  —— 仅当目标本身就是 topsec 产品且用户明确同意时，
#            把 topsec 泄漏从失败降为警告（其余检查不变）。
#
# 退出码：0 = 结构门禁全部通过；1 = 有违规；2 = 用法/路径错误。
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

ID_ERE='(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)'
PRUNE=( -name .git -o -name __pycache__ -o -name node_modules -o -name build-qemu -o -name .venv )
bad=0

# ── 1) topsec 泄漏 ───────────────────────────────────────────────────────
echo "== [1/9] topsec 泄漏扫描（文本文件，不分大小写）=="
tmp_err=$(mktemp)
grep_out=$(grep -rIli 'topsec' . \
             --exclude-dir=.git --exclude-dir=__pycache__ \
             --exclude-dir=node_modules --exclude-dir=build-qemu --exclude-dir=.venv \
             2>"$tmp_err")
rc=$?
if [ "$rc" -ge 2 ]; then
  err "✗ 扫描过程出错（无法完成检查，按失败处理）:"
  sed -n '1,5p' "$tmp_err" >&2
  bad=1
elif [ "$rc" -eq 0 ]; then
  if [ "${DELIVERY_ALLOW_TOPSEC:-0}" = "1" ]; then
    while IFS= read -r f; do
      [ -n "$f" ] && warn "含 topsec（DELIVERY_ALLOW_TOPSEC=1 放行，需用户明确同意）: ${f#./}"
    done <<< "$grep_out"
  else
    while IFS= read -r f; do
      [ -n "$f" ] && err "✗ 含 topsec: ${f#./}"
    done <<< "$grep_out"
    err "  （目标本身就是 topsec 产品时，经用户明确同意可设 DELIVERY_ALLOW_TOPSEC=1）"
    bad=1
  fi
else
  echo "  ok"
fi
rm -f "$tmp_err"

# ── 2) 目录名不带 ID；项目目录 <软件>_<版本> ────────────────────────────
echo "== [2/9] 目录名不带 ID；工作目录 <软件>_<版本>（_ 分隔）=="
badd=0
if printf '%s' "$ROOT_BASE" | grep -qiE "$ID_ERE"; then
  err "✗ 项目目录名含 ID: $ROOT_BASE — 应为 <软件>_<版本>（_ 分隔），如 dlink_dir816l_2.06b01"
  badd=1
elif ! printf '%s' "$ROOT_BASE" | grep -qE '^[A-Za-z0-9]+(_[A-Za-z0-9.+]+)+$'; then
  warn "项目目录名不符 <软件>_<版本>（_ 分隔）: $ROOT_BASE（仅提示）"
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
           for d in docs report reports; do [ -d "$d" ] && find "$d" -type f -name '*.md'; done; } 2>/dev/null | sort -u)
if [ "$bad4" -eq 0 ]; then echo "  ok"; else bad=1; fi

# ── 5) MANIFEST.json schema ─────────────────────────────────────────────
echo "== [5/9] MANIFEST.json 契约（schema / ID / 三态 / evidence）=="
if python3 - "$ROOT_ABS" <<'PY'
import json, os, re, sys
root = sys.argv[1]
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
cves = m.get("cves")
if not isinstance(cves, list) or not cves:
    errs.append("cves 必须是非空数组")
    cves = []
ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)$", re.I)
seen = set()
counts = {"PASS": 0, "FAIL": 0, "UNVERIFIED": 0}
for i, c in enumerate(cves):
    if not isinstance(c, dict):
        errs.append(f"cves[{i}] 不是对象")
        continue
    cid = str(c.get("id", ""))
    if not ID_RE.match(cid):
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
    ev = c.get("evidence")
    if not isinstance(ev, str) or not ev.strip():
        errs.append(f"{cid}: evidence 必须是非空字符串（一句话证据）")
    if v == "PASS":
        va = c.get("verified_at")
        if not isinstance(va, str) or not re.match(r"^\d{4}-\d{2}-\d{2}([T ].*)?$", va):
            errs.append(f"{cid}: PASS 必须登记 verified_at（ISO 日期/时间；repro-verify --update-manifest 会写入）")
for e in errs:
    print("✗ " + e, file=sys.stderr)
if errs:
    sys.exit(1)
print(f"  ok — {len(cves)} 条: PASS={counts['PASS']} FAIL={counts['FAIL']} UNVERIFIED={counts['UNVERIFIED']}")
PY
then :; else bad=1; fi

# ── 6) 三件套与文件对应 ─────────────────────────────────────────────────
echo "== [6/9] 每条 CVE 的 POC/PCAP/报告与 MANIFEST 一致（PASS 必须三件套齐全）=="
if python3 - "$ROOT_ABS" <<'PY'
import json, os, re, sys
root = sys.argv[1]
mp = os.path.join(root, "MANIFEST.json")
if not os.path.isfile(mp):
    print("✗ 缺少 MANIFEST.json", file=sys.stderr)
    sys.exit(1)
try:
    m = json.load(open(mp, encoding="utf-8"))
except Exception as e:
    print(f"✗ MANIFEST.json 解析失败: {e}", file=sys.stderr)
    sys.exit(1)
ID_RE = re.compile(r"(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)", re.I)
errs = []
def rel(field, p, cid):
    if not isinstance(p, str) or not p or p.startswith("/") or ".." in p.split("/"):
        errs.append(f"{cid}: {field} 路径非法: {p!r}")
        return None
    full = os.path.join(root, p)
    if not os.path.isfile(full):
        errs.append(f"{cid}: {field} 不存在: {p}")
        return None
    return full
declared = set()
for c in m.get("cves", []):
    if not isinstance(c, dict):
        continue
    cid = str(c.get("id", ""))
    v = c.get("verdict")
    declared.add(cid.upper())
    rel("poc", c.get("poc"), cid)
    rel("report", c.get("report"), cid)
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
for dname in ("docs", "report", "reports"):
    d = os.path.join(root, dname)
    if os.path.isdir(d):
        for dirpath, _, filenames in os.walk(d):
            for fn in filenames:
                scan(fn, os.path.relpath(os.path.join(dirpath, fn), root))
for k in sorted(set(found) - declared):
    errs.append(f"文件 {found[k]} 含 ID {k}，但 MANIFEST.json 未登记")
for e in errs:
    print("✗ " + e, file=sys.stderr)
if errs:
    sys.exit(1)
print(f"  ok — {len(declared)} 条均已登记且三件套满足")
PY
then :; else bad=1; fi

# ── 7) 证据完整性 ───────────────────────────────────────────────────────
echo "== [7/9] 证据完整性（SHA256SUMS / pcap 可解析且非空 / 与 MANIFEST 一致）=="
bad7=0
run_sha_check() {
  local d="$1"
  [ -d "$d" ] || return 0
  local first_pcap
  first_pcap=$(find "$d" -maxdepth 1 -type f -name '*.pcap' 2>/dev/null | head -1)
  [ -n "$first_pcap" ] || return 0
  if [ ! -f "$d/SHA256SUMS" ]; then
    err "✗ $d 下有 pcap 但缺 SHA256SUMS"
    return 1
  fi
  local out r
  out=$( cd "$d" && sha256sum -c SHA256SUMS 2>&1 )
  r=$?
  if [ "$r" -ne 0 ]; then
    err "✗ $d/SHA256SUMS 校验失败:"
    printf '%s\n' "$out" | sed -n '1,10p' >&2
    return 1
  fi
  return 0
}
run_sha_check evidence || bad7=1
run_sha_check evidence/by-cve || bad7=1
if [ "$bad7" -eq 0 ]; then
if python3 - "$ROOT_ABS" <<'PY'
import hashlib, json, os, re, shutil, struct, subprocess, sys
root = sys.argv[1]
errs = []
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
def packets(p):
    if shutil.which("capinfos"):
        r = subprocess.run(["capinfos", "-c", p], capture_output=True, text=True)
        m = re.search(r"Number of packets:\s*(\d+)", r.stdout)
        if m:
            return int(m.group(1))
    try:
        b = open(p, "rb").read()
    except OSError:
        return None
    if len(b) < 24:
        return None
    m = b[:4]
    if m in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif m in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    else:
        return None
    off, n = 24, 0
    while off + 16 <= len(b):
        _, _, incl, _ = struct.unpack(e + "IIII", b[off:off+16])
        if off + 16 + incl > len(b):
            break
        off += 16 + incl
        n += 1
    return n
def check_dir(d):
    out = {}
    if not os.path.isdir(d):
        return out
    pcaps = sorted(f for f in os.listdir(d)
                   if f.endswith(".pcap") and os.path.isfile(os.path.join(d, f)))
    if not pcaps:
        return out
    sums = os.path.join(d, "SHA256SUMS")
    listed = {}
    if os.path.isfile(sums):
        for ln in open(sums, encoding="utf-8").read().splitlines():
            mm = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", ln.strip())
            if mm:
                listed[mm.group(2).strip()] = mm.group(1).lower()
    for f in pcaps:
        p = os.path.join(d, f)
        h = sha(p)
        n = packets(p)
        relp = os.path.relpath(p, root)
        if n is None or n < 1:
            errs.append(f"{relp}: pcap 0 帧或无法解析")
        if f not in listed:
            errs.append(f"{relp}: 未在 {os.path.relpath(sums, root)} 中登记")
        elif listed[f] != h:
            errs.append(f"{relp}: 实际 sha256 与 SHA256SUMS 不一致")
        out[relp] = (h, n)
    for f in listed:
        if f not in pcaps:
            errs.append(f"{os.path.relpath(sums, root)}: 登记了不存在的文件 {f}")
    return out
allp = {}
allp.update(check_dir(os.path.join(root, "evidence")))
allp.update(check_dir(os.path.join(root, "evidence", "by-cve")))
mp = os.path.join(root, "MANIFEST.json")
if os.path.isfile(mp):
    try:
        m = json.load(open(mp, encoding="utf-8"))
    except Exception:
        m = {}
    for c in m.get("cves", []) if isinstance(m, dict) else []:
        if not isinstance(c, dict):
            continue
        cid = c.get("id")
        p = c.get("pcap")
        if not p:
            continue
        pn = os.path.normpath(str(p))
        if pn not in allp:
            errs.append(f"{cid}: manifest pcap 未通过校验或不在 evidence/: {p}")
            continue
        h, n = allp[pn]
        if c.get("pcap_sha256") and str(c["pcap_sha256"]).lower() != h:
            errs.append(f"{cid}: manifest pcap_sha256 与实际不一致")
        if isinstance(c.get("pcap_packets"), int) and c["pcap_packets"] != n:
            errs.append(f"{cid}: manifest pcap_packets={c['pcap_packets']} 与实际 {n} 不一致")
for e in errs:
    print("✗ " + e, file=sys.stderr)
if errs:
    sys.exit(1)
print(f"  ok — {len(allp)} 个 pcap 校验通过并与 MANIFEST 一致")
PY
then :; else bad7=1; fi
fi
if [ "$bad7" -ne 0 ]; then bad=1; fi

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
echo "== [9/9] 交付目录清洁（只保留 PCAP/POC/文档/清单；无 .log / .pcap.sha256）=="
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
    .*) ;;
    *)
      err "✗ 非交付物残留: ${e} — 只保留 PCAP/POC/文档；用 clean-delivery.sh 归档"
      bad9=1 ;;
  esac
done < <(find . -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null | sort)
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
echo "  范围：结构门禁（命名/清单/校验和/证据可解析/清洁度）；动态复现由 repro-verify.sh 负责"
if [ "$bad" -eq 0 ]; then
  echo "DELIVERY_CHECK: PASS"
  exit "$EX_OK"
fi
echo "DELIVERY_CHECK: FAIL — 修完重跑，未通过不许宣称完成" >&2
exit "$EX_FAIL"

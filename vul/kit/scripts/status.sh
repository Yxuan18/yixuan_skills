#!/bin/bash
# usage: status.sh [project-root] [--write-readme] [--init] [--force] [--help]
#
# 从 MANIFEST.json 渲染每条 CVE 的状态表（结论/帧数/PCAP/POC/报告/证据）。
#   --write-readme  把表格写入 README.md 的 <!-- STATUS:BEGIN --> ... <!-- STATUS:END --> 区块
#                   （没有区块则追加一节；README 不存在则新建）。
#   --init          扫描现有文件生成 MANIFEST.json 骨架（全部 UNVERIFIED，必须逐条核实改写）；
#                   已有 MANIFEST.json 时不覆盖，除非同时给 --force。
#
# 退出码：0 OK；1 FAIL（缺 MANIFEST 等）；2 用法错误；3 环境缺依赖
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

ROOT="."
WRITE=0
INIT=0
FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --write-readme) WRITE=1; shift ;;
    --init)         INIT=1; shift ;;
    --force)        FORCE=1; shift ;;
    --help|-h)      usage_from_header "$0"; exit "$EX_OK" ;;
    -*) err "未知参数: $1"; exit "$EX_USAGE" ;;
    *) ROOT="$1"; shift ;;
  esac
done

[ -d "$ROOT" ] || { err "✗ 目录不存在: $ROOT"; exit "$EX_USAGE"; }
ROOT_ABS=$(cd "$ROOT" && pwd)
require_cmd python3 || exit "$EX_ENV"

python3 - "$ROOT_ABS" "$WRITE" "$INIT" "$FORCE" <<'PY'
import hashlib, json, os, re, shutil, subprocess, sys

root = sys.argv[1]
write = sys.argv[2] == "1"
init = sys.argv[3] == "1"
force = sys.argv[4] == "1"
mp = os.path.join(root, "MANIFEST.json")
ID_RE = re.compile(r"(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)", re.I)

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
    return None

if init:
    if os.path.exists(mp) and not force:
        print("✗ MANIFEST.json 已存在（覆盖请加 --force）", file=sys.stderr)
        sys.exit(1)
    ids = {}
    def add(idv, rel):
        ids.setdefault(idv.upper(), {"id": idv, "rels": []})["rels"].append(rel)
    for sub in ("poc", "evidence"):
        d = os.path.join(root, sub)
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                for mm in ID_RE.finditer(fn):
                    add(mm.group(0), f"{sub}/{fn}")
    for fn in sorted(os.listdir(root)):
        if fn.endswith(".md"):
            for mm in ID_RE.finditer(fn):
                add(mm.group(0), fn)
    for sub in ("docs", "report", "reports"):
        d = os.path.join(root, sub)
        if os.path.isdir(d):
            for dp, _, fns in os.walk(d):
                for fn in sorted(fns):
                    for mm in ID_RE.finditer(fn):
                        add(mm.group(0), os.path.relpath(os.path.join(dp, fn), root).replace(os.sep, "/"))
    cves = []
    for key in sorted(ids):
        rec = ids[key]
        cid = rec["id"]
        entry = {
            "id": cid,
            "verdict": "UNVERIFIED",
            "evidence": "待核实（骨架自动生成，请改写为实际证据）",
        }
        for rel in rec["rels"]:
            low = rel.lower()
            if low.startswith("poc/") and low.endswith(".py"):
                entry["poc"] = rel
            elif low.endswith(".pcap"):
                entry["pcap"] = rel
                p = os.path.join(root, rel)
                if os.path.isfile(p):
                    entry["pcap_sha256"] = sha(p)
                    n = packets(p)
                    if n:
                        entry["pcap_packets"] = n
            elif rel.endswith(".md"):
                entry["report"] = rel
        cves.append(entry)
    m = {"schema": 1, "software": "", "version": "", "cves": cves}
    with open(mp, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"已生成骨架 {mp}（{len(cves)} 条，全部 UNVERIFIED）。")
    print("请逐条核实并改写 verdict / evidence（PASS 还必须登记 pcap_sha256 与 pcap_packets）。")
    sys.exit(0)

if not os.path.isfile(mp):
    print(f"✗ 找不到 {mp}（用 status.sh --init 生成骨架）", file=sys.stderr)
    sys.exit(1)
try:
    m = json.load(open(mp, encoding="utf-8"))
except Exception as e:
    print(f"✗ MANIFEST.json 解析失败: {e}", file=sys.stderr)
    sys.exit(1)
cves = m.get("cves", []) if isinstance(m, dict) else []
if not isinstance(cves, list):
    cves = []

def esc(x):
    return str(x).replace("|", "\\|").replace("\n", " ")

counts = {"PASS": 0, "FAIL": 0, "UNVERIFIED": 0}
lines = [
    "| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |",
    "|---|---|---|---|---|---|---|",
]
for c in cves:
    if not isinstance(c, dict):
        continue
    v = c.get("verdict", "?")
    counts[v] = counts.get(v, 0) + 1
    lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
        esc(c.get("id", "")), esc(v), esc(c.get("pcap_packets", "-")),
        esc(c.get("pcap", "-")), esc(c.get("poc", "-")),
        esc(c.get("report", "-")), esc(c.get("evidence", "")),
    ))
table = "\n".join(lines)
summary = "总计 {} 条：PASS={} FAIL={} UNVERIFIED={}".format(
    len(cves), counts.get("PASS", 0), counts.get("FAIL", 0), counts.get("UNVERIFIED", 0))
print(table)
print()
print(summary)

if write:
    rp = os.path.join(root, "README.md")
    block = "<!-- STATUS:BEGIN -->\n" + table + "\n\n" + summary + "\n<!-- STATUS:END -->"
    if os.path.isfile(rp):
        text = open(rp, encoding="utf-8").read()
        if "<!-- STATUS:BEGIN -->" in text and "<!-- STATUS:END -->" in text:
            a = text.index("<!-- STATUS:BEGIN -->")
            b = text.index("<!-- STATUS:END -->") + len("<!-- STATUS:END -->")
            text = text[:a] + block + text[b:]
        else:
            text = text.rstrip() + "\n\n## 复现状态（自动生成）\n\n" + block + "\n"
    else:
        title = "{} {}".format(m.get("software", "") or "交付", m.get("version", "")).strip()
        text = "# {} 漏洞复现交付\n\n## 复现状态（自动生成）\n\n{}\n".format(title, block)
    with open(rp, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"已更新 {rp} 的 STATUS 区块")
PY

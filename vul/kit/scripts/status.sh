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

python3 - "$ROOT_ABS" "$WRITE" "$INIT" "$FORCE" "$SELF_DIR" <<'PY'
import json, os, re, sys

root = sys.argv[1]
write = sys.argv[2] == "1"
init = sys.argv[3] == "1"
force = sys.argv[4] == "1"
scripts_dir = sys.argv[5]
sys.path.insert(0, scripts_dir)
from vul_common import ID_RE, sha256_file, pcap_packets

mp = os.path.join(root, "MANIFEST.json")

if init:
    if os.path.exists(mp) and not force:
        print("✗ MANIFEST.json 已存在（覆盖请加 --force）", file=sys.stderr)
        sys.exit(1)
    ids = {}
    def add(idv, rel):
        ids.setdefault(idv.upper(), {"id": idv, "rels": []})["rels"].append(rel)
    def scan_dir(sub):
        d = os.path.join(root, sub)
        if not os.path.isdir(d):
            return
        for dirpath, dirnames, filenames in os.walk(d):
            dirnames[:] = sorted(x for x in dirnames if x not in (".git", "__pycache__"))
            for fn in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(os.sep, "/")
                for mm in ID_RE.finditer(fn):
                    add(mm.group(0), rel)
    for sub in ("poc", "evidence"):
        scan_dir(sub)
    for fn in sorted(os.listdir(root)):
        if fn.endswith(".md"):
            for mm in ID_RE.finditer(fn):
                add(mm.group(0), fn)
    for sub in ("docs", "report", "reports", "analysis"):
        scan_dir(sub)
    cves = []
    for key in sorted(ids):
        rec = ids[key]
        cid = rec["id"]
        entry = {
            "id": cid,
            "title": "待核实（骨架自动生成，请改写为漏洞标题）",
            "verdict": "UNVERIFIED",
            "evidence": "待核实（骨架自动生成，请改写为实际证据）",
        }
        for rel in sorted(rec["rels"]):
            low = rel.lower()
            if low.startswith("poc/") and low.endswith(".py") and "poc" not in entry:
                entry["poc"] = rel
            elif low.endswith(".pcap") and "pcap" not in entry:
                entry["pcap"] = rel
                p = os.path.join(root, rel)
                if os.path.isfile(p):
                    entry["pcap_sha256"] = sha256_file(p)
                    n = pcap_packets(p)
                    if n:
                        entry["pcap_packets"] = n
            elif rel.endswith(".md") and "report" not in entry:
                entry["report"] = rel
        cves.append(entry)
    m = {
        "schema": 1,
        "software": "",
        "version": "",
        "image": {"tag": "", "digest": ""},
        "cves": cves,
    }
    with open(mp, "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"已生成骨架 {mp}（{len(cves)} 条，全部 UNVERIFIED）。")
    print("请补齐 software/version/image.tag/image.digest，并逐条核实改写 title/verdict/evidence"
          "（PASS 还必须登记 pcap_sha256、pcap_packets 与 nonce）。")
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
    begin = "<!-- STATUS:BEGIN -->"
    end = "<!-- STATUS:END -->"
    if os.path.isfile(rp):
        text = open(rp, encoding="utf-8").read()
        a = text.find(begin)
        b = text.find(end, a + len(begin)) if a != -1 else -1
        if a != -1 and b != -1:
            text = text[:a] + block + text[b + len(end):]
        else:
            # 标记残缺或顺序颠倒：清掉孤立标记行再追加，避免重复/损坏区块
            if a != -1 or end in text:
                lines = [ln for ln in text.splitlines() if ln.strip() not in (begin, end)]
                text = "\n".join(lines)
            text = text.rstrip() + "\n\n## 复现状态（自动生成）\n\n" + block + "\n"
    else:
        title = "{} {}".format(m.get("software", "") or "交付", m.get("version", "")).strip()
        text = "# {} 漏洞复现交付\n\n## 复现状态（自动生成）\n\n{}\n".format(title, block)
    with open(rp, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"已更新 {rp} 的 STATUS 区块")
PY

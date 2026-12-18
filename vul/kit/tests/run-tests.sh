#!/bin/bash
# usage: run-tests.sh [--keep] [--help]
#
# vul kit 的回归 + 对抗性测试（不访问外网，不改宿主网络）。
# 覆盖：delivery-check 9 项门禁的正反例、repro-verify 严格判读/nonce 绑定/证据校验、
#       capture-pcap 参数/0 帧 fail-closed/本地 lo 抓包/归档、clean-delivery、status、
#       config、hooks guard、docker 脚本参数与 mock、pcapng 解析、--help 约定、
#       nvd-search 扩展检索（fixture 离线：筛选/优先级/上限/降级/幂等/文档）。
# 末行：TESTS: PASS n/n 或 TESTS: FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
KIT_DIR=$(cd "$SELF_DIR/.." && pwd)
PLUGIN_ROOT=$(cd "$KIT_DIR/.." && pwd)
S="$KIT_DIR/scripts"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  sed -n '2,/^[^#]/{/^#/p}' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

KEEP=0
[ "${1:-}" = "--keep" ] && KEEP=1

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}"
mkdir -p "$CACHE"
T=$(mktemp -d "$CACHE/kit-tests.XXXXXX")
cleanup() { [ "$KEEP" -eq 1 ] && { echo "保留测试目录: $T"; return; }; rm -rf "$T"; }
trap cleanup EXIT

# 本机没有 GNU timeout 时用 Python 兼容垫片（脚本运行依赖 timeout）
if ! command -v timeout >/dev/null 2>&1; then
  mkdir -p "$T/bin"
  cat > "$T/bin/timeout" <<'PY'
#!/usr/bin/env python3
import signal, subprocess, sys
args = sys.argv[1:]
kill_after = 1.0
while args and args[0].startswith("-"):
    if args[0] == "-k":
        kill_after = float(args[1]); args = args[2:]
    elif args[0] == "--":
        args = args[1:]; break
    else:
        break
if len(args) < 2:
    sys.exit(2)
duration = float(args[0]); cmd = args[1:]
p = subprocess.Popen(cmd)
try:
    sys.exit(p.wait(timeout=duration))
except subprocess.TimeoutExpired:
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=kill_after)
    except subprocess.TimeoutExpired:
        p.kill(); p.wait()
    sys.exit(124)
PY
  chmod +x "$T/bin/timeout"
  export PATH="$T/bin:$PATH"
fi

# 隔离用户配置与测试 nonce（不要受 ~/.config/vul 或外层环境影响）
unset VUL_CONFIG DELIVERY_ALLOW_FORBIDDEN DELIVERY_ALLOW_TOPSEC || true
unset VUL_NVD_FIXTURE_HTML VUL_NVD_FIXTURE_API_DETAIL VUL_NVD_FIXTURE_API_SEARCH NVD_API_KEY || true
export VUL_NVD_OFFLINE=1
export XDG_CONFIG_HOME="$T/xdg"
mkdir -p "$XDG_CONFIG_HOME"
TEST_NONCE="RV-TEST-NONCE-0001"
export _VUL_TEST_NONCE="$TEST_NONCE"

cat > "$T/test-config.json" <<'JSON'
{
  "image_prefix": "topsec",
  "forbidden_literals": [],
  "registry_mirror": "docker.1ms.run",
  "proxy": {"probe_url": "https://www.google.com", "probe_proxy": "http://127.0.0.1:7890"},
  "agent": {"max_subagents": 0, "instructions": []},
  "capture": {"default_max_secs": 300},
  "expand": {"enabled": true, "max_candidates": 5, "same_product_only": true,
             "av_network_only": true, "auto_reproduce": true, "timeout_secs": 30}
}
JSON
export VUL_CONFIG="$T/test-config.json"

PASS=0
FAIL=0
OUT=""
RC=0

run() { OUT=$("$@" 2>&1); RC=$?; }

assert_rc() {
  local desc="$1" exp="$2"
  if [ "$RC" -eq "$exp" ]; then PASS=$((PASS+1)); echo "  [ok]   $desc"
  else FAIL=$((FAIL+1)); echo "  [FAIL] $desc (rc=$RC expected=$exp)"; printf '%s\n' "$OUT" | sed -n '1,8p' | sed 's/^/         /'; fi
}
assert_out() {
  local desc="$1" needle="$2"
  if printf '%s' "$OUT" | grep -Fq -- "$needle"; then PASS=$((PASS+1)); echo "  [ok]   $desc"
  else FAIL=$((FAIL+1)); echo "  [FAIL] $desc (output missing: $needle)"; printf '%s\n' "$OUT" | sed -n '1,8p' | sed 's/^/         /'; fi
}
assert_not_out() {
  local desc="$1" needle="$2"
  if printf '%s' "$OUT" | grep -Fq -- "$needle"; then FAIL=$((FAIL+1)); echo "  [FAIL] $desc (output unexpectedly contains: $needle)"
  else PASS=$((PASS+1)); echo "  [ok]   $desc"; fi
}
assert_file() {
  local desc="$1" p="$2"
  if [ -e "$p" ]; then PASS=$((PASS+1)); echo "  [ok]   $desc"
  else FAIL=$((FAIL+1)); echo "  [FAIL] $desc (missing: $p)"; fi
}
assert_no_file() {
  local desc="$1" p="$2"
  if [ ! -e "$p" ]; then PASS=$((PASS+1)); echo "  [ok]   $desc"
  else FAIL=$((FAIL+1)); echo "  [FAIL] $desc (should not exist: $p)"; fi
}

# ── 夹具生成器 ───────────────────────────────────────────────────────────
cat > "$T/gen_fixture.py" <<'PY'
#!/usr/bin/env python3
import hashlib, json, os, struct, sys
d, cid = sys.argv[1], sys.argv[2]
packets = int(sys.argv[3]) if len(sys.argv) > 3 else 1
verdict = sys.argv[4] if len(sys.argv) > 4 else "PASS"
fmt = sys.argv[5] if len(sys.argv) > 5 else "pcap"
TEST_NONCE = os.environ.get("_VUL_TEST_NONCE", "RV-TEST-NONCE-0001")
os.makedirs(os.path.join(d, "poc"), exist_ok=True)
os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
low, up = cid.lower(), cid.upper()
poc_rel = f"poc/{low}.py"
pcap_rel = f"evidence/{up}.pcap"
rep_rel = f"REPORT-{up}.md"

code = {"PASS": 0, "FAIL": 1, "UNVERIFIED": 4}.get(verdict, 1)
with open(os.path.join(d, poc_rel), "w") as f:
    f.write(f'import sys\nprint("REPRO_VERDICT: {verdict} fixture")\nsys.exit({code})\n')
with open(os.path.join(d, rep_rel), "w") as f:
    f.write(f"# {up}\n\n**复现结果：{verdict}**\n\nfixture report (nonce {TEST_NONCE})\n")
with open(os.path.join(d, "README.md"), "w") as f:
    f.write(f"# {up} fixture\n")

entry = {
    "id": up, "title": "fixture", "verdict": verdict,
    "evidence": "fixture evidence line", "poc": poc_rel, "report": rep_rel,
}
if verdict == "PASS":
    entry["verified_at"] = "2026-01-01T00:00:00Z"
    entry["nonce"] = TEST_NONCE

if packets >= 0:
    p = os.path.join(d, pcap_rel)
    payload = (TEST_NONCE + " ").encode() + b"\x00" * 16
    with open(p, "wb") as f:
        if fmt == "pcapng":
            # SHB (28 bytes, little endian)
            shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
            f.write(shb)
            # Interface Description Block (IDB): linktype 1, snaplen 65535
            f.write(struct.pack("<IIHHI", 1, 20, 1, 0, 65535))
            f.write(struct.pack("<I", 20))
            for i in range(packets):
                pad = (4 - len(payload) % 4) % 4
                total = 32 + len(payload) + pad
                f.write(struct.pack("<IIIIIII", 6, total, 0, 0, i, len(payload), len(payload)))
                f.write(payload + b"\x00" * pad)
                f.write(struct.pack("<I", total))
        else:
            f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
            for i in range(packets):
                f.write(struct.pack("<IIII", i, 0, len(payload), len(payload)))
                f.write(payload)
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    with open(os.path.join(d, "evidence", "SHA256SUMS"), "w") as f:
        f.write(f"{h}  {up}.pcap\n")
    entry.update({"pcap": pcap_rel, "pcap_sha256": h, "pcap_packets": packets})

m = {
    "schema": 1, "software": "fixture", "version": "1.0",
    "image": {"tag": "fixture:1.0", "digest": "sha256:" + "a" * 64},
    "cves": [entry],
}
with open(os.path.join(d, "MANIFEST.json"), "w") as f:
    json.dump(m, f, ensure_ascii=False, indent=2)
PY
gen() { python3 "$T/gen_fixture.py" "$@"; }

CVE="CVE-2026-900001"
LOW="cve-2026-900001"

echo "== 1. 脚本 --help / bash -n / 用法约定 =="
for s in preflight delivery-check repro-verify capture-pcap verify-image export-image run-app analyze-image clean-delivery status config nvd-search; do
  run "$S/$s.sh" --help
  assert_rc "$s.sh --help 退出 0" 0
done
for f in "$S"/*.sh "$KIT_DIR/tests/run-tests.sh" "$PLUGIN_ROOT/hooks/guard-bash.py"; do
  if bash -n "$f" 2>/dev/null || python3 -c 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")' "$f" 2>/dev/null; then
    PASS=$((PASS+1)); echo "  [ok]   语法检查 $(basename "$f")"
  else
    FAIL=$((FAIL+1)); echo "  [FAIL] 语法检查 $(basename "$f")"
  fi
done
for py in "$S"/vul_common.py "$S"/vul_config.py "$S"/nvd_search.py "$S"/../templates/poc-template.py "$PLUGIN_ROOT/hooks/guard-bash.py"; do
  if python3 -c 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")' "$py" 2>/dev/null; then
    PASS=$((PASS+1)); echo "  [ok]   python 语法 $(basename "$py")"
  else
    FAIL=$((FAIL+1)); echo "  [FAIL] python 语法 $(basename "$py")"
  fi
done
run "$S/delivery-check.sh" /nonexistent-dir-xyz
assert_rc "delivery-check 不存在目录 → 2" 2
run "$S/preflight.sh" --profile bogus
assert_rc "preflight 非法 profile → 2" 2
run "$S/verify-image.sh" img --probe bogus
assert_rc "verify-image 非法 probe → 2" 2
run "$S/export-image.sh"
assert_rc "export-image 缺 image → 2" 2
run "$S/analyze-image.sh"
assert_rc "analyze-image 缺 image → 2" 2
run "$S/run-app.sh"
assert_rc "run-app 缺 image → 2" 2

echo "== 2. config =="
assert_file "插件 config.json 存在" "$PLUGIN_ROOT/config.json"
run "$S/config.sh" get image_prefix
assert_rc "config get image_prefix → 0" 0
assert_out "image_prefix=topsec" "topsec"
cat > "$T/cfg_acme.json" <<'JSON'
{"image_prefix":"acme","forbidden_literals":[],"agent":{"max_subagents":5,
 "instructions":["You may launch up to 5 sub-agents, depending on the nature of the task."]}}
JSON
run env VUL_CONFIG="$T/cfg_acme.json" "$S/config.sh" get image_prefix
assert_out "自定义 image_prefix=acme" "acme"
run env VUL_CONFIG="$T/cfg_acme.json" "$S/config.sh" get agent.max_subagents
assert_out "自定义 agent.max_subagents=5" "5"
run env VUL_CONFIG="$T/cfg_acme.json" "$S/config.sh" show
assert_out "config show 含自指令" "You may launch up to 5 sub-agents"
run env VUL_CONFIG="$T/cfg_acme.json" "$S/config.sh" forbidden
assert_out "forbidden 默认跟随 image_prefix" "acme"
run "$S/config.sh" get expand.enabled
assert_out "expand.enabled 默认开启" "True"
run "$S/config.sh" get expand.max_candidates
assert_out "expand.max_candidates 默认 5" "5"
if python3 - "$PLUGIN_ROOT/config.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
e = d.get("expand") or {}
assert e.get("enabled") is True, e
assert e.get("max_candidates") == 5, e
assert "keyword={keyword}" in e.get("query_url", ""), e
assert "sortOrder=5" in e.get("query_url", "") and "sortDirection=2" in e.get("query_url", ""), e
assert e.get("same_product_only") is True and e.get("av_network_only") is True, e
PY
then PASS=$((PASS+1)); echo "  [ok]   插件 config.json expand 默认值"
else FAIL=$((FAIL+1)); echo "  [FAIL] 插件 config.json expand 默认值"; fi
cat > "$T/cfg_expand_bad.json" <<'JSON'
{"expand":{"enabled":"yes","max_candidates":999,"timeout_secs":0,"keyword":123}}
JSON
run env VUL_CONFIG="$T/cfg_expand_bad.json" "$S/config.sh" get expand.max_candidates
assert_out "expand.max_candidates 越界被钳制到 50" "50"
run env VUL_CONFIG="$T/cfg_expand_bad.json" "$S/config.sh" get expand.timeout_secs
assert_out "expand.timeout_secs 越界钳制到 1" "1"

echo "== 3. delivery-check 正例 =="
gen "$T/g_ok" "$CVE"
run "$S/delivery-check.sh" "$T/g_ok"
assert_rc "干净夹具 → 0" 0
assert_out "干净夹具打印 DELIVERY_CHECK: PASS" "DELIVERY_CHECK: PASS"

gen "$T/g_ghsa" "GHSA-abcd-1234-efgh"
run "$S/delivery-check.sh" "$T/g_ghsa"
assert_rc "GHSA 夹具 → 0" 0

gen "$T/g_vuln" "VULN-my-thing"
run "$S/delivery-check.sh" "$T/g_vuln"
assert_rc "VULN-* 夹具 → 0" 0

gen "$T/g_fail" "$CVE" -1 FAIL
run "$S/delivery-check.sh" "$T/g_fail"
assert_rc "FAIL 条目无 PCAP 也可通过结构门禁 → 0" 0

gen "$T/g_unv" "$CVE" -1 UNVERIFIED
run "$S/delivery-check.sh" "$T/g_unv"
assert_rc "UNVERIFIED 条目无 PCAP 可通过 → 0" 0

gen "$T/g_pcapng" "$CVE" 1 PASS pcapng
run "$S/delivery-check.sh" "$T/g_pcapng"
assert_rc "pcapng 夹具 → 0" 0
run "$S/vul_common.py" pcap-packets "$T/g_pcapng/evidence/CVE-2026-900001.pcap"
assert_rc "pcapng 解析包数 → 0" 0
assert_out "pcapng 解析出 1 包" "1"

echo "== 4. delivery-check 反例（对抗） =="
gen "$T/g_nomanifest" "$CVE"; rm "$T/g_nomanifest/MANIFEST.json"
run "$S/delivery-check.sh" "$T/g_nomanifest"
assert_rc "缺 MANIFEST.json → 1" 1

gen "$T/g_nopcap" "$CVE"; rm "$T/g_nopcap/evidence/CVE-2026-900001.pcap"
run "$S/delivery-check.sh" "$T/g_nopcap"
assert_rc "PASS 但 pcap 文件丢失 → 1" 1

gen "$T/g_stalesha" "$CVE"; printf 'X' >> "$T/g_stalesha/evidence/CVE-2026-900001.pcap"
run "$S/delivery-check.sh" "$T/g_stalesha"
assert_rc "pcap 被改动导致 SHA256SUMS 过期 → 1" 1

gen "$T/g_zpack" "$CVE" 0
run "$S/delivery-check.sh" "$T/g_zpack"
assert_rc "0 帧 pcap（PASS）→ 1" 1

gen "$T/g_pkmismatch" "$CVE"; python3 - "$T/g_pkmismatch/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0]["pcap_packets"] = 999
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_pkmismatch"
assert_rc "manifest 包数与实际不一致 → 1" 1

gen "$T/g_noverified" "$CVE"; python3 - "$T/g_noverified/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0].pop("verified_at", None)
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_noverified"
assert_rc "PASS 缺 verified_at → 1" 1

gen "$T/g_nononce" "$CVE"; python3 - "$T/g_nononce/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0].pop("nonce", None)
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_nononce"
assert_rc "PASS 缺 nonce → 1" 1

gen "$T/g_badnonce" "$CVE"; python3 - "$T/g_badnonce/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0]["nonce"] = "RV-NOT-IN-PCAP"
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_badnonce"
assert_rc "nonce 不在 PCAP 中 → 1" 1

gen "$T/g_nodigest" "$CVE"; python3 - "$T/g_nodigest/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["image"]["digest"] = ""
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_nodigest"
assert_rc "缺 image.digest → 1" 1

gen "$T/g_notitle" "$CVE"; python3 - "$T/g_notitle/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0]["title"] = ""
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_notitle"
assert_rc "缺 title → 1" 1

gen "$T/g_repmismatch" "$CVE"; printf '# x\n\n**复现结果：FAIL**\n' > "$T/g_repmismatch/REPORT-CVE-2026-900001.md"
run "$S/delivery-check.sh" "$T/g_repmismatch"
assert_rc "报告 verdict 与 MANIFEST 不一致 → 1" 1

gen "$T/g_repph" "$CVE"; printf '# CVE-XXXX-XXXXX\n\n**复现结果：PASS | FAIL | UNVERIFIED**\n' > "$T/g_repph/REPORT-CVE-2026-900001.md"
run "$S/delivery-check.sh" "$T/g_repph"
assert_rc "报告残留模板占位符 → 1" 1

gen "$T/g_topsec" "$CVE"; echo "note: topsec appears here" >> "$T/g_topsec/REPORT-CVE-2026-900001.md"
run "$S/delivery-check.sh" "$T/g_topsec"
assert_rc "文档含敏感字面量 topsec → 1" 1
run env DELIVERY_ALLOW_FORBIDDEN=1 "$S/delivery-check.sh" "$T/g_topsec"
assert_rc "DELIVERY_ALLOW_FORBIDDEN=1 经同意放行 → 0" 0
run env DELIVERY_ALLOW_TOPSEC=1 "$S/delivery-check.sh" "$T/g_topsec"
assert_rc "旧变量 DELIVERY_ALLOW_TOPSEC=1 兼容 → 0" 0
run env VUL_CONFIG="$T/cfg_acme.json" "$S/delivery-check.sh" "$T/g_topsec"
assert_rc "自定义 forbidden=acme 时 topsec 不再被拦 → 0" 0

gen "$T/g_log" "$CVE"; echo log > "$T/g_log/dumpcap.log"
run "$S/delivery-check.sh" "$T/g_log"
assert_rc "残留 .log → 1" 1

gen "$T/g_hidden" "$CVE"; echo SECRET=1 > "$T/g_hidden/.env"
run "$S/delivery-check.sh" "$T/g_hidden"
assert_rc "隐藏项残留（.env）→ 1" 1

gen "$T/g_docker" "$CVE"; mkdir "$T/g_docker/docker"; echo "FROM scratch" > "$T/g_docker/docker/Dockerfile"
run "$S/delivery-check.sh" "$T/g_docker"
assert_rc "残留 docker/ 目录 → 1" 1

gen "$T/g_unreg" "$CVE"; cp "$T/g_unreg/poc/$LOW.py" "$T/g_unreg/poc/cve-2026-900002.py"
run "$S/delivery-check.sh" "$T/g_unreg"
assert_rc "磁盘上有未登记 ID 的 POC → 1" 1

gen "$T/g_crosswire" "$CVE"; python3 - "$T/g_crosswire/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0]["poc"] = "poc/cve-2026-900002.py"
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
cp "$T/g_crosswire/poc/$LOW.py" "$T/g_crosswire/poc/cve-2026-900002.py"
run "$S/delivery-check.sh" "$T/g_crosswire"
assert_rc "manifest 引用别的 ID 文件 → 1" 1

gen "$T/g_syntax" "$CVE"; printf 'def broken(:\n' > "$T/g_syntax/poc/$LOW.py"
run "$S/delivery-check.sh" "$T/g_syntax"
assert_rc "POC 语法错误 → 1" 1

gen "$T/g_noverdict" "$CVE"; printf 'print("hello")\n' > "$T/g_noverdict/poc/$LOW.py"
run "$S/delivery-check.sh" "$T/g_noverdict"
assert_rc "POC 缺 REPRO_VERDICT 协议 → 1" 1

gen "$T/g_pcapsum" "$CVE"; echo x > "$T/g_pcapsum/evidence/CVE-2026-900001.pcap.sha256"
run "$S/delivery-check.sh" "$T/g_pcapsum"
assert_rc "残留 .pcap.sha256 → 1" 1

gen "$T/g_badmd" "$CVE"; echo notes > "$T/g_badmd/notes.md"
run "$S/delivery-check.sh" "$T/g_badmd"
assert_rc "顶层非索引 md 缺 ID → 1" 1

gen "$T/g_cvedir" "$CVE"; mkdir "$T/g_cvedir/CVE-2026-900001"
run "$S/delivery-check.sh" "$T/g_cvedir"
assert_rc "目录名含 ID → 1" 1

echo "== 5. repro-verify（严格判读 + nonce 绑定 + 证据校验） =="
gen "$T/rv_ok" "$CVE"
rv() { run "$S/repro-verify.sh" "$@"; }
rv "$T/rv_ok/poc/$LOW.py" --cve "$CVE" --project "$T/rv_ok"
assert_rc "合法 PASS + 有效 PCAP + nonce → 0" 0
assert_out "输出哨兵 REPRO_VERIFY: PASS" "REPRO_VERIFY: PASS"

gen "$T/rv_badnonce" "$CVE"
run env _VUL_TEST_NONCE="RV-OTHER-NONCE-0002" "$S/repro-verify.sh" "$T/rv_badnonce/poc/$LOW.py" --cve "$CVE" --project "$T/rv_badnonce"
assert_rc "PCAP 不含本次 nonce → 1" 1
assert_out "判 FAIL" "REPRO_VERIFY: FAIL"

gen "$T/rv_failpass" "$CVE"
cat > "$T/rv_failpass/poc/$LOW.py" <<'PY'
print("REPRO_VERDICT: FAIL control failed (server echoed PASS)")
raise SystemExit(1)
PY
rv "$T/rv_failpass/poc/$LOW.py" --cve "$CVE" --project "$T/rv_failpass"
assert_rc "FAIL 证据含 PASS 字样不得翻转 → 1" 1
assert_out "仍判 FAIL" "REPRO_VERIFY: FAIL"
assert_not_out "不会误判 PASS" "REPRO_VERIFY: PASS"

gen "$T/rv_unv" "$CVE"
cat > "$T/rv_unv/poc/$LOW.py" <<'PY'
print("REPRO_VERDICT: UNVERIFIED not tested")
raise SystemExit(4)
PY
rv "$T/rv_unv/poc/$LOW.py" --cve "$CVE" --project "$T/rv_unv"
assert_rc "显式 UNVERIFIED → 4" 4
assert_out "哨兵 UNVERIFIED" "REPRO_VERIFY: UNVERIFIED"

gen "$T/rv_rc" "$CVE"
cat > "$T/rv_rc/poc/$LOW.py" <<'PY'
import sys
print("REPRO_VERDICT: PASS claims pass")
sys.exit(2)
PY
rv "$T/rv_rc/poc/$LOW.py" --cve "$CVE" --project "$T/rv_rc"
assert_rc "自称 PASS 但退出码 2 → 1" 1
assert_out "判 FAIL" "REPRO_VERIFY: FAIL"

gen "$T/rv_noev" "$CVE"
cat > "$T/rv_noev/poc/$LOW.py" <<'PY'
print("REPRO_VERDICT: PASS")
PY
rv "$T/rv_noev/poc/$LOW.py" --cve "$CVE" --project "$T/rv_noev"
assert_rc "PASS 无证据说明 → 1" 1

gen "$T/rv_noline" "$CVE"
cat > "$T/rv_noline/poc/$LOW.py" <<'PY'
print("nothing here")
PY
rv "$T/rv_noline/poc/$LOW.py" --cve "$CVE" --project "$T/rv_noline"
assert_rc "无协议行 → 4 UNVERIFIED" 4

gen "$T/rv_lower" "$CVE"
cat > "$T/rv_lower/poc/$LOW.py" <<'PY'
print("REPRO_VERDICT: pass lowercase")
PY
rv "$T/rv_lower/poc/$LOW.py" --cve "$CVE" --project "$T/rv_lower"
assert_rc "小写 pass 不合协议 → 4" 4

gen "$T/rv_nopcap" "$CVE"; rm "$T/rv_nopcap/evidence/CVE-2026-900001.pcap" "$T/rv_nopcap/evidence/SHA256SUMS"
rv "$T/rv_nopcap/poc/$LOW.py" --cve "$CVE" --project "$T/rv_nopcap"
assert_rc "PASS 无可验证 PCAP → 1" 1

gen "$T/rv_stale" "$CVE"; printf 'X' >> "$T/rv_stale/evidence/CVE-2026-900001.pcap"
rv "$T/rv_stale/poc/$LOW.py" --cve "$CVE" --project "$T/rv_stale"
assert_rc "PASS 但 SHA256SUMS 过期 → 1" 1

gen "$T/rv_timeout" "$CVE"
cat > "$T/rv_timeout/poc/$LOW.py" <<'PY'
import time
print("REPRO_VERDICT: PASS too slow")
time.sleep(10)
PY
t0=$(date +%s)
rv "$T/rv_timeout/poc/$LOW.py" --cve "$CVE" --project "$T/rv_timeout" --timeout 1
t1=$(date +%s)
assert_rc "超时 → 1" 1
assert_out "判超时" "超时"
if [ $((t1 - t0)) -le 6 ]; then PASS=$((PASS+1)); echo "  [ok]   超时被及时打断（$((t1 - t0))s）"
else FAIL=$((FAIL+1)); echo "  [FAIL] 超时未及时打断（$((t1 - t0))s）"; fi

gen "$T/rv_json" "$CVE"
run "$S/repro-verify.sh" "$T/rv_json/poc/$LOW.py" --cve "$CVE" --project "$T/rv_json" --json
assert_rc "--json 模式 → 0" 0
if printf '%s' "$OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["verdict"]=="PASS" and d["pcap_packets"]==1 and len(d["pcap_sha256"])==64 and d.get("nonce")'; then
  PASS=$((PASS+1)); echo "  [ok]   --json 输出为合法 JSON 且字段正确"
else
  FAIL=$((FAIL+1)); echo "  [FAIL] --json 输出不可解析或字段错误"; printf '%s\n' "$OUT" | head -5
fi

gen "$T/rv_json2" "$CVE"
out_json=$("$S/repro-verify.sh" "$T/rv_json2/poc/$LOW.py" --cve "$CVE" --project "$T/rv_json2" --update-manifest --json 2>/dev/null)
json_rc=$?
if [ "$json_rc" -eq 0 ] && printf '%s' "$out_json" | python3 -c 'import json,sys; json.load(sys.stdin)'; then
  PASS=$((PASS+1)); echo "  [ok]   --json + --update-manifest stdout 仍为纯 JSON"
else
  FAIL=$((FAIL+1)); echo "  [FAIL] --json + --update-manifest stdout 被污染 (rc=$json_rc)"; printf '%s\n' "$out_json" | head -3
fi

gen "$T/rv_manifest" "$CVE"
python3 - "$T/rv_manifest/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0]["verdict"] = "UNVERIFIED"; m["cves"][0]["evidence"] = "old"
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/repro-verify.sh" "$T/rv_manifest/poc/$LOW.py" --cve "$CVE" --project "$T/rv_manifest" --update-manifest
assert_rc "--update-manifest → 0" 0
if python3 - "$T/rv_manifest/MANIFEST.json" "$TEST_NONCE" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
c = m["cves"][0]
assert c["verdict"] == "PASS" and c["pcap_packets"] == 1 and len(c["pcap_sha256"]) == 64, c
assert c.get("nonce") == sys.argv[2], c
assert c.get("verified_at"), c
PY
then PASS=$((PASS+1)); echo "  [ok]   manifest 已回写 verdict/pcap/nonce/verified_at"
else FAIL=$((FAIL+1)); echo "  [FAIL] manifest 未正确回写"; fi

echo "== 6. capture-pcap（参数校验 / 0 帧 fail-closed / 本地 lo 抓包 / 归档） =="
export CAPTURE_STATE_DIR="$T/capstate"
run "$S/capture-pcap.sh" start T1
assert_rc "start 不给 --port/--filter → 2" 2
run "$S/capture-pcap.sh" start "bad tag" --port 80
assert_rc "非法 tag → 2" 2
run "$S/capture-pcap.sh" start T1 --port 80 --filter "tcp port 80"
assert_rc "--port 与 --filter 同时给 → 2" 2

if [ "$(uname -s)" = "Linux" ] && timeout 5 dumpcap -D >/dev/null 2>&1; then
  PORTE=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
  run "$S/capture-pcap.sh" start T3 --iface lo --max-secs 30 --filter "tcp port 65534"
  assert_rc "start 0 流量过滤器 → 0" 0
  assert_out "start 哨兵含 nonce" "nonce="
  run "$S/capture-pcap.sh" stop T3
  assert_rc "stop 0 帧 → 1（fail-closed）" 1
  assert_out "0 帧输出 FAIL" "CAPTURE_PCAP: FAIL"
  run "$S/capture-pcap.sh" discard T3
  assert_rc "discard → 0" 0

  run "$S/capture-pcap.sh" start T2 --iface lo --max-secs 30 --filter "tcp port $PORTE"
  assert_rc "start 本地 lo 抓包 → 0" 0
  python3 - "$PORTE" <<'PY'
import socket, sys, threading, time
port = int(sys.argv[1])
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(1)
def serve():
    c, _ = srv.accept(); c.recv(64); c.sendall(b"world"); c.close()
t = threading.Thread(target=serve); t.start()
cl = socket.create_connection(("127.0.0.1", port), timeout=5)
cl.sendall(b"hello"); cl.recv(64); cl.close()
t.join(5); srv.close(); time.sleep(0.2)
PY
  run "$S/capture-pcap.sh" stop T2 --summary
  assert_rc "stop 有流量 → 0" 0
  assert_out "输出 CAPTURE_PCAP: OK" "CAPTURE_PCAP: OK packets="
  case "$OUT" in *"CAPTURE_PCAP: OK packets=0"*) FAIL=$((FAIL+1)); echo "  [FAIL] 捕获包数为 0";; esac
  assert_file "状态目录在 CAPTURE_STATE_DIR（不在 /tmp）" "$T/capstate/T2/capture.pcap"
  run "$S/capture-pcap.sh" archive T2 "$T/arch/evidence/CVE-2026-900009.pcap"
  assert_rc "archive → 0" 0
  assert_file "archive 生成 pcap" "$T/arch/evidence/CVE-2026-900009.pcap"
  assert_file "archive 生成 SHA256SUMS" "$T/arch/evidence/SHA256SUMS"
  assert_file "archive 生成 MAP.tsv" "$T/arch/evidence/MAP.tsv"
  if grep -q '^file.*nonce$' "$T/arch/evidence/MAP.tsv"; then
    PASS=$((PASS+1)); echo "  [ok]   MAP.tsv 含 nonce 列"
  else
    FAIL=$((FAIL+1)); echo "  [FAIL] MAP.tsv 缺 nonce 列"
  fi
  ( cd "$T/arch/evidence" && sha256sum -c SHA256SUMS >/dev/null 2>&1 )
  if [ $? -eq 0 ]; then PASS=$((PASS+1)); echo "  [ok]   SHA256SUMS 自验通过"
  else FAIL=$((FAIL+1)); echo "  [FAIL] SHA256SUMS 自验失败"; fi
  run "$S/capture-pcap.sh" discard T2
  assert_rc "discard T2 → 0" 0
  assert_no_file "state 目录已删除" "$T/capstate/T2"
else
  echo "  [skip] 非 Linux 或 dumpcap 不可用，跳过真实抓包用例（先跑 preflight.sh）"
fi
gen "$T/archsrc" "$CVE"
mkdir -p "$T/capstate/FAKE"
cp "$T/archsrc/evidence/CVE-2026-900001.pcap" "$T/capstate/FAKE/capture.pcap"
cat > "$T/capstate/FAKE/meta.json" <<'JSON'
{"tag":"FAKE","filter":"tcp port 80","iface":"lo","started_at":"2026-01-01T00:00:00Z","stopped_at":"2026-01-01T00:00:01Z","nonce":"RV-ARCHIVE-NONCE"}
JSON
run env CAPTURE_STATE_DIR="$T/capstate" "$S/capture-pcap.sh" archive FAKE "$T/arch2/evidence/CVE-2026-900002.pcap"
assert_rc "archive（状态目录预置）→ 0" 0
if grep -q 'RV-ARCHIVE-NONCE' "$T/arch2/evidence/MAP.tsv" 2>/dev/null; then
  PASS=$((PASS+1)); echo "  [ok]   MAP.tsv 记录 nonce"
else
  FAIL=$((FAIL+1)); echo "  [FAIL] MAP.tsv 未记录 nonce"
fi

# 端到端 mock 抓包（Linux；用 /proc 校验 dumpcap 进程名）：验证 repro-verify 一体化抓包 + nonce 绑定
if [ "$(uname -s)" = "Linux" ]; then
  MOCKCAP="$T/mockcap"; mkdir -p "$MOCKCAP"
  cat > "$MOCKCAP/dumpcap" <<'SH'
#!/bin/bash
if [ "${1:-}" = "-D" ]; then echo "1. mock0"; exit 0; fi
if [ "${1:-}" = "--version" ]; then echo "Dumpcap (Wireshark) 4.0.0 (mock)"; exit 0; fi
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -w) out="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done
echo "Capturing on 'mock0'"
trap 'if [ -n "${MOCK_MKPCAP:-}" ]; then python3 "$MOCK_MKPCAP" "$out" "${MOCK_NONCE_FILE:-}"; fi; exit 0' INT TERM
while :; do sleep 0.1; done
SH
  chmod +x "$MOCKCAP/dumpcap"
  cat > "$T/mkpcappy" <<'PY'
import struct, sys
out = sys.argv[1]
nonce = b""
try:
    nonce = open(sys.argv[2], "rb").read().strip()
except Exception:
    pass
payload = nonce + b" mock-capture"
with open(out, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    f.write(struct.pack("<IIII", 0, 0, len(payload), len(payload)))
    f.write(payload)
PY
  gen "$T/rv_mockcap" "$CVE" -1 PASS
  cat > "$T/rv_mockcap/poc/$LOW.py" <<'PY'
import os
nonce = os.environ.get("REPRO_NONCE", "")
if nonce and os.environ.get("MOCK_NONCE_FILE"):
    open(os.environ["MOCK_NONCE_FILE"], "w").write(nonce)
print("REPRO_VERDICT: PASS mock capture ok")
PY
  rm -f "$T/nonce_written"
  run env PATH="$MOCKCAP:$PATH" MOCK_MKPCAP="$T/mkpcappy" MOCK_NONCE_FILE="$T/nonce_written" \
    "$S/repro-verify.sh" "$T/rv_mockcap/poc/$LOW.py" --cve "$CVE" --project "$T/rv_mockcap" \
    --capture-port 23456 --max-secs 30 --update-manifest
  assert_rc "repro-verify --capture-port（mock dumpcap）→ 0" 0
  assert_out "输出 REPRO_VERIFY: PASS" "REPRO_VERIFY: PASS"
  assert_file "capture 模式归档 pcap" "$T/rv_mockcap/evidence/CVE-2026-900001.pcap"
  if python3 - "$T/rv_mockcap/MANIFEST.json" "$T/rv_mockcap/evidence/CVE-2026-900001.pcap" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); c = m["cves"][0]
assert c["verdict"] == "PASS" and c.get("nonce"), c
raw = open(sys.argv[2], "rb").read()
assert c["nonce"].encode() in raw, "nonce not in pcap"
PY
  then PASS=$((PASS+1)); echo "  [ok]   capture 模式 manifest nonce 与 PCAP 绑定"
  else FAIL=$((FAIL+1)); echo "  [FAIL] capture 模式 nonce 绑定异常"; fi
else
  echo "  [skip] 非 Linux，跳过 mock 抓包端到端用例"
fi

unset CAPTURE_STATE_DIR

echo "== 7. clean-delivery / status =="
gen "$T/cl" "$CVE"
mkdir -p "$T/cl/docker" "$T/cl/work"; echo "FROM scratch" > "$T/cl/docker/Dockerfile"; echo log > "$T/cl/work/build.log"
printf 'SECRET=1\n' > "$T/cl/.env"
run "$S/clean-delivery.sh" "$T/cl" --dry-run
assert_rc "clean-delivery --dry-run → 0" 0
assert_file "dry-run 不移动 docker/" "$T/cl/docker/Dockerfile"
run "$S/clean-delivery.sh" "$T/cl" --archive "$T/cl/arch"
assert_rc "归档目录放在项目内 → 2（拒绝）" 2
run "$S/clean-delivery.sh" "$T/cl" --archive "$T/cl_build"
assert_rc "clean-delivery 归档后门禁通过 → 0" 0
assert_out "输出 CLEAN_DELIVERY: PASS" "CLEAN_DELIVERY: PASS"
assert_no_file "docker/ 已移出项目" "$T/cl/docker"
assert_no_file "work/ 已移出项目" "$T/cl/work"
assert_no_file "隐藏 .env 已移出项目" "$T/cl/.env"
assert_file "归档保留 docker/Dockerfile" "$T/cl_build/docker/Dockerfile"
assert_file "归档保留 work/build.log" "$T/cl_build/work/build.log"
assert_file "归档保留 .env" "$T/cl_build/.env"

gen "$T/st_init" "$CVE"; rm "$T/st_init/MANIFEST.json"
run "$S/status.sh" "$T/st_init"
assert_rc "status 缺 MANIFEST → 1" 1
run "$S/status.sh" "$T/st_init" --init
assert_rc "status --init → 0" 0
assert_file "--init 生成 MANIFEST.json" "$T/st_init/MANIFEST.json"
if python3 - "$T/st_init/MANIFEST.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
assert m["schema"] == 1 and m["cves"][0]["verdict"] == "UNVERIFIED"
PY
then PASS=$((PASS+1)); echo "  [ok]   --init 骨架为 UNVERIFIED"
else FAIL=$((FAIL+1)); echo "  [FAIL] --init 骨架内容不对"; fi
run "$S/status.sh" "$T/st_init" --write-readme
assert_rc "status --write-readme → 0" 0
assert_out "status 输出表格" "| CVE | 结论 |"
if grep -q 'STATUS:BEGIN' "$T/st_init/README.md" 2>/dev/null; then PASS=$((PASS+1)); echo "  [ok]   README 写入 STATUS 区块"
else FAIL=$((FAIL+1)); echo "  [FAIL] README 未写入 STATUS 区块"; fi

gen "$T/st_bycve" "$CVE"; mkdir -p "$T/st_bycve/evidence/by-cve"
mv "$T/st_bycve/evidence/CVE-2026-900001.pcap" "$T/st_bycve/evidence/by-cve/"
mv "$T/st_bycve/evidence/SHA256SUMS" "$T/st_bycve/evidence/by-cve/"
rm "$T/st_bycve/MANIFEST.json"
run "$S/status.sh" "$T/st_bycve" --init
assert_rc "status --init（by-cve）→ 0" 0
if python3 - "$T/st_bycve/MANIFEST.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
c = m["cves"][0]
assert c.get("pcap") == "evidence/by-cve/CVE-2026-900001.pcap", c
PY
then PASS=$((PASS+1)); echo "  [ok]   --init 递归识别 by-cve pcap"
else FAIL=$((FAIL+1)); echo "  [FAIL] --init 未识别 by-cve pcap"; fi

gen "$T/st_order" "$CVE"
printf '<!-- STATUS:END -->\n<!-- STATUS:BEGIN -->\n' > "$T/st_order/README.md"
run "$S/status.sh" "$T/st_order" --write-readme
assert_rc "status --write-readme 标记顺序颠倒 → 0" 0
if [ "$(grep -c 'STATUS:BEGIN' "$T/st_order/README.md")" -eq 1 ] && [ "$(grep -c 'STATUS:END' "$T/st_order/README.md")" -eq 1 ]; then
  PASS=$((PASS+1)); echo "  [ok]   标记顺序颠倒后只保留一组 STATUS 区块"
else
  FAIL=$((FAIL+1)); echo "  [FAIL] 标记顺序颠倒后区块数量异常"
fi

echo "== 8. hooks guard（Bash 红线拦截） =="
guard() { OUT=$(printf '%s' "$1" | python3 "$PLUGIN_ROOT/hooks/guard-bash.py" 2>&1); RC=$?; }
guard '{"tool_name":"Bash","tool_input":{"command":"docker run --network host -it img"}}'
assert_rc "--network host → 拦截(2)" 2
guard '{"tool_name":"Bash","tool_input":{"command":"docker system prune -af"}}'
assert_rc "docker prune → 拦截(2)" 2
guard '{"tool_name":"Bash","tool_input":{"command":"sudo systemctl restart docker"}}'
assert_rc "sudo → 拦截(2)" 2
guard '{"tool_name":"Bash","tool_input":{"command":"iptables -F"}}'
assert_rc "iptables → 拦截(2)" 2
guard '{"tool_name":"Bash","tool_input":{"command":"tcpdump -i any port 80"}}'
assert_rc "tcpdump → 拦截(2)" 2
guard '{"tool_name":"Bash","tool_input":{"command":"CAPTURE_STATE_DIR=/tmp/x dumpcap -D"}}'
assert_rc "抓包状态 /tmp → 拦截(2)" 2
guard '{"tool_name":"Bash","tool_input":{"command":"docker ps && ip route show"}}'
assert_rc "docker ps / ip route show → 放行(0)" 0

echo "== 9. docker 脚本（mock / 用法） =="
MOCKBIN="$T/mockbin"; mkdir -p "$MOCKBIN"
cat > "$MOCKBIN/docker" <<'SH'
#!/bin/bash
case "${1:-}" in
  run) exit 0 ;;
  ps)
    if [ "${2:-}" = "-a" ]; then
      [ "${MOCK_PREEXIST:-0}" = "1" ] && printf 'app-name\n'
    else
      [ "${MOCK_RUNNING:-0}" = "1" ] && printf 'app-name\n'
    fi
    ;;
  port) [ "${MOCK_RUNNING:-0}" = "1" ] && printf '80/tcp -> 0.0.0.0:32768\n'; true ;;
  inspect) [ "${MOCK_RUNNING:-0}" = "1" ] && printf 'running\n' || printf 'exited\n' ;;
  logs) printf 'boom: container exited\n' >&2 ;;
  *) exit 0 ;;
esac
SH
chmod +x "$MOCKBIN/docker"
run env PATH="$MOCKBIN:$PATH" MOCK_RUNNING=0 "$S/run-app.sh" fakeimg app-name
assert_rc "run-app 容器启动即退出 → 1" 1
assert_out "run-app 输出 FAIL" "RUN_APP: FAIL"
run env PATH="$MOCKBIN:$PATH" MOCK_RUNNING=1 "$S/run-app.sh" fakeimg app-name
assert_rc "run-app 容器运行中 → 0" 0
assert_out "run-app 输出 OK" "RUN_APP: OK"

# verify-image 用 mock docker + mock curl
MOCKV="$T/mockv"; mkdir -p "$MOCKV"; MVSTATE="$T/mockv-state"; mkdir -p "$MVSTATE"
cat > "$MOCKV/docker" <<'SH'
#!/bin/bash
state="${MOCK_STATE:-/tmp/mockstate}"
case "${1:-}" in
  run)
    shift; name=""
    while [ $# -gt 0 ]; do
      case "$1" in --name) name="$2"; shift 2 ;; *) shift ;; esac
    done
    [ -n "$name" ] && echo "$name" > "$state/name"
    exit 0 ;;
  ps) [ -f "$state/name" ] && cat "$state/name"; exit 0 ;;
  port) echo "0.0.0.0:32768"; exit 0 ;;
  logs) exit 0 ;;
  rm) rm -f "$state/name"; exit 0 ;;
  *) exit 0 ;;
esac
SH
cat > "$MOCKV/curl" <<'SH'
#!/bin/bash
out=""; w=""; has_o=0
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; has_o=1; shift 2 ;;
    -w) w="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ "$has_o" = "1" ]; then
  [ "$out" != "/dev/null" ] && printf '%s' "${MOCK_BODY:-}" > "$out"
  [ -n "$w" ] && printf '%s' "${MOCK_CODE:-200}"
  exit 0
fi
printf '%s' "${MOCK_BODY:-}"
SH
chmod +x "$MOCKV/docker" "$MOCKV/curl"
run env PATH="$MOCKV:$PATH" MOCK_STATE="$MVSTATE" MOCK_CODE=200 MOCK_BODY="<html><title>OK</title>hello</html>" \
  "$S/verify-image.sh" fakeimg --port 80 --expect-title hello --wait 3
assert_rc "verify-image 200 + 关键字 → 0" 0
assert_out "verify-image 输出 PASS" "VERIFY_IMAGE: PASS"
rm -f "$MVSTATE/name"
run env PATH="$MOCKV:$PATH" MOCK_STATE="$MVSTATE" MOCK_CODE=302 MOCK_BODY="redirect" \
  "$S/verify-image.sh" fakeimg --path /admin --expect-code 302 --wait 3
assert_rc "verify-image --expect-code 302 → 0" 0
rm -f "$MVSTATE/name"
run env PATH="$MOCKV:$PATH" MOCK_STATE="$MVSTATE" MOCK_CODE=500 MOCK_BODY="err" \
  "$S/verify-image.sh" fakeimg --wait 3
assert_rc "verify-image 500 期望 200 → 1" 1

# export-image 用 mock docker（load 前后 ID 不同 = 不一致）
MOCKE="$T/mocke"; mkdir -p "$MOCKE" "$T/payloaddir"
echo payload > "$T/payloaddir/payload"
cat > "$MOCKE/docker" <<'SH'
#!/bin/bash
if [ "${1:-}" = "image" ] && [ "${2:-}" = "inspect" ]; then
  case "$*" in
    *RepoTags*) echo "topsec/app:1.0" ;;
    *".Id"*)
      if [ -f "${MOCK_LOADED:-/nonexistent}" ]; then echo "${MOCK_ID2}"; else echo "${MOCK_ID1}"; fi ;;
    *".Size"*) echo "1000" ;;
    *) echo "" ;;
  esac
  exit 0
fi
if [ "${1:-}" = "save" ]; then
  shift; out=""
  while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; *) shift ;; esac; done
  [ -n "$out" ] || exit 1
  tar -cf "$out" -C "$MOCK_PAYLOAD_DIR" payload
  exit 0
fi
if [ "${1:-}" = "load" ]; then
  [ -n "${MOCK_LOADED:-}" ] && touch "$MOCK_LOADED"
  echo "Loaded image: topsec/app:1.0"
  exit 0
fi
exit 0
SH
chmod +x "$MOCKE/docker"
IDA="sha256:$(printf 'a%.0s' $(seq 1 64))"
IDB="sha256:$(printf 'b%.0s' $(seq 1 64))"
run env PATH="$MOCKE:$PATH" MOCK_LOADED="$T/loaded_1" MOCK_PAYLOAD_DIR="$T/payloaddir" \
  MOCK_ID1="$IDA" MOCK_ID2="$IDB" "$S/export-image.sh" topsec/app:1.0 "$T/exportout" name
assert_rc "export-image load 后镜像 ID 不一致 → 1" 1
assert_out "报镜像 ID 不一致" "镜像 ID 不一致"
run env PATH="$MOCKE:$PATH" MOCK_LOADED="$T/loaded_2" MOCK_PAYLOAD_DIR="$T/payloaddir" \
  MOCK_ID1="$IDA" MOCK_ID2="$IDA" "$S/export-image.sh" topsec/app:1.0 "$T/exportout2" name
assert_rc "export-image load 后镜像 ID 一致 → 0" 0
assert_out "export-image 输出 PASS" "EXPORT_IMAGE: PASS"

echo "== 10. preflight 输出哨兵 =="
run "$S/preflight.sh" --profile image
assert_out "preflight 打印哨兵" "PREFLIGHT:"

echo "== 11. nvd-search 扩展检索（fixture 离线） =="
mkdir -p "$T/nvdfix"
python3 - "$T/nvdfix" <<'PY'
import json, os, sys
d = sys.argv[1]
seed_id = "CVE-2026-900001"
AV_N = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
AV_A = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

def mk(cid, product="dir-816l_firmware", version="2.06b01",
       vector=AV_N, score=9.8, published="2026-01-05T10:00:00.000",
       status="Analyzed", rng=None):
    cve = {"id": cid, "published": published, "vulnStatus": status,
           "descriptions": [{"lang": "en", "value": f"Noise {product} {version}"}]}
    if vector is not None:
        cve["metrics"] = {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": "CRITICAL", "vectorString": vector}}]}
    cm = {"vulnerable": True,
          "criteria": f"cpe:2.3:o:dlink:{product}:{version}:*:*:*:*:*:*:*"}
    if rng:
        cm.update(rng)
    cve["configurations"] = [{"nodes": [{"operator": "OR", "cpeMatch": [cm]}]}]
    return {"cve": cve}

records = [
    mk("CVE-2026-910001", published="2026-01-05T10:00:00.000"),
    mk("CVE-2026-910002", version="*", published="2026-01-09T10:00:00.000",
       rng={"versionStartIncluding": "2.00", "versionEndIncluding": "2.06b01"}),
    mk("CVE-2026-910003", version="2.06b02", published="2026-01-04T10:00:00.000"),
    mk("CVE-2026-910004", version="*", published="2026-01-08T10:00:00.000"),
    mk("CVE-2026-910005", vector=AV_A, published="2026-01-06T10:00:00.000"),
    mk("CVE-2026-910006", vector=None, published="2026-01-07T10:00:00.000"),
    mk("CVE-2026-910007", product="dir-300_firmware", published="2026-01-02T10:00:00.000"),
    mk("CVE-2026-910008", published="2026-01-01T10:00:00.000", status="Rejected"),
    mk("CVE-2026-910009", published="2026-01-10T10:00:00.000"),
    mk("CVE-2026-910010", published="2026-01-03T10:00:00.000"),
    mk("CVE-2026-910011", published="2026-01-07T10:00:00.000"),
    mk("CVE-2026-910012", published="2026-01-01T12:00:00.000"),
    mk("CVE-2026-910099", published="2026-12-31T10:00:00.000"),
]
seed = mk(seed_id, published="2025-12-01T00:00:00.000")
search_items = [seed, records[12], records[8], records[10], records[11], records[6],
                records[7], records[5], records[4], records[2], records[3], records[1],
                records[0], records[9]]
json.dump({"vulnerabilities": search_items},
          open(os.path.join(d, "search.json"), "w"), indent=2)
json.dump({"vulnerabilities": [seed]},
          open(os.path.join(d, "seed.json"), "w"), indent=2)
json.dump({"vulnerabilities": []},
          open(os.path.join(d, "empty.json"), "w"), indent=2)
open(os.path.join(d, "empty.html"), "w").write("<html><body>No results</body></html>")
web_ids = ["CVE-2026-910007", "CVE-2026-910005", "CVE-2026-910004",
           "CVE-2026-910002", "CVE-2026-910001", "CVE-2026-910003",
           "CVE-2026-910006", "CVE-2026-910008", "CVE-2026-910009",
           "CVE-2026-910012", "CVE-2026-910010", "CVE-2026-910011",
           "cve-2026-910013", "CVE-2026-910001", seed_id]
parts = ["<html><body>"]
for i, cid in enumerate(web_ids):
    href = f"/vuln/detail/{cid}" if i % 2 == 0 else f"https://nvd.nist.gov/vuln/detail/{cid}?x=1"
    parts.append(f'<a href="{href}">{cid}</a>')
parts.append('<a href="https://example.com/vuln/detail/CVE-2026-910098">external</a>')
parts.append("</body></html>")
open(os.path.join(d, "search.html"), "w").write("\n".join(parts))
PY

gen "$T/nvdproj" "$CVE"
python3 - "$T/nvdproj/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]
m = json.load(open(p, encoding="utf-8"))
m["software"] = "D-Link DIR-816L"
m["version"] = "2.06b01"
m["cves"].append({"id": "CVE-2026-910009", "title": "existing", "verdict": "FAIL",
                  "evidence": "existing", "poc": "poc/x.py", "report": "REPORT-x.md"})
json.dump(m, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY

NFX() {
  env VUL_NVD_FIXTURE_HTML="$T/nvdfix/search.html" \
      VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
      VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" "$@"
}
check_py() {
  local desc="$1" code="$2" data="$3"
  if printf '%s' "$data" | python3 -c "$code" 2>/dev/null; then
    PASS=$((PASS+1)); echo "  [ok]   $desc"
  else
    FAIL=$((FAIL+1)); echo "  [FAIL] $desc"
    printf '%s\n' "$data" | head -c 500 | sed 's/^/         /'; echo
  fi
}

cat > "$T/cfg_expand_off.json" <<'JSON'
{"expand":{"enabled":false}}
JSON
run env VUL_CONFIG="$T/cfg_expand_off.json" "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "expand.enabled=false → 0 SKIPPED" 0
assert_out "SKIPPED disabled 哨兵" "NVD_SEARCH: SKIPPED disabled"

run "$S/nvd-search.sh" --seed GHSA-abcd-1234-efgh
assert_rc "非 CVE 种子 → 2" 2

cat > "$T/cfg_expand_noph.json" <<'JSON'
{"expand":{"query_url":"https://nvd.nist.gov/vuln/search?keyword=fixed"}}
JSON
run env VUL_CONFIG="$T/cfg_expand_noph.json" VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "query_url 缺占位符 → 2" 2
assert_out "提示缺少占位符" "占位符"

cat > "$T/cfg_expand_badhost.json" <<'JSON'
{"expand":{"query_url":"https://evil.example/vuln/search?keyword={keyword}"}}
JSON
run env VUL_CONFIG="$T/cfg_expand_badhost.json" VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "非白名单 host → 1 FAIL" 1
assert_out "提示 host 白名单" "白名单"

run "$S/nvd-search.sh" --seed "$CVE" --write-doc "$T/nvdproj/docs/wrong-name.md"
assert_rc "--write-doc 文件名不含种子 ID → 2" 2

JSON_OUT=$(NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json \
  --out "$T/nvdproj/work/nvd-search.json" \
  --write-doc "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md" 2>/dev/null)
JRC=$?
if [ "$JRC" -ne 0 ]; then
  FAIL=$((FAIL+1)); echo "  [FAIL] nvd-search --json 完整运行 (rc=$JRC)"
  printf '%s\n' "$JSON_OUT" | head -c 500 | sed 's/^/         /'; echo
else
  PASS=$((PASS+1)); echo "  [ok]   nvd-search --json 完整运行"
fi
check_py "纯 JSON 且筛选/优先级/上限/原因全部正确" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["channel"] == "web", d
assert d["keyword"] == "dir-816l", d
assert d["keyword_source"] == "cpe", d
assert "keyword=dir-816l" in d["query_url"], d["query_url"]
assert "sortOrder=5" in d["query_url"] and "sortDirection=2" in d["query_url"], d["query_url"]
assert d["total_found"] == 14, d["total_found"]
assert len(d["candidates"]) == 13, len(d["candidates"])
assert d["selected"] == ["CVE-2026-910002","CVE-2026-910001","CVE-2026-910012",
                         "CVE-2026-910010","CVE-2026-910011"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert "CVE-2026-910099" not in by, "api-only ID leaked into web channel"
assert "CVE-2026-900001" not in by, "seed listed as candidate"
assert by["CVE-2026-910007"]["reason"] == "other-product"
assert by["CVE-2026-910005"]["reason"] == "av-not-network"
assert by["CVE-2026-910003"]["reason"] == "version-mismatch"
assert by["CVE-2026-910006"]["reason"] == "no-cvss"
assert by["CVE-2026-910008"]["reason"] == "rejected"
assert by["CVE-2026-910009"]["reason"] == "already-present"
assert by["CVE-2026-910013"]["reason"] == "no-api-record"
assert by["CVE-2026-910004"]["reason"] == "over-limit"
assert by["CVE-2026-910004"]["priority"] == 2
assert by["CVE-2026-910004"]["version_match"] == "unknown"
assert by["CVE-2026-910002"]["version_match"] == "match"
assert by["CVE-2026-910002"]["reason"] == "same-product,av:N,version=match"
assert d["sentinel"] == "NVD_SEARCH: OK found=14 selected=5 channel=web keyword=dir-816l", d["sentinel"]
' "$JSON_OUT"

assert_file "--out 写出 JSON" "$T/nvdproj/work/nvd-search.json"
assert_file "--write-doc 写出候选文档" "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
run grep -F "CVE-2026-910013" "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
assert_rc "候选文档含跳过候选 ID（正文）" 0
run grep -F "over-limit" "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
assert_out "候选文档记录 over-limit 原因" "over-limit"

run NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "人类模式 → 0" 0
assert_out "人类模式末行 OK 哨兵" "NVD_SEARCH: OK found=14 selected=5 channel=web keyword=dir-816l"
assert_out "人类模式打印跳过原因" "version-mismatch"

KW_OUT=$(NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --keyword "D-Link DIR-816L" --json 2>/dev/null)
check_py "关键词 URL 编码（+ 号）且来源=arg" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK" and d["keyword_source"] == "arg", d
assert d["keyword"] == "D-Link DIR-816L", d
assert "keyword=D-Link+DIR-816L" in d["query_url"], d["query_url"]
' "$KW_OUT"

MAX_OUT=$(NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --max 2 --json 2>/dev/null)
check_py "--max 2 只选前 2 个匹配版本，其余 over-limit" '
import json, sys
d = json.load(sys.stdin)
assert d["selected"] == ["CVE-2026-910002","CVE-2026-910001"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-910012"]["reason"] == "over-limit", by["CVE-2026-910012"]
assert by["CVE-2026-910004"]["reason"] == "over-limit", by["CVE-2026-910004"]
assert d["sentinel"].startswith("NVD_SEARCH: OK found=14 selected=2 channel=web"), d["sentinel"]
' "$MAX_OUT"

API_OUT=$(env VUL_NVD_FIXTURE_HTML=- VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
check_py "网页失败降级 API keywordSearch（published 倒序）" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["channel"] == "api", d
assert d["selected"] == ["CVE-2026-910099","CVE-2026-910002","CVE-2026-910011",
                         "CVE-2026-910001","CVE-2026-910010"], d["selected"]
assert d["sentinel"].startswith("NVD_SEARCH: OK found=14 selected=5 channel=api keyword=dir-816l"), d["sentinel"]
' "$API_OUT"

run env VUL_NVD_FIXTURE_HTML="$T/nvdfix/empty.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/empty.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "零结果 → 0 EMPTY" 0
assert_out "EMPTY 哨兵" "NVD_SEARCH: EMPTY keyword=dir-816l"

run env -u VUL_NVD_FIXTURE_HTML -u VUL_NVD_FIXTURE_API_DETAIL -u VUL_NVD_FIXTURE_API_SEARCH \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --keyword dir-816l
assert_rc "双通道离线/不可用 → 1 FAIL" 1
assert_out "FAIL 哨兵（fail-open 由 agent 处理）" "NVD_SEARCH: FAIL"

cat > "$T/cfg_expand_relax.json" <<'JSON'
{"expand":{"same_product_only":false}}
JSON
RELAX_OUT=$(env VUL_CONFIG="$T/cfg_expand_relax.json" \
  VUL_NVD_FIXTURE_HTML="$T/nvdfix/search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
check_py "same_product_only=false 不做产品过滤（仍仅 AV:N）" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["selected"][0] == "CVE-2026-910007", d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-910007"]["reason"].startswith("product-unfiltered,av:N"), by["CVE-2026-910007"]
assert by["CVE-2026-910005"]["reason"] == "av-not-network", by["CVE-2026-910005"]
assert len(d["selected"]) == 5, d["selected"]
' "$RELAX_OUT"

# 多 CVE 交付 + 候选文档 + discovered_from 仍通过门禁（跳过 ID 只在正文）
gen "$T/g_multi" "$CVE"
gen "$T/g_multi2" "CVE-2026-910001"
cp "$T/g_multi2/poc/cve-2026-910001.py" "$T/g_multi/poc/"
cp "$T/g_multi2/REPORT-CVE-2026-910001.md" "$T/g_multi/"
cp "$T/g_multi2/evidence/CVE-2026-910001.pcap" "$T/g_multi/evidence/"
python3 - "$T/g_multi" "$T/g_multi2" <<'PY'
import hashlib, json, os, sys
t1, t2 = sys.argv[1], sys.argv[2]
m1 = json.load(open(os.path.join(t1, "MANIFEST.json"), encoding="utf-8"))
m2 = json.load(open(os.path.join(t2, "MANIFEST.json"), encoding="utf-8"))
e = dict(m2["cves"][0])
e["discovered_from"] = "CVE-2026-900001"
m1["cves"].append(e)
json.dump(m1, open(os.path.join(t1, "MANIFEST.json"), "w", encoding="utf-8"),
          ensure_ascii=False, indent=2)
ev = os.path.join(t1, "evidence")
lines = []
for fn in sorted(os.listdir(ev)):
    if fn.endswith(".pcap"):
        h = hashlib.sha256(open(os.path.join(ev, fn), "rb").read()).hexdigest()
        lines.append(f"{h}  {fn}")
open(os.path.join(ev, "SHA256SUMS"), "w").write("\n".join(lines) + "\n")
PY
mkdir -p "$T/g_multi/docs"
cat > "$T/g_multi/docs/CVE-2026-900001-nvd-candidates.md" <<'MD'
# CVE-2026-900001 —— NVD 关键词扩展检索
| CVE | 处理 | 原因 |
|---|---|---|
| CVE-2026-910001 | selected | same-product,av:N,version=match |
| CVE-2026-999999 | skipped | other-product |
MD
run "$S/delivery-check.sh" "$T/g_multi"
assert_rc "多 CVE + 候选文档 + discovered_from → 0" 0
assert_out "多 CVE 门禁 PASS" "DELIVERY_CHECK: PASS"

echo
TOTAL=$((PASS + FAIL))
if [ "$FAIL" -eq 0 ]; then
  echo "TESTS: PASS $PASS/$TOTAL"
  exit 0
fi
echo "TESTS: FAIL ($FAIL failed / $TOTAL total)"
exit 1

#!/bin/bash
# usage: run-tests.sh [--keep] [--help]
#
# vul kit 的回归 + 对抗性测试（不访问外网，不改宿主网络）。
# 覆盖：delivery-check 9 项门禁的正反例、repro-verify 严格判读/nonce 绑定/证据校验、
#       capture-pcap 参数/0 帧 fail-closed/本地 lo 抓包/归档、clean-delivery、status、
#       config、hooks guard、docker 脚本参数与 mock、pcapng 解析、--help 约定、
#       nvd-search 扩展检索（fixture 离线：筛选/优先级/上限/降级/幂等/文档）、
#       hunt 报告 CVE 提交规范校验（hunt-check）。
# 末行：TESTS: PASS n/n 或 TESTS: FAIL
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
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
unset VUL_NVD_FIXTURE_HTML VUL_NVD_FIXTURE_API_DETAIL VUL_NVD_FIXTURE_API_SEARCH NVD_API_KEY VUL_CVEORG_FIXTURE_SEARCH VUL_CVEORG_FIXTURE_DETAIL VUL_CVEORG_CACHE_TTL || true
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
  else FAIL=$((FAIL+1)); echo "  [FAIL] $desc (rc=$RC expected=$exp)"; printf '%s\n' "$OUT" | sed -n '1,20p' | sed 's/^/         /'; fi
}
assert_out() {
  local desc="$1" needle="$2"
  if printf '%s' "$OUT" | grep -Fq -- "$needle"; then PASS=$((PASS+1)); echo "  [ok]   $desc"
  else FAIL=$((FAIL+1)); echo "  [FAIL] $desc (output missing: $needle)"; printf '%s\n' "$OUT" | sed -n '1,20p' | sed 's/^/         /'; fi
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

img_digest = "sha256:" + "a" * 64
art_dir = d.rstrip("/") + "_artifacts"
os.makedirs(art_dir, exist_ok=True)
tar_raw = b"fixture-image-tar\x00" + b"x" * 128
with open(os.path.join(art_dir, "fixture-image-1.0.tar"), "wb") as f:
    f.write(tar_raw)
entry["verified_on"] = img_digest
m = {
    "schema": 1, "software": "fixture", "version": "1.0",
    "image": {
        "tag": "fixture:1.0", "digest": img_digest,
        "tar_sha256": hashlib.sha256(tar_raw).hexdigest(), "tar_bytes": len(tar_raw),
        "slimming": {
            "profile": "repro-rebuild", "before_bytes": 2048, "after_bytes": 1024,
            "methods": ["multi-stage-build"], "verified_digest": img_digest,
        },
    },
    "cves": [entry],
}
with open(os.path.join(d, "MANIFEST.json"), "w") as f:
    json.dump(m, f, ensure_ascii=False, indent=2)
PY
gen() { python3 "$T/gen_fixture.py" "$@"; }

CVE="CVE-2026-900001"
LOW="cve-2026-900001"

echo "== 1. 脚本 --help / bash -n / 用法约定 =="
for s in preflight delivery-check repro-verify capture-pcap verify-image firmware-verify export-image slim-audit run-app analyze-image clean-delivery status config nvd-search hunt-check hunt-plan-check brief-run; do
  run "$S/$s.sh" --help
  assert_rc "$s.sh --help 退出 0" 0
done
for s in preflight delivery-check repro-verify firmware-verify slim-audit clean-delivery status config brief-run; do
  OUT=$("$S/$s.sh" --help 2>&1)
  case "$OUT" in
    usage:*) PASS=$((PASS+1)); echo "  [ok]   $s.sh --help 输出 usage" ;;
    *) FAIL=$((FAIL+1)); echo "  [FAIL] $s.sh --help 输出为空/异常: $OUT" ;;
  esac
done
for f in "$S"/*.sh "$KIT_DIR/tests/run-tests.sh" "$PLUGIN_ROOT/hooks/guard-bash.sh" "$PLUGIN_ROOT/hooks/guard-bash.py"; do
  if bash -n "$f" 2>/dev/null || python3 -c 'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")' "$f" 2>/dev/null; then
    PASS=$((PASS+1)); echo "  [ok]   语法检查 $(basename "$f")"
  else
    FAIL=$((FAIL+1)); echo "  [FAIL] 语法检查 $(basename "$f")"
  fi
done
for py in "$S"/vul_common.py "$S"/vul_config.py "$S"/vulctl.py \
          "$S"/nvd_cache.py "$S"/nvd_http.py "$S"/nvd_parse.py \
          "$S"/nvd_policy.py "$S"/nvd_output.py "$S"/nvd_search.py \
          "$S"/cveorg_search.py \
          "$S"/hunt_report_check.py \
          "$S"/hunt_scope.py "$S"/hunt_evidence.py "$S"/hunt_probe.py \
          "$S"/hunt_plan_check.py "$S"/hunt_prior_art.py \
          "$SELF_DIR"/test_core.py "$S"/../templates/poc-template.py "$PLUGIN_ROOT/hooks/guard-bash.py"; do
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

echo "== 1b. core in-process 测试（pcap_probe / NVD 缓存 / 原子写 / 自动回写 / spawn） =="
run python3 "$SELF_DIR/test_core.py"
assert_rc "core in-process 测试 → 0" 0
assert_out "core 测试汇总 PASS" "CORE_TESTS: PASS"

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
run "$S/config.sh" get expand.cveorg_enabled
assert_out "expand.cveorg_enabled 默认开启" "True"
run "$S/config.sh" get expand.cveorg_search_url
assert_out "expand.cveorg_search_url 默认值" "https://www.cve.org/restapiv1/search"
run "$S/config.sh" get hunt.enabled
assert_out "hunt.enabled 默认开启" "True"
run "$S/config.sh" get hunt.subagents
assert_out "hunt.subagents 默认 4" "4"
cat > "$T/cfg_hunt.json" <<'JSON'
{"hunt":{"enabled":false,"subagents":2}}
JSON
run env VUL_CONFIG="$T/cfg_hunt.json" "$S/config.sh" get hunt.enabled
assert_out "自定义 hunt.enabled=false" "False"
run env VUL_CONFIG="$T/cfg_hunt.json" "$S/config.sh" get hunt.subagents
assert_out "自定义 hunt.subagents=2" "2"
cat > "$T/cfg_hunt_false.json" <<'JSON'
{"hunt":false}
JSON
run env VUL_CONFIG="$T/cfg_hunt_false.json" "$S/config.sh" get hunt.enabled
assert_out "hunt 布尔简写 false 等价 disabled" "False"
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
cat > "$T/cfg_badprefix.json" <<'JSON'
{"image_prefix":"../evil"}
JSON
run env VUL_CONFIG="$T/cfg_badprefix.json" "$S/config.sh" get image_prefix
assert_rc "非法 image_prefix（..）→ 1" 1
cat > "$T/cfg_world.json" <<'JSON'
{"image_prefix":"acme"}
JSON
chmod 666 "$T/cfg_world.json"
run env VUL_CONFIG="$T/cfg_world.json" "$S/config.sh" get image_prefix
assert_rc "world-writable 配置被拒绝 → 1" 1
chmod 644 "$T/cfg_world.json"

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
guard() { OUT=$(printf '%s' "$1" | "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1); RC=$?; }
guard_cmd() { OUT=$(python3 -c 'import json,sys; print(json.dumps({"tool_name":"Bash","tool_input":{"command":sys.argv[1]}}))' "$1" | "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1); RC=$?; }
guard_write() { OUT=$(python3 -c 'import json,sys; print(json.dumps({"tool_name":sys.argv[1],"tool_input":{"file_path":sys.argv[2]}}))' "$1" "$2" | "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1); RC=$?; }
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
guard_cmd 'docker run --network "host" img'
assert_rc "引号 --network host → 拦截(2)" 2
guard_cmd "docker run --network 'host' img"
assert_rc "单引号 --network host → 拦截(2)" 2
guard_cmd 'docker run --network=host img'
assert_rc "--network=host → 拦截(2)" 2
guard_cmd "bash -c 'docker run --network host img'"
assert_rc "嵌套 bash -c 中的 --network host → 拦截(2)" 2
guard_cmd 'docker run --network "$NW" img'
assert_rc "动态 --network 值 → 拦截(2)" 2
guard_cmd 'docker run --privileged img'
assert_rc "--privileged → 拦截(2)" 2
guard_cmd 'docker run --cap-add=ALL img'
assert_rc "--cap-add → 拦截(2)" 2
guard_cmd 'docker run --pid=host img'
assert_rc "--pid=host → 拦截(2)" 2
guard_cmd 'docker run -v /var/run/docker.sock:/var/run/docker.sock img'
assert_rc "挂载 docker.sock → 拦截(2)" 2
guard_cmd 'docker run --mount type=bind,source=/var/run/docker.sock,target=/x img'
assert_rc "--mount docker.sock → 拦截(2)" 2
guard_cmd 'docker run -v /:/host img'
assert_rc "挂载 / → 拦截(2)" 2
guard_cmd 'docker run -v /etc:/etc img'
assert_rc "挂载 /etc → 拦截(2)" 2
guard_cmd 'd=docker; $d run -v /:/host img'
assert_rc "变量命令 + 挂载 / → 拦截(2)" 2
guard_cmd 'd=docker; $d run -v /etc:/etc img'
assert_rc "变量命令 + 挂载 /etc → 拦截(2)" 2
guard_cmd 'docker run --network bridge -v "$PWD/data:/data" img'
assert_rc "合法 docker run（bridge + 项目内挂载）→ 放行(0)" 0
guard_cmd 'echo hi > ~/.config/vul/config.json'
assert_rc "Bash 写 ~/.config/vul/config.json → 拦截(2)" 2
guard_cmd 'D=~/.config/vul; echo hi > $D/config.json'
assert_rc "Bash 变量路径写配置 → 拦截(2)" 2
guard_cmd 'cat ~/.config/vul/config.json'
assert_rc "Bash 只读配置文件 → 放行(0)" 0
guard_cmd 'VUL_CONFIG=/tmp/x delivery-check.sh proj'
assert_rc "内联 VUL_CONFIG → 拦截(2)" 2
guard_cmd 'env DELIVERY_ALLOW_FORBIDDEN=1 scripts/delivery-check.sh proj'
assert_rc "内联 DELIVERY_ALLOW_FORBIDDEN → 拦截(2)" 2
OUT=$(printf 'not-json' | "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1); RC=$?
assert_rc "hook 输入非法 JSON → 拦截(2)" 2
OUT=$(printf '' | "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1); RC=$?
assert_rc "hook 输入为空 → 拦截(2)" 2
guard '{"tool_name":"Read","tool_input":{"file_path":"/tmp/x"}}'
assert_rc "非 Bash/Write 工具 → 放行(0)" 0
guard_write Write "$XDG_CONFIG_HOME/vul/config.json"
assert_rc "Write 用户配置 → 拦截(2)" 2
guard_write Edit "$PLUGIN_ROOT/config.json"
assert_rc "Edit 插件配置 → 拦截(2)" 2
guard_write Write "$T/not-config.txt"
assert_rc "Write 普通文件 → 放行(0)" 0

# guard-bash.sh launcher: native first, Python fallback (VUL_FORCE_PYTHON=1).
# Newlines outside quotes are command separators; shlex used to drop them and
# let `docker ps\ndocker run --network host img` bypass the guard.
guard_launcher() {
  local pyflag="$1" payload="$2"
  if [ "$pyflag" = "python" ]; then
    OUT=$(printf '%s' "$payload" | VUL_FORCE_PYTHON=1 "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1); RC=$?
  else
    OUT=$(printf '%s' "$payload" | "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1); RC=$?
  fi
}
for _mode in native python; do
  guard_launcher "$_mode" '{"tool_name":"Bash","tool_input":{"command":"docker ps\ndocker run --network host img"}}'
  assert_rc "guard-bash.sh($_mode) 换行后危险命令 → 拦截(2)" 2
  guard_launcher "$_mode" '{"tool_name":"Bash","tool_input":{"command":"echo ok\nsudo reboot"}}'
  assert_rc "guard-bash.sh($_mode) 换行后 sudo → 拦截(2)" 2
  guard_launcher "$_mode" '{"tool_name":"Bash","tool_input":{"command":"echo ok\ncat ~/.config/vul/config.json"}}'
  assert_rc "guard-bash.sh($_mode) 换行后只读配置 → 放行(0)" 0
  guard_launcher "$_mode" "{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"echo 'line1\nline2'\"}}"
  assert_rc "guard-bash.sh($_mode) 引号内换行不当分隔符 → 放行(0)" 0
done
if grep -q 'guard-bash.sh' "$PLUGIN_ROOT/hooks/hooks.json"; then
  PASS=$((PASS+1)); echo "  [ok]   hooks.json 指向 guard-bash.sh 启动器"
else
  FAIL=$((FAIL+1)); echo "  [FAIL] hooks.json 未指向 guard-bash.sh 启动器"
fi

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

MPROJ="$T/mountproj"; mkdir -p "$MPROJ/data" "$T/outside"
echo hi > "$MPROJ/data/f.txt"
run_in_mount() { local d="$1"; shift; OUT=$(cd "$d" && env PATH="$MOCKBIN:$PATH" MOCK_RUNNING=1 "$@" 2>&1); RC=$?; }
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount data:/data
assert_rc "run-app 合法 --mount（cwd 内）→ 0" 0
assert_out "run-app 合法 --mount 输出 OK" "RUN_APP: OK"
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount data:/data:ro
assert_rc "run-app 合法 --mount :ro → 0" 0
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount /:/host
assert_rc "run-app --mount / → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount /etc:/etc
assert_rc "run-app --mount /etc → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount /var/run/docker.sock:/var/run/docker.sock
assert_rc "run-app --mount docker.sock → 2" 2
ln -s /etc "$MPROJ/evil"
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount evil:/etc
assert_rc "run-app --mount 符号链接逃逸 → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount ../outside:/x
assert_rc "run-app --mount 相对路径逃逸 → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount data:rel
assert_rc "run-app --mount 容器路径非绝对 → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount data:/
assert_rc "run-app --mount 容器路径为 / → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount data
assert_rc "run-app --mount 缺少冒号 → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount data:/data:z
assert_rc "run-app --mount 非法选项 → 2" 2
run_in_mount "$MPROJ" "$S/run-app.sh" fakeimg app-name --mount data:/data:
assert_rc "run-app --mount 空选项（末尾冒号）→ 2" 2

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
    *RepoTags*)
      if [[ "$*" == *".Id"* || "$*" == *".Size"* ]]; then
        if [ -f "${MOCK_LOADED:-/nonexistent}" ]; then id="${MOCK_ID2}"; else id="${MOCK_ID1}"; fi
        printf '%s|topsec/app:1.0|1000\n' "$id"
      else
        echo "topsec/app:1.0"
      fi ;;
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
  if [ -n "$out" ]; then
    tar -cf "$out" -C "$MOCK_PAYLOAD_DIR" payload
  else
    tar -cf - -C "$MOCK_PAYLOAD_DIR" payload
  fi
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
assert_no_file "export-image 校验失败不发布最终 tar" "$T/exportout/name.tar"
assert_no_file "export-image 校验失败不留下 .sha256" "$T/exportout/name.tar.sha256"
run env PATH="$MOCKE:$PATH" MOCK_LOADED="$T/loaded_2" MOCK_PAYLOAD_DIR="$T/payloaddir" \
  MOCK_ID1="$IDA" MOCK_ID2="$IDA" "$S/export-image.sh" topsec/app:1.0 "$T/exportout2" name
assert_rc "export-image load 后镜像 ID 一致 → 0" 0
assert_out "export-image 输出 PASS" "EXPORT_IMAGE: PASS"
run env PATH="$MOCKE:$PATH" MOCK_LOADED="$T/loaded_2" MOCK_PAYLOAD_DIR="$T/payloaddir" \
  MOCK_ID1="$IDA" MOCK_ID2="$IDA" "$S/export-image.sh" topsec/app:1.0 "$T/exportout2" '../evil'
assert_rc "export-image 包名路径穿越 → 2" 2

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
seed_nocpe = mk(seed_id, published="2025-12-01T00:00:00.000")
seed_nocpe["cve"]["configurations"] = []
json.dump({"vulnerabilities": [seed_nocpe]},
          open(os.path.join(d, "seed_nocpe.json"), "w"), indent=2)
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

python3 - "$T/nvdfix" <<'PY'
import json, os, sys
d = sys.argv[1]
AV_N = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
AV_A = "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
AV_L = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
def cve(cid, published, desc, vector=AV_N, score=9.8, vendor="D-Link",
        product="DIR-816L", cpes=None, versions=None):
    if cpes is None:
        cpes = ["cpe:2.3:o:dlink:dir-816l_firmware:*:*:*:*:*:*:*:*"]
    if versions is None:
        versions = [{"version": "2.06b01", "status": "affected"}]
    return {
        "cveMetadata": {"cveId": cid, "state": "PUBLISHED",
                        "datePublished": published},
        "containers": {"cna": {
            "descriptions": [{"lang": "en", "value": desc}],
            "metrics": [{"cvssV3_1": {
                "baseScore": score, "baseSeverity": "CRITICAL",
                "vectorString": vector}}],
            "affected": [{"vendor": vendor, "product": product,
                          "cpes": cpes, "versions": versions}],
        }},
    }
seed = cve("CVE-2026-900001", "2025-12-01T00:00:00.000Z",
           "Seed D-Link DIR-816L fixture")
seed["containers"]["cna"]["cpeApplicability"] = [{"nodes": [{"negate": False,
    "cpeMatch": [{"vulnerable": True,
                  "criteria": "cpe:2.3:o:dlink:dir-816l_firmware:*:*:*:*:*:*:*:*",
                  "versionStartIncluding": "2.00",
                  "versionEndIncluding": "2.06b01"}]}]}]
json.dump(seed, open(os.path.join(d, "cveorg_seed.json"), "w"), indent=2)
search = {
    "searchMetadata": {"searchStatus": "ok"},
    "resultsTotal": 3,
    "data": [
        {"_id": "CVE-2026-920001", "_source": cve(
            "CVE-2026-920001", "2026-02-01T10:00:00.000Z",
            "New CVE.org dir-816l command injection")},
        {"_id": "CVE-2026-920002", "_source": cve(
            "CVE-2026-920002", "2026-02-02T10:00:00.000Z",
            "New CVE.org dir-816l adjacent", vector=AV_A, score=5.0)},
        {"_id": "CVE-2026-910001", "_source": cve(
            "CVE-2026-910001", "2026-02-03T10:00:00.000Z",
            "Conflicting CVE.org view of NVD record", vector=AV_L, score=5.0,
            vendor="Other", product="Other",
            cpes=["cpe:2.3:o:other:other:*:*:*:*:*:*:*:*"],
            versions=[{"version": "1.0", "status": "affected"}])},
    ],
}
json.dump(search, open(os.path.join(d, "cveorg_search.json"), "w"), indent=2)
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

# 应用关键词回退 fixture：TOTOLINK X6000R（种子无 NVD 记录/无 CPE 时按应用搜索）
python3 - "$T/nvdfix" <<'PY'
import json, os, sys
d = sys.argv[1]
AV_N = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
def mk(cid, vendor, product, version, desc, published):
    return {"cve": {
        "id": cid, "published": published, "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": desc}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": AV_N}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{
            "vulnerable": True,
            "criteria": f"cpe:2.3:o:{vendor}:{product}:{version}:*:*:*:*:*:*:*"}]}]}],
    }}
items = [
    mk("CVE-2026-960001", "totolink", "x6000r_firmware", "1.0.0",
       "TOTOLINK X6000R command injection", "2026-02-01T10:00:00.000"),
    mk("CVE-2026-960002", "totolink", "x5000r_firmware", "1.0.0",
       "TOTOLINK X5000R command injection", "2026-02-02T10:00:00.000"),
    mk("CVE-2026-960003", "dlink", "dir-816l_firmware", "2.06b01",
       "D-Link DIR-816L issue", "2026-02-03T10:00:00.000"),
]
json.dump({"vulnerabilities": items},
          open(os.path.join(d, "totolink_search.json"), "w"), indent=2)
json.dump({"vulnerabilities": []},
          open(os.path.join(d, "detail_missing.json"), "w"), indent=2)
html = ["<html><body>"]
for it in items:
    cid = it["cve"]["id"]
    html.append(f'<a href="/vuln/detail/{cid}">{cid}</a>')
html.append("</body></html>")
open(os.path.join(d, "totolink_search.html"), "w").write("\n".join(html))
PY

cat > "$T/cfg_expand_off.json" <<'JSON'
{"expand":{"enabled":false}}
JSON
run env VUL_CONFIG="$T/cfg_expand_off.json" "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "expand.enabled=false → 0 SKIPPED" 0
assert_out "SKIPPED disabled 哨兵" "NVD_SEARCH: SKIPPED disabled"

cat > "$T/cfg_expand_false_bool.json" <<'JSON'
{"expand": false}
JSON
run env VUL_CONFIG="$T/cfg_expand_false_bool.json" "$S/config.sh" get expand.enabled
assert_out "expand:false 简写解析为 False" "False"
run env VUL_CONFIG="$T/cfg_expand_false_bool.json" "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "expand:false 简写 → 0 SKIPPED" 0
assert_out "expand:false 简写 SKIPPED disabled" "NVD_SEARCH: SKIPPED disabled"

cat > "$T/cfg_expand_badtype.json" <<'JSON'
{"expand": "off"}
JSON
run env VUL_CONFIG="$T/cfg_expand_badtype.json" "$S/config.sh" get expand.enabled
assert_rc "expand 非对象/布尔 → 1" 1

cat > "$T/cfg_expand_badenabled.json" <<'JSON'
{"expand": {"enabled": "maybe"}}
JSON
run env VUL_CONFIG="$T/cfg_expand_badenabled.json" "$S/config.sh" get expand.enabled
assert_out "expand.enabled 非法值 fail-closed 为 False" "False"

run "$S/nvd-search.sh" --seed GHSA-abcd-1234-efgh
assert_rc "非 CVE 种子 → 2" 2

cat > "$T/cfg_expand_noph.json" <<'JSON'
{"expand":{"query_url":"https://nvd.nist.gov/vuln/search?keyword=fixed"}}
JSON
run env VUL_CONFIG="$T/cfg_expand_noph.json" VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "query_url 缺占位符 → 2" 2
assert_out "提示缺少占位符" "占位符"

NOPH_JSON=$(env VUL_CONFIG="$T/cfg_expand_noph.json" VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
NOPH_RC=$?
if [ "$NOPH_RC" -eq 2 ]; then PASS=$((PASS+1)); echo "  [ok]   --json 用法错误仍返回 2"
else FAIL=$((FAIL+1)); echo "  [FAIL] --json 用法错误仍返回 2 (rc=$NOPH_RC)"; fi
check_py "--json 用法错误输出完整 JSON 失败对象" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "FAIL" and "error" in d and "sentinel" in d, d
assert d["sentinel"].startswith("NVD_SEARCH: FAIL"), d["sentinel"]
' "$NOPH_JSON"

cat > "$T/cfg_expand_badhost.json" <<'JSON'
{"expand":{"query_url":"https://evil.example/vuln/search?keyword={keyword}"}}
JSON
run env VUL_CONFIG="$T/cfg_expand_badhost.json" VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "非白名单 host → 1 FAIL" 1
assert_out "提示 host 白名单" "白名单"

run "$S/nvd-search.sh" --seed "$CVE" --write-doc "$T/nvdproj/docs/wrong-name.md"
assert_rc "--write-doc 文件名不含种子 ID → 2" 2

run NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" \
  --write-doc "$T/nvdproj/REPORT-CVE-2026-900001.md"
assert_rc "--write-doc 不能指向交付报告 → 2" 2
run NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" \
  --out "$T/nvdproj/MANIFEST.json"
assert_rc "--out 不能写出 work/ → 2" 2
assert_file "--out 被拒绝后 MANIFEST 仍在" "$T/nvdproj/MANIFEST.json"

NOCPE_OUT=$(env VUL_NVD_FIXTURE_HTML="$T/nvdfix/search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed_nocpe.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
NOCPE_RC=$?
if [ "$NOCPE_RC" -eq 0 ]; then PASS=$((PASS+1)); echo "  [ok]   种子无 CPE 回退应用关键词检索"
else FAIL=$((FAIL+1)); echo "  [FAIL] 种子无 CPE 回退应用关键词检索 (rc=$NOCPE_RC)"; fi
check_py "无 CPE 回退：manifest 关键词 + keyword-match + degraded=1" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["keyword"] == "D-Link DIR-816L", d
assert d["keyword_source"] == "manifest", d
assert d["degraded"] == "seed-cpe-unavailable", d
assert "keyword=D-Link+DIR-816L" in d["query_url"], d["query_url"]
assert d["selected"] == ["CVE-2026-910099","CVE-2026-910002","CVE-2026-910011",
                         "CVE-2026-910001","CVE-2026-910010"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-910007"]["reason"] == "other-product", by["CVE-2026-910007"]
assert by["CVE-2026-910002"]["reason"] == "keyword-match,av:N,version=match", by["CVE-2026-910002"]
assert d["sentinel"].endswith("degraded=1"), d["sentinel"]
assert any("回退按应用关键词" in w for w in d["warnings"]), d["warnings"]
' "$NOCPE_OUT"

# 无 CPE 且无任何应用关键词来源 → 保持 SKIPPED no-seed-cpe（不静默乱搜）
gen "$T/nvdnokw" "$CVE"
python3 - "$T/nvdnokw/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]
m = json.load(open(p, encoding="utf-8"))
m["software"] = "<产品>"
json.dump(m, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
run env VUL_NVD_FIXTURE_HTML="$T/nvdfix/search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed_nocpe.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdnokw"
assert_rc "无 CPE 且无应用关键词 → 0 SKIPPED" 0
assert_out "SKIPPED no-seed-cpe 哨兵（无关键词可回退）" "NVD_SEARCH: SKIPPED no-seed-cpe"

# 用户场景：CVE 来自 VulDB submission，NVD 无记录 → 先查 CVE，再按应用关键词 TOTOLINK X6000R 搜
gen "$T/nvdtoto" "CVE-2026-155294"
python3 - "$T/nvdtoto/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]
m = json.load(open(p, encoding="utf-8"))
m["software"] = "TOTOLINK X6000R"
m["version"] = "1.0.0"
json.dump(m, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
TOTO_OUT=$(env VUL_NVD_FIXTURE_HTML="$T/nvdfix/totolink_search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/detail_missing.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/totolink_search.json" \
  "$S/nvd-search.sh" --seed "CVE-2026-155294" --project "$T/nvdtoto" --json 2>/dev/null)
TOTO_RC=$?
if [ "$TOTO_RC" -eq 0 ]; then PASS=$((PASS+1)); echo "  [ok]   NVD 无种子记录时按应用关键词检索"
else FAIL=$((FAIL+1)); echo "  [FAIL] NVD 无种子记录时按应用关键词检索 (rc=$TOTO_RC)"; fi
check_py "TOTOLINK X6000R 回退：关键词编码/同产品过滤/排除无关产品" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["keyword"] == "TOTOLINK X6000R", d
assert d["keyword_source"] == "manifest", d
assert d["degraded"] == "seed-cpe-unavailable", d
assert "keyword=TOTOLINK+X6000R" in d["query_url"], d["query_url"]
assert d["selected"] == ["CVE-2026-960001"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-960001"]["reason"] == "keyword-match,av:N,version=match", by["CVE-2026-960001"]
assert by["CVE-2026-960002"]["reason"] == "other-product", by["CVE-2026-960002"]
assert by["CVE-2026-960003"]["reason"] == "other-product", by["CVE-2026-960003"]
assert any("NVD 无该种子记录" in w for w in d["warnings"]), d["warnings"]
assert d["sentinel"].startswith("NVD_SEARCH: OK found=3 selected=1 channel=web keyword=TOTOLINK X6000R"), d["sentinel"]
assert d["sentinel"].endswith("degraded=1"), d["sentinel"]
' "$TOTO_OUT"

# 显式 --keyword 在种子无 CPE 时必须生效（旧逻辑会在检索前直接 SKIPPED）
gen "$T/nvdtotoarg" "CVE-2026-155294"
python3 - "$T/nvdtotoarg/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]
m = json.load(open(p, encoding="utf-8"))
m["software"] = "D-Link DIR-816L"
m["version"] = "1.0.0"
json.dump(m, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
TOTO_ARG_OUT=$(env VUL_NVD_FIXTURE_HTML="$T/nvdfix/totolink_search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/detail_missing.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/totolink_search.json" \
  "$S/nvd-search.sh" --seed "CVE-2026-155294" --project "$T/nvdtotoarg" \
  --keyword "TOTOLINK X6000R" --json 2>/dev/null)
check_py "无 CPE 时 --keyword 优先于 MANIFEST.software" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["keyword"] == "TOTOLINK X6000R" and d["keyword_source"] == "arg", d
assert d["selected"] == ["CVE-2026-960001"], d["selected"]
assert d["degraded"] == "seed-cpe-unavailable", d
' "$TOTO_ARG_OUT"

# expand.keyword 配置在无 CPE 时同样生效（优先于 MANIFEST.software）
cat > "$T/cfg_expand_keyword.json" <<'JSON'
{"expand":{"keyword":"TOTOLINK X6000R"}}
JSON
TOTO_CFG_OUT=$(env VUL_CONFIG="$T/cfg_expand_keyword.json" \
  VUL_NVD_FIXTURE_HTML="$T/nvdfix/totolink_search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/detail_missing.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/totolink_search.json" \
  "$S/nvd-search.sh" --seed "CVE-2026-155294" --project "$T/nvdtotoarg" --json 2>/dev/null)
check_py "无 CPE 时 expand.keyword 优先于 MANIFEST.software" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["keyword"] == "TOTOLINK X6000R" and d["keyword_source"] == "config", d
assert d["selected"] == ["CVE-2026-960001"], d["selected"]
assert d["degraded"] == "seed-cpe-unavailable", d
' "$TOTO_CFG_OUT"

# 种子详情 API 获取失败（网络/解析）时仍继续关键词回退，并保留 warning
TOTO_ERR_OUT=$(env VUL_NVD_FIXTURE_HTML="$T/nvdfix/totolink_search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="-" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/totolink_search.json" \
  "$S/nvd-search.sh" --seed "CVE-2026-155294" --project "$T/nvdtoto" --json 2>/dev/null)
check_py "种子详情获取失败时继续应用关键词回退并保留 warning" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["keyword"] == "TOTOLINK X6000R" and d["keyword_source"] == "manifest", d
assert d["degraded"] == "seed-cpe-unavailable", d
assert d["selected"] == ["CVE-2026-960001"], d["selected"]
assert any("种子详情获取失败" in w for w in d["warnings"]), d["warnings"]
' "$TOTO_ERR_OUT"

gen "$T/nvdrec" "$CVE"
python3 - "$T/nvdrec/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]
m = json.load(open(p, encoding="utf-8"))
m["cves"][0]["discovered_from"] = "CVE-2026-0001"
json.dump(m, open(p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
PY
run NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdrec"
assert_rc "候选种子禁止递归扩展 → 0 SKIPPED" 0
assert_out "SKIPPED recursive-seed 哨兵" "NVD_SEARCH: SKIPPED recursive-seed"
REC_OUT=$(NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdrec" --allow-recursive --json 2>/dev/null)
check_py "--allow-recursive 显式放行候选种子" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
' "$REC_OUT"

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
assert d["total_found"] == 15, d["total_found"]
assert len(d["candidates"]) == 14, len(d["candidates"])
assert d["selected"] == ["CVE-2026-910099","CVE-2026-910002","CVE-2026-910011",
                         "CVE-2026-910001","CVE-2026-910010"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert "CVE-2026-910099" in by, "API enrichment ID must enter merged candidate pool"
assert by["CVE-2026-910099"]["decision"] == "selected", by["CVE-2026-910099"]
assert "CVE-2026-900001" not in by, "seed listed as candidate"
assert by["CVE-2026-910007"]["reason"] == "other-product"
assert by["CVE-2026-910005"]["reason"] == "av-not-network"
assert by["CVE-2026-910003"]["reason"] == "version-mismatch"
assert by["CVE-2026-910006"]["reason"] == "no-cvss"
assert by["CVE-2026-910008"]["reason"] == "rejected"
assert by["CVE-2026-910009"]["reason"] == "already-present"
assert by["CVE-2026-910013"]["reason"] == "no-api-record"
assert by["CVE-2026-910004"]["reason"] == "over-limit"
assert by["CVE-2026-910012"]["reason"] == "over-limit"
assert by["CVE-2026-910004"]["priority"] == 2
assert by["CVE-2026-910004"]["version_match"] == "unknown"
assert by["CVE-2026-910002"]["version_match"] == "match"
assert by["CVE-2026-910002"]["reason"] == "same-product,av:N,version=match"
assert d["sentinel"] == "NVD_SEARCH: OK found=15 selected=5 channel=web keyword=dir-816l", d["sentinel"]
' "$JSON_OUT"

assert_file "--out 写出 JSON" "$T/nvdproj/work/nvd-search.json"
if python3 - "$T/nvdproj/work/nvd-search.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
assert d.get("sentinel") == "NVD_SEARCH: OK found=15 selected=5 channel=web keyword=dir-816l", d.get("sentinel")
PY
then PASS=$((PASS+1)); echo "  [ok]   --out JSON 含 sentinel 字段"
else FAIL=$((FAIL+1)); echo "  [FAIL] --out JSON 含 sentinel 字段"; fi
assert_file "--write-doc 写出候选文档" "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
run grep -F "CVE-2026-910013" "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
assert_rc "候选文档含跳过候选 ID（正文）" 0
run grep -F "over-limit" "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
assert_out "候选文档记录 over-limit 原因" "over-limit"

printf '\n- REPRO-RESULT-KEEP-ME\n' >> "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" \
  --write-doc "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md" >/dev/null 2>&1
run grep -F "REPRO-RESULT-KEEP-ME" "$T/nvdproj/docs/CVE-2026-900001-nvd-candidates.md"
assert_rc "重跑候选文档保留复现结果节" 0

mkdir -p "$T/nvdproj2/docs"
printf 'KEEP-ORIGINAL\n' > "$T/nvdproj2/docs/CVE-2026-900001-nvd-candidates.md"
run NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj2" \
  --write-doc "$T/nvdproj2/docs/CVE-2026-900001-nvd-candidates.md"
assert_rc "已有非候选文档拒绝覆盖 → 2" 2
run grep -F "KEEP-ORIGINAL" "$T/nvdproj2/docs/CVE-2026-900001-nvd-candidates.md"
assert_rc "拒绝覆盖保持原文件" 0

if python3 - "$S" <<'PY'
import sys, urllib.request
sys.path.insert(0, sys.argv[1])
import nvd_search
for url in ("https://nvd.nist.gov:444/x", "https://u:p@nvd.nist.gov/x", "http://nvd.nist.gov/x"):
    try:
        nvd_search.check_url(url)
    except nvd_search.FetchError:
        pass
    else:
        raise SystemExit(1)
req = urllib.request.Request(
    "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-900001",
    headers={"apiKey": "SECRET"},
)
h = nvd_search._SafeRedirectHandler()
new = h.redirect_request(req, None, 302, "Found", {}, "https://nvd.nist.gov/vuln/detail/x")
assert new is not None
assert "apikey" not in {k.lower() for k in new.headers}, new.headers
new2 = h.redirect_request(req, None, 302, "Found", {}, "https://services.nvd.nist.gov/rest/json/cves/2.0?x=1")
assert new2 is not None
h2 = {k.lower(): v for k, v in new2.headers.items()}
assert h2.get("apikey") == "SECRET", h2
PY
then PASS=$((PASS+1)); echo "  [ok]   check_url 限制端口/用户信息，重定向剥离 API key"
else FAIL=$((FAIL+1)); echo "  [FAIL] check_url/重定向 API key 单测"; fi

run NFX "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj"
assert_rc "人类模式 → 0" 0
assert_out "人类模式末行 OK 哨兵" "NVD_SEARCH: OK found=15 selected=5 channel=web keyword=dir-816l"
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
assert d["selected"] == ["CVE-2026-910099","CVE-2026-910002"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-910012"]["reason"] == "over-limit", by["CVE-2026-910012"]
assert by["CVE-2026-910004"]["reason"] == "over-limit", by["CVE-2026-910004"]
assert d["sentinel"].startswith("NVD_SEARCH: OK found=15 selected=2 channel=web"), d["sentinel"]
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
assert d["selected"][0] == "CVE-2026-910099", d["selected"]
assert len(d["selected"]) == 5, d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-910007"]["reason"] == "over-limit", by["CVE-2026-910007"]
assert by["CVE-2026-910007"]["eligible_reason"].startswith("product-unfiltered,av:N"), by["CVE-2026-910007"]
assert by["CVE-2026-910005"]["reason"] == "av-not-network", by["CVE-2026-910005"]
' "$RELAX_OUT"

# CVE.org 与 NVD 双源合并：新漏洞被纳入，NVD 字段优先
CVEOUT=$(env VUL_NVD_FIXTURE_HTML="$T/nvdfix/search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" \
  VUL_CVEORG_FIXTURE_SEARCH="$T/nvdfix/cveorg_search.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
CVEOUT_RC=$?
if [ "$CVEOUT_RC" -eq 0 ]; then PASS=$((PASS+1)); echo "  [ok]   CVE.org 双源合并检索"
else FAIL=$((FAIL+1)); echo "  [FAIL] CVE.org 双源合并检索 (rc=$CVEOUT_RC)"; fi
check_py "CVE.org 双源合并：新 CVE 入候选、NVD 字段优先、通道标记" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["channel"] == "web+cveorg", d["channel"]
assert d["sources"] == ["nvd-web", "nvd-api", "cveorg"], d["sources"]
assert d["cveorg_query_url"] == "https://www.cve.org/CVERecord/SearchResults?query=dir-816l", d["cveorg_query_url"]
assert d["total_found"] == 17, d["total_found"]
assert "CVE-2026-920001" in d["selected"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-920001"]["reason"] == "same-product,av:N,version=match", by["CVE-2026-920001"]
assert by["CVE-2026-920002"]["reason"] == "av-not-network", by["CVE-2026-920002"]
assert by["CVE-2026-910001"]["decision"] == "selected", by["CVE-2026-910001"]
assert by["CVE-2026-910001"]["av"] == "N", by["CVE-2026-910001"]
assert d["sentinel"].startswith("NVD_SEARCH: OK found=17 selected=5 channel=web+cveorg keyword=dir-816l"), d["sentinel"]
' "$CVEOUT"

# NVD 不可用 + CVE.org 可用：种子详情与候选中继全部走 CVE.org
CVEFALLBACK=$(env VUL_NVD_FIXTURE_HTML=- \
  VUL_NVD_FIXTURE_API_DETAIL=- \
  VUL_NVD_FIXTURE_API_SEARCH=- \
  VUL_CVEORG_FIXTURE_SEARCH="$T/nvdfix/cveorg_search.json" \
  VUL_CVEORG_FIXTURE_DETAIL="$T/nvdfix/cveorg_seed.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
CVEFALLBACK_RC=$?
if [ "$CVEFALLBACK_RC" -eq 0 ]; then PASS=$((PASS+1)); echo "  [ok]   NVD 不可用时 CVE.org 兜底"
else FAIL=$((FAIL+1)); echo "  [FAIL] NVD 不可用时 CVE.org 兜底 (rc=$CVEFALLBACK_RC)"; fi
check_py "CVE.org 兜底：种子详情回退、通道=cveorg、仍按同产品/AV:N 筛选" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["channel"] == "cveorg", d["channel"]
assert d["sources"] == ["cveorg"], d["sources"]
assert "nvd-web" in d["source_errors"] and "nvd-api" in d["source_errors"], d["source_errors"]
assert d["selected"] == ["CVE-2026-920001"], d["selected"]
by = {c["id"]: c for c in d["candidates"]}
assert by["CVE-2026-920002"]["reason"] == "av-not-network", by["CVE-2026-920002"]
assert by["CVE-2026-910001"]["reason"] == "av-not-network", by["CVE-2026-910001"]
assert any("使用 CVE.org 种子详情回退" in w for w in d["warnings"]), d["warnings"]
assert d["sentinel"] == "NVD_SEARCH: OK found=3 selected=1 channel=cveorg keyword=dir-816l", d["sentinel"]
' "$CVEFALLBACK"

# NVD 种子记录存在但尚无 CPE：用 CVE.org 种子详情补全 CPE，不降级为关键词匹配
SEEDSUP=$(env VUL_NVD_FIXTURE_HTML="$T/nvdfix/search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed_nocpe.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" \
  VUL_CVEORG_FIXTURE_SEARCH="$T/nvdfix/cveorg_search.json" \
  VUL_CVEORG_FIXTURE_DETAIL="$T/nvdfix/cveorg_seed.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
check_py "NVD 种子无 CPE 时用 CVE.org 补全 CPE" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["channel"] == "web+cveorg", d["channel"]
assert d["total_found"] == 17, d["total_found"]
assert d["degraded"] == "", d["degraded"]
assert d["keyword"] == "dir-816l", d["keyword"]
assert d["keyword_source"] == "cpe", d["keyword_source"]
assert "CVE-2026-920001" in d["selected"], d["selected"]
assert any("使用 CVE.org 种子详情补全 CPE" in w for w in d["warnings"]), d["warnings"]
assert not any("NVD 该种子记录无可用 CPE" in w for w in d["warnings"]), d["warnings"]
' "$SEEDSUP"

# 关闭 CVE.org：NVD 仍正常且不尝试 CVE.org
cat > "$T/cfg_expand_nocveorg.json" <<'JSON'
{"expand":{"cveorg_enabled":false}}
JSON
CVEOFF_OUT=$(env VUL_CONFIG="$T/cfg_expand_nocveorg.json" \
  VUL_NVD_FIXTURE_HTML="$T/nvdfix/search.html" \
  VUL_NVD_FIXTURE_API_DETAIL="$T/nvdfix/seed.json" \
  VUL_NVD_FIXTURE_API_SEARCH="$T/nvdfix/search.json" \
  VUL_CVEORG_FIXTURE_SEARCH="$T/nvdfix/cveorg_search.json" \
  "$S/nvd-search.sh" --seed "$CVE" --project "$T/nvdproj" --json 2>/dev/null)
check_py "cveorg_enabled=false 仅使用 NVD" '
import json, sys
d = json.load(sys.stdin)
assert d["status"] == "OK", d
assert d["channel"] == "web", d["channel"]
assert "cveorg" not in d["sources"], d["sources"]
assert d["total_found"] == 15, d["total_found"]
' "$CVEOFF_OUT"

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

echo "== 12. vulctl：原子合并 / 并发隔离 / 批量调度 =="

run_json() { OUT=$("$@" 2>/dev/null); RC=$?; }

cat > "$T/mk_batch_project.py" <<'PY'
#!/usr/bin/env python3
import hashlib, json, os, struct, sys
d = sys.argv[1]
cves = sys.argv[2:]
nonce = os.environ.get("_VUL_TEST_NONCE", "RV-TEST-NONCE-0001")
os.makedirs(os.path.join(d, "poc"), exist_ok=True)
os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
entries, sums = [], []
for cid in cves:
    low, up = cid.lower(), cid.upper()
    poc_rel = f"poc/{low}.py"
    pcap_rel = f"evidence/{up}.pcap"
    rep_rel = f"REPORT-{up}.md"
    with open(os.path.join(d, poc_rel), "w") as f:
        f.write('import sys\nprint("REPRO_VERDICT: PASS batch")\nsys.exit(0)\n')
    with open(os.path.join(d, rep_rel), "w") as f:
        f.write(f"# {up}\n\n**复现结果：PASS**\n\nfixture report\n")
    payload = (nonce + " ").encode() + b"\x00" * 16
    p = os.path.join(d, pcap_rel)
    with open(p, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        f.write(struct.pack("<IIII", 0, 0, len(payload), len(payload)))
        f.write(payload)
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    sums.append(f"{h}  {up}.pcap")
    entries.append({
        "id": up, "title": "batch fixture", "verdict": "FAIL",
        "evidence": "pending", "poc": poc_rel, "report": rep_rel,
    })
with open(os.path.join(d, "README.md"), "w") as f:
    f.write("# batch fixture\n")
with open(os.path.join(d, "evidence", "SHA256SUMS"), "w") as f:
    f.write("\n".join(sums) + "\n")
img_digest = "sha256:" + "a" * 64
art_dir = d.rstrip("/") + "_artifacts"
os.makedirs(art_dir, exist_ok=True)
tar_raw = b"batch-image-tar\x00" + b"y" * 128
with open(os.path.join(art_dir, "batch-image-1.0.tar"), "wb") as f:
    f.write(tar_raw)
m = {
    "schema": 1, "software": "fixture", "version": "1.0",
    "image": {
        "tag": "fixture:1.0", "digest": img_digest,
        "tar_sha256": hashlib.sha256(tar_raw).hexdigest(), "tar_bytes": len(tar_raw),
        "slimming": {
            "profile": "repro-rebuild", "before_bytes": 2048, "after_bytes": 1024,
            "methods": ["multi-stage-build"], "verified_digest": img_digest,
        },
    },
    "cves": entries,
}
with open(os.path.join(d, "MANIFEST.json"), "w") as f:
    json.dump(m, f, ensure_ascii=False, indent=2)
PY

cat > "$T/merge_ev_test.py" <<'PY'
#!/usr/bin/env python3
import hashlib, os, struct, subprocess, sys
vulctl, stage, dest = sys.argv[1:4]
os.makedirs(stage, exist_ok=True)
procs = []
for i in range(1, 9):
    cid = f"CVE-2026-94010{i}"
    name = f"{cid}.pcap"
    src = os.path.join(stage, name)
    payload = (f"merge-{i}-").encode() + b"\x00" * 24
    with open(src, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        f.write(struct.pack("<IIII", 0, 0, len(payload), len(payload)))
        f.write(payload)
    h = hashlib.sha256(open(src, "rb").read()).hexdigest()
    df = os.path.join(dest, name)
    p = subprocess.Popen(
        [sys.executable, vulctl, "merge-evidence", "--file", df, "--sha", h,
         "--packets", "1", "--source", src, "--no-overwrite"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    procs.append((name, h, p))
for name, h, p in procs:
    _, err = p.communicate()
    assert p.returncode == 0, (name, err)
sums = {}
for ln in open(os.path.join(dest, "SHA256SUMS"), encoding="utf-8"):
    parts = ln.split(None, 1)
    if len(parts) == 2:
        sums[parts[1].strip()] = parts[0]
assert "CVE-2026-930001.pcap" in sums, sums
for name, h, _ in procs:
    assert sums.get(name) == h, (name, sums.get(name), h)
for name, h in sums.items():
    got = hashlib.sha256(open(os.path.join(dest, name), "rb").read()).hexdigest()
    assert got == h, name
rows = open(os.path.join(dest, "MAP.tsv"), encoding="utf-8").read().splitlines()
assert rows and rows[0].startswith("file\t"), rows[:1]
names = {r.split("\t")[0] for r in rows[1:] if r.strip()}
assert len(names) == 8, names
assert not [f for f in os.listdir(dest) if f.startswith(".tmp-")], os.listdir(dest)
print("EVIDENCE_MERGE_OK")
PY

# 基本批量：2 CVE、独立 pcap、并行 + 隔离工作区 + 合并后门禁
python3 "$T/mk_batch_project.py" "$T/b_basic" CVE-2026-920001 CVE-2026-920002
cat > "$T/b_basic/poc/cve-2026-920001.py" <<'PY'
import sys
open("isolated-relative.tmp", "w").write("workspace only")
print("REPRO_VERDICT: PASS isolated write")
sys.exit(0)
PY
cat > "$T/b_basic-spec.json" <<'JSON'
{"jobs":[
 {"cve":"CVE-2026-920001","poc":"poc/cve-2026-920001.py","pcap":"evidence/CVE-2026-920001.pcap","target":"http://127.0.0.1:18081","title":"Batch Title One","discovered_from":"CVE-2026-900001"},
 {"cve":"CVE-2026-920002","poc":"poc/cve-2026-920002.py","pcap":"evidence/CVE-2026-920002.pcap","target":"http://127.0.0.1:18082"}
]}
JSON
run_json python3 "$S/vulctl.py" batch --project "$T/b_basic" --spec "$T/b_basic-spec.json" --json --workers 2
assert_rc "batch 基本并行（2 CVE, 独立 pcap）→ 0" 0
check_py "batch JSON 两个 PASS 且已合并" '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is True, d
assert d["counts"] == {"PASS": 2, "FAIL": 0, "UNVERIFIED": 0, "error": 0}, d["counts"]
assert len(d["jobs"]) == 2 and all(j["merged"] and j["verdict"] == "PASS" for j in d["jobs"])
assert d["sentinel"].startswith("BATCH: OK total=2"), d["sentinel"]
' "$OUT"
assert_no_file "batch 相对写入留在隔离工作区（项目无残留）" "$T/b_basic/isolated-relative.tmp"
run python3 -c '
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
assert len(m["cves"]) == 2, len(m["cves"])
assert all(c["verdict"] == "PASS" and c.get("nonce") and c.get("verified_at")
           and c.get("pcap_packets") == 1 and c.get("pcap_sha256") for c in m["cves"]), m["cves"]
by = {c["id"]: c for c in m["cves"]}
assert by["CVE-2026-920001"].get("title") == "Batch Title One", by["CVE-2026-920001"]
assert by["CVE-2026-920001"].get("discovered_from") == "CVE-2026-900001", by["CVE-2026-920001"]
print("MANIFEST_OK")
' "$T/b_basic/MANIFEST.json"
assert_rc "batch 合并 MANIFEST 两个 PASS 条目" 0
assert_out "batch 合并 MANIFEST 校验输出" "MANIFEST_OK"
run "$S/delivery-check.sh" "$T/b_basic"
assert_rc "batch 合并后可过结构门禁" 0
assert_out "batch 合并后门禁 PASS" "DELIVERY_CHECK: PASS"

# 合并后门禁失败：batch 必须报 FAIL（JSON gate.ok=false / 非 0 退出），不因任务 PASS 就放行
python3 "$T/mk_batch_project.py" "$T/b_gate" CVE-2026-926001
printf 'topsec leak\n' > "$T/b_gate/evidence/note.md"
cat > "$T/b_gate-spec.json" <<'JSON'
{"jobs":[{"cve":"CVE-2026-926001","poc":"poc/cve-2026-926001.py","pcap":"evidence/CVE-2026-926001.pcap","target":"http://127.0.0.1:18083"}]}
JSON
run_json python3 "$S/vulctl.py" batch --project "$T/b_gate" --spec "$T/b_gate-spec.json" --json --workers 1
assert_rc "batch 合并后门禁失败 → 1" 1
check_py "batch 门禁失败 JSON 标记 gate=FAIL" '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is False, d
assert d["counts"]["PASS"] == 1 and d["counts"]["error"] == 0, d["counts"]
assert d["jobs"][0]["merged"] is True, d["jobs"][0]
assert d["gate"]["ok"] is False and d["gate"]["exit_code"] == 1, d["gate"]
assert d["gate"]["sentinel"].startswith("DELIVERY_CHECK: FAIL"), d["gate"]["sentinel"]
assert "gate=FAIL" in d["sentinel"] and d["sentinel"].startswith("BATCH: FAIL"), d["sentinel"]
' "$OUT"

# 批量 spec 校验 fail-closed
cat > "$T/b_dup.json" <<'JSON'
{"jobs":[
 {"cve":"CVE-2026-920001","poc":"poc/cve-2026-920001.py","pcap":"evidence/CVE-2026-920001.pcap"},
 {"cve":"CVE-2026-920001","poc":"poc/cve-2026-920002.py","pcap":"evidence/CVE-2026-920002.pcap"}
]}
JSON
run python3 "$S/vulctl.py" batch --project "$T/b_basic" --spec "$T/b_dup.json"
assert_rc "batch 重复 CVE → 2" 2
assert_out "batch 重复 CVE 报错" "重复 CVE"
cat > "$T/b_unknown.json" <<'JSON'
{"jobs":[{"cve":"CVE-2026-920001","poc":"poc/cve-2026-920001.py","bogus":1}]}
JSON
run python3 "$S/vulctl.py" batch --project "$T/b_basic" --spec "$T/b_unknown.json" --json
assert_rc "batch 未知字段 → 2" 2
assert_out "batch json 模式错误仍输出 JSON" '"ok": false'
assert_out "batch 未知字段报错" "未知字段"
run python3 "$S/vulctl.py" batch --project "$T/b_basic" --spec "$T/b_basic-spec.json" --workers 0
assert_rc "batch --workers 0 → 2" 2
assert_out "batch workers 范围报错" "--workers"

# 抓包目标已存在且未 force：在启动前拒绝，不改写 MANIFEST
python3 "$T/mk_batch_project.py" "$T/b_exists" CVE-2026-921001
cat > "$T/b_exists-spec.json" <<'JSON'
{"jobs":[{"cve":"CVE-2026-921001","poc":"poc/cve-2026-921001.py","capture_port":18080}]}
JSON
run_json python3 "$S/vulctl.py" batch --project "$T/b_exists" --spec "$T/b_exists-spec.json" --json
assert_rc "batch 抓包目标已存在且无 force → 1" 1
assert_out "batch 拒绝覆盖既有 pcap" "目标已存在"
check_py "batch 拒绝后不改写 MANIFEST" '
import json, sys
d = json.load(sys.stdin)
assert d["ok"] is False and d["counts"]["error"] == 1, d
' "$OUT"
run python3 -c '
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
e = m["cves"][0]
assert e["verdict"] == "FAIL" and e["evidence"] == "pending", e
print("UNCHANGED")
' "$T/b_exists/MANIFEST.json"
assert_rc "batch 拒绝后 MANIFEST 保持原状" 0

# 不同 target 可并行：两个 PoC 必须同时在运行才能都 PASS
python3 "$T/mk_batch_project.py" "$T/b_par" CVE-2026-922001 CVE-2026-922002
mkdir -p "$T/par_marks"
python3 - "$T/b_par" "$T/par_marks" <<'PY'
import os, sys
root, marks = sys.argv[1:3]
for cid, me, peer in (("CVE-2026-922001", "a", "b"), ("CVE-2026-922002", "b", "a")):
    low = cid.lower()
    code = (
        "import os,sys,time\n"
        f"marks={marks!r}\n"
        f"open(os.path.join(marks,{me!r}+'.start'),'w').write('x')\n"
        "deadline=time.time()+3\n"
        "while time.time()<deadline:\n"
        f"    if os.path.exists(os.path.join(marks,{peer!r}+'.start')):\n"
        "        print('REPRO_VERDICT: PASS parallel')\n"
        "        sys.exit(0)\n"
        "    time.sleep(0.02)\n"
        "print('REPRO_VERDICT: FAIL no peer started concurrently')\n"
        "sys.exit(1)\n"
    )
    open(os.path.join(root, "poc", low + ".py"), "w").write(code)
PY
cat > "$T/b_par-spec.json" <<'JSON'
{"jobs":[
 {"cve":"CVE-2026-922001","poc":"poc/cve-2026-922001.py","pcap":"evidence/CVE-2026-922001.pcap","target":"http://127.0.0.1:18091"},
 {"cve":"CVE-2026-922002","poc":"poc/cve-2026-922002.py","pcap":"evidence/CVE-2026-922002.pcap","target":"http://127.0.0.1:18092"}
]}
JSON
run_json python3 "$S/vulctl.py" batch --project "$T/b_par" --spec "$T/b_par-spec.json" --json --workers 2
assert_rc "batch 不同 target 可并行 → 0" 0
check_py "batch 并发证明（双方同时启动）" '
import json, sys
d = json.load(sys.stdin)
assert d["counts"]["PASS"] == 2, d["counts"]
' "$OUT"

# 相同 target 必须串行：若重叠，PoC 写 OVERLAP 标记
python3 "$T/mk_batch_project.py" "$T/b_ser" CVE-2026-923001 CVE-2026-923002
rm -f "$T/ser_lock" "$T/ser_overlap.log"
python3 - "$T/b_ser" "$T/ser_lock" "$T/ser_overlap.log" <<'PY'
import os, sys
root, lock, log = sys.argv[1:4]
code = (
    "import os,sys,time\n"
    f"lock={lock!r}\n"
    "try:\n"
    "    fd=os.open(lock, os.O_CREAT|os.O_EXCL|os.O_WRONLY)\n"
    "except FileExistsError:\n"
    f"    open({log!r},'a').write('OVERLAP\\n')\n"
    "    print('REPRO_VERDICT: PASS overlap observed')\n"
    "    sys.exit(0)\n"
    "try:\n"
    "    os.write(fd,b'x'); os.close(fd)\n"
    "    time.sleep(0.25)\n"
    "finally:\n"
    "    try: os.unlink(lock)\n"
    "    except FileNotFoundError: pass\n"
    "print('REPRO_VERDICT: PASS serialized')\n"
    "sys.exit(0)\n"
)
for cid in ("CVE-2026-923001", "CVE-2026-923002"):
    open(os.path.join(root, "poc", cid.lower() + ".py"), "w").write(code)
PY
cat > "$T/b_ser-spec.json" <<'JSON'
{"jobs":[
 {"cve":"CVE-2026-923001","poc":"poc/cve-2026-923001.py","pcap":"evidence/CVE-2026-923001.pcap","target":"http://127.0.0.1:19999"},
 {"cve":"CVE-2026-923002","poc":"poc/cve-2026-923002.py","pcap":"evidence/CVE-2026-923002.pcap","target":"http://127.0.0.1:19999"}
]}
JSON
run_json python3 "$S/vulctl.py" batch --project "$T/b_ser" --spec "$T/b_ser-spec.json" --json --workers 2
assert_rc "batch 相同 target 串行 → 0" 0
check_py "batch 相同 target 两个 PASS" '
import json, sys
d = json.load(sys.stdin)
assert d["counts"]["PASS"] == 2, d["counts"]
' "$OUT"
assert_no_file "batch 相同 target 无重叠执行" "$T/ser_overlap.log"

# 并发 merge-entry：无丢条目、JSON 合法、无临时文件残留
gen "$T/g_merge" CVE-2026-930001
pids=()
for i in 1 2 3 4 5 6 7 8; do
  python3 "$S/vulctl.py" merge-entry --project "$T/g_merge" \
    --cve "CVE-2026-93010$i" --verdict UNVERIFIED --detail "merge $i" \
    --poc "$T/g_merge/poc/cve-2026-930001.py" >/dev/null 2>&1 &
  pids+=($!)
done
merge_ok=1
for p in "${pids[@]}"; do wait "$p" || merge_ok=0; done
run test "$merge_ok" -eq 1
assert_rc "并发 merge-entry 全部成功" 0
run python3 -c '
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
ids = {c["id"] for c in m["cves"]}
assert len(m["cves"]) == 9, len(m["cves"])
assert all(f"CVE-2026-93010{i}" in ids for i in range(1, 9)), ids
print("ENTRIES=9")
' "$T/g_merge/MANIFEST.json"
assert_rc "并发 merge-entry 无丢失条目、JSON 合法" 0
assert_out "并发 merge-entry 条目数 9" "ENTRIES=9"
run python3 "$S/vulctl.py" merge-entry --project "$T/g_merge" \
  --cve CVE-2026-930201 --verdict FAIL --detail "new entry" \
  --poc "$T/g_merge/poc/cve-2026-930001.py" \
  --title "New Title" --discovered-from CVE-2026-930001
assert_rc "merge-entry 支持 title/discovered_from → 0" 0
run python3 -c '
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
e = [c for c in m["cves"] if c["id"] == "CVE-2026-930201"][0]
assert e.get("title") == "New Title" and e.get("discovered_from") == "CVE-2026-930001", e
print("META_OK")
' "$T/g_merge/MANIFEST.json"
assert_rc "merge-entry title/discovered_from 写入正确" 0
assert_out "merge-entry 元数据输出" "META_OK"
merge_tmp=$(find "$T/g_merge" -maxdepth 1 -name '.tmp-*' -print 2>/dev/null | wc -l | tr -d ' ')
run test "$merge_tmp" -eq 0
assert_rc "merge-entry 无临时文件残留" 0

# 并发 merge-evidence：SHA256SUMS / MAP.tsv 无丢失、哈希一致、pcap 原子复制
run python3 "$T/merge_ev_test.py" "$S/vulctl.py" "$T/ev_stage" "$T/g_merge/evidence"
assert_rc "并发 merge-evidence 全部成功且一致" 0
assert_out "并发 merge-evidence 校验输出" "EVIDENCE_MERGE_OK"
run python3 "$S/vulctl.py" merge-evidence \
  --file "$T/g_merge/evidence/CVE-2026-940101.pcap" --sha deadbeef \
  --packets 1 --source "$T/ev_stage/CVE-2026-940101.pcap" --no-overwrite
assert_rc "merge-evidence 已存在且 --no-overwrite → 1" 1
assert_out "merge-evidence 拒绝覆盖提示" "目标已存在"

# batch 抓包路径（mock repro-verify）：隔离工作区产出 -> --source 原子合入 evidence -> MANIFEST
cp -R "$S" "$T/fake_scripts"
cat > "$T/fake_scripts/repro-verify.sh" <<'SH'
#!/bin/bash
set -uo pipefail
POC=""; PROJECT=""; CVE=""; CAP_PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --project) PROJECT="${2:-}"; shift 2 ;;
    --cve) CVE="${2:-}"; shift 2 ;;
    --capture-port) CAP_PORT="${2:-}"; shift 2 ;;
    --target|--capture-filter|--iface|--max-secs|--report|--timeout|--pcap|--nonce) shift 2 ;;
    --json|--force|--update-manifest) shift ;;
    --help|-h) exit 0 ;;
    -*) shift 2 ;;
    *) POC="$1"; shift ;;
  esac
done
[ -n "$PROJECT" ] && [ -n "$CVE" ] || exit 2
mkdir -p "$PROJECT/evidence"
NONCE="${_VUL_TEST_NONCE:-RV-FAKE-CAP-0001}"
BASE="$CVE.pcap"
PCAP="$PROJECT/evidence/$BASE"
python3 - "$PCAP" "$NONCE" <<'PY'
import struct, sys
p, nonce = sys.argv[1], sys.argv[2]
payload = (nonce + " ").encode() + b"\x00" * 16
with open(p, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for i in range(2):
        f.write(struct.pack("<IIII", i, 0, len(payload), len(payload)))
        f.write(payload)
PY
H=$(sha256sum "$PCAP" | awk '{print $1}')
printf '%s  %s\n' "$H" "$BASE" > "$PROJECT/evidence/SHA256SUMS"
printf 'file\tsha256\tpackets\tiface\tfilter\tstarted_at\tstopped_at\ttag\tnonce\n' > "$PROJECT/evidence/MAP.tsv"
printf '%s\t%s\t2\tany\ttcp port %s\t2026-01-01T00:00:00Z\t2026-01-01T00:00:01Z\tfake-cap\t%s\n' \
  "$BASE" "$H" "${CAP_PORT:-0}" "$NONCE" >> "$PROJECT/evidence/MAP.tsv"
python3 - "$POC" "$PCAP" "$H" "$NONCE" <<'PY'
import json, sys
poc, pcap, h, nonce = sys.argv[1:5]
print(json.dumps({
    "poc": poc, "verdict": "PASS", "detail": "fake capture",
    "exit_code": 0, "elapsed_sec": 0,
    "pcap": pcap, "pcap_sha256": h, "pcap_packets": 2, "nonce": nonce,
}, ensure_ascii=False))
PY
exit 0
SH
python3 "$T/mk_batch_project.py" "$T/b_cap" CVE-2026-925001
cat > "$T/b_cap-spec.json" <<'JSON'
{"jobs":[{"cve":"CVE-2026-925001","poc":"poc/cve-2026-925001.py","target":"http://127.0.0.1:18099","capture_port":18099,"force":true}]}
JSON
run_json python3 "$T/fake_scripts/vulctl.py" batch --project "$T/b_cap" --spec "$T/b_cap-spec.json" --json --workers 2
assert_rc "batch 抓包路径（mock repro）→ 0" 0
check_py "batch 抓包合并：pcap 入 evidence 且计数/nonce 更新" '
import json, sys
d = json.load(sys.stdin)
assert d["counts"]["PASS"] == 1 and d["jobs"][0]["merged"] is True, d
assert d["jobs"][0]["pcap"] == "evidence/CVE-2026-925001.pcap", d["jobs"][0]
' "$OUT"
run python3 -c '
import hashlib, json, os, sys
root = sys.argv[1]
m = json.load(open(os.path.join(root, "MANIFEST.json"), encoding="utf-8"))
e = m["cves"][0]
assert e["verdict"] == "PASS" and e["pcap_packets"] == 2, e
p = os.path.join(root, "evidence", "CVE-2026-925001.pcap")
h = hashlib.sha256(open(p, "rb").read()).hexdigest()
assert e["pcap_sha256"] == h, (e["pcap_sha256"], h)
sums = open(os.path.join(root, "evidence", "SHA256SUMS"), encoding="utf-8").read()
assert h in sums and "CVE-2026-925001.pcap" in sums, sums
mp = open(os.path.join(root, "evidence", "MAP.tsv"), encoding="utf-8").read()
assert "fake-cap" in mp and "tcp port 18099" in mp, mp
print("CAP_MERGE_OK")
' "$T/b_cap"
assert_rc "batch 抓包合并后 MANIFEST/SHA256SUMS/MAP.tsv 一致" 0
assert_out "batch 抓包合并校验输出" "CAP_MERGE_OK"
run bash -c 'cd "$1" && sha256sum -c SHA256SUMS >/dev/null' _ "$T/b_cap/evidence"
assert_rc "batch 抓包合并后 SHA256SUMS 自验通过" 0
run "$S/delivery-check.sh" "$T/b_cap"
assert_rc "batch 抓包合并后门禁 PASS" 0

echo "== 13. hunt 报告 CVE 提交规范校验 =="
cat > "$T/gen_hunt_report.py" <<'PY'
from pathlib import Path
import json
import subprocess
import sys

template_path = Path(sys.argv[1]).resolve()
template = template_path.read_text(encoding="utf-8")
root = Path(sys.argv[2])
name = sys.argv[3]
mode = sys.argv[4] if len(sys.argv) > 4 else "valid"
out = root / "hunt" / "findings" / name
out.parent.mkdir(parents=True, exist_ok=True)
repl = {
    "__TBD_SHORT_TITLE__": "command injection",
    "__TBD_PRODUCT__": "ExampleProduct",
    "__TBD_VERSION__": "1.0",
    "__TBD_REPORT_ID__": out.stem,
    "__TBD_TITLE__": "ExampleProduct 1.0 unauthenticated OS command injection",
    "__TBD_DESCRIPTION__": "ExampleProduct 1.0 exposes a diagnostic endpoint that passes host to a shell.",
    "__TBD_VENDOR__": "Example Vendor",
    "__TBD_PLATFORM__": "Linux x86_64 container",
    "__TBD_CWE_ID__": "CWE-78",
    "__TBD_CWE_NAME__": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    "__TBD_VECTOR__": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "__TBD_SEVERITY__": "CRITICAL",
    "__TBD_AV__": "NETWORK", "__TBD_AC__": "LOW", "__TBD_PR__": "NONE",
    "__TBD_UI__": "NONE", "__TBD_SCOPE__": "UNCHANGED",
    "__TBD_C__": "HIGH", "__TBD_I__": "HIGH", "__TBD_A__": "HIGH",
    "__TBD_PUBLIC_REPORT_URL__": "https://example.com/report.md",
    "__TBD_REPORT_FILENAME__": out.name,
    "__TBD_FINDER_HANDLE__": "researcher",
    "__TBD_DISCOVERY_TIME__": "2026-01-01T00:00:00Z",
    "__TBD_ADDITIONAL_INFORMATION__": "The report id is a naming anchor only, not an assigned CVE ID.",
    "__TBD_TECHNICAL_DETAILS__": "The ping endpoint passes the host parameter to a shell command.",
    "__TBD_VERIFICATION_EVIDENCE__": "Control request returned 400; payload returned command output; repeated twice.",
    "__TBD_IMPACT__": "An unauthenticated attacker can execute arbitrary commands as root.",
    "__TBD_REMEDIATION__": "Validate input and avoid shell invocation.",
    "__TBD_DISCLOSURE__": "Testing was limited to the authorized lab container; no external hosts were scanned.",
    "__TBD_ATTACK_SURFACE_TRACE__": "AS-001, FP-001; verified with probes recorded in hunt/evidence.",
}
text = template
for k, v in repl.items():
    text = text.replace(k, v)
text = text.replace('"baseScore": 0.0', '"baseScore": 9.8')
if mode == "bad_score":
    text = text.replace('"baseScore": 9.8', '"baseScore": 8.0')
elif mode == "bad_placeholder":
    text = text.replace("ExampleProduct 1.0 unauthenticated", "__TBD_TITLE__ unauthenticated")
elif mode == "forbidden":
    text = text.replace("Example Vendor", "topsec")
elif mode == "secret":
    text = text.replace("The ping endpoint", "Authorization: Bearer abcdef1234567890. The ping endpoint")
elif mode == "bad_cwe_name":
    text = text.replace(
        "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "OS Command Injection",
    )
elif mode == "bad_portal":
    text = text.replace('"x_Acknowledge": "YES"', '"x_Acknowledge": "MAYBE"')
out.write_text(text, encoding="utf-8")

evidence_dir = root / "hunt" / "evidence" / out.stem
evidence_dir.mkdir(parents=True, exist_ok=True)
event = {
    "schema": 1,
    "run_id": "HP-test-" + out.stem.lower(),
    "case": "control",
    "tag": out.stem,
    "request": {"method": "GET", "url": "https://example.com/"},
    "response": {"status": 400},
}
event_path = evidence_dir / "event-20260101T000000Z-HP-test.json"
event_path.write_text(json.dumps(event, indent=2), encoding="utf-8")

if mode != "no_manifest":
    seal_script = template_path.parent.parent / "scripts" / "hunt_evidence.py"
    subprocess.run(
        [sys.executable, str(seal_script), "seal", "--report-id", out.stem, str(evidence_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
if mode == "tamper_evidence":
    event_path.write_text(
        event_path.read_text(encoding="utf-8") + "\n", encoding="utf-8"
    )
PY
HPROJ="$T/hunt_proj"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-fixture.md valid
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-fixture.md"
assert_rc "hunt-check 合法 CVE 报告 → 0" 0
assert_out "hunt-check 合法报告哨兵" "HUNT_CHECK: PASS 1/1"
run "$S/hunt-check.sh" --root "$HPROJ" --records-out "$T/hunt_records.json" "$HPROJ/hunt/findings/VULN-hunt-fixture.md"
assert_rc "hunt-check 导出 records.json → 0" 0
if python3 - "$T/hunt_records.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
cna = r["VULN-hunt-fixture.md"]
assert cna["x_Read_Landing"]["x_Acknowledge"] == "YES", cna
assert cna["x_Other_CNA"]["x_CNA_Contact"] == "IN-CNA-LR-SCOPE", cna
assert cna["x_Request_Type"]["x_Publication_Request"] == "YES", cna
PY
then PASS=$((PASS+1)); echo "  [ok]   records.json 含 portal x_ 字段"
else FAIL=$((FAIL+1)); echo "  [FAIL] records.json 缺 portal x_ 字段"; fi

python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-bad-score.md bad_score
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-bad-score.md"
assert_rc "hunt-check CVSS 分数不一致 → 1" 1
assert_out "hunt-check 指出 CVSS 分数错误" "cvssV3_1.baseScore"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-placeholder.md bad_placeholder
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-placeholder.md"
assert_rc "hunt-check 未替换占位符 → 1" 1
assert_out "hunt-check 指出占位符" "placeholder"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-forbidden.md forbidden
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-forbidden.md"
assert_rc "hunt-check forbidden_literals → 1" 1
assert_out "hunt-check 指出 forbidden literal" "forbidden literal"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-secret.md secret
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-secret.md"
assert_rc "hunt-check 报告含未脱敏凭据 → 1" 1
assert_out "hunt-check 指出未脱敏秘密" "unredacted secret"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-cwe.md bad_cwe_name
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-cwe.md"
assert_rc "hunt-check CWE 名称非官方 → 1" 1
assert_out "hunt-check 指出官方 CWE 名称" "official"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-portal.md bad_portal
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-portal.md"
assert_rc "hunt-check portal x_ 字段非法 → 1" 1
assert_out "hunt-check 指出 x_Acknowledge" "x_Acknowledge"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-tamper.md tamper_evidence
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-tamper.md"
assert_rc "hunt-check 证据被篡改 → 1" 1
assert_out "hunt-check 指出 sha256 mismatch" "sha256 mismatch"
python3 "$T/gen_hunt_report.py" "$KIT_DIR/templates/HUNT-REPORT.md" "$HPROJ" VULN-hunt-nomanifest.md no_manifest
run "$S/hunt-check.sh" --root "$HPROJ" "$HPROJ/hunt/findings/VULN-hunt-nomanifest.md"
assert_rc "hunt-check 缺证据 manifest → 1" 1
assert_out "hunt-check 指出缺 manifest" "evidence manifest not found"
run "$S/hunt-check.sh" "$KIT_DIR/templates/HUNT-REPORT.md"
assert_rc "hunt-check 模板本身（占位符）→ 1" 1
assert_out "hunt-check 模板失败哨兵" "HUNT_CHECK: FAIL"
run "$S/hunt-check.sh" "$T/hunt-missing.md"
assert_rc "hunt-check 不存在文件 → 1" 1
assert_out "hunt-check 不存在文件哨兵" "HUNT_CHECK: FAIL"

echo "== 14. hunt scope / probe / evidence =="
cat > "$T/test_hunt_tools.py" <<'PY'
import http.server
import json
import socketserver
import subprocess
import sys
import threading
from pathlib import Path

base = Path(sys.argv[1])
scripts = Path(sys.argv[2])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/ok":
            body = b'{"token":"abc12345secret","status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Set-Cookie", "sid=supersecretcookie")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/redirect-out":
            self.send_response(302)
            self.send_header("Location", "http://example.com/")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass

srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()

root = base / "hunt_probe_proj"
hunt = root / "hunt"
hunt.mkdir(parents=True, exist_ok=True)
scope = {
    "version": 1,
    "authorization_confirmed": True,
    "target": f"http://127.0.0.1:{port}",
    "allowed_hosts": ["127.0.0.1"],
    "allowed_ports": [port],
    "allowed_schemes": ["http"],
    "allowed_read_roots": [],
}
scope_path = hunt / "scope.json"
scope_path.write_text(json.dumps(scope), encoding="utf-8")

def run(args):
    return subprocess.run(args, capture_output=True, text=True)

r = run([sys.executable, str(scripts / "hunt_scope.py"), "validate", "--scope", str(scope_path)])
assert r.returncode == 0 and "HUNT_SCOPE: OK" in r.stdout, r
r = run([sys.executable, str(scripts / "hunt_scope.py"), "check", "--scope", str(scope_path),
         f"http://127.0.0.1:{port}/ok"])
assert r.returncode == 0 and "HUNT_SCOPE: ALLOW" in r.stdout, r
r = run([sys.executable, str(scripts / "hunt_scope.py"), "check", "--scope", str(scope_path),
         f"http://localhost:{port}/ok"])
assert r.returncode == 1 and "DENY" in r.stdout, r
r = run([sys.executable, str(scripts / "hunt_scope.py"), "check", "--scope", str(scope_path),
         f"http://127.0.0.1:{port + 1}/ok"])
assert r.returncode == 1 and "DENY" in r.stdout, r

bad_scope = base / "bad_scope.json"
bad_scope.write_text(json.dumps({**scope, "authorization_confirmed": False}), encoding="utf-8")
r = run([sys.executable, str(scripts / "hunt_scope.py"), "validate", "--scope", str(bad_scope)])
assert r.returncode == 3 and "authorization_confirmed" in r.stdout, r

outdir = root / "hunt" / "evidence"
probe_base = [sys.executable, str(scripts / "hunt_probe.py"), "--scope", str(scope_path),
              "--out-dir", str(outdir), "--tag", "VULN-probe", "--case", "trigger"]
r = run(probe_base + ["--url", f"http://127.0.0.1:{port}/ok",
                      "--header", "Authorization: Bearer supersecret12345",
                      "--header", "X-Test: hello"])
assert r.returncode == 0 and "HUNT_PROBE: OK status=200" in r.stdout, r
event_files = list((outdir / "VULN-probe").glob("event-*.json"))
assert len(event_files) == 1, event_files
ev_text = event_files[0].read_text(encoding="utf-8")
assert "supersecret12345" not in ev_text, ev_text
assert "abc12345secret" not in ev_text, ev_text
assert "supersecretcookie" not in ev_text, ev_text
assert "[REDACTED]" in ev_text, ev_text
ev = json.loads(ev_text)
assert ev["request"]["headers"]["X-Hunt-Run-Id"].startswith("HP-"), ev
assert ev["response"]["status"] == 200, ev

r = run(probe_base + ["--url", f"http://localhost:{port}/ok"])
assert r.returncode == 3 and "DENIED" in r.stdout, r
r = run(probe_base + ["--url", f"http://127.0.0.1:{port + 1}/ok"])
assert r.returncode == 3 and "DENIED" in r.stdout, r
r = run(probe_base + ["--url", f"http://127.0.0.1:{port}/redirect-out"])
assert r.returncode == 3 and "DENIED redirect" in r.stdout, r
r = run([sys.executable, str(scripts / "hunt_probe.py"), "--scope", str(scope_path),
         "--out-dir", str(base / "evidence_out"), "--tag", "VULN-outside", "--case", "trigger",
         "--url", f"http://127.0.0.1:{port}/ok"])
assert r.returncode == 3 and "evidence directory must be under" in r.stdout, r

def evidence_cmd(*args):
    return run([sys.executable, str(scripts / "hunt_evidence.py"), *args])

evdir = outdir / "VULN-probe"
r = evidence_cmd("seal", "--report-id", "VULN-probe", str(evdir))
assert r.returncode == 0 and "HUNT_EVIDENCE: SEALED" in r.stdout, r
r = evidence_cmd("verify", str(evdir / "manifest.json"))
assert r.returncode == 0 and "HUNT_EVIDENCE: PASS" in r.stdout, r

event_files[0].write_text(ev_text + "\n", encoding="utf-8")
r = evidence_cmd("verify", str(evdir / "manifest.json"))
assert r.returncode == 1 and "sha256 mismatch" in r.stdout, r

bad_dir = base / "bad_evidence" / "VULN-x"
bad_dir.mkdir(parents=True, exist_ok=True)
(bad_dir / "event-20260101T000000Z-HP-x.json").write_text(json.dumps({
    "schema": 1, "run_id": "HP-x", "case": "trigger",
    "request": {"headers": {"Authorization": "Bearer secret12345"}},
    "response": {"status": 200},
}), encoding="utf-8")
r = evidence_cmd("seal", "--report-id", "VULN-x", str(bad_dir))
assert r.returncode == 1 and "unredacted secret" in r.stdout, r

rate_root = base / "hunt_rate_proj"
(rate_root / "hunt").mkdir(parents=True, exist_ok=True)
rate_scope = dict(scope)
rate_scope["max_requests_per_minute"] = 1
rate_scope_path = rate_root / "hunt" / "scope.json"
rate_scope_path.write_text(json.dumps(rate_scope), encoding="utf-8")
rate_cmd = [
    sys.executable, str(scripts / "hunt_probe.py"),
    "--scope", str(rate_scope_path), "--out-dir", str(rate_root / "hunt" / "evidence"),
    "--tag", "VULN-rate", "--case", "trigger", "--url", f"http://127.0.0.1:{port}/ok",
]
r = run(rate_cmd)
assert r.returncode == 0 and "HUNT_PROBE: OK" in r.stdout, r
r = run(rate_cmd)
assert r.returncode == 3 and "rate limit" in r.stdout, r

srv.shutdown()
print("HUNT_TOOLS_TEST_OK")
PY
run python3 "$T/test_hunt_tools.py" "$T" "$KIT_DIR/scripts"
assert_rc "hunt_scope / hunt_probe / hunt_evidence 行为测试 → 0" 0
assert_out "hunt scope/probe/evidence 测试输出" "HUNT_TOOLS_TEST_OK"

echo "== 15. hunt plan / coverage 校验 =="
HPLAN="$T/hunt_plan_proj"
HCFG_OK="$T/hunt_plan_cfg_ok.json"
cat > "$HCFG_OK" <<'JSON'
{"agent":{"max_subagents":4},"hunt":{"enabled":true,"subagents":4}}
JSON
plan_check() { run env VUL_CONFIG="$HCFG_OK" "$S/hunt-plan-check.sh" --root "$1"; }
mkdir -p "$HPLAN/hunt/agents"
cat > "$HPLAN/hunt/scope.json" <<'JSON'
{"version":1,"authorization_confirmed":true,"target":"http://127.0.0.1:8080","allowed_hosts":["127.0.0.1"],"allowed_ports":[8080],"allowed_schemes":["http"],"allowed_read_roots":[]}
JSON
cat > "$HPLAN/hunt/attack-surface.md" <<'MD'
# 攻击面与功能点清单 — http://127.0.0.1:8080

| ID | 类型 | 攻击面 / 功能点 | 入口（方法/路径/协议） | 参数 / 数据流 | 认证要求 | 来源证据 | 疑似漏洞类 | 分配 Worker | 状态 | 结果 / 发现 |
|---|---|---|---|---|---|---|---|---|---|---|
| AS-001 | attack-surface | ping endpoint | GET /ping | host | none | route source | CMDi | W1 | done | VULN-x |
| FP-001 | feature-point | export flow | GET /export | file | user | route source | LFI | W2 | done | none |
MD
cat > "$HPLAN/hunt/plan.json" <<'JSON'
{
  "target": "http://127.0.0.1:8080",
  "workers": [
    {"name": "W1", "items": ["AS-001"], "report": "hunt/agents/worker-1.md"},
    {"name": "W2", "items": ["FP-001"], "report": "hunt/agents/worker-2.md"}
  ]
}
JSON
echo "W1 notes" > "$HPLAN/hunt/agents/worker-1.md"
echo "W2 notes" > "$HPLAN/hunt/agents/worker-2.md"
plan_check "$HPLAN"
assert_rc "hunt-plan-check 完整计划 → 0" 0
assert_out "hunt-plan-check PASS 哨兵" "HUNT_PLAN: PASS items=2 workers=2"

HP_PEND="$T/hunt_plan_pending"; cp -R "$HPLAN" "$HP_PEND"
python3 - "$HP_PEND/hunt/attack-surface.md" <<'PY'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read().replace("| W1 | done |", "| W1 | pending |")
open(p, "w", encoding="utf-8").write(t)
PY
plan_check "$HP_PEND"
assert_rc "hunt-plan-check pending 条目 → 1" 1
assert_out "hunt-plan-check 指出非终态" "non-terminal status"

HP_DUP="$T/hunt_plan_dup"; cp -R "$HPLAN" "$HP_DUP"
python3 - "$HP_DUP/hunt/plan.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p, encoding="utf-8"))
d["workers"][1]["items"].append("AS-001")
json.dump(d, open(p, "w", encoding="utf-8"), indent=2)
PY
plan_check "$HP_DUP"
assert_rc "hunt-plan-check 重复分配 → 1" 1
assert_out "hunt-plan-check 指出重复分配" "assigned to both"

HP_MISS="$T/hunt_plan_missing_worker"; cp -R "$HPLAN" "$HP_MISS"
rm "$HP_MISS/hunt/agents/worker-2.md"
plan_check "$HP_MISS"
assert_rc "hunt-plan-check 缺 worker 记录 → 1" 1
assert_out "hunt-plan-check 指出 worker 记录缺失" "missing or empty"

HP_AUTH="$T/hunt_plan_noauth"; cp -R "$HPLAN" "$HP_AUTH"
python3 - "$HP_AUTH/hunt/scope.json" <<'PY'
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read().replace('"authorization_confirmed":true', '"authorization_confirmed":false')
open(p, "w", encoding="utf-8").write(t)
PY
plan_check "$HP_AUTH"
assert_rc "hunt-plan-check 未授权 scope → 1" 1
assert_out "hunt-plan-check 指出授权未确认" "authorization_confirmed"

HCFG="$T/hunt_plan_cfg.json"
cat > "$HCFG" <<'JSON'
{"agent":{"max_subagents":1},"hunt":{"enabled":true,"subagents":4}}
JSON
run env VUL_CONFIG="$HCFG" "$S/hunt-plan-check.sh" --root "$HPLAN"
assert_rc "hunt-plan-check 超过有效 worker 上限 → 1" 1
assert_out "hunt-plan-check 指出超过 worker 上限" "exceeding effective limit 1"

echo "== 16. hunt scope guard（hook 拦截） =="
HG="$T/hunt_guard_proj"; mkdir -p "$HG/hunt/agents" "$HG/src"
cat > "$HG/hunt/scope.json" <<'JSON'
{"version":1,"authorization_confirmed":true,"target":"http://127.0.0.1:8080","allowed_hosts":["127.0.0.1"],"allowed_ports":[8080],"allowed_schemes":["http"],"allowed_read_roots":["src"]}
JSON
echo "print('app')" > "$HG/src/app.py"
echo "outside" > "$T/hunt_outside.txt"
guard_scope() {
  OUT=$(python3 -c 'import json,sys; print(json.dumps({"cwd":sys.argv[1],"tool_name":sys.argv[2],"tool_input":json.loads(sys.argv[3])}))' "$1" "$2" "$3" | "$PLUGIN_ROOT/hooks/guard-bash.sh" 2>&1)
  RC=$?
}
guard_scope "$HG" Write "{\"file_path\":\"$HG/hunt/agents/worker-1.md\"}"
assert_rc "scope 模式写 hunt/ 工作区 → 放行(0)" 0
guard_scope "$HG" Write "{\"file_path\":\"$HG/src/app.py\"}"
assert_rc "scope 模式写项目源码（工作区外）→ 拦截(2)" 2
guard_scope "$HG" Write "{\"file_path\":\"$HG/hunt/scope.json\"}"
assert_rc "scope 模式改已存在 scope.json → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"curl http://127.0.0.1:8080/"}'
assert_rc "scope 模式直接 curl → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"bash -c '\''curl http://127.0.0.1:8080/'\''"}'
assert_rc "scope 模式 bash -c 嵌套 curl → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"timeout 5 curl http://127.0.0.1:8080/"}'
assert_rc "scope 模式 timeout 包裹 curl → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"env FOO=1 curl http://127.0.0.1:8080/"}'
assert_rc "scope 模式 env 包裹 curl → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"find . -exec curl http://127.0.0.1:8080/ \\;"}'
assert_rc "scope 模式 find -exec curl → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"python3 -c \"import urllib.request; urllib.request.urlopen('"'"'http://127.0.0.1:8080/'"'"')\""}'
assert_rc "scope 模式 python -c 内联网络脚本 → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"grep curl README.md"}'
assert_rc "scope 模式 grep 搜索 curl 文本 → 放行(0)" 0
guard_scope "$HG" Bash "{\"command\":\"python3 \\\"$KIT_DIR/scripts/hunt_probe.py\\\" --scope hunt/scope.json --tag x --case trigger --url http://127.0.0.1:8080/\"}"
assert_rc "scope 模式 hunt_probe.py → 放行(0)" 0
PROBE_DATA_CMD="python3 \"$KIT_DIR/scripts/hunt_probe.py\" --scope hunt/scope.json --tag x --case trigger --url http://127.0.0.1:8080/ --data '{\"x\":\">\"}'"
guard_scope "$HG" Bash "$(python3 -c 'import json,sys; print(json.dumps({"command":sys.argv[1]}))' "$PROBE_DATA_CMD")"
assert_rc "scope 模式 probe data 含 > 仍放行 → 0" 0
guard_scope "$HG" Bash '{"command":"python3 hunt/evil.py"}'
assert_rc "scope 模式执行工作区 python 脚本 → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"bash hunt/evil.sh"}'
assert_rc "scope 模式执行工作区 shell 脚本 → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"node hunt/evil.js"}'
assert_rc "scope 模式执行 node 脚本 → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"docker run --rm alpine wget -qO- http://example.com"}'
assert_rc "scope 模式 docker run 绕过探测 → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"docker ps"}'
assert_rc "scope 模式只读 docker ps → 放行(0)" 0
guard_scope "$HG" Bash '{"command":"timeout -k 1 5 curl http://127.0.0.1:8080/"}'
assert_rc "scope 模式 timeout -k 包裹 curl → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"eval '\''curl http://127.0.0.1:8080/'\''"}'
assert_rc "scope 模式 eval 执行 curl → 拦截(2)" 2
guard_scope "$HG" Bash "{\"command\":\"bash \\\"$KIT_DIR/scripts/hunt-check.sh\\\" --help\"}"
assert_rc "scope 模式运行插件固定 shell 脚本 → 放行(0)" 0
guard_scope "$HG" Bash '{"command":"cat ~/.ssh/id_rsa"}'
assert_rc "scope 模式读敏感宿主路径 → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"echo hi > hunt/scope.json"}'
assert_rc "scope 模式 Bash 改 scope.json → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"rm hunt/sco*"}'
assert_rc "scope 模式通配符删除 scope → 拦截(2)" 2
guard_scope "$HG" Bash '{"command":"cat hunt/scope.json"}'
assert_rc "scope 模式只读 scope.json → 放行(0)" 0
guard_scope "$HG" Bash '{"command":"git push origin main"}'
assert_rc "scope 模式 git push → 拦截(2)" 2
guard_scope "$HG" Read "{\"file_path\":\"$HG/src/app.py\"}"
assert_rc "scope 模式 Read 项目内文件 → 放行(0)" 0
guard_scope "$HG" Read "{\"file_path\":\"$T/hunt_outside.txt\"}"
assert_rc "scope 模式 Read 项目外文件 → 拦截(2)" 2
guard_scope "$HG" Read "{\"file_path\":\"$PLUGIN_ROOT/README.md\"}"
assert_rc "scope 模式 Read 插件 kit 文件 → 放行(0)" 0
guard_scope "$HG" WebFetch '{"url":"http://127.0.0.1:8080/"}'
assert_rc "scope 模式 WebFetch 范围内的 URL → 放行(0)" 0
guard_scope "$HG" WebFetch '{"url":"http://127.0.0.1:9999/"}'
assert_rc "scope 模式 WebFetch 未授权端口 → 拦截(2)" 2
guard_scope "$HG" WebFetch '{"url":"http://example.com/"}'
assert_rc "scope 模式 WebFetch 未授权主机 → 拦截(2)" 2
HG_BAD="$T/hunt_guard_badscope"; mkdir -p "$HG_BAD/hunt"
echo '{"authorization_confirmed":false,"allowed_hosts":["127.0.0.1"],"allowed_ports":[8080]}' > "$HG_BAD/hunt/scope.json"
guard_scope "$HG_BAD" Bash '{"command":"echo hi"}'
assert_rc "scope 无效时 Bash fail-closed → 拦截(2)" 2
guard_scope "$HG_BAD" Write "{\"file_path\":\"$HG_BAD/hunt/agents/x.md\"}"
assert_rc "scope 无效时 Write fail-closed → 拦截(2)" 2

echo "== 17. hunt prior-art / duplicate 检查 =="
cat > "$T/prior_art_fixture.json" <<'JSON'
{
  "totalResults": 1,
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2025-12345",
        "descriptions": [{"lang": "en", "value": "ExampleProduct 1.0 OS command injection"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}]
      }
    }
  ]
}
JSON
run env VUL_NVD_OFFLINE=1 VUL_NVD_FIXTURE_API_SEARCH="$T/prior_art_fixture.json" \
  python3 "$S/hunt_prior_art.py" --records "$T/hunt_records.json" --limit 5
assert_rc "hunt_prior_art records 查询 → 0" 0
assert_out "hunt_prior_art 输出候选 CVE" "CVE-2025-12345"
assert_out "hunt_prior_art 哨兵" "HUNT_PRIOR_ART: OK matches=1"
run env VUL_NVD_OFFLINE=1 VUL_NVD_FIXTURE_API_SEARCH="$T/prior_art_fixture.json" \
  python3 "$S/hunt_prior_art.py" --report "$HPROJ/hunt/findings/VULN-hunt-fixture.md" --fail-on-match
assert_rc "hunt_prior_art --fail-on-match 有匹配 → 1" 1
assert_out "hunt_prior_art report 查询哨兵" "HUNT_PRIOR_ART: OK matches=1"

echo "== 18. 完整固件拟真镜像 / tar 交付 / firmware-verify / register-image =="
cat > "$T/gen_fw_fixture.py" <<'PY'
#!/usr/bin/env python3
import hashlib, json, os, sys
d = sys.argv[1]
os.makedirs(d, exist_ok=True)
tar_bytes = b"firmware-tar-binary\x00" + b"x" * 160
art_dir = d.rstrip("/") + "_artifacts"
os.makedirs(art_dir, exist_ok=True)
tar_name = "fixture-fw-1.0.tar"
open(os.path.join(art_dir, tar_name), "wb").write(tar_bytes)
tar_sha = hashlib.sha256(tar_bytes).hexdigest()
fw_digest = "sha256:" + "b" * 64
checks = [
    {"name": "web-root", "protocol": "http", "port": 80, "path": "/",
     "expect_code": 200, "expect_body": "OK"},
    {"name": "tcp-alt", "protocol": "tcp", "port": 443},
]
results = [
    {"name": "web-root", "ok": True, "protocol": "http", "port": 80, "observed": "HTTP 200"},
    {"name": "tcp-alt", "ok": True, "protocol": "tcp", "port": 443, "observed": "tcp connect ok"},
]
img = {
    "role": "firmware",
    "tag": "fixture/fw:1.0",
    "digest": fw_digest,
    "fidelity": "rootfs-userspace",
    "firmware": {
        "vendor": "Linksys", "product": "LN11", "version": "1.0.9.216616",
        "requested_version": "1.0.9.216616", "filename": "FW_LN11_1.0.9.216616.img",
        "source": "vendor-portal", "sha256": "c" * 64, "rootfs_sha256": "d" * 64,
        "extraction_tool": "unsquashfs 4.6",
        "modifications": ["qemu-arm-static wrapper", "synthetic NVRAM"],
        "fallback": False, "restart": True,
    },
    "emulation": {
        "mode": "qemu-user", "arch": "arm",
        "limitations": ["host kernel; no wireless; no MTD/NVRAM ioctl"],
    },
    "checks": checks,
    "verification": {
        "ok": True, "image_digest": fw_digest, "verified_at": "2026-01-01T00:00:00Z",
        "checks_total": 2, "checks_passed": 2, "results": results, "restart_ok": True,
    },
    "tar_sha256": tar_sha, "tar_bytes": len(tar_bytes),
    "slimming": {
        "profile": "firmware-lossless", "before_bytes": 3072, "after_bytes": 2048,
        "methods": ["lossless-rootfs-carrier-slim"], "verified_digest": fw_digest,
        "rootfs_unchanged": True,
    },
}
m = {"schema": 1, "software": "LN11", "version": "1.0.9.216616",
     "images": [img], "cves": []}
json.dump(m, open(os.path.join(d, "MANIFEST.json"), "w"), ensure_ascii=False, indent=2)
open(os.path.join(d, "FIRMWARE.md"), "w").write(
    "# LN11 固件镜像\n\n原厂固件哈希已核对；已知偏差见 MANIFEST。\n")
PY
gen_fw() { python3 "$T/gen_fw_fixture.py" "$1"; }
mutate_fw() { python3 - "$1" "$2" <<'PY'
import json, sys
p = sys.argv[1]; expr = sys.argv[2]
m = json.load(open(p))
img = m["images"][0] if isinstance(m.get("images"), list) and m.get("images") else m.get("image")
exec(expr, {"m": m, "img": img})
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
}

gen_fw "$T/fw_ok"
run "$S/delivery-check.sh" "$T/fw_ok"
assert_rc "纯固件镜像（cves=[]、checks/verification/tar/FIRMWARE.md）→ 0" 0
assert_out "固件门禁 PASS" "DELIVERY_CHECK: PASS"

gen_fw "$T/fw_md"; rm "$T/fw_md/FIRMWARE.md"
run "$S/delivery-check.sh" "$T/fw_md"
assert_rc "固件镜像缺 FIRMWARE.md → 1" 1

gen_fw "$T/fw_ph"; printf '# TODO\n<已知偏差>\n' > "$T/fw_ph/FIRMWARE.md"
run "$S/delivery-check.sh" "$T/fw_ph"
assert_rc "FIRMWARE.md 留占位符 → 1" 1

gen_fw "$T/fw_nosha"; mutate_fw "$T/fw_nosha/MANIFEST.json" 'img["firmware"]["sha256"]="bad"'
run "$S/delivery-check.sh" "$T/fw_nosha"
assert_rc "固件 provenance sha256 非法 → 1" 1

gen_fw "$T/fw_limits"; mutate_fw "$T/fw_limits/MANIFEST.json" 'img["emulation"]["limitations"]=[]'
run "$S/delivery-check.sh" "$T/fw_limits"
assert_rc "rootfs-userspace limitations 为空 → 1" 1

gen_fw "$T/fw_fallback"; mutate_fw "$T/fw_fallback/MANIFEST.json" 'img["firmware"]["requested_version"]="9.9.9"; img["firmware"]["fallback"]=False'
run "$S/delivery-check.sh" "$T/fw_fallback"
assert_rc "版本回退未声明 fallback → 1" 1
mutate_fw "$T/fw_fallback/MANIFEST.json" 'img["firmware"]["fallback"]=True; img["firmware"]["fallback_reason"]="requested absent"'
run "$S/delivery-check.sh" "$T/fw_fallback"
assert_rc "显式 fallback + reason → 0" 0

gen_fw "$T/fw_badv"; mutate_fw "$T/fw_badv/MANIFEST.json" 'img["verification"]["image_digest"]="sha256:"+"e"*64'
run "$S/delivery-check.sh" "$T/fw_badv"
assert_rc "verification.image_digest 与镜像不符 → 1" 1

gen_fw "$T/fw_nores"; mutate_fw "$T/fw_nores/MANIFEST.json" 'img["verification"]["results"]=img["verification"]["results"][:1]'
run "$S/delivery-check.sh" "$T/fw_nores"
assert_rc "verification.results 与 checks 数目不符 → 1" 1

gen_fw "$T/fw_norestart"; mutate_fw "$T/fw_norestart/MANIFEST.json" 'img["verification"].pop("restart_ok",None)'
run "$S/delivery-check.sh" "$T/fw_norestart"
assert_rc "restart=true 缺 restart_ok → 1" 1

gen_fw "$T/fw_notar"; rm "$T/fw_notar_artifacts/fixture-fw-1.0.tar"
run "$S/delivery-check.sh" "$T/fw_notar"
assert_rc "固件声明的外部 tar 不存在 → 1" 1

gen_fw "$T/fw_extratar"; printf '\x00EXTRA' > "$T/fw_extratar/extra.tar"
run "$S/delivery-check.sh" "$T/fw_extratar"
assert_rc "交付目录内出现 tar（即使外部 tar 正确）→ 1" 1

gen_fw "$T/fw_tarsize"; mutate_fw "$T/fw_tarsize/MANIFEST.json" 'img["tar_bytes"] += 1'
run "$S/delivery-check.sh" "$T/fw_tarsize"
assert_rc "tar_bytes 与实际不符 → 1" 1

gen_fw "$T/fw_tarmod"; printf 'Y' >> "$T/fw_tarmod_artifacts/fixture-fw-1.0.tar"
run "$S/delivery-check.sh" "$T/fw_tarmod"
assert_rc "外部 tar 内容被改导致 sha 不符 → 1" 1

gen "$T/g_empty_cves" "$CVE"; python3 - "$T/g_empty_cves/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"] = []
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_empty_cves"
assert_rc "非固件镜像 cves=[] → 1" 1

# 多镜像：旧 repro + 新 firmware，CVE 必须 verified_on 绑定
gen "$T/fw_multi" "$CVE"
python3 - "$T/fw_multi" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]
mp = os.path.join(d, "MANIFEST.json")
m = json.load(open(mp))
tar_bytes = b"multi-tar\x00" + b"z" * 64
art_dir = d + "_artifacts"
os.makedirs(art_dir, exist_ok=True)
open(os.path.join(art_dir, "fw.tar"), "wb").write(tar_bytes)
fw_digest = "sha256:" + "f" * 64
checks = [{"name": "web", "protocol": "http", "port": 80, "path": "/"}]
fw_img = {
    "role": "firmware", "tag": "fixture/fw:1.0", "digest": fw_digest,
    "fidelity": "rootfs-userspace",
    "firmware": {"vendor": "V", "product": "P", "version": "1.0",
                 "filename": "fw.bin", "source": "local", "sha256": "1" * 64,
                 "rootfs_sha256": "2" * 64, "extraction_tool": "unsquashfs",
                 "modifications": []},
    "emulation": {"mode": "qemu-user", "arch": "arm", "limitations": ["host kernel"]},
    "checks": checks,
    "verification": {"ok": True, "image_digest": fw_digest,
                     "verified_at": "2026-01-01T00:00:00Z", "checks_total": 1,
                     "checks_passed": 1,
                     "results": [{"name": "web", "ok": True, "observed": "HTTP 200"}]},
    "tar_sha256": hashlib.sha256(tar_bytes).hexdigest(), "tar_bytes": len(tar_bytes),
    "slimming": {
        "profile": "firmware-lossless", "before_bytes": 3072, "after_bytes": 2048,
        "methods": ["lossless-rootfs-carrier-slim"], "verified_digest": fw_digest,
        "rootfs_unchanged": True,
    },
}
repro_img = dict(m["image"])
repro_img["role"] = "repro"
m["images"] = [repro_img, fw_img]
m["cves"][0].pop("verified_on", None)
json.dump(m, open(mp, "w"), ensure_ascii=False, indent=2)
open(os.path.join(d, "FIRMWARE.md"), "w").write("# FW\n\n来源/偏差已登记。\n")
PY
run "$S/delivery-check.sh" "$T/fw_multi"
assert_rc "多镜像 CVE 缺 verified_on → 1" 1
python3 - "$T/fw_multi/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p))
m["cves"][0]["verified_on"] = m["image"]["digest"]
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/fw_multi"
assert_rc "多镜像 CVE 正确 verified_on → 0" 0

# 单 repro 镜像声明 tar 时 CVE 也要 verified_on（防止换 tar 后旧 PASS 仍过门禁）
gen "$T/g_tar_repro" "$CVE"
python3 - "$T/g_tar_repro" <<'PY'
import hashlib, json, os, sys
d = sys.argv[1]; mp = os.path.join(d, "MANIFEST.json")
m = json.load(open(mp))
raw = b"repro-tar\x00" + b"q" * 64
art_dir = d + "_artifacts"
os.makedirs(art_dir, exist_ok=True)
open(os.path.join(art_dir, "repro-custom.tar"), "wb").write(raw)
m["image"]["tar_sha256"] = hashlib.sha256(raw).hexdigest()
m["image"]["tar_bytes"] = len(raw)
m["cves"][0].pop("verified_on", None)
json.dump(m, open(mp, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_tar_repro"
assert_rc "repro 声明 tar 但 CVE 缺 verified_on → 1" 1
python3 - "$T/g_tar_repro/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p))
m["cves"][0]["verified_on"] = m["image"]["digest"]
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/delivery-check.sh" "$T/g_tar_repro"
assert_rc "repro 声明 tar + verified_on → 0" 0

# clean-delivery：交付目录内 tar 归档移出，外部 tar 不受影响，门禁 PASS
gen_fw "$T/fw_clean"
mkdir -p "$T/fw_clean/docker"; echo 'FROM scratch' > "$T/fw_clean/docker/Dockerfile"
printf 'deadbeef  fixture-fw-1.0.tar\n' > "$T/fw_clean/fixture-fw-1.0.tar.sha256"
printf 'stray-tar' > "$T/fw_clean/stray.tar"
run "$S/clean-delivery.sh" "$T/fw_clean" --archive "$T/fw_clean_build"
assert_rc "clean-delivery 归档目录内 tar 后门禁 PASS → 0" 0
assert_out "固件 clean 输出 PASS" "CLEAN_DELIVERY: PASS"
assert_file "外部 tar 保持在外部目录" "$T/fw_clean_artifacts/fixture-fw-1.0.tar"
assert_no_file "交付根不保留 tar" "$T/fw_clean/stray.tar"
assert_file "交付目录内 tar 被归档移出" "$T/fw_clean_build/stray.tar"
assert_no_file ".tar.sha256 被归档移出" "$T/fw_clean/fixture-fw-1.0.tar.sha256"
assert_no_file "docker/ 被归档移出" "$T/fw_clean/docker"
assert_file "归档目录保留 .tar.sha256" "$T/fw_clean_build/fixture-fw-1.0.tar.sha256"

# preflight firmware profile 输出工具检查
run "$S/preflight.sh" --profile firmware
assert_out "preflight firmware 输出 profile" "profile=firmware"
assert_out "preflight firmware 输出 firmware-tools 行" "firmware-tools"

# firmware-verify 用 mock docker/curl：假镜像 digest 匹配 + 回写 verification
gen_fw "$T/fw_verify"
python3 - "$T/fw_verify/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); img = m["images"][0]
img.pop("verification", None)
img["firmware"]["restart"] = True
img["checks"] = [
    {"name": "web80", "protocol": "http", "port": 80, "path": "/", "expect_code": 200, "expect_body": "OK"},
    {"name": "web443", "protocol": "http", "port": 443, "path": "/JNAP/", "method": "POST",
     "headers": {"X-JNAP-Action": "x"}, "body": "{}", "expect_code": 200, "expect_body": "OK"},
]
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
FWD="sha256:$(printf 'b%.0s' $(seq 1 64))"
MOCKFW="$T/mockfw"; mkdir -p "$MOCKFW" "$T/fwv_state"
cat > "$MOCKFW/docker" <<'SH'
#!/bin/bash
state="${MOCKFW_STATE:?}"
cmd="${1:-}"
if [ "$cmd" = "image" ] && [ "${2:-}" = "inspect" ]; then
  printf '%s\n' "${MOCK_FW_ID:-}"
  exit 0
fi
if [ "$cmd" = "run" ]; then
  shift; name=""
  while [ $# -gt 0 ]; do
    case "$1" in --name) name="$2"; shift 2 ;; *) shift ;; esac
  done
  [ -n "$name" ] && printf '%s\n' "$name" > "$state/name"
  touch "$state/running"
  exit 0
fi
if [ "$cmd" = "ps" ]; then [ -f "$state/running" ] && cat "$state/name"; exit 0; fi
if [ "$cmd" = "port" ]; then
  case "${3:-}" in
    80/tcp) echo "0.0.0.0:32768"; exit 0 ;;
    443/tcp) echo "0.0.0.0:32769"; exit 0 ;;
    *) exit 1 ;;
  esac
fi
if [ "$cmd" = "logs" ]; then echo "logs"; exit 0; fi
if [ "$cmd" = "restart" ]; then exit 0; fi
if [ "$cmd" = "rm" ]; then rm -f "$state/running"; exit 0; fi
exit 0
SH
cat > "$MOCKFW/curl" <<'SH'
#!/bin/bash
out=""; w=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w) w="$2"; shift 2 ;;
    -X|-H|--data-binary|-m) shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$out" ] && printf '%s' "${MOCK_FW_BODY:-OK}" > "$out"
[ -n "$w" ] && printf '%s' "${MOCK_FW_CODE:-200}"
SH
chmod +x "$MOCKFW/docker" "$MOCKFW/curl"
run env PATH="$MOCKFW:$PATH" MOCKFW_STATE="$T/fwv_state" MOCK_FW_ID="$FWD" \
  MOCK_FW_CODE=200 MOCK_FW_BODY=OK \
  "$S/firmware-verify.sh" fakefw --project "$T/fw_verify" --wait 2 --update-manifest
assert_rc "firmware-verify 全部 checks + restart → 0" 0
assert_out "firmware-verify 输出 PASS 哨兵" "FIRMWARE_VERIFY: PASS checks=2"
if python3 - "$T/fw_verify/MANIFEST.json" "$FWD" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); v = m["images"][0]["verification"]
assert v["ok"] is True and v["image_digest"] == sys.argv[2]
assert v["checks_total"] == 2 and v["checks_passed"] == 2 and v["restart_ok"] is True
assert {r["name"] for r in v["results"]} == {"web80", "web443"}
PY
then PASS=$((PASS+1)); echo "  [ok]   firmware-verify 回写 verification（digest/results/restart_ok）"
else FAIL=$((FAIL+1)); echo "  [FAIL] firmware-verify 回写 verification 内容不对"; fi
run "$S/delivery-check.sh" "$T/fw_verify"
assert_rc "firmware-verify 回写后固件门禁 PASS → 0" 0

gen_fw "$T/fw_badid"
python3 - "$T/fw_badid/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["images"][0].pop("verification", None)
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
rm -f "$T/fwv_state/running"
run env PATH="$MOCKFW:$PATH" MOCKFW_STATE="$T/fwv_state" MOCK_FW_ID="sha256:$(printf 'e%.0s' $(seq 1 64))" \
  MOCK_FW_CODE=200 MOCK_FW_BODY=OK \
  "$S/firmware-verify.sh" fakefw --project "$T/fw_badid" --wait 1 --update-manifest
assert_rc "firmware-verify 镜像 ID 与 MANIFEST digest 不一致 → 1" 1
assert_out "firmware-verify 报 digest 不一致" "digest 不一致"

# export-image：拒绝 tar 写入交付目录；--out-dir 自定义外部目录 + --manifest 回写
gen "$T/exp_man" "$CVE"
run env PATH="$MOCKE:$PATH" MOCK_LOADED="$T/loaded_bad" MOCK_PAYLOAD_DIR="$T/payloaddir" \
  MOCK_ID1="$IDA" MOCK_ID2="$IDA" \
  "$S/export-image.sh" topsec/app:1.0 --out-dir "$T/exp_man" expimg --manifest "$T/exp_man" --role repro --no-sidecar
assert_rc "export-image 拒绝输出到交付目录内 → 2" 2
assert_out "export-image 报输出目录非法" "不能位于交付目录内"
assert_no_file "拒绝时不在交付目录留下 tar" "$T/exp_man/expimg.tar"

run env PATH="$MOCKE:$PATH" MOCK_LOADED="$T/loaded_expman" MOCK_PAYLOAD_DIR="$T/payloaddir" \
  MOCK_ID1="$IDA" MOCK_ID2="$IDA" \
  "$S/export-image.sh" topsec/app:1.0 --out-dir "$T/exp_custom" expimg --manifest "$T/exp_man" --role repro --no-sidecar
assert_rc "export-image --out-dir 外部目录回写清单 → 0" 0
assert_out "export-image --manifest 输出 PASS" "EXPORT_IMAGE: PASS"
assert_file "export-image 产出到自定义外部目录" "$T/exp_custom/expimg.tar"
assert_no_file "交付目录不产生 tar" "$T/exp_man/expimg.tar"
assert_no_file "export-image --no-sidecar 不写 .tar.sha256" "$T/exp_custom/expimg.tar.sha256"
if python3 - "$T/exp_man" "$IDA" "$T/exp_custom/expimg.tar" <<'PY'
import hashlib, json, os, sys
d, ida, tarp = sys.argv[1], sys.argv[2], sys.argv[3]
m = json.load(open(os.path.join(d, "MANIFEST.json")))
img = m["image"]
raw = open(tarp, "rb").read()
assert img["digest"] == ida
assert img["tar_sha256"] == hashlib.sha256(raw).hexdigest()
assert img["tar_bytes"] == len(raw)
assert img["tag"] == "topsec/app:1.0"
PY
then PASS=$((PASS+1)); echo "  [ok]   export-image --manifest 回写 tag/digest/tar_sha256/tar_bytes（外部目录）"
else FAIL=$((FAIL+1)); echo "  [FAIL] export-image --manifest 回写内容不对"; fi

# register-image：导出后把 tar_sha256/tar_bytes/digest 原子写入 MANIFEST
gen "$T/reg_proj" "$CVE"
run python3 "$S/vulctl.py" register-image --project "$T/reg_proj" --role repro \
  --tag "fixture:2.0" --digest "$IDA" --tar-sha256 "$(printf 'a%.0s' $(seq 1 64))" --tar-bytes 1234
assert_rc "register-image → 0" 0
if python3 - "$T/reg_proj/MANIFEST.json" "$IDA" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); img = m["image"]
assert img["digest"] == sys.argv[2] and img["tar_bytes"] == 1234
assert img["tar_sha256"] == "a" * 64 and img["tag"] == "fixture:2.0"
PY
then PASS=$((PASS+1)); echo "  [ok]   register-image 更新 digest/tag/tar_sha256/tar_bytes"
else FAIL=$((FAIL+1)); echo "  [FAIL] register-image 更新内容不对"; fi

echo "== 19. 瘦身审计（slimming）与外部 tar 目录 =="
# slimming 缺失/非法
gen "$T/sl_missing" "$CVE"; mutate_fw "$T/sl_missing/MANIFEST.json" 'm["image"].pop("slimming", None)'
run "$S/delivery-check.sh" "$T/sl_missing"
assert_rc "镜像缺 slimming 审计 → 1" 1
assert_out "报 slimming 缺失" "slimming 缺失"

gen "$T/sl_profile" "$CVE"; mutate_fw "$T/sl_profile/MANIFEST.json" 'm["image"]["slimming"]["profile"]="firmware-lossless"'
run "$S/delivery-check.sh" "$T/sl_profile"
assert_rc "repro 使用错误 slimming.profile → 1" 1
assert_out "报 slimming.profile 不匹配" "slimming.profile"

gen "$T/sl_grow" "$CVE"; mutate_fw "$T/sl_grow/MANIFEST.json" 'm["image"]["slimming"]["after_bytes"]=m["image"]["slimming"]["before_bytes"]+1'
run "$S/delivery-check.sh" "$T/sl_grow"
assert_rc "slimming.after_bytes > before_bytes → 1" 1
assert_out "报 after_bytes 不能大于 before_bytes" "不能大于 before_bytes"

gen "$T/sl_equal" "$CVE"; mutate_fw "$T/sl_equal/MANIFEST.json" 'm["image"]["slimming"]["after_bytes"]=m["image"]["slimming"]["before_bytes"]'
run "$S/delivery-check.sh" "$T/sl_equal"
assert_rc "slimming 未缩小且无 no_shrink_reason → 1" 1
assert_out "报需登记 no_shrink_reason" "no_shrink_reason"
mutate_fw "$T/sl_equal/MANIFEST.json" 'm["image"]["slimming"]["no_shrink_reason"]="镜像已接近最小，继续裁剪会破坏功能"'
run "$S/delivery-check.sh" "$T/sl_equal"
assert_rc "slimming 未缩小但给出理由 → 0" 0

gen "$T/sl_methods" "$CVE"; mutate_fw "$T/sl_methods/MANIFEST.json" 'm["image"]["slimming"]["methods"]=[]'
run "$S/delivery-check.sh" "$T/sl_methods"
assert_rc "slimming.methods 为空 → 1" 1
assert_out "报 methods 必须非空" "slimming.methods"

gen "$T/sl_vdig" "$CVE"; mutate_fw "$T/sl_vdig/MANIFEST.json" 'm["image"]["slimming"]["verified_digest"]="sha256:"+"e"*64'
run "$S/delivery-check.sh" "$T/sl_vdig"
assert_rc "slimming.verified_digest 与镜像 digest 不符 → 1" 1
assert_out "报 verified_digest 必须等于镜像 digest" "verified_digest 必须等于该镜像 digest"

gen_fw "$T/sl_fw_ru"; mutate_fw "$T/sl_fw_ru/MANIFEST.json" 'img["slimming"]["rootfs_unchanged"]=False'
run "$S/delivery-check.sh" "$T/sl_fw_ru"
assert_rc "firmware slimming 未声明 rootfs_unchanged=true → 1" 1
assert_out "报 rootfs_unchanged 必须为 true" "rootfs_unchanged 在 firmware-lossless 下必须为 true"

gen_fw "$T/sl_fw_profile"; mutate_fw "$T/sl_fw_profile/MANIFEST.json" 'img["slimming"]["profile"]="repro-rebuild"'
run "$S/delivery-check.sh" "$T/sl_fw_profile"
assert_rc "firmware 使用 repro-rebuild profile → 1" 1

# slim-audit 写入（repro / firmware）+ 前置条件
gen "$T/sa_repro" "$CVE"
run python3 "$S/vulctl.py" slim-audit --project "$T/sa_repro" --before-bytes 4096 --after-bytes 2048 --methods "multi-stage,slim-base"
assert_rc "slim-audit repro 登记 → 0" 0
assert_out "slim-audit 输出哨兵" "SLIM_AUDIT: PASS profile=repro-rebuild"
if python3 - "$T/sa_repro/MANIFEST.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); s = m["image"]["slimming"]
assert s["profile"] == "repro-rebuild" and s["before_bytes"] == 4096 and s["after_bytes"] == 2048
assert s["methods"] == ["multi-stage", "slim-base"] and s["verified_digest"] == m["image"]["digest"]
PY
then PASS=$((PASS+1)); echo "  [ok]   slim-audit 写回 repro slimming 内容"
else FAIL=$((FAIL+1)); echo "  [FAIL] slim-audit repro 内容不对"; fi
run "$S/delivery-check.sh" "$T/sa_repro"
assert_rc "slim-audit 写回后门禁仍 PASS → 0" 0

gen "$T/sa_repro_nover" "$CVE"
python3 - "$T/sa_repro_nover/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0].pop("verified_on", None)
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run python3 "$S/vulctl.py" slim-audit --project "$T/sa_repro_nover" --before-bytes 4096 --after-bytes 2048 --methods "x"
assert_rc "slim-audit repro 无 verified_on 绑定 → 1" 1
assert_out "slim-audit 报需先 repro-verify 绑定" "verified_on 绑定当前镜像 digest"

gen_fw "$T/sa_fw"
run python3 "$S/vulctl.py" slim-audit --project "$T/sa_fw" --before-bytes 4096 --after-bytes 2048 --methods "lossless-carrier-slim"
assert_rc "slim-audit firmware 缺 --rootfs-unchanged → 2" 2
run python3 "$S/vulctl.py" slim-audit --project "$T/sa_fw" --before-bytes 4096 --after-bytes 2048 --methods "lossless-carrier-slim" --rootfs-unchanged
assert_rc "slim-audit firmware 显式 --rootfs-unchanged → 0" 0
assert_out "slim-audit firmware 哨兵" "SLIM_AUDIT: PASS profile=firmware-lossless"
if python3 - "$T/sa_fw/MANIFEST.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1])); s = m["images"][0]["slimming"]
assert s["profile"] == "firmware-lossless" and s["rootfs_unchanged"] is True
assert s["verified_digest"] == m["images"][0]["digest"]
PY
then PASS=$((PASS+1)); echo "  [ok]   slim-audit 写回 firmware slimming（rootfs_unchanged=true）"
else FAIL=$((FAIL+1)); echo "  [FAIL] slim-audit firmware 内容不对"; fi
run "$S/delivery-check.sh" "$T/sa_fw"
assert_rc "slim-audit firmware 后门禁 PASS → 0" 0

gen_fw "$T/sa_fw_nover"; mutate_fw "$T/sa_fw_nover/MANIFEST.json" 'img.pop("verification", None)'
run python3 "$S/vulctl.py" slim-audit --project "$T/sa_fw_nover" --before-bytes 4096 --after-bytes 2048 --methods "lossless" --rootfs-unchanged
assert_rc "slim-audit firmware 未先 firmware-verify → 1" 1
assert_out "slim-audit 报需先 firmware-verify" "firmware-verify.sh --update-manifest"

# 外部 tar 自定义目录：默认 sibling 找不到→失败；--tar-dir / VUL_TAR_DIR →通过
gen "$T/tar_custom" "$CVE"
mkdir -p "$T/custom_tars"
mv "$T/tar_custom_artifacts/fixture-image-1.0.tar" "$T/custom_tars/"
run "$S/delivery-check.sh" "$T/tar_custom"
assert_rc "tar 在自定义目录但未传 --tar-dir（默认 sibling 缺失）→ 1" 1
assert_out "报未在外部 tar 目录找到" "未在外部 tar 目录找到"
run "$S/delivery-check.sh" "$T/tar_custom" --tar-dir "$T/custom_tars"
assert_rc "delivery-check --tar-dir 自定义目录 → 0" 0
assert_out "自定义 tar 门禁 PASS" "DELIVERY_CHECK: PASS"
run env VUL_TAR_DIR="$T/custom_tars" "$S/delivery-check.sh" "$T/tar_custom"
assert_rc "VUL_TAR_DIR 指定外部目录 → 0" 0
run "$S/delivery-check.sh" "$T/tar_custom" --tar-dir "$T/tar_custom"
assert_rc "--tar-dir 指向交付目录内 → 1" 1
assert_out "报外部 tar 目录不能在交付目录内" "不能在交付目录内"

# 外部目录中的额外旧 tar 不影响匹配；符号链接 tar 被拒
gen "$T/tar_extra" "$CVE"; printf 'old-version' > "$T/tar_extra_artifacts/other-version.tar"
run "$S/delivery-check.sh" "$T/tar_extra"
assert_rc "外部目录含未匹配其它 tar → 0（按哈希匹配）" 0
gen "$T/tar_symlink" "$CVE"; mkdir -p "$T/symstore"
ln -s "$T/tar_symlink_artifacts/fixture-image-1.0.tar" "$T/symstore/link.tar"
run "$S/delivery-check.sh" "$T/tar_symlink" --tar-dir "$T/symstore"
assert_rc "外部 tar 是符号链接 → 1" 1
assert_out "报外部 tar 不能是符号链接" "外部 tar 不能是符号链接"

# clean-delivery 传递 --tar-dir，且不动外部目录
gen_fw "$T/fw_clean_custom"
mkdir -p "$T/fw_custom_store"; mv "$T/fw_clean_custom_artifacts/fixture-fw-1.0.tar" "$T/fw_custom_store/"
echo build > "$T/fw_clean_custom/build.log"
run "$S/clean-delivery.sh" "$T/fw_clean_custom" --archive "$T/fw_clean_custom_build" --tar-dir "$T/fw_custom_store"
assert_rc "clean-delivery --tar-dir 自定义外部目录 → 0" 0
assert_out "clean 自定义 tar 输出 PASS" "CLEAN_DELIVERY: PASS"
assert_file "clean 不动自定义外部 tar" "$T/fw_custom_store/fixture-fw-1.0.tar"

# export-image --manifest 未显式 --out-dir 时默认 sibling <交付目录>_artifacts
gen "$T/exp_default" "$CVE"
run env PATH="$MOCKE:$PATH" MOCK_LOADED="$T/loaded_expdef" MOCK_PAYLOAD_DIR="$T/payloaddir" \
  MOCK_ID1="$IDA" MOCK_ID2="$IDA" \
  "$S/export-image.sh" topsec/app:1.0 --name expimg --manifest "$T/exp_default" --role repro --no-sidecar
assert_rc "export-image 默认外部 sibling 目录 → 0" 0
assert_out "export 默认 sibling 输出 PASS" "EXPORT_IMAGE: PASS"
assert_file "export 默认写入 <project>_artifacts" "$T/exp_default_artifacts/expimg.tar"
assert_no_file "export 默认不在交付目录写 tar" "$T/exp_default/expimg.tar"

echo "== 20. Agent 信号层 / 知识路由 =="
gen "$T/brief_ok" "$CVE"
DIRECT_FULL=$("$S/delivery-check.sh" "$T/brief_ok" 2>&1); DIRECT_RC=$?
DIRECT_LAST=$(printf '%s\n' "$DIRECT_FULL" | awk 'NF { last=$0 } END { print last }')
run "$S/brief-run.sh" -- "$S/delivery-check.sh" "$T/brief_ok"
assert_rc "brief-run 成功退出码与原命令一致 → 0" "$DIRECT_RC"
assert_out "brief-run 成功信号头 rc=0" "VUL_BRIEF: rc=0"
assert_out "brief-run 保留成功哨兵" "DELIVERY_CHECK: PASS"
assert_not_out "brief-run 成功信号层不喷完整章节" "== [1/9]"
LAST=$(printf '%s\n' "$OUT" | awk 'NF { last=$0 } END { print last }')
if [ "$LAST" = "$DIRECT_LAST" ]; then PASS=$((PASS+1)); echo "  [ok]   brief-run 末行哨兵与原命令完全一致"
else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 末行哨兵不一致: [$LAST] vs [$DIRECT_LAST]"; fi
DETAIL=$(printf '%s\n' "$OUT" | sed -n 's/^VUL_BRIEF:.* detail=//p' | head -n 1)
assert_file "brief-run detail 日志存在" "$DETAIL"
if [ -n "$DETAIL" ] && [ -f "$DETAIL" ]; then
  DETAIL_HASH=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$DETAIL" 2>/dev/null || true)
  DETAIL_BYTES=$(wc -c < "$DETAIL" 2>/dev/null | tr -d '[:space:]')
  assert_out "brief-run 信号层含 detail sha256" "sha256=$DETAIL_HASH"
  assert_out "brief-run 信号层含 detail bytes" "bytes=$DETAIL_BYTES"
  if grep -Fq "== [1/9]" "$DETAIL" && grep -Fq "DELIVERY_CHECK: PASS" "$DETAIL"; then
    PASS=$((PASS+1)); echo "  [ok]   detail 含完整原始输出（章节+哨兵）"
  else FAIL=$((FAIL+1)); echo "  [FAIL] detail 缺少完整原始输出"; fi
  MODE_F=$(python3 -c 'import os,stat,sys; print(format(stat.S_IMODE(os.stat(sys.argv[1]).st_mode), "o"))' "$DETAIL" 2>/dev/null || true)
  MODE_D=$(python3 -c 'import os,stat,sys; print(format(stat.S_IMODE(os.stat(sys.argv[1]).st_mode), "o"))' "$(dirname "$DETAIL")" 2>/dev/null || true)
  if [ "$MODE_F" = "600" ] && [ "$MODE_D" = "700" ]; then PASS=$((PASS+1)); echo "  [ok]   brief-run 日志权限 600 / 目录 700"
  else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 日志权限异常 file=$MODE_F dir=$MODE_D"; fi
  case "$DETAIL" in
    "$T"/brief_ok/*|"$T"/brief_ok) FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 日志写进了交付目录: $DETAIL" ;;
    *) PASS=$((PASS+1)); echo "  [ok]   brief-run 日志在交付目录之外" ;;
  esac
  rm -f "$DETAIL" 2>/dev/null || true
fi
if [ -z "$(find "$T/brief_ok" -name '*.log' -print -quit 2>/dev/null)" ]; then PASS=$((PASS+1)); echo "  [ok]   交付目录无 brief 日志残留"
else FAIL=$((FAIL+1)); echo "  [FAIL] 交付目录出现 brief 日志"; fi

# 失败路径：退出码/哨兵一致、错误行保留、完整输出仍在 detail
gen "$T/brief_bad" "$CVE"
rm -f "$T/brief_bad_artifacts/fixture-image-1.0.tar"
DIRECT_FULL=$("$S/delivery-check.sh" "$T/brief_bad" 2>&1); DIRECT_RC=$?
DIRECT_LAST=$(printf '%s\n' "$DIRECT_FULL" | awk 'NF { last=$0 } END { print last }')
run "$S/brief-run.sh" -- "$S/delivery-check.sh" "$T/brief_bad"
assert_rc "brief-run 失败退出码与原命令一致 → 1" "$DIRECT_RC"
assert_out "brief-run 失败信号头 rc=1" "VUL_BRIEF: rc=1"
assert_out "brief-run 保留失败哨兵" "DELIVERY_CHECK: FAIL"
assert_out "brief-run 摘录失败原因" "未在外部 tar 目录找到"
assert_not_out "brief-run 失败也收敛完整章节" "== [1/9]"
LAST=$(printf '%s\n' "$OUT" | awk 'NF { last=$0 } END { print last }')
if [ "$LAST" = "$DIRECT_LAST" ]; then PASS=$((PASS+1)); echo "  [ok]   brief-run 失败末行哨兵与原命令一致"
else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 失败末行哨兵不一致: [$LAST] vs [$DIRECT_LAST]"; fi
DETAIL=$(printf '%s\n' "$OUT" | sed -n 's/^VUL_BRIEF:.* detail=//p' | head -n 1)
assert_file "brief-run 失败 detail 存在" "$DETAIL"
if [ -n "$DETAIL" ] && [ -f "$DETAIL" ]; then
  if grep -Fq "== [1/9]" "$DETAIL" && grep -Fq "未在外部 tar 目录找到" "$DETAIL" && grep -Fq "DELIVERY_CHECK: FAIL" "$DETAIL"; then
    PASS=$((PASS+1)); echo "  [ok]   brief-run 失败 detail 含完整错误与章节"
  else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 失败 detail 不完整"; fi
  rm -f "$DETAIL" 2>/dev/null || true
fi

# 截断必须显式标注；detail 保留被截掉的行；末行哨兵仍最后
run "$S/brief-run.sh" --max-lines 3 -- bash -c 'i=1; while [ "$i" -le 12 ]; do echo "✗ error line $i" >&2; i=$((i+1)); done; echo "DEMO: FAIL"; exit 3'
assert_rc "brief-run 透传退出码 3" 3
assert_out "brief-run 截断信号头 rc=3" "VUL_BRIEF: rc=3"
assert_out "brief-run 截断有显式标注" "省略 9 行"
assert_out "brief-run 截断后仍保留哨兵" "DEMO: FAIL"
assert_not_out "brief-run 截断不打印第 12 行" "error line 12"
LAST=$(printf '%s\n' "$OUT" | awk 'NF { last=$0 } END { print last }')
if [ "$LAST" = "DEMO: FAIL" ]; then PASS=$((PASS+1)); echo "  [ok]   brief-run 截断场景哨兵仍为末行"
else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 截断场景末行不是哨兵: [$LAST]"; fi
DETAIL=$(printf '%s\n' "$OUT" | sed -n 's/^VUL_BRIEF:.* detail=//p' | head -n 1)
if [ -n "$DETAIL" ] && [ -f "$DETAIL" ] && grep -Fq "error line 12" "$DETAIL"; then
  PASS=$((PASS+1)); echo "  [ok]   brief-run 截断的完整行仍在 detail"
else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run detail 缺少被截断行"; fi
rm -f "$DETAIL" 2>/dev/null || true

# 退出码与哨兵矛盾：显式警告、以退出码为准、哨兵仍保留
run "$S/brief-run.sh" -- bash -c 'echo "DEMO: PASS"; exit 7'
assert_rc "brief-run 透传矛盾场景退出码 7" 7
assert_out "brief-run 检出 rc/哨兵矛盾" "与末行哨兵不一致"
assert_out "brief-run 矛盾场景保留原哨兵" "DEMO: PASS"
DETAIL=$(printf '%s\n' "$OUT" | sed -n 's/^VUL_BRIEF:.* detail=//p' | head -n 1)
rm -f "$DETAIL" 2>/dev/null || true

# 无关键词可提炼时兜底保留尾部，且截断显式
run "$S/brief-run.sh" --max-lines 4 -- bash -c 'for i in 1 2 3 4 5 6; do echo "plain-$i"; done; exit 1'
assert_rc "brief-run 无关键词失败退出码 1" 1
assert_out "brief-run 兜底保留末尾行" "plain-6"
assert_out "brief-run 兜底截断标注" "省略前 2 行"
assert_not_out "brief-run 兜底只展示尾部" "plain-2"
DETAIL=$(printf '%s\n' "$OUT" | sed -n 's/^VUL_BRIEF:.* detail=//p' | head -n 1)
rm -f "$DETAIL" 2>/dev/null || true

# 日志不可写时 fail-open：原样透传输出、退出码不变
run env VUL_BRIEF_LOG_DIR=/dev/null/vul-logs "$S/brief-run.sh" -- bash -c 'echo "raw-pass-through"; exit 4'
assert_rc "brief-run fail-open 保留退出码 4" 4
assert_out "brief-run fail-open 原样输出" "raw-pass-through"
assert_out "brief-run fail-open 明确告警" "无法创建日志目录"

# 单行超长错误必须截断展示，detail 保留完整原文
run "$S/brief-run.sh" -- bash -c 'printf "error %02000d\n" 0; exit 1'
assert_rc "brief-run 超长错误行退出码 1" 1
assert_out "brief-run 超长行有截断标注" "行过长已截断"
if [ "${#OUT}" -lt 1500 ]; then PASS=$((PASS+1)); echo "  [ok]   brief-run 超长行信号层保持紧凑（<1500 字符）"
else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 超长行信号层未收敛（${#OUT} 字符）"; fi
DETAIL=$(printf '%s\n' "$OUT" | sed -n 's/^VUL_BRIEF:.* detail=//p' | head -n 1)
if [ -n "$DETAIL" ] && [ -f "$DETAIL" ] && [ "$(wc -c < "$DETAIL" | tr -d '[:space:]')" -gt 2000 ] && grep -Eq 'error 0{100}' "$DETAIL"; then
  PASS=$((PASS+1)); echo "  [ok]   brief-run 超长行完整原文仍在 detail"
else FAIL=$((FAIL+1)); echo "  [FAIL] brief-run 超长行 detail 不完整"; fi
rm -f "$DETAIL" 2>/dev/null || true

# 用法错误
run "$S/brief-run.sh"
assert_rc "brief-run 缺命令 → 2" 2
run "$S/brief-run.sh" --max-lines 0 -- true
assert_rc "brief-run --max-lines 0 → 2" 2

# AGENT-CARD 路径完整性与红线覆盖
CARD="$KIT_DIR/AGENT-CARD.md"
assert_file "AGENT-CARD.md 存在" "$CARD"
assert_file "references/agent-protocol.md 存在" "$KIT_DIR/references/agent-protocol.md"
if python3 - "$CARD" "$KIT_DIR" <<'PY'
import pathlib, re, sys
card = pathlib.Path(sys.argv[1]).read_text()
root = pathlib.Path(sys.argv[2])
paths = sorted(set(re.findall(r'`((?:playbooks|references|scripts|templates)/[^`\s]+)`', card)))
missing = [p for p in paths if not (root / p).exists()]
if missing or not paths:
    print("CARD_MISSING:", missing)
    sys.exit(1)
print(f"CARD_PATHS_OK {len(paths)}")
PY
then PASS=$((PASS+1)); echo "  [ok]   AGENT-CARD 引用的 playbook/reference/script/template 都存在"
else FAIL=$((FAIL+1)); echo "  [FAIL] AGENT-CARD 引用了不存在的路径"; fi
CARD_MISSING=""
for needle in "唯一真源" "--network host" "--privileged" "forbidden_literals" "verified_on" "slimming" "rootfs_unchanged" "tar_sha256" "repro-verify.sh" "CLEAN_DELIVERY: PASS" "hunt_probe.py" "scope.json" "brief-run.sh" "退出码是权威"; do
  grep -Fq -- "$needle" "$CARD" || CARD_MISSING="$CARD_MISSING [$needle]"
done
if [ -z "$CARD_MISSING" ]; then PASS=$((PASS+1)); echo "  [ok]   AGENT-CARD 覆盖关键红线词"
else FAIL=$((FAIL+1)); echo "  [FAIL] AGENT-CARD 缺少红线词:$CARD_MISSING"; fi
if grep -Fq "AGENT-CARD.md" "$PLUGIN_ROOT/agents/docker-image-builder.md" && grep -Fq "brief-run.sh" "$PLUGIN_ROOT/agents/docker-image-builder.md" && grep -Fq "brief-run.sh" "$PLUGIN_ROOT/commands/vul.md" && grep -Fq "AGENT-CARD.md" "$KIT_DIR/WORKFLOW.md"; then
  PASS=$((PASS+1)); echo "  [ok]   agent/command/WORKFLOW 已接入 AGENT-CARD 与 brief-run 协议"
else FAIL=$((FAIL+1)); echo "  [FAIL] 文档未接入 AGENT-CARD/brief-run 协议"; fi

echo
TOTAL=$((PASS + FAIL))
if [ "$FAIL" -eq 0 ]; then
  echo "TESTS: PASS $PASS/$TOTAL"
  exit 0
fi
echo "TESTS: FAIL ($FAIL failed / $TOTAL total)"
exit 1

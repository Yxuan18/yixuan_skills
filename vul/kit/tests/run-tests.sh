#!/bin/bash
# usage: run-tests.sh [--keep] [--help]
#
# docker-image-builder kit 的回归 + 对抗性测试（不访问外网，不改宿主网络）。
# 覆盖：delivery-check 9 项门禁的正反例、repro-verify 严格判读与证据校验、
#       capture-pcap 参数/0 帧 fail-closed/本地 lo 抓包/归档、clean-delivery、status、--help 约定。
# 末行：TESTS: PASS n/n 或 TESTS: FAIL
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
KIT_DIR=$(cd "$SELF_DIR/.." && pwd)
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
os.makedirs(os.path.join(d, "poc"), exist_ok=True)
os.makedirs(os.path.join(d, "evidence"), exist_ok=True)
low, up = cid.lower(), cid.upper()
poc_rel = f"poc/{low}.py"
pcap_rel = f"evidence/{up}.pcap"
rep_rel = f"REPORT-{up}.md"
with open(os.path.join(d, poc_rel), "w") as f:
    f.write('import sys\nprint("REPRO_VERDICT: PASS fixture")\nsys.exit(0)\n')
with open(os.path.join(d, rep_rel), "w") as f:
    f.write(f"# {up}\n\n**复现结果：{verdict}**\n\nfixture report\n")
with open(os.path.join(d, "README.md"), "w") as f:
    f.write(f"# {up} fixture\n")
entry = {"id": up, "title": "fixture", "verdict": verdict,
         "evidence": "fixture evidence line", "poc": poc_rel, "report": rep_rel,
         "verified_at": "2026-01-01T00:00:00Z"}
if packets >= 0:
    p = os.path.join(d, pcap_rel)
    with open(p, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i in range(packets):
            payload = b"\x00" * 20
            f.write(struct.pack("<IIII", i, 0, len(payload), len(payload)))
            f.write(payload)
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    with open(os.path.join(d, "evidence", "SHA256SUMS"), "w") as f:
        f.write(f"{h}  {up}.pcap\n")
    entry.update({"pcap": pcap_rel, "pcap_sha256": h, "pcap_packets": packets})
m = {"schema": 1, "software": "fixture", "version": "1.0", "cves": [entry]}
with open(os.path.join(d, "MANIFEST.json"), "w") as f:
    json.dump(m, f, ensure_ascii=False, indent=2)
PY
gen() { python3 "$T/gen_fixture.py" "$@"; }

CVE="CVE-2026-900001"
LOW="cve-2026-900001"

echo "== 1. 脚本 --help 与用法约定 =="
for s in preflight delivery-check repro-verify capture-pcap verify-image export-image run-app analyze-image clean-delivery status; do
  run "$S/$s.sh" --help
  assert_rc "$s.sh --help 退出 0" 0
done
run "$S/delivery-check.sh" /nonexistent-dir-xyz
assert_rc "delivery-check 不存在目录 → 2" 2

echo "== 2. delivery-check 正例 =="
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

echo "== 3. delivery-check 反例（对抗） =="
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

gen "$T/g_topsec" "$CVE"; echo "note: topsec appears here" >> "$T/g_topsec/REPORT-CVE-2026-900001.md"
run "$S/delivery-check.sh" "$T/g_topsec"
assert_rc "文档含 topsec 字面量 → 1" 1
run env DELIVERY_ALLOW_TOPSEC=1 "$S/delivery-check.sh" "$T/g_topsec"
assert_rc "DELIVERY_ALLOW_TOPSEC=1 经同意放行 → 0" 0

gen "$T/g_log" "$CVE"; echo log > "$T/g_log/dumpcap.log"
run "$S/delivery-check.sh" "$T/g_log"
assert_rc "残留 .log → 1" 1

gen "$T/g_docker" "$CVE"; mkdir "$T/g_docker/docker"; echo "FROM scratch" > "$T/g_docker/docker/Dockerfile"
run "$S/delivery-check.sh" "$T/g_docker"
assert_rc "残留 docker/ 目录 → 1" 1

gen "$T/g_unreg" "$CVE"; cp "$T/g_unreg/poc/$LOW.py" "$T/g_unreg/poc/cve-2026-900002.py"
run "$S/delivery-check.sh" "$T/g_unreg"
assert_rc "磁盘上有未登记 ID 的 POC → 1" 1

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

echo "== 4. repro-verify（严格判读 + 证据校验） =="
rv() { run "$S/repro-verify.sh" "$@"; }

gen "$T/rv_ok" "$CVE"
rv "$T/rv_ok/poc/$LOW.py" --cve "$CVE" --project "$T/rv_ok"
assert_rc "合法 PASS + 有效 PCAP → 0" 0
assert_out "输出哨兵 REPRO_VERIFY: PASS" "REPRO_VERIFY: PASS"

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
if printf '%s' "$OUT" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["verdict"]=="PASS" and d["pcap_packets"]==1 and len(d["pcap_sha256"])==64'; then
  PASS=$((PASS+1)); echo "  [ok]   --json 输出为合法 JSON 且字段正确"
else
  FAIL=$((FAIL+1)); echo "  [FAIL] --json 输出不可解析或字段错误"; printf '%s\n' "$OUT" | head -5
fi

gen "$T/rv_manifest" "$CVE"
python3 - "$T/rv_manifest/MANIFEST.json" <<'PY'
import json, sys
p = sys.argv[1]; m = json.load(open(p)); m["cves"][0]["verdict"] = "UNVERIFIED"; m["cves"][0]["evidence"] = "old"
json.dump(m, open(p, "w"), ensure_ascii=False, indent=2)
PY
run "$S/repro-verify.sh" "$T/rv_manifest/poc/$LOW.py" --cve "$CVE" --project "$T/rv_manifest" --update-manifest
assert_rc "--update-manifest → 0" 0
if python3 - "$T/rv_manifest/MANIFEST.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
c = m["cves"][0]
assert c["verdict"] == "PASS" and c["pcap_packets"] == 1 and len(c["pcap_sha256"]) == 64, c
PY
then PASS=$((PASS+1)); echo "  [ok]   manifest 已回写 verdict/pcap 字段"
else FAIL=$((FAIL+1)); echo "  [FAIL] manifest 未正确回写"; fi

echo "== 5. capture-pcap（参数校验 / 0 帧 fail-closed / 本地 lo 抓包 / 归档） =="
export CAPTURE_STATE_DIR="$T/capstate"
run "$S/capture-pcap.sh" start T1
assert_rc "start 不给 --port/--filter → 2" 2
run "$S/capture-pcap.sh" start "bad tag" --port 80
assert_rc "非法 tag → 2" 2
run "$S/capture-pcap.sh" start T1 --port 80 --filter "tcp port 80"
assert_rc "--port 与 --filter 同时给 → 2" 2

if timeout 5 dumpcap -D >/dev/null 2>&1; then
  PORTE=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
  run "$S/capture-pcap.sh" start T3 --iface lo --max-secs 30 --filter "tcp port 65534"
  assert_rc "start 0 流量过滤器 → 0" 0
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
  ( cd "$T/arch/evidence" && sha256sum -c SHA256SUMS >/dev/null 2>&1 )
  if [ $? -eq 0 ]; then PASS=$((PASS+1)); echo "  [ok]   SHA256SUMS 自验通过"
  else FAIL=$((FAIL+1)); echo "  [FAIL] SHA256SUMS 自验失败"; fi
  run "$S/capture-pcap.sh" discard T2
  assert_rc "discard T2 → 0" 0
  assert_no_file "state 目录已删除" "$T/capstate/T2"
else
  echo "  [skip] dumpcap 不可用，跳过抓包用例（先跑 preflight.sh）"
fi
unset CAPTURE_STATE_DIR

echo "== 6. clean-delivery / status =="
gen "$T/cl" "$CVE"
mkdir -p "$T/cl/docker" "$T/cl/work"; echo "FROM scratch" > "$T/cl/docker/Dockerfile"; echo log > "$T/cl/work/build.log"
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
assert_file "归档保留 docker/Dockerfile" "$T/cl_build/docker/Dockerfile"
assert_file "归档保留 work/build.log" "$T/cl_build/work/build.log"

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

echo "== 7. preflight 输出哨兵 =="
run "$S/preflight.sh"
assert_out "preflight 打印哨兵" "PREFLIGHT:"

echo
TOTAL=$((PASS + FAIL))
if [ "$FAIL" -eq 0 ]; then
  echo "TESTS: PASS $PASS/$TOTAL"
  exit 0
fi
echo "TESTS: FAIL ($FAIL failed / $TOTAL total)"
exit 1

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

usage() {
  awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
}

for arg in "$@"; do
  case "$arg" in
    --help|-h) usage; exit 0 ;;
    -*) break ;;
  esac
done

# shellcheck source=lib.sh
. "$SELF_DIR/lib.sh"
if ! have_cmd python3; then
  printf '%s\n' "✗ 缺少依赖命令: python3（先跑 scripts/preflight.sh 看环境）" >&2
  exit 3
fi
if NATIVE=$(vul_native_bin); then
  exec "$NATIVE" repro-verify "$@"
fi
exec python3 "$SELF_DIR/vulctl.py" repro-verify "$@"

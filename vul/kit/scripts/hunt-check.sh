#!/bin/bash
# usage: hunt-check.sh [--json] <report.md|dir> [<report.md|dir> ...]
#
# 校验漏洞挖掘产出的 CVE 提交规范 Markdown 报告：
#   - 文件名含合法 ID（VULN-<slug> / CVE-YYYY-NNNN+）
#   - 含 CVE_SUBMISSION_JSON JSON 5.x CNA 字段块（title/descriptions/affected/
#     problemTypes(CWE)/metrics(CVSS 3.1)/references/credits/timeline/source）
#   - CWE 描述以 CWE 编号开头、CVSS 3.1 向量/分数/等级一致
#   - 必需的人类可读章节齐全、无模板占位符、Verification status=CONFIRMED
#   - 不含配置的 forbidden_literals
# 末行哨兵：HUNT_CHECK: PASS n/n 或 HUNT_CHECK: FAIL p/t
# 退出码：0 PASS；1 校验失败；2 用法错误；3 配置/环境错误
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

require_cmd python3 || exit "$EX_ENV"
python3 "$SELF_DIR/hunt_report_check.py" "$@"
rc=$?
exit "$rc"

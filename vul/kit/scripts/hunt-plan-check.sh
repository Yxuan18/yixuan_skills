#!/bin/bash
# usage: hunt-plan-check.sh [--root DIR]
#
# 校验漏洞挖掘计划与覆盖情况：
#   - hunt/scope.json 合法且已确认授权
#   - hunt/attack-surface.md 所有 AS-###/FP-### 均为终态（done/blocked/not-applicable）
#     且有结果与 worker 分配，无 pending/in-progress
#   - hunt/plan.json 中每个条目恰好分配一次、worker 数不超过有效上限
#   - 每个 worker 的隔离记录 hunt/agents/<name>.md 存在且非空
# 末行哨兵：HUNT_PLAN: PASS items=N workers=W 或 HUNT_PLAN: FAIL
# 退出码：0 PASS；1 校验失败；2 用法错误；3 配置/环境错误
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SELF_DIR/lib.sh"

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  usage_from_header "$0"
  exit "$EX_OK"
fi

require_cmd python3 || exit "$EX_ENV"
python3 "$SELF_DIR/hunt_plan_check.py" "$@"
rc=$?
exit "$rc"

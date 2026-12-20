---
description: 启动 vul 漏洞挖掘（hunt）流程：逐个排查应用攻击面与功能点，默认派出 4 个 worker 深入挖掘，产出符合 CVE 提交规范的 Markdown
argument-hint: <目标应用/URL/镜像/源码路径> [允许范围、凭据、限制与约束]
---

把用户的漏洞挖掘请求交给插件 `vul` 的 `docker-image-builder` agent，以 hunt（漏洞挖掘）模式执行。

> 路径约定：下文 `${CLAUDE_PLUGIN_ROOT}` 由 Claude Code 在加载插件组件时替换为插件根目录；若未展开，先执行 `echo "$CLAUDE_PLUGIN_ROOT"` 取真实路径。

用户请求：$ARGUMENTS

要求：

1. 先读取当前配置：`bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/config.sh" show`。检查
   `hunt.enabled`（false 时直接告知用户先由用户在配置中开启，不要开始）、`hunt.subagents`
   （默认 4）、`agent.max_subagents`（上限）、`agent.instructions`、`forbidden_literals`、
   `image_prefix`，并把这些值作为约束附在任务里。
2. 如果用户请求为空，或缺少目标/授权范围/允许访问的主机与端口，先向用户询问清楚再委派；
   未经授权范围确认不要开始主动探测。确认后要求 agent 先落盘 `hunt/scope.json`
   （`authorization_confirmed: true` 仅在有授权时），所有 HTTP 探测只走
   `kit/scripts/hunt_probe.py`；创建后不要改 `scope.json`（需变更请用户用 `!` 手动编辑并重采证据）。
3. 用 Agent 工具启动 subagent，subagent_type 为 `vul:docker-image-builder`（若运行时只接受裸名，
   改用 `docker-image-builder`）。在任务开头明确写 `模式：漏洞挖掘（hunt）`，把用户请求原文、
   当前工作目录、已知项目路径、目标与授权范围传入；要求其严格执行
   `${CLAUDE_PLUGIN_ROOT}/kit/playbooks/vuln-hunt.md`：枚举 `hunt/attack-surface.md` 的 AS-/FP- 条目，
   按有效 worker 数（默认 4，受 `agent.max_subagents` 上限约束）并行派出 `vul:vuln-hunter` 子 agent，
   合并复核（含 report ID 的 control/trigger 证据与 `hunt_evidence.py seal/verify`）后生成
   `hunt/findings/VULN-<slug>.md` 与 `hunt/SUMMARY.md`，并跑 `hunt-plan-check.sh`。
4. 主会话不要自己改写交付物或代跑挖掘流程；等 agent 返回后：
   - 独立复跑 `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/hunt-plan-check.sh" --root <project>`，
     核对末行 `HUNT_PLAN: PASS items=N workers=W`；检查 `attack-surface.md` 无 `pending`/`in-progress`。
   - 对每个 report 独立复跑 `python3 "${CLAUDE_PLUGIN_ROOT}/kit/scripts/hunt_evidence.py" verify <manifest>`
     （应为 `HUNT_EVIDENCE: PASS`）以及
     `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/hunt-check.sh" --root <project> <report...>`，
     核对末行是否为 `HUNT_CHECK: PASS n/n`；不一致或失败时以你复跑的结果为准，不要照搬 agent 自述。
   - 按 agent 的结构化汇报转述给用户：目标/授权范围（scope 已确认）、AS/FP 覆盖统计、
     `HUNT_PLAN` 末行原文、worker 数（请求/有效/是否降级）、findings 列表（ID | 标题 | CVSS | 报告路径）、
     证据 manifest 校验与 `HUNT_CHECK` 末行原文（注明独立复跑）、未确认候选/blocked 项、
     prior-art 检查结果、summary 路径与下一步。

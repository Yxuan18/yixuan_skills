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
   未经授权范围确认不要开始主动探测。
3. 用 Agent 工具启动 subagent，subagent_type 为 `vul:docker-image-builder`（若运行时只接受裸名，
   改用 `docker-image-builder`）。在任务开头明确写 `模式：漏洞挖掘（hunt）`，把用户请求原文、
   当前工作目录、已知项目路径、目标与授权范围传入；要求其严格执行
   `${CLAUDE_PLUGIN_ROOT}/kit/playbooks/vuln-hunt.md`：枚举 `hunt/attack-surface.md` 的 AS-/FP- 条目，
   按有效 worker 数（默认 4，受 `agent.max_subagents` 上限约束）并行派出 `vul:vuln-hunter` 子 agent，
   合并复核后生成 `hunt/findings/VULN-<slug>.md` 与 `hunt/SUMMARY.md`。
4. 主会话不要自己改写交付物或代跑挖掘流程；等 agent 返回后：
   - 对返回的每个 report 独立复跑一次 `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/hunt-check.sh" <report...>`，
     核对末行是否为 `HUNT_CHECK: PASS n/n`；不一致或失败时以你复跑的结果为准，不要照搬 agent 自述。
   - 检查 `hunt/attack-surface.md` 无 `pending`/`in-progress` 条目。
   - 按 agent 的结构化汇报转述给用户：目标/授权范围、AS/FP 覆盖统计、worker 数（请求/有效/是否降级）、
     findings 列表（ID | 标题 | CVSS | 报告路径）、`HUNT_CHECK` 末行原文（注明独立复跑）、
     未确认候选与 blocked 项、summary 路径与下一步。

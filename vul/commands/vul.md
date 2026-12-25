---
description: 启动 vul 流程：把本次请求交给插件 vul 的 docker-image-builder agent 执行；支持 --hunt 漏洞挖掘选项
argument-hint: [--hunt] [要做什么：构建镜像 / 复现 CVE / 抓包取证 / 交付门禁 / 漏洞挖掘 ...]
---

把用户的请求交给插件 `vul` 的 `docker-image-builder` agent 执行。

> 路径约定：下文 `${CLAUDE_PLUGIN_ROOT}` 由 Claude Code 在加载插件组件时替换为插件根目录；若未展开，先执行 `echo "$CLAUDE_PLUGIN_ROOT"` 取真实路径。

用户请求：$ARGUMENTS

要求：

1. 先读取当前配置：`bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/config.sh" show`，把关键项（`image_prefix`、`forbidden_literals`、`agent.max_subagents`、`agent.instructions`、`expand.enabled`、`expand.max_candidates`、`expand.auto_reproduce`、`hunt.enabled`、`hunt.subagents`）作为约束附在任务里。
2. 判断模式：
   - 如果用户请求以 `--hunt` 开头（去掉该选项后再作为目标/需求）或明确是漏洞挖掘/攻击面排查：
     这是 **hunt 模式**。若 `hunt.enabled=false`，告知用户需先由用户在配置中开启，不要开始；
     要求在任务开头写 `模式：漏洞挖掘（hunt）`，按 `playbooks/vuln-hunt.md` 执行（先落盘
     `hunt/scope.json` 并在用户确认授权后设 `authorization_confirmed: true`；HTTP 探测只走
     `hunt_probe.py`；默认 `hunt.subagents` = 4 个 worker，受 `agent.max_subagents` 上限约束；
     逐个排查 AS-/FP- 条目，复核后用 `hunt_evidence.py seal/verify` 封存证据，生成符合 CVE 提交规范
     的 `hunt/findings/VULN-<slug>.md`，并通过 `hunt-plan-check.sh` 与 `hunt-check.sh`）。
   - 否则按构建/复现/交付流程执行：用户要完整固件/像真机/固件仿真时，
     读 `kit/playbooks/firmware-image.md`（多镜像 role、firmware-verify、slim-audit、FIRMWARE.md、外部 tar 交付）；
     普通镜像/复现走 `image-build.md` / `vuln-reproduce.md`。
3. 用 Agent 工具启动 subagent，subagent_type 为 `vul:docker-image-builder`（若运行时只接受裸名，改用 `docker-image-builder`）；单次直接子 agent 数量不得超过 `agent.max_subagents`。
4. 把上面的用户请求原文作为任务传入，并附上当前工作目录与已知的相关项目路径。
5. 如果请求为空，先问用户要做什么，再委派。
6. 主会话不要自己改写交付物或代跑构建/复现/挖掘流程；等 agent 返回后独立复核（噪声命令用
   `brief-run.sh` 收敛输出：退出码权威、末行保留原哨兵、完整 output 在 detail 私有日志；失败先看
   错误摘录，仍不足再按需读 detail，不要用 LLM 摘要替代哨兵原文）：
   - 普通模式：对最终交付目录独立复跑一次
     `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/brief-run.sh" -- bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/delivery-check.sh" <交付目录> [--tar-dir <外部 tar 目录>]`
     （未自定义外部目录可省略：默认 sibling `<交付目录>_artifacts` 或 `VUL_TAR_DIR`），核对退出码 0 且
     末行为 `DELIVERY_CHECK: PASS`（校验 provenance、checks/verification、slimming、FIRMWARE.md、
     外部 tar 与 verified_on，且交付目录内无 tar）；不一致或失败时以你复跑的退出码/结果为准，
     不要照搬 agent 的自述。
   - hunt 模式：独立复跑
     `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/brief-run.sh" -- bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/hunt-plan-check.sh" --root <project>`
     （应为 `HUNT_PLAN: PASS`）；对返回的每个 report 的 manifest 独立复跑
     `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/brief-run.sh" -- python3 "${CLAUDE_PLUGIN_ROOT}/kit/scripts/hunt_evidence.py" verify <manifest>`
     （应为 `HUNT_EVIDENCE: PASS`）以及
     `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/brief-run.sh" -- bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/hunt-check.sh" --root <project> <report...>`，
     核对退出码 0 且末行为 `HUNT_CHECK: PASS n/n`；不一致或失败时以你复跑的退出码/结果为准。
   - 按 agent 的结构化汇报转述给用户：环境、每条漏洞的 verdict/证据/产物、扩展结果（关键词/候选数/候选文档/跳过或失败原因）、门禁末行原文（注明哪些是你独立复跑得到的）、边界与未做事项；hunt 模式按目标/授权范围（scope 已确认）、AS/FP 覆盖统计（无 pending）、HUNT_PLAN 末行、worker 数/降级、findings 列表、证据校验与 HUNT_CHECK 末行、summary 路径与下一步汇报。

---
description: 启动 vul 流程：把本次请求交给插件 vul 的 docker-image-builder agent 执行
argument-hint: [要做什么：构建镜像 / 复现 CVE / 抓包取证 / 交付门禁 ...]
---

把用户的请求交给插件 `vul` 的唯一 agent 执行。

> 路径约定：下文 `${CLAUDE_PLUGIN_ROOT}` 由 Claude Code 在加载插件组件时替换为插件根目录；若未展开，先执行 `echo "$CLAUDE_PLUGIN_ROOT"` 取真实路径。

用户请求：$ARGUMENTS

要求：

1. 先读取当前配置：`bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/config.sh" show`，把关键项（`image_prefix`、`forbidden_literals`、`agent.max_subagents`、`agent.instructions`、`expand.enabled`、`expand.max_candidates`、`expand.auto_reproduce`）作为约束附在任务里。
2. 用 Agent 工具启动 subagent，subagent_type 为 `vul:docker-image-builder`（若运行时只接受裸名，改用 `docker-image-builder`）；子 agent 数量不得超过 `agent.max_subagents`。
3. 把上面的用户请求原文作为任务传入，并附上当前工作目录与已知的相关项目路径。
4. 如果请求为空，先问用户要做什么，再委派。
5. 主会话不要自己改写交付物或代跑构建/复现流程；等 agent 返回后：
   - 对最终交付目录独立复跑一次 `bash "${CLAUDE_PLUGIN_ROOT}/kit/scripts/delivery-check.sh" <交付目录>`，核对末行是否为 `DELIVERY_CHECK: PASS`；不一致或失败时以你复跑的结果为准，不要照搬 agent 的自述。
   - 按 agent 的结构化汇报转述给用户：环境、每条漏洞的 verdict/证据/产物、扩展结果（关键词/候选数/候选文档/跳过或失败原因）、门禁末行原文（注明哪些是你独立复跑得到的）、边界与未做事项。

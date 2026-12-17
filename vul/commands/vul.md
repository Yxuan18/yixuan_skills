---
description: 启动 vul 流程：把本次请求交给插件 vul 的 docker-image-builder agent 执行
argument-hint: [要做什么：构建镜像 / 复现 CVE / 抓包取证 / 交付门禁 ...]
---

把用户的请求交给插件 `vul` 的唯一 agent 执行。

用户请求：$ARGUMENTS

要求：

1. 用 Agent 工具启动 subagent，subagent_type 为 `vul:docker-image-builder`（若运行时只接受裸名，改用 `docker-image-builder`）。
2. 把上面的用户请求原文作为任务传入，并附上当前工作目录与已知的相关项目路径。
3. 如果请求为空，先问用户要做什么，再委派。
4. 主会话不要自己改写交付物或代跑流程；等 agent 返回后，按它的结构化汇报转述给用户：
   环境、每条漏洞的 verdict/证据/产物、门禁末行原文、边界与未做事项。

# 攻击面与功能点清单 — __TBD_TARGET__

## 范围与授权

- 目标（镜像 / URL / 源码路径 / 固件）：__TBD_TARGET__
- 允许访问的主机与端口：__TBD_ALLOWED_SCOPE__
- 机器可校验范围：`hunt/scope.json`（`authorization_confirmed: true` 后才允许探测）
- 可用凭据 / 账号：__TBD_CREDENTIALS__
- 明确不在范围内：__TBD_OUT_OF_SCOPE__
- 用户已确认授权测试：__TBD_AUTHORIZATION_STATUS__
- 限速 / 时间 / 禁止动作：__TBD_LIMITS__

## 排查清单（逐个排查，不允许留 pending）

| ID | 类型 | 攻击面 / 功能点 | 入口（方法/路径/协议） | 参数 / 数据流 | 认证要求 | 来源证据 | 疑似漏洞类 | 分配 Worker | 状态 | 结果 / 发现 |
|---|---|---|---|---|---|---|---|---|---|---|
| AS-001 | attack-surface | __TBD_SURFACE__ | __TBD_ENTRYPOINT__ | __TBD_PARAMS__ | __TBD_AUTH__ | __TBD_SOURCE_EVIDENCE__ | __TBD_RISK_CLASS__ | W1 | pending | |
| FP-001 | feature-point | __TBD_FEATURE__ | __TBD_ENTRYPOINT__ | __TBD_PARAMS__ | __TBD_AUTH__ | __TBD_SOURCE_EVIDENCE__ | __TBD_RISK_CLASS__ | W2 | pending | |

## 规则

- `类型`：`attack-surface`（端点/协议/解析器/暴露面）或 `feature-point`（业务功能/用户流程）。
- `状态`：`pending` → `in-progress` → `done` / `blocked` / `not-applicable`；
  交付时不允许 `pending` 或 `in-progress`，`blocked` / `not-applicable` 必须写清原因。
- 每个条目都要有至少一次“尝试记录”或“不适用理由”，结果写发现 ID（如 `VULN-xxx`）或 `none`。
- 发现详情写入 `hunt/findings/VULN-<slug>.md`；未确认候选只写进 `hunt/SUMMARY.md`，
  不得冒充 CVE-ready 报告。
- Worker 只能写各自隔离文件 `hunt/agents/worker-<n>.md` 与 `hunt/evidence/worker-<n>-<slug>/`
  （由 `hunt_probe.py` 生成），不得修改本清单、`plan.json`、`scope.json`、`findings/` 或配置。
- 运行中应用的 HTTP 探测统一使用 `hunt_probe.py`（受 `hunt/scope.json` 约束并留脱敏证据）；
  禁止 curl/wget/WebFetch/内联脚本绕过 scope。

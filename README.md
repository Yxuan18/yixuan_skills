# Yixuan Skills

个人 Claude Code Skills 集合，用于安全相关的自动化任务。

## Skills 总览

| Skill | 功能 | 触发词示例 |
|-------|------|-----------|
| **daily-cve-report** | 从 NVD 获取 CVSS ≥ 7.0 高危漏洞，生成安全日报 | `今日 CVE`、`生成 CVE 报告` |
| **cve-http-filter** | 从 GitHub CVE 文档筛选远程 HTTP 可触发漏洞（AV:N） | `筛选远程HTTP漏洞`、`CVE筛选发企业微信` |
| **cve-triage** | 对 CVE 日报做复现优先级排序（E/I/R/F 启发式评分）并筛出 Docker 可复现项 | `CVE 排序`、`复现优先级`、`Docker 可复现排序` |
| **nightly-cve-repro** | 夜间 CVE 复现流水线编排：23:40 日报 → triage 排序 → vul 复现（含扩展）→ 次日 08:10 停派 drain → 仅严格 PASS 同步 GitHub labs 并飞书简报 | `夜间 CVE 复现`、`隔夜 CVE 流水线`、`nightly CVE pipeline` |
| **pcap-generator** | 生成 PCAP 文件用于 Suricata 规则测试 | `生成PCAP`、`simulate HTTP traffic` |
| **mail-qq** | 通过 QQ 邮箱 SMTP 发送邮件，支持 HTML/附件/抄送 | `发送邮件`、`发邮件通知` |
| **cnnvd-format** | 将 CNNVD 新格式 XML 转换为旧格式（标签重命名 + 结构归一），可选择性删除 `<PAV>` 节点 | `CNNVD 转换`、`去除 CNNVD PAV` |
| **mitre-cve-request** | 生成、校验并提交符合 CVE 规范的记录请求 | `CVE 提交`、`MITRE CVE request` |
| **vul** | 插件：单 CVE 复现、NVD/CVE.org 扩展检索、漏洞挖掘与门禁 | `/vul:vul`、`/vul:hunt` |

---

### daily-cve-report
自动从 NVD 获取过去 24 小时发布的 CVSS >= 7.0 高危漏洞，生成格式化安全报告。

| 触发词 | 说明 |
|--------|------|
| `今日 CVE`、`CVE 日报` | 获取今日 CVE 报告 |
| `生成 CVE 报告`、`每日安全报告` | 生成完整报告 |

**文档：**
- `SKILL.md` — 触发词 + 快速启动
- `CONFIG.md` — 环境变量 + 代理配置
- `IOC.md` — CWE → IOC 映射表
- `TROUBLESHOOTING.md` — 常见问题处理

### cve-http-filter
从 GitHub CVE 文档筛选远程 HTTP 可触发的漏洞（AV:N）。

| 触发词 | 说明 |
|--------|------|
| `筛选远程HTTP漏洞` | 仅筛选 |
| `CVE筛选发企业微信` | 筛选 + 推送 |

**文档：**
- `SKILL.md` — 触发词 + 快速启动
- `CONFIG.md` — 环境变量 + 代理配置
- `TROUBLESHOOTING.md` — 常见问题处理

### cve-triage
对 `daily-cve-report` 产出的 `cve_report_<date>.md` 按"最值得复现"排序：模型逐条给出 E/I/R/F 启发式评分与是否 Docker 可复现判定（附 Situation 原文证据），脚本确定性校验、计分、排序并每 10 条一组渲染。

| 触发词 | 说明 |
|--------|------|
| `CVE 排序`、`漏洞排序` | 生成 `_ranked.md`（全量）与 `_ranked_docker.md`（Docker 可复现） |
| `复现优先级`、`最值得复现的漏洞` | 按影响范围分排序 |
| `Docker 可复现排序`、`rank CVE report` | 仅保留 Docker 可复现项并附排除清单 |

**文档：**
- `SKILL.md` — 触发词、四步工作流与对抗式约束
- `RUBRIC.md` — E/I/R/F 评分细则、Docker 可复现口径、judgments JSON 结构
- 环境变量：`CVE_TRIAGE_WEIGHTS`（默认 `E=0.40,I=0.35,R=0.25`）

### nightly-cve-repro
夜间 CVE 复现流水线编排器：北京时间 23:40 生成当日日报，调用 `/cve-triage` 产出排序，按排名用 `vul` 复现（开启候选扩展），次日 08:10 停止新 seed 和新扩展候选并排空在跑任务，严格 only-PASS 交付物同步到 GitHub labs，并用 `/lark-im` 发送简报。严格 PASS 要求独立门禁 PASS 且绑定 `manifest_sha256`+全树 `artifact_digest`（门禁前后不变）、MANIFEST 全 PASS、`verified_on` 匹配镜像 digest、`nonce` 与 `pcap_sha256` 证据完整性通过；`verify-item` 的 `ok`/`strict_pass` 仅在严格 PASS 时为 true，`queue-finish` 拒绝 PASS 且已完成项不可改；`sync` 复制前复核源快照并校验目标树 digest。维护跨轮次全局 PASS 登记表：历史已 PASS 的 CVE 在队列构建与候选检索阶段跳过（`queue-build --resume` 也重查 pending）；支持 MANIFEST 声明的别名（如 GHSA/CVE 配对）去重/撤销/known 列表；owner 按逻辑 software/version 识别，本地 canonical 目录优先于 labs 镜像。同一软件/版本复用唯一 canonical `<software>_<version>` 目录（禁止 `_r2`/`_r3` 轮次目录或非 canonical 替代目录，同产品跨 run 串行），只通过原子合并追加新 CVE 并复用已有镜像；已存在 labs 目录仅允许增量更新（保留旧 CVE/文件/镜像 digest 与同 digest image 元数据），否则拒绝覆盖。扩展候选用 `claim-cve` 做 run 级认领/租约，`queue-next` 跳过同产品被阻塞项；`sync` 使用 GH_DIR 全局锁、`--dry-run` 预检、崩溃日志恢复，本地未推送 labs 提交自动重试 push，分叉/push 被拒时禁用自动 rebase 保留本地 commit 并要求人工处理。登记表写入使用 `<registry>.lock` 事务与 `.bak` 备份，扫描只信任快照绑定的复核记录和已提交干净的 labs，旧/污染记录隔离；提供 `registry-import`/`registry-revoke`/`registry-unrevoke` 管理迁移与撤销。

| 触发词 | 说明 |
|--------|------|
| `夜间 CVE 复现`、`隔夜 CVE 流水线` | 启动完整夜间流水线 |
| `nightly CVE pipeline`、`跑今晚 CVE 复现流水线` | 同上（英文/口语触发） |

**文档：**
- `SKILL.md` — 可移植路径/环境变量、锁定策略、编排流程与时间线
- `references/runbook.md` — 完整可复制命令、恢复步骤、worker 提示词骨架
- `references/agent-brief-common.md` — 通用 worker 约束（安全红线、交付物、历史去重、canonical 目录复用、扩展、停派）
- `scripts/nightly.py` — 确定性阶段 CLI（`paths`/init/preflight/report/triage/queue/heartbeat/reap/claim-cve/verify/finalize/sync/notify/registry-import/registry-revoke/registry-unrevoke）
- 环境变量：`NIGHTLY_BASE`（默认 `<仓库父目录>/chat`）、`NIGHTLY_REGISTRY`（默认 `$NIGHTLY_BASE/.catalog/reproduced_cves.json`）、`NIGHTLY_DAILY_DIR`、`NIGHTLY_TRIAGE_DIR`、`NIGHTLY_VUL_KIT`、`NIGHTLY_TAR_DIR`、`NIGHTLY_GH_DIR`、`NIGHTLY_GH_BRANCH`、`NIGHTLY_TZ_OFFSET_HOURS`、`NIGHTLY_TZ_LABEL`、`NIGHTLY_MIN_FREE_GB`、`NIGHTLY_PROJECT_ROOTS`、`NIGHTLY_RESERVED_DIRS`、`NIGHTLY_AGENT_BRIEF`、`NIGHTLY_LEASE_MINUTES`、`NIGHTLY_REPORT_ATTEMPTS`、`NIGHTLY_TMP_DIR`、`NIGHTLY_SKIP_GITHUB`、`NIGHTLY_SKIP_NOTIFY`、`NIGHTLY_GIT_AUTHOR_NAME`、`NIGHTLY_GIT_AUTHOR_EMAIL`
- 测试：`tests/test_nightly.py`（`python3 -m unittest discover -s nightly-cve-repro/tests`）

### pcap-generator
生成 PCAP 文件用于 Suricata 规则测试。

| 触发词 | 说明 |
|--------|------|
| `生成PCAP`、`create PCAP` | 生成数据包捕获 |
| `test Suricata`、`simulate HTTP traffic` | 模拟 HTTP 流量 |

**文档：**
- `SKILL.md` — 触发词 + 快速启动
- `PATTERNS.md` — 常见 HTTP 模式 curl 命令
- `API.md` — `generate_pcap_direct.py` 函数接口
- `TROUBLESHOOTING.md` — 常见问题处理

### mail-qq
通过 QQ 邮箱 SMTP 发送邮件，支持 HTML / plain 正文、抄送、附件，可从本地文件读取邮件正文。

| 触发词 | 说明 |
|--------|------|
| `发送邮件`、`发邮件` | 发送简单邮件 |
| `发送邮件通知` | 发送带通知内容的邮件 |
| `QQ mail` | QQ 邮箱发送 |

**文档：**
- `SKILL.md` — 触发词 + 快速启动
- `CONFIG.md` — 环境变量 + 授权码说明
- `TROUBLESHOOTING.md` — 常见问题处理

### cnnvd-format
将 CNNVD（中国国家信息安全漏洞库）新格式 XML 转换为旧格式（标签重命名 + 结构归一），转换前可选择性删除 `<PAV>` 节点。

| 触发词 | 说明 |
|--------|------|
| `CNNVD 转换`、`cnnvd convert` | 新格式转旧格式 |
| `CNNVD PAV 移除`、`去除 CNNVD PAV` | 删除 `<PAV>` 节点 |

**文档：**
- `SKILL.md` — 触发词 + 快速启动
- `CONFIG.md` — 环境要求 + 可移植性说明
- `TROUBLESHOOTING.md` — 常见问题处理

## 目录结构

```
yixuan_skills/
├── daily-cve-report/
│   ├── SKILL.md              # 触发词 + 快速启动
│   ├── CONFIG.md             # 环境变量
│   ├── IOC.md                # CWE → IOC
│   ├── TROUBLESHOOTING.md    # 常见问题
│   └── scripts/
│       ├── main.py
│       ├── fetch_cves.py
│       ├── format_report.py
│       └── requirements.txt
├── cve-http-filter/
│   ├── SKILL.md
│   ├── CONFIG.md
│   ├── TROUBLESHOOTING.md
│   └── cve_http_filter.py
├── cve-triage/
│   ├── SKILL.md              # 工作流 + 对抗式约束
│   ├── RUBRIC.md             # E/I/R/F 评分细则 + Docker 口径
│   ├── scripts/
│   │   ├── parse_report.py   # 报告 Markdown -> JSON
│   │   └── build_ranked.py   # 校验 judgments + 计分排序渲染
│   └── tests/                # unittest + fixtures
├── nightly-cve-repro/
│   ├── SKILL.md              # 编排流程 + 锁定策略 + 环境变量
│   ├── references/
│   │   ├── runbook.md        # 完整命令与恢复手册
│   │   └── agent-brief-common.md # 通用 worker brief
│   ├── scripts/
│   │   └── nightly.py        # 确定性阶段 CLI
│   └── tests/                # unittest
├── pcap-generator/
│   ├── SKILL.md
│   ├── PATTERNS.md           # curl 模式
│   ├── API.md                # 函数接口
│   ├── TROUBLESHOOTING.md
│   ├── settings.ini
│   └── scripts/
│       ├── generate_pcap.py           # Web API 封装
│       └── generate_pcap_direct.py  # scapy 直接生成
├── mail-qq/
│   ├── SKILL.md
│   ├── CONFIG.md              # 环境变量 + 授权码说明
│   ├── TROUBLESHOOTING.md
│   ├── .env.example
│   └── scripts/
│       └── mail_qq.py        # SMTP 发送 + CLI
├── cnnvd-format/
│   ├── SKILL.md
│   ├── CONFIG.md              # 环境要求 + 可移植性
│   ├── TROUBLESHOOTING.md
│   └── scripts/
│       ├── process_cnnvd.py         # 主入口：完整管道
│       ├── remote_pav.py            # 流式删除 <PAV> 节点
│       └── transform_cnnvd_xml.py   # 新格式转旧格式
├── README.md
├── CLAUDE.md
└── .gitignore
```

## 安装

```bash
# 克隆仓库
git clone https://github.com/Yxuan18/yixuan_skills.git

# 项目级安装（推荐）
ln -s /path/to/yixuan_skills/daily-cve-report ./skills/

# 全局安装
cp -r /path/to/yixuan_skills/* ~/.claude/skills/
```

## 开发规范

- SKILL.md 必须包含 `name` 和 `description`
- 敏感信息不提交（使用 `.env.example` 模板）
- Python 代码使用 `logging` 而非 `print()`
- 配置通过环境变量而非硬编码
- 文档按需拆分，SKILL.md 只保留必要信息

## 许可

本项目采用 [MIT License](LICENSE) 开源。
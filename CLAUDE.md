# [CLAUDE.md](http://CLAUDE.md)

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 仓库概述

这是一个 Claude Code Skills 集合仓库，用于安全相关的自动化任务。每个 skill 是独立的模块，专注于特定场景。

## 项目结构

```
yixuan_skills/
├── daily-cve-report/     # CVE 每日安全报告工具
│   ├── SKILL.md
│   ├── .env.example
│   ├── tests/
│   └── scripts/
│       ├── fetch_cves.py
│       ├── cveorg_fetch.py
│       ├── cve_source.py
│       ├── format_report.py
│       ├── main.py
│       └── requirements.txt
├── cve-http-filter/      # CVE AV:N 远程漏洞筛选与推送工具
├── cve-triage/           # CVE 报告复现优先级排序与 Docker 可复现筛选
├── nightly-cve-repro/    # 夜间 CVE 复现流水线编排（日报→triage→复现→同步→简报）
├── pcap-generator/       # PCAP 文件生成工具
├── mail-qq/              # QQ 邮箱 SMTP 发送工具
├── cnnvd_format/         # CNNVD XML 格式转换工具
├── mitre-cve-request/    # CVE 记录生成、校验与提交工具
├── vul/                  # Claude Code 漏洞挖掘/复现插件
├── README.md
├── CLAUDE.md
└── .gitignore
```

## Skills

### daily-cve-report

自动从 NVD 获取过去 24 小时发布的 CVSS >= 7.0 高危漏洞，生成格式化安全报告。

**作为 Claude Code Skill 使用：**
直接用自然语言触发，如 "今日 CVE"、"生成 CVE 报告"、"安全漏洞报告"

**内部实现（Python 脚本）：**

```bash
cd daily-cve-report/scripts
pip install -r requirements.txt
python3 main.py
```

**环境变量配置（可选）：**

| 变量                           | 说明         | 默认值            |
| ---------------------------- | ---------- | -------------- |
| `HTTP_PROXY` / `HTTPS_PROXY` | 代理地址       | 无              |
| `MIN_CVSS_SCORE`             | 最低 CVSS 评分 | 7.0            |
| `CVE_OUTPUT_FILE`            | 输出文件名      | cve\_report.md |

**触发场景：**

- "今日 CVE"
- "生成 CVE 报告"
- "安全漏洞报告"
- "每日安全报告"

### cve-http-filter

从 GitHub 托管的 CVE 文档（如 `https://github.com/ycdxsb/PocOrExp_in_Github/blob/main/Today.md`）提取 CVE 编号，过滤出满足以下条件的漏洞：

- **AV:N**（CVSS 向量中 Attack Vector = Network，即远程网络可触发）
- **HTTP 可触发**（漏洞可通过发送 HTTP 请求来触发，而非本地/Bluetooth/物理接触/非HTTP协议）

使用方法（优先 Python 脚本，回退浏览器）：

1. Python 直接请求 GitHub Raw URL 提取 CVE
2. NVD REST API (`https://services.nvd.nist.gov/rest/json/cves/2.0`) 获取 CVSS 向量
3. 按 AV:N 筛选，输出 Markdown 表格
4. curl subprocess + 代理推送企业微信

触发场景：

- "帮我筛选远程HTTP漏洞"
- "CVE筛选发企业微信"
- "跑一次新的 CVE"
- "过一遍，发我企业微信"

### cve-triage

对 `daily-cve-report` 输出的 `cve_report_<date>.md` 做"最值得复现"优先级排序：模型给出 E/I/R/F 启发式评分与是否 Docker 可复现判定（附原文证据），脚本校验、计分、排序并每 10 条一组渲染 `_ranked.md` 与 `_ranked_docker.md`（附排除清单）。

```bash
cd cve-triage
# 1) 解析报告；2) 模型按 RUBRIC.md 写 cve_report_<date>_judgments.json
python3 scripts/parse_report.py ../daily-cve-report/cve_report_YYYY-MM-DD.md --out /tmp/cve_entries.json
# 3) 校验；4) 渲染（--docker-only 生成 Docker 版，--no-firmware 同时排除固件仿真）
python3 scripts/build_ranked.py ../daily-cve-report/cve_report_YYYY-MM-DD.md ../daily-cve-report/cve_report_YYYY-MM-DD_judgments.json --check
python3 scripts/build_ranked.py ../daily-cve-report/cve_report_YYYY-MM-DD.md ../daily-cve-report/cve_report_YYYY-MM-DD_judgments.json
python3 scripts/build_ranked.py ../daily-cve-report/cve_report_YYYY-MM-DD.md ../daily-cve-report/cve_report_YYYY-MM-DD_judgments.json --docker-only
```

环境变量：`CVE_TRIAGE_WEIGHTS`（默认 `E=0.40,I=0.35,R=0.25`）；测试在 `cve-triage/tests/`。

### nightly-cve-repro

夜间 CVE 复现流水线编排器：北京时间 23:40 跑 `daily-cve-report` 日报 → `/cve-triage` 排序 → 按 `_ranked_docker.md` 排队调用 `vul` 复现（开启候选扩展，`max_parallel=2`，同产品跨 run 串行）→ 次日 08:10 停派新 seed/扩展候选并 drain → 仅严格 only-PASS（独立门禁 PASS 且绑定 `manifest_sha256`+全树 `artifact_digest`、MANIFEST 全 PASS、`verified_on` 匹配镜像 digest、`nonce`/`pcap_sha256` 证据完整性通过）交付物同步到 GitHub labs → `/lark-im` 发简报。`verify-item` 的 `ok`/`strict_pass` 仅在严格 PASS 时为 true，`queue-finish` 只收尾 running 项、拒绝 PASS 且已完成项不可改；`queue-next` 跳过同产品在跑阻塞项；扩展候选通过 `claim-cve` 做 run 级认领/租约并在收尾时释放。维护跨轮次全局 PASS 登记表（`NIGHTLY_REGISTRY`，默认 `$NIGHTLY_BASE/.catalog/reproduced_cves.json`）：`<registry>.lock` 事务+`.bak` 备份+缺失恢复/损坏 fail closed，扫描只信任快照绑定的最新复核记录与已提交干净 labs，旧/污染记录隔离；`registry-import`/`registry-revoke`/`registry-unrevoke` 管理生命周期（撤销/查询支持 MANIFEST 声明的别名），owner 按逻辑 software/version 识别且本地 canonical 优先于 labs 镜像。历史 PASS 在 `queue-build` 标 `skipped_history` 并生成 `RUN_DIR/known_cves.txt`/`known_projects.json`，`queue-build --resume` 会重查 pending 并追加跳过新历史项；worker 用 canonical `<software>_<version>` 目录复用+原子追加新 CVE（禁止 `_r2`/`_r3` 轮次目录或非 canonical 替代目录，复用已有镜像，旧 PASS 证据不变），`verify-item` 拒绝轮次冲突、canonical 冲突与跨目录重复 CVE（含别名），`finalize`/`sync` 排除门禁后漂移/证据不完整/冲突目录；已存在 labs 目录仅允许增量更新（保留旧 CVE/文件/镜像 digest 与同 digest image 元数据）且复制前后校验快照/digest，否则拒绝覆盖。`sync` 使用 `NIGHTLY_GH_DIR` 全局锁与崩溃日志恢复，`--dry-run` 预检 git/远端/冲突/源快照，本地未推送 labs 提交自动重试 push，分叉或 push 被拒时禁用自动 rebase 并保留本地 commit 要求人工处理。确定性阶段由 `scripts/nightly.py` 提供（`paths/init/preflight/report/triage-check/triage-render/queue-*/queue-heartbeat/queue-reap/queue-drain/claim-cve/verify-item/finalize/sync/notify-*/registry-*`）。路径默认由仓库位置推导，用 `python3 scripts/nightly.py paths` 查看；详细操作见 `nightly-cve-repro/references/runbook.md`，通用 worker brief 见 `nightly-cve-repro/references/agent-brief-common.md`。

环境变量：`NIGHTLY_BASE`（默认 `<仓库父目录>/chat`）、`NIGHTLY_REGISTRY`（默认 `$NIGHTLY_BASE/.catalog/reproduced_cves.json`）、`NIGHTLY_DAILY_DIR`、`NIGHTLY_TRIAGE_DIR`、`NIGHTLY_VUL_KIT`、`NIGHTLY_TAR_DIR`、`NIGHTLY_GH_DIR`、`NIGHTLY_GH_BRANCH`、`NIGHTLY_TZ_OFFSET_HOURS`、`NIGHTLY_TZ_LABEL`、`NIGHTLY_MIN_FREE_GB`、`NIGHTLY_PROJECT_ROOTS`、`NIGHTLY_RESERVED_DIRS`、`NIGHTLY_AGENT_BRIEF`、`NIGHTLY_LEASE_MINUTES`、`NIGHTLY_REPORT_ATTEMPTS`、`NIGHTLY_TMP_DIR`、`NIGHTLY_SKIP_GITHUB`、`NIGHTLY_SKIP_NOTIFY`、`NIGHTLY_GIT_AUTHOR_NAME`、`NIGHTLY_GIT_AUTHOR_EMAIL`；测试在 `nightly-cve-repro/tests/`。

### pcap-generator

生成 PCAP 文件用于 Suricata 规则测试。

### 其他 skill

- `mail-qq/` — 通过 QQ 邮箱 SMTP 发送邮件（HTML/plain、抄送、附件）。
- `cnnvd_format/` — CNNVD 新格式 XML 转旧格式，可选流式删除 `<PAV>` 节点。
- `mitre-cve-request/` — CVE 记录生成、lint 与提交辅助；测试在 `mitre-cve-request/tests/`。
- `vul/` — Claude Code 插件：漏洞复现、NVD/CVE.org 扩展检索、hunt 模式与交付门禁；测试在 `vul/kit/tests/`。

## 开发规范

- 每个 Skill 独立一个目录
- SKILL.md 中必须包含 `name` 和 `description`
- 敏感信息（如 API keys）不要提交到仓库
- Python 代码使用 `logging` 而非 `print()`
- 配置通过环境变量而非硬编码

## 代码审查标准

- **P0（必须解决）**：潜在 crash、未处理异常、安全问题、逻辑错误、分页缺失
- **P1（强烈建议）**：硬编码、print() 而非 logger、输出路径不可配置、无日志
- **P2（可优化）**：函数未文档化、缺少类型注解

## Git 工作流

```bash
# 添加更改
git add .

# 提交
git commit -m "feat: add <feature-name>"

# 推送到 GitHub
git push
```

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

夜间 CVE 复现流水线编排器：北京时间 23:40 跑 `daily-cve-report` 日报 → `/cve-triage` 排序 → 按 `_ranked_docker.md` 排队调用 `vul` 复现（开启候选扩展，`max_parallel=2`）→ 次日 08:10 停派新 seed/扩展候选并 drain → 仅严格 only-PASS（独立门禁 PASS 且 MANIFEST 全 PASS）交付物同步到 GitHub labs → `/lark-im` 发简报。确定性阶段由 `scripts/nightly.py` 提供（`init/preflight/report/triage-check/triage-render/queue-*/verify-item/finalize/sync/notify-*`）。

环境变量：`NIGHTLY_BASE`（默认 `/home/wsl/chat`）、`NIGHTLY_DAILY_DIR`、`NIGHTLY_TRIAGE_DIR`、`NIGHTLY_VUL_KIT`、`NIGHTLY_TAR_DIR`、`NIGHTLY_GH_DIR`；测试在 `nightly-cve-repro/tests/`。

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

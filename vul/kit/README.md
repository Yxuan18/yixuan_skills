# kit —— vul 插件的流程资料包

本目录是 Claude Code 插件 `vul` 的流程资料（`${CLAUDE_PLUGIN_ROOT}/kit`）。
插件根目录的 `README.md` 讲安装与使用；这里只讲 kit 的内部结构、测试与维护。

## 目录布局

```
$KIT/                         # 本目录
├── WORKFLOW.md               # 唯一真源：交付契约 / 命名 / 脚本接口 / 证据 / 安全 / 诚实原则
├── playbooks/
│   ├── image-build.md        # 镜像构建 → 验证 → 导出
│   └── vuln-reproduce.md     # 起环境 → 抓包 → PoC → 验证 → 报告 → 门禁
├── references/               # 按需展开的细则（命名、环境、瘦身、LAMP、CLI 安装、README）
├── scripts/                  # 全部可执行脚本（统一退出码 + 稳定哨兵，见 WORKFLOW §3）
├── templates/                # poc-template.py / REPORT-CVE.md / MANIFEST.json
└── tests/run-tests.sh        # 对脚本与门禁的回归测试（含对抗性用例）
```

## 快速自检与测试

```bash
bash "$KIT/scripts/preflight.sh"     # 末行 PREFLIGHT: PASS
bash "$KIT/tests/run-tests.sh"       # 末行 TESTS: PASS n/n
```

## 维护

- 改规则：只改 `WORKFLOW.md`；细则改 `references/`；不要在 playbook 里复制一套冲突规则。
- 改脚本：保持统一退出码（0/1/2/3/4）与末行哨兵；改完必须跑 `tests/run-tests.sh`。
- 文档里的相对路径（`scripts/...` 等）一律相对 `$KIT`；跨目录引用用 `${CLAUDE_PLUGIN_ROOT}`。
- 不要在 kit 里写机器相关的绝对路径（用 `$HOME`、`$XDG_CACHE_HOME`、`mktemp`）；
  原开发机上的环境事实见 `references/build-environment.md`，换机器以 `preflight.sh` 实测为准。
- 版本随插件 `plugin.json` 的 `version` 走。

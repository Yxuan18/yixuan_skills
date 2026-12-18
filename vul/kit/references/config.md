# 插件配置（config.json）

配置按以下顺序合并（后者覆盖前者，嵌套对象合并一层，数组整体替换）：

1. 内置默认值（`kit/scripts/vul_config.py` 的 `DEFAULTS`）
2. 插件根 `config.json`（随插件分发，可直接改仓库里的这份）
3. 用户配置 `${XDG_CONFIG_HOME:-$HOME/.config}/vul/config.json`（单机覆盖，不随仓库走）
4. `$VUL_CONFIG` 指向的 JSON 文件（优先级最高，便于项目/CI 指定）

查看当前生效配置：

```bash
bash "$KIT/scripts/config.sh" show      # 合并后的 JSON
bash "$KIT/scripts/config.sh" get image_prefix
bash "$KIT/scripts/config.sh" forbidden # 交付扫描的敏感字面量
bash "$KIT/scripts/config.sh" paths     # 搜索了哪些文件、是否存在
```

## 键

| 键 | 默认 | 作用 |
|---|---|---|
| `image_prefix` | `topsec` | 镜像命名空间 `<image_prefix>/<应用>:<版本>`；也是默认脱敏字面量 |
| `forbidden_literals` | `[]`（空 = `[image_prefix]`） | 交付文档/POC/MANIFEST 中禁止出现的字面量（不分大小写）。例如 `["topsec","other-ns"]` |
| `registry_mirror` | `docker.1ms.run` | 拉基础镜像用的镜像加速器（写进 playbook/汇报，环境不同就改这里） |
| `proxy.probe_url` | `https://www.google.com` | 外网探活地址 |
| `proxy.probe_proxy` | `http://127.0.0.1:7890` | 外网探活代理 |
| `agent.max_subagents` | `5` | 允许 agent 启动的子 agent 上限；`0` 禁止启动 |
| `agent.instructions` | 示例见下 | 附加给 `docker-image-builder` agent 的指令列表（字符串也可） |
| `capture.default_max_secs` | `300` | `capture-pcap.sh` / `repro-verify.sh` 单次抓包时长上限 |
| `expand.enabled` | `true` | 单 CVE 种子复现后是否自动做 NVD 关键词扩展检索与复现 |
| `expand.query_url` | 见下 | NVD 检索 URL 模板；`{keyword}`（或 `<keyword>`）替换为 URL 编码关键词；只允许 https 访问 `nvd.nist.gov` / `services.nvd.nist.gov` |
| `expand.keyword` | `""` | 固定关键词；空则按 种子 CPE product（`_firmware` 归一）→ `MANIFEST.software` 推导 |
| `expand.max_candidates` | `5` | 最多自动尝试的候选数（0-50；越界钳制） |
| `expand.same_product_only` | `true` | 只选同产品（CPE vendor+product；`_firmware` 后缀归一）；种子无 CPE 时全部跳过 |
| `expand.av_network_only` | `true` | 只选 CVSS AV:N；缺 CVSS/AV 的候选跳过并记 `no-cvss` |
| `expand.auto_reproduce` | `true` | `false` 时只检索并写候选文档，等用户确认后再复现 |
| `expand.timeout_secs` | `30` | 单次 HTTP 请求超时秒数（1-120；越界钳制） |

默认 `expand.query_url`：

```
https://nvd.nist.gov/vuln/search?sortOrder=5&sortDirection=2&keyword={keyword}&resultType=records
```

扩展行为与筛选规则见 `WORKFLOW.md` §8。`NVD_API_KEY` 是环境变量（不是配置键），只用于提高 NVD API
限速配额（无 key 5 次/30s，有 key 50 次/30s），不要写进仓库或日志。

## 示例：允许启动子 agent

`config.json`：

```json
{
  "agent": {
    "max_subagents": 5,
    "instructions": [
      "You may launch up to 5 sub-agents, depending on the nature of the task."
    ]
  }
}
```

agent 启动第一件事会执行 `config.sh show` 并遵守 `agent.instructions`；`max_subagents=0` 时禁止启动子 agent。

## 示例：换掉镜像前缀

```json
{
  "image_prefix": "acme",
  "forbidden_literals": ["acme", "topsec"]
}
```

`image_prefix` 改后 `export-image.sh` 的命名约定警告与 delivery-check 的默认脱敏字面量随之改变；
如果还有旧命名空间要一并禁止，在 `forbidden_literals` 显式列出（留空则只扫 `image_prefix`）。
注意交付门禁默认扫描的是目标字面量——若目标本身就是该产品，经用户同意可用
`DELIVERY_ALLOW_FORBIDDEN=1` 降为警告。

## 示例：关闭/收紧扩展复现

```json
{
  "expand": {
    "enabled": false
  }
}
```

或只做检索不自动复现：

```json
{
  "expand": {
    "enabled": true,
    "keyword": "dir-816l",
    "max_candidates": 5,
    "auto_reproduce": false
  }
}
```

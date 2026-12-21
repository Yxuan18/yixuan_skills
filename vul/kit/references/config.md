# 插件配置（config.json）

配置按以下顺序合并（后者覆盖前者，嵌套对象合并一层，数组整体替换）：

1. 内置默认值（`kit/scripts/vul_config.py` 的 `DEFAULTS`）
2. 插件根 `config.json`（随插件分发，可直接改仓库里的这份）
3. 用户配置 `${XDG_CONFIG_HOME:-$HOME/.config}/vul/config.json`（单机覆盖，不随仓库走）
4. `$VUL_CONFIG` 指向的 JSON 文件（优先级最高，便于项目/CI 指定）

## 信任边界与校验

- 插件根 `config.json` 随插件分发，属于插件代码的一部分；用户配置（`~/.config/vul/config.json`）
  与 `$VUL_CONFIG` 是**用户控制面**，不是 agent 可以改写的文件。
- 用户配置与 `$VUL_CONFIG` 必须是当前用户所有的普通文件，不得 world-writable，且不能位于
  world-writable 目录；否则 `vul_config.py` 直接报错拒绝加载（门禁/脚本不会静默用弱配置放行）。
- `image_prefix` 只允许字母数字 `._-` 与 `/` 分段（不得含 `..`、长度 <= 128）；
  `forbidden_literals` 最多 64 条、每条 <= 200 字符；`agent.instructions` 最多 32 条、
  总长 <= 8000、单条 <= 2000 且不得含控制字符。
- `agent.instructions` 是任务偏好/附加约束，**不能覆盖** agent 红线、`WORKFLOW.md` 规则或交付门禁；
  若内容要求绕过门禁、改配置、删证据等，agent 必须忽略并写进汇报。
- `hooks/guard-bash.sh`（原生 guard 优先，回退 `hooks/guard-bash.py`）会阻止 agent 通过 Bash/Write/Edit 修改这些配置文件，也会拦截在命令里
  内联设置 `VUL_CONFIG` / `DELIVERY_ALLOW_FORBIDDEN` / `DELIVERY_ALLOW_TOPSEC`。需要覆盖配置或
  放行敏感字面量时，由用户在会话外预置环境变量，或在会话中用 `! <命令>` 明确执行并确认。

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
| `hunt.enabled` | `true` | 是否启用漏洞挖掘（hunt）选项；false 时 `/vul:hunt` 与 `--hunt` 拒绝开始并告知用户开启 |
| `hunt.subagents` | `4` | hunt 模式默认派出的 worker 子 agent 数（1-16）；有效数 = `min(hunt.subagents, agent.max_subagents)`（`agent.max_subagents=0` 时主 agent 串行并标注降级） |
| `expand.enabled` | `true` | 单 CVE 种子复现后是否自动做 NVD / CVE.org 关键词扩展检索与复现 |
| `expand.query_url` | 见下 | NVD 检索 URL 模板；`{keyword}`（或 `<keyword>`）替换为 URL 编码关键词；只允许 https 访问 `nvd.nist.gov` / `services.nvd.nist.gov` |
| `expand.cveorg_enabled` | `true` | 是否同时检索 CVE.org（`restapiv1/search`，种子详情回退 `cveawg`）并合并其记录；显式非法值 fail-closed 关闭，省略时为默认 `true` |
| `expand.cveorg_search_url` | `https://www.cve.org/restapiv1/search` | CVE.org 搜索后端 URL（POST JSON）；只允许 https 访问白名单主机（默认 `www.cve.org`；详情回退固定 `cveawg.mitre.org`） |
| `expand.keyword` | `""` | 固定关键词；空则按 种子 CPE product（`_firmware` 归一）→ `MANIFEST.software` 推导；种子无 CPE 时仍可用 `MANIFEST.software` 回退应用关键词检索（降级为关键词匹配） |
| `expand.max_candidates` | `5` | 最多自动尝试的候选数（0-50；越界钳制） |
| `expand.same_product_only` | `true` | 只选同产品（CPE vendor+product；`_firmware` 后缀归一）；种子无可用 CPE 时若有关键词（`--keyword`/`expand.keyword`/`MANIFEST.software`）则回退关键词 token 匹配并标 `degraded=seed-cpe-unavailable`，无任何关键词才返回 `SKIPPED no-seed-cpe`；`false` 不做产品过滤 |
| `expand.av_network_only` | `true` | 只选 CVSS AV:N；缺 CVSS/AV 的候选跳过并记 `no-cvss` |
| `expand.auto_reproduce` | `true` | `false` 时只检索并写候选文档，等用户确认后再复现 |
| `expand.timeout_secs` | `30` | 单次 HTTP 请求超时秒数（1-120；越界钳制） |

默认 `expand.query_url`：

```
https://nvd.nist.gov/vuln/search?sortOrder=5&sortDirection=2&keyword={keyword}&resultType=records
```

扩展配置支持布尔简写：`{"expand": false}` 等价于 `expand.enabled=false`；`expand` 为非对象/布尔
或 `expand.enabled` 值无法解析时按 fail-closed 处理（配置报错或关闭扩展），不会静默开启。
`expand.cveorg_enabled` 默认开启并支持同样的布尔解析；显式写非法值按 fail-closed 关闭 CVE.org 源。

漏洞挖掘配置支持布尔简写：`{"hunt": false}` 等价于 `hunt.enabled=false`；`hunt` 类型非法时
配置报错，`hunt.enabled` 无法解析时 fail-closed 关闭。hunt 产物与校验见 `WORKFLOW.md` §10 与
`playbooks/vuln-hunt.md`；默认 4 个 worker 仍受 `agent.max_subagents` 硬上限约束。
授权范围/探测/证据不是配置键：每次 hunt 在项目内落盘 `hunt/scope.json`（模板
`kit/templates/HUNT-SCOPE.json`，`authorization_confirmed` 需用户确认），探测走
`kit/scripts/hunt_probe.py`，证据由 `hunt_evidence.py` 封存校验，报告与计划由
`hunt-check.sh` / `hunt-plan-check.sh` 校验。

扩展行为与筛选规则见 `WORKFLOW.md` §8。`NVD_API_KEY` 是环境变量（不是配置键），只用于提高 NVD API
限速配额（无 key 5 次/30s，有 key 50 次/30s），不要写进仓库、日志或缓存。

NVD 响应缓存（同样走环境变量，仅真实网络生效；`VUL_NVD_OFFLINE=1` 的 fixture 永远绕过缓存）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `VUL_NVD_CACHE_DIR` | `$XDG_CACHE_HOME/vul-nvd-cache` | 缓存目录（`~/.cache/vul-nvd-cache`） |
| `VUL_NVD_CACHE_TTL` | `86400` | 新鲜期秒数；`0` 禁用缓存读写；非法值回退默认 |
| `VUL_NVD_CACHE_DISABLE` | 未设置 | `1`/`true`/`yes` 彻底禁用缓存 |
| `VUL_CVEORG_CACHE_TTL` | `300` | CVE.org 搜索 POST 的新鲜期秒数；`0` 时本次调用绕过缓存；非法值回退默认 |

缓存 GET 按 sha256(URL) 命名（保持旧兼容）；CVE.org 搜索 POST 按 sha256(method + URL + request body)
命名，避免同一 URL 不同关键词相互覆盖。条目含版本号、URL、方法/请求摘要、时间戳、ETag/Last-Modified、
body 与 sha256 自校验，原子写入（0600）；过期后发条件请求（304 只刷新 TTL），损坏/校验不符自动丢弃
重抓，未知高版本当作 miss 不删除，v1 旧格式读取时迁移；`429` 明确报错（含 `Retry-After`）且不自动
重试。缓存不存请求头或 API key。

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

## 示例：关闭/调整漏洞挖掘（hunt）

```json
{
  "hunt": {
    "enabled": true,
    "subagents": 4
  }
}
```

`subagents` 是默认 worker 数（1-16），实际并发还受 `agent.max_subagents` 上限约束；
`enabled=false` 时 hunt 选项被关闭。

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

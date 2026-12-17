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

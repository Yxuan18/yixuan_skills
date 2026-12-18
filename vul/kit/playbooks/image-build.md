# Playbook：Docker 镜像构建与交付

先读 `$KIT/WORKFLOW.md`。本文件只讲操作顺序。
`$KIT` = 本 kit 目录 = `${CLAUDE_PLUGIN_ROOT}/kit`（插件 `vul`）。
开始前跑 `bash "$KIT/scripts/config.sh" show`，用配置里的 `image_prefix`、`registry_mirror`。

## 0. 预检

```bash
bash "$KIT/scripts/preflight.sh" --profile image   # 末行应为 PREFLIGHT: PASS
```

（`--profile image` 只检查构建/验证/导出所需依赖，不需要 dumpcap/tshark。）

## 1. 构建

- 固件/应用环境：优先在项目目录内放 `docker/` 构建材料（交付前由 `clean-delivery.sh` 归档到兄弟目录 `<项目>_build/`）。
- 镜像命名：`<image_prefix>/<应用>:<版本>`（`image_prefix` 来自 `config.json`，出厂为 `topsec`），
  tag 用版本号，不用 `latest`（交付文档里不写 `forbidden_literals` 字面量）。
- 拉基础镜像走加速器：`<registry_mirror>/library/<image>`（配置项 `registry_mirror`，出厂
  `docker.1ms.run`；Docker Hub 直连不通；daemon 不走宿主代理）。
- 体积目标不明确时先跑 `"$KIT/scripts/analyze-image.sh" <image>`，按它的诊断改 Dockerfile。

展开文档（按需读 `$KIT/references/`）：

| 文档 | 何时看 |
|---|---|
| `build-environment.md` | 动手前：加速器、代理、权限、端口 |
| `slimming.md` | 体积大 / 多阶段 / 裁包 |
| `single-container-lamp.md` | PHP+MySQL 单容器全栈 |
| `cli-installer.md` | 商业 CMS 绕开网页向导做 CLI 安装 |

## 2. 验证

```bash
"$KIT/scripts/verify-image.sh" <image> --port <容器端口> --path / --expect-title "预期" \
    [--expect-code 200] [--path2 /admin --expect-title2 "后台"] [--probe tcp] [--wait 40]
```

- `--port` 是**容器内**端口（默认 80）；不在 80 时必须显式传，否则报拿不到映射。
- 只提供 HTTP 的服务用默认 `--probe http`；RTSP/telnet/自定义二进制端口用 `--probe tcp --port <容器端口>`。
- 期望状态码默认 200；后台页返回 302/401/403 时用 `--expect-code` / `--expect-code2` 指定。
- 就绪是轮询（最多 `--wait` 秒），不是固定 sleep。
- 日志里的失败信号默认只警告（`--strict-logs` 才判失败）；通过后末行 `VERIFY_IMAGE: PASS`。
- 容器验证完默认自动清理；`--keep` 时保留并打印清理命令。

## 3. 导出

```bash
"$KIT/scripts/export-image.sh" <image> "$HOME" <image_prefix>-<应用>-<版本>
```

- 产出 `<image_prefix>-<应用>-<版本>.tar` + `.tar.sha256`；`docker save` 流式写 tar 的同时计算
  sha256（不再回读做 `sha256sum -c`），随后 `docker load` 回环验证 tar/镜像并核对镜像 ID 一致。
- 汇报给用户：镜像名、镜像 digest（`docker image inspect --format '{{.Id}}'`，填进 MANIFEST.image.digest）、
  最终体积、tar 路径与 sha256、验证时实测 HTTP 状态码/端口/标题。

## 4. 交付 README

按 `$KIT/references/delivery-readme.md` 写（导入/启动/端口/默认凭据/验证方式/已知现象/安全声明/边界）。
交付 README 不得出现 `forbidden_literals`（默认 = `image_prefix`）字面量。

## 5. 之后要复现漏洞？

转 `vuln-reproduce.md`（同一 agent，同一流程的下一段）。

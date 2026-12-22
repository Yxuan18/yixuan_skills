# Playbook：Docker 镜像构建与交付

先读 `$KIT/WORKFLOW.md`。本文件只讲操作顺序。
`$KIT` = 本 kit 目录 = `${CLAUDE_PLUGIN_ROOT}/kit`（插件 `vul`）。
开始前跑 `bash "$KIT/scripts/config.sh" show`，用配置里的 `image_prefix`、`registry_mirror`。

> 若用户要的是**完整固件**、不是仅供漏洞复现、像真机/固件仿真（squashfs rootfs、qemu-user/chroot、
> 真实 Web/JNAP 服务），改走 `playbooks/firmware-image.md`。本 playbook 只覆盖最小/通用复现镜像。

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
- **完整固件镜像禁止套用瘦身/裁包**（会破坏原厂 rootfs 完整性）；见 `references/firmware-emulation.md`。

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
"$KIT/scripts/export-image.sh" <image> "$PWD" <包名> --manifest "$PWD" --role repro --no-sidecar
```

- 产出项目根顶层 `<包名>.tar`（原子发布）并回写 MANIFEST：`docker save` 流式写临时 tar 同时算
  sha256/字节数 → `docker load` 回环校验 tar/镜像与镜像 ID 一致 → rename 发布 → 登记
  `image.digest` / `tar_sha256` / `tar_bytes`。失败不会覆盖旧 tar。
- 校验和以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准；**不要在交付目录保留 `.tar.sha256`**
  （会被门禁当残留归档，且文本里可能含 `forbidden_literals`）。--no-sidecar 在 --manifest 模式下已是默认。
- 如果 manifest 使用 `images[]` 多镜像，先用 `--role` 指定条目；固件镜像详细流程见
  `firmware-image.md`（还需 `firmware-verify.sh`、`FIRMWARE.md`、`emulation` 等字段）。
- 汇报给用户：镜像名、镜像 digest、最终体积、tar 路径 + sha256 + 字节数、验证时实测状态码/端口/标题。

## 4. 交付 README

按 `$KIT/references/delivery-readme.md` 写（导入/启动/端口/默认凭据/验证方式/已知现象/安全声明/边界）。
交付 README 不得出现 `forbidden_literals`（默认 = `image_prefix`）字面量。
固件镜像还应写顶层 `FIRMWARE.md`（模板 `$KIT/templates/FIRMWARE.md`），面向拿到 tar 的人说明来源、
改动集、仿真方式与已知偏差；README 指向它。

## 5. 之后要复现漏洞？

转 `vuln-reproduce.md`（同一 agent，同一流程的下一段）。

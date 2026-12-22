# 构建环境约束（原开发机实测；其他机器以 preflight 为准）

> 最后核对：2026-12-16（原开发机）。换机器后先跑 `"$KIT/scripts/preflight.sh"`（image 流程用
> `--profile image`，复现用 `--profile repro`），以实际输出为准；本文件解释每个约束的原因与做法。
> 镜像加速器、探活代理地址已参数化到 `config.json`：`registry_mirror`、`proxy.probe_proxy`、
> `proxy.probe_url`（见 `references/config.md`），换机器改配置即可，不要改本文件。
>
> 固件拟真镜像（`preflight --profile firmware`）另需固件解包工具（`unsquashfs`/`binwalk`/`ubireader`
> 等，可装在 builder 容器）与对应架构 `qemu-*-static`；不要依赖宿主 binfmt（需 root 改宿主）。
> 详见 `references/firmware-emulation.md`。
>
> **支持平台**：Linux（x86_64/arm64）+ Docker Engine。抓包流程依赖 Linux 的 dumpcap 权限、
> `/proc`、`/dev/tcp` 与 GNU coreutils/findutils/grep（bash >= 4.4、python3 >= 3.8）。
> macOS/Windows 的 Docker Desktop 网络模型不同，宿主抓不到容器网桥流量，本流程未验证。

原开发机上 docker / 网络 / 权限都有非默认行为，不按下面的做会卡死或静默失败。
以下是当时的实测结论，不是推测。

## 网络

| 现象 | 做法 |
|---|---|
| Docker Hub 直连不通 | 拉镜像用加速器 `<registry_mirror>/library/<image>`（config 默认 `docker.1ms.run`，实测稳定）；`docker.1panel.live` 时好时坏；`docker.m.daocloud.io` 常失败 |
| 宿主机映射端口被劫持 | 访问 `127.0.0.1:<映射端口>` **必须加 `--noproxy '*'`**，否则请求走全局代理，表现是 curl 卡死数十秒后超时 |
| 需要外网时先探活 | `curl -x <proxy.probe_proxy> -s -o /dev/null -w '%{http_code}' <proxy.probe_url>`，期望 302/200（默认 7890 / google） |
| 容器内 `npm install` 挂住 | 宿主机代理环境变量被带进容器会拖死 npm。用 `env -u https_proxy -u http_proxy -u HTTPS_PROXY -u HTTP_PROXY npm i … --registry=https://registry.npmjs.org`（实测从卡死变 6 秒） |

**docker daemon 本身不走这个代理**，拉镜像只能靠加速器，设 `http_proxy` 对它无效。
**不要修改用户网络**（代理、路由、iptables、网卡）；抓包用 `dumpcap` 被动抓，不改任何配置。

## 权限

**没有免密 sudo。** `tcpdump` 因缺 `CAP_NET_RAW` 在本机用不了，要抓包用
`dumpcap`（当前用户在 `wireshark` 组，capabilities 已 `cap_net_admin,cap_net_raw=eip`）。

需要 root 的操作（改 daemon 配置、`systemctl`、装包）**不要自己尝试**，
交给用户，让他在会话里用 `! <命令>` 执行——输出会直接回到对话里。

## 端口

`docker run -itdP` 每次重新分配宿主端口，**必须 `docker port <容器名>` 现查**，
不能假设。要稳定就用固定映射：`-p 127.0.0.1:5191:5173`。

`verify-image.sh` 默认 `--port 80`；如果容器内服务不在 80（例如 Vite 的 5173），
必须显式 `--port 5173`，否则报「拿不到端口映射」——这个坑踩过。
RTSP/自定义二进制端口用 `--probe tcp --port <容器端口>`。

## 磁盘与临时目录

- `/tmp` 是 2GB tmpfs（曾到 97% 满）。**抓包状态目录不在 /tmp**，在
  `~/.cache/vuln-repro-capture/`；repro-verify 的临时日志在 `~/.cache/vuln-repro/`。
- 交付目录不是工作区：构建材料与中间产物放项目内构建期目录或兄弟 `<项目>_build/`，
  交付前用 `scripts/clean-delivery.sh` 归档移出。

## 容器网络与清理

- **禁止 `--network host`**（会污染宿主网络：veth/网卡名冲突、路由残留）。
- 实验容器必须带名字（`--name`），验证/复现结束 `docker rm -f`。
- 抓包结束后确认宿主默认路由没变（`ip route show default`），抓包状态目录用
  `capture-pcap.sh discard <tag>` 清理。

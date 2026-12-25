# 交付 README 必含项

每个镜像配一份 README，面向**拿到 tar 的人**，不是面向构建者。缺项会让使用者
以为镜像是坏的。

- **外部 tar 的交付位置/获取方式** + 导入命令 + sha256 校验（tar 不在交付目录内，交付人放在自定义外部
  目录或默认 sibling `<项目>_artifacts`；校验和以 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 为准；
  README 用 `*.tar` 自发现，不写含 `forbidden_literals` 的文件名；不要依赖 `.tar.sha256` 伴生文件）
- 镜像瘦身审计摘要（`slimming.profile`、before/after bytes、methods；固件镜像说明 firmware-lossless /
  `rootfs_unchanged: true`，不裁剪原厂 rootfs）
- 启动命令、`docker port` 查端口、**注明 `-P` 每次重新分配端口**
- 默认凭据（账号/口令/数据库），以及可用环境变量覆盖
- 一键验证方式（访问哪个 URL 应该看到什么）
- **已知现象**（慢、报错但不影响功能）都要写清楚，别让使用者以为是坏的
- 安全声明：默认口令弱，严禁暴露公网
- **文档里不得出现 `forbidden_literals` 字面量**（默认 = 配置的 `image_prefix`，出厂 `topsec`）：
  镜像/tar 用占位符或自发现命令引用（`docker load -i *.tar` + `docker images` 查镜像名），写法见
  `references/delivery-naming.md`；前缀在 `config.json` 的 `image_prefix` 改；交付前跑 `scripts/delivery-check.sh` 把关
- **固件拟真镜像**（`role=firmware`）：除本 README 外必须有 `FIRMWARE.md`（来源哈希、rootfs 改动集、
  fidelity/emulation.mode、**已知偏差与无法仿真部分**、设备身份/默认凭据、checks/重启验证）。README
  的「已知现象」要与 `emulation.limitations` 一致；明确说明 qemu-user/chroot 不是整机/内核级仿真
  （如适用），不要把 `service-repro` 称为完整固件；默认 `-P` 发布端口到宿主所有接口，必须警告
  默认口令弱、严禁暴露公网/不可信网络。
- **非直觉的坑必须写。** 例：CmsEasy 后台登录用 AES-128-CBC，且 key/iv 与配置名
  是反的——不写这一条，对方拿默认口令会一直登录失败，然后来问你是不是镜像有问题。

## 漏洞复现交付

- 状态表由 `scripts/status.sh <项目根> --write-readme` 从 `MANIFEST.json` 生成，写在
  `<!-- STATUS:BEGIN -->` 与 `<!-- STATUS:END -->` 之间；不要手改该区块。
- README 只做索引导航（允许无 ID 的 md）；每条漏洞的结论写在 `REPORT-CVE-<id>.md`。

## 还有一条：边界要写进 README，不只是写在心里

如果交付物只证明了某事的一部分（例如只测了受影响版本、没测 stable），
README 里要有一节讲清楚**这个环境不展示什么**。这不是自贬，是防止别人拿它
去支撑一个它支撑不了的结论。

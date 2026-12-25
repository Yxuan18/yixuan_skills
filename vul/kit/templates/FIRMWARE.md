# 固件拟真镜像说明

> 本文件面向拿到镜像/tar 的人；必须与 MANIFEST.json 的 firmware/emulation 字段一致。
> 提交前删除所有 `<...>` 占位符；不得出现 `forbidden_literals` 字面量（默认 = image_prefix）。

## 固件来源与校验

- 厂商 / 产品 / 版本：<厂商> / <产品> / <固件版本>
- 原厂固件文件名：<原厂固件文件名>
- 固件 sha256：<64 位 hex>
- 获取来源与授权：<来源 URL/出处与授权说明>
- 版本回退：<无 / requested_version=...，fallback_reason=...>

## 提取与 rootfs

- 解包工具与方式：<如 unsquashfs 4.6 / binwalk 等>
- 原始 rootfs sha256：<64 位 hex>
- 对 rootfs 的改动集（与 firmware.modifications 一致）：
  - <改动 1：例如放入 qemu-arm-static 包装入口>
  - <改动 2：例如预置合成 NVRAM>

## 仿真方式与保真等级

- fidelity：<rootfs-userspace | system-emulated>
- emulation.mode / arch：<qemu-user | qemu-system | native> / <arm | aarch64 | ...>
- 启动方式（entrypoint / PID1）：<说明如何启动原厂服务并保持容器存活>

## 已知偏差与无法仿真部分

（逐条与 MANIFEST.emulation.limitations 对应；rootfs-userspace 不能为空）
- <已知偏差 1：例如宿主内核、内核模块/无线射频无法加载>
- <已知偏差 2>

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：<合成规则>
- 默认凭据：<账号/口令；说明仅限受控实验环境>
- 重置与持久化：<删除容器即重置 / 卷持久化说明>

## 瘦身审计（slimming）

- profile：firmware-lossless；rootfs_unchanged：true（只做承载层/构建残留清理，不得裁剪原厂 rootfs）
- 瘦身前后字节数与方法：<填写：与 MANIFEST.image.slimming / images[].slimming 一致；含 --rootfs-unchanged 登记>

## 验证方式与结果

- 固件验收命令：`scripts/firmware-verify.sh <image> --project . --update-manifest`
- checks 数量与内容：<N 条；覆盖 Web/JNAP/端口/重启>
- 重启验证：<firmware.restart=true 时说明结果>
- 快速验证 URL/命令：<示例>

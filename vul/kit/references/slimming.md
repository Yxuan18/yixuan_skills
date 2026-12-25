# 镜像瘦身（slimming 审计合约）

目标：在不影响镜像功能的前提下尽量减小体积，并在 MANIFEST 留下可复核的瘦身审计。
**所有镜像交付必填 `slimming`**，由 `slim-audit.sh` 在最终验证之后原子写入。

## 硬规则（第一性原理）

1. **先瘦身，后验证，再交付**：任何镜像重建、文件改动、底座变化都会改变 digest；旧验证/旧 PASS
   不得挂到新镜像。最终镜像必须重新跑 `verify-image.sh`（repro）或
   `firmware-verify.sh --update-manifest`（firmware），再执行 `slim-audit.sh`，其
   `verified_digest` 必须等于镜像 digest。
2. **两条轨道，不得混用**：
   - `role=repro` → `profile: repro-rebuild`。允许在 Dockerfile/构建阶段做破坏性优化（多阶段、
     换 slim 底座、`--no-install-recommends`、同层清理、裁包），但最终必须通过漏洞复现验证。
   - `role=firmware` → `profile: firmware-lossless`。**不得裁剪/删改原厂 rootfs 内的任何文件/包/
     文档/locale/库**，必须登记 `rootfs_unchanged: true` 并保持 `firmware.rootfs_sha256` 不变；
     只允许瘦承载层：用最小底座/scratch 只装 qemu 与 rootfs、去掉构建缓存/解包残留/不属于 rootfs
     的中间层、减少无效层。若确实要改 rootfs，那是新固件变体：改 `firmware.modifications` 与
     `FIRMWARE.md` 并重新验收，不能称为 lossless。
3. **审计必须可核对**：`slimming` 必填 `profile`、`before_bytes`、`after_bytes`（正整数）、
   `methods`（非空字符串数组）、`verified_digest`（等于镜像 digest）；`after_bytes` 不得大于
   `before_bytes`；未缩小（相等）必须登记非空 `no_shrink_reason`；`firmware-lossless` 必须有
   `rootfs_unchanged: true`。数字用 `docker image inspect --format '{{.Size}}'` 实测，不靠估算。
4. **不伪造/跳过审计**：门禁缺失或不合规直接 FAIL；`slim-audit.sh --after-bytes` 省略时会实际
   读取 docker image size，固件还会校验 `verification.ok/image_digest`，repro 会校验当前 digest
   已有 CVE `verified_on` 绑定。

## 操作顺序

```bash
"$KIT/scripts/analyze-image.sh" <image>              # 找大头，按建议改 Dockerfile/构建
# 重建/瘦身最终镜像后重新验证：
"$KIT/scripts/verify-image.sh" <slim-image> ...      # repro（或 repro-verify 重跑 PoC）
"$KIT/scripts/firmware-verify.sh" <slim-image> --project . --update-manifest --wait 60
# 写瘦身审计（repro；after 省略会自动 inspect 镜像大小）
"$KIT/scripts/slim-audit.sh" --project . --before-bytes <N> --methods "multi-stage,slim-base"
# 固件必须显式确认 lossless：
"$KIT/scripts/slim-audit.sh" --project . --role firmware --before-bytes <N> \
    --methods "scratch-carrier,drop-build-cache" --rootfs-unchanged
```

## 按收益排序的手段（repro 重建）

| 手段 | 典型收益 |
|---|---|
| 多阶段构建，剔除 `php:*-apache` 的 PHPIZE_DEPS 层 | **-300～420MB** |
| 用 `-core`/`-slim` 变体包（如 `mariadb-server-core`） | -200MB+ |
| `COPY --chown` 替代 `chown -R` | 等于被 chown 目录的大小 |
| `--no-install-recommends` + 同层清 apt lists | -20～60MB |
| 删 doc/man/locale、`.dockerignore` 剔除大文件 | -10～60MB |

小项：一个 `RUN` 里做完相关操作减少层数；装完清 `~/.cache`、`/tmp/*`；
源码树里的无用大文件（安装包 zip、测试集、文档、`.git`、`node_modules`）先剔除；
加 `.dockerignore`，别把整个目录无脑 `COPY`。

## 两个决定性的认知

**1. 层是只读的，`apt purge` 无法消除已存在的层。**
`php:8.2-apache` 里那 347MB 的 gcc/make/autoconf 层，只要 `FROM` 它就在。正解：
builder stage 编译扩展 → 只把 `php` 二进制 + `libphp.so` + 扩展 `.so` COPY 到
`debian:trixie-slim`。实测 500MB → 78.8MB。

**2. overlay2 下 `rm` 必须和 `install` 在同一个 RUN。**
分两层写，`du` 看着目录降了，`docker images` 纹丝不动——下面那层数据还在。

## 别浪费时间的方向

- `strip` 通常零收益（官方二进制已 `-g0`）
- `--squash` 多数环境未开 experimental；buildkit 的 `--output type=docker` 可以再压
  一层，但会丢层缓存，只在体积确实需要时用；且不能替代 `slim-audit`/重新验证

## 裁包前先验证依赖还在

例：`mariadb-server` → `mariadb-server-core` 后，`mariadb-install-db` 依赖
`my_print_defaults` **和** `resolveip`，漏一个容器就 `exit 1`。

删 perl 前要确认 `ldd /usr/sbin/apache2` 里没有 perl（它只是 `a2enmod`/`a2ensite`
这两个构建期脚本的依赖，跑完 `a2*` 再强删）。

## 底座选择

选 slim/alpine 底座（`python:3.12-alpine`、`debian:*-slim`）通常省事。
**但需要编译扩展的别硬上 alpine** —— PHP 这类用官方 `php:8.2-apache` 比 alpine 版
省事得多，为省几十 MB 把构建搞成一场硬仗不值得。

先用 `scripts/analyze-image.sh` 找靶点，别凭感觉改。它会主动提示三类真实陷阱：
继承来的 `PHPIZE_DEPS`/autoconf 层（~347MB，purge 删不掉）、install 与 rm 分在不同层
（overlay2 陷阱）、独立的 `chown -R` 层（等于把目录复制一遍）。

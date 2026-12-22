# 镜像瘦身

> **不适用于完整固件/拟真镜像**（`role=firmware`）：用户要求完整固件、像真机、原厂 rootfs 时，
> 不要裁剪/删包/合并层破坏固件完整性；体积大是预期成本。见 `references/firmware-emulation.md`。

目标：体积能压则压。汇报时给出 `docker images` 的 SIZE 前后对比。

## 按收益排序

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
  一层，但会丢层缓存，只在体积确实需要时用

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

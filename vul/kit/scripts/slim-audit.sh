#!/bin/bash
# usage: slim-audit.sh --project DIR [--role repro|firmware] --before-bytes N [--after-bytes N] --methods 'm1,m2' [--no-shrink-reason TEXT] [--rootfs-unchanged] [--json] [--help]
#
# 把当前最终镜像的瘦身审计写入 MANIFEST.json 的 slimming 块（原子锁更新）：
#   profile = repro-rebuild | firmware-lossless；before_bytes/after_bytes 必须是正整数；
#   after_bytes <= before_bytes（未缩小需 --no-shrink-reason）；methods 非空；
#   verified_digest 固定绑定当前 MANIFEST digest。
# 固件镜像必须显式 --rootfs-unchanged，且先通过 firmware-verify --update-manifest；
# repro 镜像需先由 repro-verify 写入至少一条 CVE 的 verified_on=当前 digest。
# after_bytes 省略时通过 docker image inspect <digest> --format '{{.Size}}' 读取。
# 退出码：0 PASS；1 FAIL；2 用法错误；3 环境缺依赖/无法读取镜像大小
# 哨兵：SLIM_AUDIT: PASS profile=... before_bytes=... after_bytes=... digest=...
set -uo pipefail
SELF_DIR=$(cd "$(dirname "$0")" && pwd)
exec python3 "$SELF_DIR/vulctl.py" slim-audit "$@"

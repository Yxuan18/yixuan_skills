# 交付命名、清单与脱敏规则（漏洞复现）

`$KIT/WORKFLOW.md` 的展开细则。两者冲突时以 `WORKFLOW.md` 为准；下文 `scripts/...` 等路径相对 `$KIT`（`${CLAUDE_PLUGIN_ROOT}/kit`）。

## 四条规则

| # | 规则 | 一句话理由 |
|---|---|---|
| 1 | **文件按 ID 命名**：POC、PCAP、报告，每条漏洞一套，文件名都含 ID | 文件名是身份证，能和漏洞库 1:1 对账 |
| 2 | **目录名不带 ID**：工作目录 `<软件>_<版本>`（`_` 分隔），内部按职能 `poc/` `evidence/` `docs/` | 目录是槽位，换漏洞、换项目结构不变 |
| 3 | **交付件（POC/文档/清单）不含 `forbidden_literals` 字面量**（不分大小写；默认 = 配置的 `image_prefix`，出厂为 `topsec`） | 内部镜像命名空间不该出现在对外交付件里 |
| 4 | **交付目录只保留 PCAP、POC、文档、清单；镜像 tar 放交付目录之外的外部目录**：交付目录内不留任何 `*.tar`、`.log`、`.pcap.sha256`、`.tar.sha256`、构建环境/脚本/中间材料、隐藏项 | 交付目录不是工作区；tar 体积大且含镜像前缀命名，单独存放并由 MANIFEST 哈希绑定 |

规则 1+2 合起来：**目录管「是什么」，文件名管「哪一个」**。

## 支持的 ID 格式

- `CVE-YYYY-NNNN+`（主用，官方编号，PCAP 用大写）
- `GHSA-xxxx-xxxx-xxxx`（GitHub Advisory）
- `VULN-<slug>`（自研/未分配编号；slug 为字母数字与 `_-`，**不含点**，避免与文件扩展名粘连）

无论哪种 ID，同一套三件套规则不变。门禁与脚本共用同一正则（见 `scripts/lib.sh` 与各脚本内的 `ID_RE`）。

## 命名速查

| 产物 | 推荐路径 | 要求 |
|---|---|---|
| POC | `poc/cve-<id>.py` | 文件名必须含 ID；单文件自包含，可直接 `python3` 运行；`poc/` 不交付辅助文件 |
| PCAP | `evidence/CVE-<id>.pcap` | 文件名必须含 ID；**不要 `.pcap.sha256` 单文件** |
| 文档 | `REPORT-CVE-<id>.md` 或 `docs/CVE-<id>.md` | 文件名必须含 ID |
| 扩展候选文档 | `docs/<种子 CVE>-nvd-candidates.md` | 文件名必须是种子完整 CVE ID + `-nvd-candidates.md`（沿用旧名以兼容门禁；内容可来自 NVD/CVE.org；`nvd-search.sh --write-doc` 严格校验并限制在 `docs/`）；被跳过/未尝试的候选 ID 只能出现在正文，不能用于文件名 |
| 契约 | `MANIFEST.json`（项目根） | schema=1；每条漏洞一条记录；见 `templates/MANIFEST.json`；可选 `discovered_from`（种子 ID） |
| 索引导航 | `README.md`、`INDEX.md`、`SHA256SUMS`、`MAP.tsv` | 唯一允许无 ID 的 `.md`（只做索引，不承载单条判定） |
| 辅助脚本 | `scripts/`、`tools/`、`_helper.py` | 构建期使用，**交付前归档移出** |

- 一个漏洞有多条证据时用后缀区分，ID 仍在前面：`CVE-2026-116505-hostname-overflow.pcap`。
- 不为单条漏洞建目录：不建 `CVE-2026-116504/`、`evidence/CVE-2026-116504/`。
- 批量包 `CVE-batch-*.pcap` 是附加，**不能替代**逐条拆分（`evidence/by-cve/` 平铺，一条一个）。

## 目录命名

**工作目录**（一般在 `~/ai/` 下新建，一个固件/软件一个目录）：

- 格式：`<厂商>_<产品>_<版本>`（至少 `<软件>_<版本>`），字段间用 **`_`** 分隔，小写
- **不带 ID**。不要建 `dlink-cve-2026-147590`，要建 `dlink_dir816l_2.06b01`
- 版本按固件原样写（`2.06b01`、`4.1.2cu.5268`、`v3.5.118` 均可）
- 同一固件的多个漏洞共用一个目录，ID 只进文件名；不同版本各建一个目录
- 例：`dlink_dir816l_2.06b01`、`totolink_a950rg_4.1.2cu.5268`、`cmseasy_7.7.7`

**目录内部**：只按职能建目录——`poc/`、`evidence/`、`docs/`、`report/`、`analysis/`，以及构建期
`docker/`、`scripts/`、`tools/`、`work/`、`runs/`（构建期目录结束后归档移出，不随交付保留）。

## MANIFEST.json（交付契约）

项目根必须有 `MANIFEST.json`，字段定义见 `WORKFLOW.md` §1 与 `templates/MANIFEST.json`。

- 顶层：`schema`=1、`software`/`version` 非空、`image`（或 `images[]`）的 `digest` 为
  `sha256:<64 位小写 hex>`；镜像 `role` 为 `repro`（省略默认）或 `firmware`，各最多一个。多镜像时
  `image`（若保留）必须与 `images[]` 某项一致；每条 CVE 必须写 `verified_on: "<镜像 digest>"` 绑定实际
  验证镜像（单镜像由 `repro-verify --update-manifest` 刷新；多镜像必须明确指向实际验证的镜像）。
- **所有镜像必须登记 `slimming` 瘦身审计**：`profile`（repro→`repro-rebuild` / firmware→
  `firmware-lossless`）、`before_bytes`/`after_bytes`（正整数且 after<=before；相等时必须有
  `no_shrink_reason`）、`methods`（非空字符串数组）、`verified_digest`（== 镜像 digest）；
  `firmware-lossless` 必须有 `rootfs_unchanged: true`。由 `slim-audit.sh` 在最终验证后写入；
  细节见 `references/slimming.md`。
- `role=firmware` 条目：`fidelity`（`rootfs-userspace|system-emulated`）、`firmware`（溯源/版本回退/
  改动集）、`emulation`（mode/arch/limitations）、`checks`（HTTP/TCP 探测）、`verification`
  （`firmware-verify.sh` 回写）、`tar_sha256`/`tar_bytes`、`slimming`（profile=`firmware-lossless`、
  `rootfs_unchanged: true`）；项目根必须有 `FIRMWARE.md`。只有这类镜像项目允许 `cves: []`（纯镜像
  交付）。完整字段见 `WORKFLOW.md` §1。
- tar：**所有镜像**在 MANIFEST 登记 `tar_sha256`（64 hex）/`tar_bytes`；tar 文件必须放在**交付目录之外**
  的外部目录（默认 sibling `<项目>_artifacts`，`export-image.sh --manifest` 自动使用；自定义用
  `--out-dir DIR` / `--tar-dir DIR` / `VUL_TAR_DIR`）。门禁按 sha256+字节数在外部 tar 目录匹配非符号链接
  `*.tar`，允许外部目录存在其它旧 tar；交付目录内出现任何 `*.tar` 即失败。不要把 tar 文件名塞进
  MANIFEST/README（会泄漏前缀）；校验和以 MANIFEST 为准，交付目录不要保留 `.tar.sha256`。
- 每条 CVE：`id` / `title`（非空）/ `verdict`（PASS|FAIL|UNVERIFIED）/ `evidence`（非空）/ `poc` / `report`；
  `PASS` 还必须有 `pcap`、`pcap_sha256`、`pcap_packets`（>=1 整数）、`nonce`（8-128 位 `[A-Za-z0-9._-]`，
  且 PCAP 原始字节中能找到它）。扩展发现的条目可带可选 `discovered_from: "<种子 CVE>"`，门禁忽略额外字段。
- 文件与清单双向对应：磁盘上出现的每个 ID 都要登记；登记的文件必须存在，且文件名含该条目的 ID；
  报告里的 `复现结果：<VERDICT>` 必须与 MANIFEST 一致，不能残留模板占位符。
- 骨架生成：`scripts/status.sh <项目根> --init`（全部 UNVERIFIED，必须逐条核实改写；会递归扫描 `evidence/by-cve/`）。
- 自动回写：`scripts/repro-verify.sh <poc> --cve <ID> --update-manifest`（PASS 写 `verified_at` 与 `nonce`）。
- 状态表渲染：`scripts/status.sh <项目根> [--write-readme]`。

## 证据完整性与溯源

- 每个放 pcap 的目录（`evidence/` 及其子目录，如 `evidence/by-cve/`）必须有 `SHA256SUMS`，`sha256sum -c` 通过；
  目录下每个 `.pcap` 都必须在 `SHA256SUMS` 登记（反过来登记的文件必须存在）。不要 `.pcap.sha256` 单文件。
- 每个 pcap 必须可解析且包数 >= 1（0 帧的空 pcap 不算证据）；解析器统一在 `scripts/vul_common.py`
  （`pcap_probe` 单遍同时算 sha256/帧数/nonce；`pcap_packets` 兼容 CLI 仍优先 capinfos/tshark 再回退内置解析）。
- `MANIFEST.json` 里的 `pcap_sha256` / `pcap_packets` 必须与实际文件一致（防证据被替换后清单陈旧）。
- PASS 条目：PCAP 原始字节必须包含 manifest 的 `nonce`（`repro-verify.sh` 写入）；这是抓包与 PoC
  本次运行绑定的机制，找不到即 FAIL。
- `evidence/MAP.tsv` 记录抓包溯源（`capture-pcap.sh archive` 自动维护）：
  `file  sha256  packets  iface  filter  started_at  stopped_at  tag  nonce`。

## 归档与清理（先归档、后移动、不删除）

```bash
scripts/clean-delivery.sh <项目根> [--archive <目录>] [--tar-dir <外部tar目录>] [--dry-run] [--force]
```

- 默认归档目录：兄弟目录 `<项目名>_build/`。
- 允许保留在项目根：`poc/`、`evidence/`、`docs/`、`report/`、`reports/`、`analysis/`、
  顶层 `*.md`（含 `FIRMWARE.md`）、`SHA256SUMS`、`MANIFEST.json`。**不允许任何 `*.tar` 留在交付目录**。
- 其余顶层条目（包括隐藏项 `.git`/`.env`/`.DS_Store`、误放入的 `*.tar` 等）整体 `mv` 进归档目录（所以可从归档找回）；
  外部 tar 目录从不被清理、移动或删除。
- 同名归档已存在时报错；`--force` 先把旧归档改名为 `<name>.old.<ts>` 再移入。
- 脚本结束时在进程内自动跑 9 项结构门禁（等价 `delivery-check.sh`，`--tar-dir` 原样传入），退出码与门禁
  一致并输出 `CLEAN_DELIVERY: PASS|FAIL`；clean 通过后无需重复跑 `delivery-check.sh`。

**必须移出的**：
- 所有 `.log` 文件（串口/内核 trace 等非 pcap 证据把原文引用进报告正文，不留附件）；
- 所有 `.pcap.sha256` 单文件（校验统一进 `SHA256SUMS`）；
- 构建环境与中间材料：`docker/`、`fw/`、`dist/`、`work/`、`runs/`、`tools/`、`scripts/`、
  `run*.sh`、任何交付目录内的 `*.tar`（应移到外部目录并用 `--tar-dir` 校验）、`*.tar.sha256`、`*.whl`、
  `*.zip`、`*.bin`、反汇编产物等；
- `evidence/` 下非交付物（只留 `.pcap` / `.md` / `SHA256SUMS` / `MAP.tsv`），
  `poc/` 下只留 `.py` / `.md` / `SHA256SUMS`，`docs|report|reports|analysis` 下只留 `.md`。

## 不含敏感字面量怎么写

默认的敏感字面量是配置的 `image_prefix`（出厂 `topsec`）；可用 `config.json` 的 `forbidden_literals`
追加/覆盖（见 `references/config.md`）。镜像名（`<image_prefix>/<app>:<tag>`）、tar 名
（`<image_prefix>-<app>-<version>.tar`）按既有约定构建，但**交付件里不得出现这些字面量**。
文档要给可跑的命令，就用占位符或自发现：

```bash
docker load -i <交付的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':<版本>$' | head -1)
docker run -itdP "$IMG"
```

- 注释、示例命令、镜像引用、`MANIFEST.json` 里都不写 `<image_prefix>/...` 或 `<image_prefix>-*.tar`；
  大小写变体同样禁止。外部 tar 文件名按约定可含前缀（不随交付目录下发），MANIFEST 只存
  `tar_sha256`/`tar_bytes`；校验时在外部 tar 目录用 `sha256sum *.tar` 与 MANIFEST 对比；
  不要生成含 tar 文件名的 `.tar.sha256` 文本。
- 目标本身就是该命名空间产品、payload 里非写不可时：先停下问用户；**用户明确同意后**才用
  `DELIVERY_ALLOW_FORBIDDEN=1 scripts/delivery-check.sh <项目根>`（旧名 `DELIVERY_ALLOW_TOPSEC=1`
  仍兼容）放行（门禁降为警告），并在交付说明中记录这是经用户同意的例外。默认（不设变量）一律失败。

## 结构门禁（交付前必跑，非 0 不许宣称完成）

```bash
scripts/clean-delivery.sh <项目根> [--tar-dir <外部tar目录>]   # 推荐：归档后自动门禁
scripts/delivery-check.sh <项目根> [--tar-dir <外部tar目录>]   # 单独门禁；缺省 sibling <项目>_artifacts 或 VUL_TAR_DIR
```

共 9 项：

1. 敏感字面量泄漏（`forbidden_literals`/默认 `image_prefix`，所有文本文件，不分大小写；扫描出错按失败处理）
   注意：二进制 tar 因前 8192 字节含 NUL 被跳过，但 `.tar.sha256` 是文本会触发扫描。
2. 目录名是否含 ID；项目目录是否为 `<软件>_<版本>`（格式仅提示）
3. `poc/*.py` 与 `*.pcap` 文件名是否含 ID
4. 顶层与 `docs/`、`report/`、`reports/`、`analysis/` 下非索引 `.md` 是否含 ID
5. `MANIFEST.json` schema：合法 JSON、schema=1、`software`/`version`/`title` 非空、镜像 role/tag/digest、
   `slimming` 瘦身审计（所有镜像必填，profile/bytes/methods/verified_digest/固件 rootfs_unchanged）、
   `verified_on`（所有 CVE 必填且匹配某镜像 digest）、固件溯源/emulation/checks/verification、
   `FIRMWARE.md`、外部 tar 目录按 `tar_sha256`/`tar_bytes` 匹配（交付目录内禁止 tar）、ID 合法且不重复、
   verdict 三态、evidence 非空、PASS 必须有 `verified_at` 与 `nonce`（纯固件镜像允许 `cves: []`）
6. 三件套与文件对应：登记文件存在且文件名含该条目的 ID；报告 `复现结果：<VERDICT>` 与 MANIFEST 一致、
   无模板占位符；PASS 必须 POC+PCAP+报告，且登记 `pcap_sha256` / `pcap_packets`；磁盘上出现但未登记的 ID 报错
7. 证据完整性：每个含 pcap 的目录有 `SHA256SUMS` 且全部通过、每个 pcap 已登记且可解析、包数 > 0、
   与 `MANIFEST.json` 的 sha256/包数一致；PASS 的 pcap 必须包含 manifest `nonce`
8. POC 协议静态检查：`poc/*.py` 可编译且源码包含 `REPRO_VERDICT` 输出协议
9. 清洁度：无 `.log`、无 `.pcap.sha256`、无 `.tar.sha256`、无隐藏项、交付目录内无任何 `*.tar`（移到外部
   目录），顶层与各交付目录无非交付物

**门禁只做结构检查**；动态复现结论由 `repro-verify.sh` 负责。外部 tar 目录解析优先级：
`--tar-dir DIR` > 环境变量 `VUL_TAR_DIR` > sibling `<项目>_artifacts`；目录位于交付目录内或 tar 为符号链接
均失败；外部目录中未被 MANIFEST 声明的旧 tar 不报错。`export-image.sh --manifest` 默认写 sibling，
`--out-dir DIR` 可自定义外部目录，拒绝写入交付目录内。两者都过才算可交付，汇报时分别说明。
门禁通过输出 `DELIVERY_CHECK: PASS`；否则 `DELIVERY_CHECK: FAIL` 并退出 1。

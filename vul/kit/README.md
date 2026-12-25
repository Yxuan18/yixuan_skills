# kit —— vul 插件的流程资料包

本目录是 Claude Code 插件 `vul` 的流程资料（`${CLAUDE_PLUGIN_ROOT}/kit`）。
插件根目录的 `README.md` 讲安装与使用；这里只讲 kit 的内部结构、测试与维护。

## 目录布局

```
$KIT/                         # 本目录
├── WORKFLOW.md               # 唯一真源：交付契约 / 命名 / 脚本接口 / 证据 / 安全 / 诚实原则
├── AGENT-CARD.md             # 紧凑执行卡：红线摘要 + 按任务路由（先读，再按需读细节）
├── playbooks/
│   ├── image-build.md        # 通用/最小复现镜像：构建 → 验证 → 瘦身审计 → 导出外部 tar
│   ├── firmware-image.md     # 完整固件/像真机镜像：溯源 → 解包/仿真 → firmware-verify → slim-audit → 外部 tar → 门禁
│   ├── vuln-reproduce.md     # 起环境 → 抓包 → PoC → 验证 → 报告 → 门禁
│   └── vuln-hunt.md          # 漏洞挖掘：攻击面/功能点逐个排查 → 4 worker → CVE 提交规范报告
├── references/               # 按需展开的细则（config、命名、环境、固件仿真、瘦身、agent 输出协议、LAMP、CLI 安装、README）
├── scripts/                  # 全部可执行脚本（统一退出码 + 稳定哨兵，见 WORKFLOW §3）
│   ├── lib.sh                # bash 公共函数（ID_ERE、pcap_packets、config 访问）
│   ├── brief-run.sh          # Agent 信号层包装器：原样执行命令 + 私有 detail 日志 + 紧凑信号输出
│   ├── vul_common.py         # 唯一实现：ID 正则 / 单遍 pcap_probe(pcapng) / SHA256SUMS / nonce
│   ├── vul_config.py         # 配置合并与读取（config.json + 用户配置 + $VUL_CONFIG）
│   ├── vulctl.py             # 单进程引擎：gate/preflight/repro-verify/status/clean-delivery +
│   │                         #   原子合并/流式归档 + batch 调度（合并后统一门禁）
│   ├── config.sh             # 配置查看入口
│   ├── firmware-verify.sh    # 固件镜像验收（MANIFEST checks → verification 回写）
│   ├── slim-audit.sh         # 瘦身审计回写 MANIFEST slimming（role 分级 profile / bytes / methods / digest）
│   ├── export-image.sh       # 原子导出外部 tar（拒绝交付目录内），回写 digest/tar_sha256/tar_bytes
│   ├── nvd_search.py         # NVD / CVE.org 扩展检索入口（编排/合并）
│   ├── cveorg_search.py      # CVE.org restapiv1/search + cveawg 详情适配（CVE JSON 5.x）
│   ├── nvd_http.py           # 网络访问/白名单/重定向/离线 fixture/缓存接入
│   ├── nvd_cache.py          # 持久缓存（GET URL / POST method+body key；TTL/ETag/304/损坏恢复）
│   ├── nvd_parse.py          # NVD 响应解析 + CPE/版本归一
│   ├── nvd_policy.py         # 项目扫描 + 候选筛选（同产品/版本优先/仅 AV:N）
│   ├── nvd_output.py         # JSON/人类输出 + 候选文档
│   ├── nvd-search.sh         # 扩展检索入口（expand.*，默认开启；fail-open）
│   ├── hunt_scope.py         # hunt/scope.json 解析 + URL 主机/端口/协议白名单校验
│   ├── hunt_probe.py         # 受 scope 约束的 HTTP 探测 + 脱敏证据事件（event-*.json）
│   ├── hunt_evidence.py      # 证据 sha256 manifest 封存/校验 + 秘密扫描 + scope 一致性
│   ├── hunt_plan_check.py    # hunt 计划/攻击面终态/worker 覆盖校验
│   ├── hunt_prior_art.py     # NVD prior-art/重复 CVE 候选检查（nvd_http 白名单/缓存/离线 fixture）
│   ├── hunt_report_check.py  # hunt 报告 CVE 提交规范校验器（证据/JSON 5.x/CWE/CVSS/x_ 字段/秘密）
│   ├── hunt-check.sh         # hunt 报告校验入口（HUNT_CHECK 哨兵）
│   ├── hunt-plan-check.sh    # hunt 计划覆盖校验入口（HUNT_PLAN 哨兵）
│   └── data/cwe-mappable.json # 官方 CWE 编号 → 名称映射（供报告 CWE 名称校验）
├── templates/                # poc-template.py / REPORT-CVE.md / MANIFEST.json /
│                             #   FIRMWARE.md / HUNT-SURFACE.md / HUNT-REPORT.md / HUNT-SCOPE.json
└── tests/
    ├── run-tests.sh          # 黑盒回归/对抗性测试（含 test_core.py 调用）
    ├── test_core.py          # 进程内核心单测（单遍 probe/缓存/原子写/自动回写/spawn）
    └── bench.py              # 基线/性能采集脚本
```

插件根另有 `config.json`（默认配置）、`hooks/hooks.json` + `hooks/guard-bash.sh`（Bash 红线护栏
启动器：优先 `bin/vul-native-<target>`，否则回退 `hooks/guard-bash.py`）、`bin/`（预编译
`vul-native`）与 `native/`（Rust 源码与单元测试）。

## 原生加速层（Rust）

热路径由 `native/` 的 Rust crate `vul-native` 实现，`bin/` 内置四个平台的预编译二进制：

| 文件 | 平台 | 说明 |
|---|---|---|
| `vul-native-aarch64-apple-darwin` | macOS arm64 | 本机原生 |
| `vul-native-x86_64-apple-darwin` | macOS x86_64 | 原生 |
| `vul-native-aarch64-unknown-linux-musl` | Linux arm64 | 静态 musl |
| `vul-native-x86_64-unknown-linux-musl` | Linux x86_64 | 静态 musl |

子命令：`guard`、`config`、`pcap-probe`、`pcap-packets`、`pcap-contains`、`sha256`、`gate`、
`status`、`clean-delivery`、`preflight`、`repro-verify`。`hooks/guard-bash.sh` 与
`kit/scripts/lib.sh` 的 `vul_native_bin` 按 `uname` 选择二进制（macOS 直选；Linux 先 musl 再 gnu）。
回退与覆盖：`VUL_FORCE_PYTHON=1` 或 `VUL_DISABLE_NATIVE=1` 强制走 Python 参考实现
（`guard-bash.py`、`vulctl.py`、`vul_config.py`、`vul_common.py`）；`VUL_NATIVE_BIN=<path>` 显式
指定二进制。两条路径的 CLI、退出码与哨兵一致，测试套件对两者都跑。

刻意**不**从 `vul_common.py` 的 in-process 函数再 spawn 原生子进程：实测 1/4/16/64 MiB 的
`pcap_probe` 与 `sha256_file` 在 Python 进程内分别为 0.5/1.7/6.7/25.6 ms，而原生子进程为
3.6/5.2/10.1/29.7 ms（Python 的 hashlib 走 OpenSSL 硬件 SHA，子进程启动固定成本 ~3.5 ms）。
原生 `pcap-*`/`sha256` CLI 的收益在于 shell 侧省掉 Python 解释器启动（~20 ms）并被原生
`gate`/`status`/`repro` 内部直接调用。

仍为 Python：`vulctl.py` 的 `merge-entry`/`merge-evidence`/`evidence-archive`/`capture-stop`/
`batch`（并发合并与调度逻辑）、`firmware-verify`（固件 checks 运行/回写）、`register-image`
（tar 绑定 MANIFEST）与 `slim-audit`（瘦身审计回写）、`nvd_*.py`/`cveorg_search.py`（网络与缓存）、`hunt_*.py`
（scope、HTTP 探测、证据封存、计划与报告校验——低频且正则/校验规则密集），以及
`vul_common.py` 的全部 in-process 参考实现。

构建（需要 Rust 稳定版与 C 编译器）：

```bash
cd vul/native
cargo test --release                  # 单元测试
cargo build --release --locked        # 产物 target/release/vul-native
cp target/release/vul-native ../bin/vul-native-$(rustc -vV | sed -n 's/^host: //p')
```

跨平台：macOS 另一个架构用 `rustup target add <triple> && cargo build --release --target <triple>`；
Linux 静态 musl 二进制在对应架构（或 Docker `--platform`）的 `rust:1-bookworm` 容器内安装
`musl-tools` 后 `cargo build --release --locked --target <arch>-unknown-linux-musl`
（`CC_<arch>_unknown_linux_musl=musl-gcc`）。本次随插件提交的两个 Linux 静态二进制是在
macOS 上用 zig 0.17（`zig cc`/`zig ar`，`RUSTFLAGS=-C link-self-contained=no`）交叉编译，并在
Alpine（amd64/arm64）容器中冒烟验证（`guard` 拦截与 `sha256`）；按上面的 Docker 步骤可在
Linux 上复现同类产物。修改 `native/` 后必须同时更新 `bin/` 中的二进制。

## 快速自检与测试

```bash
bash "$KIT/scripts/preflight.sh" --profile image   # 构建流程；复现流程用 --profile repro
bash "$KIT/scripts/config.sh" show                 # 当前生效配置
bash "$KIT/tests/run-tests.sh"                     # 末行 TESTS: PASS n/n

# Agent 侧节流用法（完整输出在交付目录外的私有日志，退出码/末行哨兵不变）
bash "$KIT/scripts/brief-run.sh" -- bash "$KIT/scripts/delivery-check.sh" <project> [--tar-dir DIR]
```

## 维护

- 改规则：只改 `WORKFLOW.md`；细则改 `references/`；不要在 playbook 里复制一套冲突规则。`AGENT-CARD.md`
  只是摘要与路由，必须随 `WORKFLOW.md` 同步并保持引用的路径存在（测试会校验）。
- 输出协议：`brief-run.sh` 只做确定性信号层/细节层分离，不改变原脚本输出契约；保持退出码权威、
  错误摘要不静默截断、日志在交付目录外且 0700/0600；不要用它包装 `--json` 输出。
- 改脚本：保持统一退出码（0/1/2/3/4）与末行哨兵；改完必须跑 `tests/run-tests.sh`。
- ID 正则、pcap 解析、SHA256SUMS 解析的 Python 真源在 `vul_common.py`；原生实现位于
  `native/src/{pcap,gate,status,repro,guard,config,preflight}.rs`，两者必须保持等价并用
  `tests/run-tests.sh`（默认原生）+ `VUL_FORCE_PYTHON=1 tests/run-tests.sh`（Python）交叉验证。
  改规则要同时改两边；bash 从 `lib.sh` 的 `$ID_ERE` 与 `pcap_packets` 取用，不要再复制一份。
- 机器相关事实走 `config.json`（`image_prefix`/`registry_mirror`/`proxy` 等），不要写死进脚本或 playbook；
  见 `references/config.md`。
- 文档里的相对路径（`scripts/...` 等）一律相对 `$KIT`；跨目录引用用 `${CLAUDE_PLUGIN_ROOT}`。
- 不要在 kit 里写机器相关的绝对路径（用 `$HOME`、`$XDG_CACHE_HOME`、`mktemp`）；
  原开发机上的环境事实见 `references/build-environment.md`，换机器以 `preflight.sh` 实测为准。
- 版本随插件 `plugin.json` 的 `version` 走。

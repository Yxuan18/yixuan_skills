# Playbook：漏洞复现与证据链

先读 `$KIT/WORKFLOW.md`（契约）。本文件只讲操作顺序。
`$KIT` = 本 kit 目录 = `${CLAUDE_PLUGIN_ROOT}/kit`（插件 `vul`）。

## 0. 预检

```bash
bash "$KIT/scripts/preflight.sh"     # 末行应为 PREFLIGHT: PASS
```

## 1. 起环境（如果用户已有目标，跳过）

```bash
"$KIT/scripts/run-app.sh" <image> <容器名>          # 打印端口与访问地址；-P 每次端口不同，用 docker port 现查
```

需要特殊配置（改 ini / 写预置文件 / 加权限）时按报告「复现环境」一节操作，并写进报告。

## 2. 抓包（必须用 dumpcap，不能用 tcpdump）

```bash
"$KIT/scripts/capture-pcap.sh" start <ID> --port <端口> [--iface any] [--max-secs 300]
#   HTTP 以外的协议用 --filter "host <ip> and tcp port <port>" 等 BPF；--port 与 --filter 二选一，必须显式给
# ... 跑 PoC ...
"$KIT/scripts/capture-pcap.sh" stop <ID> --summary      # 0 帧会失败退出（fail-closed），不会静默成功
"$KIT/scripts/capture-pcap.sh" gettoken <ID>            # TCP 会话摘要 / HTTP 请求 / sha256
"$KIT/scripts/capture-pcap.sh" archive <ID> evidence/CVE-<ID>.pcap [--force]
```

- 状态目录在 `~/.cache/vuln-repro-capture/<tag>/`，不在 `/tmp`。
- `stop` 会发 SIGINT 让 dumpcap flush，**等进程退出后**才校验包数；包数为 0 返回 1。
- `archive` 自动更新目标目录的 `SHA256SUMS` 与 `MAP.tsv`（记录 iface/filter/时间/帧数/sha256）。
- 抓包要覆盖 PoC 的**完整请求**：先 start、再跑 PoC、等请求确实发出并收到响应后 stop。
- 容器流量在宿主机 `-i any` 就能看到，不用进容器抓，也不用给容器加权限。

## 3. 写 PoC 并严格验证

```bash
cp "$KIT/templates/poc-template.py" poc/cve-<ID>.py     # 复制改，别从零写
"$KIT/scripts/repro-verify.sh" poc/cve-<ID>.py --target <host/URL> --cve <ID> --update-manifest
```

- 协议行：最后一行 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`（严格大小写，无子串匹配）。
- `PASS` 必须带非空证据、退出码 0、且有可验证的 PCAP（`--pcap` 或自动找 `evidence/<ID>.pcap`）。
- 退出码：0 PASS / 1 FAIL / 4 UNVERIFIED；超时或「自称 PASS 但退出码非 0」判 FAIL。
- `--update-manifest` 会把 verdict/evidence/poc/pcap sha256/packets/verified_at 写回 `MANIFEST.json`。
- 动态验证结论以 `repro-verify.sh` 为准；POC 自己打印 PASS 不算数。

## 4. 写报告并生成索引

- 报告用 `$KIT/templates/REPORT-CVE.md` 骨架；必须写清：前置条件与边界、复现环境、可重跑步骤、
  判定依据（pcap 帧数/sha256/关键响应）、对照、**没测的部分**。
- 生成/更新状态表：

```bash
"$KIT/scripts/status.sh" . --write-readme      # 把状态表写进 README.md 的 STATUS 区块（也可先 --init 生成 MANIFEST 骨架）
```

## 5. 交付清理与门禁

```bash
"$KIT/scripts/clean-delivery.sh" <项目根>       # 非交付物移到 <项目>_build/（不删除），然后自动跑门禁
"$KIT/scripts/delivery-check.sh" <项目根>       # 末行必须是 DELIVERY_CHECK: PASS
```

`delivery-check.sh` 的 9 项（详见 `$KIT/references/delivery-naming.md`）：
topsec 扫描、目录命名、POC/PCAP 命名、文档命名、MANIFEST schema、三件套与文件对应、
证据完整性（SHA256SUMS / pcap 可解析非空 / manifest 一致）、POC 协议静态检查、目录清洁。

**门禁非 0 不许宣称完成。**

## 最容易犯的错（真实踩过）

1. **HTTP 200 ≠ 成功**：Dgraph admin 端点 token 错误也返回 200，错误在 body 的 errors 字段；
   断言要落在 body 内容或业务值上。
2. **打印出凭据 ≠ 认证绕过成立**：必须真的拿凭据访问受保护资源，并确认拿到不该拿到的数据。
3. **没有对照组**：不给凭据时应当被拒，否则「带 token 成功」什么也证明不了。
4. **把 payload 发出去了当成漏洞触发**：OOB（DNS/HTTP 回连）必须确认回连**收到了**。
5. **抓包停太早**：请求还在 dumpcap 缓冲里就 stop 会丢包/0 帧；看 `stop` 的包数校验与失败退出码。
6. **公告方向与二进制相反**：以静态+动态实测为准，写明差异（例：DCS-6501LH 的 telnet_open 逻辑与公告相反）。

## 常见误判形态对照表

| 看起来像成功 | 实际是什么 | 怎么判 |
|---|---|---|
| `HTTP 200` + error JSON | 认证失败 | 查 body 的 errors 字段 |
| 状态码 200，body 是登录页 | 未拿到权限 | 断言业务数据，不是页面关键字 |
| 打印了 token/密码 | 只是拿到了凭据 | 必须重放并访问受保护资源 |
| 端点返回 `unauthorized ip address` | 还有第二道门（IP 白名单） | 如实报 FAIL，说明卡在哪一层 |
| 命令执行了但没回显 | 无法确认执行 | 用 OOB 或时间盲注二次确认 |

## 多道门的漏洞

在 PoC 里把每一层的判定都打印出来，FAIL 时说明哪一层拦住的；公告偏差必须写出来，不能为好看隐去。

## 诚实原则

- PoC 没跑通 → 报 FAIL 并贴原始错误，不写「基本可用」。
- 只是理论上能打 → 报 UNVERIFIED，不要写成 PASS。
- 公告说有、实测没有 → 写明差异，以实测为准。
- 没抓到的流量 → 不要手工构造 pcap。
- 只在特定配置下成立 → 说清配置条件，不要暗示「默认就能打」。

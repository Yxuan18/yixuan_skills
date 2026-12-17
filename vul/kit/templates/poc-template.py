#!/usr/bin/env python3
"""PoC 模板 —— 复制这份改，不要从零写。协议无关（HTTP / TCP 均可）。

用法：
    python3 poc/cve-<编号>.py --target 127.0.0.1 --port 8080
    python3 poc/cve-<编号>.py --target http://127.0.0.1:8080

硬约定（repro-verify.sh 按这个判定）：
  1. 最后一行必须输出：REPRO_VERDICT: PASS|FAIL|UNVERIFIED <一句话证据>
  2. PASS 必须带具体证据说明且退出码 0；FAIL 退出码 1；UNVERIFIED 退出码 4
  3. 断言必须作用在证据上（body / 响应字节 / 状态翻转 / 崩溃），不能只看 HTTP 200
  4. 有对照组：没有触发输入时应当不触发 / 被拒
  5. 默认禁用 HTTP 代理，避免宿主 http_proxy 劫持本地或靶机流量
  6. 必须把环境变量 REPRO_NONCE 带进请求（HTTP 自动加 X-Repro-Nonce 头；原始 TCP
     把 nonce_bytes() 放进 payload），repro-verify 会用它在 PCAP 里核对本次运行
  7. 不要在 PoC 与输出里写脱敏字面量（默认是 image_prefix，如 topsec）
"""
import argparse
import json
import os
import socket
import sys
import traceback
import urllib.error
import urllib.request


def nonce():
    """本次验证运行的 nonce（由 repro-verify.sh / capture-pcap.sh 通过环境变量给出）。"""
    return os.environ.get("REPRO_NONCE", "").strip()


def nonce_bytes():
    return nonce().encode("utf-8")


def http_request(url, method="GET", headers=None, data=None, timeout=10):
    """返回 (status, body_text)。不抛异常，方便断言；强制不走代理，并自动带 nonce 头。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method=method, data=data)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if nonce() and not any(k.lower() == "x-repro-nonce" for k in (headers or {})):
        req.add_header("X-Repro-Nonce", nonce())
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, f"<request failed: {e}>"


def tcp_exchange(host, port, payload=b"", timeout=5, read_bytes=4096):
    """发一段字节并读一次响应；连接失败抛出 OSError，由调用方判定。"""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        if payload:
            s.sendall(payload)
        try:
            return s.recv(read_bytes)
        except socket.timeout:
            return b""


def tcp_port_open(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class Checks:
    """收集断言结果；全部通过才允许 PASS。"""

    def __init__(self):
        self.items = []

    def add(self, name, ok, evidence=""):
        ok = bool(ok)
        self.items.append({"name": name, "ok": ok, "evidence": str(evidence)[:400]})
        print(("[PASS] " if ok else "[FAIL] ") + name + (": " + str(evidence)[:400] if evidence else ""))
        return ok

    @property
    def all_ok(self):
        return bool(self.items) and all(i["ok"] for i in self.items)


def finish(verdict, evidence, code=None):
    """保证最后一行是 REPRO_VERDICT 协议行，并以约定退出码结束。"""
    verdict = verdict if verdict in ("PASS", "FAIL", "UNVERIFIED") else "UNVERIFIED"
    evidence = str(evidence).replace("\n", " ").strip()
    if verdict == "PASS" and not evidence:
        verdict, evidence = "FAIL", "PASS 缺少证据说明"
    print(f"REPRO_VERDICT: {verdict} {evidence}")
    if code is None:
        code = 0 if verdict == "PASS" else (4 if verdict == "UNVERIFIED" else 1)
    sys.exit(code)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="主机名/IP 或 http://host:port")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--json", action="store_true", help="额外打印 JSON 结果")
    args = ap.parse_args()

    host, port = args.target, args.port
    if port is None and args.target.count(":") == 1 and not args.target.startswith("http"):
        host, p = args.target.rsplit(":", 1)
        port = int(p)
    print(f"target={host} port={port}")

    checks = Checks()

    # ═══ 在这里替换成具体的漏洞步骤 ═════════════════════════════════════
    # 推荐结构：先对照（应被拒/不触发）→ 再触发（应出现异常证据）→ 重放验证。
    #
    #   st, body = http_request(f"http://{host}:{port}/protected")
    #   checks.add("对照：无凭据被拒", st in (401, 403), f"HTTP {st}")
    #   st2, body2 = http_request(f"http://{host}:{port}/protected",
    #                             headers={"X-Token": leaked})
    #   checks.add("凭据重放访问受保护资源", st2 == 200 and "secret" in body2,
    #              f"HTTP {st2} body[:80]={body2[:80]!r}")
    #   if args.json:
    #       print(json.dumps({"checks": checks.items}, ensure_ascii=False, indent=2))
    #   finish("PASS" if checks.all_ok else "FAIL",
    #          f"<一句话证据：实际观察到的响应/状态/崩溃>")
    # ════════════════════════════════════════════════════════════════════

    finish("UNVERIFIED", "模板未实现具体漏洞步骤（复制后先改 main() 的步骤段）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:  # 任何未预期异常也要留下协议行，避免被误判为 PASS
        traceback.print_exc()
        finish("FAIL", f"PoC 异常: {type(e).__name__}: {e}")

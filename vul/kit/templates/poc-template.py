#!/usr/bin/env python3
"""PoC 模板（单文件）——复制为 poc/cve-<id>.py，只改 run()；直接 python3 运行。
协议行: REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>（PASS=0 / FAIL=1 / UNVERIFIED=4）。
先对照（应被拒/不触发）→ 再触发（出现异常证据）→ 重放；断言 body/状态/崩溃，不只看 HTTP 200；
请求自动带 REPRO_NONCE（HTTP 头 X-Repro-Nonce；TCP 用 nonce_bytes()）。仅标准库，无第三方依赖。
"""
import argparse, json, os, socket, sys, traceback, urllib.error, urllib.request

def nonce(): return os.environ.get("REPRO_NONCE", "").strip()
def nonce_bytes(): return nonce().encode("utf-8")

def http_request(url, method="GET", headers=None, data=None, timeout=10):
    """返回 (status, body_text)；不抛异常，禁用代理并自动带 nonce 头。"""
    h = dict(headers or {})
    if nonce() and not any(k.lower() == "x-repro-nonce" for k in h):
        h["X-Repro-Nonce"] = nonce()
    if isinstance(data, str): data = data.encode("utf-8")
    req = urllib.request.Request(url, method=method, headers=h, data=data)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        return 0, f"<request failed: {e}>"

def tcp_exchange(host, port, payload=b"", timeout=5, read_bytes=4096):
    """发一段字节并读一次响应；连接失败抛出 OSError，由调用方判定。"""
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        if payload: s.sendall(payload)
        try: return s.recv(read_bytes)
        except socket.timeout: return b""

def tcp_port_open(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout): return True
    except OSError: return False

class Checks:
    """收集断言结果；全部通过才允许 PASS。"""
    def __init__(self): self.items = []
    def add(self, name, ok, evidence=""):
        ok = bool(ok)
        self.items.append({"name": name, "ok": ok, "evidence": str(evidence)[:400]})
        print(("[PASS] " if ok else "[FAIL] ") + name + (": " + str(evidence)[:400] if evidence else ""))
        return ok
    @property
    def all_ok(self): return bool(self.items) and all(i["ok"] for i in self.items)

def finish(verdict, evidence, code=None):
    verdict = verdict if verdict in ("PASS", "FAIL", "UNVERIFIED") else "UNVERIFIED"
    evidence = str(evidence).replace("\n", " ").strip()
    if verdict == "PASS" and not evidence:
        verdict, evidence = "FAIL", "PASS 缺少证据说明"
    print(f"REPRO_VERDICT: {verdict} {evidence}")
    sys.exit(code if code is not None else (0 if verdict == "PASS" else 4 if verdict == "UNVERIFIED" else 1))

def run(args, checks):
    # 替换为具体漏洞步骤；args.base=http(s)://host:port，TCP 用 args.host / args.port。
    # st, body = http_request(f"{args.base}/protected")
    # checks.add("对照：无凭据被拒", st in (401, 403), f"HTTP {st}")
    # st2, body2 = http_request(f"{args.base}/protected", headers={"X-Token": leaked})
    # checks.add("凭据重放访问受保护资源", st2 == 200 and "secret" in body2,
    #            f"HTTP {st2} body[:80]={body2[:80]!r}")
    # return ("PASS" if checks.all_ok else "FAIL"), "<一句话证据>"
    return "UNVERIFIED", "模板未实现具体漏洞步骤（替换 run() 的步骤段）"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="主机名/IP 或 http://host:port")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--json", action="store_true", help="额外打印 JSON 结果")
    args = ap.parse_args()
    host, port = args.target, args.port
    if "://" not in host and host.count(":") == 1:
        h, p = host.rsplit(":", 1)
        host, port = h, (port if port is not None else int(p))
    args.host, args.port = host, port
    args.base = host.rstrip("/") if "://" in host else (
        f"http://{host}:{port}" if port is not None else f"http://{host}")
    print(f"target={host} port={port}")
    checks = Checks()
    try:
        verdict, evidence = run(args, checks)
        if args.json:
            print(json.dumps({"checks": checks.items}, ensure_ascii=False, indent=2))
        finish(verdict, evidence)
    except SystemExit:
        raise
    except Exception as e:  # 任何未预期异常也要留下协议行，避免被误判为 PASS
        traceback.print_exc()
        finish("FAIL", f"PoC 异常: {type(e).__name__}: {e}")

if __name__ == "__main__":
    main()

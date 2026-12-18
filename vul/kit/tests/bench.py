#!/usr/bin/env python3
"""Benchmark harness for the vul kit.

Collects reproducible local baselines before/after refactors:
  - script wall-clock timings (delivery-check, preflight, status, repro-verify)
  - Python subprocess spawn counts (via a PATH shim)
  - single-pass PCAP probe vs separate sha256/contains reads
  - concurrent merge-entry stress
  - docs size and optional full test-suite wall time

Usage:
  python3 vul/kit/tests/bench.py [--cves N] [--pcap-mb N] [--stress-n N]
                                 [--with-tests] [--out FILE]
"""
import argparse
import hashlib
import json
import os
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
KIT_DIR = SCRIPT_DIR.parent
PLUGIN_ROOT = KIT_DIR.parent
REPO_ROOT = PLUGIN_ROOT.parent
S = KIT_DIR / "scripts"
TEST_NONCE = "RV-BENCH-NONCE-0001"
sys.path.insert(0, str(S))
import vul_common  # noqa: E402


def _make_project(root: Path, n_cves: int) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "poc").mkdir(exist_ok=True)
    (root / "evidence").mkdir(exist_ok=True)
    sums = []
    entries = []
    for i in range(n_cves):
        cid = f"CVE-2026-{900000 + i:06d}"
        low = cid.lower()
        poc_rel = f"poc/{low}.py"
        pcap_rel = f"evidence/{cid}.pcap"
        report_rel = f"REPORT-{cid}.md"
        (root / poc_rel).write_text(
            'import sys\nprint("REPRO_VERDICT: PASS bench")\nsys.exit(0)\n',
            encoding="utf-8",
        )
        (root / report_rel).write_text(
            f"# {cid}\n\n**复现结果：PASS**\n\nbench fixture (nonce {TEST_NONCE})\n",
            encoding="utf-8",
        )
        payload = (TEST_NONCE + " ").encode() + b"\x00" * 16
        p = root / pcap_rel
        with p.open("wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            f.write(struct.pack("<IIII", 0, 0, len(payload), len(payload)))
            f.write(payload)
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        sums.append(f"{h}  {cid}.pcap")
        entries.append({
            "id": cid,
            "title": "bench fixture",
            "verdict": "PASS",
            "evidence": "bench evidence line",
            "poc": poc_rel,
            "report": report_rel,
            "pcap": pcap_rel,
            "pcap_sha256": h,
            "pcap_packets": 1,
            "nonce": TEST_NONCE,
            "verified_at": "2026-01-01T00:00:00Z",
        })
    (root / "evidence" / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    manifest = {
        "schema": 1,
        "software": "bench",
        "version": "1.0",
        "image": {"tag": "bench:1.0", "digest": "sha256:" + "a" * 64},
        "cves": entries,
    }
    (root / "MANIFEST.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def _base_env(tmp: Path) -> dict:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("VUL_CONFIG", None)
    env.pop("DELIVERY_ALLOW_FORBIDDEN", None)
    env.pop("DELIVERY_ALLOW_TOPSEC", None)
    env["XDG_CACHE_HOME"] = str(tmp / "cache")
    env["XDG_CONFIG_HOME"] = str(tmp / "xdg")
    env["VUL_NVD_OFFLINE"] = "1"
    env["_VUL_TEST_NONCE"] = TEST_NONCE
    (tmp / "cache").mkdir(exist_ok=True)
    (tmp / "xdg").mkdir(exist_ok=True)
    return env


def _ensure_timeout(tmp: Path):
    """Provide a GNU-timeout compatible shim on hosts without timeout(1).

    Returns the directory containing the shim (or None when timeout(1) is
    available). Kept opt-in per command so metrics stay comparable with
    baseline runs on hosts that lack timeout(1).
    """
    if shutil.which("timeout"):
        return None
    bin_dir = tmp / "timeout-bin"
    bin_dir.mkdir(exist_ok=True)
    shim = bin_dir / "timeout"
    real = shutil.which("python3") or sys.executable
    shim.write_text(f"""#!{real}
import signal, subprocess, sys
args = sys.argv[1:]
kill_after = 1.0
while args and args[0].startswith("-"):
    if args[0] == "-k":
        kill_after = float(args[1]); args = args[2:]
    elif args[0] == "--":
        args = args[1:]; break
    else:
        break
if len(args) < 2:
    sys.exit(2)
duration = float(args[0]); cmd = args[1:]
p = subprocess.Popen(cmd)
try:
    sys.exit(p.wait(timeout=duration))
except subprocess.TimeoutExpired:
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=kill_after)
    except subprocess.TimeoutExpired:
        p.kill(); p.wait()
    sys.exit(124)
""", encoding="utf-8")
    shim.chmod(0o755)
    return bin_dir


def _time_cmd(cmd, env, repeat=3, stdin_text=None):
    times = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        subprocess.run(cmd, env=env, input=stdin_text,
                       stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, text=bool(stdin_text), check=False)
        times.append(time.perf_counter() - t0)
    return round(statistics.median(times), 4)


def _count_spawns(cmd, env, tmp: Path, extra_env=None) -> int:
    wdir = tmp / "spawn-bin"
    wdir.mkdir(exist_ok=True)
    log = tmp / "py.log"
    if log.exists():
        log.unlink()
    wrapper = wdir / "python3"
    wrapper.write_text(
        '#!/bin/sh\nprintf "x\\n" >> "$VUL_BENCH_PY_LOG"\nexec "$VUL_BENCH_PY_REAL" "$@"\n',
        encoding="ascii",
    )
    wrapper.chmod(0o755)
    env2 = dict(env)
    env2["VUL_BENCH_PY_LOG"] = str(log)
    env2["VUL_BENCH_PY_REAL"] = sys.executable
    if extra_env:
        env2.update(extra_env)
    env2["PATH"] = f"{wdir}:{env2.get('PATH', '')}"
    subprocess.run(cmd, env=env2, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=False)
    if not log.exists():
        return 0
    return len(log.read_text(encoding="ascii").splitlines())


def _bench_pcap_single_pass(tmp: Path, mb: int) -> dict:
    """Compare one streaming pcap_probe pass vs separate sha256 + contains reads."""
    path = tmp / "big.pcap"
    needle = "BENCH-NEEDLE-END"
    size = mb * 1024 * 1024
    payload = bytearray(b"A" * size)
    payload[-len(needle):] = needle.encode()
    with path.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        f.write(struct.pack("<IIII", 0, 0, len(payload), len(payload)))
        f.write(payload)
    probe_t, multi_t = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        res = vul_common.pcap_probe(str(path), [needle])
        probe_t.append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        h = vul_common.sha256_file(str(path))
        has = vul_common.pcap_contains(str(path), needle)
        multi_t.append(time.perf_counter() - t0)
        assert res["contains"][needle] and has and res["packets"] == 1
    probe_s = round(statistics.median(probe_t), 4)
    multi_s = round(statistics.median(multi_t), 4)
    return {
        "mb": mb,
        "probe_single_pass_s": probe_s,
        "sha256_plus_contains_s": multi_s,
        "speedup": round(multi_s / probe_s, 2) if probe_s else None,
    }


def _bench_concurrency(tmp: Path, n: int) -> dict:
    root = tmp / f"stress_{n}"
    root.mkdir(parents=True, exist_ok=True)
    (root / "MANIFEST.json").write_text(
        json.dumps({"schema": 1, "software": "s", "version": "1", "cves": []}),
        encoding="utf-8")
    procs = [
        subprocess.Popen(
            [sys.executable, str(S / "vulctl.py"), "merge-entry",
             "--project", str(root),
             "--cve", f"CVE-2026-{700000 + i:06d}",
             "--verdict", "UNVERIFIED", "--detail", f"stress {i}"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for i in range(n)
    ]
    t0 = time.perf_counter()
    rcs = [p.wait() for p in procs]
    elapsed = round(time.perf_counter() - t0, 3)
    try:
        m = json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
        entries = len(m.get("cves", []))
    except Exception:
        entries = -1
    return {
        "workers": n,
        "elapsed_s": elapsed,
        "failures": sum(1 for rc in rcs if rc != 0),
        "entries": entries,
    }


def _tests_time(env):
    t0 = time.perf_counter()
    r = subprocess.run(["bash", str(KIT_DIR / "tests" / "run-tests.sh")],
                       cwd=str(REPO_ROOT), env=env,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=240, check=False)
    elapsed = round(time.perf_counter() - t0, 3)
    last = ""
    for ln in (r.stdout or "").splitlines():
        if ln.startswith("TESTS:"):
            last = ln
    return {"elapsed_s": elapsed, "rc": r.returncode, "result": last}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cves", type=int, default=10)
    ap.add_argument("--with-tests", action="store_true")
    ap.add_argument("--pcap-mb", type=int, default=16)
    ap.add_argument("--stress-n", type=int, default=50)
    ap.add_argument("--out", default="")
    args = ap.parse_args(argv)

    cache_root = Path(os.path.expanduser("~/.cache"))
    cache_root.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="vul-bench.", dir=str(cache_root)))
    try:
        env = _base_env(tmp)
        timeout_dir = _ensure_timeout(tmp)
        timeout_env = ({"PATH": f"{timeout_dir}:{env.get('PATH', '')}"}
                       if timeout_dir else {})
        repro_env = {**env, **timeout_env}
        repro_cmd = [
            "bash", str(S / "repro-verify.sh"),
            str(tmp / "project_1" / "poc" / "cve-2026-900000.py"),
            "--cve", "CVE-2026-900000", "--project", str(tmp / "project_1"),
            "--json",
        ]
        p1 = tmp / "project_1"
        pn = tmp / "project_n"
        _make_project(p1, 1)
        _make_project(pn, args.cves)
        cfg_disabled = tmp / "cfg_disabled.json"
        cfg_disabled.write_text('{"expand":{"enabled":false}}\n', encoding="utf-8")
        cfg_disabled.chmod(0o600)
        gov = subprocess.run(["git", "rev-parse", "--short", "HEAD"],
                             cwd=str(REPO_ROOT), capture_output=True, text=True)
        result = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "git_rev": gov.stdout.strip(),
            "platform": sys.platform,
            "cves_in_scale_fixture": args.cves,
            "python_startup_s": _time_cmd([sys.executable, "-c", "pass"], env, 5),
            "guard_hook_s": _time_cmd(
                [sys.executable, str(PLUGIN_ROOT / "hooks" / "guard-bash.py")],
                env, 5,
                stdin_text='{"tool_name":"Bash","tool_input":{"command":"ls -la"}}',
            ),
            "config_show_s": _time_cmd(
                ["bash", str(S / "config.sh"), "show"], env, 3),
            "preflight_image_s": _time_cmd(
                ["bash", str(S / "preflight.sh"), "--profile", "image"], env, 3),
            "delivery_check_1_cve_s": _time_cmd(
                ["bash", str(S / "delivery-check.sh"), str(p1)], env, 3),
            "delivery_check_n_cve_s": _time_cmd(
                ["bash", str(S / "delivery-check.sh"), str(pn)], env, 3),
            "status_1_cve_s": _time_cmd(
                ["bash", str(S / "status.sh"), str(p1)], env, 3),
            "status_n_cve_s": _time_cmd(
                ["bash", str(S / "status.sh"), str(pn)], env, 3),
            "repro_verify_1_cve_s": _time_cmd(repro_cmd, repro_env, 3),
            "python_spawns": {
                "delivery_check_n_cve": _count_spawns(
                    ["bash", str(S / "delivery-check.sh"), str(pn)], env, tmp),
                "preflight_image": _count_spawns(
                    ["bash", str(S / "preflight.sh"), "--profile", "image"], env, tmp),
                "status_n_cve": _count_spawns(
                    ["bash", str(S / "status.sh"), str(pn)], env, tmp),
                "repro_verify_1_cve": _count_spawns(
                    repro_cmd, env, tmp, extra_env=timeout_env),
                "nvd_search_disabled": _count_spawns(
                    ["bash", str(S / "nvd-search.sh"),
                     "--seed", "CVE-2026-900000", "--project", str(pn)],
                    env, tmp, extra_env={"VUL_CONFIG": str(cfg_disabled)}),
            },
            "pcap_single_pass": _bench_pcap_single_pass(tmp, args.pcap_mb),
        }
        if args.stress_n > 0:
            result["concurrency"] = _bench_concurrency(tmp, args.stress_n)
        doc_files = [
            PLUGIN_ROOT / "agents" / "docker-image-builder.md",
            PLUGIN_ROOT / "commands" / "vul.md",
            PLUGIN_ROOT / "README.md",
            KIT_DIR / "WORKFLOW.md",
        ] + sorted((KIT_DIR / "playbooks").glob("*.md")) + sorted((KIT_DIR / "references").glob("*.md"))
        result["docs"] = {
            "files": len(doc_files),
            "bytes": sum(p.stat().st_size for p in doc_files if p.is_file()),
        }
        if args.with_tests:
            result["tests"] = _tests_time(env)
        text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
        else:
            print(text, end="")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()

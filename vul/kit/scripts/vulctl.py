#!/usr/bin/env python3
"""Single-process deterministic engine for the vul kit (stdlib only).

Subcommands are intentionally thin machine-oriented steps; the existing
shell scripts remain the public CLI (same arguments/sentinels/exit codes)
and delegate here where that removes repeated Python/process startup.

Commands:
  gate [project-root]                 delivery-check 9-item structural gate
  preflight [--profile repro|image|full]
  merge-entry ...                     atomic MANIFEST entry update (flock + os.replace)
  merge-evidence ...                  atomic SHA256SUMS/MAP.tsv update (+ optional pcap copy)
  evidence-archive --src --dest       single-pass copy+hash+packets + atomic evidence index
  capture-stop --pcap --meta          single-pass stop stats + meta.json update
  status [project-root] [--write-readme] [--init] [--force]
  clean-delivery <project-root> ...   archive non-deliverables + in-process gate
  repro-verify ...                    strict PoC verdict + PCAP/nonce evidence checks
  batch --project DIR --spec FILE     isolated per-CVE verification + safe atomic merge
  firmware-verify ...                 firmware image checks + verification write-back
  register-image ...                  bind exported tar sha256/bytes + digest to MANIFEST
  slim-audit ...                      record slimming audit block (role policy + verified digest)

Exit codes: 0 PASS/OK; 1 FAIL; 2 USAGE; 3 ENV; 4 UNVERIFIED (repro only).
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import vul_config  # noqa: E402
from vul_common import (  # noqa: E402
    ID_RE,
    ID_RE_ANCHORED,
    _PcapCounter,
    generate_nonce,
    parse_sums,
    pcap_probe,
    sha256_file,
)

EX_OK = 0
EX_FAIL = 1
EX_USAGE = 2
EX_ENV = 3
EX_UNVERIFIED = 4

PRUNE = {".git", "__pycache__", "node_modules", "build-qemu", ".venv"}


def err(msg):
    try:
        sys.stdout.flush()
    except Exception:
        pass
    sys.stderr.write(f"{msg}\n")


def warn(msg):
    try:
        sys.stdout.flush()
    except Exception:
        pass
    sys.stderr.write(f"⚠ {msg}\n")


def _walk_files(root, exclude_prune=True):
    for dirpath, dirnames, filenames in os.walk(root):
        if exclude_prune:
            dirnames[:] = sorted(d for d in dirnames if d not in PRUNE)
        else:
            dirnames[:] = sorted(dirnames)
        for fn in sorted(filenames):
            p = os.path.join(dirpath, fn)
            if os.path.isfile(p) and not os.path.islink(p):
                yield p


def _rel(root, p):
    return os.path.relpath(p, root).replace(os.sep, "/")


# ---------------------------------------------------------------------------
# gate (delivery-check)
# ---------------------------------------------------------------------------

PLACEHOLDERS_5 = [
    "CVE-XXXX-XXXXX", "PASS | FAIL | UNVERIFIED", "<产品", "<版本",
    "<一句话", "<镜像 digest", "<产品/型号", "<二进制", "<一句话描述",
    "<64 位 hex", "待核实（骨架自动生成",
]
PLACEHOLDERS_6 = [
    "CVE-XXXX-XXXXX", "PASS | FAIL | UNVERIFIED", "<产品", "<版本",
    "<一句话", "<镜像 digest", "<产品/型号", "<二进制", "<一句话描述",
    "<64 位 hex", "<待核实",
]


def _has_ph(s, phs):
    return any(p in s for p in phs)


def _scan_forbidden(root, lits):
    hits = []
    for p in _walk_files(root):
        try:
            with open(p, "rb") as f:
                data = f.read()
        except OSError as e:
            err(f"✗ 无法读取 {p}: {e}")
            raise SystemExit(2)
        if b"\x00" in data[:8192]:
            continue
        text = data.decode("utf-8", "replace").casefold()
        rel = _rel(root, p)
        for lit in lits:
            if lit.casefold() in text:
                hits.append((rel, lit))
    return hits



IMAGE_ROLES = ("repro", "firmware")
FIDELITIES = ("service-repro", "rootfs-userspace", "system-emulated")
SLIM_PROFILES = {"repro": "repro-rebuild", "firmware": "firmware-lossless"}
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
ISO_VERIFIED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ].*)?$")
FIRMWARE_MD_PLACEHOLDERS = [
    "<原厂固件", "<固件版本", "<厂商", "<产品", "<仿真方式", "<已知偏差",
    "<瘦身", "<填写", "TODO",
]


def _is_int(x):
    return isinstance(x, int) and not isinstance(x, bool)


def _nonempty_str(x):
    return isinstance(x, str) and bool(x.strip())


def _validate_probe(c, label, errs, seen_names):
    if not isinstance(c, dict):
        errs.append(f"{label} 必须是对象")
        return None
    name = c.get("name")
    if not _nonempty_str(name):
        errs.append(f"{label}.name 必须是非空字符串")
        name = None
    elif name in seen_names:
        errs.append(f"{label}.name 重复: {name}")
    else:
        seen_names.add(name)
    proto = c.get("protocol")
    if proto not in ("http", "tcp"):
        errs.append(f"{label}.protocol 必须是 http 或 tcp（实际 {proto!r}）")
    port = c.get("port")
    if not _is_int(port) or not (1 <= port <= 65535):
        errs.append(f"{label}.port 必须是 1-65535 的整数（实际 {port!r}）")
    if proto == "http":
        path = c.get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            errs.append(f"{label}.path 必须是以 / 开头的字符串")
        if "method" in c and not _nonempty_str(c.get("method")):
            errs.append(f"{label}.method 必须是非空字符串")
        if "headers" in c:
            hdrs = c.get("headers")
            if not isinstance(hdrs, dict) or any(
                    not isinstance(k, str) or not k or not isinstance(v, str)
                    for k, v in hdrs.items()):
                errs.append(f"{label}.headers 必须是字符串到字符串的对象")
        if "body" in c and not isinstance(c.get("body"), str):
            errs.append(f"{label}.body 必须是字符串")
        if "expect_code" in c and (
                not _is_int(c.get("expect_code"))
                or not (100 <= c.get("expect_code") <= 599)):
            errs.append(f"{label}.expect_code 必须是 100-599 的整数")
        if "expect_body" in c and not _nonempty_str(c.get("expect_body")):
            errs.append(f"{label}.expect_body 必须是非空字符串")
    return {"name": name, "protocol": proto, "port": port}


def _validate_verification(e, label, errs, digest, raw_checks, check_names, fw):
    ver = e.get("verification")
    if not isinstance(ver, dict):
        errs.append(f"{label}.verification 缺失：固件镜像必须由 firmware-verify.sh 校验并回写")
        return
    if ver.get("ok") is not True:
        errs.append(f"{label}.verification.ok 必须为 true（未通过固件校验）")
    if ver.get("image_digest") != digest:
        errs.append(f"{label}.verification.image_digest 必须等于该镜像 digest（防止旧验证挂到新镜像）")
    va = ver.get("verified_at")
    if not isinstance(va, str) or not ISO_VERIFIED_RE.match(va):
        errs.append(f"{label}.verification.verified_at 必须是 ISO 日期/时间")
    total = len(raw_checks)
    if ver.get("checks_total") != total or ver.get("checks_passed") != total:
        errs.append(f"{label}.verification checks_total/checks_passed 必须等于 checks 数 {total}")
    results = ver.get("results")
    if not isinstance(results, list) or len(results) != total:
        errs.append(f"{label}.verification.results 必须与 checks 一一对应")
    else:
        res_by_name = {}
        for r in results:
            if not isinstance(r, dict) or not _nonempty_str(r.get("name")):
                errs.append(f"{label}.verification.results 条目必须含 name/ok")
                continue
            if r.get("ok") is not True:
                errs.append(f"{label}.verification.results[{r.get('name')}].ok 必须为 true")
            res_by_name[r.get("name")] = r
        for n in check_names:
            if n not in res_by_name:
                errs.append(f"{label}.verification.results 缺少探测结果: {n}")
    if isinstance(fw, dict) and fw.get("restart") is True and ver.get("restart_ok") is not True:
        errs.append(f"{label}.verification.restart_ok 必须为 true（firmware.restart=true）")


def _validate_slimming(e, label, errs, role, digest):
    sl = e.get("slimming")
    if not isinstance(sl, dict):
        errs.append(f"{label}.slimming 缺失：镜像交付必须登记瘦身审计（profile/before_bytes/after_bytes/methods/verified_digest）")
        return
    expected = SLIM_PROFILES.get(role)
    profile = sl.get("profile")
    if expected is None:
        return
    if profile != expected:
        errs.append(f"{label}.slimming.profile 对 role={role} 必须是 {expected}（实际 {profile!r}）")
    before = sl.get("before_bytes")
    after = sl.get("after_bytes")
    before_ok = _is_int(before) and before > 0
    after_ok = _is_int(after) and after > 0
    if not before_ok:
        errs.append(f"{label}.slimming.before_bytes 必须是正整数")
    if not after_ok:
        errs.append(f"{label}.slimming.after_bytes 必须是正整数")
    if before_ok and after_ok:
        if after > before:
            errs.append(f"{label}.slimming.after_bytes ({after}) 不能大于 before_bytes ({before})")
        elif after == before and not _nonempty_str(sl.get("no_shrink_reason")):
            errs.append(f"{label}.slimming.after_bytes 未小于 before_bytes，必须登记 no_shrink_reason")
    if "no_shrink_reason" in sl and not _nonempty_str(sl.get("no_shrink_reason")):
        errs.append(f"{label}.slimming.no_shrink_reason 必须是非空字符串")
    methods = sl.get("methods")
    if (not isinstance(methods, list) or not methods
            or any(not _nonempty_str(x) for x in methods)):
        errs.append(f"{label}.slimming.methods 必须是非空字符串数组（至少一项瘦身手段）")
    vd = sl.get("verified_digest")
    if not isinstance(vd, str) or not re.match(r"^sha256:[0-9a-f]{64}$", vd):
        errs.append(f"{label}.slimming.verified_digest 必须是 sha256:<64 位小写 hex>")
    elif digest is not None and vd != digest:
        errs.append(f"{label}.slimming.verified_digest 必须等于该镜像 digest（防止瘦身审计挂到未重验镜像）")
    ru = sl.get("rootfs_unchanged")
    if profile == "firmware-lossless":
        if ru is not True:
            errs.append(f"{label}.slimming.rootfs_unchanged 在 firmware-lossless 下必须为 true（不得裁剪固件 rootfs）")
    elif "rootfs_unchanged" in sl and not isinstance(ru, bool):
        errs.append(f"{label}.slimming.rootfs_unchanged 必须是布尔值")


def _validate_image_object(e, label, errs, role_required, require_verification=True):
    """Validate one image object; return normalized info or None."""
    if not isinstance(e, dict):
        errs.append(f"{label} 必须是对象")
        return None
    tag = e.get("tag")
    if not _nonempty_str(tag):
        errs.append(f"{label}.tag 必须是非空字符串")
    digest = e.get("digest")
    digest_ok = isinstance(digest, str) and bool(re.match(r"^sha256:[0-9a-f]{64}$", digest))
    if not digest_ok:
        errs.append(f"{label}.digest 必须是 sha256:<64 位小写 hex>（实际 {digest!r}）")
    role = e.get("role")
    if role_required:
        if role not in IMAGE_ROLES:
            errs.append(f"{label}.role 必须是 repro 或 firmware（实际 {role!r}）")
    else:
        if role is None:
            role = "repro"
        elif role not in IMAGE_ROLES:
            errs.append(f"{label}.role 必须是 repro 或 firmware（实际 {role!r}）")
    fidelity = e.get("fidelity")
    tar_sha = e.get("tar_sha256")
    tar_bytes = e.get("tar_bytes")
    tar_info = None
    sha_ok = isinstance(tar_sha, str) and bool(HEX64_RE.match(tar_sha))
    bytes_ok = _is_int(tar_bytes) and tar_bytes > 0
    if not sha_ok:
        errs.append(f"{label}.tar_sha256 必须是 64 位小写 hex（镜像交付必填）")
    if not bytes_ok:
        errs.append(f"{label}.tar_bytes 必须是正整数（镜像交付必填）")
    if sha_ok and bytes_ok:
        tar_info = (tar_sha, tar_bytes)
    if role == "repro":
        if fidelity is not None and fidelity != "service-repro":
            errs.append(f"{label}.fidelity 对 repro 镜像只能省略或为 service-repro")
    elif role == "firmware":
        if fidelity not in ("rootfs-userspace", "system-emulated"):
            errs.append(f"{label}.fidelity 必须是 rootfs-userspace|system-emulated（实际 {fidelity!r}）")
        fw = e.get("firmware")
        checks = []
        if not isinstance(fw, dict):
            errs.append(f"{label}.firmware 必须是对象（vendor/product/version/filename/sha256/source/rootfs_sha256/extraction_tool/modifications）")
        else:
            for k in ("vendor", "product", "version", "filename", "source", "extraction_tool"):
                if not _nonempty_str(fw.get(k)):
                    errs.append(f"{label}.firmware.{k} 必须是非空字符串")
            fn = fw.get("filename")
            if isinstance(fn, str) and ("/" in fn or "\\" in fn or ".." in fn):
                errs.append(f"{label}.firmware.filename 必须是纯文件名（不含路径/..）")
            for k in ("sha256", "rootfs_sha256"):
                v = fw.get(k)
                if not isinstance(v, str) or not HEX64_RE.match(v):
                    errs.append(f"{label}.firmware.{k} 必须是 64 位小写 hex")
            mods = fw.get("modifications")
            if not isinstance(mods, list) or any(not _nonempty_str(x) for x in mods):
                errs.append(f"{label}.firmware.modifications 必须是字符串数组（无改动也要写 []）")
            fb = fw.get("fallback", False)
            if not isinstance(fb, bool):
                errs.append(f"{label}.firmware.fallback 必须是布尔值")
                fb = False
            reqv = fw.get("requested_version")
            if reqv is not None and not _nonempty_str(reqv):
                errs.append(f"{label}.firmware.requested_version 必须是非空字符串")
            if fb:
                if not _nonempty_str(fw.get("requested_version")):
                    errs.append(f"{label}.firmware.fallback=true 必须登记 requested_version")
                if not _nonempty_str(fw.get("fallback_reason")):
                    errs.append(f"{label}.firmware.fallback=true 必须登记 fallback_reason")
            if _nonempty_str(reqv) and _nonempty_str(fw.get("version")) and reqv != fw.get("version") and not fb:
                errs.append(f"{label}.firmware.version 与 requested_version 不一致，必须显式 fallback=true + fallback_reason")
            if "restart" in fw and not isinstance(fw.get("restart"), bool):
                errs.append(f"{label}.firmware.restart 必须是布尔值")
        emu = e.get("emulation")
        limitations = []
        if not isinstance(emu, dict):
            errs.append(f"{label}.emulation 必须是对象（mode/arch/limitations）")
        else:
            mode = emu.get("mode")
            if mode not in ("qemu-user", "qemu-system", "native"):
                errs.append(f"{label}.emulation.mode 必须是 qemu-user|qemu-system|native（实际 {mode!r}）")
            if not _nonempty_str(emu.get("arch")):
                errs.append(f"{label}.emulation.arch 必须是非空字符串")
            lims = emu.get("limitations")
            if not isinstance(lims, list) or any(not _nonempty_str(x) for x in lims):
                errs.append(f"{label}.emulation.limitations 必须是字符串数组（必须如实列出仿真缺口）")
                lims = []
            limitations = lims
            if fidelity == "rootfs-userspace":
                if mode not in ("qemu-user", "native"):
                    errs.append(f"{label}.emulation.mode 与 fidelity=rootfs-userspace 不符（应为 qemu-user 或 native）")
                if not lims:
                    errs.append(f"{label}.emulation.limitations 在 rootfs-userspace 下不能为空（必须列出内核/硬件等缺口）")
            elif fidelity == "system-emulated" and mode != "qemu-system":
                errs.append(f"{label}.emulation.mode 与 fidelity=system-emulated 不符（应为 qemu-system）")
        raw_checks = e.get("checks")
        check_names = []
        if not isinstance(raw_checks, list) or not raw_checks:
            errs.append(f"{label}.checks 必须是非空探测数组（至少一条 http/tcp 探测）")
            raw_checks = []
        else:
            seen_names = set()
            for j, c in enumerate(raw_checks):
                info = _validate_probe(c, f"{label}.checks[{j}]", errs, seen_names)
                if info and info.get("name"):
                    check_names.append(info["name"])
        if require_verification:
            _validate_verification(e, label, errs, digest, raw_checks, check_names, fw)
    _validate_slimming(e, label, errs, role, digest if digest_ok else None)
    return {
        "role": role,
        "tag": tag,
        "digest": digest if digest_ok else None,
        "fidelity": fidelity,
        "tar_sha256": tar_info[0] if tar_info else None,
        "tar_bytes": tar_info[1] if tar_info else None,
        "raw": e,
        "is_firmware": role == "firmware",
    }


def _validate_images_spec(m, errs):
    """Normalize legacy image / images[] and validate entries. Returns infos list."""
    infos = []
    has_images_key = "images" in m and m.get("images") is not None
    legacy = m.get("image")
    raw_list = None
    if has_images_key:
        raw_list = m.get("images")
        if not isinstance(raw_list, list) or not raw_list:
            errs.append("images 必须是非空数组")
            raw_list = []
        for i, e in enumerate(raw_list):
            info = _validate_image_object(e, f"images[{i}]", errs, True)
            if info:
                infos.append(info)
        if legacy is not None:
            if not isinstance(legacy, dict):
                errs.append("image 必须是对象（含 tag/digest）")
            elif not any(
                    e.get("tag") == legacy.get("tag") and e.get("digest") == legacy.get("digest")
                    for e in raw_list if isinstance(e, dict)):
                errs.append("同时存在 image 与 images 时，image 必须与 images 中某项的 tag/digest 一致")
    else:
        if not isinstance(legacy, dict):
            errs.append("image 必须是对象（含 tag/digest），或多镜像使用非空 images 数组")
        else:
            info = _validate_image_object(legacy, "image", errs, False)
            if info:
                infos.append(info)
    roles = [i.get("role") for i in infos]
    if len(roles) != len(set(roles)):
        errs.append("images 的 role 不能重复（repro / firmware 各最多一个）")
    return infos


def _validate_tar_delivery(root_abs, infos, tar_dir_abs, errs):
    """Require delivery root to contain no *.tar; bind MANIFEST tar hashes to an external tar dir."""
    try:
        entries = sorted(os.listdir(root_abs))
    except OSError:
        entries = []
    for fn in entries:
        if fn.endswith(".tar"):
            errs.append(f"交付目录内不得放 tar（移到交付目录外并用 --tar-dir 指定）: {fn}")
    declared = []
    for info in infos:
        if info.get("tar_sha256") and info.get("tar_bytes"):
            declared.append((info.get("role", "?"), info["tar_sha256"], info["tar_bytes"]))
    if not declared:
        return
    root_real = os.path.realpath(root_abs)
    td_real = os.path.realpath(tar_dir_abs)
    if td_real == root_real or td_real.startswith(root_real + os.sep):
        errs.append(f"外部 tar 目录不能在交付目录内: {tar_dir_abs}（tar 必须放在交付目录之外）")
        return
    if not os.path.isdir(tar_dir_abs):
        errs.append(f"外部 tar 目录不存在或不是目录: {tar_dir_abs}（用 --tar-dir DIR 或 VUL_TAR_DIR 指定）")
        return
    computed = {}
    try:
        tnames = sorted(os.listdir(tar_dir_abs))
    except OSError as e:
        errs.append(f"无法读取外部 tar 目录 {tar_dir_abs}: {e}")
        return
    for fn in tnames:
        if not fn.endswith(".tar"):
            continue
        p = os.path.join(tar_dir_abs, fn)
        if os.path.islink(p):
            errs.append(f"外部 tar 不能是符号链接: {fn}")
            continue
        if not os.path.isfile(p):
            continue
        try:
            computed[fn] = (sha256_file(p), os.path.getsize(p))
        except OSError as e:
            errs.append(f"无法读取外部 tar {fn}: {e}")
    for role, sha, nbytes in declared:
        matches = [fn for fn, (h, b) in computed.items() if h == sha and b == nbytes]
        if not matches:
            same_sha = [fn for fn, (h, _) in computed.items() if h == sha]
            if same_sha:
                errs.append(f"镜像 role={role} 声明的 tar_bytes={nbytes} 与实际 {same_sha[0]} 大小不一致")
            else:
                errs.append(
                    f"镜像 role={role} 声明的 tar 未在外部 tar 目录找到"
                    f"（sha256={sha}, bytes={nbytes}；目录 {tar_dir_abs}，可用 --tar-dir 指定）"
                )

def _validate_firmware_md(root_abs, infos, errs):
    if not any(i.get("is_firmware") for i in infos):
        return
    fp = os.path.join(root_abs, "FIRMWARE.md")
    if not os.path.isfile(fp):
        errs.append("固件镜像项目必须提供顶层 FIRMWARE.md（固件来源/仿真方式/改动集/已知偏差/验证方式）")
        return
    try:
        txt = open(fp, encoding="utf-8", errors="replace").read()
    except OSError as e:
        errs.append(f"无法读取 FIRMWARE.md: {e}")
        return
    if not txt.strip():
        errs.append("FIRMWARE.md 不能为空")
    elif _has_ph(txt, FIRMWARE_MD_PLACEHOLDERS):
        errs.append("FIRMWARE.md 仍含模板占位符")


def gate_cmd(argv):
    ap = argparse.ArgumentParser(prog="delivery-check.sh", add_help=True, usage="delivery-check.sh [project-root] [--tar-dir DIR] [--help]")
    ap.add_argument("root", nargs="?", default=".")
    ap.add_argument("--tar-dir", dest="tar_dir", default="")
    args = ap.parse_args(argv)
    root = args.root
    if not os.path.isdir(root):
        err(f"✗ 目录不存在: {root}")
        return EX_USAGE
    explicit_tar = args.tar_dir or os.environ.get("VUL_TAR_DIR", "")
    tar_dir_abs = os.path.abspath(explicit_tar) if explicit_tar else ""
    os.chdir(root)
    root_abs = os.getcwd()
    root_base = os.path.basename(root_abs)
    if not tar_dir_abs:
        tar_dir_abs = root_abs.rstrip(os.sep) + "_artifacts"
    bad = 0

    # 1) forbidden literal scan
    print("== [1/9] 敏感字面量泄漏扫描（文本文件，不分大小写）==")
    bad1 = 0
    cfg_ok = True
    lits = []
    try:
        cfg = vul_config.load_config()
        lits = list(cfg.get("forbidden_literals") or [])
    except SystemExit as e:
        err(f"✗ 读取配置失败（无法完成扫描，按失败处理）: {e}")
        bad1 = 1
        cfg_ok = False
    if cfg_ok and not lits:
        err("✗ 配置里没有可扫描的 forbidden_literals（检查 config.json）")
        bad1 = 1
    allow = os.environ.get("DELIVERY_ALLOW_FORBIDDEN",
                           os.environ.get("DELIVERY_ALLOW_TOPSEC", "0"))
    if bad1 == 0:
        try:
            hits = _scan_forbidden(root_abs, lits)
        except SystemExit as e:
            bad1 = 1
            if e.code != 2:
                err("✗ 扫描过程出错（无法完成检查，按失败处理）:")
        else:
            any_hit = False
            for rel, lit in hits:
                any_hit = True
                if allow == "1":
                    warn(f"含敏感字面量 {lit}（DELIVERY_ALLOW_FORBIDDEN=1 放行，需用户明确同意）: {rel}")
                else:
                    err(f"✗ 含敏感字面量 {lit}: {rel}")
            if any_hit and allow != "1":
                err("  （目标本身就是该命名空间产品时，经用户明确同意可设 DELIVERY_ALLOW_FORBIDDEN=1）")
                bad1 = 1
    if bad1 == 0:
        print("  ok")
    else:
        bad = 1

    # 2) directory naming
    print("== [2/9] 目录名不带 ID；工作目录 <软件>_<版本>（_ 分隔）==")
    badd = 0
    if ID_RE.search(root_base):
        err(f"✗ 项目目录名含 ID: {root_base} — 应为 <软件>_<版本>（_ 分隔），如 dlink_dir816l_2.06b01")
        badd = 1
    elif not re.match(r"^[A-Za-z0-9]+(_[A-Za-z0-9.+]+)+$", root_base):
        warn(f"项目目录名不符 <软件>_<版本>（_ 分隔）: {root_base}（仅提示）")
    for dirpath, dirnames, _ in os.walk(root_abs):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE)
        for d in dirnames:
            if ID_RE.search(d):
                full = os.path.join(dirpath, d)
                err(f"✗ 目录名含 ID: {_rel(root_abs, full)}")
                badd = 1
    if badd == 0:
        print("  ok")
    else:
        bad = 1

    # 3) POC/PCAP naming
    print("== [3/9] POC / PCAP 以 ID 命名 ==")
    bad3 = 0
    poc_dir = os.path.join(root_abs, "poc")
    if os.path.isdir(poc_dir):
        for dirpath, dirnames, filenames in os.walk(poc_dir):
            dirnames[:] = sorted(dirnames)
            for fn in sorted(filenames):
                if not fn.endswith(".py"):
                    continue
                if fn in ("__init__.py",) or fn.startswith("_"):
                    continue
                if not ID_RE.search(fn):
                    err(f"✗ POC 文件名缺 ID: {_rel(root_abs, os.path.join(dirpath, fn))}")
                    bad3 = 1
    for p in _walk_files(root_abs):
        if not p.endswith(".pcap"):
            continue
        bn = os.path.basename(p)
        if bn.startswith("CVE-batch-"):
            continue
        if not ID_RE.search(bn):
            err(f"✗ PCAP 文件名缺 ID: {_rel(root_abs, p)}")
            bad3 = 1
    if bad3 == 0:
        print("  ok")
    else:
        bad = 1

    # 4) document naming
    print("== [4/9] 文档以 ID 命名（README/INDEX/LICENSE/CHANGELOG 除外）==")
    bad4 = 0
    doc_paths = []
    for fn in sorted(os.listdir(root_abs)):
        p = os.path.join(root_abs, fn)
        if os.path.isfile(p) and fn.endswith(".md"):
            doc_paths.append(p)
    for sub in ("docs", "report", "reports", "analysis"):
        d = os.path.join(root_abs, sub)
        if os.path.isdir(d):
            for dirpath, _, filenames in os.walk(d):
                for fn in sorted(filenames):
                    if fn.endswith(".md"):
                        doc_paths.append(os.path.join(dirpath, fn))
    for p in sorted(set(doc_paths)):
        bn = os.path.basename(p)
        if bn in ("README.md", "INDEX.md", "LICENSE.md", "CHANGELOG.md", "FIRMWARE.md"):
            continue
        if not ID_RE.search(bn):
            err(f"✗ 文档文件名缺 ID: {_rel(root_abs, p)}")
            bad4 = 1
    if bad4 == 0:
        print("  ok")
    else:
        bad = 1

    # 5) MANIFEST schema
    print("== [5/9] MANIFEST.json 契约（镜像角色/固件溯源与校验/tar / 三态 / evidence / nonce）==")
    mp = os.path.join(root_abs, "MANIFEST.json")
    m = None
    manifest_err = None
    if not os.path.isfile(mp):
        err("✗ 缺少 MANIFEST.json（交付契约）。用 scripts/status.sh --init 生成骨架并逐条核实。")
        manifest_err = "missing"
        bad = 1
    else:
        try:
            with open(mp, encoding="utf-8") as f:
                m = json.load(f)
        except Exception as e:
            err(f"✗ MANIFEST.json 不是合法 JSON: {e}")
            manifest_err = str(e)
            bad = 1
    if manifest_err is None and not isinstance(m, dict):
        err("✗ MANIFEST.json 顶层必须是对象")
        manifest_err = "type"
        bad = 1
    if manifest_err is None:
        errs = []
        if m.get("schema") != 1:
            errs.append(f"schema 必须为 1（实际 {m.get('schema')!r}）")
        for key in ("software", "version"):
            v = m.get(key)
            if not isinstance(v, str) or not v.strip():
                errs.append(f"{key} 必须是非空字符串")
            elif _has_ph(v, PLACEHOLDERS_5):
                errs.append(f"{key} 仍是模板占位符: {v!r}")
        images_infos = _validate_images_spec(m, errs)
        has_firmware = any(i.get("is_firmware") for i in images_infos)
        digests = {i["digest"] for i in images_infos if i.get("digest")}
        tar_declared = any(i.get("tar_sha256") for i in images_infos)
        need_bind = len(images_infos) > 1 or has_firmware or tar_declared
        raw_cves = m.get("cves")
        if not isinstance(raw_cves, list):
            errs.append("cves 必须是数组")
            cves = []
        elif not raw_cves and not has_firmware:
            errs.append("cves 必须是非空数组（纯镜像交付仅允许已登记的 firmware 镜像并完成 firmware-verify）")
            cves = []
        else:
            cves = raw_cves
        seen = set()
        counts = {"PASS": 0, "FAIL": 0, "UNVERIFIED": 0}
        for i, c in enumerate(cves):
            if not isinstance(c, dict):
                errs.append(f"cves[{i}] 不是对象")
                continue
            cid = str(c.get("id", ""))
            if not ID_RE_ANCHORED.match(cid):
                errs.append(f"非法 ID: {cid!r}（支持 CVE-YYYY-NNNN+ / GHSA-xxxx-xxxx-xxxx / VULN-<slug>）")
            key = cid.upper()
            if key in seen:
                errs.append(f"重复 ID: {cid}")
            seen.add(key)
            v = c.get("verdict")
            if v not in counts:
                errs.append(f"{cid}: verdict 必须为 PASS/FAIL/UNVERIFIED（实际 {v!r}）")
            else:
                counts[v] += 1
            title = c.get("title")
            if not isinstance(title, str) or not title.strip():
                errs.append(f"{cid}: title 必须是非空字符串")
            elif _has_ph(title, PLACEHOLDERS_5):
                errs.append(f"{cid}: title 仍是模板占位符: {title!r}")
            ev = c.get("evidence")
            if not isinstance(ev, str) or not ev.strip():
                errs.append(f"{cid}: evidence 必须是非空字符串（一句话证据）")
            elif _has_ph(ev, PLACEHOLDERS_5):
                errs.append(f"{cid}: evidence 仍是模板/骨架占位符: {ev!r}")
            vo = c.get("verified_on")
            if vo is not None:
                if not isinstance(vo, str) or vo not in digests:
                    errs.append(f"{cid}: verified_on 必须匹配某个镜像 digest（实际 {vo!r}）")
            elif need_bind:
                errs.append(f"{cid}: 每条 CVE 必须登记 verified_on=<对应镜像 digest>")
            if v == "PASS":
                va = c.get("verified_at")
                if not isinstance(va, str) or not re.match(r"^\d{4}-\d{2}-\d{2}([T ].*)?$", va):
                    errs.append(f"{cid}: PASS 必须登记 verified_at（ISO 日期/时间；repro-verify --update-manifest 会写入）")
                nonce = c.get("nonce")
                if not isinstance(nonce, str) or not re.match(r"^[A-Za-z0-9._-]{8,128}$", nonce):
                    errs.append(f"{cid}: PASS 必须登记 nonce（8-128 位 [A-Za-z0-9._-]，用于把 PCAP 绑定到本次运行）")
        _validate_firmware_md(root_abs, images_infos, errs)
        _validate_tar_delivery(root_abs, images_infos, tar_dir_abs, errs)
        for e in errs:
            err("✗ " + e)
        if errs:
            bad = 1
        else:
            img_desc = ", ".join(
                "{}:{}".format(i.get("role", "?"), str(i.get("digest", ""))[7:19] + "…")
                for i in images_infos
            )
            print(f"  ok — images={len(images_infos)} ({img_desc}), "
                  f"cves={len(cves)}: PASS={counts['PASS']} FAIL={counts['FAIL']} UNVERIFIED={counts['UNVERIFIED']}")

    # 6) triple consistency
    print("== [6/9] 每条 CVE 的 POC/PCAP/报告与 MANIFEST 一致（PASS 必须三件套齐全）==")
    if manifest_err == "missing":
        err("✗ 缺少 MANIFEST.json")
        bad = 1
    elif manifest_err is not None:
        err(f"✗ MANIFEST.json 解析失败: {manifest_err}")
        bad = 1
    else:
        errs = []
        declared = set()

        def rel(field, p, cid):
            if not isinstance(p, str) or not p or p.startswith("/") or ".." in p.split("/"):
                errs.append(f"{cid}: {field} 路径非法: {p!r}")
                return None
            if not re.search(re.escape(cid), os.path.basename(p), re.I):
                errs.append(f"{cid}: {field} 文件名不含该 ID: {p}")
            full = os.path.join(root_abs, p)
            if not os.path.isfile(full):
                errs.append(f"{cid}: {field} 不存在: {p}")
                return None
            return full

        for c in m.get("cves", []):
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id", ""))
            if not cid:
                continue
            v = c.get("verdict")
            declared.add(cid.upper())
            rel("poc", c.get("poc"), cid)
            rp = rel("report", c.get("report"), cid)
            if rp:
                try:
                    txt = open(rp, encoding="utf-8", errors="replace").read()
                except OSError as e:
                    errs.append(f"{cid}: 无法读取报告 {c.get('report')}: {e}")
                    txt = ""
                verdicts = re.findall(r"复现结果[：:]\s*\**\s*(PASS|FAIL|UNVERIFIED)", txt)
                if not verdicts:
                    errs.append(f"{cid}: 报告缺少 `复现结果：<VERDICT>` 判定行")
                else:
                    wrong = sorted({x for x in verdicts if x != v})
                    if wrong:
                        errs.append(f"{cid}: 报告里的复现结果 {','.join(wrong)} 与 MANIFEST verdict={v} 不一致")
                bad_ph = [p for p in PLACEHOLDERS_6 if p in txt]
                if bad_ph:
                    errs.append(f"{cid}: 报告仍含模板占位符: {bad_ph[0]}")
            pcap = c.get("pcap")
            if v == "PASS":
                if not pcap:
                    errs.append(f"{cid}: PASS 必须有 pcap")
                else:
                    pf = rel("pcap", pcap, cid)
                    if pf and os.path.getsize(pf) <= 24:
                        errs.append(f"{cid}: pcap 是空文件（{os.path.getsize(pf)}B）")
                    if not c.get("pcap_sha256"):
                        errs.append(f"{cid}: PASS 必须登记 pcap_sha256")
                    if not isinstance(c.get("pcap_packets"), int) or c.get("pcap_packets") < 1:
                        errs.append(f"{cid}: PASS 必须登记 pcap_packets（>=1 的整数）")
            elif pcap:
                rel("pcap", pcap, cid)

        found = {}

        def scan(fn, relpath):
            for mm in ID_RE.finditer(fn):
                found.setdefault(mm.group(0).upper(), relpath)

        for sub in ("poc", "evidence"):
            d = os.path.join(root_abs, sub)
            if os.path.isdir(d):
                for dirpath, dirnames, filenames in os.walk(d):
                    dirnames[:] = [x for x in dirnames if x not in (".git", "__pycache__")]
                    for fn in filenames:
                        scan(fn, _rel(root_abs, os.path.join(dirpath, fn)))
        for fn in os.listdir(root_abs):
            if fn.endswith(".md"):
                scan(fn, fn)
        for dname in ("docs", "report", "reports", "analysis"):
            d = os.path.join(root_abs, dname)
            if os.path.isdir(d):
                for dirpath, _, filenames in os.walk(d):
                    for fn in filenames:
                        scan(fn, _rel(root_abs, os.path.join(dirpath, fn)))
        for k in sorted(set(found) - declared):
            errs.append(f"文件 {found[k]} 含 ID {k}，但 MANIFEST.json 未登记")
        for k in sorted(declared - set(found)):
            errs.append(f"MANIFEST.json 登记了 {k}，但文件里找不到同 ID 的命名文件")
        for e in errs:
            err("✗ " + e)
        if errs:
            bad = 1
        else:
            print(f"  ok — {len(declared)} 条均已登记、命名匹配且报告一致")

    # 7) evidence integrity
    print("== [7/9] 证据完整性（SHA256SUMS / pcap 可解析且非空 / nonce 绑定 / 与 MANIFEST 一致）==")
    errs = []
    allp = {}
    needles_by_relp = {}
    if isinstance(m, dict):
        for c in m.get("cves", []):
            if not isinstance(c, dict):
                continue
            p = c.get("pcap")
            if not p:
                continue
            pn = os.path.normpath(str(p)).replace(os.sep, "/")
            nonce = c.get("nonce")
            if isinstance(nonce, str) and nonce:
                needles_by_relp.setdefault(pn, []).append(nonce)

    def check_dir(d):
        pcaps = sorted(f for f in os.listdir(d)
                       if f.endswith(".pcap") and os.path.isfile(os.path.join(d, f)))
        if not pcaps:
            return
        sums_path = os.path.join(d, "SHA256SUMS")
        if not os.path.isfile(sums_path):
            errs.append(f"{_rel(root_abs, d)}: 有 pcap 但缺 SHA256SUMS")
            sums = {}
        else:
            sums = parse_sums(sums_path)
        probed = {}
        for f in pcaps:
            p = os.path.join(d, f)
            relp = _rel(root_abs, p)
            res = pcap_probe(p, needles_by_relp.get(relp, []))
            if res is None:
                errs.append(f"{relp}: pcap 0 帧或无法解析")
                h, n, contains = "", None, {}
            else:
                h = res["sha256"]
                n = res["packets"]
                contains = res["contains"]
                if n is None or n < 1:
                    errs.append(f"{relp}: pcap 0 帧或无法解析")
            if sums:
                listed = sums.get(f) or sums.get("./" + f)
                if listed is None:
                    errs.append(f"{relp}: 未在 {_rel(root_abs, sums_path)} 中登记")
                elif listed != h:
                    errs.append(f"{relp}: 实际 sha256 与 SHA256SUMS 不一致")
            probed[os.path.abspath(p)] = h
            allp[relp] = (h, n, p, contains)
        if os.path.isfile(sums_path):
            for name, h in sums.items():
                p = os.path.join(d, name)
                if not os.path.isfile(p):
                    errs.append(f"{_rel(root_abs, sums_path)}: 登记了不存在的文件 {name}")
                else:
                    actual = probed.get(os.path.abspath(p))
                    if actual is None:
                        actual = sha256_file(p)
                    if actual != h:
                        errs.append(f"{_rel(root_abs, p)}: 实际 sha256 与 SHA256SUMS 不一致")

    ev = os.path.join(root_abs, "evidence")
    if os.path.isdir(ev):
        for dirpath, dirnames, _ in os.walk(ev):
            dirnames[:] = [x for x in dirnames if x not in (".git", "__pycache__")]
            check_dir(dirpath)
    if isinstance(m, dict):
        for c in (m.get("cves", []) if isinstance(m, dict) else []):
            if not isinstance(c, dict):
                continue
            cid = c.get("id")
            p = c.get("pcap")
            if not p:
                continue
            pn = os.path.normpath(str(p)).replace(os.sep, "/")
            if pn not in allp:
                errs.append(f"{cid}: manifest pcap 未通过校验或不在 evidence/ 下: {p}")
                continue
            h, n, full, contains = allp[pn]
            if c.get("pcap_sha256") and str(c["pcap_sha256"]).lower() != h:
                errs.append(f"{cid}: manifest pcap_sha256 与实际不一致")
            if isinstance(c.get("pcap_packets"), int) and c["pcap_packets"] != n:
                errs.append(f"{cid}: manifest pcap_packets={c['pcap_packets']} 与实际 {n} 不一致")
            if c.get("verdict") == "PASS":
                nonce = c.get("nonce")
                if not isinstance(nonce, str) or not nonce:
                    errs.append(f"{cid}: PASS 缺少 nonce，无法把 PCAP 绑定到本次运行")
                elif not contains.get(nonce, False):
                    errs.append(f"{cid}: PCAP 中找不到 manifest nonce={nonce!r}（证据不是本次运行的流量）")
    for e in errs:
        err("✗ " + e)
    if errs:
        bad = 1
    else:
        print(f"  ok — {len(allp)} 个 pcap 校验通过、nonce 绑定一致并与 MANIFEST 一致")

    # 8) POC static check (in-process compile)
    print("== [8/9] POC 协议静态检查（语法可编译 + 含 REPRO_VERDICT 输出）==")
    bad8 = 0
    poc_dir = os.path.join(root_abs, "poc")
    if os.path.isdir(poc_dir):
        for dirpath, _, filenames in os.walk(poc_dir):
            for fn in sorted(filenames):
                if not fn.endswith(".py"):
                    continue
                if fn.startswith("_") or fn == "__init__.py":
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    src = open(p, encoding="utf-8", errors="replace").read()
                    compile(src, p, "exec")
                except SyntaxError as e:
                    err(f"✗ POC 语法错误 {p}: {e}")
                    bad8 = 1
                    continue
                except OSError as e:
                    err(f"✗ 无法读取 {p}: {e}")
                    bad8 = 1
                    continue
                if "REPRO_VERDICT" not in src:
                    err(f"✗ POC 未包含 REPRO_VERDICT 输出协议: {p}")
                    bad8 = 1
    if bad8 == 0:
        print("  ok")
    else:
        bad = 1

    # 9) cleanliness
    print("== [9/9] 交付目录清洁（只保留 PCAP/POC/文档/清单；tar 在外部目录；无隐藏项 / .log / .pcap.sha256 / .tar.sha256）==")
    bad9 = 0
    for p in _walk_files(root_abs):
        relp = _rel(root_abs, p)
        bn = os.path.basename(p)
        if bn.endswith(".log"):
            err(f"✗ 不应保留日志文件: {relp}（证据原文写进报告正文）")
            bad9 = 1
        if bn.endswith(".pcap.sha256"):
            err(f"✗ 不要 .pcap.sha256 单文件: {relp}（校验和统一写 SHA256SUMS）")
            bad9 = 1
    allowed_top_dirs = {"poc", "evidence", "docs", "report", "reports", "analysis"}
    for e in sorted(os.listdir(root_abs)):
        p = os.path.join(root_abs, e)
        if os.path.isdir(p) and e in allowed_top_dirs:
            continue
        if os.path.isfile(p) and (e.endswith(".md") or e in ("SHA256SUMS", "MANIFEST.json")):
            continue
        if e.endswith(".tar"):
            err(f"✗ 交付目录内不得放 tar（移到交付目录外并用 --tar-dir 指定）: {e}")
        elif e.startswith("."):
            err(f"✗ 隐藏项不得留在交付目录: {e} — 用 clean-delivery.sh 归档")
        else:
            err(f"✗ 非交付物残留: {e} — 只保留 PCAP/POC/文档/清单；用 clean-delivery.sh 归档")
        bad9 = 1
    ev = os.path.join(root_abs, "evidence")
    if os.path.isdir(ev):
        for dirpath, _, filenames in os.walk(ev):
            for fn in sorted(filenames):
                if fn.endswith(".pcap") or fn.endswith(".md") or fn in ("SHA256SUMS", "MAP.tsv"):
                    continue
                err(f"✗ evidence/ 下非交付物: {_rel(root_abs, os.path.join(dirpath, fn))}（只留 .pcap / .md / SHA256SUMS / MAP.tsv）")
                bad9 = 1
    poc_dir = os.path.join(root_abs, "poc")
    if os.path.isdir(poc_dir):
        for dirpath, _, filenames in os.walk(poc_dir):
            for fn in sorted(filenames):
                if fn.endswith(".py") or fn.endswith(".md") or fn == "SHA256SUMS":
                    continue
                err(f"✗ poc/ 下非交付物: {_rel(root_abs, os.path.join(dirpath, fn))}")
                bad9 = 1
    for d in ("docs", "report", "reports", "analysis"):
        full = os.path.join(root_abs, d)
        if not os.path.isdir(full):
            continue
        for dirpath, _, filenames in os.walk(full):
            for fn in sorted(filenames):
                if fn.endswith(".md"):
                    continue
                err(f"✗ {d}/ 下非交付物: {_rel(root_abs, os.path.join(dirpath, fn))}（只留 *.md）")
                bad9 = 1
    if bad9 == 0:
        print("  ok")
    else:
        bad = 1

    print()
    print("== 汇总 ==")
    print("  范围：结构门禁（命名/清单/校验和/证据可解析/nonce 绑定/清洁度）；动态复现由 repro-verify.sh 负责")
    if bad == 0:
        print("DELIVERY_CHECK: PASS")
        return EX_OK
    err("DELIVERY_CHECK: FAIL — 修完重跑，未通过不许宣称完成")
    return EX_FAIL


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------

def _have(cmd):
    return shutil.which(cmd) is not None


def _run_timeout(cmd, timeout_s):
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=timeout_s, check=False)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def preflight_cmd(argv):
    ap = argparse.ArgumentParser(prog="preflight.sh", add_help=True)
    ap.add_argument("--profile", default="repro")
    args = ap.parse_args(argv)
    profile = args.profile
    if profile in ("repro", "full"):
        profile = "repro"
    elif profile not in ("image", "firmware"):
        err("✗ --profile 必须是 repro|image|firmware|full")
        return EX_USAGE

    fails = 0
    warns = 0

    def row(st, name, detail=""):
        nonlocal fails, warns
        if st == "ok":
            print(f"  [ OK ]  {name:<16} {detail}")
        elif st == "warn":
            print(f"  [WARN]  {name:<16} {detail}")
            warns += 1
        elif st == "fail":
            print(f"  [FAIL]  {name:<16} {detail}")
            fails += 1
        elif st == "info":
            print(f"  [INFO]  {name:<16} {detail}")
        else:
            print(f"  [SKIP]  {name:<16} {detail}")

    print(f"== vul 环境预检 (profile={profile}, {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}) ==")
    uname_s = os.uname().sysname if hasattr(os, "uname") else ""
    if uname_s == "Linux":
        row("ok", "os", f"Linux {os.uname().machine}")
    else:
        row("fail", "os", f"仅支持 Linux（当前 {uname_s}）；macOS/Windows 未验证")

    bash_ver = os.environ.get("VUL_BASH_VERSION")
    if not bash_ver:
        try:
            bash_ver = subprocess.run(["bash", "-c", 'printf %s "$BASH_VERSION"'],
                                      capture_output=True, text=True, timeout=3).stdout.strip()
        except Exception:
            bash_ver = ""
    m = re.match(r"^(\d+)\.(\d+)", bash_ver or "")
    if m and (int(m.group(1)) > 4 or (int(m.group(1)) == 4 and int(m.group(2)) >= 4)):
        row("ok", "bash", bash_ver)
    else:
        row("fail", "bash", f"需要 bash >= 4.4（当前 {bash_ver or '未知'}）")

    if sys.version_info >= (3, 8):
        row("ok", "python3", "Python " + sys.version.split()[0])
    else:
        row("fail", "python3", "需要 python3 >= 3.8（当前 Python " + sys.version.split()[0] + "）")

    cfg = None
    try:
        cfg = vul_config.load_config()
    except SystemExit as e:
        row("fail", "config", f"配置文件解析失败：{e}")
    if cfg is not None:
        forb = ",".join(cfg.get("forbidden_literals") or [])
        row("ok", "config",
            f"image_prefix={cfg.get('image_prefix')} forbidden={forb} "
            f"registry_mirror={cfg.get('registry_mirror')} expand={cfg.get('expand', {}).get('enabled')}")

    gnu_missing = []
    if not _have("timeout") or not _run_timeout(["timeout", "2", "true"], 4):
        gnu_missing.append("timeout")
    if not _have("sha256sum") or not _run_timeout(["sha256sum", "/dev/null"], 3):
        gnu_missing.append("sha256sum")
    if not _have("sort"):
        gnu_missing.append("sort")
    else:
        try:
            r = subprocess.run(["sort", "-h"], input="1K\n", capture_output=True,
                               text=True, timeout=3)
            if r.returncode != 0:
                gnu_missing.append("sort")
        except Exception:
            gnu_missing.append("sort")
    if not gnu_missing:
        row("ok", "core-tools", "timeout / sha256sum / sort -h 可用")
    else:
        row("fail", "core-tools", "缺少/不兼容:" + "".join(f" {x}" for x in gnu_missing))

    if _have("docker"):
        if _run_timeout(["timeout", "10", "docker", "info"], 12):
            row("ok", "docker", "daemon 可达")
        else:
            row("fail", "docker", "daemon 不可达（docker info 失败）")
    else:
        row("fail", "docker", "未安装 docker CLI")

    for c in ("curl", "sha256sum", "grep", "awk", "sed"):
        if _have(c):
            row("ok", c, shutil.which(c))
        else:
            row("fail", c, "未安装")

    if profile == "repro":
        if _have("dumpcap"):
            if _run_timeout(["timeout", "5", "dumpcap", "-D"], 7):
                row("ok", "dumpcap", "免提权可用")
            else:
                row("fail", "dumpcap", f"无法列接口（检查用户是否在 wireshark 组: {_groups()}）")
        else:
            row("fail", "dumpcap", "未安装（抓包必需）")
        if _have("capinfos"):
            ver = ""
            try:
                r = subprocess.run(["capinfos", "--version"], capture_output=True, text=True, timeout=3)
                ver = (r.stdout or "").splitlines()[0][:60] if r.stdout else ""
            except Exception:
                pass
            row("ok", "capinfos", ver)
        else:
            row("warn", "capinfos", "未安装（pcap 计数有 python 回退，但建议安装 wireshark-cli）")
        if _have("tshark"):
            ver = ""
            try:
                r = subprocess.run(["tshark", "--version"], capture_output=True, text=True, timeout=3)
                ver = (r.stdout or "").splitlines()[0][:60] if r.stdout else ""
            except Exception:
                pass
            row("ok", "tshark", ver)
        else:
            row("warn", "tshark", "未安装（capture-pcap --summary / gettoken 不可用）")
    else:
        row("skip", "dumpcap", f"profile={profile}：不需要")
        row("skip", "capinfos", f"profile={profile}：不需要")
        row("skip", "tshark", f"profile={profile}：不需要")

    if profile == "firmware":
        fw_tools = [c for c in ("unsquashfs", "7z", "binwalk", "sasquatch",
                                "ubireader_extract_images", "ubireader_extract_files")
                    if _have(c)]
        if fw_tools:
            row("ok", "firmware-tools", "解包工具可用: " + ", ".join(fw_tools))
        else:
            row("warn", "firmware-tools",
                "未发现固件解包工具（可在 builder 容器内安装 unsquashfs/binwalk/ubireader）")
        qemus = [c for c in ("qemu-arm-static", "qemu-aarch64-static",
                             "qemu-mips-static", "qemu-mipsel-static",
                             "qemu-mips64-static", "qemu-mips64el-static",
                             "qemu-arm", "qemu-aarch64")
                 if _have(c)]
        if qemus:
            row("ok", "qemu-user", "可用: " + ", ".join(qemus))
        else:
            row("warn", "qemu-user",
                "未发现 qemu-user 模拟器（rootfs-userspace 需 qemu-*-static，可 COPY 进镜像；不要依赖宿主 binfmt）")

    if _have("sudo") and _run_timeout(["timeout", "5", "sudo", "-n", "true"], 7):
        row("ok", "sudo", "免密可用")
    else:
        row("warn", "sudo", "无免密 sudo（需要 root 的操作交给用户用 ! <命令> 执行）")

    cache = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    try:
        os.makedirs(cache, exist_ok=True)
    except OSError:
        pass
    avail_cache = _df_avail_mb(cache)
    if avail_cache is not None and avail_cache >= 500:
        row("ok", "cache-disk", f"{avail_cache}MB 可用（{cache}）")
    elif avail_cache is not None:
        row("warn", "cache-disk", f"{avail_cache}MB 可用，偏低（{cache}）")
    else:
        row("warn", "cache-disk", f"无法读取（{cache}）")
    avail_tmp = _df_avail_mb("/tmp")
    if avail_tmp is not None and avail_tmp < 100:
        row("warn", "/tmp", f"{avail_tmp}MB 可用 —— 本流程不把抓包放 /tmp")
    else:
        row("ok", "/tmp", f"{avail_tmp if avail_tmp is not None else '?'}MB 可用")

    row("info", "proxy", f"http_proxy={os.environ.get('http_proxy', '<none>')} no_proxy={os.environ.get('no_proxy', '<none>')}")
    if cfg is not None:
        proxy = cfg.get("proxy") or {}
        probe_proxy = proxy.get("probe_proxy", "")
        probe_url = proxy.get("probe_url", "")
        if probe_proxy:
            row("info", "probe", f"config proxy={probe_proxy} url={probe_url}")

    print()
    if fails == 0:
        print(f"PREFLIGHT: PASS (profile={profile} warnings={warns})")
        return EX_OK
    print(f"PREFLIGHT: FAIL (profile={profile} fails={fails} warnings={warns})")
    return EX_FAIL


def _groups():
    try:
        return subprocess.run(["id", "-Gn"], capture_output=True, text=True, timeout=3).stdout.strip()
    except Exception:
        return "?"


def _df_avail_mb(path):
    try:
        r = subprocess.run(["df", "-Pm", path], capture_output=True, text=True, timeout=3)
        lines = r.stdout.splitlines()
        if len(lines) >= 2:
            parts = lines[1].split()
            if len(parts) >= 4 and parts[3].isdigit():
                return int(parts[3])
    except Exception:
        pass
    return None


# ---------------------------------------------------------------------------
# P0-3: atomic, lock-protected merges
# ---------------------------------------------------------------------------

_TLOCK_GUARD = threading.Lock()
_TLOCKS = {}
_FD_TLOCKS = {}


def _lock_for(key):
    """Exclusive lock outside the delivery tree (no hidden files).

    Uses a process-local threading lock plus an advisory flock so both
    in-process batch workers and independent processes serialize safely.
    """
    if fcntl is None:  # pragma: no cover - non-POSIX
        return None
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    ldir = os.path.join(base, "vul-locks")
    os.makedirs(ldir, exist_ok=True)
    import hashlib
    h = hashlib.sha256(os.path.abspath(key).encode("utf-8")).hexdigest()
    lockpath = os.path.join(ldir, h + ".lock")
    with _TLOCK_GUARD:
        tl = _TLOCKS.get(lockpath)
        if tl is None:
            tl = threading.Lock()
            _TLOCKS[lockpath] = tl
    tl.acquire()
    fd = None
    try:
        fd = os.open(lockpath, os.O_CREAT | os.O_RDWR, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
    except Exception:
        if fd is not None:
            os.close(fd)
        tl.release()
        raise
    with _TLOCK_GUARD:
        _FD_TLOCKS[fd] = tl
    return fd


def _unlock(fd):
    if fd is None:
        return
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
        with _TLOCK_GUARD:
            tl = _FD_TLOCKS.pop(fd, None)
        if tl is not None:
            tl.release()


def _atomic_write(path, text, mode=None):
    d = os.path.dirname(os.path.abspath(path)) or "."
    if mode is None:
        try:
            mode = os.stat(path).st_mode & 0o7777
        except OSError:
            mode = 0o644
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        try:
            dfd = os.open(d, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _title_ok(t):
    if not isinstance(t, str):
        return False
    s = t.strip()
    if not s:
        return False
    return not any(mark in s for mark in ("<", "待核实", "占位"))


def _derive_title(report_path):
    if not report_path or not os.path.isfile(report_path):
        return ""
    try:
        with open(report_path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return ""
    fallback = ""
    for ln in lines:
        s = ln.strip()
        if not s:
            continue
        if s.startswith("#"):
            t = s.lstrip("#").strip()
            if t and _title_ok(t):
                return t[:200]
        if not fallback and _title_ok(s):
            fallback = s[:200]
    return fallback


def _primary_image_digest(m):
    """Default verified_on only when unambiguous (single image); multi-image must set it explicitly."""
    imgs = m.get("images")
    if isinstance(imgs, list):
        if len(imgs) == 1 and isinstance(imgs[0], dict) and isinstance(imgs[0].get("digest"), str):
            return imgs[0].get("digest")
        return None
    img = m.get("image")
    if isinstance(img, dict) and isinstance(img.get("digest"), str):
        return img.get("digest")
    return None


def merge_manifest_entry(root, cve, verdict, detail="", poc="", pcap="",
                         pcap_sha="", pcap_packets="", report="", nonce="",
                         title="", discovered_from=""):
    """Create/update one CVE entry in MANIFEST.json under an exclusive lock."""
    if verdict not in ("PASS", "FAIL", "UNVERIFIED"):
        err(f"✗ verdict 必须为 PASS/FAIL/UNVERIFIED: {verdict!r}")
        return EX_USAGE
    root = os.path.abspath(root)
    mp = os.path.join(root, "MANIFEST.json")
    fd = _lock_for(mp)
    try:
        try:
            with open(mp, encoding="utf-8") as f:
                m = json.load(f)
        except Exception as e:
            err(f"✗ MANIFEST.json 解析失败: {e}")
            return EX_FAIL
        if not isinstance(m, dict) or m.get("schema") != 1:
            err("✗ MANIFEST.json 不是 schema=1 的对象")
            return EX_FAIL

        def relp(x):
            if not x:
                return None
            return os.path.relpath(os.path.abspath(x), root).replace(os.sep, "/")

        entry = None
        for c in m.setdefault("cves", []):
            if isinstance(c, dict) and str(c.get("id", "")).upper() == cve.upper():
                entry = c
                break
        if entry is None:
            entry = {"id": cve}
            m["cves"].append(entry)
        entry["verdict"] = verdict
        entry["evidence"] = detail
        if title:
            entry["title"] = title
        elif not _title_ok(entry.get("title")):
            rp = report if (report and os.path.isfile(report)) else os.path.join(
                root, f"REPORT-{cve}.md")
            derived = _derive_title(rp)
            if derived:
                entry["title"] = derived
        if discovered_from:
            entry["discovered_from"] = discovered_from
        vd = _primary_image_digest(m)
        if vd:
            entry["verified_on"] = vd
        if verdict == "PASS":
            entry["verified_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            entry["nonce"] = nonce
        else:
            entry.pop("verified_at", None)
            entry.pop("nonce", None)
        entry["poc"] = relp(poc)
        if report and os.path.isfile(report):
            entry["report"] = relp(report)
        if pcap and os.path.isfile(pcap):
            entry["pcap"] = relp(pcap)
            entry["pcap_sha256"] = pcap_sha
            if str(pcap_packets).isdigit():
                entry["pcap_packets"] = int(pcap_packets)
            else:
                entry.pop("pcap_packets", None)
        else:
            for k in ("pcap", "pcap_sha256", "pcap_packets"):
                entry.pop(k, None)
        try:
            _atomic_write(mp, json.dumps(m, ensure_ascii=False, indent=2) + "\n")
        except OSError as e:
            err(f"✗ 写入 MANIFEST.json 失败: {e}")
            return EX_FAIL
        err(f"manifest updated: {cve} -> {verdict}")
        return EX_OK
    finally:
        _unlock(fd)


def merge_entry_cmd(argv):
    """Atomically create/update one CVE entry in MANIFEST.json."""
    ap = argparse.ArgumentParser(prog="vulctl.py merge-entry")
    ap.add_argument("--project", required=True)
    ap.add_argument("--cve", required=True)
    ap.add_argument("--verdict", required=True)
    ap.add_argument("--detail", default="")
    ap.add_argument("--poc", default="")
    ap.add_argument("--pcap", default="")
    ap.add_argument("--pcap-sha256", dest="pcap_sha", default="")
    ap.add_argument("--pcap-packets", dest="pcap_packets", default="")
    ap.add_argument("--report", default="")
    ap.add_argument("--nonce", default="")
    ap.add_argument("--title", default="")
    ap.add_argument("--discovered-from", dest="discovered_from", default="")
    args = ap.parse_args(argv)
    return merge_manifest_entry(
        args.project, args.cve, args.verdict, detail=args.detail, poc=args.poc,
        pcap=args.pcap, pcap_sha=args.pcap_sha, pcap_packets=args.pcap_packets,
        report=args.report, nonce=args.nonce, title=args.title,
        discovered_from=args.discovered_from,
    )


def _update_evidence_index(d, base, sha, packets, meta_path):
    """Rewrite SHA256SUMS + MAP.tsv for one archived pcap (caller holds lock)."""
    sums_path = os.path.join(d, "SHA256SUMS")
    mapf = os.path.join(d, "MAP.tsv")
    try:
        lines = []
        if os.path.isfile(sums_path):
            with open(sums_path, encoding="utf-8") as f:
                raw_sums = f.read().splitlines()
            for ln in raw_sums:
                parts = ln.split(None, 1)
                if len(parts) == 2 and parts[1].strip() == base:
                    continue
                if ln.strip():
                    lines.append(ln)
        lines.append(f"{sha}  {base}")

        def sort_key(ln):
            parts = ln.split(None, 1)
            return parts[1] if len(parts) == 2 else ln

        lines.sort(key=sort_key)
        _atomic_write(sums_path, "\n".join(lines) + "\n")

        m = {}
        if meta_path and os.path.isfile(meta_path):
            try:
                with open(meta_path, encoding="utf-8") as f:
                    m = json.load(f)
            except Exception:
                m = {}
        header = "file\tsha256\tpackets\tiface\tfilter\tstarted_at\tstopped_at\ttag\tnonce\n"
        rows = []
        if os.path.isfile(mapf):
            with open(mapf, encoding="utf-8") as f:
                raw_map = f.read().splitlines()
            if raw_map and raw_map[0].startswith("file\t"):
                rows = [r for r in raw_map[1:]
                        if r.strip() and r.split("\t", 1)[0] != base]
        row = "\t".join([
            base, sha, str(packets),
            str(m.get("iface", "")), str(m.get("filter", "")),
            str(m.get("started_at", "")), str(m.get("stopped_at", "")),
            str(m.get("tag", "")), str(m.get("nonce", "")),
        ])
        rows.append(row)
        _atomic_write(mapf, header + "\n".join(rows) + "\n")
    except OSError as e:
        err(f"✗ 合并证据失败: {e}")
        return EX_FAIL
    return EX_OK


def merge_evidence_cmd(argv):
    """Atomically update evidence/SHA256SUMS and evidence/MAP.tsv under one lock."""
    ap = argparse.ArgumentParser(prog="vulctl.py merge-evidence")
    ap.add_argument("--file", required=True, help="archived .pcap path")
    ap.add_argument("--sha", required=True)
    ap.add_argument("--packets", required=True)
    ap.add_argument("--meta", default="")
    ap.add_argument("--source", default="", help="optionally atomically copy this pcap first")
    ap.add_argument("--no-overwrite", action="store_true")
    args = ap.parse_args(argv)
    dest = os.path.abspath(args.file)
    d = os.path.dirname(dest)
    base = os.path.basename(dest)
    sums_path = os.path.join(d, "SHA256SUMS")
    meta_path = args.meta or ""
    fd = _lock_for(sums_path)
    try:
        try:
            os.makedirs(d, exist_ok=True)
            if args.no_overwrite and os.path.exists(dest):
                err(f"✗ 目标已存在: {dest}（确认覆盖用 --force）")
                return EX_FAIL
            if args.source:
                src = os.path.abspath(args.source)
                if not os.path.isfile(src):
                    err(f"✗ 源 pcap 不存在: {src}")
                    return EX_FAIL
                mode = (os.stat(dest).st_mode & 0o7777) if os.path.exists(dest) else 0o644
                tfd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
                h = hashlib.sha256()
                try:
                    with open(src, "rb") as sf, os.fdopen(tfd, "wb") as df:
                        while True:
                            chunk = sf.read(1 << 20)
                            if not chunk:
                                break
                            h.update(chunk)
                            df.write(chunk)
                        df.flush()
                        os.fsync(df.fileno())
                    actual = h.hexdigest()
                    if actual.lower() != str(args.sha).lower():
                        os.unlink(tmp)
                        err(f"✗ 源 pcap sha256 与参数不一致（src={actual} arg={args.sha}）")
                        return EX_FAIL
                    os.chmod(tmp, mode)
                    os.replace(tmp, dest)
                except Exception:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
        except OSError as e:
            err(f"✗ 合并证据失败: {e}")
            return EX_FAIL
        return _update_evidence_index(d, base, args.sha, args.packets, meta_path)
    finally:
        _unlock(fd)


def evidence_archive_cmd(argv):
    """Single-pass archive: stream copy + sha256 + packet probe + atomic index."""
    ap = argparse.ArgumentParser(prog="vulctl.py evidence-archive")
    ap.add_argument("--src", required=True)
    ap.add_argument("--dest", required=True)
    ap.add_argument("--meta", default="")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args(argv)
    dest_abs = os.path.abspath(args.dest)
    d = os.path.dirname(dest_abs)
    base = os.path.basename(dest_abs)
    if not base.endswith(".pcap"):
        err(f"✗ 目标文件应以 .pcap 结尾: {args.dest}")
        return EX_USAGE
    if not os.path.isfile(args.src) or os.path.getsize(args.src) == 0:
        err(f"✗ 没有可归档的 pcap: {args.src}")
        return EX_FAIL
    sums_path = os.path.join(d, "SHA256SUMS")
    fd = _lock_for(sums_path)
    try:
        try:
            os.makedirs(d, exist_ok=True)
        except OSError as e:
            err(f"✗ 无法创建目录: {d}: {e}")
            return EX_ENV
        if os.path.exists(dest_abs) and not args.force:
            err(f"✗ 目标已存在: {args.dest}（确认覆盖用 --force）")
            return EX_FAIL
        counter = _PcapCounter()
        h = hashlib.sha256()
        tfd = -1
        tmp = ""
        try:
            mode = os.stat(args.src).st_mode & 0o7777
            tfd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
            with os.fdopen(tfd, "wb") as df:
                tfd = -1
                with open(args.src, "rb") as sf:
                    while True:
                        chunk = sf.read(1 << 20)
                        if not chunk:
                            break
                        h.update(chunk)
                        counter.feed(chunk)
                        df.write(chunk)
                df.flush()
                os.fsync(df.fileno())
            packets = counter.packets if counter.parsed else None
            if packets is None or packets < 1:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                tmp = ""
                err(f"✗ 源 pcap 为 0 帧或不可解析，拒绝归档: {args.src}")
                print("CAPTURE_PCAP: FAIL packets=0")
                return EX_FAIL
            sha = h.hexdigest()
            os.chmod(tmp, mode)
            os.replace(tmp, dest_abs)
            tmp = ""
        except OSError as e:
            if tfd != -1:
                try:
                    os.close(tfd)
                except OSError:
                    pass
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            err(f"✗ 复制失败: {args.dest}: {e}")
            return EX_FAIL
        if _update_evidence_index(d, base, sha, packets, args.meta) != EX_OK:
            return EX_FAIL
        print(f"CAPTURE_PCAP: OK archived={args.dest} packets={packets} sha256={sha}")
        return EX_OK
    finally:
        _unlock(fd)


# ---------------------------------------------------------------------------
# P0-1: isolated batch scheduler
# ---------------------------------------------------------------------------

BATCH_JOB_KEYS = {
    "cve", "poc", "target", "capture_port", "capture_filter", "iface",
    "max_secs", "nonce", "force", "timeout", "report", "pcap", "resources",
    "title", "discovered_from",
}


def _batch_fail(msg, code, as_json=False):
    if as_json:
        print(json.dumps({
            "ok": False, "error": msg, "jobs": [],
            "counts": {"PASS": 0, "FAIL": 0, "UNVERIFIED": 0, "error": 1},
            "sentinel": f"BATCH: FAIL {msg}",
        }, ensure_ascii=False, indent=2))
    else:
        err(f"✗ {msg}")
    return code


def _target_resource_key(target):
    t = target.strip()
    try:
        from urllib.parse import urlsplit
        u = urlsplit(t)
        if u.scheme and u.netloc:
            return f"target:{u.scheme.lower()}://{u.netloc.lower()}"
    except Exception:
        pass
    return f"target:{t.rstrip('/')}"


def _resolve_in_project(root, p, field, must_exist=None):
    if not isinstance(p, str) or not p.strip():
        raise ValueError(f"{field} 必须是非空路径字符串")
    abs_p = os.path.abspath(p if os.path.isabs(p) else os.path.join(root, p))
    root_real = os.path.realpath(root)
    real = os.path.realpath(abs_p)
    try:
        if os.path.commonpath([root_real, real]) != root_real:
            raise ValueError(f"{field} 必须在项目目录内: {p}")
    except ValueError:
        raise ValueError(f"{field} 必须在项目目录内: {p}")
    if must_exist is True and not os.path.isfile(abs_p):
        raise ValueError(f"{field} 不存在: {p}")
    return abs_p


def _batch_load_jobs(spec_path, root):
    try:
        if spec_path == "-":
            data = json.load(sys.stdin)
        else:
            with open(spec_path, encoding="utf-8") as f:
                data = json.load(f)
    except Exception as e:
        raise ValueError(f"batch spec 无法解析: {e}")
    if isinstance(data, dict):
        extra = sorted(set(data) - {"jobs"})
        if extra:
            raise ValueError(f"batch spec 未知顶层字段: {', '.join(extra)}")
        raw_jobs = data.get("jobs")
    elif isinstance(data, list):
        raw_jobs = data
    else:
        raise ValueError("batch spec 必须是 JSON 数组或 {\"jobs\": [...]}")
    if not isinstance(raw_jobs, list) or not raw_jobs:
        raise ValueError("batch spec 的 jobs 必须是非空数组")
    jobs = []
    seen = set()
    for idx, raw in enumerate(raw_jobs):
        if not isinstance(raw, dict):
            raise ValueError(f"jobs[{idx}] 必须是对象")
        extra = sorted(set(raw) - BATCH_JOB_KEYS)
        if extra:
            raise ValueError(f"jobs[{idx}] 未知字段: {', '.join(extra)}")
        cve = raw.get("cve")
        if not isinstance(cve, str) or not ID_RE_ANCHORED.match(cve):
            raise ValueError(f"jobs[{idx}].cve 非法: {cve!r}")
        key = cve.upper()
        if key in seen:
            raise ValueError(f"jobs[{idx}] 重复 CVE: {cve}")
        seen.add(key)
        poc = _resolve_in_project(root, raw.get("poc"), f"jobs[{idx}].poc", must_exist=True)
        target = raw.get("target", "")
        if not isinstance(target, str):
            raise ValueError(f"jobs[{idx}].target 必须是字符串")
        cp = raw.get("capture_port")
        cf = raw.get("capture_filter", "")
        if cp is not None:
            if isinstance(cp, bool):
                raise ValueError(f"jobs[{idx}].capture_port 非法")
            if isinstance(cp, str) and cp.isdigit():
                cp = int(cp)
            if not isinstance(cp, int) or cp < 1 or cp > 65535:
                raise ValueError(f"jobs[{idx}].capture_port 必须是 1..65535")
        if not isinstance(cf, str):
            raise ValueError(f"jobs[{idx}].capture_filter 必须是字符串")
        if cp is not None and cf.strip():
            raise ValueError(f"jobs[{idx}] capture_port 与 capture_filter 只能给一个")
        pcap_raw = raw.get("pcap")
        pcap_abs = ""
        if pcap_raw is not None:
            pcap_abs = _resolve_in_project(root, pcap_raw, f"jobs[{idx}].pcap", must_exist=True)
            if cp is not None or cf.strip():
                raise ValueError(f"jobs[{idx}] pcap 与抓包参数不能同时给")
        iface = raw.get("iface", "any")
        if not isinstance(iface, str) or not iface.strip():
            raise ValueError(f"jobs[{idx}].iface 必须是非空字符串")
        max_secs = raw.get("max_secs")
        if max_secs is not None:
            if isinstance(max_secs, bool) or not isinstance(max_secs, int) or max_secs < 1 or max_secs > 86400:
                raise ValueError(f"jobs[{idx}].max_secs 必须是 1..86400 的整数")
        timeout = raw.get("timeout", 60)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1 or timeout > 86400:
            raise ValueError(f"jobs[{idx}].timeout 必须是 1..86400 的整数")
        nonce = raw.get("nonce")
        if nonce is not None:
            if not isinstance(nonce, str) or not re.match(r"^[A-Za-z0-9._-]+$", nonce):
                raise ValueError(f"jobs[{idx}].nonce 只允许 [A-Za-z0-9._-]")
        force = raw.get("force", False)
        if not isinstance(force, bool):
            raise ValueError(f"jobs[{idx}].force 必须是布尔值")
        report_raw = raw.get("report")
        if report_raw is not None:
            report_abs = _resolve_in_project(root, report_raw, f"jobs[{idx}].report")
        else:
            report_abs = os.path.join(root, f"REPORT-{cve}.md")
        title = raw.get("title")
        if title is not None and (not isinstance(title, str) or not title.strip()):
            raise ValueError(f"jobs[{idx}].title 必须是非空字符串")
        discovered_from = raw.get("discovered_from")
        if discovered_from is not None and (
                not isinstance(discovered_from, str) or not discovered_from.strip()):
            raise ValueError(f"jobs[{idx}].discovered_from 必须是非空字符串")
        capture = cp is not None or bool(cf.strip())
        dest_pcap = os.path.join(root, "evidence", f"{cve}.pcap")
        resources = set()
        if cp is not None:
            resources.add(f"capture-port:{cp}")
        if cf.strip():
            resources.add(f"capture-filter:{cf.strip()}")
        if target:
            resources.add(_target_resource_key(target))
        raw_res = raw.get("resources", [])
        if not isinstance(raw_res, list):
            raise ValueError(f"jobs[{idx}].resources 必须是字符串数组")
        for r in raw_res:
            if not isinstance(r, str) or not r.strip():
                raise ValueError(f"jobs[{idx}].resources 项必须是非空字符串")
            resources.add(f"resource:{r}")
        jobs.append({
            "index": idx, "cve": cve, "poc": poc, "target": target,
            "capture_port": cp, "capture_filter": cf if cf.strip() else "",
            "capture": capture, "pcap": pcap_abs, "dest_pcap": dest_pcap,
            "iface": iface, "max_secs": max_secs, "nonce": nonce,
            "force": force, "timeout": timeout, "report": report_abs,
            "title": title or "", "discovered_from": discovered_from or "",
            "resources": resources,
        })
    return jobs


def _batch_error_result(idx, cve, msg, verdict=None):
    return {
        "index": idx, "cve": cve, "verdict": verdict, "detail": msg,
        "exit_code": None, "elapsed_sec": 0, "pcap": None,
        "pcap_sha256": None, "pcap_packets": None, "nonce": None,
        "error": msg, "merged": False,
    }


def _read_map_row(map_path, base):
    if not os.path.isfile(map_path):
        return {}
    try:
        raw = open(map_path, encoding="utf-8").read().splitlines()
    except OSError:
        return {}
    if not raw:
        return {}
    header = raw[0].split("\t")
    for row in raw[1:]:
        cols = row.split("\t")
        if cols and cols[0] == base:
            return {header[i]: cols[i] for i in range(min(len(header), len(cols)))}
    return {}


def _batch_run_job(job, root):
    idx, cve = job["index"], job["cve"]
    if job["capture"] and os.path.exists(job["dest_pcap"]) and not job["force"]:
        return _batch_error_result(
            idx, cve,
            f"目标已存在: {job['dest_pcap']}（确认覆盖用 force=true）")
    cache = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    base = os.path.join(cache, "vul-batch")
    os.makedirs(base, exist_ok=True)
    safe_cve = re.sub(r"[^A-Za-z0-9._-]", "_", cve)
    ws = tempfile.mkdtemp(prefix=f"job-{idx}-{safe_cve}-", dir=base)
    try:
        os.makedirs(os.path.join(ws, "evidence"), exist_ok=True)
        cmd = [
            "bash", os.path.join(HERE, "repro-verify.sh"), job["poc"],
            "--project", ws, "--cve", cve, "--json",
            "--timeout", str(job["timeout"]), "--report", job["report"],
        ]
        if job["target"]:
            cmd += ["--target", job["target"]]
        if job["capture"]:
            if job["capture_port"] is not None:
                cmd += ["--capture-port", str(job["capture_port"])]
            else:
                cmd += ["--capture-filter", job["capture_filter"]]
            cmd += ["--iface", job["iface"]]
            if job["max_secs"] is not None:
                cmd += ["--max-secs", str(job["max_secs"])]
        elif job["pcap"]:
            cmd += ["--pcap", job["pcap"]]
        if job["nonce"]:
            cmd += ["--nonce", job["nonce"]]
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if env.get("VUL_CONFIG") and not os.path.isabs(env["VUL_CONFIG"]):
            env["VUL_CONFIG"] = os.path.abspath(env["VUL_CONFIG"])
        try:
            proc = subprocess.run(
                cmd, cwd=ws, env=env, capture_output=True, text=True,
                timeout=job["timeout"] + 90, check=False)
        except subprocess.TimeoutExpired:
            return _batch_error_result(idx, cve, "repro-verify 子进程超时")
        try:
            data = json.loads(proc.stdout)
        except Exception:
            tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip().splitlines()[-3:]
            return _batch_error_result(
                idx, cve,
                f"repro-verify 未返回合法 JSON（exit {proc.returncode}）: {' | '.join(tail)}")
        if not isinstance(data, dict) or data.get("verdict") not in ("PASS", "FAIL", "UNVERIFIED"):
            return _batch_error_result(idx, cve, "repro-verify JSON 缺少合法 verdict")
        verdict = data["verdict"]
        expected_rc = {"PASS": 0, "FAIL": 1, "UNVERIFIED": 4}[verdict]
        if proc.returncode != expected_rc:
            return _batch_error_result(
                idx, cve,
                f"repro-verify 退出码 {proc.returncode} 与 verdict={verdict} 不一致",
                verdict=verdict)
        detail = str(data.get("detail") or "")
        pcap_sha = str(data.get("pcap_sha256") or "")
        pcap_packets = data.get("pcap_packets")
        nonce = str(data.get("nonce") or "")
        raw_pcap = data.get("pcap") or ""
        manifest_pcap = ""
        if job["capture"]:
            if raw_pcap:
                src = raw_pcap if os.path.isabs(raw_pcap) else os.path.join(ws, raw_pcap)
                src = os.path.abspath(src)
                ws_real = os.path.realpath(ws)
                if os.path.commonpath([ws_real, os.path.realpath(src)]) != ws_real:
                    return _batch_error_result(
                        idx, cve, f"返回的 pcap 不在隔离工作区: {raw_pcap}", verdict=verdict)
                if not os.path.isfile(src):
                    return _batch_error_result(
                        idx, cve, f"返回的 pcap 不存在: {raw_pcap}", verdict=verdict)
                row = _read_map_row(os.path.join(ws, "evidence", "MAP.tsv"), os.path.basename(src))
                if not row:
                    row = {
                        "iface": job["iface"],
                        "filter": (f"tcp port {job['capture_port']}"
                                   if job["capture_port"] is not None else job["capture_filter"]),
                        "nonce": nonce,
                    }
                meta_path = os.path.join(ws, "merge-meta.json")
                with open(meta_path, "w", encoding="utf-8") as f:
                    json.dump(row, f, ensure_ascii=False)
                merge_args = [
                    "--file", job["dest_pcap"], "--sha", pcap_sha,
                    "--packets", str(pcap_packets if pcap_packets is not None else 0),
                    "--meta", meta_path, "--source", src,
                ]
                if not job["force"]:
                    merge_args.append("--no-overwrite")
                rc = merge_evidence_cmd(merge_args)
                if rc != 0:
                    return _batch_error_result(
                        idx, cve, f"合并证据失败: {job['dest_pcap']}", verdict=verdict)
                manifest_pcap = job["dest_pcap"]
        else:
            if raw_pcap:
                p = raw_pcap if os.path.isabs(raw_pcap) else os.path.join(root, raw_pcap)
                p = os.path.abspath(p)
                if not os.path.isfile(p):
                    return _batch_error_result(
                        idx, cve, f"返回的 pcap 不存在: {raw_pcap}", verdict=verdict)
                manifest_pcap = p
        rc = merge_manifest_entry(
            root, cve, verdict, detail=detail, poc=job["poc"],
            pcap=manifest_pcap, pcap_sha=pcap_sha,
            pcap_packets="" if pcap_packets is None else str(pcap_packets),
            report=job["report"], nonce=nonce,
            title=job["title"], discovered_from=job["discovered_from"],
        )
        if rc != 0:
            return _batch_error_result(
                idx, cve, f"合并 MANIFEST 失败: {cve}", verdict=verdict)
        rel_pcap = None
        if manifest_pcap:
            rel_pcap = os.path.relpath(manifest_pcap, root).replace(os.sep, "/")
        return {
            "index": idx, "cve": cve, "verdict": verdict, "detail": detail,
            "exit_code": data.get("exit_code"), "elapsed_sec": data.get("elapsed_sec"),
            "pcap": rel_pcap,
            "pcap_sha256": pcap_sha or None,
            "pcap_packets": pcap_packets if isinstance(pcap_packets, int) else None,
            "nonce": nonce or None, "error": None, "merged": True,
        }
    except Exception as e:
        return _batch_error_result(idx, cve, f"batch job 异常: {e}")
    finally:
        shutil.rmtree(ws, ignore_errors=True)


def batch_cmd(argv):
    ap = argparse.ArgumentParser(prog="vulctl.py batch")
    ap.add_argument("--project", required=True)
    ap.add_argument("--spec", required=True, help="JSON spec file, or - for stdin")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.workers < 1 or args.workers > 16:
        return _batch_fail("--workers 必须在 1..16", EX_USAGE, args.json)
    root = os.path.abspath(args.project)
    if not os.path.isdir(root):
        return _batch_fail(f"项目目录不存在: {args.project}", EX_USAGE, args.json)
    mp = os.path.join(root, "MANIFEST.json")
    try:
        with open(mp, encoding="utf-8") as f:
            m = json.load(f)
    except Exception as e:
        return _batch_fail(f"MANIFEST.json 无法读取: {e}", EX_USAGE, args.json)
    if not isinstance(m, dict) or m.get("schema") != 1:
        return _batch_fail("MANIFEST.json 不是 schema=1 的对象", EX_USAGE, args.json)
    try:
        jobs = _batch_load_jobs(args.spec, root)
    except ValueError as e:
        return _batch_fail(str(e), EX_USAGE, args.json)

    import queue
    results = [None] * len(jobs)
    pending = list(range(len(jobs)))
    running = {}
    used = set()
    done_q = queue.Queue()
    workers = args.workers

    def worker(idx):
        try:
            res = _batch_run_job(jobs[idx], root)
        except Exception as e:
            res = _batch_error_result(idx, jobs[idx]["cve"], f"batch job 异常: {e}")
        done_q.put((idx, res))

    while pending or running:
        i = 0
        while i < len(pending) and len(running) < workers:
            idx = pending[i]
            keys = jobs[idx]["resources"]
            if keys & used:
                i += 1
                continue
            pending.pop(i)
            used |= keys
            running[idx] = keys
            threading.Thread(target=worker, args=(idx,), daemon=True).start()
        if not running:
            for idx in pending:
                results[idx] = _batch_error_result(idx, jobs[idx]["cve"], "调度器无可用资源")
            break
        idx, res = done_q.get()
        running.pop(idx, None)
        used.difference_update(jobs[idx]["resources"])
        results[idx] = res

    counts = {"PASS": 0, "FAIL": 0, "UNVERIFIED": 0, "error": 0}
    for r in results:
        if r.get("verdict") in counts:
            counts[r["verdict"]] += 1
        if r.get("error"):
            counts["error"] += 1

    # Auto bookkeeping after atomic merges: candidate result rows and README
    # STATUS block (best effort; deterministic gate below is authoritative).
    auto_err = ""
    try:
        update_candidate_results(root)
        if not update_readme_status(root):
            auto_err = "自动更新 README STATUS 失败"
    except Exception as e:
        auto_err = f"自动更新状态失败: {e}"

    # Unified structural gate after all atomic merges (captured so --json
    # stays a single JSON document on stdout).
    gate_buf = io.StringIO()
    old_cwd = os.getcwd()
    try:
        with contextlib.redirect_stdout(gate_buf), \
                contextlib.redirect_stderr(gate_buf):
            gate_rc = gate_cmd([root])
    finally:
        try:
            os.chdir(old_cwd)
        except OSError:
            pass
    gate_out = gate_buf.getvalue()
    if auto_err:
        gate_out = f"⚠ {auto_err}\n" + gate_out
    gate_ok = gate_rc == EX_OK
    gate_sentinel = next(
        (ln.strip() for ln in reversed(gate_out.splitlines())
         if ln.strip().startswith("DELIVERY_CHECK:")),
        "DELIVERY_CHECK: FAIL" if not gate_ok else "DELIVERY_CHECK: PASS",
    )
    overall_ok = counts["error"] == 0 and gate_ok
    sentinel = (
        f"BATCH: {'OK' if overall_ok else 'FAIL'} "
        f"total={len(results)} pass={counts['PASS']} fail={counts['FAIL']} "
        f"unverified={counts['UNVERIFIED']} errors={counts['error']} "
        f"gate={'PASS' if gate_ok else 'FAIL'}"
    )
    if args.json:
        print(json.dumps({
            "ok": overall_ok,
            "project": root, "workers": workers,
            "jobs": results, "counts": counts,
            "gate": {
                "ok": gate_ok, "exit_code": gate_rc,
                "sentinel": gate_sentinel, "output": gate_out,
            },
            "sentinel": sentinel,
        }, ensure_ascii=False, indent=2))
    else:
        print("== vul 批量复现调度 ==")
        print(f"project={root} workers={workers} jobs={len(results)}")
        for r in results:
            st = "ERROR" if r.get("error") else r.get("verdict")
            extra = ""
            if r.get("pcap"):
                extra = f" pcap={r['pcap']}"
            print(f"  [{st}] {r['cve']}: {r.get('detail', '')}{extra}")
            if r.get("error") and r.get("verdict"):
                print(f"    error: {r['error']}")
        if gate_ok:
            print(f"gate: PASS ({gate_sentinel})")
        else:
            print("--- delivery-check (post-merge) ---")
            sys.stdout.write(gate_out)
            if gate_out and not gate_out.endswith("\n"):
                sys.stdout.write("\n")
        print(sentinel)
    return EX_OK if overall_ok else EX_FAIL


# ---------------------------------------------------------------------------
# status / candidate results / README status automation
# ---------------------------------------------------------------------------

def _status_render(m):
    cves = m.get("cves", []) if isinstance(m, dict) else []
    if not isinstance(cves, list):
        cves = []

    def esc(x):
        return str(x).replace("|", "\\|").replace("\n", " ")

    counts = {"PASS": 0, "FAIL": 0, "UNVERIFIED": 0}
    lines = [
        "| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |",
        "|---|---|---|---|---|---|---|",
    ]
    for c in cves:
        if not isinstance(c, dict):
            continue
        v = c.get("verdict", "?")
        counts[v] = counts.get(v, 0) + 1
        lines.append("| {} | {} | {} | {} | {} | {} | {} |".format(
            esc(c.get("id", "")), esc(v), esc(c.get("pcap_packets", "-")),
            esc(c.get("pcap", "-")), esc(c.get("poc", "-")),
            esc(c.get("report", "-")), esc(c.get("evidence", "")),
        ))
    table = "\n".join(lines)
    summary = "总计 {} 条：PASS={} FAIL={} UNVERIFIED={}".format(
        len(cves), counts.get("PASS", 0), counts.get("FAIL", 0),
        counts.get("UNVERIFIED", 0))
    return table, summary


def _status_write_readme(root, m):
    table, summary = _status_render(m)
    rp = os.path.join(root, "README.md")
    block = ("<!-- STATUS:BEGIN -->\n" + table + "\n\n" + summary
             + "\n<!-- STATUS:END -->")
    begin = "<!-- STATUS:BEGIN -->"
    end = "<!-- STATUS:END -->"
    if os.path.isfile(rp):
        with open(rp, encoding="utf-8") as f:
            text = f.read()
        a = text.find(begin)
        b = text.find(end, a + len(begin)) if a != -1 else -1
        if a != -1 and b != -1:
            text = text[:a] + block + text[b + len(end):]
        else:
            if a != -1 or end in text:
                lines = [ln for ln in text.splitlines()
                         if ln.strip() not in (begin, end)]
                text = "\n".join(lines)
            text = text.rstrip() + "\n\n## 复现状态（自动生成）\n\n" + block + "\n"
    else:
        title = "{} {}".format(
            m.get("software", "") or "交付", m.get("version", "")
        ).strip()
        text = f"# {title} 漏洞复现交付\n\n## 复现状态（自动生成）\n\n{block}\n"
    _atomic_write(rp, text)
    return rp


def _md_esc_cell(x):
    return str(x if x is not None else "").replace("|", "\\|").replace("\n", " ")


def _candidate_doc_for(root, entry, docs_dir):
    seed = entry.get("discovered_from")
    if isinstance(seed, str) and seed.strip():
        p = os.path.join(docs_dir, f"{seed.strip()}-nvd-candidates.md")
        if os.path.isfile(p):
            return p
    cid = str(entry.get("id") or "").upper()
    if not cid or not os.path.isdir(docs_dir):
        return ""
    for fn in sorted(os.listdir(docs_dir)):
        if not fn.endswith("-nvd-candidates.md"):
            continue
        p = os.path.join(docs_dir, fn)
        if not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                if cid in f.read().upper():
                    return p
        except OSError:
            continue
    return ""


def _append_candidate_result(path, entry):
    cid = str(entry.get("id") or "")
    if not cid:
        return False
    fd = _lock_for(path)
    try:
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except OSError:
            return False
        idx = text.find("## 复现结果")
        if idx == -1:
            return False
        head, sec = text[:idx], text[idx:]
        header = "| CVE | 结论 | 证据 | 报告 |"
        row = "| {} | {} | {} | {} |".format(
            _md_esc_cell(cid),
            _md_esc_cell(entry.get("verdict", "")),
            _md_esc_cell(entry.get("evidence", "")),
            _md_esc_cell(entry.get("report", "") or "-"),
        )
        lines = sec.splitlines()
        hidx = next((i for i, ln in enumerate(lines)
                     if ln.strip() == header), -1)
        if hidx == -1:
            new_sec = sec.rstrip() + "\n\n" + header + "\n|---|---|---|---|\n" + row
            new_text = head + new_sec + "\n"
        else:
            end = hidx + 1
            while end < len(lines) and lines[end].strip().startswith("|"):
                end += 1
            replaced = False
            for j in range(hidx + 2, end):
                if lines[j].startswith(f"| {cid} |"):
                    lines[j] = row
                    replaced = True
                    break
            if not replaced:
                lines.insert(end, row)
            new_text = head + "\n".join(lines) + "\n"
        if new_text == text:
            return False
        _atomic_write(path, new_text)
        return True
    finally:
        _unlock(fd)


def update_candidate_results(root):
    mp = os.path.join(root, "MANIFEST.json")
    try:
        with open(mp, encoding="utf-8") as f:
            m = json.load(f)
    except Exception:
        return 0
    if not isinstance(m, dict) or not isinstance(m.get("cves"), list):
        return 0
    docs_dir = os.path.join(root, "docs")
    changed = 0
    for c in m["cves"]:
        if not isinstance(c, dict):
            continue
        p = _candidate_doc_for(root, c, docs_dir)
        if p:
            try:
                if _append_candidate_result(p, c):
                    changed += 1
            except OSError:
                continue
    return changed


def update_readme_status(root):
    mp = os.path.join(root, "MANIFEST.json")
    try:
        with open(mp, encoding="utf-8") as f:
            m = json.load(f)
        if not isinstance(m, dict):
            return None
        return _status_write_readme(root, m)
    except Exception:
        return None


def _status_init(root, force):
    mp = os.path.join(root, "MANIFEST.json")
    if os.path.exists(mp) and not force:
        err("✗ MANIFEST.json 已存在（覆盖请加 --force）")
        return EX_FAIL
    ids = {}

    def add(idv, rel):
        ids.setdefault(idv.upper(), {"id": idv, "rels": []})["rels"].append(rel)

    def scan_dir(sub):
        d = os.path.join(root, sub)
        if not os.path.isdir(d):
            return
        for dirpath, dirnames, filenames in os.walk(d):
            dirnames[:] = sorted(x for x in dirnames
                                 if x not in (".git", "__pycache__"))
            for fn in sorted(filenames):
                rel = os.path.relpath(os.path.join(dirpath, fn), root).replace(
                    os.sep, "/")
                for mm in ID_RE.finditer(fn):
                    add(mm.group(0), rel)

    for sub in ("poc", "evidence"):
        scan_dir(sub)
    for fn in sorted(os.listdir(root)):
        if fn.endswith(".md"):
            for mm in ID_RE.finditer(fn):
                add(mm.group(0), fn)
    for sub in ("docs", "report", "reports", "analysis"):
        scan_dir(sub)
    cves = []
    for key in sorted(ids):
        rec = ids[key]
        cid = rec["id"]
        entry = {
            "id": cid,
            "title": "待核实（骨架自动生成，请改写为漏洞标题）",
            "verdict": "UNVERIFIED",
            "evidence": "待核实（骨架自动生成，请改写为实际证据）",
        }
        for rel in sorted(rec["rels"]):
            low = rel.lower()
            if low.startswith("poc/") and low.endswith(".py") and "poc" not in entry:
                entry["poc"] = rel
            elif low.endswith(".pcap") and "pcap" not in entry:
                entry["pcap"] = rel
                p = os.path.join(root, rel)
                if os.path.isfile(p):
                    res = pcap_probe(p)
                    if res:
                        entry["pcap_sha256"] = res["sha256"]
                        n = res["packets"]
                        if n:
                            entry["pcap_packets"] = n
            elif rel.endswith(".md") and "report" not in entry:
                entry["report"] = rel
        cves.append(entry)
    m = {
        "schema": 1,
        "software": "",
        "version": "",
        "image": {"tag": "", "digest": ""},
        "cves": cves,
    }
    try:
        _atomic_write(mp, json.dumps(m, ensure_ascii=False, indent=2) + "\n")
    except OSError as e:
        err(f"✗ 写 MANIFEST.json 失败: {e}")
        return EX_FAIL
    print(f"已生成骨架 {mp}（{len(cves)} 条，全部 UNVERIFIED）。")
    print("请补齐 software/version/image.tag/image.digest，并逐条核实改写 title/verdict/evidence"
          "（PASS 还必须登记 pcap_sha256、pcap_packets 与 nonce）。")
    return EX_OK


def status_cmd(argv):
    usage = lambda stream: stream.write(
        _script_usage(os.path.join(HERE, "status.sh")))
    if argv and argv[0] in ("--help", "-h"):
        usage(sys.stdout)
        return EX_OK
    root = "."
    write = init = force = 0
    for a in argv:
        if a == "--write-readme":
            write = 1
        elif a == "--init":
            init = 1
        elif a == "--force":
            force = 1
        elif a in ("--help", "-h"):
            usage(sys.stdout)
            return EX_OK
        elif a.startswith("-"):
            err(f"未知参数: {a}")
            return EX_USAGE
        else:
            root = a
    if not os.path.isdir(root):
        err(f"✗ 目录不存在: {root}")
        return EX_USAGE
    root_abs = os.path.abspath(root)
    if init:
        return _status_init(root_abs, force == 1)
    mp = os.path.join(root_abs, "MANIFEST.json")
    if not os.path.isfile(mp):
        err(f"✗ 找不到 {mp}（用 status.sh --init 生成骨架）")
        return EX_FAIL
    try:
        with open(mp, encoding="utf-8") as f:
            m = json.load(f)
    except Exception as e:
        err(f"✗ MANIFEST.json 解析失败: {e}")
        return EX_FAIL
    table, summary = _status_render(m)
    print(table)
    print()
    print(summary)
    if write:
        try:
            rp = _status_write_readme(root_abs, m)
        except OSError as e:
            err(f"✗ 写 README.md 失败: {e}")
            return EX_FAIL
        print(f"已更新 {rp} 的 STATUS 区块")
    return EX_OK


def _clean_allowed(e):
    if e in ("poc", "evidence", "docs", "report", "reports", "analysis"):
        return True
    return e.endswith(".md") or e in ("SHA256SUMS", "MANIFEST.json")


def clean_delivery_cmd(argv):
    usage = lambda stream: stream.write(
        _script_usage(os.path.join(HERE, "clean-delivery.sh")))
    if argv and argv[0] in ("--help", "-h"):
        usage(sys.stdout)
        return EX_OK
    root = ""
    archive = ""
    tar_dir = ""
    dry = force = 0
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--archive":
            archive = argv[i + 1] if i + 1 < len(argv) else ""
            i += 2
        elif a == "--tar-dir":
            tar_dir = argv[i + 1] if i + 1 < len(argv) else ""
            i += 2
        elif a == "--dry-run":
            dry = 1; i += 1
        elif a == "--force":
            force = 1; i += 1
        elif a in ("--help", "-h"):
            usage(sys.stdout)
            return EX_OK
        elif a.startswith("-"):
            err(f"未知参数: {a}")
            return EX_USAGE
        else:
            if not root:
                root = a; i += 1
            else:
                err(f"多余参数: {a}")
                return EX_USAGE
    if not root:
        usage(sys.stderr)
        return EX_USAGE
    if not os.path.isdir(root):
        err(f"✗ 目录不存在: {root}")
        return EX_USAGE
    root_abs = os.path.abspath(root)
    root_base = os.path.basename(root_abs)
    if root_abs == "/" or root_abs == os.environ.get("HOME", ""):
        err(f"✗ 拒绝在 {root_abs} 上执行清理")
        return EX_USAGE
    if not archive:
        archive = os.path.join(os.path.dirname(root_abs), root_base + "_build")
    archive_abs = os.path.realpath(archive)
    if archive_abs == root_abs or archive_abs.startswith(root_abs + os.sep):
        err(f"✗ 归档目录不能放在项目目录内（否则又变成交付残留）: {archive}")
        return EX_USAGE

    moved = 0
    conflicts = 0
    try:
        entries = sorted(os.listdir(root_abs))
    except OSError:
        entries = []
    for e in entries:
        if _clean_allowed(e):
            continue
        if dry:
            print(f"  [dry-run] 将移动: {e} -> {archive}/{e}")
            moved += 1
            continue
        src = os.path.join(root_abs, e)
        dst = os.path.join(archive, e)
        if os.path.exists(dst):
            if force:
                ts = int(time.time())
                old = f"{dst}.old.{ts}"
                try:
                    shutil.move(dst, old)
                except OSError:
                    err(f"✗ 备份旧归档失败: {archive}/{e}")
                    return EX_FAIL
            else:
                err(f"✗ 归档目标已存在: {archive}/{e}（--force 先备份旧归档再覆盖）")
                conflicts += 1
                continue
        try:
            os.makedirs(archive, exist_ok=True)
        except OSError:
            err(f"✗ 无法创建归档目录: {archive}")
            return EX_ENV
        try:
            shutil.move(src, dst)
        except OSError:
            err(f"✗ 移动失败: {e}")
            return EX_FAIL
        print(f"  已归档: {e} -> {archive}/{e}")
        moved += 1

    if conflicts:
        err(f"✗ 有 {conflicts} 项因归档冲突未移动；处理后重跑")
        print("CLEAN_DELIVERY: FAIL")
        return EX_FAIL
    if dry:
        print(f"[clean] dry-run：将移动 {moved} 项到 {archive}（未执行）")
        print("CLEAN_DELIVERY: PASS (dry-run)")
        return EX_OK
    if moved == 0:
        print("[clean] 没有需要移动的非交付物")
    print("[clean] 运行 delivery-check.sh ...")
    old_cwd = os.getcwd()
    gate_args = [root_abs]
    if tar_dir:
        gate_args += ["--tar-dir", os.path.abspath(tar_dir)]
    try:
        rc = gate_cmd(gate_args)
    finally:
        try:
            os.chdir(old_cwd)
        except OSError:
            pass
    print("CLEAN_DELIVERY: PASS" if rc == EX_OK else "CLEAN_DELIVERY: FAIL")
    return rc


# ---------------------------------------------------------------------------
# repro-verify: strict PoC verdict + PCAP evidence binding (single process)
# ---------------------------------------------------------------------------

def _script_usage(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return ""
    out = []
    for ln in lines[1:]:
        if not ln.startswith("#"):
            break
        body = ln[1:].rstrip("\n")
        if body.startswith(" "):
            body = body[1:]
        out.append(body)
    return "\n".join(out) + ("\n" if out else "")


def _resolve_opt(v, project_abs):
    if not v:
        return ""
    if os.path.isfile(v):
        d = os.path.dirname(v) or "."
        return os.path.join(os.path.abspath(d), os.path.basename(v))
    pd = os.path.join(project_abs, v)
    if os.path.isfile(pd):
        return pd
    if os.path.isabs(v):
        return v
    return os.path.join(project_abs, v)


def _sums_verify(sums_path, base_dir, known_hashes=None):
    """Mimic `(cd base_dir && sha256sum -c SHA256SUMS)`; reuse known hashes."""
    known_hashes = known_hashes or {}
    sums = parse_sums(sums_path)
    if not sums:
        return False, sums
    for name, h in sums.items():
        p = os.path.join(base_dir, name)
        if not os.path.isfile(p):
            return False, sums
        actual = known_hashes.get(os.path.abspath(p))
        if actual is None:
            try:
                actual = sha256_file(p)
            except OSError:
                return False, sums
        if actual != h:
            return False, sums
    return True, sums


def _run_quiet(cmd, log_path=None, append=False):
    try:
        with open(log_path, ("ab" if append else "wb")) as lf:
            r = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT)
        return r.returncode
    except FileNotFoundError:
        try:
            with open(log_path, ("ab" if append else "wb")) as lf:
                lf.write(f"{cmd[0]}: command not found\n".encode())
        except OSError:
            pass
        return 127


def capture_stop_cmd(argv):
    """Single-pass stop metadata: probe pcap once, update meta.json, print stats."""
    ap = argparse.ArgumentParser(prog="vulctl.py capture-stop")
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--meta", default="")
    args = ap.parse_args(argv)
    res = pcap_probe(args.pcap)
    n = res["packets"] if res else None
    if n is None or n < 1:
        return EX_FAIL
    try:
        size = os.path.getsize(args.pcap)
    except OSError:
        return EX_FAIL
    sha = res["sha256"]
    if args.meta:
        m = {}
        if os.path.isfile(args.meta):
            try:
                with open(args.meta, encoding="utf-8") as f:
                    m = json.load(f)
                if not isinstance(m, dict):
                    m = {}
            except Exception:
                m = {}
        m.update({
            "stopped_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "packets": int(n), "bytes": int(size), "sha256": sha, "status": "ok",
        })
        try:
            _atomic_write(args.meta, json.dumps(m, ensure_ascii=False, indent=2))
        except OSError:
            return EX_FAIL
    print(f"{n} {size} {sha}")
    return EX_OK


def repro_verify_cmd(argv):
    usage = lambda stream: stream.write(_script_usage(os.path.join(HERE, "repro-verify.sh")))
    if argv and argv[0] in ("--help", "-h"):
        usage(sys.stdout)
        return EX_OK

    POC = TARGET = CVE = PCAP_ARG = REPORT_ARG = ""
    PROJECT = "."
    UPDATE_MANIFEST = JSON = FORCE = 0
    TIMEOUT = "60"
    CAPTURE_PORT = CAPTURE_FILTER = ""
    CAPTURE_IFACE = "any"
    CAPTURE_MAX_SECS = NONCE_ARG = ""

    i = 0
    while i < len(argv):
        a = argv[i]
        def val():
            return argv[i + 1] if i + 1 < len(argv) else ""
        if a == "--target":
            TARGET = val(); i += 2
        elif a == "--cve":
            CVE = val(); i += 2
        elif a == "--pcap":
            PCAP_ARG = val(); i += 2
        elif a == "--report":
            REPORT_ARG = val(); i += 2
        elif a == "--project":
            PROJECT = val(); i += 2
        elif a == "--capture-port":
            CAPTURE_PORT = val(); i += 2
        elif a == "--capture-filter":
            CAPTURE_FILTER = val(); i += 2
        elif a == "--iface":
            CAPTURE_IFACE = val(); i += 2
        elif a == "--max-secs":
            CAPTURE_MAX_SECS = val(); i += 2
        elif a == "--nonce":
            NONCE_ARG = val(); i += 2
        elif a == "--timeout":
            TIMEOUT = val(); i += 2
        elif a == "--force":
            FORCE = 1; i += 1
        elif a == "--update-manifest":
            UPDATE_MANIFEST = 1; i += 1
        elif a == "--json":
            JSON = 1; i += 1
        elif a in ("--help", "-h"):
            usage(sys.stdout)
            return EX_OK
        elif a.startswith("-"):
            err(f"未知参数: {a}")
            return EX_USAGE
        else:
            if not POC:
                POC = a; i += 1
            else:
                err(f"多余参数: {a}")
                return EX_USAGE

    if not POC:
        usage(sys.stderr)
        return EX_USAGE
    if not re.fullmatch(r"[0-9]+", TIMEOUT or ""):
        err("--timeout 必须是整数秒")
        return EX_USAGE
    if int(TIMEOUT) < 1:
        err("--timeout 必须 >= 1")
        return EX_USAGE
    if not os.path.isdir(PROJECT):
        err(f"✗ 项目目录不存在: {PROJECT}")
        return EX_USAGE
    PROJECT_ABS = os.path.abspath(PROJECT)

    if CAPTURE_PORT and CAPTURE_FILTER:
        err("--capture-port 与 --capture-filter 只能给一个")
        return EX_USAGE
    if CAPTURE_PORT and not re.fullmatch(r"[0-9]+", CAPTURE_PORT):
        err("--capture-port 必须是数字")
        return EX_USAGE
    if not CAPTURE_MAX_SECS:
        try:
            cfg = vul_config.load_config()
            CAPTURE_MAX_SECS = str(cfg["capture"]["default_max_secs"])
        except BaseException:
            CAPTURE_MAX_SECS = "300"
    if not re.fullmatch(r"[0-9]+", CAPTURE_MAX_SECS or "") or CAPTURE_MAX_SECS == "0":
        err(f"--max-secs 必须是正整数: {CAPTURE_MAX_SECS}")
        return EX_USAGE
    if NONCE_ARG and not re.fullmatch(r"[A-Za-z0-9._-]+", NONCE_ARG):
        err("--nonce 只允许 [A-Za-z0-9._-]")
        return EX_USAGE
    CAPTURE_MODE = 1 if (CAPTURE_PORT or CAPTURE_FILTER) else 0
    if CAPTURE_MODE and not CVE and not PCAP_ARG:
        err("抓包模式需要 --cve <ID>（默认归档到 evidence/<ID>.pcap）或 --pcap <目标.pcap>")
        return EX_USAGE

    if os.path.isfile(POC):
        d = os.path.dirname(POC) or "."
        POC_ABS = os.path.join(os.path.abspath(d), os.path.basename(POC))
    elif os.path.isfile(os.path.join(PROJECT_ABS, POC)):
        POC_ABS = os.path.join(PROJECT_ABS, POC)
    else:
        err(f"✗ 找不到 PoC: {POC}")
        return EX_USAGE

    if not shutil.which("sha256sum"):
        err("✗ 缺少依赖命令: sha256sum（先跑 scripts/preflight.sh 看环境）")
        return EX_ENV

    cache = os.path.join(os.environ.get("XDG_CACHE_HOME") or
                         os.path.join(os.path.expanduser("~"), ".cache"),
                         "vuln-repro")
    try:
        os.makedirs(cache, exist_ok=True)
    except OSError:
        pass
    try:
        fd1, RUN_LOG = tempfile.mkstemp(prefix="repro-verify.", dir=cache)
        os.close(fd1)
        fd2, CAP_LOG = tempfile.mkstemp(prefix="repro-verify-capture.", dir=cache)
        os.close(fd2)
    except OSError:
        err("✗ 无法创建临时文件")
        return EX_ENV

    try:
        nonce = NONCE_ARG or os.environ.get("_VUL_TEST_NONCE", "")
        if not nonce:
            nonce = generate_nonce()
        if not re.fullmatch(r"[A-Za-z0-9._-]+", nonce):
            err(f"✗ 生成的 nonce 非法: {nonce}")
            return EX_ENV

        capture_tag = ""
        capture_active = 0
        capture_err = ""
        if CAPTURE_MODE:
            safe_cve = re.sub(r"[^A-Za-z0-9._-]", "_", CVE or "poc")
            capture_tag = f"rv-{safe_cve}-{int(time.time())}-{os.getpid()}"
            cap = os.path.join(HERE, "capture-pcap.sh")
            cap_args = [cap, "start", capture_tag]
            if CAPTURE_PORT:
                cap_args += ["--port", CAPTURE_PORT]
            else:
                cap_args += ["--filter", CAPTURE_FILTER]
            cap_args += ["--iface", CAPTURE_IFACE, "--max-secs", CAPTURE_MAX_SECS]
            if _run_quiet(["bash"] + cap_args, CAP_LOG) == 0:
                capture_active = 1
            else:
                capture_err = "抓包启动失败（见 capture 日志；先跑 preflight）"

        start = int(time.time())
        rc = 127
        if not capture_err:
            cmd = ["timeout", "-k", "5", TIMEOUT, "python3", POC_ABS]
            if TARGET:
                cmd += ["--target", TARGET]
            env = os.environ.copy()
            env["REPRO_NONCE"] = nonce
            try:
                with open(RUN_LOG, "wb") as rf:
                    r = subprocess.run(cmd, stdout=rf, stderr=subprocess.STDOUT,
                                       env=env)
                rc = r.returncode
                if rc < 0:
                    rc = 128 - rc
            except FileNotFoundError:
                rc = 127
                try:
                    with open(RUN_LOG, "ab") as rf:
                        rf.write(b"timeout: command not found\n")
                except OSError:
                    pass
        elapsed = int(time.time()) - start

        pcap_path = ""
        if capture_active == 1:
            cap = os.path.join(HERE, "capture-pcap.sh")
            if _run_quiet(["bash", cap, "stop", capture_tag], CAP_LOG, append=True) == 0:
                if PCAP_ARG:
                    dest = _resolve_opt(PCAP_ARG, PROJECT_ABS)
                else:
                    dest = os.path.join(PROJECT_ABS, "evidence", CVE + ".pcap")
                arch_args = ["bash", cap, "archive", capture_tag, dest]
                if FORCE == 1:
                    arch_args.append("--force")
                if _run_quiet(arch_args, CAP_LOG, append=True) == 0:
                    pcap_path = dest
                    _run_quiet(["bash", cap, "discard", capture_tag], CAP_LOG, append=True)
                else:
                    capture_err = f"抓包归档失败: {dest}（见 capture 日志；已存在时加 --force）"
            else:
                capture_err = "抓包停止/校验失败（0 帧或不可解析；见 capture 日志）"

        # Strict verdict parse from the last non-empty line of PoC output.
        try:
            with open(RUN_LOG, encoding="utf-8", errors="replace") as f:
                run_text = f.read()
        except OSError:
            run_text = ""
        last_line = ""
        for ln in run_text.split("\n"):
            if ln.split():
                last_line = ln
        verdict = "UNVERIFIED"
        detail = "PoC 未输出合法的 REPRO_VERDICT 行"
        m = re.match(
            r"^REPRO_VERDICT:[ \t\v\f\r]+(PASS|FAIL|UNVERIFIED)"
            r"(?:[ \t\v\f\r]+(.*))?$", last_line)
        if m:
            verdict = m.group(1)
            detail = m.group(2) if m.group(2) is not None else ""
            detail = detail.strip()
        else:
            detail = ("最后一行不是 REPRO_VERDICT: PASS|FAIL|UNVERIFIED 协议行"
                      f"（实际：{last_line[:120]}）")

        if capture_err:
            if capture_active == 0:
                verdict = "UNVERIFIED"
                detail = capture_err
            elif verdict == "PASS":
                verdict = "FAIL"
                detail = capture_err
        if verdict == "PASS" and not detail:
            verdict = "FAIL"
            detail = "PASS 缺少证据说明（必须写 REPRO_VERDICT: PASS <一句话证据>）"
        if rc in (124, 137, 143):
            verdict = "FAIL"
            detail = f"PoC 超时（{TIMEOUT}s）或被 timeout 终止（exit {rc}）"
        elif rc != 0 and verdict == "PASS":
            verdict = "FAIL"
            detail = f"PoC 自称 PASS 但退出码 {rc}，不可信"

        if not pcap_path and CAPTURE_MODE == 0:
            if PCAP_ARG:
                pcap_path = _resolve_opt(PCAP_ARG, PROJECT_ABS)
            elif CVE and os.path.isfile(os.path.join(PROJECT_ABS, "evidence", CVE + ".pcap")):
                pcap_path = os.path.join(PROJECT_ABS, "evidence", CVE + ".pcap")

        pcap_sha = ""
        pcap_packets = ""
        pcap_errs = []
        if capture_err:
            pcap_errs.append(capture_err)
        if pcap_path:
            if not os.path.isfile(pcap_path):
                pcap_errs.append(f"PCAP 不存在: {pcap_path}")
            else:
                probe = pcap_probe(pcap_path, [nonce])
                n = probe["packets"] if probe else None
                if n is None or n < 1:
                    pcap_errs.append(f"PCAP 0 帧或不可解析: {pcap_path}")
                else:
                    pcap_packets = str(n)
                    pcap_sha = probe["sha256"]
                    pdir = os.path.dirname(pcap_path) or "."
                    pbase = os.path.basename(pcap_path)
                    sums_path = os.path.join(pdir, "SHA256SUMS")
                    if not os.path.isfile(sums_path):
                        pcap_errs.append(f"PCAP 所在目录缺 SHA256SUMS: {pdir}")
                    else:
                        ok, sums = _sums_verify(sums_path, pdir,
                                                {os.path.abspath(pcap_path): pcap_sha})
                        if not ok:
                            pcap_errs.append(f"SHA256SUMS 校验失败: {pdir}/SHA256SUMS")
                        elif not (pbase in sums or any(
                                os.path.basename(k) == pbase for k in sums)):
                            pcap_errs.append(f"SHA256SUMS 未登记 {pbase}")
                    if verdict == "PASS" and not probe["contains"].get(nonce, False):
                        pcap_errs.append(
                            f"PCAP 不包含本次 nonce={nonce}（PoC 必须把 REPRO_NONCE "
                            "带进请求，抓包须覆盖本次运行）"
                        )
        if pcap_errs:
            if verdict == "PASS":
                verdict = "FAIL"
                detail = pcap_errs[0]
            else:
                for e in pcap_errs:
                    warn(f"PCAP/抓包问题: {e}")
        if verdict == "PASS" and not pcap_sha:
            verdict = "FAIL"
            detail = ("PASS 必须有可验证的 PCAP 证据"
                      "（--capture-port/--capture-filter 或 --pcap 或 evidence/<CVE>.pcap）")

        report_path = ""
        if REPORT_ARG:
            report_path = _resolve_opt(REPORT_ARG, PROJECT_ABS)
        elif CVE and os.path.isfile(os.path.join(PROJECT_ABS, f"REPORT-{CVE}.md")):
            report_path = os.path.join(PROJECT_ABS, f"REPORT-{CVE}.md")
        if verdict == "PASS" and (not report_path or not os.path.isfile(report_path)):
            warn(f"PASS 但还没有报告文件（交付前需补 REPORT-{CVE or '<CVE>'}.md）")

        if UPDATE_MANIFEST == 1:
            if not CVE:
                err("✗ --update-manifest 需要 --cve <ID>")
                return EX_USAGE
            if not os.path.isfile(os.path.join(PROJECT_ABS, "MANIFEST.json")):
                err(f"✗ 找不到 {PROJECT_ABS}/MANIFEST.json（用 scripts/status.sh --init 生成骨架）")
                return EX_USAGE
            mrc = merge_manifest_entry(
                PROJECT_ABS, CVE, verdict, detail=detail, poc=POC_ABS,
                pcap=pcap_path, pcap_sha=pcap_sha, pcap_packets=pcap_packets,
                report=report_path, nonce=nonce)
            if mrc != EX_OK:
                err("✗ 更新 MANIFEST.json 失败")
                return EX_FAIL
            try:
                update_candidate_results(PROJECT_ABS)
                update_readme_status(PROJECT_ABS)
            except Exception:
                pass

        if JSON == 1:
            print(json.dumps({
                "poc": POC,
                "verdict": verdict,
                "detail": detail,
                "exit_code": int(rc),
                "elapsed_sec": int(elapsed),
                "pcap": pcap_path or None,
                "pcap_sha256": pcap_sha or None,
                "pcap_packets": int(pcap_packets) if pcap_packets.isdigit() else None,
                "nonce": nonce or None,
            }, ensure_ascii=False, indent=2))
        else:
            print("==================== 复现结论 ====================")
            print(f"  PoC      : {POC}")
            print(f"  结论     : {verdict}")
            print(f"  说明     : {detail}")
            print(f"  退出码   : {rc}")
            print(f"  耗时     : {elapsed}s")
            print(f"  nonce    : {nonce}")
            if pcap_path:
                print(f"  PCAP     : {pcap_path}")
                print(f"  PCAP 帧数: {pcap_packets or '<未知>'}")
                print(f"  PCAP sha : {pcap_sha or '<未知>'}")
            print("==================================================")
            print("--- PoC 输出（全量，不要只贴摘要）---")
            sys.stdout.flush()
            try:
                with open(RUN_LOG, "rb") as rf:
                    sys.stdout.buffer.write(rf.read())
                    sys.stdout.buffer.flush()
            except OSError:
                pass
            if capture_err:
                try:
                    cap_nonempty = os.path.getsize(CAP_LOG) > 0
                except OSError:
                    cap_nonempty = False
                if cap_nonempty:
                    print()
                    print("--- capture 日志（失败时）---")
                    sys.stdout.flush()
                    try:
                        with open(CAP_LOG, "rb") as cf:
                            sys.stdout.buffer.write(cf.read())
                            sys.stdout.buffer.flush()
                    except OSError:
                        pass
            print()
            print(f"REPRO_VERIFY: {verdict}")

        if verdict == "PASS":
            return EX_OK
        if verdict == "FAIL":
            return EX_FAIL
        return EX_UNVERIFIED
    finally:
        for p in (RUN_LOG, CAP_LOG):
            try:
                os.unlink(p)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# firmware-verify / register-image
# ---------------------------------------------------------------------------

def _image_candidates(m):
    imgs = m.get("images")
    if isinstance(imgs, list):
        return [e for e in imgs if isinstance(e, dict)], True
    img = m.get("image")
    if isinstance(img, dict):
        return [img], False
    return [], False


def slim_audit_cmd(argv):
    """Atomically record the slimming audit block for one image in MANIFEST.json."""
    ap = argparse.ArgumentParser(prog="slim-audit.sh", add_help=True,
                                 usage="slim-audit.sh --project DIR [--role repro|firmware] --before-bytes N [--after-bytes N] --methods 'm1,m2' [--no-shrink-reason TEXT] [--rootfs-unchanged] [--json] [--help]")
    ap.add_argument("--project", required=True)
    ap.add_argument("--role", default="")
    ap.add_argument("--before-bytes", dest="before_bytes", type=int, required=True)
    ap.add_argument("--after-bytes", dest="after_bytes", type=int, default=None)
    ap.add_argument("--methods", required=True)
    ap.add_argument("--no-shrink-reason", dest="no_shrink_reason", default="")
    ap.add_argument("--rootfs-unchanged", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.before_bytes <= 0:
        err("✗ --before-bytes 必须为正整数")
        return EX_USAGE
    methods = [x.strip() for x in args.methods.split(",") if x.strip()]
    if not methods:
        err("✗ --methods 必须是逗号分隔的非空手段列表")
        return EX_USAGE
    root = os.path.abspath(args.project)
    mp = os.path.join(root, "MANIFEST.json")
    if not os.path.isfile(mp):
        err(f"✗ 缺少 {mp}（先写 MANIFEST.json，再登记瘦身审计）")
        return EX_FAIL
    fd = _lock_for(mp)
    try:
        try:
            with open(mp, encoding="utf-8") as f:
                m = json.load(f)
        except Exception as e:
            err(f"✗ MANIFEST.json 解析失败: {e}")
            return EX_FAIL
        if not isinstance(m, dict) or m.get("schema") != 1:
            err("✗ MANIFEST.json 不是 schema=1 的对象")
            return EX_FAIL
        entries, is_array = _image_candidates(m)
        role = args.role.strip()
        if is_array:
            if not role:
                if len(entries) == 1:
                    target = entries[0]
                else:
                    err("✗ 多镜像项目必须用 --role repro|firmware 指定镜像")
                    return EX_USAGE
            else:
                if role not in IMAGE_ROLES:
                    err(f"✗ --role 必须是 repro 或 firmware: {role!r}")
                    return EX_USAGE
                target = next((e for e in entries if e.get("role") == role), None)
                if target is None:
                    err(f"✗ MANIFEST images 中没有 role={role} 的镜像条目")
                    return EX_FAIL
            actual_role = target.get("role", "repro")
        else:
            target = m.get("image")
            if not isinstance(target, dict):
                err("✗ MANIFEST.json 缺少 image 对象")
                return EX_FAIL
            actual_role = target.get("role", "repro")
            if role and role != actual_role:
                err(f"✗ MANIFEST 单镜像 role={actual_role}，无法登记 role={role}；多镜像请使用 images 数组")
                return EX_USAGE
        if actual_role not in IMAGE_ROLES:
            err(f"✗ 镜像 role 非法: {actual_role!r}")
            return EX_FAIL
        digest = target.get("digest")
        if not isinstance(digest, str) or not re.match(r"^sha256:[0-9a-f]{64}$", digest):
            err(f"✗ 镜像 digest 非法，无法登记瘦身审计: {digest!r}")
            return EX_FAIL
        after = args.after_bytes
        if after is None:
            cmd = ["docker", "image", "inspect", digest, "--format", "{{.Size}}"]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            except (OSError, subprocess.SubprocessError) as e:
                err(f"✗ 无法运行 docker image inspect 获取 after_bytes: {e}（可显式传 --after-bytes）")
                return EX_ENV
            if r.returncode != 0 or not r.stdout.strip().isdigit():
                err(f"✗ docker image inspect 获取 after_bytes 失败（可显式传 --after-bytes）: {r.stderr.strip()[:200]}")
                return EX_ENV
            after = int(r.stdout.strip())
        if after <= 0:
            err("✗ --after-bytes 必须为正整数")
            return EX_USAGE
        if after > args.before_bytes:
            err(f"✗ after_bytes ({after}) 不能大于 before_bytes ({args.before_bytes})")
            return EX_USAGE
        reason = args.no_shrink_reason.strip()
        if after == args.before_bytes and not reason:
            err("✗ after_bytes 未小于 before_bytes，必须用 --no-shrink-reason 说明原因")
            return EX_USAGE
        profile = SLIM_PROFILES[actual_role]
        if actual_role == "firmware":
            if not args.rootfs_unchanged:
                err("✗ firmware-lossless 必须显式传 --rootfs-unchanged（确认 slim 未改动 firmware.rootfs_sha256）")
                return EX_USAGE
            ver = target.get("verification")
            if not (isinstance(ver, dict) and ver.get("ok") is True
                    and ver.get("image_digest") == digest):
                err("✗ 固件镜像需先运行 firmware-verify.sh --update-manifest 并确保通过，再登记瘦身审计")
                return EX_FAIL
        else:
            cves = m.get("cves")
            if (not isinstance(cves, list)
                    or not any(isinstance(c, dict) and c.get("verified_on") == digest for c in cves)):
                err("✗ repro 镜像需先运行 repro-verify 并确保至少一条 CVE 的 verified_on 绑定当前镜像 digest")
                return EX_FAIL
        sl = {
            "profile": profile,
            "before_bytes": args.before_bytes,
            "after_bytes": after,
            "methods": methods,
            "verified_digest": digest,
        }
        if actual_role == "firmware":
            sl["rootfs_unchanged"] = True
        elif args.rootfs_unchanged:
            sl["rootfs_unchanged"] = True
        if reason:
            sl["no_shrink_reason"] = reason
        target["slimming"] = sl
        try:
            _atomic_write(mp, json.dumps(m, ensure_ascii=False, indent=2) + "\n")
        except OSError as e:
            err(f"✗ 写入 MANIFEST.json 失败: {e}")
            return EX_FAIL
        if args.json:
            print(json.dumps({
                "ok": True, "role": actual_role, "digest": digest, "slimming": sl,
            }, ensure_ascii=False, indent=2))
        else:
            print(f"  slimming: profile={profile} before={args.before_bytes} after={after} saved={args.before_bytes - after}")
            print(f"SLIM_AUDIT: PASS profile={profile} before_bytes={args.before_bytes} after_bytes={after} digest={digest}")
        return EX_OK
    finally:
        _unlock(fd)


def register_image_cmd(argv):
    """Atomically bind an exported tar (sha256/bytes) to a manifest image entry."""
    ap = argparse.ArgumentParser(prog="vulctl.py register-image")
    ap.add_argument("--project", required=True)
    ap.add_argument("--role", default="")
    ap.add_argument("--tag", default="")
    ap.add_argument("--digest", required=True)
    ap.add_argument("--tar-sha256", dest="tar_sha", required=True)
    ap.add_argument("--tar-bytes", dest="tar_bytes", type=int, required=True)
    args = ap.parse_args(argv)
    if not re.match(r"^sha256:[0-9a-f]{64}$", args.digest):
        err(f"✗ digest 必须是 sha256:<64 位小写 hex>: {args.digest!r}")
        return EX_USAGE
    if not HEX64_RE.match(args.tar_sha):
        err(f"✗ --tar-sha256 必须是 64 位小写 hex: {args.tar_sha!r}")
        return EX_USAGE
    if args.tar_bytes <= 0:
        err("✗ --tar-bytes 必须为正整数")
        return EX_USAGE
    root = os.path.abspath(args.project)
    mp = os.path.join(root, "MANIFEST.json")
    if not os.path.isfile(mp):
        err(f"✗ 缺少 {mp}（先写 MANIFEST.json，再导出 tar）")
        return EX_FAIL
    role = args.role.strip()
    fd = _lock_for(mp)
    try:
        try:
            with open(mp, encoding="utf-8") as f:
                m = json.load(f)
        except Exception as e:
            err(f"✗ MANIFEST.json 解析失败: {e}")
            return EX_FAIL
        if not isinstance(m, dict) or m.get("schema") != 1:
            err("✗ MANIFEST.json 不是 schema=1 的对象")
            return EX_FAIL
        entries, is_array = _image_candidates(m)
        if is_array:
            if not role:
                role = "repro"
            if role not in IMAGE_ROLES:
                err(f"✗ --role 必须是 repro 或 firmware: {role!r}")
                return EX_USAGE
            target = next((e for e in entries if e.get("role") == role), None)
            if target is None:
                err(f"✗ MANIFEST images 中没有 role={role} 的镜像条目；请先声明该角色及字段")
                return EX_FAIL
            old_tag, old_digest = target.get("tag"), target.get("digest")
            if args.tag:
                target["tag"] = args.tag
            target["digest"] = args.digest
            target["tar_sha256"] = args.tar_sha
            target["tar_bytes"] = args.tar_bytes
            legacy = m.get("image")
            if isinstance(legacy, dict):
                lrole = legacy.get("role", "repro")
                if ((legacy.get("tag"), legacy.get("digest")) == (old_tag, old_digest)
                        or (lrole == role and legacy.get("digest") == old_digest)):
                    if args.tag:
                        legacy["tag"] = args.tag
                    legacy["digest"] = args.digest
                    legacy["tar_sha256"] = args.tar_sha
                    legacy["tar_bytes"] = args.tar_bytes
        else:
            target = m.get("image")
            if not isinstance(target, dict):
                err("✗ MANIFEST.json 缺少 image 对象（或多镜像请先声明 images 数组）")
                return EX_FAIL
            existing_role = target.get("role", "repro")
            if role and role != existing_role:
                err(f"✗ MANIFEST 单镜像 role={existing_role}，无法登记 role={role}；多镜像请使用 images 数组")
                return EX_FAIL
            if args.tag:
                target["tag"] = args.tag
            target["digest"] = args.digest
            target["tar_sha256"] = args.tar_sha
            target["tar_bytes"] = args.tar_bytes
        try:
            _atomic_write(mp, json.dumps(m, ensure_ascii=False, indent=2) + "\n")
        except OSError as e:
            err(f"✗ 写入 MANIFEST.json 失败: {e}")
            return EX_FAIL
        err(f"manifest image updated: role={role or target.get('role', 'repro')} "
            f"digest={args.digest} tar_sha256={args.tar_sha} tar_bytes={args.tar_bytes}")
        return EX_OK
    finally:
        _unlock(fd)


def firmware_verify_cmd(argv):
    """Run manifest-defined HTTP/TCP probes against a firmware image and bind results to its digest."""
    ap = argparse.ArgumentParser(prog="firmware-verify.sh")
    ap.add_argument("image")
    ap.add_argument("--project", default=".")
    ap.add_argument("--role", default="firmware")
    ap.add_argument("--wait", type=int, default=60)
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--update-manifest", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.wait < 0:
        err("✗ --wait 必须是非负整数")
        return EX_USAGE
    if args.role != "firmware":
        err("✗ firmware-verify 只支持 --role firmware")
        return EX_USAGE

    root = os.path.abspath(args.project)
    mp = os.path.join(root, "MANIFEST.json")
    if not os.path.isfile(mp):
        err(f"✗ 缺少 {mp}")
        return EX_FAIL
    try:
        with open(mp, encoding="utf-8") as f:
            m = json.load(f)
    except Exception as e:
        err(f"✗ MANIFEST.json 解析失败: {e}")
        return EX_FAIL
    if not isinstance(m, dict) or m.get("schema") != 1:
        err("✗ MANIFEST.json 不是 schema=1 的对象")
        return EX_FAIL
    entries, is_array = _image_candidates(m)
    matches = [e for e in entries
               if (e.get("role") if is_array else e.get("role", "repro")) == "firmware"]
    if len(matches) != 1:
        err(f"✗ MANIFEST 中 role=firmware 的镜像条目必须恰好 1 个（实际 {len(matches)}）")
        return EX_FAIL
    entry = matches[0]
    val_errs = []
    _validate_image_object(entry, "image", val_errs, is_array, require_verification=False)
    if val_errs:
        for e in val_errs:
            err("✗ " + e)
        return EX_FAIL
    checks = entry.get("checks") or []
    fw = entry.get("firmware") or {}
    digest = entry.get("digest")

    def emit_fail(msg, code=EX_FAIL, results=None, logs=""):
        if args.json:
            print(json.dumps({
                "ok": False, "image": args.image, "error": msg,
                "results": results or [],
            }, ensure_ascii=False, indent=2))
        else:
            err(f"✗ {msg}")
            if logs:
                for ln in logs.splitlines()[-10:]:
                    err("  " + ln)
            for r in (results or []):
                if not r.get("ok"):
                    err(f"  [FAIL] {r.get('name')}: {r.get('observed')}")
            print(f"FIRMWARE_VERIFY: FAIL {msg}")
        return code

    if not shutil.which("docker"):
        return emit_fail("缺少 docker", EX_ENV)
    if any(c.get("protocol") == "http" for c in checks) and not shutil.which("curl"):
        return emit_fail("缺少 curl", EX_ENV)

    try:
        r = subprocess.run(
            ["docker", "image", "inspect", args.image, "--format", "{{.Id}}"],
            capture_output=True, text=True, timeout=15)
    except Exception as e:
        return emit_fail(f"docker image inspect 失败: {e}", EX_ENV)
    if r.returncode != 0 or not r.stdout.strip():
        return emit_fail(f"镜像不存在或无法 inspect: {args.image}")
    actual_id = r.stdout.strip()
    if actual_id.lower() != str(digest).lower():
        return emit_fail(
            f"镜像 ID 与 MANIFEST digest 不一致（防止旧验证挂到新镜像）: "
            f"actual={actual_id} manifest={digest}")

    def host_port(cname, cport):
        try:
            pr = subprocess.run(["docker", "port", cname, f"{cport}/tcp"],
                                capture_output=True, text=True, timeout=5)
        except Exception:
            return None
        if pr.returncode != 0:
            return None
        line = next((ln for ln in pr.stdout.splitlines() if ln.strip()), "")
        mm = re.search(r":(\d+)\s*$", line)
        return int(mm.group(1)) if mm else None

    def container_alive(cname):
        try:
            ps = subprocess.run(["docker", "ps", "--format", "{{.Names}}"],
                                capture_output=True, text=True, timeout=5)
        except Exception:
            return False
        return cname in [ln.strip() for ln in ps.stdout.splitlines()]

    def container_logs(cname):
        try:
            lr = subprocess.run(["docker", "logs", cname],
                                capture_output=True, text=True, timeout=10)
            return (lr.stdout or "") + (lr.stderr or "")
        except Exception:
            return ""

    def run_probe(cname, c):
        proto = c.get("protocol")
        cport = c.get("port")
        hp = host_port(cname, cport)
        if hp is None:
            return False, f"容器端口 {cport}/tcp 未映射"
        if proto == "tcp":
            import socket
            try:
                sock = socket.create_connection(("127.0.0.1", hp), timeout=2)
                sock.close()
                return True, "tcp connect ok"
            except OSError as e:
                return False, f"tcp connect failed: {e}"
        bodyf = tempfile.NamedTemporaryFile(prefix="vul-fw-", delete=False)
        body_path = bodyf.name
        bodyf.close()
        try:
            cmd = ["curl", "--noproxy", "*", "-sS", "-m", "5",
                   "-o", body_path, "-w", "%{http_code}"]
            if c.get("method"):
                cmd += ["-X", str(c.get("method"))]
            for hk, hv in (c.get("headers") or {}).items():
                cmd += ["-H", f"{hk}: {hv}"]
            if "body" in c:
                cmd += ["--data-binary", str(c.get("body"))]
            cmd.append(f"http://127.0.0.1:{hp}{c.get('path', '/')}")
            try:
                cr = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
            except Exception as e:
                return False, f"curl failed: {e}"
            if cr.returncode != 0:
                return False, f"curl rc={cr.returncode} {cr.stderr.strip()[:160]}"
            code = cr.stdout.strip()
            expect = c.get("expect_code", 200)
            if code != str(expect):
                return False, f"HTTP {code} != 期望 {expect}"
            try:
                with open(body_path, "rb") as bf:
                    body = bf.read().decode("utf-8", "replace")
            except OSError:
                body = ""
            if "expect_body" in c and c["expect_body"] not in body:
                return False, f"响应缺少期望内容 {c['expect_body']!r}"
            return True, f"HTTP {code}"
        finally:
            try:
                os.unlink(body_path)
            except OSError:
                pass

    def probe_all(cname):
        results = []
        all_ok = True
        for c in checks:
            ok, obs = run_probe(cname, c)
            results.append({
                "name": c.get("name"),
                "ok": bool(ok),
                "protocol": c.get("protocol"),
                "port": c.get("port"),
                "observed": str(obs)[:240],
            })
            if not ok:
                all_ok = False
        return all_ok, results

    def wait_ready(cname, wait_s):
        deadline = time.monotonic() + max(0, wait_s)
        last = []
        while True:
            if not container_alive(cname):
                return False, last, "容器已退出", container_logs(cname)
            all_ok, last = probe_all(cname)
            if all_ok:
                return True, last, "", ""
            if time.monotonic() >= deadline:
                return False, last, f"{wait_s}s 内探测未全部通过", ""
            time.sleep(0.2)

    cname = f"firmware-verify-{os.getpid()}-{int(time.time())}"
    started = False
    try:
        try:
            rr = subprocess.run(
                ["docker", "run", "-itdP", "--name", cname, args.image],
                capture_output=True, text=True, timeout=60)
        except Exception as e:
            return emit_fail(f"docker run 失败: {e}", EX_ENV)
        if rr.returncode != 0:
            return emit_fail(f"docker run 失败: {(rr.stderr or rr.stdout).strip()[:240]}")
        started = True
        ok, results, why, logs = wait_ready(cname, args.wait)
        if not ok:
            return emit_fail(f"探测失败：{why}", EX_FAIL, results, logs)
        restart_ok = None
        if fw.get("restart") is True:
            try:
                rs = subprocess.run(["docker", "restart", cname],
                                    capture_output=True, text=True, timeout=60)
            except Exception as e:
                return emit_fail(f"docker restart 失败: {e}", EX_FAIL, results)
            if rs.returncode != 0:
                return emit_fail(f"docker restart 失败: {(rs.stderr or '').strip()[:160]}",
                                 EX_FAIL, results)
            ok2, results2, why2, logs2 = wait_ready(cname, args.wait)
            if not ok2:
                return emit_fail(f"重启后探测失败：{why2}", EX_FAIL, results2, logs2)
            restart_ok = True
            results = results2

        updated = False
        if args.update_manifest:
            fd = _lock_for(mp)
            try:
                try:
                    with open(mp, encoding="utf-8") as f:
                        m2 = json.load(f)
                except Exception as e:
                    return emit_fail(f"回写前读取 MANIFEST.json 失败: {e}", EX_FAIL, results)
                entries2, is_array2 = _image_candidates(m2)
                target = next((e for e in entries2
                               if (e.get("role") if is_array2 else e.get("role", "repro")) == "firmware"),
                              None)
                if target is None or target.get("digest") != digest:
                    return emit_fail("回写 MANIFEST 失败：firmware 镜像条目缺失或 digest 已变化", EX_FAIL, results)
                ver = {
                    "ok": True,
                    "image_digest": digest,
                    "verified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "checks_total": len(checks),
                    "checks_passed": len(checks),
                    "results": results,
                }
                if restart_ok:
                    ver["restart_ok"] = True
                target["verification"] = ver
                try:
                    _atomic_write(mp, json.dumps(m2, ensure_ascii=False, indent=2) + "\n")
                except OSError as e:
                    return emit_fail(f"写入 MANIFEST.json 失败: {e}", EX_FAIL, results)
                updated = True
            finally:
                _unlock(fd)

        if args.json:
            print(json.dumps({
                "ok": True,
                "image": args.image,
                "digest": digest,
                "checks_total": len(checks),
                "checks_passed": len(checks),
                "results": results,
                "restart_ok": restart_ok,
                "manifest_updated": updated,
            }, ensure_ascii=False, indent=2))
        else:
            for r in results:
                print(f"  [ok] {r['name']}: {r['observed']}")
            if restart_ok:
                print("  [ok] restart: 重启后探测通过")
            print(f"FIRMWARE_VERIFY: PASS checks={len(checks)}"
                  + (" manifest=updated" if updated else ""))
        return EX_OK
    finally:
        if started and not args.keep:
            subprocess.run(["docker", "rm", "-f", cname],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        err("usage: vulctl.py <gate|preflight|merge-entry|merge-evidence|"
            "evidence-archive|capture-stop|status|clean-delivery|batch|repro-verify|"
            "firmware-verify|register-image|slim-audit>")
        return EX_USAGE
    cmd, rest = argv[0], argv[1:]
    if cmd in ("-h", "--help"):
        print(__doc__.strip())
        return EX_OK
    if cmd == "gate":
        return gate_cmd(rest)
    if cmd == "preflight":
        return preflight_cmd(rest)
    if cmd == "merge-entry":
        return merge_entry_cmd(rest)
    if cmd == "merge-evidence":
        return merge_evidence_cmd(rest)
    if cmd == "evidence-archive":
        return evidence_archive_cmd(rest)
    if cmd == "capture-stop":
        return capture_stop_cmd(rest)
    if cmd == "status":
        return status_cmd(rest)
    if cmd == "clean-delivery":
        return clean_delivery_cmd(rest)
    if cmd == "batch":
        return batch_cmd(rest)
    if cmd == "repro-verify":
        return repro_verify_cmd(rest)
    if cmd == "firmware-verify":
        return firmware_verify_cmd(rest)
    if cmd == "register-image":
        return register_image_cmd(rest)
    if cmd == "slim-audit":
        return slim_audit_cmd(rest)
    err(f"unknown command: {cmd}")
    return EX_USAGE


if __name__ == "__main__":
    sys.exit(main())

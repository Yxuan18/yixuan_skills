#!/usr/bin/env python3
"""Plugin configuration loader for vul.

Layer order (later overrides earlier; nested dicts merge one level):
  1. built-in defaults (below)
  2. <plugin-root>/config.json          (shipped defaults, editable in repo)
  3. ${XDG_CONFIG_HOME:-$HOME/.config}/vul/config.json  (per-machine override)
  4. $VUL_CONFIG (if set, path to a JSON file)

Security note: layers 3/4 are the user's control plane. They must be regular
files owned by the current user, not world-writable, and not inside a
world-writable directory. The agent must not edit these files or set
VUL_CONFIG/DELIVERY_ALLOW_FORBIDDEN inline (enforced by hooks/guard-bash.py).

CLI:
  vul_config.py dump          print merged config as JSON
  vul_config.py get KEY       print a scalar (or JSON for list/dict)
  vul_config.py forbidden     print forbidden literal(s), one per line
  vul_config.py paths         print searched config paths and whether found
"""
import json
import os
import re
import stat
import sys

IMAGE_PREFIX_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*$"
)
CONTROL_ANY_RE = re.compile(r"[\x00-\x1f\x7f]")
CONTROL_PROMPT_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_CONFIG_BYTES = 1024 * 1024

DEFAULTS = {
    "image_prefix": "topsec",
    "forbidden_literals": [],
    "registry_mirror": "docker.1ms.run",
    "proxy": {
        "probe_url": "https://www.google.com",
        "probe_proxy": "http://127.0.0.1:7890",
    },
    "agent": {
        "max_subagents": 5,
        "instructions": [
            "You may launch up to 5 sub-agents, depending on the nature of the task."
        ],
    },
    "capture": {
        "default_max_secs": 300,
    },
    "hunt": {
        "enabled": True,
        "subagents": 4,
    },
    "expand": {
        "enabled": True,
        "query_url": (
            "https://nvd.nist.gov/vuln/search"
            "?sortOrder=5&sortDirection=2&keyword={keyword}&resultType=records"
        ),
        "cveorg_enabled": True,
        "cveorg_search_url": "https://www.cve.org/restapiv1/search",
        "keyword": "",
        "max_candidates": 5,
        "same_product_only": True,
        "av_network_only": True,
        "auto_reproduce": True,
        "timeout_secs": 30,
    },
}


def _as_bool(v, default):
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().casefold()
        if s in ("1", "true", "yes", "on"):
            return True
        if s in ("0", "false", "no", "off"):
            return False
    return default


def _as_int(v, default, lo, hi):
    try:
        n = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, n))


def _plugin_root():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(os.path.dirname(here))  # kit/scripts -> kit -> plugin root


def _config_entries():
    """Return [(layer, path)] in merge order."""
    entries = [("plugin", os.path.join(_plugin_root(), "config.json"))]
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
        os.path.expanduser("~"), ".config")
    entries.append(("user", os.path.join(xdg, "vul", "config.json")))
    extra = os.environ.get("VUL_CONFIG")
    if extra:
        entries.append(("env", os.path.expanduser(extra)))
    return entries


def config_paths():
    return [p for _, p in _config_entries()]


def _check_local_config_file(path, layer):
    """Layers 3/4 are user control-plane files; reject unsafe ownership/modes."""
    if layer == "plugin":
        return
    try:
        st = os.stat(path)
    except OSError as e:
        raise SystemExit(f"✗ 无法读取配置文件: {path}: {e}")
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"✗ 配置文件必须是普通文件: {path}")
    getuid = getattr(os, "getuid", None)
    if getuid is not None and st.st_uid != getuid():
        raise SystemExit(f"✗ 配置文件属主不是当前用户: {path}")
    if st.st_mode & 0o002:
        raise SystemExit(f"✗ 配置文件不得 world-writable: {path}")
    parent = os.path.dirname(os.path.realpath(path)) or "."
    try:
        pst = os.stat(parent)
        if stat.S_ISDIR(pst.st_mode) and (pst.st_mode & 0o002):
            raise SystemExit(f"✗ 配置文件所在目录不得 world-writable: {parent}")
    except OSError:
        pass


def _merge(base, overlay):
    out = dict(base)
    for k, v in overlay.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            merged = dict(out[k])
            merged.update(v)
            out[k] = merged
        else:
            out[k] = v
    return out


def load_config():
    cfg = json.loads(json.dumps(DEFAULTS))
    for layer, p in _config_entries():
        if not os.path.exists(p):
            continue
        if not os.path.isfile(p):
            raise SystemExit(f"✗ 配置文件不是普通文件: {p}")
        _check_local_config_file(p, layer)
        try:
            if os.path.getsize(p) > MAX_CONFIG_BYTES:
                raise SystemExit(f"✗ 配置文件过大（>{MAX_CONFIG_BYTES} 字节）: {p}")
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
        except SystemExit:
            raise
        except Exception as e:
            raise SystemExit(f"✗ 配置文件解析失败: {p}: {e}")
        if not isinstance(data, dict):
            raise SystemExit(f"✗ 配置文件顶层必须是对象: {p}")
        cfg = _merge(cfg, data)

    prefix = cfg.get("image_prefix")
    if not isinstance(prefix, str):
        raise SystemExit("✗ config: image_prefix 必须是字符串")
    prefix = prefix.strip().strip("/")
    if (not prefix or len(prefix) > 128 or ".." in prefix
            or not IMAGE_PREFIX_RE.match(prefix)):
        raise SystemExit(
            "✗ config: image_prefix 非法（只允许字母数字._- 与 / 分段，"
            "不得含 ..、不得以 / 结尾）"
        )
    cfg["image_prefix"] = prefix

    forb = cfg.get("forbidden_literals")
    if isinstance(forb, str):
        forb = [forb]
    if not isinstance(forb, list):
        raise SystemExit("✗ config: forbidden_literals 必须是字符串或字符串数组")
    clean_forb = []
    for x in forb:
        if not isinstance(x, str):
            raise SystemExit("✗ config: forbidden_literals 只能包含字符串")
        s = x.strip()
        if not s:
            continue
        if len(s) > 200 or CONTROL_ANY_RE.search(s):
            raise SystemExit("✗ config: forbidden_literals 条目不能含控制字符且长度 <= 200")
        clean_forb.append(s)
    if not clean_forb:
        clean_forb = [cfg["image_prefix"]]
    if len(clean_forb) > 64:
        raise SystemExit("✗ config: forbidden_literals 最多 64 条")
    # de-duplicate case-insensitively, preserve order
    seen = set()
    dedup = []
    for x in clean_forb:
        k = x.casefold()
        if k not in seen:
            seen.add(k)
            dedup.append(x)
    cfg["forbidden_literals"] = dedup

    agent = cfg.get("agent")
    if not isinstance(agent, dict):
        agent = {}
    inst = agent.get("instructions", [])
    if isinstance(inst, str):
        inst = [inst]
    if not isinstance(inst, list):
        raise SystemExit("✗ config: agent.instructions 必须是字符串或字符串数组")
    clean_inst = []
    for x in inst:
        if not isinstance(x, str):
            raise SystemExit("✗ config: agent.instructions 只能包含字符串")
        s = x.strip()
        if not s:
            continue
        if len(s) > 2000 or CONTROL_PROMPT_RE.search(s):
            raise SystemExit("✗ config: agent.instructions 单条 <= 2000 字符且不得含控制字符")
        clean_inst.append(s)
    if len(clean_inst) > 32 or sum(len(x) for x in clean_inst) > 8000:
        raise SystemExit("✗ config: agent.instructions 最多 32 条且总长 <= 8000")
    agent["instructions"] = clean_inst
    try:
        agent["max_subagents"] = max(0, int(agent.get("max_subagents", 0)))
    except (TypeError, ValueError):
        agent["max_subagents"] = 0
    cfg["agent"] = agent

    cap = cfg.get("capture")
    if not isinstance(cap, dict):
        cap = {}
    try:
        cap["default_max_secs"] = max(1, int(cap.get("default_max_secs", 300)))
    except (TypeError, ValueError):
        cap["default_max_secs"] = 300
    cfg["capture"] = cap

    raw_hunt = cfg.get("hunt")
    if isinstance(raw_hunt, bool):
        hunt = {"enabled": raw_hunt}
    elif isinstance(raw_hunt, dict):
        hunt = dict(raw_hunt)
    else:
        raise SystemExit("✗ config: hunt 必须是对象或布尔值")
    hd = DEFAULTS["hunt"]
    hunt["enabled"] = (
        _as_bool(hunt.get("enabled"), False) if "enabled" in hunt else hd["enabled"]
    )
    hunt["subagents"] = _as_int(hunt.get("subagents"), hd["subagents"], 1, 16)
    cfg["hunt"] = hunt

    raw_exp = cfg.get("expand")
    if isinstance(raw_exp, bool):
        exp = {"enabled": raw_exp}
    elif isinstance(raw_exp, dict):
        exp = raw_exp
    else:
        raise SystemExit("✗ config: expand 必须是对象或布尔值")
    ed = DEFAULTS["expand"]
    # Lenient normalization: a bad expand value must never brick image/repro flows.
    # `enabled` fails closed: an unparseable value must not silently enable expansion.
    exp["enabled"] = (
        _as_bool(exp.get("enabled"), False) if "enabled" in exp else ed["enabled"]
    )
    exp["same_product_only"] = _as_bool(exp.get("same_product_only"), ed["same_product_only"])
    exp["av_network_only"] = _as_bool(exp.get("av_network_only"), ed["av_network_only"])
    exp["auto_reproduce"] = _as_bool(exp.get("auto_reproduce"), ed["auto_reproduce"])
    exp["max_candidates"] = _as_int(exp.get("max_candidates"), ed["max_candidates"], 0, 50)
    exp["timeout_secs"] = _as_int(exp.get("timeout_secs"), ed["timeout_secs"], 1, 120)
    qurl = exp.get("query_url")
    if not isinstance(qurl, str) or not qurl.strip():
        qurl = ed["query_url"]
    exp["query_url"] = qurl.strip()
    exp["cveorg_enabled"] = (
        _as_bool(exp.get("cveorg_enabled"), False)
        if "cveorg_enabled" in exp else ed["cveorg_enabled"]
    )
    cveorg_url = exp.get("cveorg_search_url")
    if not isinstance(cveorg_url, str) or not cveorg_url.strip():
        cveorg_url = ed["cveorg_search_url"]
    exp["cveorg_search_url"] = cveorg_url.strip()
    kw = exp.get("keyword")
    if not isinstance(kw, str):
        kw = ""
    exp["keyword"] = kw.strip()
    cfg["expand"] = exp
    return cfg


def _get(cfg, key):
    cur = cfg
    for part in key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(key)
        cur = cur[part]
    return cur


def main(argv):
    if len(argv) < 2 or argv[1] in ("-h", "--help"):
        print(__doc__.strip())
        return 0 if len(argv) >= 2 else 2
    cmd = argv[1]
    cfg = load_config()
    if cmd == "dump":
        print(json.dumps(cfg, ensure_ascii=False, indent=2))
        return 0
    if cmd == "get":
        if len(argv) != 3:
            print("usage: vul_config.py get KEY", file=sys.stderr)
            return 2
        try:
            v = _get(cfg, argv[2])
        except KeyError:
            print(f"config key not found: {argv[2]}", file=sys.stderr)
            return 1
        if isinstance(v, (dict, list)):
            print(json.dumps(v, ensure_ascii=False))
        else:
            print(v)
        return 0
    if cmd == "forbidden":
        for x in cfg["forbidden_literals"]:
            print(x)
        return 0
    if cmd == "paths":
        for p in config_paths():
            print(f"{'found  ' if os.path.isfile(p) else 'missing'} {p}")
        return 0
    print(f"unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))

#!/usr/bin/env python3
"""Plugin configuration loader for vul.

Layer order (later overrides earlier; nested dicts merge one level):
  1. built-in defaults (below)
  2. <plugin-root>/config.json          (shipped defaults, editable in repo)
  3. ${XDG_CONFIG_HOME:-$HOME/.config}/vul/config.json  (per-machine override)
  4. $VUL_CONFIG (if set, path to a JSON file)

CLI:
  vul_config.py dump          print merged config as JSON
  vul_config.py get KEY       print a scalar (or JSON for list/dict)
  vul_config.py forbidden     print forbidden literal(s), one per line
  vul_config.py paths         print searched config paths and whether found
"""
import json
import os
import sys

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
}


def _plugin_root():
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(os.path.dirname(here))  # kit/scripts -> kit -> plugin root


def config_paths():
    paths = [os.path.join(_plugin_root(), "config.json")]
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
        os.path.expanduser("~"), ".config")
    paths.append(os.path.join(xdg, "vul", "config.json"))
    extra = os.environ.get("VUL_CONFIG")
    if extra:
        paths.append(os.path.expanduser(extra))
    return paths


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
    for p in config_paths():
        if not os.path.isfile(p):
            continue
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            raise SystemExit(f"✗ 配置文件解析失败: {p}: {e}")
        if not isinstance(data, dict):
            raise SystemExit(f"✗ 配置文件顶层必须是对象: {p}")
        cfg = _merge(cfg, data)

    prefix = cfg.get("image_prefix")
    if not isinstance(prefix, str) or not prefix.strip():
        raise SystemExit("✗ config: image_prefix 必须是非空字符串")
    cfg["image_prefix"] = prefix.strip().strip("/")

    forb = cfg.get("forbidden_literals")
    if isinstance(forb, str):
        forb = [forb]
    if not isinstance(forb, list):
        forb = []
    forb = [str(x).strip() for x in forb if str(x).strip()]
    if not forb:
        forb = [cfg["image_prefix"]]
    # de-duplicate case-insensitively, preserve order
    seen = set()
    dedup = []
    for x in forb:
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
        inst = []
    agent["instructions"] = [str(x).strip() for x in inst if str(x).strip()]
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

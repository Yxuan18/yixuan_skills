#!/usr/bin/env python3
"""PreToolUse guard for vul: mechanically blocks the non-negotiable red lines.

Reads the hook JSON on stdin. Exit 0 = allow; exit 2 = block (reason on stderr).
This is a guardrail, not a sandbox: it covers common command forms and fails
closed on malformed hook input; the agent must still follow WORKFLOW.md in spirit.

Covered tools:
  - Bash: shell red lines, Docker escape flags/mounts, control-plane overrides
  - Write/Edit/MultiEdit/NotebookEdit: refuses edits to vul config files

Red lines enforced:
  - docker run/create: --network host (quoted/combined forms included), --privileged,
    --cap-add, --device, host namespaces (--pid/--ipc/--uts/--userns/--cgroupns),
    mounting docker.sock or host root/system/credential paths
  - destructive docker prune commands
  - host network mutation (iptables/nft/ufw/ip route|link|addr set/systemctl changes)
  - sudo (root operations are handed to the user via `! <command>`)
  - rm -rf on / or $HOME / --no-preserve-root
  - tcpdump (must use dumpcap on hosts without CAP_NET_RAW)
  - capturing state under /tmp
  - writes to /etc/docker or host network config
  - inline VUL_CONFIG / DELIVERY_ALLOW_FORBIDDEN overrides and config-file edits
    by the agent (config is the user's control plane)
"""
import json
import os
import re
import shlex
import sys

WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SEP_TOKENS = {";", "&&", "||", "|", "&", "(", ")", "\n"}


def _err(reason, detail=""):
    msg = f"vul guard 拦截：{reason}"
    if detail:
        msg += f"\n被拦截内容：{detail[:300]}"
    sys.stderr.write(msg + "\n")
    return 2


def _protected_config_paths():
    hook_dir = os.path.dirname(os.path.abspath(__file__))
    plugin_root = os.path.dirname(hook_dir)
    xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(
        os.path.expanduser("~"), ".config")
    paths = [
        os.path.join(plugin_root, "config.json"),
        os.path.join(xdg, "vul", "config.json"),
    ]
    extra = os.environ.get("VUL_CONFIG")
    if extra:
        paths.append(os.path.expanduser(extra))
    return {os.path.realpath(p) for p in paths}


def _is_protected_config_path(path):
    try:
        real = os.path.realpath(os.path.abspath(os.path.expanduser(path)))
    except Exception:
        return False
    return real in _protected_config_paths()


def _tokenize(cmd):
    """Return (tokens, normalized_text). Quoted/composed words are expanded so
    nested `bash -c 'docker run ...'` strings are inspected too. Falls back to
    quote stripping if the command contains shell constructs shlex cannot parse
    (e.g. heredocs with unmatched apostrophes)."""
    try:
        lx = shlex.shlex(cmd, posix=True, punctuation_chars=";&|()<>")
        lx.whitespace_split = True
        lx.commenters = ""
        tokens = list(lx)
    except ValueError:
        unescaped = re.sub(r"\\(.)", r"\1", cmd)
        unescaped = re.sub(r"[\"']", " ", unescaped)
        tokens = unescaped.split()
    expanded = []

    def expand(items, depth):
        for item in items:
            if depth < 3 and any(ch.isspace() for ch in item):
                try:
                    sub = shlex.split(item, posix=True)
                except ValueError:
                    sub = []
                if len(sub) > 1:
                    expand(sub, depth + 1)
                    continue
            expanded.append(item)

    expand(tokens, 0)
    return expanded, " ".join(expanded)


def _unsafe_mount_spec(spec):
    """Return a block reason if a docker -v/--volume/--mount spec exposes one
    of the sensitive host paths, else None."""
    if not spec:
        return None
    if "docker.sock" in spec:
        return "禁止挂载 docker.sock（容器可控制宿主 Docker）"
    src = ""
    if "source=" in spec or "src=" in spec or spec.startswith("type="):
        # --mount form: type=bind,source=/...,target=/...,...
        for part in spec.split(","):
            if part.startswith("source="):
                src = part[len("source="):]
                break
            if part.startswith("src="):
                src = part[len("src="):]
                break
        if not src:
            return None  # tmpfs / named-volume mount without a host source
    else:
        src = spec.split(":", 1)[0]
    if not src:
        return None
    # Docker treats a source without path separators as a named volume, safe.
    is_path = (
        src.startswith("/") or src.startswith("~") or src.startswith("$")
        or "/" in src or src in (".", "..")
    )
    if not is_path:
        return None
    if src in ("/", "~", "$HOME", "${HOME}", "/root"):
        return f"禁止挂载敏感宿主路径: {src}"
    if "/../" in src or src.startswith("../") or src == "..":
        return f"禁止挂载含 .. 的宿主路径: {src}"
    for prefix in (
        "/etc", "/proc", "/sys", "/dev", "/boot", "/run", "/var/run",
        "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var/lib/docker",
    ):
        if src == prefix or src.startswith(prefix + "/"):
            return f"禁止挂载系统目录: {src}"
    for pref in ("/root/.ssh", "/root/.docker", "/root/.aws", "/root/.config"):
        if src == pref or src.startswith(pref + "/"):
            return f"禁止挂载敏感宿主路径: {src}"
    for hp in ("~", "$HOME", "${HOME}"):
        for sub in (".ssh", ".docker", ".aws", ".config", ".gnupg"):
            if src == hp + "/" + sub or src.startswith(hp + "/" + sub + "/"):
                return f"禁止挂载敏感宿主路径: {src}"
    return None


def _check_docker_tokens(tokens):
    """Inspect docker run/create flags in token form (handles quoting and
    nested-shell strings after expansion)."""
    i, n = 0, len(tokens)
    while i < n:
        tok = tokens[i]
        if os.path.basename(tok) != "docker":
            i += 1
            continue
        j = i + 1
        while j < n and tokens[j] not in SEP_TOKENS:
            t = tokens[j]
            if t in ("-H", "--host", "--context", "-c", "--config", "-l",
                     "--log-level", "--tlscacert", "--tlscert", "--tlskey"):
                j += 2
                continue
            if t in ("-D", "--debug", "--tls", "--tlsverify"):
                j += 1
                continue
            if t.startswith("-"):
                j += 1
                continue
            break
        if j >= n or tokens[j] not in ("run", "create"):
            i += 1
            continue
        k = j + 1
        while k < n and tokens[k] not in SEP_TOKENS:
            t = tokens[k]
            nxt = tokens[k + 1] if k + 1 < n else ""
            if t in ("-v", "--volume"):
                if nxt:
                    reason = _unsafe_mount_spec(nxt)
                    if reason:
                        return reason
                    k += 2
                    continue
                k += 1
                continue
            if t.startswith("--volume="):
                reason = _unsafe_mount_spec(t.split("=", 1)[1])
                if reason:
                    return reason
                k += 1
                continue
            if t.startswith("-") and not t.startswith("--") and "v" in t[1:]:
                if nxt:
                    reason = _unsafe_mount_spec(nxt)
                    if reason:
                        return reason
                    k += 2
                    continue
                k += 1
                continue
            if t == "--mount":
                if nxt:
                    reason = _unsafe_mount_spec(nxt)
                    if reason:
                        return reason
                    k += 2
                    continue
                k += 1
                continue
            if t.startswith("--mount="):
                reason = _unsafe_mount_spec(t.split("=", 1)[1])
                if reason:
                    return reason
                k += 1
                continue
            if t == "--privileged" or t.startswith("--privileged="):
                if not (t.startswith("--privileged=")
                        and t.split("=", 1)[1].lower() in ("false", "0")):
                    return "禁止 --privileged（容器提权/宿主访问）"
                k += 1
                continue
            if t == "--cap-add" or t.startswith("--cap-add="):
                return "禁止 --cap-add（额外内核能力）"
            if t == "--device" or t.startswith("--device="):
                return "禁止 --device（挂载宿主设备）"
            if t in ("--pid", "--ipc", "--uts", "--userns", "--cgroupns"):
                if nxt.lower() == "host" or "$" in nxt or "`" in nxt:
                    return f"禁止 {t} 使用 host/动态值（宿主命名空间）"
                k += 2
                continue
            matched = False
            for flag in ("pid", "ipc", "uts", "userns", "cgroupns"):
                pref = "--" + flag + "="
                if t.startswith(pref):
                    v = t[len(pref):]
                    if v.lower() == "host" or "$" in v or "`" in v:
                        return f"禁止 --{flag} 使用 host/动态值（宿主命名空间）"
                    matched = True
                    break
            if matched:
                k += 1
                continue
            if t in ("--network", "--net"):
                if nxt.lower() == "host" or "$" in nxt or "`" in nxt:
                    return ("禁止 --network host 或动态值"
                            "（会污染宿主网络；用默认 bridge + -P/-p 映射端口）")
                k += 2
                continue
            if t.startswith("--network=") or t.startswith("--net="):
                v = t.split("=", 1)[1]
                if v.lower() == "host" or "$" in v or "`" in v:
                    return ("禁止 --network host 或动态值"
                            "（会污染宿主网络；用默认 bridge + -P/-p 映射端口）")
                k += 1
                continue
            k += 1
        i = k
    return None


RULES = [
    (r"(?:^|\s)--net(?:work)?(?:=|\s+)host\b",
     "禁止 --network host（会污染宿主网络；用默认 bridge + -P/-p 映射端口）"),
    (r"(?:^|\s)--net(?:work)?(?:=|\s+)[^\s]*(?:\$|`)",
     "禁止 --network 使用动态值（无法静态验证）"),
    (r"(?:^|\s)--privileged(?=\s|=|$)",
     "禁止 --privileged（容器提权/宿主访问）"),
    (r"(?:^|\s)--cap-add(?=\s|=|$)",
     "禁止 --cap-add（额外内核能力）"),
    (r"(?:^|\s)--device(?=\s|=|$)",
     "禁止 --device（挂载宿主设备）"),
    (r"(?:^|\s)--(?:pid|ipc|uts|userns|cgroupns)(?:=|\s+)(?:host\b|[^\s]*(?:\$|`))",
     "禁止 host 命名空间（--pid/--ipc/--uts/--userns/--cgroupns host）"),
    (r"(?:^|\s)(?:-v(?:\s+|=|(?=/))|--volume(?:\s+|=)|--mount(?:\s+|=))[^\s]*docker\.sock",
     "禁止挂载 docker.sock（容器可控制宿主 Docker）"),
    (r"(?:^|\s)(?:-v(?:\s+|=|(?=/))|--volume(?:\s+|=))(?:(?:~|\$HOME|\$\{HOME\})(?::|/\.(?:ssh|docker|aws|config|gnupg))|/(?:\s|:|$)|/(?:etc|proc|sys|dev|boot|run|var/run|usr|bin|sbin|lib|lib64)(?:/|:|\s|$)|/root(?::|/\.(?:ssh|docker|aws|config)))",
     "禁止挂载宿主敏感路径（run-app.sh 只允许当前工作目录内的普通文件/目录）"),
    (r"\bdocker\s+(?:system|volume|image|container|builder|network|secret|config|plugin)\s+prune\b",
     "禁止 docker prune（破坏性操作；确需清理先向用户确认并由用户执行）"),
    (r"(?:^|[;&|(\n])\s*(?:sudo|doas)(?:\s|$)",
     "不要尝试 sudo/doas；需要 root 的操作交给用户用 `! <命令>` 执行"),
    (r"\b(?:iptables|ip6tables|nft|ufw|firewall-cmd|nmcli|netplan|ifconfig)\b",
     "不得修改宿主网络（iptables/nft/ufw/网卡/nmcli 等）；抓包只用 dumpcap 被动进行"),
    (r"\bip\s+(?:route|ro|link|addr|address)\s+(?:add|del|delete|replace|change|flush|set)\b",
     "不得修改宿主网络（ip route/link/addr 写操作）"),
    (r"\bsysctl\s+-w\b",
     "不得修改宿主内核/网络参数"),
    (r"\bsystemctl\s+(?:start|stop|restart|try-restart|reload|enable|disable|mask|unmask|daemon-reload|edit)\b",
     "不得通过 systemctl 改宿主服务（需要 root 的操作交给用户）"),
    (r"--no-preserve-root\b|\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*(?:/(?:\s|$)|~/|\$HOME(?:\W|$)|\"/\"|'/')",
     "禁止对 / 或 $HOME 执行 rm -r（破坏性操作先确认）"),
    (r"\btcpdump\b",
     "抓包必须用 dumpcap（本流程主机上 tcpdump 缺 CAP_NET_RAW 不可用）"),
    (r"CAPTURE_STATE_DIR\s*=\s*/tmp(?:/|\b)",
     "抓包状态不得放 /tmp（放到 ~/.cache/vuln-repro-capture/，见 WORKFLOW）"),
    (r"(?:>|tee\s+|cp\s+|mv\s+|install\s+|sed\s+-i)[^\n]*(?:/etc/(?:docker/daemon\.json|network|sysctl|resolv\.conf|hosts))",
     "不得改宿主网络/Docker 配置（/etc/docker、/etc/network 等）"),
    (r"(?:^|[\s;|&(])(?:VUL_CONFIG|DELIVERY_ALLOW_FORBIDDEN|DELIVERY_ALLOW_TOPSEC)\s*=",
     "禁止在命令里临时覆盖 VUL_CONFIG / DELIVERY_ALLOW_FORBIDDEN（控制面）；由用户预先设置环境变量或使用 ! 命令"),
]

WRITE_INDICATOR = re.compile(
    r"(?:^|[\s;|&(])(?:>>?|\btee\b|\bcp\b|\bmv\b|\bln\b|\binstall\b|\bsed\s+-i|\bperl\s+-i|\btouch\b|\btruncate\b)"
)


def _check_config_command(norm):
    if WRITE_INDICATOR.search(norm):
        if ("/vul/config.json" in norm or "config/vul" in norm
                or "XDG_CONFIG_HOME/vul" in norm):
            return "禁止通过命令修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令"
        if re.search(r"\$\{?CLAUDE_PLUGIN_ROOT\}?/config\.json", norm):
            return "禁止通过命令修改 vul 插件配置（控制面）；请用户手动编辑配置或使用 ! 命令"
        for p in _protected_config_paths():
            if p in norm:
                return "禁止通过命令修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令"
        if re.search(r"(?:>>?|\b(?:tee|cp|mv|ln|install|touch)\b)[^\n;|&]*\$\{?VUL_CONFIG\}?", norm):
            return "禁止通过命令修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令"
    if "open(" in norm and "config.json" in norm and re.search(r"['\"][wax]\+?['\"]", norm):
        return "禁止通过脚本修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令"
    return None


def main():
    try:
        raw = sys.stdin.read()
    except Exception as e:
        return _err(f"读取 hook 输入失败（fail-closed）: {e}")
    try:
        data = json.loads(raw) if raw.strip() else None
    except Exception as e:
        return _err(f"hook 输入不是合法 JSON（fail-closed）: {e}")
    if not isinstance(data, dict):
        return _err("hook 输入必须是 JSON 对象（fail-closed）")
    tool = data.get("tool_name") or data.get("toolName")
    if not isinstance(tool, str) or not tool:
        return _err("hook 输入缺少 tool_name（fail-closed）")
    tool_input = data.get("tool_input")
    if tool_input is None:
        tool_input = data.get("toolInput")
    if not isinstance(tool_input, dict):
        return _err("tool_input 缺失或不是对象（fail-closed）")

    if tool in WRITE_TOOLS:
        path = ""
        for key in ("file_path", "path", "notebook_path"):
            if isinstance(tool_input.get(key), str) and tool_input.get(key).strip():
                path = tool_input[key]
                break
        if not path:
            return _err(f"{tool} 缺少有效文件路径（fail-closed）")
        if _is_protected_config_path(path):
            return _err(
                "禁止 agent 修改 vul 插件/用户配置（控制面）；请用户手动编辑配置或使用 ! 命令",
                path,
            )
        return 0

    if tool != "Bash":
        return 0

    cmd = tool_input.get("command") or tool_input.get("cmd") or ""
    if not isinstance(cmd, str) or not cmd.strip():
        return _err("Bash tool_input.command 缺失或非法（fail-closed）")

    tokens, norm = _tokenize(cmd)

    config_reason = _check_config_command(norm)
    if config_reason:
        return _err(config_reason, cmd)

    for pat, reason in RULES:
        if re.search(pat, norm, re.IGNORECASE | re.MULTILINE):
            return _err(reason, cmd)

    docker_reason = _check_docker_tokens(tokens)
    if docker_reason:
        return _err(docker_reason, cmd)

    return 0


if __name__ == "__main__":
    sys.exit(main())

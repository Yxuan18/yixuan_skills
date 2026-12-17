#!/usr/bin/env python3
"""PreToolUse guard for vul: mechanically blocks the non-negotiable shell red lines.

Reads the hook JSON on stdin. Exit 0 = allow; exit 2 = block (reason on stderr).
This is a guardrail, not a sandbox: it covers the common command forms; the
agent must still follow WORKFLOW.md in spirit.

Red lines enforced:
  - docker run/create with --network host / --net host
  - destructive docker prune commands
  - host network mutation (iptables/nft/ufw/ip route|link|addr set/systemctl changes)
  - sudo (root operations are handed to the user via `! <command>`)
  - rm -rf on / or $HOME / --no-preserve-root
  - tcpdump (must use dumpcap on hosts without CAP_NET_RAW)
  - capturing state under /tmp
"""
import json
import re
import sys

RULES = [
    (r"--network(?:=|\s+)host\b|--net(?:=|\s+)host\b",
     "禁止 --network host（会污染宿主网络；用默认 bridge + -P/-p 映射端口）"),
    (r"\bdocker\s+(?:system|volume|image|container|builder|network|secret|config|plugin)\s+prune\b",
     "禁止 docker prune（破坏性操作；确需清理先向用户确认并由用户执行）"),
    (r"(?:^|[;&|\n]\s*)\s*(?:sudo|doas)(?:\s|$)",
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
]


def main():
    try:
        raw = sys.stdin.read()
        data = json.loads(raw) if raw.strip() else {}
    except Exception:
        return 0
    tool = data.get("tool_name") or data.get("toolName") or ""
    if tool and tool != "Bash":
        return 0
    tool_input = data.get("tool_input") or data.get("toolInput") or {}
    cmd = ""
    if isinstance(tool_input, dict):
        cmd = tool_input.get("command") or tool_input.get("cmd") or ""
    if not isinstance(cmd, str) or not cmd.strip():
        return 0
    for pat, reason in RULES:
        if re.search(pat, cmd, re.IGNORECASE | re.MULTILINE):
            sys.stderr.write(f"vul guard 拦截：{reason}\n被拦截命令：{cmd[:300]}\n")
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

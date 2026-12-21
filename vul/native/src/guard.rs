use crate::util::{expanduser, find_plugin_root, home_dir, path_within, realpath_lossy};
use fancy_regex::Regex;
use serde_json::Value;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const WRITE_TOOLS: &[&str] = &["Write", "Edit", "MultiEdit", "NotebookEdit"];

fn is_sep(tok: &str) -> bool {
    matches!(tok, ";" | "&&" | "||" | "|" | "&" | "(" | ")" | "\n")
}

fn err(reason: &str, detail: &str) -> i32 {
    let mut msg = format!("vul guard 拦截：{}", reason);
    if !detail.is_empty() {
        let cut: String = detail.chars().take(300).collect();
        msg.push_str(&format!("\n被拦截内容：{}", cut));
    }
    eprintln!("{}", msg);
    2
}

fn tokenize_internal(cmd: &str, emit_newline: bool) -> Result<Vec<String>, ()> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0usize;
    let n = chars.len();
    let mut tokens: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut pending_newline = false;

    let flush = |tokens: &mut Vec<String>, word: &mut String, started: &mut bool| {
        if *started {
            tokens.push(std::mem::take(word));
            *started = false;
        }
    };

    while i < n {
        let c = chars[i];
        if c == '\n' && emit_newline {
            flush(&mut tokens, &mut word, &mut started);
            if !pending_newline && tokens.last().map(|s| s.as_str()) != Some("\n") {
                tokens.push("\n".to_string());
            }
            pending_newline = true;
            i += 1;
            continue;
        }
        if matches!(c, ' ' | '\t' | '\r' | '\n') {
            flush(&mut tokens, &mut word, &mut started);
            i += 1;
            continue;
        }
        pending_newline = false;
        if matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>') {
            flush(&mut tokens, &mut word, &mut started);
            let mut op = String::new();
            while i < n && matches!(chars[i], ';' | '&' | '|' | '(' | ')' | '<' | '>') {
                op.push(chars[i]);
                i += 1;
            }
            tokens.push(op);
            continue;
        }
        if c == '\\' {
            if i + 1 < n {
                started = true;
                let nxt = chars[i + 1];
                if nxt == '\n' {
                    i += 2;
                    continue;
                }
                word.push(nxt);
                i += 2;
            } else {
                started = true;
                i += 1;
            }
            continue;
        }
        if c == '\'' {
            started = true;
            i += 1;
            let mut closed = false;
            while i < n {
                if chars[i] == '\'' {
                    closed = true;
                    i += 1;
                    break;
                }
                word.push(chars[i]);
                i += 1;
            }
            if !closed {
                return Err(());
            }
            continue;
        }
        if c == '"' {
            started = true;
            i += 1;
            let mut closed = false;
            while i < n {
                let ch = chars[i];
                if ch == '"' {
                    closed = true;
                    i += 1;
                    break;
                }
                if ch == '\\' && i + 1 < n && matches!(chars[i + 1], '"' | '\\') {
                    word.push(chars[i + 1]);
                    i += 2;
                } else {
                    word.push(ch);
                    i += 1;
                }
            }
            if !closed {
                return Err(());
            }
            continue;
        }
        started = true;
        word.push(c);
        i += 1;
    }
    flush(&mut tokens, &mut word, &mut started);
    Ok(tokens)
}

fn fallback_tokenize(cmd: &str) -> Vec<String> {
    let chars: Vec<char> = cmd.chars().collect();
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            word.push(chars[i + 1]);
            i += 2;
            continue;
        }
        if c == '\n' {
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
            if tokens.last().map(|s| s.as_str()) != Some("\n") {
                tokens.push("\n".to_string());
            }
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
            i += 1;
            continue;
        }
        word.push(c);
        i += 1;
    }
    if !word.is_empty() {
        tokens.push(word);
    }
    tokens
}

fn expand_tokens(items: Vec<String>, out: &mut Vec<String>, depth: usize) {
    for item in items {
        if depth < 3 && item.chars().any(|ch| ch.is_whitespace()) {
            if let Ok(sub) = tokenize_internal(&item, true) {
                if sub.len() > 1 {
                    expand_tokens(sub, out, depth + 1);
                    continue;
                }
            }
        }
        out.push(item);
    }
}

pub fn tokenize(cmd: &str) -> (Vec<String>, String) {
    let tokens = match tokenize_internal(cmd, true) {
        Ok(t) => t,
        Err(_) => fallback_tokenize(cmd),
    };
    let mut expanded = Vec::new();
    expand_tokens(tokens, &mut expanded, 0);
    let norm = expanded.join(" ");
    (expanded, norm)
}

fn unsafe_mount_spec(spec: &str) -> Option<&'static str> {
    if spec.is_empty() {
        return None;
    }
    if spec.contains("docker.sock") {
        return Some("禁止挂载 docker.sock（容器可控制宿主 Docker）");
    }
    let src: String;
    if spec.contains("source=") || spec.contains("src=") || spec.starts_with("type=") {
        let mut found = String::new();
        for part in spec.split(',') {
            if let Some(v) = part.strip_prefix("source=") {
                found = v.to_string();
                break;
            }
            if let Some(v) = part.strip_prefix("src=") {
                found = v.to_string();
                break;
            }
        }
        if found.is_empty() {
            return None;
        }
        src = found;
    } else {
        src = spec.split(':').next().unwrap_or("").to_string();
    }
    if src.is_empty() {
        return None;
    }
    let is_path = src.starts_with('/')
        || src.starts_with('~')
        || src.starts_with('$')
        || src.contains('/')
        || src == "."
        || src == "..";
    if !is_path {
        return None;
    }
    if matches!(src.as_str(), "/" | "~" | "$HOME" | "${HOME}" | "/root") {
        return Some(match src.as_str() {
            "/" => "禁止挂载敏感宿主路径: /",
            "~" => "禁止挂载敏感宿主路径: ~",
            "$HOME" => "禁止挂载敏感宿主路径: $HOME",
            "${HOME}" => "禁止挂载敏感宿主路径: ${HOME}",
            _ => "禁止挂载敏感宿主路径: /root",
        });
    }
    if src.contains("/../") || src.starts_with("../") || src == ".." {
        return Some("禁止挂载含 .. 的宿主路径");
    }
    for prefix in [
        "/etc", "/proc", "/sys", "/dev", "/boot", "/run", "/var/run", "/usr", "/bin",
        "/sbin", "/lib", "/lib64", "/var/lib/docker",
    ] {
        if src == prefix || src.starts_with(&format!("{}/", prefix)) {
            return Some("禁止挂载系统目录");
        }
    }
    for pref in ["/root/.ssh", "/root/.docker", "/root/.aws", "/root/.config"] {
        if src == pref || src.starts_with(&format!("{}/", pref)) {
            return Some("禁止挂载敏感宿主路径");
        }
    }
    for hp in ["~", "$HOME", "${HOME}"] {
        for sub in [".ssh", ".docker", ".aws", ".config", ".gnupg"] {
            let pref = format!("{}/{}", hp, sub);
            if src == pref || src.starts_with(&format!("{}/", pref)) {
                return Some("禁止挂载敏感宿主路径");
            }
        }
    }
    None
}

fn basename(tok: &str) -> &str {
    tok.rsplit('/').next().unwrap_or(tok)
}

fn check_docker_tokens(tokens: &[String]) -> Option<String> {
    let n = tokens.len();
    let mut i = 0usize;
    while i < n {
        if basename(&tokens[i]) != "docker" {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < n && !is_sep(&tokens[j]) {
            let t = tokens[j].as_str();
            if matches!(
                t,
                "-H" | "--host" | "--context" | "-c" | "--config" | "-l" | "--log-level"
                    | "--tlscacert" | "--tlscert" | "--tlskey"
            ) {
                j += 2;
                continue;
            }
            if matches!(t, "-D" | "--debug" | "--tls" | "--tlsverify") {
                j += 1;
                continue;
            }
            if t.starts_with('-') {
                j += 1;
                continue;
            }
            break;
        }
        if j >= n || !matches!(tokens[j].as_str(), "run" | "create") {
            i += 1;
            continue;
        }
        let mut k = j + 1;
        while k < n && !is_sep(&tokens[k]) {
            let t = tokens[k].as_str();
            let nxt = tokens.get(k + 1).map(|s| s.as_str()).unwrap_or("");
            if matches!(t, "-v" | "--volume") {
                if !nxt.is_empty() {
                    if let Some(reason) = unsafe_mount_spec(nxt) {
                        return Some(reason.to_string());
                    }
                    k += 2;
                    continue;
                }
                k += 1;
                continue;
            }
            if let Some(v) = t.strip_prefix("--volume=") {
                if let Some(reason) = unsafe_mount_spec(v) {
                    return Some(reason.to_string());
                }
                k += 1;
                continue;
            }
            if t.starts_with('-') && !t.starts_with("--") && t[1..].contains('v') {
                if !nxt.is_empty() {
                    if let Some(reason) = unsafe_mount_spec(nxt) {
                        return Some(reason.to_string());
                    }
                    k += 2;
                    continue;
                }
                k += 1;
                continue;
            }
            if t == "--mount" {
                if !nxt.is_empty() {
                    if let Some(reason) = unsafe_mount_spec(nxt) {
                        return Some(reason.to_string());
                    }
                    k += 2;
                    continue;
                }
                k += 1;
                continue;
            }
            if let Some(v) = t.strip_prefix("--mount=") {
                if let Some(reason) = unsafe_mount_spec(v) {
                    return Some(reason.to_string());
                }
                k += 1;
                continue;
            }
            if t == "--privileged" || t.starts_with("--privileged=") {
                let falsey = t
                    .strip_prefix("--privileged=")
                    .map(|v| matches!(v.to_ascii_lowercase().as_str(), "false" | "0"))
                    .unwrap_or(false);
                if !falsey {
                    return Some("禁止 --privileged（容器提权/宿主访问）".to_string());
                }
                k += 1;
                continue;
            }
            if t == "--cap-add" || t.starts_with("--cap-add=") {
                return Some("禁止 --cap-add（额外内核能力）".to_string());
            }
            if t == "--device" || t.starts_with("--device=") {
                return Some("禁止 --device（挂载宿主设备）".to_string());
            }
            if matches!(t, "--pid" | "--ipc" | "--uts" | "--userns" | "--cgroupns") {
                let nl = nxt.to_ascii_lowercase();
                if nl == "host" || nxt.contains('$') || nxt.contains('`') {
                    return Some(format!(
                        "禁止 {} 使用 host/动态值（宿主命名空间）",
                        t
                    ));
                }
                k += 2;
                continue;
            }
            let mut matched = false;
            for flag in ["pid", "ipc", "uts", "userns", "cgroupns"] {
                let pref = format!("--{}=", flag);
                if let Some(v) = t.strip_prefix(&pref) {
                    let vl = v.to_ascii_lowercase();
                    if vl == "host" || v.contains('$') || v.contains('`') {
                        return Some(format!("禁止 --{} 使用 host/动态值（宿主命名空间）", flag));
                    }
                    matched = true;
                    break;
                }
            }
            if matched {
                k += 1;
                continue;
            }
            if matches!(t, "--network" | "--net") {
                let nl = nxt.to_ascii_lowercase();
                if nl == "host" || nxt.contains('$') || nxt.contains('`') {
                    return Some(
                        "禁止 --network host 或动态值（会污染宿主网络；用默认 bridge + -P/-p 映射端口）"
                            .to_string(),
                    );
                }
                k += 2;
                continue;
            }
            if let Some(v) = t
                .strip_prefix("--network=")
                .or_else(|| t.strip_prefix("--net="))
            {
                let vl = v.to_ascii_lowercase();
                if vl == "host" || v.contains('$') || v.contains('`') {
                    return Some(
                        "禁止 --network host 或动态值（会污染宿主网络；用默认 bridge + -P/-p 映射端口）"
                            .to_string(),
                    );
                }
                k += 1;
                continue;
            }
            k += 1;
        }
        i = k;
    }
    None
}

static RULES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    let raw: Vec<(&str, &str)> = vec![
        (
            r"(?:^|\s)--net(?:work)?(?:=|\s+)host\b",
            "禁止 --network host（会污染宿主网络；用默认 bridge + -P/-p 映射端口）",
        ),
        (
            r"(?:^|\s)--net(?:work)?(?:=|\s+)[^\s]*(?:\$|`)",
            "禁止 --network 使用动态值（无法静态验证）",
        ),
        (
            r"(?:^|\s)--privileged(?=\s|=|$)",
            "禁止 --privileged（容器提权/宿主访问）",
        ),
        (
            r"(?:^|\s)--cap-add(?=\s|=|$)",
            "禁止 --cap-add（额外内核能力）",
        ),
        (
            r"(?:^|\s)--device(?=\s|=|$)",
            "禁止 --device（挂载宿主设备）",
        ),
        (
            r"(?:^|\s)--(?:pid|ipc|uts|userns|cgroupns)(?:=|\s+)(?:host\b|[^\s]*(?:\$|`))",
            "禁止 host 命名空间（--pid/--ipc/--uts/--userns/--cgroupns host）",
        ),
        (
            r"(?:^|\s)(?:-v(?:\s+|=|(?=/))|--volume(?:\s+|=)|--mount(?:\s+|=))[^\s]*docker\.sock",
            "禁止挂载 docker.sock（容器可控制宿主 Docker）",
        ),
        (
            r#"(?:^|\s)(?:-v(?:\s+|=|(?=/))|--volume(?:\s+|=))(?:(?:~|\$HOME|\$\{HOME\})(?::|/\.(?:ssh|docker|aws|config|gnupg))|/(?:\s|:|$)|/(?:etc|proc|sys|dev|boot|run|var/run|usr|bin|sbin|lib|lib64)(?:/|:|\s|$)|/root(?::|/\.(?:ssh|docker|aws|config)))"#,
            "禁止挂载宿主敏感路径（run-app.sh 只允许当前工作目录内的普通文件/目录）",
        ),
        (
            r"\bdocker\s+(?:system|volume|image|container|builder|network|secret|config|plugin)\s+prune\b",
            "禁止 docker prune（破坏性操作；确需清理先向用户确认并由用户执行）",
        ),
        (
            r"(?:^|[;&|(\n])\s*(?:sudo|doas)(?:\s|$)",
            "不要尝试 sudo/doas；需要 root 的操作交给用户用 `! <命令>` 执行",
        ),
        (
            r"\b(?:iptables|ip6tables|nft|ufw|firewall-cmd|nmcli|netplan|ifconfig)\b",
            "不得修改宿主网络（iptables/nft/ufw/网卡/nmcli 等）；抓包只用 dumpcap 被动进行",
        ),
        (
            r"\bip\s+(?:route|ro|link|addr|address)\s+(?:add|del|delete|replace|change|flush|set)\b",
            "不得修改宿主网络（ip route/link/addr 写操作）",
        ),
        (
            r"\bsysctl\s+-w\b",
            "不得修改宿主内核/网络参数",
        ),
        (
            r"\bsystemctl\s+(?:start|stop|restart|try-restart|reload|enable|disable|mask|unmask|daemon-reload|edit)\b",
            "不得通过 systemctl 改宿主服务（需要 root 的操作交给用户）",
        ),
        (
            r#"--no-preserve-root\b|\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*(?:/(?:\s|$)|~/|\$HOME(?:\W|$)|"/"|'/')"#,
            "禁止对 / 或 $HOME 执行 rm -r（破坏性操作先确认）",
        ),
        (
            r"\btcpdump\b",
            "抓包必须用 dumpcap（本流程主机上 tcpdump 缺 CAP_NET_RAW 不可用）",
        ),
        (
            r"CAPTURE_STATE_DIR\s*=\s*/tmp(?:/|\b)",
            "抓包状态不得放 /tmp（放到 ~/.cache/vuln-repro-capture/，见 WORKFLOW）",
        ),
        (
            r"(?:>|tee\s+|cp\s+|mv\s+|install\s+|sed\s+-i)[^\n]*(?:/etc/(?:docker/daemon\.json|network|sysctl|resolv\.conf|hosts))",
            "不得改宿主网络/Docker 配置（/etc/docker、/etc/network 等）",
        ),
        (
            r"(?:^|[\s;|&(])(?:VUL_CONFIG|DELIVERY_ALLOW_FORBIDDEN|DELIVERY_ALLOW_TOPSEC)\s*=",
            "禁止在命令里临时覆盖 VUL_CONFIG / DELIVERY_ALLOW_FORBIDDEN（控制面）；由用户预先设置环境变量或使用 ! 命令",
        ),
    ];
    raw.into_iter()
        .map(|(pat, reason)| {
            let re = Regex::new(&format!("(?im){}", pat)).unwrap_or_else(|e| {
                panic!("invalid guard regex {}: {}", pat, e);
            });
            (re, reason)
        })
        .collect()
});

static WRITE_INDICATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[\s;|&(])(?:>>?|\btee\b|\bcp\b|\bmv\b|\bln\b|\binstall\b|\bsed\s+-i|\bperl\s+-i|\btouch\b|\btruncate\b)").unwrap()
});
static PLUGIN_CONFIG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{?CLAUDE_PLUGIN_ROOT\}?/config\.json").unwrap());
static VUL_CONFIG_WRITE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:>>?|\b(?:tee|cp|mv|ln|install|touch)\b)[^\n;|&]*\$\{?VUL_CONFIG\}?").unwrap()
});
static OPEN_WRITE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['\"][wax]\+?['\"]"#).unwrap());
static SCOPE_INLINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[\s;|&(])(?:python[0-9.]*|node|ruby|perl|php)\s+(?:-c|-e|-r|--eval|-m)(?:\s|$)|(?:^|[\s;|&(])python[0-9.]*\s+-(?:\s|$)",
    )
    .unwrap()
});
static SCOPE_SENSITIVE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:^|[\s/'\"])(?:(?:~|\$HOME|\$\{HOME\})?/?(?:\.ssh|\.aws|\.gnupg)(?:/|\b)|(?:~|\$HOME|\$\{HOME\})/\.docker(?:/|\b)|(?:~|\$HOME|\$\{HOME\})/\.config/vul(?:/|\b)|/etc/(?:shadow|gshadow|sudoers)(?:/|\b)|/proc/(?:self|\d+)/environ\b|id_rsa\b)"#,
    )
    .unwrap()
});
static SCOPE_GIT_REMOTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bgit\s+(?:clone|fetch|pull|push|ls-remote|remote)\b").unwrap()
});
static SCOPE_PYTHON_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^python(?:[0-9]+(?:\.[0-9]+)*)?$").unwrap());
static SCOPE_WRITE_SCOPE_1: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:>>?|\btee\b)\s*(?:-[A-Za-z]+\s+)*['\"]?[^\s'\"|;&]*(?:hunt/)?scope\.json\b"#).unwrap()
});
static SCOPE_WRITE_SCOPE_2: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:cp|mv|ln|install|dd|truncate|touch|sed\s+-i|perl\s+-i|patch)\b[^\n;&|]*(?:hunt/)?scope\.json\b").unwrap()
});
static SCOPE_WRITE_SCOPE_3: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"open\([^)]*scope\.json[^)]*['\"][wax]"#).unwrap());
static NUM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^-?\d+$").unwrap());
static ASSIGN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").unwrap());

fn protected_config_paths(plugin_root: &Path) -> Vec<String> {
    let mut paths: Vec<PathBuf> = vec![plugin_root.join("config.json")];
    let xdg = env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"));
    paths.push(xdg.join("vul").join("config.json"));
    if let Ok(extra) = env::var("VUL_CONFIG") {
        if !extra.is_empty() {
            paths.push(expanduser(&extra));
        }
    }
    paths
        .into_iter()
        .map(|p| realpath_lossy(&p).to_string_lossy().to_string())
        .collect()
}

fn is_protected_config_path(path: &str, plugin_root: &Path) -> bool {
    let real = realpath_lossy(&expanduser(path)).to_string_lossy().to_string();
    protected_config_paths(plugin_root).iter().any(|p| p == &real)
}

fn check_config_command(norm: &str, plugin_root: &Path) -> Option<&'static str> {
    if WRITE_INDICATOR.is_match(norm).unwrap_or(true) {
        if norm.contains("/vul/config.json")
            || norm.contains("config/vul")
            || norm.contains("XDG_CONFIG_HOME/vul")
        {
            return Some("禁止通过命令修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令");
        }
        if PLUGIN_CONFIG_RE.is_match(norm).unwrap_or(true) {
            return Some("禁止通过命令修改 vul 插件配置（控制面）；请用户手动编辑配置或使用 ! 命令");
        }
        for p in protected_config_paths(plugin_root) {
            if norm.contains(&p) {
                return Some("禁止通过命令修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令");
            }
        }
        if VUL_CONFIG_WRITE_RE.is_match(norm).unwrap_or(true) {
            return Some("禁止通过命令修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令");
        }
    }
    if norm.contains("open(")
        && norm.contains("config.json")
        && OPEN_WRITE_RE.is_match(norm).unwrap_or(true)
    {
        return Some("禁止通过脚本修改 vul 配置（控制面）；请用户手动编辑配置或使用 ! 命令");
    }
    None
}

struct Scope {
    path: PathBuf,
    project_root: PathBuf,
    cwd: PathBuf,
    allowed_hosts: Vec<String>,
    allowed_ports: Vec<i64>,
    allowed_schemes: Vec<String>,
    allowed_read_roots: Vec<String>,
}

struct ScopeCtx {
    active: bool,
    ctx: Option<Scope>,
    error: Option<String>,
}

fn load_scope(path: &Path) -> Result<Scope, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("cannot read scope file {}: {}", path.display(), e))?;
    let data: Value = serde_json::from_str(&text)
        .map_err(|e| format!("scope file is not valid JSON: {}", e))?;
    let obj = data
        .as_object()
        .ok_or_else(|| "scope must be a JSON object".to_string())?;
    if obj.get("authorization_confirmed") != Some(&Value::Bool(true)) {
        return Err("authorization_confirmed must be true".to_string());
    }
    let hosts_val = obj
        .get("allowed_hosts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "allowed_hosts must be a non-empty list of strings".to_string())?;
    if hosts_val.is_empty() {
        return Err("allowed_hosts must be a non-empty list of strings".to_string());
    }
    let mut allowed_hosts = Vec::new();
    for h in hosts_val {
        let s = h
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "allowed_hosts must be a non-empty list of strings".to_string())?;
        let n = s.trim().to_ascii_lowercase();
        let n = n
            .trim_matches('.')
            .trim_matches('[')
            .trim_matches(']')
            .to_string();
        allowed_hosts.push(n);
    }
    let ports_val = obj
        .get("allowed_ports")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "allowed_ports must be a non-empty list of integers".to_string())?;
    if ports_val.is_empty() {
        return Err("allowed_ports must be a non-empty list of integers".to_string());
    }
    let mut allowed_ports = Vec::new();
    for p in ports_val {
        let n = p
            .as_i64()
            .ok_or_else(|| format!("invalid allowed_ports entry: {}", p))?;
        if !(1..=65535).contains(&n) {
            return Err(format!("invalid allowed_ports entry: {}", p));
        }
        if allowed_ports.contains(&n) {
            return Err("allowed_ports contains duplicates".to_string());
        }
        allowed_ports.push(n);
    }
    let allowed_schemes = match obj.get("allowed_schemes") {
        None => vec!["http".to_string(), "https".to_string()],
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                "allowed_schemes must be a non-empty subset of http/https".to_string()
            })?;
            if arr.is_empty() {
                return Err(
                    "allowed_schemes must be a non-empty subset of http/https".to_string(),
                );
            }
            let mut out = Vec::new();
            for s in arr {
                let ss = s
                    .as_str()
                    .ok_or_else(|| {
                        "allowed_schemes must be a non-empty subset of http/https".to_string()
                    })?
                    .to_ascii_lowercase();
                if !matches!(ss.as_str(), "http" | "https") {
                    return Err(
                        "allowed_schemes must be a non-empty subset of http/https".to_string(),
                    );
                }
                if !out.contains(&ss) {
                    out.push(ss);
                }
            }
            out.sort_by_key(|s| if s == "http" { 0 } else { 1 });
            out
        }
    };
    let allowed_read_roots = match obj.get("allowed_read_roots") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.as_array().ok_or_else(|| {
                "allowed_read_roots must be a list of non-empty strings".to_string()
            })?;
            let mut out = Vec::new();
            for r in arr {
                let s = r
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        "allowed_read_roots must be a list of non-empty strings".to_string()
                    })?;
                out.push(s.to_string());
            }
            out
        }
    };
    if let Some(rl) = obj.get("max_requests_per_minute") {
        if !rl.is_null() {
            let n = rl.as_i64().ok_or_else(|| {
                "max_requests_per_minute must be an integer 1-6000".to_string()
            })?;
            if !(1..=6000).contains(&n) {
                return Err(
                    "max_requests_per_minute must be an integer 1-6000".to_string(),
                );
            }
        }
    }
    let resolved = realpath_lossy(path);
    let project_root = if resolved
        .parent()
        .and_then(|p| p.file_name())
        .map(|n| n == "hunt")
        .unwrap_or(false)
    {
        resolved
            .parent()
            .and_then(|p| p.parent())
            .unwrap_or(Path::new("/"))
            .to_path_buf()
    } else {
        resolved
            .parent()
            .unwrap_or(Path::new("/"))
            .to_path_buf()
    };
    Ok(Scope {
        path: resolved,
        project_root,
        cwd: env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        allowed_hosts,
        allowed_ports,
        allowed_schemes,
        allowed_read_roots,
    })
}

fn scope_context(data: &Value) -> ScopeCtx {
    let cwd_s = data
        .get("cwd")
        .or_else(|| data.get("working_directory"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .to_string_lossy()
                .to_string()
        });
    let cwd = realpath_lossy(&expanduser(&cwd_s));
    let mut cur = cwd.clone();
    let mut found: Option<PathBuf> = None;
    loop {
        let cand = cur.join("hunt").join("scope.json");
        if cand.is_file() {
            found = Some(cand);
            break;
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p.to_path_buf(),
            _ => break,
        }
    }
    let Some(found) = found else {
        return ScopeCtx {
            active: false,
            ctx: None,
            error: None,
        };
    };
    match load_scope(&found) {
        Ok(mut sc) => {
            sc.cwd = cwd;
            ScopeCtx {
                active: true,
                ctx: Some(sc),
                error: None,
            }
        }
        Err(e) => ScopeCtx {
            active: true,
            ctx: None,
            error: Some(format!("hunt scope invalid: {}", e)),
        },
    }
}

fn host_allowed(host: &str, allowed: &[String]) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_matches('.').trim_matches('[').trim_matches(']');
    for pattern in allowed {
        let p = pattern.trim().to_ascii_lowercase();
        let p = p.trim_matches('.').trim_matches('[').trim_matches(']');
        if p == h {
            return true;
        }
        if let Some(suf) = p.strip_prefix("*.") {
            if h.ends_with(&format!(".{}", suf)) && h != suf {
                return true;
            }
        }
    }
    false
}

fn validate_url(url: &str, sc: &Scope) -> Result<(), String> {
    if url.trim().is_empty() {
        return Err("URL must be a non-empty string".to_string());
    }
    for ch in url.chars() {
        if ch.is_whitespace() || (ch as u32) < 0x20 {
            return Err("URL contains whitespace/control characters".to_string());
        }
    }
    let Some(pos) = url.find("://") else {
        return Err("scheme (none) is not allowed".to_string());
    };
    let scheme = url[..pos].to_ascii_lowercase();
    if !sc.allowed_schemes.iter().any(|s| s == &scheme) {
        return Err(format!(
            "scheme {} is not allowed",
            if scheme.is_empty() { "(none)" } else { &scheme }
        ));
    }
    let rest = &url[pos + 3..];
    let authority = rest
        .split(|c| c == '/' || c == '?' || c == '#')
        .next()
        .unwrap_or("");
    if authority.contains('@') {
        return Err("userinfo in URL is not allowed; pass credentials via header/env".to_string());
    }
    let (host, port_opt): (String, Option<i64>) = if authority.starts_with('[') {
        let end = authority
            .find(']')
            .ok_or_else(|| "URL has no host".to_string())?;
        let h = &authority[1..end];
        let after = &authority[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            Some(p.parse::<i64>().map_err(|_| "invalid port".to_string())?)
        } else {
            None
        };
        (h.to_string(), port)
    } else if let Some(idx) = authority.rfind(':') {
        let (h, p) = authority.split_at(idx);
        let ps = &p[1..];
        if ps.is_empty() {
            (h.to_string(), None)
        } else {
            let port = ps
                .parse::<i64>()
                .map_err(|_| format!("invalid port: {}", ps))?;
            (h.to_string(), Some(port))
        }
    } else {
        (authority.to_string(), None)
    };
    if host.is_empty() {
        return Err("URL has no host".to_string());
    }
    if !host_allowed(&host, &sc.allowed_hosts) {
        return Err(format!("host {} is not in allowed_hosts", host));
    }
    let port = port_opt.unwrap_or(if scheme == "https" { 443 } else { 80 });
    if !sc.allowed_ports.contains(&port) {
        return Err(format!("port {} is not in allowed_ports", port));
    }
    Ok(())
}

fn resolve_tool_path(path: &str, ctx: &Scope) -> PathBuf {
    let p = expanduser(path);
    let full = if p.is_absolute() {
        p
    } else {
        ctx.cwd.join(p)
    };
    realpath_lossy(&full)
}

fn check_scope_bash(
    cmd: &str,
    tokens: &[String],
    norm: &str,
    ctx: &Scope,
    plugin_root: &Path,
) -> Option<String> {
    if ctx.path.exists() {
        let writes_scope = SCOPE_WRITE_SCOPE_1.is_match(norm).unwrap_or(true)
            || SCOPE_WRITE_SCOPE_2.is_match(norm).unwrap_or(true)
            || SCOPE_WRITE_SCOPE_3.is_match(norm).unwrap_or(true);
        if writes_scope {
            return Some(
                "hunt/scope.json 创建后禁止由 agent 修改（控制面）；范围变更请用户用 ! 手动编辑"
                    .to_string(),
            );
        }
    }
    if SCOPE_SENSITIVE_RE.is_match(norm).unwrap_or(true)
        || SCOPE_SENSITIVE_RE.is_match(cmd).unwrap_or(true)
    {
        return Some("hunt 模式禁止访问敏感宿主路径（凭据/密钥/系统账户文件）".to_string());
    }
    if SCOPE_INLINE_RE.is_match(norm).unwrap_or(true) {
        return Some(
            "hunt 模式禁止内联脚本执行（python -c / -m 等）；使用固定脚本并遵守 scope"
                .to_string(),
        );
    }
    if SCOPE_GIT_REMOTE_RE.is_match(norm).unwrap_or(true) {
        return Some("hunt 模式禁止 git 远程操作（clone/fetch/pull/push 等）".to_string());
    }
    let kit_scripts = plugin_root.join("kit").join("scripts");
    let n = tokens.len();
    let mut at_cmd = true;
    let mut i = 0usize;
    while i < n {
        let tok = tokens[i].as_str();
        if is_sep(tok) {
            at_cmd = true;
            i += 1;
            continue;
        }
        if at_cmd {
            if ASSIGN_RE.is_match(tok).unwrap_or(false) {
                i += 1;
                continue;
            }
            let base = basename(tok);
            if base == "timeout" {
                i += 1;
                while i < n && tokens[i].starts_with('-') {
                    let opt = tokens[i].as_str();
                    i += 1;
                    if matches!(opt, "-s" | "--signal" | "-k" | "--kill-after") && i < n {
                        i += 1;
                    }
                }
                if i < n {
                    i += 1;
                }
                continue;
            }
            if matches!(
                base,
                "env" | "command" | "nohup" | "time" | "exec" | "nice" | "setsid" | "stdbuf"
            ) {
                i += 1;
                while i < n && tokens[i].starts_with('-') {
                    i += 1;
                }
                if base == "nice" && i < n && NUM_RE.is_match(&tokens[i]).unwrap_or(false) {
                    i += 1;
                }
                continue;
            }
            if matches!(base, "bash" | "sh" | "zsh" | "dash" | "ksh") {
                let mut j = i + 1;
                let mut script_arg: Option<&str> = None;
                while j < n && !is_sep(&tokens[j]) {
                    let arg = tokens[j].as_str();
                    if arg == "-c"
                        || (arg.starts_with('-')
                            && !arg.starts_with("--")
                            && arg[1..].contains('c'))
                    {
                        return Some(
                            "hunt 模式禁止 bash/sh -c（可能绕过 scope 检查）".to_string(),
                        );
                    }
                    if !arg.starts_with('-') && script_arg.is_none() {
                        script_arg = Some(arg);
                    }
                    j += 1;
                }
                let Some(script) = script_arg else {
                    return Some("hunt 模式禁止无脚本 shell 调用".to_string());
                };
                if !path_within(&resolve_tool_path(script, ctx), &kit_scripts) {
                    return Some(
                        "hunt 模式只允许运行插件 kit/scripts 下的固定脚本（禁止执行工作区脚本）"
                            .to_string(),
                    );
                }
                at_cmd = false;
                i += 1;
                continue;
            }
            if SCOPE_PYTHON_RE.is_match(base).unwrap_or(false) {
                let mut j = i + 1;
                let mut script_arg: Option<&str> = None;
                while j < n && !is_sep(&tokens[j]) {
                    let arg = tokens[j].as_str();
                    if matches!(arg, "-c" | "-m" | "-") || arg.starts_with("--eval") {
                        return Some(
                            "hunt 模式禁止内联 python 执行（-c/-m/stdin）".to_string(),
                        );
                    }
                    if !arg.starts_with('-') && script_arg.is_none() {
                        script_arg = Some(arg);
                    }
                    j += 1;
                }
                let Some(script) = script_arg else {
                    return Some("hunt 模式禁止无脚本 python 调用".to_string());
                };
                if !path_within(&resolve_tool_path(script, ctx), &kit_scripts) {
                    return Some(
                        "hunt 模式只允许运行插件 kit/scripts 下的固定 python 脚本（禁止执行工作区脚本）"
                            .to_string(),
                    );
                }
                at_cmd = false;
                i += 1;
                continue;
            }
            if matches!(
                base,
                "node"
                    | "nodejs"
                    | "ruby"
                    | "perl"
                    | "php"
                    | "lua"
                    | "awk"
                    | "gawk"
                    | "mawk"
                    | "nawk"
                    | "tclsh"
                    | "busybox"
                    | "gcc"
                    | "cc"
                    | "clang"
                    | "make"
                    | "cmake"
            ) {
                return Some(format!(
                    "hunt 模式禁止执行未受控解释器/编译器 {}；请使用 Read/Grep 或插件固定脚本",
                    base
                ));
            }
            if base == "docker" {
                let mut j = i + 1;
                while j < n && !is_sep(&tokens[j]) && tokens[j].starts_with('-') {
                    let opt = tokens[j].as_str();
                    j += 1;
                    if matches!(
                        opt,
                        "-H" | "--host"
                            | "-c"
                            | "--context"
                            | "-l"
                            | "--log-level"
                            | "--config"
                            | "--tlscacert"
                            | "--tlscert"
                            | "--tlskey"
                    ) && j < n
                    {
                        j += 1;
                    }
                }
                let sub = if j < n && !is_sep(&tokens[j]) {
                    tokens[j].as_str()
                } else {
                    ""
                };
                if !matches!(
                    sub,
                    "ps" | "inspect"
                        | "logs"
                        | "images"
                        | "port"
                        | "info"
                        | "version"
                        | "stats"
                        | "top"
                        | "diff"
                        | "history"
                ) {
                    return Some(format!(
                        "hunt 模式只允许只读 docker 子命令（ps/inspect/logs 等）；禁止 docker {}",
                        if sub.is_empty() { "..." } else { sub }
                    ));
                }
                at_cmd = false;
                i += 1;
                continue;
            }
            if matches!(base, "eval" | "source" | ".") {
                return Some(format!(
                    "hunt 模式禁止 {}（可能通过脚本绕过 scope 检查）",
                    base
                ));
            }
            if matches!(
                base,
                "curl"
                    | "wget"
                    | "wget2"
                    | "nmap"
                    | "masscan"
                    | "nc"
                    | "ncat"
                    | "netcat"
                    | "socat"
                    | "ssh"
                    | "scp"
                    | "sftp"
                    | "ftp"
                    | "telnet"
                    | "openssl"
                    | "ffuf"
                    | "gobuster"
                    | "dirb"
                    | "wfuzz"
                    | "sqlmap"
                    | "nikto"
                    | "httpx"
                    | "whatweb"
                    | "feroxbuster"
                    | "gospider"
                    | "hakrawler"
                    | "subfinder"
                    | "amass"
                    | "dnsx"
                    | "naabu"
                    | "zap"
                    | "zaproxy"
                    | "mitmproxy"
                    | "smbclient"
                    | "redis-cli"
                    | "mysql"
                    | "psql"
                    | "mongosh"
                    | "grpcurl"
                    | "websocat"
                    | "aria2c"
            ) {
                return Some(format!(
                    "hunt 模式禁止直接调用 {}；HTTP 探测必须用 hunt_probe.py（受 scope 限制并留证据）",
                    base
                ));
            }
            if matches!(base, "rm" | "rmdir" | "mv" | "shred" | "truncate") {
                return Some(format!(
                    "hunt 模式禁止 {}（保护 scope/证据/工作区）；需清理或移动请用户用 ! 手动执行",
                    base
                ));
            }
            if matches!(base, "xargs" | "parallel") {
                return Some(
                    "hunt 模式禁止 xargs/parallel（可能绕过 scope 探测约束）".to_string(),
                );
            }
            at_cmd = false;
            i += 1;
            continue;
        }
        if tok == "-exec" || tok == "-execdir" {
            at_cmd = true;
        }
        i += 1;
    }
    None
}

pub fn run() -> i32 {
    let plugin_root = find_plugin_root();
    let mut raw = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut raw) {
        return err(&format!("读取 hook 输入失败（fail-closed）: {}", e), "");
    }
    let data: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            if raw.trim().is_empty() {
                return err("hook 输入必须是 JSON 对象（fail-closed）", "");
            }
            return err(&format!("hook 输入不是合法 JSON（fail-closed）: {}", e), "");
        }
    };
    let Some(obj) = data.as_object() else {
        return err("hook 输入必须是 JSON 对象（fail-closed）", "");
    };
    let tool = obj
        .get("tool_name")
        .or_else(|| obj.get("toolName"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if tool.is_empty() {
        return err("hook 输入缺少 tool_name（fail-closed）", "");
    }
    let tool_input = obj
        .get("tool_input")
        .or_else(|| obj.get("toolInput"))
        .and_then(|v| v.as_object());
    let Some(tool_input) = tool_input else {
        return err("tool_input 缺失或不是对象（fail-closed）", "");
    };

    let scope_ctx = scope_context(&data);

    if WRITE_TOOLS.contains(&tool) {
        let mut path = String::new();
        for key in ["file_path", "path", "notebook_path"] {
            if let Some(s) = tool_input.get(key).and_then(|v| v.as_str()) {
                if !s.trim().is_empty() {
                    path = s.to_string();
                    break;
                }
            }
        }
        if path.is_empty() {
            return err(&format!("{} 缺少有效文件路径（fail-closed）", tool), "");
        }
        if is_protected_config_path(&path, &plugin_root) {
            return err(
                "禁止 agent 修改 vul 插件/用户配置（控制面）；请用户手动编辑配置或使用 ! 命令",
                &path,
            );
        }
        if scope_ctx.active {
            if let Some(e) = &scope_ctx.error {
                return err(
                    &format!("hunt scope 配置无效（fail-closed）: {}", e),
                    &path,
                );
            }
            let sc = scope_ctx.ctx.as_ref().unwrap();
            let real = resolve_tool_path(&path, sc);
            let hunt_root = sc.project_root.join("hunt");
            if !path_within(&real, &hunt_root) {
                return err("hunt 模式只允许写 hunt/ 工作区", &path);
            }
            if real == sc.path && sc.path.exists() {
                return err(
                    "hunt/scope.json 创建后禁止由 agent 修改（控制面）；范围变更请用户用 ! 手动编辑",
                    &path,
                );
            }
        }
        return 0;
    }

    if tool == "Read" {
        if scope_ctx.active {
            if let Some(e) = &scope_ctx.error {
                return err(
                    &format!("hunt scope 配置无效（fail-closed）: {}", e),
                    "",
                );
            }
            let sc = scope_ctx.ctx.as_ref().unwrap();
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if path.trim().is_empty() {
                return err("Read 缺少有效文件路径（fail-closed）", "");
            }
            let real = resolve_tool_path(path, sc);
            let mut allowed_roots: Vec<PathBuf> =
                vec![sc.project_root.clone(), plugin_root.clone()];
            for rel in &sc.allowed_read_roots {
                let rp = expanduser(rel);
                let full = if rp.is_absolute() {
                    rp
                } else {
                    sc.project_root.join(rp)
                };
                allowed_roots.push(realpath_lossy(&full));
            }
            if !allowed_roots.iter().any(|root| path_within(&real, root)) {
                return err(
                    "hunt 模式禁止读取范围外路径（在 scope.json allowed_read_roots 声明源码目录）",
                    path,
                );
            }
        }
        return 0;
    }

    if tool == "WebFetch" {
        if scope_ctx.active {
            if let Some(e) = &scope_ctx.error {
                return err(
                    &format!("hunt scope 配置无效（fail-closed）: {}", e),
                    "",
                );
            }
            let sc = scope_ctx.ctx.as_ref().unwrap();
            let url = tool_input
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if url.trim().is_empty() {
                return err("WebFetch 缺少有效 url（fail-closed）", "");
            }
            if let Err(e) = validate_url(url, sc) {
                return err(&format!("hunt 模式 WebFetch 目标不在 scope 内: {}", e), url);
            }
        }
        return 0;
    }

    if tool != "Bash" {
        return 0;
    }

    let cmd = tool_input
        .get("command")
        .or_else(|| tool_input.get("cmd"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if cmd.trim().is_empty() {
        return err("Bash tool_input.command 缺失或非法（fail-closed）", "");
    }

    let (tokens, norm) = tokenize(cmd);
    if let Some(reason) = check_config_command(&norm, &plugin_root) {
        return err(reason, cmd);
    }
    for (re, reason) in RULES.iter() {
        if re.is_match(&norm).unwrap_or(true) {
            return err(reason, cmd);
        }
    }
    if let Some(reason) = check_docker_tokens(&tokens) {
        return err(&reason, cmd);
    }
    if scope_ctx.active {
        if let Some(e) = &scope_ctx.error {
            return err(
                &format!("hunt scope 配置无效（fail-closed）: {}", e),
                cmd,
            );
        }
        let sc = scope_ctx.ctx.as_ref().unwrap();
        if let Some(reason) = check_scope_bash(cmd, &tokens, &norm, sc, &plugin_root) {
            return err(&reason, cmd);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newline_keeps_separator_token() {
        let (tokens, norm) = tokenize("echo ok\ncurl http://example.com");
        assert!(tokens.iter().any(|t| t == "\n"));
        assert!(norm.contains('\n'));
        assert!(is_sep(&tokens[2]));
    }

    #[test]
    fn newline_sudo_matches_rule() {
        let (_, norm) = tokenize("echo ok\nsudo id");
        let hit = RULES
            .iter()
            .any(|(re, _)| re.is_match(&norm).unwrap_or(false));
        assert!(hit, "norm={:?}", norm);
    }

    #[test]
    fn newline_rm_matches_rule() {
        let (_, norm) = tokenize("echo ok\nrm -rf /");
        let hit = RULES
            .iter()
            .any(|(re, _)| re.is_match(&norm).unwrap_or(false));
        assert!(hit, "norm={:?}", norm);
    }
}

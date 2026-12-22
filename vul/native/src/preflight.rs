use crate::config::load_config;
use crate::util::{home_dir, utc_timestamp};
use regex::Regex;
use serde_json::Value;
use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const EX_OK: i32 = 0;
const EX_FAIL: i32 = 1;
const EX_USAGE: i32 = 2;

fn err(msg: &str) {
    eprintln!("{}", msg);
}

fn have(cmd: &str) -> bool {
    if cmd.contains('/') {
        if let Ok(meta) = fs::metadata(cmd) {
            return meta.is_file() && (meta.permissions().mode() & 0o111) != 0;
        }
        return false;
    }
    if let Ok(path) = env::var("PATH") {
        for dir in path.split(':') {
            let p = PathBuf::from(if dir.is_empty() { "." } else { dir }).join(cmd);
            if let Ok(meta) = fs::metadata(&p) {
                if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                    return true;
                }
            }
        }
    }
    false
}

fn which(cmd: &str) -> Option<String> {
    if cmd.contains('/') {
        return if have(cmd) {
            Some(cmd.to_string())
        } else {
            None
        };
    }
    if let Ok(path) = env::var("PATH") {
        for dir in path.split(':') {
            let p = PathBuf::from(if dir.is_empty() { "." } else { dir }).join(cmd);
            if let Ok(meta) = fs::metadata(&p) {
                if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                    return Some(p.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

fn run_ok(args: &[&str]) -> bool {
    Command::new(args[0])
        .args(&args[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn stdout_of(args: &[&str]) -> String {
    Command::new(args[0])
        .args(&args[1..])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

fn groups() -> String {
    let s = stdout_of(&["id", "-Gn"]);
    let t = s.trim();
    if t.is_empty() {
        "?".to_string()
    } else {
        t.to_string()
    }
}

fn df_avail_mb(path: &str) -> Option<u64> {
    let out = stdout_of(&["df", "-Pm", path]);
    let lines: Vec<&str> = out.lines().collect();
    if lines.len() >= 2 {
        let parts: Vec<&str> = lines[1].split_whitespace().collect();
        if parts.len() >= 4 {
            if let Ok(n) = parts[3].parse::<u64>() {
                return Some(n);
            }
        }
    }
    None
}

fn py_bool(v: &Value) -> String {
    match v {
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Null => "None".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub fn run_preflight_cli(argv: &[String]) -> i32 {
    let mut profile = "repro".to_string();
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "-h" || a == "--help" {
            return EX_OK;
        }
        if a == "--profile" {
            if i + 1 >= argv.len() {
                err("✗ --profile 必须是 repro|image|firmware|full");
                return EX_USAGE;
            }
            profile = argv[i + 1].clone();
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--profile=") {
            profile = v.to_string();
            i += 1;
            continue;
        }
        err(&format!("未知参数: {}", a));
        return EX_USAGE;
    }
    if profile == "repro" || profile == "full" {
        profile = "repro".to_string();
    } else if profile != "image" && profile != "firmware" {
        err("✗ --profile 必须是 repro|image|firmware|full");
        return EX_USAGE;
    }

    let mut fails = 0u32;
    let mut warns = 0u32;
    let row = |st: &str, name: &str, detail: &str, fails: &mut u32, warns: &mut u32| {
        match st {
            "ok" => println!("  [ OK ]  {:<16} {}", name, detail),
            "warn" => {
                println!("  [WARN]  {:<16} {}", name, detail);
                *warns += 1;
            }
            "fail" => {
                println!("  [FAIL]  {:<16} {}", name, detail);
                *fails += 1;
            }
            "info" => println!("  [INFO]  {:<16} {}", name, detail),
            _ => println!("  [SKIP]  {:<16} {}", name, detail),
        }
    };

    println!(
        "== vul 环境预检 (profile={}, {}) ==",
        profile,
        utc_timestamp()
    );
    let sysname = stdout_of(&["uname", "-s"]).trim().to_string();
    let machine = stdout_of(&["uname", "-m"]).trim().to_string();
    if sysname == "Linux" {
        row("ok", "os", &format!("Linux {}", machine), &mut fails, &mut warns);
    } else {
        row(
            "fail",
            "os",
            &format!("仅支持 Linux（当前 {}）；macOS/Windows 未验证", sysname),
            &mut fails,
            &mut warns,
        );
    }

    let mut bash_ver = env::var("VUL_BASH_VERSION").unwrap_or_default();
    if bash_ver.is_empty() {
        bash_ver = stdout_of(&["bash", "-c", "printf %s \"$BASH_VERSION\""])
            .trim()
            .to_string();
    }
    let ok_bash = Regex::new(r"^(\d+)\.(\d+)")
        .ok()
        .and_then(|re| re.captures(&bash_ver))
        .map(|c| {
            let major: u32 = c.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            let minor: u32 = c.get(2).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            major > 4 || (major == 4 && minor >= 4)
        })
        .unwrap_or(false);
    if ok_bash {
        row("ok", "bash", &bash_ver, &mut fails, &mut warns);
    } else {
        row(
            "fail",
            "bash",
            &format!(
                "需要 bash >= 4.4（当前 {}）",
                if bash_ver.is_empty() { "未知" } else { &bash_ver }
            ),
            &mut fails,
            &mut warns,
        );
    }

    let py_ver = if have("python3") {
        stdout_of(&["python3", "-c", "import sys; print(sys.version.split()[0])"])
            .trim()
            .to_string()
    } else {
        String::new()
    };
    let py_ok = Regex::new(r"^(\d+)\.(\d+)")
        .ok()
        .and_then(|re| re.captures(&py_ver))
        .map(|c| {
            let major: u32 = c.get(1).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            let minor: u32 = c.get(2).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            major > 3 || (major == 3 && minor >= 8)
        })
        .unwrap_or(false);
    if py_ok {
        row(
            "ok",
            "python3",
            &format!("Python {}", py_ver),
            &mut fails,
            &mut warns,
        );
    } else {
        row(
            "fail",
            "python3",
            &format!(
                "需要 python3 >= 3.8（当前 Python {}）",
                if py_ver.is_empty() { "未知" } else { &py_ver }
            ),
            &mut fails,
            &mut warns,
        );
    }

    let cfg_res = load_config();
    let mut cfg: Option<Value> = None;
    match cfg_res {
        Ok(c) => {
            cfg = Some(c);
        }
        Err(e) => {
            row(
                "fail",
                "config",
                &format!("配置文件解析失败：{}", e),
                &mut fails,
                &mut warns,
            );
        }
    }
    if let Some(cfg) = cfg.as_ref() {
        let forb = cfg
            .get("forbidden_literals")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        let prefix = cfg
            .get("image_prefix")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let mirror = cfg
            .get("registry_mirror")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let exp = cfg
            .get("expand")
            .and_then(|v| v.get("enabled"))
            .map(py_bool)
            .unwrap_or_else(|| "None".to_string());
        row(
            "ok",
            "config",
            &format!(
                "image_prefix={} forbidden={} registry_mirror={} expand={}",
                prefix, forb, mirror, exp
            ),
            &mut fails,
            &mut warns,
        );
    }

    let mut gnu_missing: Vec<&str> = Vec::new();
    if !have("timeout") || !run_ok(&["timeout", "2", "true"]) {
        gnu_missing.push("timeout");
    }
    if !have("sha256sum") || !run_ok(&["sha256sum", "/dev/null"]) {
        gnu_missing.push("sha256sum");
    }
    if !have("sort") {
        gnu_missing.push("sort");
    } else {
        let sort_ok = (|| -> bool {
            let Ok(mut child) = Command::new("sort")
                .arg("-h")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            else {
                return false;
            };
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(b"1K\n");
            }
            child.wait().map(|s| s.success()).unwrap_or(false)
        })();
        if !sort_ok {
            gnu_missing.push("sort");
        }
    }
    if gnu_missing.is_empty() {
        row(
            "ok",
            "core-tools",
            "timeout / sha256sum / sort -h 可用",
            &mut fails,
            &mut warns,
        );
    } else {
        row(
            "fail",
            "core-tools",
            &format!(
                "缺少/不兼容:{}",
                gnu_missing
                    .iter()
                    .map(|x| format!(" {}", x))
                    .collect::<String>()
            ),
            &mut fails,
            &mut warns,
        );
    }

    if have("docker") {
        if run_ok(&["timeout", "10", "docker", "info"]) {
            row("ok", "docker", "daemon 可达", &mut fails, &mut warns);
        } else {
            row(
                "fail",
                "docker",
                "daemon 不可达（docker info 失败）",
                &mut fails,
                &mut warns,
            );
        }
    } else {
        row("fail", "docker", "未安装 docker CLI", &mut fails, &mut warns);
    }

    for c in ["curl", "sha256sum", "grep", "awk", "sed"] {
        if let Some(p) = which(c) {
            row("ok", c, &p, &mut fails, &mut warns);
        } else {
            row("fail", c, "未安装", &mut fails, &mut warns);
        }
    }

    if profile == "repro" {
        if have("dumpcap") {
            if run_ok(&["timeout", "5", "dumpcap", "-D"]) {
                row("ok", "dumpcap", "免提权可用", &mut fails, &mut warns);
            } else {
                row(
                    "fail",
                    "dumpcap",
                    &format!(
                        "无法列接口（检查用户是否在 wireshark 组: {}）",
                        groups()
                    ),
                    &mut fails,
                    &mut warns,
                );
            }
        } else {
            row(
                "fail",
                "dumpcap",
                "未安装（抓包必需）",
                &mut fails,
                &mut warns,
            );
        }
        if have("capinfos") {
            let ver = stdout_of(&["capinfos", "--version"])
                .lines()
                .next()
                .map(|l| l.chars().take(60).collect::<String>())
                .unwrap_or_default();
            row("ok", "capinfos", &ver, &mut fails, &mut warns);
        } else {
            row(
                "warn",
                "capinfos",
                "未安装（pcap 计数有 python 回退，但建议安装 wireshark-cli）",
                &mut fails,
                &mut warns,
            );
        }
        if have("tshark") {
            let ver = stdout_of(&["tshark", "--version"])
                .lines()
                .next()
                .map(|l| l.chars().take(60).collect::<String>())
                .unwrap_or_default();
            row("ok", "tshark", &ver, &mut fails, &mut warns);
        } else {
            row(
                "warn",
                "tshark",
                "未安装（capture-pcap --summary / gettoken 不可用）",
                &mut fails,
                &mut warns,
            );
        }
    } else {
        let msg = format!("profile={}：不需要", profile);
        row("skip", "dumpcap", &msg, &mut fails, &mut warns);
        row("skip", "capinfos", &msg, &mut fails, &mut warns);
        row("skip", "tshark", &msg, &mut fails, &mut warns);
    }

    if profile == "firmware" {
        let fw_tools: Vec<&str> = [
            "unsquashfs", "7z", "binwalk", "sasquatch",
            "ubireader_extract_images", "ubireader_extract_files",
        ]
        .iter()
        .copied()
        .filter(|c| have(c))
        .collect();
        if fw_tools.is_empty() {
            row(
                "warn",
                "firmware-tools",
                "未发现固件解包工具（可在 builder 容器内安装 unsquashfs/binwalk/ubireader）",
                &mut fails,
                &mut warns,
            );
        } else {
            row(
                "ok",
                "firmware-tools",
                &format!("解包工具可用: {}", fw_tools.join(", ")),
                &mut fails,
                &mut warns,
            );
        }
        let qemus: Vec<&str> = [
            "qemu-arm-static", "qemu-aarch64-static", "qemu-mips-static",
            "qemu-mipsel-static", "qemu-mips64-static", "qemu-mips64el-static",
            "qemu-arm", "qemu-aarch64",
        ]
        .iter()
        .copied()
        .filter(|c| have(c))
        .collect();
        if qemus.is_empty() {
            row(
                "warn",
                "qemu-user",
                "未发现 qemu-user 模拟器（rootfs-userspace 需 qemu-*-static，可 COPY 进镜像；不要依赖宿主 binfmt）",
                &mut fails,
                &mut warns,
            );
        } else {
            row(
                "ok",
                "qemu-user",
                &format!("可用: {}", qemus.join(", ")),
                &mut fails,
                &mut warns,
            );
        }
    }

    if have("sudo") && run_ok(&["timeout", "5", "sudo", "-n", "true"]) {
        row("ok", "sudo", "免密可用", &mut fails, &mut warns);
    } else {
        row(
            "warn",
            "sudo",
            "无免密 sudo（需要 root 的操作交给用户用 ! <命令> 执行）",
            &mut fails,
            &mut warns,
        );
    }

    let cache = env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".cache"));
    let _ = fs::create_dir_all(&cache);
    let cache_s = cache.to_string_lossy().to_string();
    let avail_cache = df_avail_mb(&cache_s);
    match avail_cache {
        Some(mb) if mb >= 500 => row(
            "ok",
            "cache-disk",
            &format!("{}MB 可用（{}）", mb, cache_s),
            &mut fails,
            &mut warns,
        ),
        Some(mb) => row(
            "warn",
            "cache-disk",
            &format!("{}MB 可用，偏低（{}）", mb, cache_s),
            &mut fails,
            &mut warns,
        ),
        None => row(
            "warn",
            "cache-disk",
            &format!("无法读取（{}）", cache_s),
            &mut fails,
            &mut warns,
        ),
    }
    let avail_tmp = df_avail_mb("/tmp");
    if let Some(mb) = avail_tmp {
        if mb < 100 {
            row(
                "warn",
                "/tmp",
                &format!("{}MB 可用 —— 本流程不把抓包放 /tmp", mb),
                &mut fails,
                &mut warns,
            );
        } else {
            row(
                "ok",
                "/tmp",
                &format!("{}MB 可用", mb),
                &mut fails,
                &mut warns,
            );
        }
    } else {
        row(
            "ok",
            "/tmp",
            "?MB 可用",
            &mut fails,
            &mut warns,
        );
    }

    let hp = env::var("http_proxy").unwrap_or_else(|_| "<none>".to_string());
    let np = env::var("no_proxy").unwrap_or_else(|_| "<none>".to_string());
    row(
        "info",
        "proxy",
        &format!("http_proxy={} no_proxy={}", hp, np),
        &mut fails,
        &mut warns,
    );
    if let Some(cfg) = cfg.as_ref() {
        let proxy = cfg.get("proxy");
        let probe_proxy = proxy
            .and_then(|p| p.get("probe_proxy"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let probe_url = proxy
            .and_then(|p| p.get("probe_url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if !probe_proxy.is_empty() {
            row(
                "info",
                "probe",
                &format!("config proxy={} url={}", probe_proxy, probe_url),
                &mut fails,
                &mut warns,
            );
        }
    }
    println!();
    if fails == 0 {
        println!("PREFLIGHT: PASS (profile={} warnings={})", profile, warns);
        EX_OK
    } else {
        println!("PREFLIGHT: FAIL (profile={} fails={} warnings={})", profile, fails, warns);
        EX_FAIL
    }
}

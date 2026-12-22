use crate::config::load_config;
use crate::pcap::pcap_probe;
use crate::status::write_readme;
use crate::util::{atomic_write, home_dir, lexical_abs, now_epoch, sha256_file, utc_timestamp};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

const EX_OK: i32 = 0;
const EX_FAIL: i32 = 1;
const EX_USAGE: i32 = 2;
const EX_ENV: i32 = 3;
const EX_UNVERIFIED: i32 = 4;

static VERDICT_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^REPRO_VERDICT:[ \t\x0b\x0c\r]+(PASS|FAIL|UNVERIFIED)(?:[ \t\x0b\x0c\r]+(.*))?$")
        .unwrap()
});
static NONCE_ARG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]+$").unwrap());
static DIGITS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]+$").unwrap());
static SAFE_CVE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^A-Za-z0-9._-]").unwrap());

fn err(msg: &str) {
    eprintln!("{}", msg);
}

fn warn(msg: &str) {
    eprintln!("⚠ {}", msg);
}

fn py_str(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(b) => {
            if *b {
                "True".to_string()
            } else {
                "False".to_string()
            }
        }
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

struct FileLock {
    file: File,
}

impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn lock_for(key: &Path) -> Option<FileLock> {
    let base = env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".cache"));
    let ldir = base.join("vul-locks");
    fs::create_dir_all(&ldir).ok()?;
    let abs = lexical_abs(key).to_string_lossy().to_string();
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(abs.as_bytes());
    let name = crate::util::hex_lower(&h.finalize()) + ".lock";
    let lockpath = ldir.join(name);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lockpath)
        .ok()?;
    unsafe {
        if libc::flock(file.as_raw_fd(), libc::LOCK_EX) != 0 {
            return None;
        }
    }
    Some(FileLock { file })
}

fn path_relative(root: &Path, p: &Path) -> String {
    let abs = lexical_abs(p);
    if let Ok(rel) = abs.strip_prefix(root) {
        return rel.to_string_lossy().replace('\\', "/");
    }
    // Fallback: compute ../ chain relative to root's components.
    let root_comps: Vec<_> = root.components().collect();
    let p_comps: Vec<_> = abs.components().collect();
    let mut i = 0;
    while i < root_comps.len() && i < p_comps.len() && root_comps[i] == p_comps[i] {
        i += 1;
    }
    let mut parts: Vec<String> = Vec::new();
    for _ in i..root_comps.len() {
        parts.push("..".to_string());
    }
    for c in &p_comps[i..] {
        parts.push(c.as_os_str().to_string_lossy().to_string());
    }
    parts.join("/")
}

fn title_ok(v: Option<&Value>) -> bool {
    match v.and_then(|x| x.as_str()) {
        Some(t) => {
            let s = t.trim();
            !s.is_empty() && !["<", "待核实", "占位"].iter().any(|m| s.contains(m))
        }
        None => false,
    }
}

fn derive_title(report_path: &Path) -> String {
    if report_path.as_os_str().is_empty() || !report_path.is_file() {
        return String::new();
    }
    let Ok(text) = fs::read_to_string(report_path) else {
        return String::new();
    };
    let mut fallback = String::new();
    for ln in text.lines() {
        let s = ln.trim();
        if s.is_empty() {
            continue;
        }
        if s.starts_with('#') {
            let t = s.trim_start_matches('#').trim();
            if !t.is_empty() && title_ok(Some(&Value::String(t.to_string()))) {
                return t.chars().take(200).collect();
            }
        }
        if fallback.is_empty() && title_ok(Some(&Value::String(s.to_string()))) {
            fallback = s.chars().take(200).collect();
        }
    }
    fallback
}

struct MergeArgs<'a> {
    root: &'a Path,
    cve: &'a str,
    verdict: &'a str,
    detail: &'a str,
    poc: &'a str,
    pcap: &'a str,
    pcap_sha: &'a str,
    pcap_packets: &'a str,
    report: &'a str,
    nonce: &'a str,
    title: &'a str,
    discovered_from: &'a str,
}

fn primary_image_digest(m: &serde_json::Map<String, Value>) -> Option<String> {
    // Default verified_on only when unambiguous (single image); multi-image must set it explicitly.
    if let Some(arr) = m.get("images").and_then(|v| v.as_array()) {
        if arr.len() == 1 {
            return arr[0].get("digest").and_then(|v| v.as_str()).map(|s| s.to_string());
        }
        return None;
    }
    m.get("image")
        .and_then(|v| v.get("digest"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn merge_manifest_entry(a: &MergeArgs) -> i32 {
    if !matches!(a.verdict, "PASS" | "FAIL" | "UNVERIFIED") {
        err(&format!(
            "✗ verdict 必须为 PASS/FAIL/UNVERIFIED: '{}'",
            a.verdict
        ));
        return EX_USAGE;
    }
    let root = lexical_abs(a.root);
    let mp = root.join("MANIFEST.json");
    let _lock = lock_for(&mp);
    let m = match fs::read_to_string(&mp)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
    {
        Ok(v) => v,
        Err(e) => {
            err(&format!("✗ MANIFEST.json 解析失败: {}", e));
            return EX_FAIL;
        }
    };
    let Some(mut m_obj) = m.as_object().cloned() else {
        err("✗ MANIFEST.json 不是 schema=1 的对象");
        return EX_FAIL;
    };
    if m_obj.get("schema").and_then(|v| v.as_i64()) != Some(1) {
        err("✗ MANIFEST.json 不是 schema=1 的对象");
        return EX_FAIL;
    }
    if !m_obj.get("cves").map(|v| v.is_array()).unwrap_or(false) {
        if m_obj.contains_key("cves") {
            // Python would fail setdefault iteration; treat as failure to write.
            err("✗ MANIFEST.json 的 cves 不是数组");
            return EX_FAIL;
        }
        m_obj.insert("cves".to_string(), Value::Array(Vec::new()));
    }
    let relp = |x: &str| -> Value {
        if x.is_empty() {
            Value::Null
        } else {
            Value::String(path_relative(&root, &lexical_abs(Path::new(x))))
        }
    };
    let primary_digest = primary_image_digest(&m_obj);
    let cves = m_obj.get_mut("cves").unwrap().as_array_mut().unwrap();
    let mut idx = None;
    for (i, c) in cves.iter().enumerate() {
        if let Some(obj) = c.as_object() {
            let id = obj.get("id").map(py_str).unwrap_or_default();
            if id.to_uppercase() == a.cve.to_uppercase() {
                idx = Some(i);
                break;
            }
        }
    }
    let idx = match idx {
        Some(i) => i,
        None => {
            let mut e = Map::new();
            e.insert("id".to_string(), Value::String(a.cve.to_string()));
            cves.push(Value::Object(e));
            cves.len() - 1
        }
    };
    let entry = cves[idx].as_object_mut().unwrap();
    entry.insert("verdict".to_string(), Value::String(a.verdict.to_string()));
    entry.insert("evidence".to_string(), Value::String(a.detail.to_string()));
    if !a.title.is_empty() {
        entry.insert("title".to_string(), Value::String(a.title.to_string()));
    } else if !title_ok(entry.get("title")) {
        let rp = if !a.report.is_empty() && Path::new(a.report).is_file() {
            PathBuf::from(a.report)
        } else {
            root.join(format!("REPORT-{}.md", a.cve))
        };
        let derived = derive_title(&rp);
        if !derived.is_empty() {
            entry.insert("title".to_string(), Value::String(derived));
        }
    }
    if !a.discovered_from.is_empty() {
        entry.insert(
            "discovered_from".to_string(),
            Value::String(a.discovered_from.to_string()),
        );
    }
    if !entry.get("verified_on").map(|v| v.is_string()).unwrap_or(false) {
        if let Some(d) = &primary_digest {
            entry.insert("verified_on".to_string(), Value::String(d.clone()));
        }
    }
    if a.verdict == "PASS" {
        entry.insert(
            "verified_at".to_string(),
            Value::String(utc_timestamp()),
        );
        entry.insert("nonce".to_string(), Value::String(a.nonce.to_string()));
    } else {
        entry.remove("verified_at");
        entry.remove("nonce");
    }
    entry.insert("poc".to_string(), relp(a.poc));
    if !a.report.is_empty() && Path::new(a.report).is_file() {
        entry.insert("report".to_string(), relp(a.report));
    }
    if !a.pcap.is_empty() && Path::new(a.pcap).is_file() {
        entry.insert("pcap".to_string(), relp(a.pcap));
        entry.insert(
            "pcap_sha256".to_string(),
            Value::String(a.pcap_sha.to_string()),
        );
        if !a.pcap_packets.is_empty() && a.pcap_packets.chars().all(|c| c.is_ascii_digit()) {
            if let Ok(n) = a.pcap_packets.parse::<i64>() {
                entry.insert("pcap_packets".to_string(), json!(n));
            } else {
                entry.remove("pcap_packets");
            }
        } else {
            entry.remove("pcap_packets");
        }
    } else {
        entry.remove("pcap");
        entry.remove("pcap_sha256");
        entry.remove("pcap_packets");
    }
    let text = serde_json::to_string_pretty(&Value::Object(m_obj)).unwrap_or_default() + "\n";
    if let Err(e) = atomic_write(&mp, &text, None) {
        err(&format!("✗ 写入 MANIFEST.json 失败: {}", e));
        return EX_FAIL;
    }
    err(&format!("manifest updated: {} -> {}", a.cve, a.verdict));
    EX_OK
}

fn md_esc_cell(v: Option<&Value>) -> String {
    let s = match v {
        None | Some(Value::Null) => String::new(),
        Some(x) => py_str(x),
    };
    s.replace('|', "\\|").replace('\n', " ")
}

fn append_candidate_result(path: &Path, entry: &Value) -> bool {
    let cid = match entry.get("id") {
        Some(v) if !matches!(v, Value::Null) => {
            let s = py_str(v);
            if s.is_empty() {
                return false;
            }
            s
        }
        _ => return false,
    };
    let _lock = lock_for(path);
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let Some(idx) = text.find("## 复现结果") else {
        return false;
    };
    let (head, sec) = text.split_at(idx);
    let header = "| CVE | 结论 | 证据 | 报告 |";
    let report_v = entry.get("report").cloned().unwrap_or(Value::Null);
    let report_s = match &report_v {
        Value::Null => "-".to_string(),
        Value::String(s) if s.is_empty() => "-".to_string(),
        _ => md_esc_cell(Some(&report_v)),
    };
    let row = format!(
        "| {} | {} | {} | {} |",
        md_esc_cell(Some(&Value::String(cid.clone()))),
        md_esc_cell(entry.get("verdict")),
        md_esc_cell(entry.get("evidence")),
        report_s
    );
    let mut lines: Vec<String> = sec.lines().map(|s| s.to_string()).collect();
    let hidx = lines.iter().position(|ln| ln.trim() == header);
    let new_text: String = match hidx {
        None => {
            let new_sec = format!(
                "{}\n\n{}\n|---|---|---|---|\n{}",
                sec.trim_end(),
                header,
                row
            );
            format!("{}{}\n", head, new_sec)
        }
        Some(hidx) => {
            let mut end = hidx + 1;
            while end < lines.len() && lines[end].trim_start().starts_with('|') {
                end += 1;
            }
            let mut replaced = false;
            let prefix = format!("| {} |", cid);
            let mut j = hidx + 2;
            while j < end && j < lines.len() {
                if lines[j].starts_with(&prefix) {
                    lines[j] = row.clone();
                    replaced = true;
                    break;
                }
                j += 1;
            }
            if !replaced {
                if end <= lines.len() {
                    lines.insert(end, row.clone());
                } else {
                    lines.push(row.clone());
                }
            }
            format!("{}{}\n", head, lines.join("\n"))
        }
    };
    if new_text == text {
        return false;
    }
    atomic_write(path, &new_text, None).is_ok()
}

fn candidate_doc_for(root: &Path, entry: &Value) -> Option<PathBuf> {
    let docs_dir = root.join("docs");
    if let Some(seed) = entry.get("discovered_from").and_then(|v| v.as_str()) {
        if !seed.trim().is_empty() {
            let p = docs_dir.join(format!("{}-nvd-candidates.md", seed.trim()));
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let cid = entry.get("id").map(py_str).unwrap_or_default().to_uppercase();
    if cid.is_empty() || !docs_dir.is_dir() {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(&docs_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.ends_with("-nvd-candidates.md") {
                names.push(n);
            }
        }
    }
    names.sort();
    for fnm in names {
        let p = docs_dir.join(&fnm);
        if !p.is_file() {
            continue;
        }
        if let Ok(txt) = fs::read_to_string(&p) {
            if txt.to_uppercase().contains(&cid) {
                return Some(p);
            }
        }
    }
    None
}

fn update_candidate_results(root: &Path) -> usize {
    let mp = root.join("MANIFEST.json");
    let Ok(text) = fs::read_to_string(&mp) else {
        return 0;
    };
    let Ok(m) = serde_json::from_str::<Value>(&text) else {
        return 0;
    };
    let Some(cves) = m.get("cves").and_then(|v| v.as_array()) else {
        return 0;
    };
    let mut changed = 0usize;
    for c in cves {
        if let Some(p) = candidate_doc_for(root, c) {
            if append_candidate_result(&p, c) {
                changed += 1;
            }
        }
    }
    changed
}

fn update_readme_status(root: &Path) {
    let mp = root.join("MANIFEST.json");
    let Ok(text) = fs::read_to_string(&mp) else {
        return;
    };
    let Ok(m) = serde_json::from_str::<Value>(&text) else {
        return;
    };
    if m.is_object() {
        let _ = write_readme(root, &m);
    }
}

fn resolve_opt(v: &str, project_abs: &Path) -> String {
    if v.is_empty() {
        return String::new();
    }
    let p = Path::new(v);
    if p.is_file() {
        let d = p.parent().unwrap_or_else(|| Path::new("."));
        return lexical_abs(&d.join(p.file_name().unwrap_or_default()))
            .to_string_lossy()
            .to_string();
    }
    let pd = project_abs.join(v);
    if pd.is_file() {
        return pd.to_string_lossy().to_string();
    }
    if p.is_absolute() {
        return v.to_string();
    }
    pd.to_string_lossy().to_string()
}

fn parse_sums(path: &Path) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return out;
    };
    let re = Regex::new(r"^([0-9a-fA-F]{64})\s+\*?(.+)$").unwrap();
    for ln in text.lines() {
        let s = ln.trim();
        if let Some(c) = re.captures(s) {
            let mut name = c.get(2).unwrap().as_str().trim().to_string();
            if let Some(stripped) = name.strip_prefix("./") {
                name = stripped.to_string();
            }
            out.insert(name, c.get(1).unwrap().as_str().to_lowercase());
        }
    }
    out
}

fn sums_verify(
    sums_path: &Path,
    base_dir: &Path,
    known: &HashMap<PathBuf, String>,
) -> (bool, HashMap<String, String>) {
    let sums = parse_sums(sums_path);
    if sums.is_empty() {
        return (false, sums);
    }
    for (name, h) in &sums {
        let p = base_dir.join(name);
        if !p.is_file() {
            return (false, sums);
        }
        let abs = lexical_abs(&p);
        let actual = known.get(&abs).cloned().or_else(|| sha256_file(&p).ok());
        match actual {
            Some(a) if a == *h => {}
            _ => return (false, sums),
        }
    }
    (true, sums)
}

fn have_cmd(cmd: &str) -> bool {
    if cmd.contains('/') {
        return fs::metadata(cmd).map(|m| m.is_file()).unwrap_or(false);
    }
    if let Ok(path) = env::var("PATH") {
        for dir in path.split(':') {
            let p = PathBuf::from(if dir.is_empty() { "." } else { dir }).join(cmd);
            if p.is_file() {
                return true;
            }
        }
    }
    false
}

fn make_temp(cache: &Path, prefix: &str, idx: usize) -> Option<PathBuf> {
    let pid = std::process::id();
    for attempt in 0..100u32 {
        let p = cache.join(format!(
            "{}.{}.{}.{}",
            prefix,
            pid,
            now_epoch(),
            idx + attempt as usize
        ));
        match OpenOptions::new().create_new(true).write(true).open(&p) {
            Ok(_) => return Some(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

fn run_quiet(
    cmd: &[String],
    log_path: &Path,
    append: bool,
    env_override: Option<(&str, &str)>,
) -> i32 {
    if cmd.is_empty() {
        return 127;
    }
    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .open(log_path);
    let Ok(file) = file else {
        return 127;
    };
    let err_file = match file.try_clone() {
        Ok(f) => f,
        Err(_) => return 127,
    };
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..])
        .stdout(Stdio::from(file))
        .stderr(Stdio::from(err_file));
    if let Some((k, v)) = env_override {
        c.env(k, v);
    }
    match c.status() {
        Ok(st) => {
            if let Some(code) = st.code() {
                code
            } else if let Some(sig) = st.signal() {
                128 - (-sig)
            } else {
                127
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Ok(mut f) = OpenOptions::new().create(true).append(append).open(log_path) {
                let _ = write!(f, "{}: command not found\n", cmd[0]);
            }
            127
        }
        Err(_) => 127,
    }
}

fn generate_nonce() -> String {
    let mut bytes = [0u8; 12];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut bytes);
    } else {
        let t = now_epoch().to_le_bytes();
        let pid = std::process::id().to_le_bytes();
        for i in 0..bytes.len() {
            bytes[i] = t[i % t.len()] ^ pid[i % pid.len()];
        }
    }
    format!("RV-{}", crate::util::hex_lower(&bytes))
}

pub fn run_repro_cli(argv: &[String]) -> i32 {
    let mut poc = String::new();
    let mut target = String::new();
    let mut cve = String::new();
    let mut pcap_arg = String::new();
    let mut report_arg = String::new();
    let mut project = ".".to_string();
    let mut update_manifest = false;
    let mut json_out = false;
    let mut force = false;
    let mut timeout = "60".to_string();
    let mut capture_port = String::new();
    let mut capture_filter = String::new();
    let mut capture_iface = "any".to_string();
    let mut capture_max_secs = String::new();
    let mut nonce_arg = String::new();

    let mut i = 0usize;
    let val = |args: &[String], idx: usize| -> String {
        args.get(idx + 1).cloned().unwrap_or_default()
    };
    while i < argv.len() {
        let a = argv[i].as_str();
        match a {
            "--target" => {
                target = val(argv, i);
                i += 2;
            }
            "--cve" => {
                cve = val(argv, i);
                i += 2;
            }
            "--pcap" => {
                pcap_arg = val(argv, i);
                i += 2;
            }
            "--report" => {
                report_arg = val(argv, i);
                i += 2;
            }
            "--project" => {
                project = val(argv, i);
                i += 2;
            }
            "--capture-port" => {
                capture_port = val(argv, i);
                i += 2;
            }
            "--capture-filter" => {
                capture_filter = val(argv, i);
                i += 2;
            }
            "--iface" => {
                capture_iface = val(argv, i);
                i += 2;
            }
            "--max-secs" => {
                capture_max_secs = val(argv, i);
                i += 2;
            }
            "--nonce" => {
                nonce_arg = val(argv, i);
                i += 2;
            }
            "--timeout" => {
                timeout = val(argv, i);
                i += 2;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--update-manifest" => {
                update_manifest = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "--help" | "-h" => return EX_OK,
            s if s.starts_with('-') => {
                err(&format!("未知参数: {}", s));
                return EX_USAGE;
            }
            s => {
                if poc.is_empty() {
                    poc = s.to_string();
                    i += 1;
                } else {
                    err(&format!("多余参数: {}", s));
                    return EX_USAGE;
                }
            }
        }
    }
    if poc.is_empty() {
        err("usage: repro-verify.sh <poc.py> [options]");
        return EX_USAGE;
    }
    if !DIGITS_RE.is_match(&timeout) {
        err("--timeout 必须是整数秒");
        return EX_USAGE;
    }
    if timeout.parse::<i64>().unwrap_or(0) < 1 {
        err("--timeout 必须 >= 1");
        return EX_USAGE;
    }
    if !Path::new(&project).is_dir() {
        err(&format!("✗ 项目目录不存在: {}", project));
        return EX_USAGE;
    }
    let project_abs = lexical_abs(Path::new(&project));

    if !capture_port.is_empty() && !capture_filter.is_empty() {
        err("--capture-port 与 --capture-filter 只能给一个");
        return EX_USAGE;
    }
    if !capture_port.is_empty() && !DIGITS_RE.is_match(&capture_port) {
        err("--capture-port 必须是数字");
        return EX_USAGE;
    }
    if capture_max_secs.is_empty() {
        capture_max_secs = match load_config() {
            Ok(cfg) => cfg
                .get("capture")
                .and_then(|c| c.get("default_max_secs"))
                .map(py_str)
                .unwrap_or_else(|| "300".to_string()),
            Err(_) => "300".to_string(),
        };
    }
    if !DIGITS_RE.is_match(&capture_max_secs) || capture_max_secs == "0" {
        err(&format!("--max-secs 必须是正整数: {}", capture_max_secs));
        return EX_USAGE;
    }
    if !nonce_arg.is_empty() && !NONCE_ARG_RE.is_match(&nonce_arg) {
        err("--nonce 只允许 [A-Za-z0-9._-]");
        return EX_USAGE;
    }
    let capture_mode = !capture_port.is_empty() || !capture_filter.is_empty();
    if capture_mode && cve.is_empty() && pcap_arg.is_empty() {
        err("抓包模式需要 --cve <ID>（默认归档到 evidence/<ID>.pcap）或 --pcap <目标.pcap>");
        return EX_USAGE;
    }

    let poc_abs = if Path::new(&poc).is_file() {
        let p = Path::new(&poc);
        let d = p.parent().unwrap_or_else(|| Path::new("."));
        lexical_abs(&d.join(p.file_name().unwrap_or_default()))
            .to_string_lossy()
            .to_string()
    } else if project_abs.join(&poc).is_file() {
        project_abs.join(&poc).to_string_lossy().to_string()
    } else {
        err(&format!("✗ 找不到 PoC: {}", poc));
        return EX_USAGE;
    };

    if !have_cmd("sha256sum") {
        err("✗ 缺少依赖命令: sha256sum（先跑 scripts/preflight.sh 看环境）");
        return EX_ENV;
    }

    let cache_base = env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".cache"));
    let cache = cache_base.join("vuln-repro");
    let _ = fs::create_dir_all(&cache);
    let Some(run_log) = make_temp(&cache, "repro-verify.", 0) else {
        err("✗ 无法创建临时文件");
        return EX_ENV;
    };
    let Some(cap_log) = make_temp(&cache, "repro-verify-capture.", 1) else {
        let _ = fs::remove_file(&run_log);
        err("✗ 无法创建临时文件");
        return EX_ENV;
    };

    let result = (|| -> i32 {
        let mut nonce = if !nonce_arg.is_empty() {
            nonce_arg.clone()
        } else {
            env::var("_VUL_TEST_NONCE").unwrap_or_default()
        };
        if nonce.is_empty() {
            nonce = generate_nonce();
        }
        if !NONCE_ARG_RE.is_match(&nonce) {
            err(&format!("✗ 生成的 nonce 非法: {}", nonce));
            return EX_ENV;
        }

        let mut capture_tag = String::new();
        let mut capture_active = false;
        let mut capture_err = String::new();
        if capture_mode {
            let safe_cve = SAFE_CVE_RE
                .replace_all(if cve.is_empty() { "poc" } else { &cve }, "_")
                .to_string();
            capture_tag = format!("rv-{}-{}-{}", safe_cve, now_epoch(), std::process::id());
            let cap = find_capture_script();
            let mut args = vec![
                "bash".to_string(),
                cap.to_string_lossy().to_string(),
                "start".to_string(),
                capture_tag.clone(),
            ];
            if !capture_port.is_empty() {
                args.push("--port".to_string());
                args.push(capture_port.clone());
            } else {
                args.push("--filter".to_string());
                args.push(capture_filter.clone());
            }
            args.push("--iface".to_string());
            args.push(capture_iface.clone());
            args.push("--max-secs".to_string());
            args.push(capture_max_secs.clone());
            if run_quiet(&args, &cap_log, false, None) == 0 {
                capture_active = true;
            } else {
                capture_err = "抓包启动失败（见 capture 日志；先跑 preflight）".to_string();
            }
        }

        let start = now_epoch();
        let mut rc = 127;
        if capture_err.is_empty() {
            let mut cmd = vec![
                "timeout".to_string(),
                "-k".to_string(),
                "5".to_string(),
                timeout.clone(),
                "python3".to_string(),
                poc_abs.clone(),
            ];
            if !target.is_empty() {
                cmd.push("--target".to_string());
                cmd.push(target.clone());
            }
            rc = run_quiet(&cmd, &run_log, false, Some(("REPRO_NONCE", &nonce)));
            if rc < 0 {
                rc = 128 - rc;
            }
        }
        let elapsed = now_epoch() - start;

        let mut pcap_path = String::new();
        if capture_active {
            let cap = find_capture_script();
            let stop_args = vec![
                "bash".to_string(),
                cap.to_string_lossy().to_string(),
                "stop".to_string(),
                capture_tag.clone(),
            ];
            if run_quiet(&stop_args, &cap_log, true, None) == 0 {
                let dest = if !pcap_arg.is_empty() {
                    resolve_opt(&pcap_arg, &project_abs)
                } else {
                    project_abs
                        .join("evidence")
                        .join(format!("{}.pcap", cve))
                        .to_string_lossy()
                        .to_string()
                };
                let mut arch_args = vec![
                    "bash".to_string(),
                    cap.to_string_lossy().to_string(),
                    "archive".to_string(),
                    capture_tag.clone(),
                    dest.clone(),
                ];
                if force {
                    arch_args.push("--force".to_string());
                }
                if run_quiet(&arch_args, &cap_log, true, None) == 0 {
                    pcap_path = dest;
                    let discard_args = vec![
                        "bash".to_string(),
                        cap.to_string_lossy().to_string(),
                        "discard".to_string(),
                        capture_tag.clone(),
                    ];
                    let _ = run_quiet(&discard_args, &cap_log, true, None);
                } else {
                    capture_err = format!(
                        "抓包归档失败: {}（见 capture 日志；已存在时加 --force）",
                        dest
                    );
                }
            } else {
                capture_err = "抓包停止/校验失败（0 帧或不可解析；见 capture 日志）".to_string();
            }
        }

        let run_text = fs::read_to_string(&run_log).unwrap_or_default();
        let mut last_line = String::new();
        for ln in run_text.split('\n') {
            if ln.split_whitespace().next().is_some() {
                last_line = ln.to_string();
            }
        }
        let mut verdict = "UNVERIFIED".to_string();
        let mut detail;
        if let Some(c) = VERDICT_LINE_RE.captures(&last_line) {
            verdict = c.get(1).unwrap().as_str().to_string();
            detail = c
                .get(2)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default();
        } else {
            let shown: String = last_line.chars().take(120).collect();
            detail = format!(
                "最后一行不是 REPRO_VERDICT: PASS|FAIL|UNVERIFIED 协议行（实际：{}）",
                shown
            );
        }

        if !capture_err.is_empty() {
            if !capture_active {
                verdict = "UNVERIFIED".to_string();
                detail = capture_err.clone();
            } else if verdict == "PASS" {
                verdict = "FAIL".to_string();
                detail = capture_err.clone();
            }
        }
        if verdict == "PASS" && detail.is_empty() {
            verdict = "FAIL".to_string();
            detail = "PASS 缺少证据说明（必须写 REPRO_VERDICT: PASS <一句话证据>）".to_string();
        }
        if matches!(rc, 124 | 137 | 143) {
            verdict = "FAIL".to_string();
            detail = format!("PoC 超时（{}s）或被 timeout 终止（exit {}）", timeout, rc);
        } else if rc != 0 && verdict == "PASS" {
            verdict = "FAIL".to_string();
            detail = format!("PoC 自称 PASS 但退出码 {}，不可信", rc);
        }

        if pcap_path.is_empty() && !capture_mode {
            if !pcap_arg.is_empty() {
                pcap_path = resolve_opt(&pcap_arg, &project_abs);
            } else if !cve.is_empty() {
                let cand = project_abs.join("evidence").join(format!("{}.pcap", cve));
                if cand.is_file() {
                    pcap_path = cand.to_string_lossy().to_string();
                }
            }
        }

        let mut pcap_sha = String::new();
        let mut pcap_packets = String::new();
        let mut pcap_errs: Vec<String> = Vec::new();
        if !capture_err.is_empty() {
            pcap_errs.push(capture_err.clone());
        }
        if !pcap_path.is_empty() {
            let pp = Path::new(&pcap_path);
            if !pp.is_file() {
                pcap_errs.push(format!("PCAP 不存在: {}", pcap_path));
            } else {
                let probe = pcap_probe(pp, &[nonce.clone()]);
                let n = probe.as_ref().and_then(|r| r.packets);
                match (probe, n) {
                    (Some(r), Some(n)) if n >= 1 => {
                        pcap_packets = n.to_string();
                        pcap_sha = r.sha256.clone();
                        let pdir = pp.parent().unwrap_or_else(|| Path::new(".")).to_path_buf();
                        let pbase = pp
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_default();
                        let sums_path = pdir.join("SHA256SUMS");
                        if !sums_path.is_file() {
                            pcap_errs.push(format!("PCAP 所在目录缺 SHA256SUMS: {}", pdir.display()));
                        } else {
                            let mut known = HashMap::new();
                            known.insert(lexical_abs(pp), pcap_sha.clone());
                            let (ok, sums) = sums_verify(&sums_path, &pdir, &known);
                            if !ok {
                                pcap_errs.push(format!(
                                    "SHA256SUMS 校验失败: {}/SHA256SUMS",
                                    pdir.display()
                                ));
                            } else {
                                let registered = sums.contains_key(&pbase)
                                    || sums.keys().any(|k| {
                                        Path::new(k)
                                            .file_name()
                                            .map(|s| s.to_string_lossy() == pbase)
                                            .unwrap_or(false)
                                    });
                                if !registered {
                                    pcap_errs.push(format!("SHA256SUMS 未登记 {}", pbase));
                                }
                            }
                        }
                        let has_nonce = r
                            .contains
                            .get(&nonce)
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if verdict == "PASS" && !has_nonce {
                            pcap_errs.push(format!(
                                "PCAP 不包含本次 nonce={}（PoC 必须把 REPRO_NONCE 带进请求，抓包须覆盖本次运行）",
                                nonce
                            ));
                        }
                    }
                    (Some(_), _) => {
                        pcap_errs.push(format!("PCAP 0 帧或不可解析: {}", pcap_path));
                    }
                    (None, _) => {
                        pcap_errs.push(format!("PCAP 0 帧或不可解析: {}", pcap_path));
                    }
                }
            }
        }
        if !pcap_errs.is_empty() {
            if verdict == "PASS" {
                verdict = "FAIL".to_string();
                detail = pcap_errs[0].clone();
            } else {
                for e in &pcap_errs {
                    warn(&format!("PCAP/抓包问题: {}", e));
                }
            }
        }
        if verdict == "PASS" && pcap_sha.is_empty() {
            verdict = "FAIL".to_string();
            detail = "PASS 必须有可验证的 PCAP 证据（--capture-port/--capture-filter 或 --pcap 或 evidence/<CVE>.pcap）".to_string();
        }

        let mut report_path = String::new();
        if !report_arg.is_empty() {
            report_path = resolve_opt(&report_arg, &project_abs);
        } else if !cve.is_empty() {
            let cand = project_abs.join(format!("REPORT-{}.md", cve));
            if cand.is_file() {
                report_path = cand.to_string_lossy().to_string();
            }
        }
        if verdict == "PASS"
            && (report_path.is_empty() || !Path::new(&report_path).is_file())
        {
            warn(&format!(
                "PASS 但还没有报告文件（交付前需补 REPORT-{}.md）",
                if cve.is_empty() { "<CVE>" } else { &cve }
            ));
        }

        if update_manifest {
            if cve.is_empty() {
                err("✗ --update-manifest 需要 --cve <ID>");
                return EX_USAGE;
            }
            if !project_abs.join("MANIFEST.json").is_file() {
                err(&format!(
                    "✗ 找不到 {}/MANIFEST.json（用 scripts/status.sh --init 生成骨架）",
                    project_abs.display()
                ));
                return EX_USAGE;
            }
            let mrc = merge_manifest_entry(&MergeArgs {
                root: &project_abs,
                cve: &cve,
                verdict: &verdict,
                detail: &detail,
                poc: &poc_abs,
                pcap: &pcap_path,
                pcap_sha: &pcap_sha,
                pcap_packets: &pcap_packets,
                report: &report_path,
                nonce: &nonce,
                title: "",
                discovered_from: "",
            });
            if mrc != EX_OK {
                err("✗ 更新 MANIFEST.json 失败");
                return EX_FAIL;
            }
            let _ = update_candidate_results(&project_abs);
            update_readme_status(&project_abs);
        }

        if json_out {
            let packets_val = if !pcap_packets.is_empty()
                && pcap_packets.chars().all(|c| c.is_ascii_digit())
            {
                pcap_packets.parse::<i64>().map(|n| json!(n)).unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            let obj = json!({
                "poc": poc,
                "verdict": verdict,
                "detail": detail,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "pcap": if pcap_path.is_empty() { Value::Null } else { json!(pcap_path) },
                "pcap_sha256": if pcap_sha.is_empty() { Value::Null } else { json!(pcap_sha) },
                "pcap_packets": packets_val,
                "nonce": if nonce.is_empty() { Value::Null } else { json!(nonce) },
            });
            println!("{}", serde_json::to_string_pretty(&obj).unwrap_or_default());
        } else {
            println!("==================== 复现结论 ====================");
            println!("  PoC      : {}", poc);
            println!("  结论     : {}", verdict);
            println!("  说明     : {}", detail);
            println!("  退出码   : {}", rc);
            println!("  耗时     : {}s", elapsed);
            println!("  nonce    : {}", nonce);
            if !pcap_path.is_empty() {
                println!("  PCAP     : {}", pcap_path);
                println!(
                    "  PCAP 帧数: {}",
                    if pcap_packets.is_empty() { "<未知>" } else { &pcap_packets }
                );
                println!(
                    "  PCAP sha : {}",
                    if pcap_sha.is_empty() { "<未知>" } else { &pcap_sha }
                );
            }
            println!("==================================================");
            println!("--- PoC 输出（全量，不要只贴摘要）---");
            let _ = std::io::stdout().flush();
            if let Ok(mut f) = File::open(&run_log) {
                let mut buf = Vec::new();
                let _ = f.read_to_end(&mut buf);
                let _ = std::io::stdout().write_all(&buf);
                let _ = std::io::stdout().flush();
            }
            if !capture_err.is_empty() {
                let cap_nonempty = fs::metadata(&cap_log).map(|m| m.len() > 0).unwrap_or(false);
                if cap_nonempty {
                    println!();
                    println!("--- capture 日志（失败时）---");
                    if let Ok(mut f) = File::open(&cap_log) {
                        let mut buf = Vec::new();
                        let _ = f.read_to_end(&mut buf);
                        let _ = std::io::stdout().write_all(&buf);
                        let _ = std::io::stdout().flush();
                    }
                }
            }
            println!();
            println!("REPRO_VERIFY: {}", verdict);
        }

        if verdict == "PASS" {
            EX_OK
        } else if verdict == "FAIL" {
            EX_FAIL
        } else {
            EX_UNVERIFIED
        }
    })();

    let _ = fs::remove_file(&run_log);
    let _ = fs::remove_file(&cap_log);
    result
}

fn find_capture_script() -> PathBuf {
    crate::util::find_plugin_root()
        .join("kit")
        .join("scripts")
        .join("capture-pcap.sh")
}

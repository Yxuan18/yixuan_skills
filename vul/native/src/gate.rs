use crate::config::load_config;
use crate::pcap::pcap_probe;
use crate::util::sha256_file;
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

const EX_OK: i32 = 0;
const EX_FAIL: i32 = 1;
const EX_USAGE: i32 = 2;

const PRUNE: &[&str] = &[".git", "__pycache__", "node_modules", "build-qemu", ".venv"];

const PLACEHOLDERS_5: &[&str] = &[
    "CVE-XXXX-XXXXX",
    "PASS | FAIL | UNVERIFIED",
    "<产品",
    "<版本",
    "<一句话",
    "<镜像 digest",
    "<产品/型号",
    "<二进制",
    "<一句话描述",
    "<64 位 hex",
    "待核实（骨架自动生成",
];
const PLACEHOLDERS_6: &[&str] = &[
    "CVE-XXXX-XXXXX",
    "PASS | FAIL | UNVERIFIED",
    "<产品",
    "<版本",
    "<一句话",
    "<镜像 digest",
    "<产品/型号",
    "<二进制",
    "<一句话描述",
    "<64 位 hex",
    "<待核实",
];

static ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)",
    )
    .unwrap()
});
static ID_RE_ANCHORED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)$",
    )
    .unwrap()
});
static DIR_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9]+(_[A-Za-z0-9.+]+)+$").unwrap());
static DIGEST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^sha256:[0-9a-f]{64}$").unwrap());
static VERIFIED_AT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}([T ].*)?$").unwrap());
static NONCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{8,128}$").unwrap());
static HEX64_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").unwrap());
static ISO_VERIFIED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}([T ].*)?$").unwrap());
const IMAGE_ROLES: &[&str] = &["repro", "firmware"];
const FIRMWARE_MD_PLACEHOLDERS: &[&str] = &[
    "<原厂固件", "<固件版本", "<厂商", "<产品", "<仿真方式", "<已知偏差",
    "<瘦身", "<填写", "TODO",
];
static VERDICT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"复现结果[：:]\s*\**\s*(PASS|FAIL|UNVERIFIED)").unwrap()
});

fn err(msg: &str) {
    eprintln!("{}", msg);
}

fn warn(msg: &str) {
    eprintln!("⚠ {}", msg);
}

fn has_ph(s: &str, phs: &[&str]) -> bool {
    phs.iter().any(|p| s.contains(p))
}

fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn walk_files(root: &Path, exclude_prune: bool) -> Vec<PathBuf> {
    fn rec(dir: &Path, exclude_prune: bool, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                let name = e.file_name().to_string_lossy().to_string();
                if exclude_prune && PRUNE.contains(&name.as_str()) {
                    continue;
                }
                rec(&p, exclude_prune, out);
            } else if ft.is_file() {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    rec(root, exclude_prune, &mut out);
    out.sort();
    out
}

fn walk_dirs(root: &Path, exclude_prune: bool) -> Vec<PathBuf> {
    fn rec(dir: &Path, exclude_prune: bool, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                let name = e.file_name().to_string_lossy().to_string();
                if exclude_prune && PRUNE.contains(&name.as_str()) {
                    continue;
                }
                out.push(p.clone());
                rec(&p, exclude_prune, out);
            }
        }
    }
    let mut out = Vec::new();
    rec(root, exclude_prune, &mut out);
    out.sort();
    out
}

fn scan_forbidden(root: &Path, lits: &[String]) -> Vec<(String, String)> {
    let mut hits = Vec::new();
    for p in walk_files(root, true) {
        let data = match fs::read(&p) {
            Ok(d) => d,
            Err(e) => {
                err(&format!("✗ 无法读取 {}: {}", p.display(), e));
                std::process::exit(EX_USAGE);
            }
        };
        let head = &data[..data.len().min(8192)];
        if head.contains(&0u8) {
            continue;
        }
        let text = String::from_utf8_lossy(&data).to_lowercase();
        let r = rel(root, &p);
        for lit in lits {
            if text.contains(&lit.to_lowercase()) {
                hits.push((r.clone(), lit.clone()));
            }
        }
    }
    hits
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

fn py_repr(v: &Value) -> String {
    match v {
        Value::String(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")),
        other => py_str(other),
    }
}

fn norm_rel(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in p.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    parts.join("/")
}

fn parse_sums(path: &Path) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(text) = fs::read_to_string(path) else {
        return out;
    };
    for ln in text.lines() {
        let s = ln.trim();
        // ^([0-9a-fA-F]{64})\s+\*?(.+)$
        let mut hash = String::new();
        let mut rest = "";
        let bytes = s.as_bytes();
        if bytes.len() >= 64 && bytes[..64].iter().all(|b| b.is_ascii_hexdigit()) {
            let after = &s[64..];
            let trimmed = after.trim_start();
            if trimmed.len() < after.len() {
                hash = s[..64].to_lowercase();
                let t = trimmed.strip_prefix('*').unwrap_or(trimmed);
                rest = t.trim();
            }
        }
        if hash.is_empty() || rest.is_empty() {
            continue;
        }
        let name = rest.strip_prefix("./").unwrap_or(rest).to_string();
        out.insert(name, hash);
    }
    out
}

fn check_python_syntax(files: &[PathBuf]) -> HashMap<PathBuf, String> {
    let mut out = HashMap::new();
    if files.is_empty() {
        return out;
    }
    let script = "import sys\nfor p in sys.argv[1:]:\n    try:\n        src=open(p,encoding='utf-8',errors='replace').read()\n        compile(src,p,'exec')\n        print('OK\\t'+p)\n    except SyntaxError as e:\n        print('ERR\\t'+p+'\\t'+str(e))\n    except OSError as e:\n        print('ERR\\t'+p+'\\t'+str(e))\n";
    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(script);
    for f in files {
        cmd.arg(f);
    }
    match cmd.output() {
        Ok(o) => {
            let text = String::from_utf8_lossy(&o.stdout);
            for line in text.lines() {
                let mut parts = line.splitn(3, '\t');
                let status = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                if status == "ERR" {
                    let msg = parts.next().unwrap_or("syntax error").to_string();
                    out.insert(PathBuf::from(path), msg);
                }
            }
        }
        Err(e) => {
            for f in files {
                out.insert(f.clone(), format!("python3 unavailable: {}", e));
            }
        }
    }
    out
}


#[derive(Clone, Debug)]
struct ImageInfo {
    role: String,
    digest: Option<String>,
    tar: Option<(String, i64)>,
    is_firmware: bool,
}

fn nonempty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_string())
}

fn validate_probe(c: &Value, label: &str, errs: &mut Vec<String>, seen: &mut HashSet<String>) -> Option<String> {
    let Some(obj) = c.as_object() else {
        errs.push(format!("{} 必须是对象", label));
        return None;
    };
    let name = match nonempty_str(obj.get("name")) {
        Some(n) => {
            if !seen.insert(n.clone()) {
                errs.push(format!("{}.name 重复: {}", label, n));
            }
            Some(n)
        }
        None => {
            errs.push(format!("{}.name 必须是非空字符串", label));
            None
        }
    };
    let proto = obj.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
    if proto != "http" && proto != "tcp" {
        errs.push(format!("{}.protocol 必须是 http 或 tcp", label));
    }
    let port_ok = obj.get("port").and_then(|v| v.as_i64()).map(|p| (1..=65535).contains(&p)).unwrap_or(false);
    if !port_ok {
        errs.push(format!("{}.port 必须是 1-65535 的整数", label));
    }
    if proto == "http" {
        let path_ok = obj.get("path").and_then(|v| v.as_str()).map(|p| p.starts_with('/')).unwrap_or(false);
        if !path_ok {
            errs.push(format!("{}.path 必须是以 / 开头的字符串", label));
        }
        if obj.contains_key("method") && nonempty_str(obj.get("method")).is_none() {
            errs.push(format!("{}.method 必须是非空字符串", label));
        }
        if let Some(hdrs) = obj.get("headers") {
            let ok = hdrs.as_object().map(|m| {
                m.iter().all(|(k, v)| !k.is_empty() && v.is_string())
            }).unwrap_or(false);
            if !ok {
                errs.push(format!("{}.headers 必须是字符串到字符串的对象", label));
            }
        }
        if obj.contains_key("body") && obj.get("body").map(|v| !v.is_string()).unwrap_or(true) {
            errs.push(format!("{}.body 必须是字符串", label));
        }
        if obj.contains_key("expect_code") {
            let ok = obj.get("expect_code").and_then(|v| v.as_i64()).map(|n| (100..=599).contains(&n)).unwrap_or(false);
            if !ok {
                errs.push(format!("{}.expect_code 必须是 100-599 的整数", label));
            }
        }
        if obj.contains_key("expect_body") && nonempty_str(obj.get("expect_body")).is_none() {
            errs.push(format!("{}.expect_body 必须是非空字符串", label));
        }
    }
    name
}

fn validate_verification(
    e: &Value,
    label: &str,
    errs: &mut Vec<String>,
    digest: Option<&str>,
    raw_checks: &[Value],
    check_names: &[String],
    fw: Option<&Value>,
) {
    let Some(ver) = e.get("verification").and_then(|v| v.as_object()) else {
        errs.push(format!("{}.verification 缺失：固件镜像必须由 firmware-verify.sh 校验并回写", label));
        return;
    };
    if ver.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        errs.push(format!("{}.verification.ok 必须为 true（未通过固件校验）", label));
    }
    let vd = ver.get("image_digest").and_then(|v| v.as_str());
    if !(vd.is_some() && digest.is_some() && vd == digest) {
        errs.push(format!("{}.verification.image_digest 必须等于该镜像 digest（防止旧验证挂到新镜像）", label));
    }
    let va_ok = ver.get("verified_at").and_then(|v| v.as_str()).map(|s| ISO_VERIFIED_RE.is_match(s)).unwrap_or(false);
    if !va_ok {
        errs.push(format!("{}.verification.verified_at 必须是 ISO 日期/时间", label));
    }
    let total = raw_checks.len() as i64;
    if ver.get("checks_total").and_then(|v| v.as_i64()) != Some(total)
        || ver.get("checks_passed").and_then(|v| v.as_i64()) != Some(total)
    {
        errs.push(format!("{}.verification checks_total/checks_passed 必须等于 checks 数 {}", label, total));
    }
    match ver.get("results").and_then(|v| v.as_array()) {
        Some(results) if results.len() == raw_checks.len() => {
            let mut res_names: HashSet<String> = HashSet::new();
            for r in results {
                let Some(ro) = r.as_object() else {
                    errs.push(format!("{}.verification.results 条目必须含 name/ok", label));
                    continue;
                };
                let Some(name) = nonempty_str(ro.get("name")) else {
                    errs.push(format!("{}.verification.results 条目必须含 name/ok", label));
                    continue;
                };
                if ro.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                    errs.push(format!("{}.verification.results[{}].ok 必须为 true", label, name));
                }
                res_names.insert(name);
            }
            for n in check_names {
                if !res_names.contains(n) {
                    errs.push(format!("{}.verification.results 缺少探测结果: {}", label, n));
                }
            }
        }
        _ => errs.push(format!("{}.verification.results 必须与 checks 一一对应", label)),
    }
    if fw.and_then(|f| f.get("restart")).and_then(|v| v.as_bool()) == Some(true)
        && ver.get("restart_ok").and_then(|v| v.as_bool()) != Some(true)
    {
        errs.push(format!("{}.verification.restart_ok 必须为 true（firmware.restart=true）", label));
    }
}

fn validate_slimming(
    obj: &serde_json::Map<String, Value>,
    label: &str,
    errs: &mut Vec<String>,
    role: &str,
    digest: Option<&str>,
) {
    let expected = match role {
        "repro" => Some("repro-rebuild"),
        "firmware" => Some("firmware-lossless"),
        _ => None,
    };
    let Some(expected) = expected else { return; };
    let Some(sl) = obj.get("slimming").and_then(|v| v.as_object()) else {
        errs.push(format!(
            "{}.slimming 缺失：镜像交付必须登记瘦身审计（profile/before_bytes/after_bytes/methods/verified_digest）",
            label
        ));
        return;
    };
    let profile = sl.get("profile").and_then(|v| v.as_str());
    if profile != Some(expected) {
        let actual = sl.get("profile").map(py_repr).unwrap_or_else(|| "None".to_string());
        errs.push(format!(
            "{}.slimming.profile 对 role={} 必须是 {}（实际 {}）",
            label, role, expected, actual
        ));
    }
    let before = sl.get("before_bytes").and_then(|v| v.as_i64());
    let after = sl.get("after_bytes").and_then(|v| v.as_i64());
    let before_ok = before.map(|n| n > 0).unwrap_or(false);
    let after_ok = after.map(|n| n > 0).unwrap_or(false);
    if !before_ok {
        errs.push(format!("{}.slimming.before_bytes 必须是正整数", label));
    }
    if !after_ok {
        errs.push(format!("{}.slimming.after_bytes 必须是正整数", label));
    }
    if before_ok && after_ok {
        let (b, a) = (before.unwrap(), after.unwrap());
        if a > b {
            errs.push(format!(
                "{}.slimming.after_bytes ({}) 不能大于 before_bytes ({})",
                label, a, b
            ));
        } else if a == b && nonempty_str(sl.get("no_shrink_reason")).is_none() {
            errs.push(format!(
                "{}.slimming.after_bytes 未小于 before_bytes，必须登记 no_shrink_reason",
                label
            ));
        }
    }
    if sl.contains_key("no_shrink_reason") && nonempty_str(sl.get("no_shrink_reason")).is_none() {
        errs.push(format!(
            "{}.slimming.no_shrink_reason 必须是非空字符串",
            label
        ));
    }
    let methods_ok = sl.get("methods").and_then(|v| v.as_array()).map(|a| {
        !a.is_empty()
            && a.iter().all(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
    }).unwrap_or(false);
    if !methods_ok {
        errs.push(format!(
            "{}.slimming.methods 必须是非空字符串数组（至少一项瘦身手段）",
            label
        ));
    }
    let vd = sl.get("verified_digest").and_then(|v| v.as_str());
    let vd_ok = vd.map(|s| DIGEST_RE.is_match(s)).unwrap_or(false);
    if !vd_ok {
        errs.push(format!(
            "{}.slimming.verified_digest 必须是 sha256:<64 位小写 hex>",
            label
        ));
    } else if let Some(d) = digest {
        if vd != Some(d) {
            errs.push(format!(
                "{}.slimming.verified_digest 必须等于该镜像 digest（防止瘦身审计挂到未重验镜像）",
                label
            ));
        }
    }
    let ru = sl.get("rootfs_unchanged");
    if profile == Some("firmware-lossless") {
        if ru.and_then(|v| v.as_bool()) != Some(true) {
            errs.push(format!(
                "{}.slimming.rootfs_unchanged 在 firmware-lossless 下必须为 true（不得裁剪固件 rootfs）",
                label
            ));
        }
    } else if ru.is_some() && !ru.map(|v| v.is_boolean()).unwrap_or(false) {
        errs.push(format!(
            "{}.slimming.rootfs_unchanged 必须是布尔值",
            label
        ));
    }
}

fn validate_image_object(
    e: &Value,
    label: &str,
    errs: &mut Vec<String>,
    role_required: bool,
    require_verification: bool,
) -> Option<ImageInfo> {
    let Some(obj) = e.as_object() else {
        errs.push(format!("{} 必须是对象", label));
        return None;
    };
    if nonempty_str(obj.get("tag")).is_none() {
        errs.push(format!("{}.tag 必须是非空字符串", label));
    }
    let digest = obj.get("digest").and_then(|v| v.as_str()).map(|s| s.to_string());
    let digest_ok = digest.as_deref().map(|s| DIGEST_RE.is_match(s)).unwrap_or(false);
    if !digest_ok {
        let actual = obj.get("digest").cloned().unwrap_or(Value::Null);
        errs.push(format!("{}.digest 必须是 sha256:<64 位小写 hex>（实际 {}）", label, py_repr(&actual)));
    }
    let role_val = obj.get("role");
    let role = if role_required {
        match role_val.and_then(|v| v.as_str()) {
            Some(r) if IMAGE_ROLES.contains(&r) => r.to_string(),
            _ => {
                errs.push(format!("{}.role 必须是 repro 或 firmware", label));
                role_val.and_then(|v| v.as_str()).unwrap_or("").to_string()
            }
        }
    } else {
        match role_val {
            None | Some(Value::Null) => "repro".to_string(),
            Some(v) => match v.as_str() {
                Some(r) if IMAGE_ROLES.contains(&r) => r.to_string(),
                _ => {
                    errs.push(format!("{}.role 必须是 repro 或 firmware", label));
                    "".to_string()
                }
            },
        }
    };
    let fidelity = obj.get("fidelity").and_then(|v| v.as_str());
    let tar_sha = obj.get("tar_sha256").and_then(|v| v.as_str()).filter(|s| HEX64_RE.is_match(s)).map(|s| s.to_string());
    let tar_bytes = obj.get("tar_bytes").and_then(|v| v.as_i64()).filter(|n| *n > 0);
    let mut tar_info: Option<(String, i64)> = None;
    let sha_ok = tar_sha.is_some();
    let bytes_ok = tar_bytes.is_some();
    if !sha_ok {
        errs.push(format!("{}.tar_sha256 必须是 64 位小写 hex（镜像交付必填）", label));
    }
    if !bytes_ok {
        errs.push(format!("{}.tar_bytes 必须是正整数（镜像交付必填）", label));
    }
    if sha_ok && bytes_ok {
        tar_info = Some((tar_sha.clone().unwrap(), tar_bytes.unwrap()));
    }
    if role == "repro" {
        if let Some(fid) = fidelity {
            if fid != "service-repro" {
                errs.push(format!("{}.fidelity 对 repro 镜像只能省略或为 service-repro", label));
            }
        }
    } else if role == "firmware" {
        if !matches!(fidelity, Some("rootfs-userspace") | Some("system-emulated")) {
            errs.push(format!("{}.fidelity 必须是 rootfs-userspace|system-emulated", label));
        }
        let fw = obj.get("firmware");
        let mut raw_checks: Vec<Value> = Vec::new();
        let mut check_names: Vec<String> = Vec::new();
        match fw {
            Some(Value::Object(f)) => {
                for k in ["vendor", "product", "version", "filename", "source", "extraction_tool"] {
                    if nonempty_str(f.get(k)).is_none() {
                        errs.push(format!("{}.firmware.{} 必须是非空字符串", label, k));
                    }
                }
                if let Some(fn_s) = f.get("filename").and_then(|v| v.as_str()) {
                    if fn_s.contains('/') || fn_s.contains('\\') || fn_s.contains("..") {
                        errs.push(format!("{}.firmware.filename 必须是纯文件名（不含路径/..）", label));
                    }
                }
                for k in ["sha256", "rootfs_sha256"] {
                    let ok = f.get(k).and_then(|v| v.as_str()).map(|s| HEX64_RE.is_match(s)).unwrap_or(false);
                    if !ok {
                        errs.push(format!("{}.firmware.{} 必须是 64 位小写 hex", label, k));
                    }
                }
                let mods_ok = f.get("modifications").and_then(|v| v.as_array()).map(|a| {
                    a.iter().all(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
                }).unwrap_or(false);
                if !mods_ok {
                    errs.push(format!("{}.firmware.modifications 必须是字符串数组（无改动也要写 []）", label));
                }
                let fb = match f.get("fallback") {
                    None => false,
                    Some(v) => match v.as_bool() {
                        Some(b) => b,
                        None => {
                            errs.push(format!("{}.firmware.fallback 必须是布尔值", label));
                            false
                        }
                    },
                };
                let reqv = f.get("requested_version");
                if reqv.is_some() && reqv.and_then(|v| v.as_str()).map(|s| !s.trim().is_empty()).unwrap_or(false) == false {
                    errs.push(format!("{}.firmware.requested_version 必须是非空字符串", label));
                }
                if fb {
                    if nonempty_str(f.get("requested_version")).is_none() {
                        errs.push(format!("{}.firmware.fallback=true 必须登记 requested_version", label));
                    }
                    if nonempty_str(f.get("fallback_reason")).is_none() {
                        errs.push(format!("{}.firmware.fallback=true 必须登记 fallback_reason", label));
                    }
                }
                let req_str = nonempty_str(f.get("requested_version"));
                let ver_str = nonempty_str(f.get("version"));
                if let (Some(a), Some(b)) = (req_str, ver_str) {
                    if a != b && !fb {
                        errs.push(format!("{}.firmware.version 与 requested_version 不一致，必须显式 fallback=true + fallback_reason", label));
                    }
                }
                if f.contains_key("restart") && f.get("restart").map(|v| !v.is_boolean()).unwrap_or(true) {
                    errs.push(format!("{}.firmware.restart 必须是布尔值", label));
                }
            }
            _ => errs.push(format!("{}.firmware 必须是对象（vendor/product/version/filename/sha256/source/rootfs_sha256/extraction_tool/modifications）", label)),
        }
        match obj.get("emulation") {
            Some(Value::Object(emu)) => {
                let mode = emu.get("mode").and_then(|v| v.as_str()).unwrap_or("");
                if !matches!(mode, "qemu-user" | "qemu-system" | "native") {
                    errs.push(format!("{}.emulation.mode 必须是 qemu-user|qemu-system|native", label));
                }
                if nonempty_str(emu.get("arch")).is_none() {
                    errs.push(format!("{}.emulation.arch 必须是非空字符串", label));
                }
                let lims = emu.get("limitations").and_then(|v| v.as_array());
                let lims_ok = lims.map(|a| a.iter().all(|x| x.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))).unwrap_or(false);
                if !lims_ok {
                    errs.push(format!("{}.emulation.limitations 必须是字符串数组（必须如实列出仿真缺口）", label));
                }
                let lims_nonempty = lims.map(|a| !a.is_empty()).unwrap_or(false);
                if fidelity == Some("rootfs-userspace") {
                    if !matches!(mode, "qemu-user" | "native") {
                        errs.push(format!("{}.emulation.mode 与 fidelity=rootfs-userspace 不符（应为 qemu-user 或 native）", label));
                    }
                    if !lims_nonempty {
                        errs.push(format!("{}.emulation.limitations 在 rootfs-userspace 下不能为空（必须列出内核/硬件等缺口）", label));
                    }
                } else if fidelity == Some("system-emulated") && mode != "qemu-system" {
                    errs.push(format!("{}.emulation.mode 与 fidelity=system-emulated 不符（应为 qemu-system）", label));
                }
            }
            _ => errs.push(format!("{}.emulation 必须是对象（mode/arch/limitations）", label)),
        }
        match obj.get("checks").and_then(|v| v.as_array()) {
            Some(arr) if !arr.is_empty() => {
                raw_checks = arr.clone();
                let mut seen = HashSet::new();
                for (j, c) in raw_checks.iter().enumerate() {
                    if let Some(n) = validate_probe(c, &format!("{}.checks[{}]", label, j), errs, &mut seen) {
                        check_names.push(n);
                    }
                }
            }
            _ => errs.push(format!("{}.checks 必须是非空探测数组（至少一条 http/tcp 探测）", label)),
        }
        if require_verification {
            validate_verification(e, label, errs, digest.as_deref(), &raw_checks, &check_names, fw);
        }
    }
    validate_slimming(obj, label, errs, &role, if digest_ok { digest.as_deref() } else { None });
    let is_firmware = role == "firmware";
    Some(ImageInfo {
        role,
        digest: if digest_ok { digest } else { None },
        tar: tar_info,
        is_firmware,
    })
}

fn validate_images_spec(m: &Value, errs: &mut Vec<String>) -> Vec<ImageInfo> {
    let mut infos: Vec<ImageInfo> = Vec::new();
    let raw_images = m.get("images");
    let has_images_key = raw_images.map(|v| !v.is_null()).unwrap_or(false);
    let legacy = m.get("image");
    if has_images_key {
        let arr: Vec<Value> = match raw_images.and_then(|v| v.as_array()) {
            Some(a) if !a.is_empty() => a.clone(),
            _ => {
                errs.push("images 必须是非空数组".to_string());
                Vec::new()
            }
        };
        for (i, e) in arr.iter().enumerate() {
            if let Some(info) = validate_image_object(e, &format!("images[{}]", i), errs, true, true) {
                infos.push(info);
            }
        }
        if let Some(lv) = legacy {
            if !lv.is_null() {
                let Some(lo) = lv.as_object() else {
                    errs.push("image 必须是对象（含 tag/digest）".to_string());
                    return infos;
                };
                let matched = arr.iter().any(|e| {
                    e.as_object().map(|eo| {
                        eo.get("tag") == lo.get("tag") && eo.get("digest") == lo.get("digest")
                    }).unwrap_or(false)
                });
                if !matched {
                    errs.push("同时存在 image 与 images 时，image 必须与 images 中某项的 tag/digest 一致".to_string());
                }
            }
        }
    } else {
        match legacy {
            Some(v) if v.is_object() => {
                if let Some(info) = validate_image_object(v, "image", errs, false, true) {
                    infos.push(info);
                }
            }
            _ => errs.push("image 必须是对象（含 tag/digest），或多镜像使用非空 images 数组".to_string()),
        }
    }
    let mut roles = HashSet::new();
    for i in &infos {
        if !i.role.is_empty() && !roles.insert(i.role.clone()) {
            errs.push("images 的 role 不能重复（repro / firmware 各最多一个）".to_string());
            break;
        }
    }
    infos
}

fn validate_tar_delivery(root_abs: &Path, infos: &[ImageInfo], tar_dir: &Path, errs: &mut Vec<String>) {
    if let Ok(rd) = fs::read_dir(root_abs) {
        for e in rd.flatten() {
            let fn_name = e.file_name().to_string_lossy().to_string();
            if fn_name.ends_with(".tar") {
                errs.push(format!(
                    "交付目录内不得放 tar（移到交付目录外并用 --tar-dir 指定）: {}",
                    fn_name
                ));
            }
        }
    }
    let mut declared: Vec<(String, String, i64)> = Vec::new();
    for i in infos {
        if let Some((sha, b)) = &i.tar {
            declared.push((i.role.clone(), sha.clone(), *b));
        }
    }
    if declared.is_empty() {
        return;
    }
    let root_real = fs::canonicalize(root_abs).unwrap_or_else(|_| root_abs.to_path_buf());
    let td_real = fs::canonicalize(tar_dir).unwrap_or_else(|_| tar_dir.to_path_buf());
    if td_real == root_real || td_real.starts_with(&root_real) {
        errs.push(format!(
            "外部 tar 目录不能在交付目录内: {}（tar 必须放在交付目录之外）",
            tar_dir.display()
        ));
        return;
    }
    if !tar_dir.is_dir() {
        errs.push(format!(
            "外部 tar 目录不存在或不是目录: {}（用 --tar-dir DIR 或 VUL_TAR_DIR 指定）",
            tar_dir.display()
        ));
        return;
    }
    let mut tnames: Vec<String> = Vec::new();
    match fs::read_dir(tar_dir) {
        Ok(rd) => {
            for e in rd.flatten() {
                tnames.push(e.file_name().to_string_lossy().to_string());
            }
        }
        Err(e) => {
            errs.push(format!("无法读取外部 tar 目录 {}: {}", tar_dir.display(), e));
            return;
        }
    }
    tnames.sort();
    let mut computed: Vec<(String, String, i64)> = Vec::new();
    for fn_name in tnames {
        if !fn_name.ends_with(".tar") {
            continue;
        }
        let p = tar_dir.join(&fn_name);
        if fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
            errs.push(format!("外部 tar 不能是符号链接: {}", fn_name));
            continue;
        }
        if !p.is_file() {
            continue;
        }
        match sha256_file(&p) {
            Ok(h) => {
                let b = fs::metadata(&p).map(|m| m.len() as i64).unwrap_or(-1);
                computed.push((fn_name, h, b));
            }
            Err(e) => errs.push(format!("无法读取外部 tar {}: {}", fn_name, e)),
        }
    }
    for (role, sha, nbytes) in &declared {
        let matched = computed.iter().any(|(_, h, b)| h == sha && b == nbytes);
        if !matched {
            if let Some((same_name, _, _)) = computed.iter().find(|(_, h, _)| h == sha) {
                errs.push(format!(
                    "镜像 role={} 声明的 tar_bytes={} 与实际 {} 大小不一致",
                    role, nbytes, same_name
                ));
            } else {
                errs.push(format!(
                    "镜像 role={} 声明的 tar 未在外部 tar 目录找到（sha256={}, bytes={}；目录 {}，可用 --tar-dir 指定）",
                    role, sha, nbytes, tar_dir.display()
                ));
            }
        }
    }
}

fn validate_firmware_md(root_abs: &Path, infos: &[ImageInfo], errs: &mut Vec<String>) {
    if !infos.iter().any(|i| i.is_firmware) {
        return;
    }
    let fp = root_abs.join("FIRMWARE.md");
    if !fp.is_file() {
        errs.push("固件镜像项目必须提供顶层 FIRMWARE.md（固件来源/仿真方式/改动集/已知偏差/验证方式）".to_string());
        return;
    }
    match fs::read_to_string(&fp) {
        Ok(txt) => {
            if txt.trim().is_empty() {
                errs.push("FIRMWARE.md 不能为空".to_string());
            } else if has_ph(&txt, FIRMWARE_MD_PLACEHOLDERS) {
                errs.push("FIRMWARE.md 仍含模板占位符".to_string());
            }
        }
        Err(e) => errs.push(format!("无法读取 FIRMWARE.md: {}", e)),
    }
}

fn gate_impl(argv: &[String]) -> i32 {
    let mut root_s = ".".to_string();
    let mut tar_arg: Option<String> = None;
    let mut positional = 0;
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "-h" || a == "--help" {
            return EX_OK;
        }
        if a == "--tar-dir" {
            if i + 1 >= argv.len() {
                err("--tar-dir 需要一个目录参数");
                return EX_USAGE;
            }
            tar_arg = Some(argv[i + 1].clone());
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            err(&format!("未知参数: {}", a));
            return EX_USAGE;
        }
        positional += 1;
        if positional > 1 {
            err(&format!("多余参数: {}", a));
            return EX_USAGE;
        }
        root_s = a.to_string();
        i += 1;
    }
    let root = PathBuf::from(&root_s);
    if !root.is_dir() {
        err(&format!("✗ 目录不存在: {}", root_s));
        return EX_USAGE;
    }
    let root_abs = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    let root_base = root_abs
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let tar_dir: PathBuf = if let Some(t) = tar_arg {
        let p = PathBuf::from(t);
        if p.is_absolute() {
            p
        } else {
            env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
        }
    } else if let Ok(t) = env::var("VUL_TAR_DIR") {
        if !t.is_empty() {
            let p = PathBuf::from(t);
            if p.is_absolute() {
                p
            } else {
                env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
            }
        } else {
            PathBuf::from(format!("{}_artifacts", root_abs.to_string_lossy()))
        }
    } else {
        PathBuf::from(format!("{}_artifacts", root_abs.to_string_lossy()))
    };
    let mut bad = false;

    // 1) forbidden literal scan
    println!("== [1/9] 敏感字面量泄漏扫描（文本文件，不分大小写）==");
    let mut bad1 = false;
    let cfg = load_config();
    let lits: Vec<String> = match &cfg {
        Ok(c) => c
            .get("forbidden_literals")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        Err(e) => {
            err(&format!("✗ 读取配置失败（无法完成扫描，按失败处理）: {}", e));
            bad1 = true;
            Vec::new()
        }
    };
    if cfg.is_ok() && lits.is_empty() {
        err("✗ 配置里没有可扫描的 forbidden_literals（检查 config.json）");
        bad1 = true;
    }
    let allow = env::var("DELIVERY_ALLOW_FORBIDDEN")
        .ok()
        .or_else(|| env::var("DELIVERY_ALLOW_TOPSEC").ok())
        .unwrap_or_else(|| "0".to_string());
    if cfg.is_ok() && !bad1 {
        let hits = scan_forbidden(&root_abs, &lits);
        let mut any_hit = false;
        for (relp, lit) in &hits {
            any_hit = true;
            if allow == "1" {
                warn(&format!(
                    "含敏感字面量 {}（DELIVERY_ALLOW_FORBIDDEN=1 放行，需用户明确同意）: {}",
                    lit, relp
                ));
            } else {
                err(&format!("✗ 含敏感字面量 {}: {}", lit, relp));
            }
        }
        if any_hit && allow != "1" {
            err("  （目标本身就是该命名空间产品时，经用户明确同意可设 DELIVERY_ALLOW_FORBIDDEN=1）");
            bad1 = true;
        }
    }
    if !bad1 {
        println!("  ok");
    } else {
        bad = true;
    }

    // 2) directory naming
    println!("== [2/9] 目录名不带 ID；工作目录 <软件>_<版本>（_ 分隔）==");
    let mut badd = false;
    if ID_RE.is_match(&root_base) {
        err(&format!(
            "✗ 项目目录名含 ID: {} — 应为 <软件>_<版本>（_ 分隔），如 dlink_dir816l_2.06b01",
            root_base
        ));
        badd = true;
    } else if !DIR_NAME_RE.is_match(&root_base) {
        warn(&format!(
            "项目目录名不符 <软件>_<版本>（_ 分隔）: {}（仅提示）",
            root_base
        ));
    }
    for d in walk_dirs(&root_abs, true) {
        let name = d.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if ID_RE.is_match(&name) {
            err(&format!("✗ 目录名含 ID: {}", rel(&root_abs, &d)));
            badd = true;
        }
    }
    if !badd {
        println!("  ok");
    } else {
        bad = true;
    }

    // 3) POC / PCAP naming
    println!("== [3/9] POC / PCAP 以 ID 命名 ==");
    let mut bad3 = false;
    let poc_dir = root_abs.join("poc");
    if poc_dir.is_dir() {
        for p in walk_files(&poc_dir, false) {
            let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if !bn.ends_with(".py") {
                continue;
            }
            if bn == "__init__.py" || bn.starts_with('_') {
                continue;
            }
            if !ID_RE.is_match(&bn) {
                err(&format!("✗ POC 文件名缺 ID: {}", rel(&root_abs, &p)));
                bad3 = true;
            }
        }
    }
    for p in walk_files(&root_abs, true) {
        if !p.to_string_lossy().ends_with(".pcap") {
            continue;
        }
        let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if bn.starts_with("CVE-batch-") {
            continue;
        }
        if !ID_RE.is_match(&bn) {
            err(&format!("✗ PCAP 文件名缺 ID: {}", rel(&root_abs, &p)));
            bad3 = true;
        }
    }
    if !bad3 {
        println!("  ok");
    } else {
        bad = true;
    }

    // 4) document naming
    println!("== [4/9] 文档以 ID 命名（README/INDEX/LICENSE/CHANGELOG 除外）==");
    let mut bad4 = false;
    let mut doc_paths: BTreeSet<PathBuf> = BTreeSet::new();
    if let Ok(rd) = fs::read_dir(&root_abs) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() && p.to_string_lossy().ends_with(".md") {
                doc_paths.insert(p);
            }
        }
    }
    for sub in ["docs", "report", "reports", "analysis"] {
        let d = root_abs.join(sub);
        if d.is_dir() {
            for p in walk_files(&d, false) {
                if p.to_string_lossy().ends_with(".md") {
                    doc_paths.insert(p);
                }
            }
        }
    }
    for p in doc_paths {
        let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if matches!(bn.as_str(), "README.md" | "INDEX.md" | "LICENSE.md" | "CHANGELOG.md" | "FIRMWARE.md") {
            continue;
        }
        if !ID_RE.is_match(&bn) {
            err(&format!("✗ 文档文件名缺 ID: {}", rel(&root_abs, &p)));
            bad4 = true;
        }
    }
    if !bad4 {
        println!("  ok");
    } else {
        bad = true;
    }

    // 5) MANIFEST schema
    println!("== [5/9] MANIFEST.json 契约（镜像角色/固件溯源与校验/tar / 三态 / evidence / nonce）==");
    let mp = root_abs.join("MANIFEST.json");
    let mut manifest: Option<Value> = None;
    let mut manifest_err: Option<String> = None;
    if !mp.is_file() {
        err("✗ 缺少 MANIFEST.json（交付契约）。用 scripts/status.sh --init 生成骨架并逐条核实。");
        manifest_err = Some("missing".to_string());
        bad = true;
    } else {
        match fs::read_to_string(&mp)
            .map_err(|e| e.to_string())
            .and_then(|s| serde_json::from_str::<Value>(&s).map_err(|e| e.to_string()))
        {
            Ok(v) => {
                if !v.is_object() {
                    err("✗ MANIFEST.json 顶层必须是对象");
                    manifest_err = Some("type".to_string());
                    bad = true;
                } else {
                    manifest = Some(v);
                }
            }
            Err(e) => {
                err(&format!("✗ MANIFEST.json 不是合法 JSON: {}", e));
                manifest_err = Some(e);
                bad = true;
            }
        }
    }
    if manifest_err.is_none() {
        let m = manifest.as_ref().unwrap();
        let mut errs: Vec<String> = Vec::new();
        if m.get("schema").and_then(|v| v.as_i64()) != Some(1) {
            let actual = m.get("schema").map(py_repr).unwrap_or_else(|| "None".to_string());
            errs.push(format!("schema 必须为 1（实际 {}）", actual));
        }
        for key in ["software", "version"] {
            let v = m.get(key).cloned().unwrap_or(Value::Null);
            match v.as_str() {
                Some(s) if !s.trim().is_empty() => {
                    if has_ph(s, PLACEHOLDERS_5) {
                        errs.push(format!("{} 仍是模板占位符: {}", key, py_repr(&v)));
                    }
                }
                _ => errs.push(format!("{} 必须是非空字符串", key)),
            }
        }
        let images_infos = validate_images_spec(m, &mut errs);
        let has_firmware = images_infos.iter().any(|i| i.is_firmware);
        let digests: HashSet<String> = images_infos.iter().filter_map(|i| i.digest.clone()).collect();
        let tar_declared = images_infos.iter().any(|i| i.tar.is_some());
        let need_bind = images_infos.len() > 1 || has_firmware || tar_declared;
        let raw_cves = m.get("cves");
        let cves: Vec<Value> = match raw_cves.and_then(|v| v.as_array()) {
            Some(a) if !a.is_empty() || has_firmware => a.clone(),
            Some(_) => {
                errs.push("cves 必须是非空数组（纯镜像交付仅允许已登记的 firmware 镜像并完成 firmware-verify）".to_string());
                Vec::new()
            }
            None => {
                errs.push("cves 必须是数组".to_string());
                Vec::new()
            }
        };
        let mut seen: HashSet<String> = HashSet::new();
        let mut pass = 0usize;
        let mut fail_n = 0usize;
        let mut unv = 0usize;
        for (i, c) in cves.iter().enumerate() {
            let Some(obj) = c.as_object() else {
                errs.push(format!("cves[{}] 不是对象", i));
                continue;
            };
            let cid = obj
                .get("id")
                .map(py_str)
                .unwrap_or_else(|| "".to_string());
            if !ID_RE_ANCHORED.is_match(&cid) {
                errs.push(format!(
                    "非法 ID: {}（支持 CVE-YYYY-NNNN+ / GHSA-xxxx-xxxx-xxxx / VULN-<slug>）",
                    py_repr(&Value::String(cid.clone()))
                ));
            }
            let key = cid.to_uppercase();
            if !seen.insert(key) {
                errs.push(format!("重复 ID: {}", cid));
            }
            let v = obj.get("verdict").cloned().unwrap_or(Value::Null);
            match v.as_str() {
                Some("PASS") => pass += 1,
                Some("FAIL") => fail_n += 1,
                Some("UNVERIFIED") => unv += 1,
                _ => errs.push(format!(
                    "{}: verdict 必须为 PASS/FAIL/UNVERIFIED（实际 {}）",
                    cid,
                    py_repr(&v)
                )),
            }
            let title = obj.get("title").cloned().unwrap_or(Value::Null);
            match title.as_str() {
                Some(s) if !s.trim().is_empty() => {
                    if has_ph(s, PLACEHOLDERS_5) {
                        errs.push(format!("{}: title 仍是模板占位符: {}", cid, py_repr(&title)));
                    }
                }
                _ => errs.push(format!("{}: title 必须是非空字符串", cid)),
            }
            let ev = obj.get("evidence").cloned().unwrap_or(Value::Null);
            match ev.as_str() {
                Some(s) if !s.trim().is_empty() => {
                    if has_ph(s, PLACEHOLDERS_5) {
                        errs.push(format!(
                            "{}: evidence 仍是模板/骨架占位符: {}",
                            cid,
                            py_repr(&ev)
                        ));
                    }
                }
                _ => errs.push(format!("{}: evidence 必须是非空字符串（一句话证据）", cid)),
            }
            match obj.get("verified_on") {
                Some(Value::String(s)) => {
                    if !digests.contains(s) {
                        errs.push(format!(
                            "{}: verified_on 必须匹配某个镜像 digest（实际 {}）",
                            cid,
                            py_repr(&Value::String(s.clone()))
                        ));
                    }
                }
                Some(Value::Null) | None => {
                    if need_bind {
                        errs.push(format!("{}: 每条 CVE 必须登记 verified_on=<对应镜像 digest>", cid));
                    }
                }
                Some(other) => errs.push(format!(
                    "{}: verified_on 必须匹配某个镜像 digest（实际 {}）",
                    cid,
                    py_repr(other)
                )),
            }
            if v.as_str() == Some("PASS") {
                let va = obj.get("verified_at").cloned().unwrap_or(Value::Null);
                let ok = va
                    .as_str()
                    .map(|s| VERIFIED_AT_RE.is_match(s))
                    .unwrap_or(false);
                if !ok {
                    errs.push(format!(
                        "{}: PASS 必须登记 verified_at（ISO 日期/时间；repro-verify --update-manifest 会写入）",
                        cid
                    ));
                }
                let nonce = obj.get("nonce").cloned().unwrap_or(Value::Null);
                let ok = nonce
                    .as_str()
                    .map(|s| NONCE_RE.is_match(s))
                    .unwrap_or(false);
                if !ok {
                    errs.push(format!(
                        "{}: PASS 必须登记 nonce（8-128 位 [A-Za-z0-9._-]，用于把 PCAP 绑定到本次运行）",
                        cid
                    ));
                }
            }
        }
        validate_firmware_md(&root_abs, &images_infos, &mut errs);
        validate_tar_delivery(&root_abs, &images_infos, &tar_dir, &mut errs);
        for e in &errs {
            err(&format!("✗ {}", e));
        }
        if !errs.is_empty() {
            bad = true;
        } else {
            let img_desc = images_infos
                .iter()
                .map(|i| {
                    let d = i.digest.as_deref().map(|s| {
                        let end = std::cmp::min(19, s.len());
                        if s.len() > 7 { s[7..end].to_string() } else { s.to_string() }
                    }).unwrap_or_else(|| "?".to_string());
                    format!("{}:{}…", i.role, d)
                })
                .collect::<Vec<_>>()
                .join(", ");
            println!(
                "  ok — images={} ({}), cves={}: PASS={} FAIL={} UNVERIFIED={}",
                images_infos.len(),
                img_desc,
                cves.len(),
                pass,
                fail_n,
                unv
            );
        }
    }

    // 6) triple consistency
    println!("== [6/9] 每条 CVE 的 POC/PCAP/报告与 MANIFEST 一致（PASS 必须三件套齐全）==");
    if manifest_err.as_deref() == Some("missing") {
        err("✗ 缺少 MANIFEST.json");
        bad = true;
    } else if let Some(me) = &manifest_err {
        err(&format!("✗ MANIFEST.json 解析失败: {}", me));
        bad = true;
    } else if let Some(m) = manifest.as_ref() {
        let mut errs: Vec<String> = Vec::new();
        let mut declared: HashSet<String> = HashSet::new();
        let manifest_cves = |m: &Value| -> Vec<Value> {
            m.get("cves")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
        };
        let cves = manifest_cves(m);
        for c in &cves {
            if !c.is_object() {
                continue;
            }
            let cid = c.get("id").map(py_str).unwrap_or_default();
            if cid.is_empty() {
                continue;
            }
            let v = c.get("verdict").cloned().unwrap_or(Value::Null);
            declared.insert(cid.to_uppercase());

            let rel_field = |field: &str, pv: Option<&Value>, errs: &mut Vec<String>| -> Option<PathBuf> {
                let p = match pv.and_then(|v| v.as_str()) {
                    Some(s) if !s.is_empty() => s.to_string(),
                    other => {
                        let shown = match other {
                            Some(s) => format!("'{}'", s),
                            None => pv.map(py_repr).unwrap_or_else(|| "None".to_string()),
                        };
                        errs.push(format!("{}: {} 路径非法: {}", cid, field, shown));
                        return None;
                    }
                };
                if p.starts_with('/') || p.split('/').any(|x| x == "..") {
                    errs.push(format!("{}: {} 路径非法: '{}'", cid, field, p));
                    return None;
                }
                let bn = p.rsplit('/').next().unwrap_or(&p);
                let has_id = Regex::new(&format!("(?i){}", regex::escape(&cid)))
                    .map(|re| re.is_match(bn))
                    .unwrap_or(false);
                if !has_id {
                    errs.push(format!("{}: {} 文件名不含该 ID: {}", cid, field, p));
                }
                let full = root_abs.join(&p);
                if !full.is_file() {
                    errs.push(format!("{}: {} 不存在: {}", cid, field, p));
                    return None;
                }
                Some(full)
            };

            let _ = rel_field("poc", c.get("poc"), &mut errs);
            let rp = rel_field("report", c.get("report"), &mut errs);
            if let Some(rp) = rp {
                match fs::read_to_string(&rp) {
                    Ok(txt) => {
                        let mut verdicts: Vec<String> = Vec::new();
                        for cap in VERDICT_RE.captures_iter(&txt) {
                            if let Some(m) = cap.get(1) {
                                verdicts.push(m.as_str().to_string());
                            }
                        }
                        if verdicts.is_empty() {
                            errs.push(format!("{}: 报告缺少 `复现结果：<VERDICT>` 判定行", cid));
                        } else {
                            let mut wrong: Vec<String> = verdicts
                                .into_iter()
                                .filter(|x| Some(x.as_str()) != v.as_str())
                                .collect();
                            wrong.sort();
                            wrong.dedup();
                            if !wrong.is_empty() {
                                errs.push(format!(
                                    "{}: 报告里的复现结果 {} 与 MANIFEST verdict={} 不一致",
                                    cid,
                                    wrong.join(","),
                                    py_str(&v)
                                ));
                            }
                        }
                        if let Some(ph) = PLACEHOLDERS_6.iter().find(|p| txt.contains(*p)) {
                            errs.push(format!("{}: 报告仍含模板占位符: {}", cid, ph));
                        }
                    }
                    Err(e) => {
                        errs.push(format!("{}: 无法读取报告: {}", cid, e));
                    }
                }
            }
            let pcap_val = c.get("pcap").cloned().unwrap_or(Value::Null);
            let pcap_present = pcap_val.as_str().map(|s| !s.is_empty()).unwrap_or(false);
            if v.as_str() == Some("PASS") {
                if !pcap_present {
                    errs.push(format!("{}: PASS 必须有 pcap", cid));
                } else {
                    let pf = rel_field("pcap", c.get("pcap"), &mut errs);
                    if let Some(pf) = pf {
                        let size = fs::metadata(&pf).map(|m| m.len()).unwrap_or(0);
                        if size <= 24 {
                            errs.push(format!("{}: pcap 是空文件（{}B）", cid, size));
                        }
                    }
                    let truthy_sha = c
                        .get("pcap_sha256")
                        .map(|x| match x {
                            Value::Null => false,
                            Value::String(s) => !s.is_empty(),
                            Value::Bool(b) => *b,
                            _ => true,
                        })
                        .unwrap_or(false);
                    if !truthy_sha {
                        errs.push(format!("{}: PASS 必须登记 pcap_sha256", cid));
                    }
                    let pk = c.get("pcap_packets");
                    let ok = match pk {
                        Some(Value::Number(n)) => n.as_i64().map(|x| x >= 1).unwrap_or(false),
                        Some(Value::Bool(b)) => *b,
                        _ => false,
                    };
                    if !ok {
                        errs.push(format!(
                            "{}: PASS 必须登记 pcap_packets（>=1 的整数）",
                            cid
                        ));
                    }
                }
            } else if pcap_present {
                let _ = rel_field("pcap", c.get("pcap"), &mut errs);
            }
        }

        let mut found: BTreeMap<String, String> = BTreeMap::new();
        let scan_name = |bn: &str, relpath: &str, found: &mut BTreeMap<String, String>| {
            for mm in ID_RE.find_iter(bn) {
                let id = mm.as_str().to_uppercase();
                found.entry(id).or_insert_with(|| relpath.to_string());
            }
        };
        for sub in ["poc", "evidence"] {
            let d = root_abs.join(sub);
            if d.is_dir() {
                for p in walk_files(&d, false) {
                    let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                    scan_name(&bn, &rel(&root_abs, &p), &mut found);
                }
            }
        }
        if let Ok(rd) = fs::read_dir(&root_abs) {
            for e in rd.flatten() {
                let bn = e.file_name().to_string_lossy().to_string();
                if bn.ends_with(".md") {
                    scan_name(&bn, &bn, &mut found);
                }
            }
        }
        for dname in ["docs", "report", "reports", "analysis"] {
            let d = root_abs.join(dname);
            if d.is_dir() {
                for p in walk_files(&d, false) {
                    let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                    scan_name(&bn, &rel(&root_abs, &p), &mut found);
                }
            }
        }
        let found_keys: BTreeSet<String> = found.keys().cloned().collect();
        let declared_keys: BTreeSet<String> = declared.iter().cloned().collect();
        for k in found_keys.difference(&declared_keys) {
            errs.push(format!(
                "文件 {} 含 ID {}，但 MANIFEST.json 未登记",
                found.get(k).cloned().unwrap_or_default(),
                k
            ));
        }
        for k in declared_keys.difference(&found_keys) {
            errs.push(format!(
                "MANIFEST.json 登记了 {}，但文件里找不到同 ID 的命名文件",
                k
            ));
        }
        for e in &errs {
            err(&format!("✗ {}", e));
        }
        if !errs.is_empty() {
            bad = true;
        } else {
            println!("  ok — {} 条均已登记、命名匹配且报告一致", declared.len());
        }
    }

    // 7) evidence integrity
    println!("== [7/9] 证据完整性（SHA256SUMS / pcap 可解析且非空 / nonce 绑定 / 与 MANIFEST 一致）==");
    let mut errs: Vec<String> = Vec::new();
    let mut allp: HashMap<String, (String, Option<u64>, PathBuf, serde_json::Map<String, Value>)> =
        HashMap::new();
    let mut needles_by_relp: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(m) = manifest.as_ref() {
        if let Some(cves) = m.get("cves").and_then(|v| v.as_array()) {
            for c in cves {
                let Some(obj) = c.as_object() else { continue };
                let Some(p) = obj.get("pcap").and_then(|v| v.as_str()) else {
                    continue;
                };
                if p.is_empty() {
                    continue;
                }
                let pn = norm_rel(p);
                if let Some(nonce) = obj.get("nonce").and_then(|v| v.as_str()) {
                    if !nonce.is_empty() {
                        needles_by_relp
                            .entry(pn)
                            .or_default()
                            .push(nonce.to_string());
                    }
                }
            }
        }
    }

    fn check_dir(
        d: &Path,
        root_abs: &Path,
        needles_by_relp: &HashMap<String, Vec<String>>,
        errs: &mut Vec<String>,
        allp: &mut HashMap<String, (String, Option<u64>, PathBuf, serde_json::Map<String, Value>)>,
    ) {
        let mut pcaps: Vec<PathBuf> = Vec::new();
        if let Ok(rd) = fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_file()
                    && p.file_name()
                        .map(|n| n.to_string_lossy().ends_with(".pcap"))
                        .unwrap_or(false)
                {
                    pcaps.push(p);
                }
            }
        }
        pcaps.sort();
        if pcaps.is_empty() {
            return;
        }
        let sums_path = d.join("SHA256SUMS");
        let mut sums: HashMap<String, String> = HashMap::new();
        if !sums_path.is_file() {
            errs.push(format!(
                "{}: 有 pcap 但缺 SHA256SUMS",
                rel(root_abs, d)
            ));
        } else {
            sums = parse_sums(&sums_path);
        }
        let mut probed: HashMap<PathBuf, String> = HashMap::new();
        for p in pcaps {
            let relp = rel(root_abs, &p);
            let needles = needles_by_relp.get(&relp).cloned().unwrap_or_default();
            let res = pcap_probe(&p, &needles);
            let (h, n, contains) = match res {
                None => {
                    errs.push(format!("{}: pcap 0 帧或无法解析", relp));
                    (String::new(), None, serde_json::Map::new())
                }
                Some(r) => {
                    if r.packets.map(|x| x < 1).unwrap_or(true) {
                        errs.push(format!("{}: pcap 0 帧或无法解析", relp));
                    }
                    (r.sha256, r.packets, r.contains)
                }
            };
            if !sums.is_empty() {
                let fname = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
                let listed = sums
                    .get(&fname)
                    .or_else(|| sums.get(&format!("./{}", fname)));
                match listed {
                    None => errs.push(format!(
                        "{}: 未在 {} 中登记",
                        relp,
                        rel(root_abs, &sums_path)
                    )),
                    Some(x) if x != &h => {
                        errs.push(format!("{}: 实际 sha256 与 SHA256SUMS 不一致", relp))
                    }
                    _ => {}
                }
            }
            let abs = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
            probed.insert(abs, h.clone());
            allp.insert(relp, (h, n, p, contains));
        }
        if sums_path.is_file() {
            for (name, h) in sums {
                let p = d.join(&name);
                if !p.is_file() {
                    errs.push(format!(
                        "{}: 登记了不存在的文件 {}",
                        rel(root_abs, &sums_path),
                        name
                    ));
                } else {
                    let abs = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                    let actual = probed.get(&abs).cloned().or_else(|| {
                        sha256_file(&p).ok()
                    });
                    if actual.as_deref() != Some(h.as_str()) {
                        errs.push(format!(
                            "{}: 实际 sha256 与 SHA256SUMS 不一致",
                            rel(root_abs, &p)
                        ));
                    }
                }
            }
        }
    }

    let ev = root_abs.join("evidence");
    if ev.is_dir() {
        // walk all directories under evidence, excluding .git/__pycache__
        let mut dirs = vec![ev.clone()];
        fn collect_dirs(d: &Path, out: &mut Vec<PathBuf>) {
            if let Ok(rd) = fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    let name = e.file_name().to_string_lossy().to_string();
                    if p.is_dir() && name != ".git" && name != "__pycache__" {
                        out.push(p.clone());
                        collect_dirs(&p, out);
                    }
                }
            }
        }
        collect_dirs(&ev, &mut dirs);
        dirs.sort();
        for d in dirs {
            check_dir(&d, &root_abs, &needles_by_relp, &mut errs, &mut allp);
        }
    }
    if let Some(m) = manifest.as_ref() {
        let cves = m.get("cves").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        for c in cves {
            let Some(obj) = c.as_object() else { continue };
            let cid = obj.get("id").map(py_str).unwrap_or_default();
            let Some(p) = obj.get("pcap").and_then(|v| v.as_str()) else { continue };
            if p.is_empty() {
                continue;
            }
            let pn = norm_rel(p);
            let Some((h, n, _full, contains)) = allp.get(&pn) else {
                errs.push(format!(
                    "{}: manifest pcap 未通过校验或不在 evidence/ 下: {}",
                    cid, p
                ));
                continue;
            };
            if let Some(msha) = obj.get("pcap_sha256") {
                let truthy = match msha {
                    Value::Null => false,
                    Value::String(s) => !s.is_empty(),
                    Value::Bool(b) => *b,
                    _ => true,
                };
                if truthy && py_str(msha).to_lowercase() != *h {
                    errs.push(format!("{}: manifest pcap_sha256 与实际不一致", cid));
                }
            }
            if let Some(pk) = obj.get("pcap_packets").and_then(|v| v.as_i64()) {
                if Some(pk as u64) != *n {
                    let actual = n.map(|x| x.to_string()).unwrap_or_else(|| "None".to_string());
                    errs.push(format!(
                        "{}: manifest pcap_packets={} 与实际 {} 不一致",
                        cid, pk, actual
                    ));
                }
            }
            if obj.get("verdict").and_then(|v| v.as_str()) == Some("PASS") {
                let nonce = obj.get("nonce");
                match nonce.and_then(|v| v.as_str()) {
                    Some(s) if !s.is_empty() => {
                        if !contains.get(s).and_then(|v| v.as_bool()).unwrap_or(false) {
                            errs.push(format!(
                                "{}: PCAP 中找不到 manifest nonce={}（证据不是本次运行的流量）",
                                cid,
                                py_repr(&Value::String(s.to_string()))
                            ));
                        }
                    }
                    _ => errs.push(format!(
                        "{}: PASS 缺少 nonce，无法把 PCAP 绑定到本次运行",
                        cid
                    )),
                }
            }
        }
    }
    for e in &errs {
        err(&format!("✗ {}", e));
    }
    if !errs.is_empty() {
        bad = true;
    } else {
        println!(
            "  ok — {} 个 pcap 校验通过、nonce 绑定一致并与 MANIFEST 一致",
            allp.len()
        );
    }

    // 8) POC static check
    println!("== [8/9] POC 协议静态检查（语法可编译 + 含 REPRO_VERDICT 输出）==");
    let mut bad8 = false;
    let poc_dir = root_abs.join("poc");
    let mut py_files: Vec<PathBuf> = Vec::new();
    if poc_dir.is_dir() {
        for p in walk_files(&poc_dir, false) {
            let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if !bn.ends_with(".py") {
                continue;
            }
            if bn.starts_with('_') || bn == "__init__.py" {
                continue;
            }
            py_files.push(p);
        }
    }
    py_files.sort();
    let mut syntax_errs = check_python_syntax(&py_files);
    let mut py_items: Vec<(PathBuf, String)> = Vec::new();
    for p in &py_files {
        match fs::read_to_string(p) {
            Ok(s) => py_items.push((p.clone(), s)),
            Err(e) => {
                err(&format!("✗ 无法读取 {}: {}", p.display(), e));
                bad8 = true;
                syntax_errs.remove(p);
            }
        }
    }
    for (p, src) in &py_items {
        if let Some(e) = syntax_errs.remove(p) {
            err(&format!("✗ POC 语法错误 {}: {}", p.display(), e));
            bad8 = true;
            continue;
        }
        if !src.contains("REPRO_VERDICT") {
            err(&format!(
                "✗ POC 未包含 REPRO_VERDICT 输出协议: {}",
                p.display()
            ));
            bad8 = true;
        }
    }
    if !bad8 {
        println!("  ok");
    } else {
        bad = true;
    }

    // 9) cleanliness
    println!("== [9/9] 交付目录清洁（只保留 PCAP/POC/文档/清单；tar 在外部目录；无隐藏项 / .log / .pcap.sha256 / .tar.sha256）==");
    let mut bad9 = false;
    for p in walk_files(&root_abs, true) {
        let relp = rel(&root_abs, &p);
        let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        if bn.ends_with(".log") {
            err(&format!("✗ 不应保留日志文件: {}（证据原文写进报告正文）", relp));
            bad9 = true;
        }
        if bn.ends_with(".pcap.sha256") {
            err(&format!("✗ 不要 .pcap.sha256 单文件: {}（校验和统一写 SHA256SUMS）", relp));
            bad9 = true;
        }
    }
    let allowed_top = ["poc", "evidence", "docs", "report", "reports", "analysis"];
    let mut top_entries: Vec<(String, bool)> = Vec::new();
    if let Ok(rd) = fs::read_dir(&root_abs) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            top_entries.push((name, is_dir));
        }
    }
    top_entries.sort();
    for (e, is_dir) in top_entries {
        if is_dir && allowed_top.contains(&e.as_str()) {
            continue;
        }
        if !is_dir && (e.ends_with(".md") || e == "SHA256SUMS" || e == "MANIFEST.json") {
            continue;
        }
        if e.ends_with(".tar") {
            err(&format!(
                "✗ 交付目录内不得放 tar（移到交付目录外并用 --tar-dir 指定）: {}",
                e
            ));
        } else if e.starts_with('.') {
            err(&format!("✗ 隐藏项不得留在交付目录: {} — 用 clean-delivery.sh 归档", e));
        } else {
            err(&format!(
                "✗ 非交付物残留: {} — 只保留 PCAP/POC/文档/清单；用 clean-delivery.sh 归档",
                e
            ));
        }
        bad9 = true;
    }
    let ev = root_abs.join("evidence");
    if ev.is_dir() {
        for p in walk_files(&ev, false) {
            let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if bn.ends_with(".pcap")
                || bn.ends_with(".md")
                || bn == "SHA256SUMS"
                || bn == "MAP.tsv"
            {
                continue;
            }
            err(&format!(
                "✗ evidence/ 下非交付物: {}（只留 .pcap / .md / SHA256SUMS / MAP.tsv）",
                rel(&root_abs, &p)
            ));
            bad9 = true;
        }
    }
    let poc_dir = root_abs.join("poc");
    if poc_dir.is_dir() {
        for p in walk_files(&poc_dir, false) {
            let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if bn.ends_with(".py") || bn.ends_with(".md") || bn == "SHA256SUMS" {
                continue;
            }
            err(&format!("✗ poc/ 下非交付物: {}", rel(&root_abs, &p)));
            bad9 = true;
        }
    }
    for d in ["docs", "report", "reports", "analysis"] {
        let full = root_abs.join(d);
        if !full.is_dir() {
            continue;
        }
        for p in walk_files(&full, false) {
            let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            if bn.ends_with(".md") {
                continue;
            }
            err(&format!("✗ {}/ 下非交付物: {}", d, rel(&root_abs, &p)));
            bad9 = true;
        }
    }
    if !bad9 {
        println!("  ok");
    } else {
        bad = true;
    }

    println!();
    println!("== 汇总 ==");
    println!("  范围：结构门禁（命名/清单/校验和/证据可解析/nonce 绑定/清洁度）；动态复现由 repro-verify.sh 负责");
    if !bad {
        println!("DELIVERY_CHECK: PASS");
        EX_OK
    } else {
        err("DELIVERY_CHECK: FAIL — 修完重跑，未通过不许宣称完成");
        EX_FAIL
    }
}

pub fn run_gate_cli(args: &[String]) -> i32 {
    gate_impl(args)
}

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

fn gate_impl(argv: &[String]) -> i32 {
    let mut root_s = ".".to_string();
    let mut positional = 0;
    for a in argv {
        if a == "-h" || a == "--help" {
            return EX_OK;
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
        root_s = a.clone();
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
        if matches!(bn.as_str(), "README.md" | "INDEX.md" | "LICENSE.md" | "CHANGELOG.md") {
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
    println!("== [5/9] MANIFEST.json 契约（schema / 镜像 digest / 三态 / evidence / nonce）==");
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
        match m.get("image") {
            Some(Value::Object(img)) => {
                let digest = img.get("digest").cloned().unwrap_or(Value::Null);
                let ok = digest
                    .as_str()
                    .map(|s| DIGEST_RE.is_match(s))
                    .unwrap_or(false);
                if !ok {
                    errs.push(format!(
                        "image.digest 必须是 sha256:<64 位小写 hex>（实际 {}）",
                        py_repr(&digest)
                    ));
                }
            }
            _ => errs.push("image 必须是对象（含 tag/digest）".to_string()),
        }
        let cves: Vec<Value> = match m.get("cves").and_then(|v| v.as_array()) {
            Some(a) if !a.is_empty() => a.clone(),
            _ => {
                errs.push("cves 必须是非空数组".to_string());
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
        for e in &errs {
            err(&format!("✗ {}", e));
        }
        if !errs.is_empty() {
            bad = true;
        } else {
            println!(
                "  ok — {} 条: PASS={} FAIL={} UNVERIFIED={}",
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
    println!("== [9/9] 交付目录清洁（只保留 PCAP/POC/文档/清单；无隐藏项 / .log / .pcap.sha256）==");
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
        if e.starts_with('.') {
            err(&format!("✗ 隐藏项不得留在交付目录: {} — 用 clean-delivery.sh 归档", e));
        } else {
            err(&format!(
                "✗ 非交付物残留: {} — 只保留 PCAP/POC/文档；用 clean-delivery.sh 归档",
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

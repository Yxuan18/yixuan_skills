use crate::pcap::pcap_probe;
use crate::util::{atomic_write, lexical_abs};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const EX_OK: i32 = 0;
const EX_FAIL: i32 = 1;
const EX_USAGE: i32 = 2;

static ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|VULN-[A-Za-z0-9][A-Za-z0-9_-]*)",
    )
    .unwrap()
});

fn err(msg: &str) {
    eprintln!("{}", msg);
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

fn esc(v: &Value) -> String {
    py_str(v).replace('|', "\\|").replace('\n', " ")
}

fn esc_or(v: Option<&Value>, default: &str) -> String {
    match v {
        Some(x) => esc(x),
        None => default.to_string(),
    }
}

fn render(m: &Value) -> (String, String) {
    let cves: Vec<Value> = match m.get("cves").and_then(|v| v.as_array()) {
        Some(a) => a.clone(),
        None => Vec::new(),
    };
    let mut counts: Map<String, Value> = Map::new();
    counts.insert("PASS".to_string(), json!(0));
    counts.insert("FAIL".to_string(), json!(0));
    counts.insert("UNVERIFIED".to_string(), json!(0));
    let mut lines = vec![
        "| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |".to_string(),
        "|---|---|---|---|---|---|---|".to_string(),
    ];
    for c in &cves {
        let Some(obj) = c.as_object() else { continue };
        let v = obj.get("verdict").cloned().unwrap_or_else(|| json!("?"));
        let k = py_str(&v);
        let cur = counts.get(&k).and_then(|x| x.as_i64()).unwrap_or(0);
        counts.insert(k.clone(), json!(cur + 1));
        let id = esc_or(obj.get("id"), "");
        let vv = esc(&v);
        let packets = esc_or(obj.get("pcap_packets"), "-");
        let pcap = esc_or(obj.get("pcap"), "-");
        let poc = esc_or(obj.get("poc"), "-");
        let report = esc_or(obj.get("report"), "-");
        let evidence = esc_or(obj.get("evidence"), "");
        lines.push(format!(
            "| {} | {} | {} | {} | {} | {} | {} |",
            id, vv, packets, pcap, poc, report, evidence
        ));
    }
    let table = lines.join("\n");
    let summary = format!(
        "总计 {} 条：PASS={} FAIL={} UNVERIFIED={}",
        cves.len(),
        counts.get("PASS").and_then(|x| x.as_i64()).unwrap_or(0),
        counts.get("FAIL").and_then(|x| x.as_i64()).unwrap_or(0),
        counts.get("UNVERIFIED").and_then(|x| x.as_i64()).unwrap_or(0)
    );
    (table, summary)
}

pub(crate) fn write_readme(root: &Path, m: &Value) -> Result<PathBuf, std::io::Error> {
    let (table, summary) = render(m);
    let rp = root.join("README.md");
    let block = format!(
        "<!-- STATUS:BEGIN -->\n{}\n\n{}\n<!-- STATUS:END -->",
        table, summary
    );
    let begin = "<!-- STATUS:BEGIN -->";
    let end = "<!-- STATUS:END -->";
    let text = if rp.is_file() {
        let mut text = fs::read_to_string(&rp)?;
        let a = text.find(begin);
        let b = match a {
            Some(a) => text[a + begin.len()..].find(end).map(|x| a + begin.len() + x),
            None => None,
        };
        if let (Some(a), Some(b)) = (a, b) {
            text = format!("{}{}{}", &text[..a], block, &text[b + end.len()..]);
        } else {
            if a.is_some() || text.contains(end) {
                let lines: Vec<&str> = text
                    .lines()
                    .filter(|ln| !matches!(ln.trim(), "<!-- STATUS:BEGIN -->" | "<!-- STATUS:END -->"))
                    .collect();
                text = lines.join("\n");
            }
            text = format!(
                "{}\n\n## 复现状态（自动生成）\n\n{}\n",
                text.trim_end(),
                block
            );
        }
        text
    } else {
        let sw_raw = m.get("software").cloned().unwrap_or(Value::Null);
        let sw = match sw_raw {
            Value::String(s) if !s.is_empty() => s,
            _ => "交付".to_string(),
        };
        let ver = m.get("version").map(py_str).unwrap_or_default();
        let title = format!("{} {}", sw, ver).trim().to_string();
        format!(
            "# {} 漏洞复现交付\n\n## 复现状态（自动生成）\n\n{}\n",
            title, block
        )
    };
    atomic_write(&rp, &text, None)?;
    Ok(rp)
}

fn walk_all(root: &Path, rel: &str, out: &mut Vec<PathBuf>) {
    let d = root.join(rel);
    fn rec(d: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(d) else { return };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().to_string();
            let p = e.path();
            if p.is_dir() {
                if name == ".git" || name == "__pycache__" {
                    continue;
                }
                rec(&p, out);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    if d.is_dir() {
        rec(&d, out);
    }
}

fn rel_path(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn status_init(root: &Path, force: bool) -> i32 {
    let mp = root.join("MANIFEST.json");
    if mp.exists() && !force {
        err("✗ MANIFEST.json 已存在（覆盖请加 --force）");
        return EX_FAIL;
    }
    type IdMap = std::collections::BTreeMap<String, (String, Vec<String>)>;
    fn add_id(ids: &mut IdMap, idv: &str, rel: &str) {
        let key = idv.to_uppercase();
        let entry = ids
            .entry(key)
            .or_insert_with(|| (idv.to_string(), Vec::new()));
        entry.1.push(rel.to_string());
    }
    fn scan_dir(root: &Path, sub: &str, ids: &mut IdMap) {
        let mut files = Vec::new();
        walk_all(root, sub, &mut files);
        files.sort();
        for p in files {
            let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            let r = rel_path(root, &p);
            for mm in ID_RE.find_iter(&bn) {
                add_id(ids, mm.as_str(), &r);
            }
        }
    }
    let mut ids: IdMap = IdMap::new();
    scan_dir(root, "poc", &mut ids);
    scan_dir(root, "evidence", &mut ids);
    let mut top_md: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(root) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_file() && p.to_string_lossy().ends_with(".md") {
                top_md.push(p);
            }
        }
    }
    top_md.sort();
    for p in top_md {
        let bn = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
        for mm in ID_RE.find_iter(&bn) {
            add_id(&mut ids, mm.as_str(), &bn);
        }
    }
    for sub in ["docs", "report", "reports", "analysis"] {
        scan_dir(root, sub, &mut ids);
    }
    let mut cves = Vec::new();
    for (_, (cid, mut rels)) in ids {
        rels.sort();
        rels.dedup();
        let mut entry = Map::new();
        entry.insert("id".to_string(), Value::String(cid));
        entry.insert(
            "title".to_string(),
            Value::String("待核实（骨架自动生成，请改写为漏洞标题）".to_string()),
        );
        entry.insert("verdict".to_string(), Value::String("UNVERIFIED".to_string()));
        entry.insert(
            "evidence".to_string(),
            Value::String("待核实（骨架自动生成，请改写为实际证据）".to_string()),
        );
        for rel in rels {
            let low = rel.to_lowercase();
            if low.starts_with("poc/") && low.ends_with(".py") && !entry.contains_key("poc") {
                entry.insert("poc".to_string(), Value::String(rel.clone()));
            } else if low.ends_with(".pcap") && !entry.contains_key("pcap") {
                entry.insert("pcap".to_string(), Value::String(rel.clone()));
                let p = root.join(&rel);
                if p.is_file() {
                    if let Some(res) = pcap_probe(&p, &[]) {
                        entry.insert("pcap_sha256".to_string(), Value::String(res.sha256));
                        if let Some(n) = res.packets {
                            if n > 0 {
                                entry.insert(
                                    "pcap_packets".to_string(),
                                    Value::Number(serde_json::Number::from(n)),
                                );
                            }
                        }
                    }
                }
            } else if rel.ends_with(".md") && !entry.contains_key("report") {
                entry.insert("report".to_string(), Value::String(rel.clone()));
            }
        }
        cves.push(Value::Object(entry));
    }
    let mut m = Map::new();
    m.insert("schema".to_string(), json!(1));
    m.insert("software".to_string(), json!(""));
    m.insert("version".to_string(), json!(""));
    m.insert("image".to_string(), json!({"tag": "", "digest": ""}));
    let n = cves.len();
    m.insert("cves".to_string(), Value::Array(cves));
    let text = serde_json::to_string_pretty(&Value::Object(m)).unwrap_or_default() + "\n";
    if let Err(e) = atomic_write(&mp, &text, None) {
        err(&format!("✗ 写 MANIFEST.json 失败: {}", e));
        return EX_FAIL;
    }
    println!("已生成骨架 {}（{} 条，全部 UNVERIFIED）。", mp.display(), n);
    println!("请补齐 software/version/image.tag/image.digest，并逐条核实改写 title/verdict/evidence（PASS 还必须登记 pcap_sha256、pcap_packets 与 nonce）。");
    EX_OK
}

pub fn run_status_cli(argv: &[String]) -> i32 {
    let mut root = ".".to_string();
    let mut write = false;
    let mut init = false;
    let mut force = false;
    for a in argv {
        match a.as_str() {
            "--write-readme" => write = true,
            "--init" => init = true,
            "--force" => force = true,
            "--help" | "-h" => return EX_OK,
            s if s.starts_with('-') => {
                err(&format!("未知参数: {}", s));
                return EX_USAGE;
            }
            s => root = s.to_string(),
        }
    }
    if !Path::new(&root).is_dir() {
        err(&format!("✗ 目录不存在: {}", root));
        return EX_USAGE;
    }
    let root_abs = lexical_abs(Path::new(&root));
    if init {
        return status_init(&root_abs, force);
    }
    let mp = root_abs.join("MANIFEST.json");
    if !mp.is_file() {
        err(&format!(
            "✗ 找不到 {}（用 status.sh --init 生成骨架）",
            mp.display()
        ));
        return EX_FAIL;
    }
    let m: Value = match fs::read_to_string(&mp)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(v) => v,
        Err(e) => {
            err(&format!("✗ MANIFEST.json 解析失败: {}", e));
            return EX_FAIL;
        }
    };
    let (table, summary) = render(&m);
    println!("{}", table);
    println!();
    println!("{}", summary);
    if write {
        match write_readme(&root_abs, &m) {
            Ok(rp) => println!("已更新 {} 的 STATUS 区块", rp.display()),
            Err(e) => {
                err(&format!("✗ 写 README.md 失败: {}", e));
                return EX_FAIL;
            }
        }
    }
    EX_OK
}

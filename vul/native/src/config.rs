use crate::util::{expanduser, find_plugin_root, home_dir, is_regular, mode_world_writable, realpath_lossy};
use fancy_regex::Regex;
use serde_json::{json, Map, Value};
use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

static IMAGE_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*$").unwrap()
});
static CONTROL_ANY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x1f\x7f]").unwrap());
static CONTROL_PROMPT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]").unwrap());

pub fn defaults() -> Value {
    json!({
        "image_prefix": "topsec",
        "forbidden_literals": [],
        "registry_mirror": "docker.1ms.run",
        "proxy": {
            "probe_url": "https://www.google.com",
            "probe_proxy": "http://127.0.0.1:7890"
        },
        "agent": {
            "max_subagents": 5,
            "instructions": [
                "You may launch up to 5 sub-agents, depending on the nature of the task."
            ]
        },
        "capture": {
            "default_max_secs": 300
        },
        "hunt": {
            "enabled": true,
            "subagents": 4
        },
        "expand": {
            "enabled": true,
            "query_url": "https://nvd.nist.gov/vuln/search?sortOrder=5&sortDirection=2&keyword={keyword}&resultType=records",
            "cveorg_enabled": true,
            "cveorg_search_url": "https://www.cve.org/restapiv1/search",
            "keyword": "",
            "max_candidates": 5,
            "same_product_only": true,
            "av_network_only": true,
            "auto_reproduce": true,
            "timeout_secs": 30
        }
    })
}

fn as_bool(v: Option<&Value>, default: bool) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().map(|x| x != 0.0).unwrap_or(default),
        Some(Value::String(s)) => match s.trim().to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        _ => default,
    }
}

fn as_int(v: Option<&Value>, default: i64, lo: i64, hi: i64) -> i64 {
    let n = match v {
        None | Some(Value::Null) => return default,
        Some(Value::Bool(b)) => {
            if *b {
                1
            } else {
                0
            }
        }
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return default;
                }
                f.trunc() as i64
            } else {
                return default;
            }
        }
        Some(Value::String(s)) => match s.trim().parse::<i64>() {
            Ok(i) => i,
            Err(_) => return default,
        },
        _ => return default,
    };
    n.max(lo).min(hi)
}

fn plugin_root() -> PathBuf {
    find_plugin_root()
}

fn config_entries() -> Vec<(&'static str, String)> {
    let root = plugin_root();
    let mut entries = vec![(
        "plugin",
        root.join("config.json").to_string_lossy().to_string(),
    )];
    let xdg = env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"));
    entries.push((
        "user",
        xdg.join("vul").join("config.json").to_string_lossy().to_string(),
    ));
    if let Ok(extra) = env::var("VUL_CONFIG") {
        if !extra.is_empty() {
            entries.push(("env", expanduser(&extra).to_string_lossy().to_string()));
        }
    }
    entries
}

pub fn config_paths() -> Vec<String> {
    config_entries().into_iter().map(|(_, p)| p).collect()
}

fn check_local_config_file(path: &str, layer: &str) -> Result<(), String> {
    if layer == "plugin" {
        return Ok(());
    }
    let meta = fs::metadata(path).map_err(|e| format!("✗ 无法读取配置文件: {}: {}", path, e))?;
    if !is_regular(&meta) {
        return Err(format!("✗ 配置文件必须是普通文件: {}", path));
    }
    let uid = unsafe { libc::getuid() };
    if meta.uid() != uid {
        return Err(format!("✗ 配置文件属主不是当前用户: {}", path));
    }
    if mode_world_writable(&meta) {
        return Err(format!("✗ 配置文件不得 world-writable: {}", path));
    }
    let parent = realpath_lossy(Path::new(path))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if let Ok(pst) = fs::metadata(&parent) {
        if pst.is_dir() && mode_world_writable(&pst) {
            return Err(format!(
                "✗ 配置文件所在目录不得 world-writable: {}",
                parent.display()
            ));
        }
    }
    Ok(())
}

fn merge(base: &mut Map<String, Value>, overlay: &Map<String, Value>) {
    for (k, v) in overlay {
        if let (Some(Value::Object(existing)), Value::Object(incoming)) = (base.get(k), v) {
            let mut merged = existing.clone();
            for (kk, vv) in incoming {
                merged.insert(kk.clone(), vv.clone());
            }
            base.insert(k.clone(), Value::Object(merged));
        } else {
            base.insert(k.clone(), v.clone());
        }
    }
}

pub fn load_config() -> Result<Value, String> {
    let mut cfg = defaults();
    for (layer, p) in config_entries() {
        let path = Path::new(&p);
        if !path.exists() {
            continue;
        }
        if !path.is_file() {
            return Err(format!("✗ 配置文件不是普通文件: {}", p));
        }
        check_local_config_file(&p, layer)?;
        let meta = fs::metadata(path)
            .map_err(|e| format!("✗ 无法读取配置文件: {}: {}", p, e))?;
        if meta.len() > MAX_CONFIG_BYTES {
            return Err(format!(
                "✗ 配置文件过大（>{} 字节）: {}",
                MAX_CONFIG_BYTES, p
            ));
        }
        let text = fs::read_to_string(path)
            .map_err(|e| format!("✗ 配置文件解析失败: {}: {}", p, e))?;
        let data: Value = serde_json::from_str(&text)
            .map_err(|e| format!("✗ 配置文件解析失败: {}: {}", p, e))?;
        let Some(obj) = data.as_object() else {
            return Err(format!("✗ 配置文件顶层必须是对象: {}", p));
        };
        if let Some(cfg_obj) = cfg.as_object_mut() {
            merge(cfg_obj, obj);
        }
    }

    let cfg_obj = cfg.as_object_mut().unwrap();
    let prefix_val = cfg_obj
        .get("image_prefix")
        .cloned()
        .ok_or_else(|| "✗ config: image_prefix 必须是字符串".to_string())?;
    let prefix_raw = prefix_val
        .as_str()
        .ok_or_else(|| "✗ config: image_prefix 必须是字符串".to_string())?
        .trim()
        .trim_matches('/')
        .to_string();
    if prefix_raw.is_empty()
        || prefix_raw.chars().count() > 128
        || prefix_raw.contains("..")
        || !IMAGE_PREFIX_RE.is_match(&prefix_raw).unwrap_or(false)
    {
        return Err(
            "✗ config: image_prefix 非法（只允许字母数字._- 与 / 分段，不得含 ..、不得以 / 结尾）"
                .to_string(),
        );
    }
    cfg_obj.insert("image_prefix".to_string(), Value::String(prefix_raw.clone()));

    let forb_val = cfg_obj.get("forbidden_literals").cloned().unwrap_or(Value::Null);
    let forb_items: Vec<Value> = match forb_val {
        Value::String(s) => vec![Value::String(s)],
        Value::Array(a) => a,
        _ => return Err("✗ config: forbidden_literals 必须是字符串或字符串数组".to_string()),
    };
    let mut clean_forb: Vec<String> = Vec::new();
    for x in forb_items {
        let s = match x {
            Value::String(s) => s,
            _ => return Err("✗ config: forbidden_literals 只能包含字符串".to_string()),
        };
        let s = s.trim().to_string();
        if s.is_empty() {
            continue;
        }
        if s.chars().count() > 200 || CONTROL_ANY_RE.is_match(&s).unwrap_or(true) {
            return Err(
                "✗ config: forbidden_literals 条目不能含控制字符且长度 <= 200".to_string(),
            );
        }
        clean_forb.push(s);
    }
    if clean_forb.is_empty() {
        clean_forb.push(prefix_raw);
    }
    if clean_forb.len() > 64 {
        return Err("✗ config: forbidden_literals 最多 64 条".to_string());
    }
    let mut seen = std::collections::HashSet::new();
    let mut dedup = Vec::new();
    for x in clean_forb {
        let k = x.to_lowercase();
        if seen.insert(k) {
            dedup.push(Value::String(x));
        }
    }
    cfg_obj.insert("forbidden_literals".to_string(), Value::Array(dedup));

    let mut agent = match cfg_obj.get("agent").cloned() {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let inst_val = agent.get("instructions").cloned().unwrap_or_else(|| json!([]));
    let inst_items: Vec<Value> = match inst_val {
        Value::String(s) => vec![Value::String(s)],
        Value::Array(a) => a,
        _ => return Err("✗ config: agent.instructions 必须是字符串或字符串数组".to_string()),
    };
    let mut clean_inst: Vec<Value> = Vec::new();
    let mut total_len = 0usize;
    for x in inst_items {
        let s = match x {
            Value::String(s) => s,
            _ => return Err("✗ config: agent.instructions 只能包含字符串".to_string()),
        };
        let s = s.trim().to_string();
        if s.is_empty() {
            continue;
        }
        let l = s.chars().count();
        if l > 2000 || CONTROL_PROMPT_RE.is_match(&s).unwrap_or(true) {
            return Err(
                "✗ config: agent.instructions 单条 <= 2000 字符且不得含控制字符".to_string(),
            );
        }
        total_len += l;
        clean_inst.push(Value::String(s));
    }
    if clean_inst.len() > 32 || total_len > 8000 {
        return Err("✗ config: agent.instructions 最多 32 条且总长 <= 8000".to_string());
    }
    agent.insert("instructions".to_string(), Value::Array(clean_inst));
    let max_subagents = match agent.get("max_subagents") {
        None => 0i64,
        Some(Value::Null) => 0,
        Some(Value::Bool(b)) => {
            if *b {
                1
            } else {
                0
            }
        }
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f.trunc() as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    };
    agent.insert(
        "max_subagents".to_string(),
        Value::Number(serde_json::Number::from(max_subagents.max(0))),
    );
    cfg_obj.insert("agent".to_string(), Value::Object(agent));

    let mut cap = match cfg_obj.get("capture").cloned() {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    let cap_secs = as_int(cap.get("default_max_secs"), 300, i64::MIN, i64::MAX);
    let cap_secs = if cap_secs < 1 { 300.min(1) } else { cap_secs };
    // Python: max(1, int(v)) with invalid -> 300; valid <=0 clamps to 1.
    let cap_secs = match cap.get("default_max_secs") {
        None | Some(Value::Null) => 300,
        _ => cap_secs.max(1),
    };
    cap.insert(
        "default_max_secs".to_string(),
        Value::Number(serde_json::Number::from(cap_secs)),
    );
    cfg_obj.insert("capture".to_string(), Value::Object(cap));

    let raw_hunt = cfg_obj.get("hunt").cloned().unwrap_or(Value::Null);
    let mut hunt: Map<String, Value> = match raw_hunt {
        Value::Bool(b) => {
            let mut m = Map::new();
            m.insert("enabled".to_string(), Value::Bool(b));
            m
        }
        Value::Object(m) => m,
        _ => return Err("✗ config: hunt 必须是对象或布尔值".to_string()),
    };
    let hunt_enabled = if hunt.contains_key("enabled") {
        as_bool(hunt.get("enabled"), false)
    } else {
        true
    };
    let hunt_subagents = as_int(hunt.get("subagents"), 4, 1, 16);
    hunt.insert("enabled".to_string(), Value::Bool(hunt_enabled));
    hunt.insert(
        "subagents".to_string(),
        Value::Number(serde_json::Number::from(hunt_subagents)),
    );
    cfg_obj.insert("hunt".to_string(), Value::Object(hunt));

    let raw_exp = cfg_obj.get("expand").cloned().unwrap_or(Value::Null);
    let mut exp: Map<String, Value> = match raw_exp {
        Value::Bool(b) => {
            let mut m = Map::new();
            m.insert("enabled".to_string(), Value::Bool(b));
            m
        }
        Value::Object(m) => m,
        _ => return Err("✗ config: expand 必须是对象或布尔值".to_string()),
    };
    let exp_enabled = if exp.contains_key("enabled") {
        as_bool(exp.get("enabled"), false)
    } else {
        true
    };
    exp.insert("enabled".to_string(), Value::Bool(exp_enabled));
    exp.insert(
        "same_product_only".to_string(),
        Value::Bool(as_bool(exp.get("same_product_only"), true)),
    );
    exp.insert(
        "av_network_only".to_string(),
        Value::Bool(as_bool(exp.get("av_network_only"), true)),
    );
    exp.insert(
        "auto_reproduce".to_string(),
        Value::Bool(as_bool(exp.get("auto_reproduce"), true)),
    );
    exp.insert(
        "max_candidates".to_string(),
        Value::Number(serde_json::Number::from(as_int(
            exp.get("max_candidates"),
            5,
            0,
            50,
        ))),
    );
    exp.insert(
        "timeout_secs".to_string(),
        Value::Number(serde_json::Number::from(as_int(
            exp.get("timeout_secs"),
            30,
            1,
            120,
        ))),
    );
    let qurl = exp
        .get("query_url")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            "https://nvd.nist.gov/vuln/search?sortOrder=5&sortDirection=2&keyword={keyword}&resultType=records".to_string()
        });
    exp.insert("query_url".to_string(), Value::String(qurl));
    let cveorg_enabled = if exp.contains_key("cveorg_enabled") {
        as_bool(exp.get("cveorg_enabled"), false)
    } else {
        true
    };
    exp.insert("cveorg_enabled".to_string(), Value::Bool(cveorg_enabled));
    let cveorg_url = exp
        .get("cveorg_search_url")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://www.cve.org/restapiv1/search".to_string());
    exp.insert("cveorg_search_url".to_string(), Value::String(cveorg_url));
    let kw = exp
        .get("keyword")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    exp.insert("keyword".to_string(), Value::String(kw));
    cfg_obj.insert("expand".to_string(), Value::Object(exp));
    Ok(cfg)
}

fn get_key<'a>(cfg: &'a Value, key: &str) -> Option<&'a Value> {
    let mut cur = cfg;
    for part in key.split('.') {
        let obj = cur.as_object()?;
        cur = obj.get(part)?;
    }
    Some(cur)
}

fn python_print_value(v: &Value) -> String {
    match v {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Array(_) | Value::Object(_) => {
            serde_json::to_string(v).unwrap_or_else(|_| "null".to_string())
        }
    }
}

const DOC: &str = "Plugin configuration loader for vul.

Layer order (later overrides earlier; nested dicts merge one level):
  1. built-in defaults
  2. <plugin-root>/config.json
  3. ${XDG_CONFIG_HOME:-$HOME/.config}/vul/config.json
  4. $VUL_CONFIG (if set, path to a JSON file)

CLI:
  config dump          print merged config as JSON
  config get KEY       print a scalar (or JSON for list/dict)
  config forbidden     print forbidden literal(s), one per line
  config paths         print searched config paths and whether found";

pub fn run_config_cli(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{}", DOC);
        return if args.is_empty() { 2 } else { 0 };
    }
    let cfg = match load_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    match args[0].as_str() {
        "dump" => {
            println!("{}", serde_json::to_string_pretty(&cfg).unwrap_or_default());
            0
        }
        "get" => {
            if args.len() != 2 {
                eprintln!("usage: config get KEY");
                return 2;
            }
            match get_key(&cfg, &args[1]) {
                Some(v) => {
                    println!("{}", python_print_value(v));
                    0
                }
                None => {
                    eprintln!("config key not found: {}", args[1]);
                    1
                }
            }
        }
        "forbidden" => {
            if let Some(arr) = cfg.get("forbidden_literals").and_then(|v| v.as_array()) {
                for x in arr {
                    if let Some(s) = x.as_str() {
                        println!("{}", s);
                    }
                }
            }
            0
        }
        "paths" => {
            for p in config_paths() {
                let exists = Path::new(&p).is_file();
                println!("{} {}", if exists { "found  " } else { "missing" }, p);
            }
            0
        }
        other => {
            eprintln!("unknown command: {}", other);
            2
        }
    }
}

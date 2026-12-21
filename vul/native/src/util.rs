use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex_lower(&h.finalize()))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn home_dir() -> PathBuf {
    if let Ok(h) = env::var("HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    PathBuf::from("/")
}

pub fn expanduser(s: &str) -> PathBuf {
    if s == "~" {
        return home_dir();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(s)
}

/// Resolve an absolute lexically-normalized path.
pub fn lexical_abs(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(path)
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}

/// Equivalent to os.path.realpath for paths that may not exist yet: resolve
/// symlinks in the longest existing prefix, then append the remainder.
pub fn realpath_lossy(path: &Path) -> PathBuf {
    let abs = lexical_abs(&expanduser(&path.to_string_lossy()));
    if let Ok(p) = fs::canonicalize(&abs) {
        return p;
    }
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.clone();
    loop {
        if let Ok(real) = fs::canonicalize(&cur) {
            let mut out = real;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match cur.file_name() {
            Some(name) => {
                suffix.push(name.to_os_string());
                match cur.parent() {
                    Some(p) => cur = p.to_path_buf(),
                    None => return abs,
                }
            }
            None => return abs,
        }
    }
}

pub fn path_within(real_path: &Path, root: &Path) -> bool {
    let root_real = realpath_lossy(root);
    let p = realpath_lossy(real_path);
    p == root_real || p.starts_with(&root_real)
}

pub fn atomic_write(path: &Path, text: &str, mode: Option<u32>) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("out"),
        pid,
        nanos
    ));
    // Match Python _atomic_write: preserve an existing file's mode, else 0644.
    let target_mode = mode.unwrap_or_else(|| {
        fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o7777)
            .unwrap_or(0o644)
    });
    let result = (|| -> io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(target_mode))?;
        use std::io::Write;
        f.write_all(text.as_bytes())?;
        f.sync_all().ok();
        drop(f);
        fs::rename(&tmp, path)?;
        if let Ok(dir) = File::open(parent) {
            dir.sync_all().ok();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn utc_timestamp() -> String {
    let t = now_epoch() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::gmtime_r(&t, &mut tm);
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

pub fn mode_world_writable(meta: &fs::Metadata) -> bool {
    (meta.mode() & 0o002) != 0
}

pub fn is_regular(meta: &fs::Metadata) -> bool {
    meta.file_type().is_file()
}

pub fn find_plugin_root() -> PathBuf {
    if let Ok(p) = env::var("VUL_PLUGIN_ROOT") {
        let cand = PathBuf::from(p);
        if cand.join("config.json").is_file() && cand.join("kit").is_dir() {
            return cand;
        }
    }
    if let Ok(p) = env::var("CLAUDE_PLUGIN_ROOT") {
        let cand = PathBuf::from(p);
        if cand.join("config.json").is_file() && cand.join("kit").is_dir() {
            return cand;
        }
    }
    let mut cur = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|x| x.to_path_buf()))
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    for _ in 0..8 {
        if cur.join("config.json").is_file() && cur.join("kit").is_dir() {
            return cur;
        }
        match cur.parent() {
            Some(p) => cur = p.to_path_buf(),
            None => break,
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

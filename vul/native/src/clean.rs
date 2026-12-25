use crate::gate;
use crate::util::{lexical_abs, now_epoch, realpath_lossy};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const EX_OK: i32 = 0;
const EX_FAIL: i32 = 1;
const EX_USAGE: i32 = 2;
const EX_ENV: i32 = 3;

fn err(msg: &str) {
    eprintln!("{}", msg);
}

fn clean_allowed(name: &str) -> bool {
    if matches!(
        name,
        "poc" | "evidence" | "docs" | "report" | "reports" | "analysis"
    ) {
        return true;
    }
    name.ends_with(".md") || name == "SHA256SUMS" || name == "MANIFEST.json"
}

fn copy_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_dir() {
        fs::create_dir_all(dst)?;
        for e in fs::read_dir(src)? {
            let e = e?;
            copy_recursive(&e.path(), &dst.join(e.file_name()))?;
        }
        Ok(())
    } else if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(target, dst)
    } else {
        fs::copy(src, dst).map(|_| ())
    }
}

fn move_path(src: &Path, dst: &Path) -> std::io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            copy_recursive(src, dst)?;
            let meta = fs::symlink_metadata(src)?;
            if meta.file_type().is_dir() {
                fs::remove_dir_all(src)
            } else {
                fs::remove_file(src)
            }
        }
        Err(e) => Err(e),
    }
}

pub fn run_clean_cli(argv: &[String]) -> i32 {
    let mut root = String::new();
    let mut archive = String::new();
    let mut tar_dir = String::new();
    let mut dry = false;
    let mut force = false;
    let mut i = 0usize;
    while i < argv.len() {
        let a = argv[i].as_str();
        match a {
            "--archive" => {
                archive = argv.get(i + 1).cloned().unwrap_or_default();
                i += 2;
            }
            "--tar-dir" => {
                if i + 1 >= argv.len() {
                    err("--tar-dir 需要一个目录参数");
                    return EX_USAGE;
                }
                tar_dir = argv[i + 1].clone();
                i += 2;
            }
            "--dry-run" => {
                dry = true;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--help" | "-h" => return EX_OK,
            s if s.starts_with('-') => {
                err(&format!("未知参数: {}", s));
                return EX_USAGE;
            }
            s => {
                if root.is_empty() {
                    root = s.to_string();
                    i += 1;
                } else {
                    err(&format!("多余参数: {}", s));
                    return EX_USAGE;
                }
            }
        }
    }
    if root.is_empty() {
        err("usage: clean-delivery.sh <project-root> [--archive DIR] [--tar-dir DIR] [--dry-run] [--force]");
        return EX_USAGE;
    }
    if !Path::new(&root).is_dir() {
        err(&format!("✗ 目录不存在: {}", root));
        return EX_USAGE;
    }
    let root_abs = lexical_abs(Path::new(&root));
    let root_base = root_abs
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let home = env::var("HOME").unwrap_or_default();
    if root_abs == Path::new("/") || root_abs.to_string_lossy() == home {
        err(&format!("✗ 拒绝在 {} 上执行清理", root_abs.display()));
        return EX_USAGE;
    }
    if archive.is_empty() {
        let parent = root_abs.parent().unwrap_or_else(|| Path::new("."));
        archive = parent
            .join(format!("{}_build", root_base))
            .to_string_lossy()
            .to_string();
    }
    let archive_abs = realpath_lossy(Path::new(&archive));
    if archive_abs == root_abs || archive_abs.starts_with(&root_abs) {
        err(&format!(
            "✗ 归档目录不能放在项目目录内（否则又变成交付残留）: {}",
            archive
        ));
        return EX_USAGE;
    }

    let mut moved = 0usize;
    let mut conflicts = 0usize;
    let mut entries: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(&root_abs) {
        for e in rd.flatten() {
            entries.push(e.file_name().to_string_lossy().to_string());
        }
    }
    entries.sort();
    for e in entries {
        if clean_allowed(&e) {
            continue;
        }
        if dry {
            println!("  [dry-run] 将移动: {} -> {}/{}", e, archive, e);
            moved += 1;
            continue;
        }
        let src = root_abs.join(&e);
        let dst = Path::new(&archive).join(&e);
        if dst.exists() {
            if force {
                let ts = now_epoch();
                let old = PathBuf::from(format!("{}.old.{}", dst.display(), ts));
                if fs::rename(&dst, &old).is_err() {
                    err(&format!("✗ 备份旧归档失败: {}/{}", archive, e));
                    return EX_FAIL;
                }
            } else {
                err(&format!(
                    "✗ 归档目标已存在: {}/{}（--force 先备份旧归档再覆盖）",
                    archive, e
                ));
                conflicts += 1;
                continue;
            }
        }
        if let Err(er) = fs::create_dir_all(&archive) {
            let _ = er;
            err(&format!("✗ 无法创建归档目录: {}", archive));
            return EX_ENV;
        }
        if move_path(&src, &dst).is_err() {
            err(&format!("✗ 移动失败: {}", e));
            return EX_FAIL;
        }
        println!("  已归档: {} -> {}/{}", e, archive, e);
        moved += 1;
    }

    if conflicts > 0 {
        err(&format!(
            "✗ 有 {} 项因归档冲突未移动；处理后重跑",
            conflicts
        ));
        println!("CLEAN_DELIVERY: FAIL");
        return EX_FAIL;
    }
    if dry {
        println!(
            "[clean] dry-run：将移动 {} 项到 {}（未执行）",
            moved, archive
        );
        println!("CLEAN_DELIVERY: PASS (dry-run)");
        return EX_OK;
    }
    if moved == 0 {
        println!("[clean] 没有需要移动的非交付物");
    }
    println!("[clean] 运行 delivery-check.sh ...");
    let mut gate_args = vec![root_abs.to_string_lossy().to_string()];
    if !tar_dir.is_empty() {
        let p = PathBuf::from(&tar_dir);
        let abs = if p.is_absolute() {
            p
        } else {
            env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(p)
        };
        gate_args.push("--tar-dir".to_string());
        gate_args.push(abs.to_string_lossy().to_string());
    }
    let rc = gate::run_gate_cli(&gate_args);
    if rc == EX_OK {
        println!("CLEAN_DELIVERY: PASS");
    } else {
        println!("CLEAN_DELIVERY: FAIL");
    }
    rc
}

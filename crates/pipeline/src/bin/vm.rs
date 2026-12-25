//! Runs inside a test VM as root: run the case's tests without the shield, load
//! the shield, run them again, unload it, try to load a broken copy, and run the
//! tests a last time. Prints one JSON object.
//!
//! usage: shieldsmith-vm <shield.o> <tests binary> [kernel module ...]

use checker::{btf::Btf, elf::Object};
use serde_json::{Value, json};
use std::process::Command;
use std::time::Duration;

const PIN: &str = "/sys/fs/bpf/shieldsmith_pipeline";

/// A hung test must not keep the shield loaded, so each run is cut off.
const LIMIT: &str = "60";

fn tests(bin: &str) -> Value {
    match Command::new("timeout").args(["-k", "5", LIMIT, bin]).output() {
        Ok(o) if matches!(o.status.code(), Some(124 | 137) | None) => json!({"_error": format!("tests did not finish in {LIMIT} s")}),
        Ok(o) => {
            let out = String::from_utf8_lossy(&o.stdout);
            out.lines().last().and_then(|l| serde_json::from_str(l).ok()).unwrap_or_else(|| {
                json!({"_error": format!("{}{}", out, String::from_utf8_lossy(&o.stderr)).chars().rev().take(1500).collect::<String>().chars().rev().collect::<String>()})
            })
        }
        Err(e) => json!({"_error": e.to_string()}),
    }
}

fn tail(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().filter(|l| !l.starts_with("libbpf: prog") && !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

fn load(obj: &str) -> (bool, String) {
    match Command::new("bpftool").args(["prog", "loadall", obj, PIN, "autoattach"]).output() {
        Ok(o) => (o.status.success(), tail(&format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)), 30)),
        Err(e) => (false, e.to_string()),
    }
}

/// bpftool shows a program's full name if it can read it from BTF, otherwise
/// the 15 characters the kernel keeps.
fn ours(shown: &str, functions: &[String]) -> bool {
    functions.iter().any(|f| f == shown || f.chars().take(15).collect::<String>() == shown)
}

/// Names of loaded programs that came from this object, or None if unknown.
/// The kernel frees programs a moment after the last reference goes.
fn leftover(names: &[String]) -> Option<Vec<String>> {
    let mut left = vec![];
    for _ in 0..20 {
        let o = Command::new("bpftool").args(["-j", "prog", "show"]).output().ok().filter(|o| o.status.success())?;
        let all: Value = serde_json::from_slice(&o.stdout).ok()?;
        left = all.as_array()?.iter().filter_map(|p| p["name"].as_str()).filter(|n| ours(n, names)).map(String::from).collect();
        if left.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(left)
}

/// The shield with an undefined first instruction, which the kernel must refuse.
fn broken_copy(obj: &str) -> Option<String> {
    let mut d = std::fs::read(obj).ok()?;
    let at = Object::parse(&d).ok()?.programs().first()?.1.at;
    *d.get_mut(at)? = 0xff;
    let p = std::env::temp_dir().join(format!("shieldsmith-broken-{}.o", std::process::id()));
    std::fs::write(&p, d).ok()?;
    Some(p.display().to_string())
}

/// The argument types this kernel passes to each LSM hook the shield uses.
fn hook_arguments(obj: &str) -> Value {
    let kernel = std::fs::read("/sys/kernel/btf/vmlinux").unwrap_or_default();
    let (Ok(o), Ok(btf)) = (Object::read(obj), Btf::parse(&kernel)) else {
        return Value::Null;
    };
    o.programs().iter().filter_map(|(_, s)| {
        let hook = s.name.strip_prefix("lsm/").or(s.name.strip_prefix("lsm.s/"))?;
        Some((s.name.clone(), json!(btf.arguments(&format!("bpf_lsm_{hook}")))))
    }).collect::<serde_json::Map<_, _>>().into()
}

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default().trim().to_string()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 {
        eprintln!("usage: shieldsmith-vm <shield.o> <tests binary> [module ...]");
        std::process::exit(2);
    }
    let loaded = read("/proc/modules");
    let new_modules: Vec<&String> = a[3..].iter().filter(|m| !loaded.lines().any(|l| l.split(' ').next() == Some(m.as_str()))).collect();
    for m in &a[3..] {
        let _ = Command::new("modprobe").arg(m).output();
    }
    let sha = |p: &str| std::fs::read(p).map(|d| ir::sha256::hex(&d)).ok();
    let environment = json!({
        "arch": std::env::consts::ARCH,
        "distribution": read("/etc/os-release").lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("?").trim_matches('"'),
        "active_lsms": read("/sys/kernel/security/lsm"),
        "boot_id": read("/proc/sys/kernel/random/boot_id"),
        "unix_time": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).ok(),
        "modules": a[3..],
        "hook_arguments": hook_arguments(&a[1]),
        "shield_object_sha256": sha(&a[1]),
        "tests": a[2].rsplit('/').next(),
        "tests_sha256": sha(&a[2]),
    });
    let names: Vec<String> = Object::read(&a[1]).map(|o| o.symbols.iter().filter(|s| s.func).map(|s| s.name.clone()).collect()).unwrap_or_default();

    let baseline = tests(&a[2]);
    let _ = std::fs::remove_dir_all(PIN);
    let (ok, log) = load(&a[1]);
    let shielded = if ok { tests(&a[2]) } else { Value::Null };
    let removed = std::fs::remove_dir_all(PIN).is_ok();
    let unload = if ok { json!({"ok": removed, "leftover": leftover(&names)}) } else { Value::Null };
    let bad_load = match broken_copy(&a[1]) {
        Some(p) => {
            let (loaded, _) = load(&p);
            let _ = std::fs::remove_dir_all(PIN);
            let _ = std::fs::remove_file(&p);
            json!({"ok": !loaded, "leftover": leftover(&names)})
        }
        None => Value::Null,
    };
    let after = tests(&a[2]);
    for m in new_modules {
        let _ = Command::new("modprobe").args(["-r", m]).output();
    }
    println!("{}", json!({"kernel": read("/proc/sys/kernel/osrelease"), "environment": environment, "load": {"ok": ok, "log": log},
                         "baseline": baseline, "shielded": shielded, "unload": unload, "bad_load": bad_load, "after": after}));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_programs_are_recognized_by_full_or_cut_name() {
        let f = ["shieldsmith_shield".to_string()];
        assert!(ours("shieldsmith_shield", &f), "as bpftool prints it, from BTF");
        assert!(ours("shieldsmith_shi", &f), "as the kernel keeps it");
        assert!(!ours("shieldsmith", &f));
    }
}

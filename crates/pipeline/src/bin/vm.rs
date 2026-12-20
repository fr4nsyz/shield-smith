//! Runs inside a test VM as root: run the case's tests without the shield, load
//! the shield, run them again, unload. Prints one JSON object.
//!
//! usage: shieldsmith-vm <shield.o> <tests binary> [kernel module ...]

use serde_json::{Value, json};
use std::process::Command;

const PIN: &str = "/sys/fs/bpf/shieldsmith_pipeline";

fn tests(bin: &str) -> Value {
    match Command::new(bin).output() {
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

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 {
        eprintln!("usage: shieldsmith-vm <shield.o> <tests binary> [module ...]");
        std::process::exit(2);
    }
    for m in &a[3..] {
        let _ = Command::new("modprobe").arg(m).output();
    }
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string();
    let baseline = tests(&a[2]);
    let _ = std::fs::remove_dir_all(PIN);
    let o = Command::new("bpftool").args(["prog", "loadall", &a[1], PIN, "autoattach"]).output();
    let (ok, log) = match o {
        Ok(o) => (o.status.success(), tail(&format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)), 30)),
        Err(e) => (false, e.to_string()),
    };
    let shielded = if ok { tests(&a[2]) } else { Value::Null };
    let _ = std::fs::remove_dir_all(PIN);
    println!("{}", json!({"kernel": kernel, "load": {"ok": ok, "log": log}, "baseline": baseline, "shielded": shielded}));
}

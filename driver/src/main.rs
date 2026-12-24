//! Host driver: sequences the build VM, the test VM and the writer.
//!
//! check <case dir> <shield.bpf.c> <work dir>   run every check on one shield
//! build <case dir> <work dir>                  generate the shield from the case's specification, then check it
//! loop <case dir> [rounds]                     writer + checks until pass or stop
//! spec <case dir> [rounds]                     spec author + validation; writes <case>/ir.draft.json
//!
//! Env: SHIELDSMITH_BUILD_VM (default shieldsmith-build); SHIELDSMITH_TEST_VM overrides the case's test_vm (default shieldsmith).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn vm(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_string())
}

fn abs(p: &str) -> PathBuf {
    let p = Path::new(p);
    if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap().join(p) }
}

fn shell(vm: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new("limactl").args(["shell", vm, "--"]).args(args).output().expect("limactl");
    (o.status.success(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
}

fn bin(name: &str) -> String {
    repo().join("target/release").join(name).display().to_string()
}

/// Exit code for a verdict; 1 if there is none. Listed in pipeline/README.md.
fn exit_code(status: &str) -> i32 {
    match status.lines().next() {
        Some("VERIFIED") => 0,
        Some("REJECTED") => 3,
        Some("UNVERIFIED") => 4,
        Some("PARTIALLY_VERIFIED") => 5,
        _ => 1,
    }
}

/// Removes an earlier run's results, so that none can pass for this run's.
fn clear(work: &Path) {
    for f in ["status", "report.json", "summary.txt", "feedback.txt", "vm.json", "shield.o"] {
        let p = work.join(f);
        if p.exists() {
            fs::remove_file(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        }
    }
}

/// Runs every check; returns the content of work/status.
fn check(case: &Path, shield: &Path, work: &Path) -> String {
    let bvm = vm("SHIELDSMITH_BUILD_VM", "shieldsmith-build");
    fs::create_dir_all(work).unwrap();
    clear(work);
    let (s, w) = (shield.display().to_string(), work.display().to_string());
    let (ok, out) = shell(&bvm, &[&bin("shieldsmith"), "prepare", &case.display().to_string(), &s, &w]);
    if !ok {
        panic!("prepare failed: {out}");
    }
    let compiled = fs::read_to_string(work.join("compile.json")).unwrap_or_default().contains("\"ok\":true");
    let vm_args = fs::read_to_string(work.join("vm-args")).unwrap_or_default();
    // Env overrides the case's choice of test VM.
    let case_vm = fs::read_to_string(work.join("test-vm")).unwrap_or_default().trim().to_string();
    let tvm = std::env::var("SHIELDSMITH_TEST_VM").ok().or((!case_vm.is_empty()).then_some(case_vm)).unwrap_or_else(|| "shieldsmith".into());
    if compiled {
        let mut args = vec!["sudo".to_string(), bin("shieldsmith-vm"), work.join("shield.o").display().to_string()];
        let rest: Vec<String> = vm_args.lines().map(String::from).collect();
        args.extend(if rest.is_empty() { vec!["/bin/true".to_string()] } else { rest });
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let (_, out) = shell(&tvm, &a);
        let line = out.lines().rev().find(|l| l.starts_with('{')).unwrap_or("null");
        fs::write(work.join("vm.json"), line).unwrap();
    }
    let (ok, out) = shell(&bvm, &[&bin("shieldsmith"), "report", &case.display().to_string(), &w]);
    if !ok {
        panic!("report failed: {out}");
    }
    print!("{out}");
    fs::read_to_string(work.join("status")).unwrap_or_default()
}

fn build(case: &Path, work: &Path) -> String {
    clear(work);
    let bvm = vm("SHIELDSMITH_BUILD_VM", "shieldsmith-build");
    let (ok, out) = shell(&bvm, &[&bin("shieldsmith"), "compile", &case.display().to_string(), &work.display().to_string()]);
    if !ok {
        eprint!("{out}");
        std::process::exit(1);
    }
    check(case, &work.join("shield.bpf.c"), work)
}

/// A fresh writer session: no tools, no user settings, CLAUDE.md or memory, run from an empty directory.
fn writer(prompt: &str, scratch: &Path) -> String {
    fs::create_dir_all(scratch).unwrap();
    let mut ch = Command::new("claude")
        .args(["-p", "--safe-mode", "--tools", "", "--strict-mcp-config", "--output-format", "text"])
        .current_dir(scratch)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("claude");
    ch.stdin.take().unwrap().write_all(prompt.as_bytes()).unwrap();
    let o = ch.wait_with_output().unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

fn run_loop(case: &Path, rounds: usize) -> i32 {
    let bvm = vm("SHIELDSMITH_BUILD_VM", "shieldsmith-build");
    let (ok, base) = shell(&bvm, &[&bin("shieldsmith"), "prompt", &case.display().to_string()]);
    if !ok {
        panic!("prompt failed: {base}");
    }
    let stamp = stamp();
    let name = case.file_name().unwrap().to_string_lossy().to_string();
    let run = repo().join("pipeline/runs").join(&name).join(&stamp);
    let scratch = std::env::temp_dir().join(format!("shieldsmith-writer-{name}-{stamp}"));
    let mut prompt = base.clone();
    let mut last_sig = String::new();
    let mut verdict = "REJECTED: round limit";
    let mut code = exit_code("REJECTED");
    for r in 1..=rounds {
        let dir = run.join(format!("round-{r}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("prompt.txt"), &prompt).unwrap();
        eprintln!("[{name}] round {r}: writer");
        let reply = writer(&prompt, &scratch);
        fs::write(dir.join("reply.md"), &reply).unwrap();
        let Some(source) = fenced(&reply, "c") else {
            verdict = "stopped: writer gave no code";
            code = 1;
            break;
        };
        let shield = dir.join("shield.bpf.c");
        fs::write(&shield, &source).unwrap();
        eprintln!("[{name}] round {r}: checks");
        let status = check(case, &shield, &dir);
        code = exit_code(&status);
        let mut lines = status.lines();
        let (res, sig) = (lines.next().unwrap_or(""), lines.next().unwrap_or("").to_string());
        // Unchecked layers are not the writer's to fix, so only a rejection goes back to it.
        match res {
            "VERIFIED" => verdict = "VERIFIED: every mandatory check passed",
            "PARTIALLY_VERIFIED" => verdict = "PARTIALLY_VERIFIED: no check failed, some did not run or did not decide",
            "UNVERIFIED" => verdict = "UNVERIFIED: no check failed, but nothing beyond compile and load passed",
            "REJECTED" => {}
            _ => verdict = "stopped: no report",
        }
        if res != "REJECTED" {
            break;
        }
        if sig == last_sig {
            verdict = "REJECTED: same failures twice in a row";
            break;
        }
        last_sig = sig;
        let feedback = fs::read_to_string(dir.join("feedback.txt")).unwrap_or_default();
        prompt = format!("{base}\n\nYour previous shield:\n```c\n{source}```\n\nIndependent checks ran it on a real kernel and reported:\n\n{feedback}Fix the shield. Reply in the same format.");
    }
    fs::write(run.join("verdict.txt"), format!("{verdict}\n")).unwrap();
    println!("{name}: {verdict}\n{}", run.display());
    code
}

/// First fenced block in the reply with the given language tag.
fn fenced(reply: &str, lang: &str) -> Option<String> {
    let open = format!("```{lang}\n");
    let start = reply.find(&open)? + open.len();
    let end = reply[start..].find("\n```")? + start;
    Some(reply[start..end].to_string() + "\n")
}

fn stamp() -> String {
    Command::new("date").arg("+%Y%m%d-%H%M%S").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap()
}

/// Spec author (a fresh session, separate from any writer) drafts a spec; the build VM
/// validates it; problems go back to the author. A valid draft is copied to the case for review.
fn run_spec(case: &Path, rounds: usize) {
    let bvm = vm("SHIELDSMITH_BUILD_VM", "shieldsmith-build");
    let c = case.display().to_string();
    let (ok, base) = shell(&bvm, &[&bin("shieldsmith"), "spec-prompt", &c]);
    if !ok {
        panic!("spec-prompt failed: {base}");
    }
    let name = case.file_name().unwrap().to_string_lossy().to_string();
    let st = stamp();
    let run = repo().join("pipeline/runs").join(&name).join(format!("spec-{st}"));
    let scratch = std::env::temp_dir().join(format!("shieldsmith-spec-{name}-{st}"));
    let mut prompt = base.clone();
    let mut last = String::new();
    let mut verdict = "stopped: round limit".to_string();
    for r in 1..=rounds {
        let dir = run.join(format!("round-{r}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("prompt.txt"), &prompt).unwrap();
        eprintln!("[{name}] spec round {r}: author");
        let reply = writer(&prompt, &scratch);
        fs::write(dir.join("reply.md"), &reply).unwrap();
        let spec = fenced(&reply, "json").unwrap_or_default();
        fs::write(dir.join("spec.json"), &spec).unwrap();
        eprintln!("[{name}] spec round {r}: validation");
        let (_, out) = shell(&bvm, &[&bin("shieldsmith"), "spec-check", &c, &dir.display().to_string()]);
        print!("{out}");
        let status = fs::read_to_string(dir.join("status")).unwrap_or_default();
        let mut lines = status.lines();
        let (res, sig) = (lines.next().unwrap_or(""), lines.next().unwrap_or("").to_string());
        if res == "pass" {
            fs::copy(dir.join("spec.json"), case.join("ir.draft.json")).unwrap();
            fs::write(case.join("ir.draft.md"), format!("Drafted by a fresh AI session (run {}), validated mechanically, NOT reviewed by a person.\n\n{reply}", dir.strip_prefix(repo()).unwrap_or(&dir).display())).unwrap();
            verdict = format!("pass: valid draft written to {}", case.join("ir.draft.json").display());
            break;
        }
        if sig == last {
            verdict = "stopped: same problems twice in a row".into();
            break;
        }
        last = sig;
        let fb = fs::read_to_string(dir.join("feedback.txt")).unwrap_or_default();
        prompt = format!("{base}\n\nYour previous spec:\n```json\n{spec}```\n\nA validator found these problems:\n{fb}\nFix the spec. Reply in the same format.");
    }
    fs::write(run.join("verdict.txt"), format!("{verdict}\n")).unwrap();
    println!("{name}: {verdict}\n{}", run.display());
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("check") if a.len() == 5 => {
            std::process::exit(exit_code(&check(&abs(&a[2]), &abs(&a[3]), &abs(&a[4]))));
        }
        Some("build") if a.len() == 4 => std::process::exit(exit_code(&build(&abs(&a[2]), &abs(&a[3])))),
        Some("loop") if a.len() >= 3 => std::process::exit(run_loop(&abs(&a[2]), a.get(3).and_then(|n| n.parse().ok()).unwrap_or(4))),
        Some("spec") if a.len() >= 3 => run_spec(&abs(&a[2]), a.get(3).and_then(|n| n.parse().ok()).unwrap_or(3)),
        _ => {
            eprintln!("usage: shieldsmith-driver check <case> <shield.bpf.c> <work> | build <case> <work> | loop <case> [rounds] | spec <case> [rounds]");
            std::process::exit(2);
        }
    }
}

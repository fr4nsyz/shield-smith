//! Build-VM half of the check pipeline.
//!
//! shieldsmith prepare <case dir> <shield.bpf.c> <work dir>
//!     compile the shield and run the z3 logic check; writes compile.json, z3.json
//! shieldsmith report <case dir> <work dir>
//!     combine compile.json, z3.json and vm.json (written by the host driver) with
//!     the case's expectations; writes report.json, summary.txt, feedback.txt, status

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    std::env::current_exe().unwrap().ancestors().nth(3).unwrap().to_path_buf()
}

fn read_json(p: &Path) -> Value {
    fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null)
}

fn write(p: &Path, s: &str) {
    fs::write(p, s).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
}

fn tail(s: &str, n: usize) -> String {
    let l: Vec<&str> = s.lines().collect();
    l[l.len().saturating_sub(n)..].join("\n")
}

/// Hooks named in SEC("...") of the shield source.
fn sections(src: &str) -> Vec<String> {
    src.split("SEC(\"").skip(1).filter_map(|s| s.split('"').next()).map(String::from).collect()
}

fn prepare(case_dir: &Path, shield: &Path, work: &Path) {
    fs::create_dir_all(work).unwrap();
    let case = read_json(&case_dir.join("case.json"));
    let root = repo();
    let inc = root.join("third_party/shirudo/upatches/kernel-cve");
    let obj = work.join("shield.o");
    if shield != work.join("shield.bpf.c") {
        fs::copy(shield, work.join("shield.bpf.c")).unwrap();
    }
    let o = Command::new("clang")
        .args(["-O2", "-g", "-w", "-target", "bpf", "-D__TARGET_ARCH_arm64", "-I"])
        .arg(&inc)
        .arg("-I")
        .arg(root.join("third_party/shirudo/vendor/libbpf"))
        .arg("-c").arg(shield).arg("-o").arg(&obj)
        .output()
        .expect("clang");
    let ok = o.status.success();
    write(&work.join("compile.json"), &json!({"ok": ok, "log": tail(&String::from_utf8_lossy(&o.stderr), 30)}).to_string());

    let mut vm_args = vec![];
    if let Some(t) = case["tests"].as_str() {
        vm_args.push(root.join("target/release").join(t).display().to_string());
        vm_args.extend(case["modules"].as_array().into_iter().flatten().filter_map(|m| m.as_str().map(String::from)));
    }
    write(&work.join("vm-args"), &vm_args.join("\n"));
    write(&work.join("test-vm"), case["test_vm"].as_str().unwrap_or(""));

    let src = fs::read_to_string(shield).unwrap_or_default();
    let z3 = match case["spec"].as_str() {
        _ if !ok => json!({"status": "skipped", "detail": "did not compile"}),
        None => json!({"status": "unchecked", "detail": "no spec for this case"}),
        Some(spec_rel) => {
            let spec = read_json(&root.join(spec_rel));
            let hook = spec["hook"].as_str().unwrap_or("");
            if !sections(&src).iter().any(|s| s == hook) {
                json!({"status": "unchecked", "detail": format!("shield has no {hook} program, the only hook the spec describes")})
            } else {
                match checker::verify(obj.to_str().unwrap(), &spec, inc.to_str().unwrap()) {
                    Ok(r) => json!({"status": "ran", "report": r, "fields": spec["fields"]}),
                    Err(e) => json!({"status": "unchecked", "detail": format!("checker does not support this program: {e}")}),
                }
            }
        }
    };
    write(&work.join("z3.json"), &z3.to_string());
}

struct Check {
    name: String,
    status: &'static str,
    detail: String,
}

fn ck(name: impl Into<String>, status: &'static str, detail: impl Into<String>) -> Check {
    Check { name: name.into(), status, detail: detail.into() }
}

/// Field values from a z3 get-value model, e.g. "((family #x000a) ...)".
fn model_fields(model: &str, fields: &Value) -> String {
    let mut out = vec![];
    if let Some(f) = fields.as_object() {
        for name in f.keys() {
            let pat = format!("({name} ");
            if let Some(i) = model.find(&pat) {
                let v: String = model[i + pat.len()..].chars().take_while(|c| *c != ')').collect();
                out.push(format!("{name}={}", v.trim()));
            }
        }
    }
    out.join(", ")
}

fn z3_checks(z3: &Value) -> Vec<Check> {
    match z3["status"].as_str() {
        Some("ran") => {}
        Some("skipped") | None => return vec![],
        Some(_) => return vec![ck("logic (z3)", "unchecked", z3["detail"].as_str().unwrap_or(""))],
    }
    let what = |o: &str| match o {
        "attack_denied" => "every attack input is denied",
        "benign_allowed" => "every normal input is allowed",
        "ret_valid" => "the return value is always 0 or a valid -errno",
        "deny_path_exists" => "some path denies",
        "allow_path_exists" => "some path allows",
        _ => "",
    };
    let mut out = vec![];
    for r in z3["report"]["results"].as_array().into_iter().flatten() {
        let o = r["obligation"].as_str().unwrap_or("");
        if r["assume"] != "spec_fields_readable" || what(o).is_empty() {
            continue;
        }
        let (status, mut detail) = match r["status"].as_str() {
            Some("proved") | Some("ok") => ("passed", what(o).to_string()),
            Some("refuted") | Some("FAILED") => ("failed", format!("NOT proved: {}", what(o))),
            _ => ("unchecked", format!("z3 gave no answer: {}", what(o))),
        };
        if let Some(m) = r["cex"]["model"].as_str() {
            detail += &format!("; counterexample: {}", model_fields(m, &z3["fields"]));
        }
        out.push(ck(format!("logic (z3): {o}"), status, detail));
    }
    out
}

fn behavior_checks(case: &Value, vm: &Value) -> Vec<Check> {
    let Some(expect) = case["expect"].as_object() else {
        return vec![ck("behavior", "unchecked", "no behavior tests for this case")];
    };
    if vm.is_null() {
        return vec![ck("behavior", "unchecked", "test VM step did not run")];
    }
    let (base, got) = (&vm["baseline"], &vm["shielded"]);
    if let Some(e) = got["_error"].as_str() {
        return vec![ck("behavior", "failed", format!("test harness error: {e}"))];
    }
    let attack: Vec<&str> = case["attack"].as_array().into_iter().flatten().filter_map(|v| v.as_str()).collect();
    let kernel = vm["kernel"].as_str().unwrap_or("?");
    expect.iter().map(|(name, want)| {
        let g = &got[name];
        if g != want {
            ck(format!("behavior: {name}"), "failed", format!("expected {want} with the shield loaded, got {g}"))
        } else if attack.contains(&name.as_str()) && &base[name] == want {
            ck(format!("behavior: {name}"), "not observable",
               format!("kernel {kernel} already gives {want} without the shield (fix present); needs an unpatched kernel"))
        } else {
            ck(format!("behavior: {name}"), "passed", format!("{want}"))
        }
    }).collect()
}

fn coverage_checks(case: &Value, src: &str) -> Vec<Check> {
    let cov = &case["coverage"];
    let deny_hooks: Vec<String> = sections(src).into_iter().filter(|s| s.starts_with("lsm") || s.starts_with("fmod_ret")).collect();
    let mut out = vec![];
    for b in cov["bypasses"].as_array().into_iter().flatten() {
        let hook = b["hook"].as_str().unwrap_or("");
        if !deny_hooks.is_empty() && deny_hooks.iter().all(|h| h == hook) {
            out.push(ck("coverage (manual trace)", "failed",
                        format!("every denying hook of this shield is {hook}, which this path skips: {}", b["path"].as_str().unwrap_or(""))));
        }
    }
    if out.is_empty() {
        out.push(ck("coverage", "unchecked", cov["note"].as_str().unwrap_or("no automated coverage check yet")));
    }
    out
}

fn report(case_dir: &Path, work: &Path) {
    let case = read_json(&case_dir.join("case.json"));
    let compile = read_json(&work.join("compile.json"));
    let vm = read_json(&work.join("vm.json"));
    let src = fs::read_to_string(work.join("shield.bpf.c")).unwrap_or_default();
    let mut checks = vec![];
    if compile["ok"].as_bool() != Some(true) {
        checks.push(ck("compile", "failed", compile["log"].as_str().unwrap_or("")));
    } else {
        checks.push(ck("compile", "passed", ""));
        if vm["load"]["ok"].as_bool() == Some(true) {
            checks.push(ck("load (kernel verifier + attach)", "passed", format!("kernel {}", vm["kernel"].as_str().unwrap_or("?"))));
            checks.extend(behavior_checks(&case, &vm));
        } else {
            checks.push(ck("load (kernel verifier + attach)", "failed", vm["load"]["log"].as_str().unwrap_or("test VM step did not run")));
        }
        checks.extend(z3_checks(&read_json(&work.join("z3.json"))));
    }
    checks.extend(coverage_checks(&case, &src));

    let failed: Vec<&Check> = checks.iter().filter(|c| c.status == "failed").collect();
    let summary: String = checks.iter().map(|c| format!("{:>15}  {}\n", c.status, c.name)).collect();
    let feedback: String = failed.iter().map(|c| format!("FAILED: {}\n{}\n\n", c.name, c.detail)).collect();
    let mut sig: Vec<&str> = failed.iter().map(|c| c.name.as_str()).collect();
    sig.sort();
    write(&work.join("summary.txt"), &summary);
    write(&work.join("feedback.txt"), &feedback);
    write(&work.join("status"), &format!("{}\n{}\n", if failed.is_empty() { "pass" } else { "fail" }, sig.join("|")));
    let arr: Vec<Value> = checks.iter().map(|c| json!({"check": c.name, "status": c.status, "detail": c.detail})).collect();
    write(&work.join("report.json"), &serde_json::to_string_pretty(&json!({"cve": case["cve"], "checks": arr})).unwrap());
    print!("{summary}");
}

const TASK: &str = "You are writing a runtime mitigation (\"shield\") for a Linux kernel vulnerability. Work only from the text in this message. Do not use any tools: do not read or write files, search, browse, or run commands. Answer from your own knowledge plus the text below.

Task: write one eBPF program in C (libbpf style, CO-RE, `#include \"vmlinux.h\"`, `<bpf/bpf_helpers.h>`, `<bpf/bpf_tracing.h>`, `<bpf/bpf_core_read.h>`) that, loaded on an unpatched Linux kernel (6.8 or later, BPF LSM enabled), stops this vulnerability from being exploited while leaving legitimate use working as much as possible. You may use any program type libbpf can auto-attach (lsm, lsm.s, fentry, fexit, fmod_ret, kprobe, tp_btf, ...) and BPF maps. The program must pass the kernel verifier.

Reply with:
1. The complete .bpf.c file in one ```c code block.
2. Up to 8 short bullets: what it blocks, which legitimate uses it may break, and any assumptions.";

/// Writer prompt: task statement, CVE description, and the fix diff without git metadata.
fn prompt(case_dir: &Path) {
    let case = read_json(&case_dir.join("case.json"));
    let data = fs::read_to_string(repo().join(case["input"].as_str().expect("case.input"))).expect("input file");
    let (head, patch) = data.split_once("===== PATCH =====").unwrap_or((&data, ""));
    let desc = head.split_once("\n\n").map(|x| x.1).unwrap_or(head).trim();
    let mut diff = vec![];
    let mut on = false;
    for l in patch.lines() {
        if l.starts_with("diff --git") {
            on = true;
        }
        if l == "-- " {
            break;
        }
        if on && !l.starts_with("index ") {
            diff.push(l);
        }
    }
    println!("{TASK}\n\nCVE ID: {}\n\nCVE description:\n{desc}\n\nFix commit diff:\n{}", case["cve"].as_str().unwrap_or("?"), diff.join("\n"));
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("prepare") if a.len() == 5 => prepare(Path::new(&a[2]), Path::new(&a[3]), Path::new(&a[4])),
        Some("report") if a.len() == 4 => report(Path::new(&a[2]), Path::new(&a[3])),
        Some("prompt") if a.len() == 3 => prompt(Path::new(&a[2])),
        _ => {
            eprintln!("usage: shieldsmith prepare <case> <shield.bpf.c> <work> | report <case> <work> | prompt <case>");
            std::process::exit(2);
        }
    }
}

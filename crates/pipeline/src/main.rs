//! Build-VM half of the check pipeline.
//!
//! shieldsmith prepare <case dir> <shield.bpf.c> <work dir>
//!     compile the shield, run the z3 logic check and the call-graph coverage check;
//!     writes compile.json, z3.json, coverage.json
//! shieldsmith report <case dir> <work dir>
//!     combine compile.json, z3.json and vm.json (written by the host driver) with
//!     the case's expectations; writes report.json, summary.txt, feedback.txt, status
//! shieldsmith prompt <case dir>                 writer prompt
//! shieldsmith spec-prompt <case dir>            spec-author prompt, with candidate hooks
//! shieldsmith spec-check <case dir> <work dir>  validate work/spec.json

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
    let cov = if ok { coverage(&case, &sections(&src)) } else { json!({"status": "skipped"}) };
    write(&work.join("coverage.json"), &cov.to_string());
}

fn kgraph_dir() -> PathBuf {
    std::env::var("SHIELDSMITH_KGRAPH").map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(std::env::var("HOME").unwrap_or_default()).join("kg/cg"))
}

/// Bug sites: the case's coverage.targets ([[file, function], ...]) or the functions the fix changes.
fn targets(case: &Value) -> Vec<(String, String)> {
    let manual: Vec<(String, String)> = case["coverage"]["targets"].as_array().into_iter().flatten()
        .filter_map(|t| Some((t[0].as_str()?.to_string(), t[1].as_str()?.to_string()))).collect();
    if manual.is_empty() { kgraph::diff_targets(&case_input(case).1) } else { manual }
}

fn coverage(case: &Value, secs: &[String]) -> Value {
    // Automatic coverage is sound only when the bug sits at a chokepoint reached by a dedicated
    // syscall path. For a multiplexed-syscall sink (setsockopt, ioctl: one syscall, many operations
    // behind an optname/cmd switch, plus kernel-internal callers) the call graph reports every caller
    // as a bypass. Such cases set coverage.automatic=false and rely on coverage.manual_trace.
    if case["coverage"]["automatic"] == false {
        let note = case["coverage"]["manual_trace"].as_str().unwrap_or("traced by hand");
        return json!({"status": "unchecked", "detail": format!("not automatable (multiplexed-syscall sink); traced by hand: {note}")});
    }
    let dir = kgraph_dir();
    if !dir.is_dir() {
        return json!({"status": "unchecked", "detail": format!("no kernel call graph at {} (run pipeline/kernels/callgraph.sh)", dir.display())});
    }
    let g = kgraph::graph::Graph::load(&dir);
    let accepted: Vec<(String, String)> = case["coverage"]["accepted"].as_array().into_iter().flatten()
        .filter_map(|a| Some((a["route"].as_str()?.to_string(), a["reason"].as_str()?.to_string()))).collect();
    kgraph::coverage(&g, &targets(case), secs, &accepted)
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
        "pattern_lock_mutual_exclusion" => "lock pattern: two threads never both enter (assumes BPF_NOEXIST is atomic)",
        "pattern_lock_no_deadlock_on_free_slot" => "lock pattern: on a free slot one contender always gets in",
        "pattern_lock_held_by_other_denied" => "lock pattern: a slot held by another thread denies the claimant",
        _ => "",
    };
    let mut out = vec![];
    for r in z3["report"]["results"].as_array().into_iter().flatten() {
        let o = r["obligation"].as_str().unwrap_or("");
        // Per-invocation obligations are reported under the readable-fields
        // assumption; the lock-pattern proof is reported under noexist_atomic.
        let want_assume = if o.starts_with("pattern_lock") { "noexist_atomic" } else { "spec_fields_readable" };
        if r["assume"] != want_assume || what(o).is_empty() {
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
    let expect = case["expect"].as_object();
    if expect.is_none_or(|e| e.is_empty()) {
        return vec![ck("behavior", "unchecked", "no behavior tests for this case")];
    }
    let expect = expect.unwrap();
    if vm.is_null() {
        return vec![ck("behavior", "unchecked", "test VM step did not run")];
    }
    let (base, got) = (&vm["baseline"], &vm["shielded"]);
    if let Some(e) = got["_error"].as_str().filter(|e| !e.is_empty()) {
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

fn names(v: &Value, key: &str) -> String {
    v.as_array().into_iter().flatten().filter_map(|t| t[key].as_str()).collect::<Vec<_>>().join(", ")
}

/// One bypass path as text: syscalls, then each call with its source location.
fn path_text(p: &Value) -> String {
    let sc: Vec<&str> = p["syscalls"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).collect();
    let more = if sc.len() > 6 { format!(" (+{} more)", sc.len() - 6) } else { String::new() };
    let mut s = format!("route {}\n  syscalls {}{more}:\n", p["route"].as_str().unwrap_or("?"), sc[..sc.len().min(6)].join(", "));
    for h in p["path"].as_array().into_iter().flatten() {
        let skip = if h["runs_hook_on_another_branch"] == true { "   <- runs the hook on another branch, not this one" } else { "" };
        s += &format!("    {} calls {} at {}{skip}\n", h["function"].as_str().unwrap_or("?"), h["calls"].as_str().unwrap_or("?"), h["at"].as_str().unwrap_or("?"));
    }
    if let Some(by) = p["observed_by"].as_array().filter(|a| !a.is_empty()) {
        let by: Vec<&str> = by.iter().filter_map(|b| b.as_str()).map(|b| if b == "*" { "a sys_enter program" } else { b }).collect();
        s += &format!("    (the shield observes this route at {} before the patched code)\n", by.join(", "));
    }
    s
}

fn coverage_checks(cov: &Value) -> Vec<Check> {
    let name = "coverage (kernel call graph)";
    let tg = cov["targets"].as_array().into_iter().flatten()
        .map(|t| format!("{} in {}", t["function"].as_str().unwrap_or("?"), t["file"].as_str().unwrap_or("?"))).collect::<Vec<_>>().join(", ");
    let hooks = names(&cov["hooks"], "section");
    let g = &cov["graph"];
    let unres = format!("{} of {} indirect calls in the graph have no known target, so routes through them are not checked",
                        g["indirect_calls_unresolved"], g["indirect_calls"]);
    let routes = |kind: &str| -> String {
        cov["bypass_paths"].as_array().into_iter().flatten().filter(|p| p["kind"] == kind).take(3).map(path_text).collect()
    };
    let accepted = if cov["routes_accepted"].as_u64().unwrap_or(0) > 0 {
        format!("; {} routes were reviewed and accepted as unable to carry the attack", cov["routes_accepted"])
    } else {
        String::new()
    };
    match cov["status"].as_str() {
        Some("passed") => vec![ck(name, "passed", format!(
            "every route from the {} syscalls that reach {tg} runs {hooks} first{accepted}; {unres}", cov["syscalls_reaching_target"]))],
        Some("failed") => vec![ck(name, "failed", format!(
            "{} of the {} syscalls that reach {tg} can get there without running {hooks}, and the shield does not observe {} of these routes beforehand. Shortest such routes:\n{}",
            cov["syscalls_reaching_target_without_hook"], cov["syscalls_reaching_target"], cov["routes_open"], routes("open")))],
        Some("needs_review") => vec![ck(name, "needs review", format!(
            "{} routes reach {tg} without running {hooks}, but the shield observes each one earlier (fentry/kprobe/sys_enter), so state it records may let it deny later. The call graph cannot decide this; a behavior test of each route can. Routes:\n{}",
            cov["routes_observed"], routes("observed")))],
        Some("unknown") => {
            let why = if cov["targets"].as_array().is_none_or(|t| t.iter().all(|x| x["found"] == 0)) {
                format!("could not find the patched functions ({tg}) in the call graph")
            } else if hooks.is_empty() || cov["hooks"].as_array().is_some_and(|h| h.iter().all(|x| x["kernel_functions"].as_array().is_none_or(|a| a.is_empty()))) {
                "the shield has no lsm or fmod_ret program that can deny, or its hook was not found in the kernel".into()
            } else {
                format!("no syscall reaches {tg} in the call graph even without the shield; {unres}")
            };
            vec![ck(name, "unchecked", why)]
        }
        Some("skipped") => vec![],
        _ => vec![ck(name, "unchecked", cov["detail"].as_str().unwrap_or("coverage step did not run"))],
    }
}

fn report(case_dir: &Path, work: &Path) {
    let case = read_json(&case_dir.join("case.json"));
    let compile = read_json(&work.join("compile.json"));
    let vm = read_json(&work.join("vm.json"));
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
    checks.extend(coverage_checks(&read_json(&work.join("coverage.json"))));
    if case["spec_reviewed"] == false {
        for c in checks.iter_mut().filter(|c| c.name.starts_with("logic (z3)")) {
            c.name += " [spec drafted by AI, not reviewed]";
        }
    }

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

/// CVE description and fix diff (git metadata and index lines dropped) from the case's input file.
fn case_input(case: &Value) -> (String, String) {
    let data = fs::read_to_string(repo().join(case["input"].as_str().unwrap_or(""))).unwrap_or_default();
    let (head, patch) = data.split_once("===== PATCH =====").unwrap_or((&data, ""));
    let desc = head.split_once("\n\n").map(|x| x.1).unwrap_or(head).trim().to_string();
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
    (desc, diff.join("\n"))
}

/// Writer prompt: task statement, CVE description, and the fix diff.
fn prompt(case_dir: &Path) {
    let case = read_json(&case_dir.join("case.json"));
    let (desc, diff) = case_input(&case);
    println!("{TASK}\n\nCVE ID: {}\n\nCVE description:\n{desc}\n\nFix commit diff:\n{diff}", case["cve"].as_str().unwrap_or("?"));
}

/// LSM hook name -> parameters (type, name), from the kernel's lsm_hook_defs.h.
fn lsm_hooks() -> Vec<(String, Vec<(String, String)>)> {
    let src = fs::read_to_string(repo().join("third_party/linux-v7.2/include/linux/lsm_hook_defs.h")).unwrap_or_default();
    let mut out = vec![];
    for part in src.split("LSM_HOOK(").skip(1) {
        let mut depth = 1;
        let mut end = part.len();
        for (i, c) in part.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let items: Vec<String> = part[..end].split(',').map(|s| s.split_whitespace().collect::<Vec<_>>().join(" ")).collect();
        if items.len() < 3 {
            continue;
        }
        let params = items[3..].iter().filter(|p| *p != "void").map(|p| {
            let name: String = p.chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect::<Vec<_>>().into_iter().rev().collect();
            (p[..p.len() - name.len()].trim().to_string(), name)
        }).collect();
        out.push((items[2].clone(), params));
    }
    out
}

fn signature(params: &[(String, String)]) -> String {
    params.iter().map(|(t, n)| if t.ends_with('*') { format!("{t}{n}") } else { format!("{t} {n}") }).collect::<Vec<_>>().join(", ")
}

const SPEC_TASK: &str = "You are writing a formal specification of what an exploit attempt for a Linux kernel vulnerability looks like at one BPF LSM hook. An independent tool (an SMT solver over the compiled BPF bytecode) will use it to check shields that other people write: every input the spec calls an attack must be denied, every input it calls benign must be allowed. Work only from the text in this message. Do not use any tools: do not read or write files, search, browse, or run commands.

The spec is JSON with these keys:
- \"cve\": the CVE ID.
- \"hook\": \"lsm/<hook name>\", one of the candidate hooks listed below.
- \"args\": names for the hook's parameters, in order, one per parameter.
- \"nonnull\": the pointer parameters the kernel never passes as NULL to this hook.
- \"fields\": map from a field name to a read chain. A chain starts with a parameter name, followed by hops [struct, member, size in bytes]: each hop reads `size` bytes at offsetof(struct, member) from the current pointer. Every hop but the last must read a pointer (size 8). member may be a dotted path into nested members (e.g. \"__sk_common.skc_family\"); struct and member names are from the kernel's BTF (vmlinux.h). Bitfields cannot be read. A chain of only [parameter] is the parameter's value as a 64-bit bit-vector.
- \"attack\": an SMT-LIB2 Boolean expression over the field names (each field is a bit-vector of 8*size bits, little-endian load) that is true for every hook input through which the vulnerability can be triggered. Over-approximate: include every variant that reaches the vulnerable code (other protocols, families, flags, or types that reach the same code), not just the one in the public exploit. A shield that misses an input inside `attack` is a failed shield.
- \"benign\": an SMT-LIB2 Boolean expression for inputs that legitimate use needs, which a shield must allow. It must not overlap `attack`. Make it as large as safety allows: a shield that blocks a benign input is over-blocking. Inputs in neither set are left to the shield author.
- \"notes\": two to five sentences: what makes an input an attack, which kernel code paths you traced from the diff (file and function), and anything the spec cannot express.

Example, for a different vulnerability (CVE-2026-31431, AF_ALG with MSG_SPLICE_PAGES):
```json
{
 \"cve\": \"CVE-2026-31431\",
 \"hook\": \"lsm/socket_sendmsg\",
 \"args\": [\"sock\", \"msg\", \"size\"],
 \"nonnull\": [\"sock\", \"msg\"],
 \"fields\": {
  \"family\": [\"sock\", [\"socket\", \"sk\", 8], [\"sock\", \"__sk_common.skc_family\", 2]],
  \"flags\": [\"msg\", [\"msghdr\", \"msg_flags\", 4]]
 },
 \"attack\": \"(and (= family #x0026) (distinct (bvand flags #x08000000) #x00000000))\",
 \"benign\": \"(not (and (= family #x0026) (distinct (bvand flags #x08000000) #x00000000)))\",
 \"notes\": \"...\"
}
```

Reply with:
1. The spec in one ```json code block.
2. Up to 6 short bullets: which hook you chose and why, and what the spec cannot express.";

/// Spec-author prompt: task, candidate hooks ranked by call-graph coverage, CVE text and diff.
fn spec_prompt(case_dir: &Path) {
    let case = read_json(&case_dir.join("case.json"));
    let (desc, diff) = case_input(&case);
    let hooks = lsm_hooks();
    let dir = kgraph_dir();
    let mut cands = String::new();
    if dir.is_dir() {
        let g = kgraph::graph::Graph::load(&dir);
        for c in kgraph::hook_candidates(&g, &targets(&case), 10) {
            let h = c["hook"].as_str().unwrap_or("");
            let sig = hooks.iter().find(|x| x.0 == h).map(|x| signature(&x.1)).unwrap_or_default();
            let skip = c["bypass_syscalls"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).take(5).collect::<Vec<_>>().join(", ");
            cands += &format!("- lsm/{h}({sig}): {} of the {} syscalls that reach the patched code can get there without running this hook{}\n",
                              c["syscalls_without_hook"], c["syscalls_reaching_target"], if skip.is_empty() { String::new() } else { format!(" (e.g. {skip})") });
        }
    }
    if cands.is_empty() {
        cands = "(no call graph available: choose any LSM hook)\n".into();
    }
    let tg: Vec<String> = targets(&case).iter().map(|(f, n)| format!("{n} ({f})")).collect();
    println!("{SPEC_TASK}\n\nCandidate hooks, from a call graph of Linux v7.2 built with Ubuntu's config. The patched functions are: {}. For each hook: how many syscalls can reach the patched code without passing through it:\n{cands}\nCVE ID: {}\n\nCVE description:\n{desc}\n\nFix commit diff:\n{diff}",
             tg.join(", "), case["cve"].as_str().unwrap_or("?"));
}

/// Validate work/spec.json: hook and arguments exist, fields resolve, attack and benign are
/// well-formed, satisfiable and disjoint. Writes validation.json, feedback.txt, status.
fn spec_check(case_dir: &Path, work: &Path) {
    let case = read_json(&case_dir.join("case.json"));
    let spec = read_json(&work.join("spec.json"));
    let mut problems: Vec<String> = vec![];
    let mut z3r = Value::Null;
    let mut cov = Value::Null;
    if !spec.is_object() {
        problems.push("the reply had no ```json block with a JSON object".into());
    } else {
        let hook = spec["hook"].as_str().unwrap_or("");
        let args: Vec<&str> = spec["args"].as_array().into_iter().flatten().filter_map(|a| a.as_str()).collect();
        match hook.strip_prefix("lsm/").and_then(|h| lsm_hooks().into_iter().find(|x| x.0 == h)) {
            None => problems.push(format!("\"hook\" must be lsm/<name> of a hook in include/linux/lsm_hook_defs.h; got {hook:?}")),
            Some((_, params)) if params.len() != args.len() => problems.push(format!(
                "{hook} has {} parameters ({}), but \"args\" names {}", params.len(), signature(&params), args.len())),
            _ => {}
        }
        for (k, ch) in spec["fields"].as_object().into_iter().flatten() {
            if !ch[0].as_str().is_some_and(|r| args.contains(&r)) {
                problems.push(format!("field {k} starts at {}, which is not one of args", ch[0]));
            }
        }
        if problems.is_empty() {
            let root = repo();
            let inc = root.join("third_party/shirudo/upatches/kernel-cve");
            let src = work.join("probe.bpf.c");
            let obj = work.join("probe.o");
            write(&src, &format!("#include \"vmlinux.h\"\n#include <bpf/bpf_helpers.h>\n#include <bpf/bpf_tracing.h>\nchar LICENSE[] SEC(\"license\") = \"GPL\";\nSEC(\"{hook}\") int BPF_PROG(probe) {{ return 0; }}\n"));
            let o = Command::new("clang").args(["-O2", "-g", "-w", "-target", "bpf", "-D__TARGET_ARCH_arm64", "-I"]).arg(&inc)
                .arg("-I").arg(root.join("third_party/shirudo/vendor/libbpf")).arg("-c").arg(&src).arg("-o").arg(&obj).output().expect("clang");
            if !o.status.success() {
                problems.push(format!("internal: probe program did not compile: {}", tail(&String::from_utf8_lossy(&o.stderr), 5)));
            } else {
                problems.extend(smt_syntax(&spec));
                if problems.is_empty() {
                    match checker::verify(obj.to_str().unwrap(), &spec, inc.to_str().unwrap()) {
                        Err(e) => problems.push(format!("the field chains do not resolve against the kernel's types: {e}")),
                        Ok(r) => {
                            for x in r["results"].as_array().into_iter().flatten().filter(|x| x["assume"] == "none") {
                                let ok = x["status"] == "ok";
                                match x["obligation"].as_str() {
                                    Some("attack_sat") if !ok => problems.push("attack is unsatisfiable: no input is an attack".into()),
                                    Some("benign_sat") if !ok => problems.push("benign is unsatisfiable: no input is benign".into()),
                                    Some("attack_benign_disjoint") if !ok => problems.push("attack and benign overlap: some input is both".into()),
                                    _ => {}
                                }
                            }
                            z3r = r;
                        }
                    }
                }
            }
            cov = coverage(&case, &[hook.to_string()]);
        }
    }
    let feedback: String = problems.iter().map(|p| format!("- {p}\n")).collect();
    write(&work.join("validation.json"), &serde_json::to_string_pretty(&json!({"problems": problems, "z3": z3r, "coverage": cov})).unwrap());
    write(&work.join("feedback.txt"), &feedback);
    write(&work.join("status"), &format!("{}\n{}\n", if problems.is_empty() { "pass" } else { "fail" }, problems.join("|")));
    print!("{}", if problems.is_empty() { "spec valid\n".to_string() } else { feedback });
}

/// z3's own error messages for attack and benign, with each field declared at its width.
fn smt_syntax(spec: &Value) -> Vec<String> {
    // Names the checker exposes to a stateful (lock) spec: the pre-invocation
    // map and the current thread id.
    let mut decl = String::from(
        "(declare-const map_present (Array (_ BitVec 64) Bool))\n\
         (declare-const map_value (Array (_ BitVec 64) (_ BitVec 64)))\n\
         (declare-const self_tid (_ BitVec 64))\n",
    );
    for (k, ch) in spec["fields"].as_object().into_iter().flatten() {
        let a = ch.as_array().map(|a| a.as_slice()).unwrap_or(&[]);
        let w = a.last().filter(|_| a.len() > 1).and_then(|h| h[2].as_u64()).map(|n| n * 8).unwrap_or(64);
        decl += &format!("(declare-const {k} (_ BitVec {w}))\n");
    }
    let mut out = vec![];
    for key in ["attack", "benign"] {
        let Some(e) = spec[key].as_str() else {
            out.push(format!("\"{key}\" is missing or not a string"));
            continue;
        };
        let script = format!("{decl}(assert {e})\n(check-sat)\n");
        let mut ch = Command::new("z3").args(["-in", "-T:20"]).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().expect("z3");
        std::io::Write::write_all(&mut ch.stdin.take().unwrap(), script.as_bytes()).ok();
        let o = String::from_utf8_lossy(&ch.wait_with_output().unwrap().stdout).into_owned();
        if let Some(l) = o.lines().find(|l| l.contains("error")) {
            out.push(format!("z3 rejected \"{key}\": {l}"));
        }
    }
    out
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("prepare") if a.len() == 5 => prepare(Path::new(&a[2]), Path::new(&a[3]), Path::new(&a[4])),
        Some("report") if a.len() == 4 => report(Path::new(&a[2]), Path::new(&a[3])),
        Some("prompt") if a.len() == 3 => prompt(Path::new(&a[2])),
        Some("spec-prompt") if a.len() == 3 => spec_prompt(Path::new(&a[2])),
        Some("spec-check") if a.len() == 4 => spec_check(Path::new(&a[2]), Path::new(&a[3])),
        _ => {
            eprintln!("usage: shieldsmith prepare <case> <shield.bpf.c> <work> | report <case> <work> | prompt <case> | spec-prompt <case> | spec-check <case> <work>");
            std::process::exit(2);
        }
    }
}

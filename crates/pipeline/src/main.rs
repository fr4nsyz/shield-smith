//! Build-VM half of the check pipeline.
//!
//! shieldsmith compile <case dir> <work dir>
//!     generate the shield from the case's specification; writes shield.bpf.c, model.json
//! shieldsmith prepare <case dir> <shield.bpf.c> <work dir>
//!     compile the shield, check the specification, compare the bytecode with it, run the
//!     z3 logic check and the call-graph coverage check; writes one JSON file per step
//! shieldsmith report <case dir> <work dir>
//!     combine those files and vm.json (written by the host driver) with
//!     the case's expectations; writes report.json, summary.txt, feedback.txt, status
//! shieldsmith prompt <case dir>                 writer prompt
//! shieldsmith spec-prompt <case dir>            spec-author prompt, with candidate hooks
//! shieldsmith spec-check <case dir> <work dir>  validate work/spec.json

mod spec;

use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2).unwrap().to_path_buf()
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

/// Sections of the compiled object that hold code. The source would not do:
/// it can name hooks in comments.
fn sections(obj: &Path) -> Vec<String> {
    checker::elf::Object::read(&obj.display().to_string())
        .map(|o| o.programs().into_iter().map(|(_, s)| s.name.clone()).collect()).unwrap_or_default()
}

fn include_dir() -> PathBuf {
    repo().join("third_party/shirudo/upatches/kernel-cve")
}

fn clang(src: &Path, obj: &Path) -> std::process::Output {
    Command::new("clang")
        .args(["-O2", "-g", "-w", "-target", "bpf", "-D__TARGET_ARCH_arm64", "-I"])
        .arg(include_dir())
        .arg("-I")
        .arg(repo().join("third_party/shirudo/vendor/libbpf"))
        .arg("-c").arg(src).arg("-o").arg(obj)
        .output()
        .expect("clang")
}

fn file_hash(p: &Path) -> Value {
    fs::read(p).map(|d| json!(ir::sha256::hex(&d))).unwrap_or(Value::Null)
}

fn tool_version(cmd: &str) -> Value {
    Command::new(cmd).arg("--version").output().ok()
        .and_then(|o| String::from_utf8_lossy(&o.stdout).lines().next().map(|l| json!(l))).unwrap_or(Value::Null)
}

fn compile(case_dir: &Path, work: &Path) -> bool {
    fs::create_dir_all(work).unwrap();
    let case = read_json(&case_dir.join("case.json"));
    let raw = case["ir"].as_str().map(|p| read_json(&repo().join(p))).unwrap_or(Value::Null);
    match ir::Spec::parse(&raw) {
        Ok(s) => {
            write(&work.join("shield.bpf.c"), &s.to_c());
            write(&work.join("model.json"), &serde_json::to_string_pretty(&s.to_model()).unwrap());
            true
        }
        Err(p) => {
            eprintln!("the specification is not valid:\n{}", p.join("\n"));
            false
        }
    }
}

fn logic(obj: &Path, model: &Value) -> Value {
    let hook = model["hook"].as_str().unwrap_or("");
    if !sections(obj).iter().any(|s| s == hook) {
        return json!({"status": "unchecked", "detail": format!("shield has no {hook} program, the only hook the spec describes")});
    }
    match checker::verify(obj.to_str().unwrap(), model, include_dir().to_str().unwrap()) {
        Ok(r) => json!({"status": "ran", "report": r}),
        Err(e) => json!({"status": "unchecked", "detail": format!("checker does not support this program: {e}")}),
    }
}

fn prepare(case_dir: &Path, shield: &Path, work: &Path) {
    fs::create_dir_all(work).unwrap();
    let case = read_json(&case_dir.join("case.json"));
    let root = repo();
    let obj = work.join("shield.o");
    if shield != work.join("shield.bpf.c") {
        fs::copy(shield, work.join("shield.bpf.c")).unwrap();
    }
    let o = clang(shield, &obj);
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
    let skipped = json!({"status": "skipped", "detail": "did not compile"});
    let (parsed, sc) = match case["ir"].as_str() {
        Some(p) => spec::check(&read_json(&root.join(p)), &case["cve"]),
        None => (None, Value::Null),
    };
    write(&work.join("spec-check.json"), &sc.to_string());
    let second = case["spec"].as_str().map(|p| read_json(&root.join(p)));
    // With a typed specification, a hand-written one is a second opinion: it
    // was not derived from the first, so it can expose a mistake in it.
    let (main, independent) = match (&parsed, case["ir"].is_null()) {
        (Some(s), _) => (Some(s.to_model()), second),
        (None, true) => (second, None),
        (None, false) => (None, second),
    };
    let run = |m: Option<Value>, none: &str| match m {
        _ if !ok => skipped.clone(),
        None => json!({"status": "unchecked", "detail": none}),
        Some(m) => logic(&obj, &m),
    };
    write(&work.join("z3.json"), &run(main, "no usable spec for this case").to_string());
    write(&work.join("independent.json"), &independent.map_or(Value::Null, |m| run(Some(m), "")).to_string());
    let tv = match &parsed {
        Some(s) if ok => checker::translate::validate(obj.to_str().unwrap(), s, include_dir().to_str().unwrap()),
        _ => Value::Null,
    };
    write(&work.join("translation.json"), &tv.to_string());
    let generated = parsed.as_ref().is_some_and(|s| s.to_c() == src);
    write(&work.join("artifacts.json"), &json!({
        "shield_source_sha256": file_hash(shield), "shield_object_sha256": if ok { file_hash(&obj) } else { Value::Null },
        "shield_origin": if generated { "generated from the specification" } else { "supplied source, not generated here" },
        "vmlinux_h_sha256": file_hash(&include_dir().join("vmlinux.h")),
        "clang": tool_version("clang"), "z3": tool_version("z3"),
    }).to_string());
    let accepted = spec::accepted_routes(&case, sc["sha256"].as_str());
    let cov = if ok { coverage(&case, &sections(&obj), &accepted) } else { json!({"status": "skipped"}) };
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

fn coverage(case: &Value, secs: &[String], accepted: &[(String, String)]) -> Value {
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
    kgraph::coverage(&g, &targets(case), secs, accepted)
}

const LOAD: &str = "load (kernel verifier + attach)";
const UNLOAD: &str = "runtime: unload restores normal behavior";
const HOOK_ARGS: &str = "runtime: hook arguments on the tested kernel";
const BAD_LOAD: &str = "runtime: rejected load leaves the system working";
const COVERAGE: &str = "coverage (kernel call graph)";

struct Check {
    name: String,
    status: &'static str,
    detail: String,
}

fn ck(name: impl Into<String>, status: &'static str, detail: impl Into<String>) -> Check {
    Check { name: name.into(), status, detail: detail.into() }
}

/// A z3 get-value model as "family=#x000a, ...".
fn model_text(model: &str) -> String {
    model.lines().filter_map(|l| {
        let (n, v) = l.trim().trim_start_matches('(').trim_end_matches(')').split_once(' ')?;
        Some(format!("{n}={}", v.trim()))
    }).collect::<Vec<_>>().join(", ")
}

fn z3_checks(z3: &Value, label: &str) -> Vec<Check> {
    match z3["status"].as_str() {
        Some("ran") => {}
        Some("skipped") | None => return vec![],
        Some(_) => return vec![ck(label, "unchecked", z3["detail"].as_str().unwrap_or(""))],
    }
    let what = |o: &str| match o {
        "attack_denied" => "every attack input is denied",
        "benign_allowed" => "every normal input is allowed",
        "ret_valid" => "the return value is always 0 or a valid -errno",
        "attack_sat" => "some input is an attack",
        "benign_sat" => "some input is normal use",
        "attack_benign_disjoint" => "no input is both attack and normal use",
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
            detail += &format!("; counterexample: {}", model_text(m));
        }
        out.push(ck(format!("{label}: {o}"), status, detail));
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
    if vm["load"]["ok"] != true {
        return vec![];
    }
    for phase in ["baseline", "shielded"] {
        if let Some(e) = vm[phase]["_error"].as_str() {
            return vec![ck("behavior", if phase == "shielded" { "failed" } else { "unchecked" }, format!("test harness error, {phase}: {e}"))];
        }
    }
    expect.keys().map(|name| {
        let (status, detail) = behavior_status(case, vm, name);
        ck(format!("behavior: {name}"), status, detail)
    }).collect()
}

/// One behavior test. A pass needs the unshielded run to show the opposite for
/// an attack, and the same for normal use; otherwise the shield proved nothing.
fn behavior_status(case: &Value, vm: &Value, name: &str) -> (&'static str, String) {
    let (want, base, got) = (&case["expect"][name], &vm["baseline"][name], &vm["shielded"][name]);
    let kernel = vm["kernel"].as_str().unwrap_or("?");
    let attack = case["attack"].as_array().into_iter().flatten().any(|a| a == name);
    if want.is_null() || got.is_null() {
        ("unchecked", format!("no result for {name}"))
    } else if got != want {
        ("failed", format!("expected {want} with the shield loaded, got {got}"))
    } else if attack && base == want {
        ("not observable", format!("kernel {kernel} already gives {want} without the shield (fix present); needs an unpatched kernel"))
    } else if attack && base.as_str().is_none_or(|b| b.starts_with("error")) {
        ("not observable", format!("the attack did not work without the shield either ({base} on kernel {kernel})"))
    } else if !attack && base != want {
        ("not observable", format!("this normal use gives {base} on kernel {kernel} even without the shield"))
    } else {
        ("passed", format!("{base} without the shield, {got} with it"))
    }
}

/// A shield reads its arguments by position, and the kernel verifier accepts
/// that whatever they are, so the tested kernel's own types must be compared.
fn hook_argument_check(sc: &Value, vm: &Value) -> Check {
    let want = &sc["hook_arguments"];
    let got = &vm["environment"]["hook_arguments"][format!("lsm/{}", sc["spec"]["hook"].as_str().unwrap_or(""))];
    if want.is_null() || got.is_null() {
        ck(HOOK_ARGS, "unchecked", "the hook's arguments are not known for both kernels")
    } else if got != want {
        ck(HOOK_ARGS, "failed", format!("Linux {} passes {want}, the tested kernel passes {got}; the shield would read the wrong argument", sc["spec"]["source_tree"]))
    } else {
        ck(HOOK_ARGS, "passed", format!("{got}"))
    }
}

fn runtime_checks(vm: &Value) -> Vec<Check> {
    let same = !vm["after"].is_null() && vm["after"]["_error"].is_null() && vm["after"] == vm["baseline"];
    let one = |name: &str, step: &Value, done: &str| {
        let left = step["leftover"].as_array().map(|l| l.len());
        if step["ok"].is_null() || step["leftover"].is_null() || vm["after"].is_null() || vm["baseline"]["_error"].is_string() {
            ck(name, "unchecked", "not run, or there is no test to compare with")
        } else if step["ok"] != true || left != Some(0) {
            ck(name, "failed", format!("{done}: {}; programs left behind: {}", step["ok"], step["leftover"]))
        } else if !same {
            ck(name, "failed", format!("tests differ from before the shield was loaded: {} then, {} now", vm["baseline"], vm["after"]))
        } else {
            ck(name, "passed", "no program left behind; tests give the same results as before")
        }
    };
    vec![one(UNLOAD, &vm["unload"], "unloaded"), one(BAD_LOAD, &vm["bad_load"], "invalid program refused")]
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
    let name = COVERAGE;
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

/// Checks that, like a passed attack test, show the shield denies something it
/// should. Every other check also passes for a shield that does nothing.
const SHOWS_DENIAL: [&str; 2] = ["logic (z3): attack_denied", spec::TRANSLATION];

/// REJECTED: some check failed. VERIFIED: every mandatory check ran and passed;
/// a missing check counts as not passed. PARTIALLY_VERIFIED: nothing failed and
/// the shield was shown to deny the attack. UNVERIFIED: it was not.
fn verdict(case: &Value, checks: &[Check]) -> &'static str {
    if checks.iter().any(|c| c.status == "failed") {
        return "REJECTED";
    }
    let passed = |n: &str| checks.iter().any(|c| c.name == n && c.status == "passed");
    let attack: Vec<&str> = case["attack"].as_array().into_iter().flatten().filter_map(|a| a.as_str()).collect();
    let expect: Vec<&str> = case["expect"].as_object().into_iter().flatten().map(|(k, _)| k.as_str()).collect();
    let tests_attack_and_normal = expect.iter().any(|e| attack.contains(e)) && expect.iter().any(|e| !attack.contains(e));
    if tests_attack_and_normal
        && checks.iter().all(|c| c.status == "passed")
        && MANDATORY.iter().all(|n| passed(n))
        && expect.iter().chain(&attack).all(|t| passed(&format!("behavior: {t}")))
    {
        "VERIFIED"
    } else if SHOWS_DENIAL.iter().any(|n| passed(n)) || attack.iter().any(|t| passed(&format!("behavior: {t}"))) {
        "PARTIALLY_VERIFIED"
    } else {
        "UNVERIFIED"
    }
}

const MANDATORY: [&str; 22] = [
    "compile", LOAD, HOOK_ARGS, UNLOAD, BAD_LOAD, COVERAGE,
    spec::STRUCTURE, spec::EVIDENCE, spec::CONSISTENCY, spec::PATHS, spec::ASSUMPTIONS, spec::REVIEW, spec::MODEL, spec::TRANSLATION,
    "logic (z3): attack_denied", "logic (z3): benign_allowed", "logic (z3): ret_valid",
    "logic (z3): attack_sat", "logic (z3): benign_sat", "logic (z3): attack_benign_disjoint",
    // The only check that can contradict a specification its reviewer got wrong too.
    "independent spec (z3): attack_denied", "independent spec (z3): benign_allowed",
];

/// What was and was not established, one claim at a time.
fn claims(checks: &[Check]) -> Value {
    let group = |names: &[&str], scope: &str| {
        let c: Vec<&Check> = checks.iter().filter(|c| names.iter().any(|n| c.name.starts_with(n))).collect();
        let status = if c.iter().any(|c| c.status == "failed") {
            "failed"
        } else if c.is_empty() || c.iter().all(|c| c.status == "unchecked") {
            "not established"
        } else if c.iter().all(|c| c.status == "passed") {
            "established"
        } else {
            "partly established"
        };
        json!({"status": status, "scope": scope, "checks": c.iter().map(|c| c.name.clone()).collect::<Vec<_>>()})
    };
    json!({
        "specification_is_right": group(&["specification: ", "independent spec"],
            "Established means well formed, internally consistent, citing real source, agreeing with any second specification, and accepted by a named reviewer. No tool proves it describes the vulnerability."),
        "formal_model_matches_specification": group(&[spec::MODEL],
            "The solver input is generated deterministically and compared with a separate evaluator on sampled inputs, not on all inputs."),
        "bytecode_matches_specification": group(&["translation: "],
            "For all inputs and all field offsets. libbpf applying the relocations, the kernel verifier's rewrites and the JIT are not covered."),
        "solver_results": group(&["logic (z3)"],
            "Holds for every input the formal model can express. Says nothing about inputs or routes the specification leaves out."),
        "runtime_results": group(&["behavior", "runtime: ", "load "],
            "Observed on one kernel with the listed tests. Evidence, not proof."),
        "all_attack_paths_known": {"status": "not established",
            "scope": "Never established. The call graph has unresolved indirect calls, and undeclared paths may exist.",
            "checks": checks.iter().filter(|c| c.name == COVERAGE || c.name == spec::PATHS).map(|c| c.name.clone()).collect::<Vec<_>>()},
    })
}

fn report(case_dir: &Path, work: &Path) -> &'static str {
    let case = read_json(&case_dir.join("case.json"));
    let load = |n: &str| read_json(&work.join(n));
    let artifacts = load("artifacts.json");
    let (compile, ran, sc, z3, second, tv, cov) = (load("compile.json"), load("vm.json"), load("spec-check.json"), load("z3.json"),
        load("independent.json"), load("translation.json"), load("coverage.json"));
    let tested = &ran["environment"]["shield_object_sha256"];
    let same_object = tested.is_string() && *tested == artifacts["shield_object_sha256"];
    let vm = if same_object { ran.clone() } else { Value::Null };
    let mut checks = vec![];
    if compile["ok"].as_bool() != Some(true) {
        checks.push(ck("compile", "failed", compile["log"].as_str().unwrap_or("")));
    } else {
        checks.push(ck("compile", "passed", ""));
        checks.push(match vm["load"]["ok"].as_bool() {
            Some(true) => ck(LOAD, "passed", format!("kernel {}", vm["kernel"].as_str().unwrap_or("?"))),
            Some(false) => ck(LOAD, "failed", vm["load"]["log"].as_str().unwrap_or("")),
            None if !ran.is_null() => ck(LOAD, "unchecked", "the VM results are for a different object than the one checked here, so they do not count"),
            None => ck(LOAD, "unchecked", "test VM step did not run"),
        });
        checks.extend(behavior_checks(&case, &vm));
        checks.extend(runtime_checks(&vm));
        if !sc.is_null() {
            checks.push(hook_argument_check(&sc, &vm));
        }
        checks.extend(z3_checks(&z3, "logic (z3)"));
        checks.extend(z3_checks(&second, "independent spec (z3)"));
        if second.is_null() && !sc.is_null() {
            checks.push(ck("independent spec (z3)", "unchecked", "this case has no second, separately written specification (spec)"));
        }
    }
    let paths = spec::path_status(&case, &sc, &vm);
    let assumed = spec::assumptions(&case, &sc, &[&z3["report"], &second["report"]], vm["kernel"].as_str());
    checks.extend(spec::checks(&case, &sc, &paths, &assumed, &tv));
    checks.extend(coverage_checks(&cov));

    let failed: Vec<&Check> = checks.iter().filter(|c| c.status == "failed").collect();
    let verdict = verdict(&case, &checks);
    let mut summary: String = checks.iter().map(|c| format!("{:>15}  {}\n", c.status, c.name)).collect();
    if sc["denies_more_than_attacks_and_permitted_uses"] == "yes" {
        summary += "note: the rule denies some calls that are neither an attack nor a declared permitted use\n";
    }
    summary += &format!("verdict: {verdict}\n");
    let feedback: String = failed.iter().map(|c| format!("FAILED: {}\n{}\n\n", c.name, c.detail)).collect();
    let mut sig: Vec<&str> = failed.iter().map(|c| c.name.as_str()).collect();
    sig.sort();
    write(&work.join("summary.txt"), &summary);
    write(&work.join("feedback.txt"), &feedback);
    write(&work.join("status"), &format!("{verdict}\n{}\n", sig.join("|")));
    let arr: Vec<Value> = checks.iter().map(|c| json!({"check": c.name, "status": c.status, "detail": c.detail})).collect();
    let mut reasons: Vec<Value> = checks.iter().filter(|c| c.status != "passed")
        .map(|c| json!({"check": c.name, "kind": if c.status == "failed" { "failed" } else { "incomplete" }, "detail": c.detail})).collect();
    reasons.extend(MANDATORY.iter().filter(|m| !checks.iter().any(|c| c.name == **m))
        .map(|m| json!({"check": m, "kind": "incomplete", "detail": "did not run"})));
    let mut unsupported = tv["unsupported"].as_array().cloned().unwrap_or_default();
    unsupported.extend([&z3, &second].iter().filter(|z| z["status"] == "unchecked").map(|z| z["detail"].clone()));
    let report = json!({
        "report_version": 2,
        "cve": case["cve"],
        "verdict": verdict,
        "reasons_not_verified": reasons,
        "claims": claims(&checks),
        "affected": sc["spec"]["affected"],
        "specification": {"schema_version": sc["schema_version"], "sha256": sc["sha256"], "review": case["review"], "evidence": sc["evidence"],
            "consistency": sc["consistency"], "problems": sc["problems"], "invariants": sc["spec"]["invariants"]},
        "formal_model": {"version": sc["schema_version"], "sha256": sc["model_sha256"], "agreement": sc["model_agreement"]},
        "artifacts": artifacts,
        "translation": tv,
        "solver": z3["report"]["results"],
        "independent_spec": second["report"]["results"],
        "attack_paths": paths,
        "coverage": {"status": cov["status"], "graph": cov["graph"], "exhaustive": false,
            "limitations": sc["spec"]["limitations"], "denies_more_than_attacks_and_permitted_uses": sc["denies_more_than_attacks_and_permitted_uses"]},
        "assumptions": assumed,
        "unsupported_constructs": unsupported,
        "runtime": ran,
        "checks": arr,
    });
    write(&work.join("report.json"), &serde_json::to_string_pretty(&report).unwrap());
    print!("{summary}");
    verdict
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

struct Hook {
    name: String,
    ret: String,
    /// What the hook returns when no LSM objects.
    default: String,
    /// (type, name)
    params: Vec<(String, String)>,
}

/// Every LSM hook in the kernel's lsm_hook_defs.h.
fn lsm_hooks() -> Vec<Hook> {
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
        out.push(Hook { name: items[2].clone(), ret: items[0].clone(), default: items[1].clone(), params });
    }
    out
}

fn signature(params: &[(String, String)]) -> String {
    params.iter().map(|(t, n)| if t.ends_with('*') { format!("{t}{n}") } else { format!("{t} {n}") }).collect::<Vec<_>>().join(", ")
}

const SPEC_TASK: &str = "You are writing a security specification for a temporary mitigation of a Linux kernel vulnerability: which calls at one BPF LSM hook must be denied. Tools compile it, without further judgement, into the mitigation and into a formal model, so a mistake in it becomes a mistake in both. Say what you do not know instead of guessing. Work only from the text in this message. Do not use any tools: do not read or write files, search, browse, or run commands.

The specification is one JSON object. Every key in the example below is required and no others are accepted.
- \"hook\": one of the candidate hooks below, without \"lsm/\". \"args\" names all of its parameters in order, each \"pointer\" or \"scalar\". A pointer that \"state\" reads through also needs \"null\", what a call with NULL there means: \"allow\" or \"deny\" it, or \"never\" if the kernel never does it. A tool looks for callers that pass NULL.
- \"state\": the values the rule reads. \"type\" is u8, u16, u32, u64, s32 or ptr and must match the size of the kernel field. \"from\" is a parameter followed by [struct, member] hops (every hop but the last must be a pointer; member may be a dotted path), or only [parameter] for a scalar parameter, or {\"current\": \"uid\"} for the caller's uid (u32).
- \"predicates\": named conditions. \"expr\" compares a state value with a typed constant or another state value of the same type: eq, ne, lt, le, gt, ge, any_bits (a & b != 0), no_bits (a & b == 0), combined with and, or, not. ptr allows only eq and ne with {\"ptr\": 0}. Each needs evidence.
- \"attack\", \"deny.when\", \"permit[].when\": combine [\"pred\", id] with and, or, not. \"attack\" is every input that can trigger the bug: include every protocol, family, flag or type that reaches the same code, not just the one in the CVE text. \"deny.when\" must cover all of \"attack\". \"permit\" lists legitimate uses that must keep working, as large as safety allows.
- \"deny.errno\": EPERM, EACCES or EBUSY. \"deny.on_read_failure\": \"deny\" or \"allow\".
- \"invariants\": what stays true while the mitigation is loaded, and which predicates of deny.when enforce it.
- \"attack_paths\": every route to the bug you can identify, with mitigation \"deny_rule\", \"none\" (known and not stopped) or \"unknown\". List what you did not look at as an \"unknown\" path.
- \"assumptions\": \"critical\": true if the mitigation fails when it is false.
- \"evidence\": an exact quote from Linux v7.2 with file, function (null outside functions) and line numbers. A tool checks that the quote is there. If you do not know a line number, use [1, 1]; the tool will report the real one.
- An unknown value for \"affected.versions\", \"affected.configs\" or \"privileges\" is written {\"unknown\": \"why\"}.

The format cannot express maps, locks, races, strings, bitfields or capabilities. If the vulnerability needs one of those, reply without a JSON block and say so.

Example, for a different vulnerability:
```json
EXAMPLE```

Reply with:
1. The specification in one ```json code block.
2. Up to 6 short bullets: which hook you chose and why, and what the specification cannot express.";

const SPEC_EXAMPLE: &str = include_str!("spec_example.json");

/// Spec-author prompt: task, candidate hooks ranked by call-graph coverage, source, CVE text and diff.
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
            if hooks.iter().any(|x| x.name == h && x.default != "0") {
                continue;
            }
            let sig = hooks.iter().find(|x| x.name == h).map(|x| signature(&x.params)).unwrap_or_default();
            let skip = c["bypass_syscalls"].as_array().into_iter().flatten().filter_map(|s| s.as_str()).take(5).collect::<Vec<_>>().join(", ");
            cands += &format!("- lsm/{h}({sig}): {} of the {} syscalls that reach the patched code can get there without running this hook{}\n",
                              c["syscalls_without_hook"], c["syscalls_reaching_target"], if skip.is_empty() { String::new() } else { format!(" (e.g. {skip})") });
        }
    }
    if cands.is_empty() {
        cands = "(no call graph available: choose any LSM hook)\n".into();
    }
    let tg = targets(&case);
    let names: Vec<String> = tg.iter().map(|(f, n)| format!("{n} ({f})")).collect();
    let source: String = tg.iter().filter_map(|(f, n)| Some(format!("{f}:\n{}\n", ir::evidence::function_text(&spec::kernel_tree(), f, n)?))).collect();
    println!("{}\n\nCandidate hooks, from a call graph of Linux v7.2 built with Ubuntu's config. The patched functions are: {}. For each hook: how many syscalls can reach the patched code without passing through it:\n{cands}\nCVE ID: {}\n\nCVE description:\n{desc}\n\nFix commit diff:\n{diff}\n\nThe patched functions in Linux v7.2, with line numbers (this tree may already contain the fix):\n{source}",
             SPEC_TASK.replace("EXAMPLE", SPEC_EXAMPLE), names.join(", "), case["cve"].as_str().unwrap_or("?"));
}

/// Validate work/spec.json, a drafted specification. Writes validation.json, feedback.txt, status.
fn spec_check(case_dir: &Path, work: &Path) {
    let case = read_json(&case_dir.join("case.json"));
    let raw = read_json(&work.join("spec.json"));
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let (parsed, sc) = if raw.is_object() { spec::check(&raw, &case["cve"]) } else { (None, json!({"problems": ["the reply had no ```json block with a JSON object"]})) };
    let mut problems: Vec<String> = list(&sc["problems"]).iter().filter_map(|p| p.as_str().map(String::from)).collect();
    problems.extend(list(&sc["evidence"]).iter().filter(|e| e["status"] != "located").map(|e| format!("evidence {}: {}", e["id"], e["detail"].as_str().unwrap_or(""))));
    problems.extend(list(&sc["consistency"]).iter().filter(|c| c["status"] != "passed").map(|c| format!("does not hold: {}", c["rule"].as_str().unwrap_or(""))));
    let mut cov = Value::Null;
    let mut tv = Value::Null;
    if let Some(s) = &parsed {
        // Compiling the generated shield checks every field name and size against the kernel's types.
        let (src, obj) = (work.join("shield.bpf.c"), work.join("shield.o"));
        write(&src, &s.to_c());
        let o = clang(&src, &obj);
        if o.status.success() {
            tv = checker::translate::validate(obj.to_str().unwrap(), s, include_dir().to_str().unwrap());
            if tv["status"] != "equivalent" {
                problems.push(format!("the compiled shield could not be matched to the specification: {}", tv["status"]));
            }
        } else {
            let log = String::from_utf8_lossy(&o.stderr);
            problems.extend(log.lines().filter(|l| l.contains("error:")).take(5).map(|l| format!("fields do not fit the kernel's types: {}", l.split("error:").nth(1).unwrap_or("").trim())));
        }
        cov = coverage(&case, &[format!("lsm/{}", s.hook)], &[]);
    }
    let feedback: String = problems.iter().map(|p| format!("- {p}\n")).collect();
    write(&work.join("validation.json"), &serde_json::to_string_pretty(&json!({"problems": problems, "specification": sc, "translation": tv, "coverage": cov})).unwrap());
    write(&work.join("feedback.txt"), &feedback);
    write(&work.join("status"), &format!("{}\n{}\n", if problems.is_empty() { "pass" } else { "fail" }, problems.join("|")));
    print!("{}", if problems.is_empty() { "spec valid\n".to_string() } else { feedback });
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("prepare") if a.len() == 5 => prepare(Path::new(&a[2]), Path::new(&a[3]), Path::new(&a[4])),
        Some("compile") if a.len() == 4 => {
            if !compile(Path::new(&a[2]), Path::new(&a[3])) {
                std::process::exit(1);
            }
        }
        Some("report") if a.len() == 4 => {
            report(Path::new(&a[2]), Path::new(&a[3]));
        }
        Some("prompt") if a.len() == 3 => prompt(Path::new(&a[2])),
        Some("spec-prompt") if a.len() == 3 => spec_prompt(Path::new(&a[2])),
        Some("spec-check") if a.len() == 4 => spec_check(Path::new(&a[2]), Path::new(&a[3])),
        _ => {
            eprintln!("usage: shieldsmith compile <case> <work> | prepare <case> <shield.bpf.c> <work> | report <case> <work> | prompt <case> | spec-prompt <case> | spec-check <case> <work>");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case() -> Value {
        json!({"attack": ["exploit"], "expect": {"exploit": "denied", "normal": "allowed"}})
    }

    fn all_passed() -> Vec<Check> {
        MANDATORY.iter().copied().chain(["behavior: exploit", "behavior: normal"]).map(|n| ck(n, "passed", "")).collect()
    }

    #[test]
    fn verified_when_every_mandatory_check_passed() {
        assert_eq!(verdict(&case(), &all_passed()), "VERIFIED");
    }

    #[test]
    fn any_incomplete_or_missing_check_blocks_verified() {
        for i in 0..all_passed().len() {
            for status in ["unchecked", "not observable", "needs review"] {
                let mut c = all_passed();
                c[i].status = status;
                assert_eq!(verdict(&case(), &c), "PARTIALLY_VERIFIED", "{} {status}", c[i].name);
            }
            let mut c = all_passed();
            let gone = c.remove(i).name;
            assert_eq!(verdict(&case(), &c), "PARTIALLY_VERIFIED", "{gone} missing");
        }
    }

    #[test]
    fn any_failure_rejects() {
        for i in 0..all_passed().len() {
            let mut c = all_passed();
            c[i].status = "failed";
            assert_eq!(verdict(&case(), &c), "REJECTED", "{}", c[i].name);
        }
    }

    #[test]
    fn a_good_specification_alone_says_nothing_about_the_shield() {
        let c: Vec<Check> = all_passed().into_iter()
            .filter(|c| c.name == "compile" || c.name == LOAD || c.name.starts_with("specification: ") || c.name == spec::MODEL).collect();
        assert_eq!(verdict(&case(), &c), "UNVERIFIED");
        assert_eq!(verdict(&case(), &[]), "UNVERIFIED");
    }

    #[test]
    fn case_must_name_attack_and_normal_tests() {
        for v in [json!([]), json!(["exploit", "normal"])] {
            let mut k = case();
            k["attack"] = v;
            assert_eq!(verdict(&k, &all_passed()), "PARTIALLY_VERIFIED", "{}", k["attack"]);
        }
    }

    #[test]
    fn behavior_results_need_a_meaningful_baseline() {
        let run = |base: &str, got: &str, name: &str| {
            behavior_status(&case(), &json!({"baseline": {name: base}, "shielded": {name: got}}), name).0
        };
        assert_eq!(run("allowed", "denied", "exploit"), "passed");
        assert_eq!(run("allowed", "allowed", "exploit"), "failed");
        assert_eq!(run("denied", "denied", "exploit"), "not observable");
        assert_eq!(run("error:93", "denied", "exploit"), "not observable");
        assert_eq!(run("allowed", "allowed", "normal"), "passed");
        assert_eq!(run("allowed", "denied", "normal"), "failed");
        assert_eq!(run("error:93", "allowed", "normal"), "not observable");
    }

    #[test]
    fn the_example_shown_to_authors_is_valid() {
        let raw: Value = serde_json::from_str(SPEC_EXAMPLE).unwrap();
        if let Err(p) = ir::Spec::parse(&raw) {
            panic!("{}", p.join("\n"));
        }
    }

    /// The real CVE-2026-53362 case with a passing VM run, an accepted review
    /// and a passing coverage result filled in, so that only what a test
    /// changes can keep the shield from VERIFIED. Needs third_party and clang.
    const ACCEPTED: [&str; 3] = ["only_two_senders", "memory_stable", "pointers_nonnull"];

    struct Bench {
        dir: PathBuf,
        spec: Value,
        case: Value,
        vm: Value,
    }

    impl Bench {
        fn new(name: &str) -> Option<Bench> {
            if !include_dir().join("vmlinux.h").exists() || !spec::kernel_tree().join("Makefile").exists() {
                assert!(std::env::var_os("SHIELDSMITH_NO_SKIP").is_none(), "third_party is missing (scripts/setup.sh)");
                eprintln!("skipped: needs third_party (scripts/setup.sh)");
                return None;
            }
            let dir = std::env::temp_dir().join(format!("shieldsmith-bench-{}-{name}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            let from = repo().join("pipeline/cases/cve-2026-53362");
            let spec = read_json(&from.join("ir.json"));
            let mut case = read_json(&from.join("case.json"));
            case["ir"] = json!(dir.join("ir.json"));
            // The result is replaced below; loading the kernel call graph once per test exhausts memory.
            case["coverage"]["automatic"] = json!(false);
            let base = json!({"udp6_send": "allowed", "udp6_splice_more": "allowed", "l2tp6_splice_more": "allowed", "tcp6_splice": "allowed"});
            let step = json!({"ok": true, "leftover": []});
            let vm = json!({"kernel": "7.2.0", "load": {"ok": true, "log": ""}, "baseline": base, "shielded": case["expect"],
                            "unload": step, "bad_load": step, "after": base});
            Some(Bench { dir, spec, case, vm })
        }

        /// Prepares and reports, with `edit` applied to the generated C.
        fn verdict(&mut self, edit: impl Fn(String) -> String) -> (&'static str, Value) {
            write(&self.dir.join("ir.json"), &self.spec.to_string());
            if self.case["review"].is_null() {
                let hash = ir::Spec::parse(&self.spec).map(|s| s.hash()).unwrap_or_default();
                self.case["review"] = json!({"spec_sha256": hash, "by": "test", "accepted_assumptions": ACCEPTED});
            }
            write(&self.dir.join("case.json"), &self.case.to_string());
            let src = self.dir.join("in.bpf.c");
            let c = ir::Spec::parse(&self.spec).or_else(|_| ir::Spec::parse(&read_json(&repo().join("pipeline/cases/cve-2026-53362/ir.json")))).unwrap().to_c();
            write(&src, &edit(c));
            let work = self.dir.join("work");
            prepare(&self.dir, &src, &work);
            if self.vm.is_object() && self.vm["environment"].is_null() {
                self.vm["environment"] = json!({"shield_object_sha256": file_hash(&work.join("shield.o")),
                    "hook_arguments": {"lsm/socket_sendmsg": ["struct socket*", "struct msghdr*", "int"]}});
            }
            write(&work.join("vm.json"), &self.vm.to_string());
            write(&work.join("coverage.json"), &json!({"status": "passed", "routes_accepted": 0}).to_string());
            let v = report(&self.dir, &work);
            (v, read_json(&work.join("report.json")))
        }
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn failed(r: &Value) -> Vec<&str> {
        r["checks"].as_array().unwrap().iter().filter(|c| c["status"] == "failed").filter_map(|c| c["check"].as_str()).collect()
    }

    fn same(s: String) -> String {
        s
    }

    #[test]
    fn end_to_end_verified_and_report_contents() {
        let Some(mut b) = Bench::new("good") else { return };
        let (v, r) = b.verdict(same);
        assert_eq!(v, "VERIFIED", "{:#}", r["reasons_not_verified"]);
        assert_eq!(r["reasons_not_verified"], json!([]));
        assert_eq!(r["claims"]["all_attack_paths_known"]["status"], "not established");
        assert_eq!(r["claims"]["bytecode_matches_specification"]["status"], "established");
        for k in ["cve", "affected", "attack_paths", "assumptions", "translation", "solver", "independent_spec", "runtime"] {
            assert!(!r[k].is_null(), "report has no {k}");
        }
        for p in ["/specification/sha256", "/formal_model/sha256", "/artifacts/shield_object_sha256", "/artifacts/shield_source_sha256"] {
            assert_eq!(r.pointer(p).and_then(|x| x.as_str()).map(str::len), Some(64), "{p}");
        }
    }

    #[test]
    fn end_to_end_wrong_bytecode_is_rejected() {
        let Some(mut b) = Bench::new("bytecode") else { return };
        // Every test still passes: only L2TP, seen by no other check here, is let through.
        let (v, r) = b.verdict(|c| c.replace("p_splice_pages)\n", "p_splice_pages && s_protocol != 115)\n"));
        assert_eq!(v, "REJECTED");
        assert!(failed(&r).contains(&spec::TRANSLATION), "{:?}", failed(&r));
    }

    #[test]
    fn end_to_end_unmodeled_bytecode_is_not_verified() {
        let Some(mut b) = Bench::new("unmodeled") else { return };
        let (v, r) = b.verdict(|c| c + "SEC(\"fentry/tcp_close\")\nint extra(void *c)\n{\n\treturn 0;\n}\n");
        assert_eq!(v, "PARTIALLY_VERIFIED", "{:?}", failed(&r));
        assert!(r["unsupported_constructs"].to_string().contains("fentry/tcp_close"));
    }

    #[test]
    fn end_to_end_consistent_misunderstanding_is_rejected() {
        let Some(mut b) = Bench::new("misunderstood") else { return };
        // UDP only, in the rule and the model alike; even the review is in place.
        b.spec["predicates"][2]["expr"] = json!(["eq", "protocol", {"u16": 17}]);
        b.spec["deny"]["when"] = b.spec["attack"].clone();
        let (v, r) = b.verdict(same);
        assert_eq!(v, "REJECTED");
        assert_eq!(failed(&r), ["independent spec (z3): attack_denied"]);
    }

    /// The same misunderstanding with nobody to contradict it: the reviewer
    /// missed it too, and the case has no second specification.
    #[test]
    fn end_to_end_verified_needs_a_second_specification() {
        let Some(mut b) = Bench::new("no-second") else { return };
        b.spec["predicates"][2]["expr"] = json!(["eq", "protocol", {"u16": 17}]);
        b.spec["deny"]["when"] = b.spec["attack"].clone();
        b.case.as_object_mut().unwrap().remove("spec");
        let (v, r) = b.verdict(same);
        assert_eq!(v, "PARTIALLY_VERIFIED");
        assert!(r["reasons_not_verified"].to_string().contains("independent spec (z3): attack_denied"));
    }

    #[test]
    fn end_to_end_vm_run_of_another_object_does_not_count() {
        for (name, env) in [("other", json!({"shield_object_sha256": "0"})), ("unrecorded", json!({}))] {
            let Some(mut b) = Bench::new(&format!("object-{name}")) else { return };
            b.vm["environment"] = env;
            let (v, r) = b.verdict(same);
            assert_eq!(v, "PARTIALLY_VERIFIED", "{name}");
            assert!(!r["checks"].as_array().unwrap().iter().any(|c| c["status"] == "passed"
                && ["behavior", "runtime: ", "load "].iter().any(|p| c["check"].as_str().unwrap().starts_with(p))), "{name}");
        }
    }

    #[test]
    fn end_to_end_shield_that_does_nothing_is_unverified() {
        let Some(mut b) = Bench::new("noop") else { return };
        b.case.as_object_mut().unwrap().retain(|k, _| k != "ir" && k != "spec");
        for t in ["udp6_splice_more", "l2tp6_splice_more"] {
            b.vm["baseline"][t] = json!("denied");
        }
        b.vm["after"] = b.vm["baseline"].clone();
        let (v, r) = b.verdict(|c| c.replace("ret = -13;", "ret = 0;").replace("return -13;", "return 0;"));
        assert_eq!(v, "UNVERIFIED", "{:#}", r["checks"]);
    }

    #[test]
    fn end_to_end_blocking_beyond_the_declared_uses_is_in_the_summary() {
        let Some(mut b) = Bench::new("overblock") else { return };
        b.verdict(same);
        let s = fs::read_to_string(b.dir.join("work/summary.txt")).unwrap();
        assert!(s.contains("denies some calls that are neither"), "{s}");
    }

    /// A one-rule specification at another hook, reading one u32 field.
    fn at_hook(b: &mut Bench, hook: &str, args: Value, from: Value) {
        b.spec["hook"] = json!(hook);
        b.spec["args"] = args;
        b.spec["state"] = json!([{"name": "x", "type": "u32", "from": from}]);
        b.spec["predicates"] = json!([{"id": "p", "description": "d", "expr": ["eq", "x", {"u32": 7}], "evidence": ["af_inet6"]}]);
        b.spec["attack"] = json!(["pred", "p"]);
        b.spec["deny"]["when"] = json!(["pred", "p"]);
        b.spec["permit"] = json!([{"id": "rest", "description": "d", "when": ["not", ["pred", "p"]]}]);
        b.spec["invariants"][0]["predicates"] = json!(["p"]);
    }

    #[test]
    fn hooks_that_do_not_allow_with_zero_are_refused() {
        let Some(mut b) = Bench::new("default") else { return };
        let s = |n: &str| json!({"name": n, "kind": "scalar"});
        at_hook(&mut b, "task_prctl", json!([s("option"), s("arg2"), s("arg3"), s("arg4"), s("arg5")]), json!(["option"]));
        let p = spec::check(&b.spec, &b.case["cve"]).1["problems"].to_string();
        assert!(p.contains("-ENOSYS"), "{p}");
    }

    #[test]
    fn an_argument_the_kernel_passes_as_null_cannot_be_declared_never_null() {
        let Some(mut b) = Bench::new("null") else { return };
        let mut check = |rule: &str| {
            let args = json!([{"name": "p", "kind": "pointer"}, {"name": "info", "kind": "pointer"}, {"name": "sig", "kind": "scalar"},
                              {"name": "cred", "kind": "pointer", "null": rule}]);
            at_hook(&mut b, "task_kill", args, json!(["cred", ["cred", "uid.val"]]));
            spec::check(&b.spec, &b.case["cve"]).1["problems"].clone()
        };
        let p = check("never").to_string();
        assert!(p.contains("cred") && p.contains("kernel/signal.c:832"), "{p}");
        assert_eq!(check("allow"), json!([]));
    }

    #[test]
    fn null_callers_are_found_when_the_kernel_function_has_another_name() {
        let Some(mut b) = Bench::new("wrapper") else { return };
        let args = json!([{"name": "ts", "kind": "pointer"}, {"name": "tz", "kind": "pointer", "null": "never"}]);
        at_hook(&mut b, "settime", args, json!(["tz", ["timezone", "tz_minuteswest"]]));
        let p = spec::check(&b.spec, &b.case["cve"]).1["problems"].to_string();
        assert!(p.contains("kernel/time/time.c:91"), "{p}");
    }

    #[test]
    fn end_to_end_hook_arguments_must_match_on_the_tested_kernel() {
        for (name, got, want) in [
            ("one missing", json!(["struct msghdr*", "int"]), "REJECTED"),
            ("other type", json!(["struct socket*", "struct iov_iter*", "int"]), "REJECTED"),
            ("not recorded", Value::Null, "PARTIALLY_VERIFIED"),
        ] {
            let Some(mut b) = Bench::new(&format!("args-{}", name.replace(' ', "-"))) else { return };
            assert_eq!(b.verdict(same).0, "VERIFIED");
            b.vm["environment"]["hook_arguments"]["lsm/socket_sendmsg"] = got;
            write(&b.dir.join("work/vm.json"), &b.vm.to_string());
            assert_eq!(report(&b.dir, &b.dir.join("work")), want, "{name}");
        }
    }

    #[test]
    fn end_to_end_testing_another_kernel_than_analysed_must_be_accepted() {
        let Some(mut b) = Bench::new("kernel") else { return };
        // Vendor and stable releases carry patches the analysed tree lacks.
        for kernel in ["7.2.0-31-generic", "7.2.5", "6.8.0-31-generic"] {
            b.vm["kernel"] = json!(kernel);
            b.vm["environment"] = Value::Null;
            let (v, r) = b.verdict(same);
            assert_eq!(v, "PARTIALLY_VERIFIED", "{kernel}");
            assert!(r["reasons_not_verified"].to_string().contains(&format!("analysed_7.2_tested_{kernel}")), "{:#}", r["reasons_not_verified"]);
        }
        b.case["review"]["accepted_assumptions"].as_array_mut().unwrap().push(json!("analysed_7.2_tested_6.8.0-31-generic"));
        // Some clang versions never build the same bytes twice.
        b.vm["environment"] = Value::Null;
        let (v, r) = b.verdict(same);
        assert_eq!(v, "VERIFIED", "{:#}", r["reasons_not_verified"]);
    }

    #[test]
    fn end_to_end_specification_problems_block_verified() {
        type Edit = fn(&mut Bench);
        let edits: [(&str, Edit, &str); 10] = [
            ("another CVE", |b| b.spec["cve"] = json!("CVE-1999-0001"), "REJECTED"),
            ("malformed", |b| { b.spec.as_object_mut().unwrap().remove("invariants"); }, "REJECTED"),
            ("wrong hook", |b| b.spec["hook"] = json!("socket_sendmessage"), "REJECTED"),
            ("wrong arguments", |b| { b.spec["args"].as_array_mut().unwrap().pop(); }, "REJECTED"),
            ("false citation", |b| b.spec["evidence"][0]["lines"] = json!([1, 2]), "REJECTED"),
            ("unknown path", |b| b.spec["attack_paths"][1]["mitigation"] = json!("unknown"), "PARTIALLY_VERIFIED"),
            ("untested path", |b| b.case["attack_paths"]["l2tp6_splice"] = json!([]), "PARTIALLY_VERIFIED"),
            ("stale review", |b| b.case["review"] = json!({"spec_sha256": "0", "by": "test", "accepted_assumptions": ACCEPTED}), "PARTIALLY_VERIFIED"),
            ("open critical assumption", |b| {
                let hash = ir::Spec::parse(&b.spec).unwrap().hash();
                b.case["review"] = json!({"spec_sha256": hash, "by": "test", "accepted_assumptions": []});
            }, "PARTIALLY_VERIFIED"),
            ("no typed specification", |b| { b.case.as_object_mut().unwrap().remove("ir"); }, "PARTIALLY_VERIFIED"),
        ];
        std::thread::scope(|s| for (name, edit, want) in edits {
            s.spawn(move || {
                let Some(mut b) = Bench::new(&format!("spec-{}", name.replace(' ', "-"))) else { return };
                edit(&mut b);
                let (v, r) = b.verdict(same);
                assert_eq!(v, want, "{name}: {:#}", r["reasons_not_verified"]);
            });
        });
    }

    #[test]
    fn end_to_end_runtime_regressions_block_verified() {
        type Edit = fn(&mut Value);
        let edits: [(&str, Edit, &str); 7] = [
            ("exploit gets through", |v| v["shielded"]["udp6_splice_more"] = json!("allowed"), "REJECTED"),
            ("normal use broken", |v| v["shielded"]["tcp6_splice"] = json!("denied"), "REJECTED"),
            ("load refused", |v| v["load"] = json!({"ok": false, "log": "verifier"}), "REJECTED"),
            ("program left behind", |v| v["unload"]["leftover"] = json!(["shieldsmith_shie"]), "REJECTED"),
            ("system changed after unload", |v| v["after"]["udp6_send"] = json!("error:1"), "REJECTED"),
            ("fix already in the kernel", |v| { v["baseline"]["udp6_splice_more"] = json!("denied"); v["after"] = v["baseline"].clone(); }, "PARTIALLY_VERIFIED"),
            ("no VM run", |v| *v = Value::Null, "PARTIALLY_VERIFIED"),
        ];
        let Some(mut b) = Bench::new("vm") else { return };
        assert_eq!(b.verdict(same).0, "VERIFIED");
        let work = b.dir.join("work");
        for (name, edit, want) in edits {
            let mut vm = b.vm.clone();
            edit(&mut vm);
            write(&work.join("vm.json"), &vm.to_string());
            assert_eq!(report(&b.dir, &work), want, "{name}");
        }
    }
}

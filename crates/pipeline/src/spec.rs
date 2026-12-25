//! Checks on the specification itself, and what they add to the report.

use crate::{Check, behavior_status, ck, lsm_hooks, repo};
use ir::{OnNull, Spec, evidence};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const STRUCTURE: &str = "specification: structure";
pub const EVIDENCE: &str = "specification: cited source found";
pub const CONSISTENCY: &str = "specification: rules consistent (z3)";
pub const PATHS: &str = "specification: attack paths";
pub const ASSUMPTIONS: &str = "specification: critical assumptions accepted";
pub const REVIEW: &str = "specification: human review";
pub const MODEL: &str = "formal model agrees with specification (sampled)";
pub const TRANSLATION: &str = "translation: bytecode matches specification";

const SAMPLES: usize = 256;

pub fn kernel_tree() -> PathBuf {
    repo().join("third_party/linux-v7.2")
}

fn c_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => c_files(&e.path(), out),
            Ok(t) if t.is_file() && e.path().extension().is_some_and(|x| x == "c") => out.push(e.path()),
            _ => {}
        }
    }
}

/// Functions in security.c that run a hook. Most are named security_<hook>,
/// but settime, for one, is run by security_settime64.
fn wrappers(tree: &Path, hook: &str) -> Vec<String> {
    let text = std::fs::read_to_string(tree.join("security/security.c")).unwrap_or_default();
    let calls = [format!("call_int_hook({hook},"), format!("hook.{hook}(")];
    let mut out = vec![format!("security_{hook}")];
    let mut function = "";
    for line in text.lines() {
        if line.starts_with(|c: char| c.is_ascii_alphabetic()) {
            if let Some((head, _)) = line.split_once('(') {
                function = head.rsplit([' ', '*']).next().unwrap_or("");
            }
        }
        if calls.iter().any(|c| line.contains(c)) && function.starts_with("security_") && !out.iter().any(|o| o == function) {
            out.push(function.into());
        }
    }
    out
}

/// Every call of a hook in the kernel source, as ("file:line", arguments).
/// Kept for the life of the process: reading the whole tree takes seconds.
fn hook_calls(hook: &str) -> Vec<(String, Vec<String>)> {
    type Calls = Vec<(String, Vec<String>)>;
    static SEEN: Mutex<BTreeMap<String, Calls>> = Mutex::new(BTreeMap::new());
    let mut seen = SEEN.lock().unwrap();
    if let Some(calls) = seen.get(hook) {
        return calls.clone();
    }
    let tree = kernel_tree();
    let mut files = vec![];
    c_files(&tree, &mut files);
    let names: Vec<String> = wrappers(&tree, hook).iter().map(|w| format!("{w}(")).chain([format!("call_int_hook({hook},")]).collect();
    let scan = |files: &[PathBuf]| {
        let mut out: Calls = vec![];
        for f in files {
            let text = std::fs::read(f).unwrap_or_default();
            let text = String::from_utf8_lossy(&text);
            for name in &names {
                for (at, _) in text.match_indices(name.as_str()) {
                    let line = text[..at].matches('\n').count() + 1;
                    out.push((format!("{}:{line}", f.strip_prefix(&tree).unwrap().display()), call_arguments(&text[at + name.len()..])));
                }
            }
        }
        out
    };
    let share = files.len().div_ceil(std::thread::available_parallelism().map_or(1, |n| n.get())).max(1);
    let mut out: Calls = std::thread::scope(|s| {
        let parts: Vec<_> = files.chunks(share).map(|c| s.spawn(|| scan(c))).collect();
        parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
    });
    out.sort();
    seen.insert(hook.into(), out.clone());
    out
}

/// Splits the arguments of a call whose opening parenthesis was just read.
fn call_arguments(text: &str) -> Vec<String> {
    let (mut depth, mut out) = (0, vec![String::new()]);
    for c in text.chars() {
        match c {
            ')' if depth == 0 => break,
            ',' if depth == 0 => {
                out.push(String::new());
                continue;
            }
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        out.last_mut().unwrap().push(c);
    }
    out.iter().map(|a| a.trim().to_string()).collect()
}

/// The hook must exist, be able to deny, allow with 0, and have these parameters.
fn hook_problems(spec: &Spec) -> Vec<String> {
    let hooks = lsm_hooks();
    if hooks.is_empty() {
        return vec!["cannot check the hook: no kernel tree".into()];
    }
    let Some(h) = hooks.iter().find(|h| h.name == spec.hook) else {
        return vec![format!("no LSM hook named {:?}", spec.hook)];
    };
    let mut out = vec![];
    if h.ret != "int" {
        out.push(format!("hook {} returns {}, so it cannot deny", h.name, h.ret));
    }
    if h.default != "0" {
        out.push(format!("hook {} returns {} when it has no opinion, not 0; a shield that returns 0 there would change normal behavior, so it is not supported", h.name, h.default));
    }
    let kinds: Vec<bool> = h.params.iter().map(|p| p.0.ends_with('*')).collect();
    if kinds != spec.args.iter().map(|a| a.pointer).collect::<Vec<_>>() {
        out.push(format!("args do not match {}({})", h.name, crate::signature(&h.params)));
        return out;
    }
    for (i, a) in spec.args.iter().enumerate().filter(|(_, a)| a.on_null == Some(OnNull::Never)) {
        // Finding none proves nothing: NULL can also arrive in a variable.
        let at: Vec<String> = hook_calls(&spec.hook).into_iter().filter(|(_, args)| args.get(i).is_some_and(|x| x == "NULL")).map(|c| c.0).collect();
        if !at.is_empty() {
            out.push(format!("args: the kernel passes NULL for {:?} at {}, so \"null\" must be \"allow\" or \"deny\"", a.name, at.join(", ")));
        }
    }
    out
}

/// Everything that can be said about a specification for `cve` without a shield.
pub fn check(raw: &Value, cve: &Value) -> (Option<Spec>, Value) {
    let spec = match Spec::parse(raw) {
        Ok(s) => s,
        Err(p) => return (None, json!({"problems": p})),
    };
    let mut problems = hook_problems(&spec);
    if *cve != spec.cve.as_str() {
        problems.push(format!("\"cve\" must be {cve}"));
    }
    let consistency: Vec<Value> = spec.consistency_scripts().into_iter().map(|(name, script, want)| {
        let got = checker::z3(&script).unwrap_or_default();
        let status = if got == want { "passed" } else if got == "sat" || got == "unsat" { "failed" } else { "unchecked" };
        json!({"rule": name, "status": status})
    }).collect();
    let extra = match checker::z3(&spec.undeclared_denial_script()).unwrap_or_default().as_str() {
        "sat" => "yes",
        "unsat" => "no",
        _ => "unknown",
    };
    let (script, denied) = spec.agreement_script(SAMPLES);
    let answers = checker::z3(&script).unwrap_or_default();
    let agree = if answers.lines().any(|l| l == "sat") {
        "failed"
    } else if answers.lines().count() == SAMPLES && answers.lines().all(|l| l == "unsat") && denied > 0 && denied < SAMPLES {
        "passed"
    } else {
        "unchecked"
    };
    let out = json!({
        "problems": problems,
        "sha256": spec.hash(),
        "hook_arguments": lsm_hooks().iter().find(|h| h.name == spec.hook).map(|h| h.params.iter().map(|p| checker::btf::plain_type(&p.0)).collect::<Vec<_>>()),
        "schema_version": ir::SCHEMA_VERSION,
        "model_sha256": spec.model_hash(),
        "evidence": evidence::check(&spec, &kernel_tree()),
        "consistency": consistency,
        "denies_more_than_attacks_and_permitted_uses": extra,
        "model_agreement": {"status": agree, "samples": SAMPLES, "denied": denied},
        "spec": spec.to_json(),
    });
    (Some(spec), out)
}

/// Worst status of a list, where anything but all-passed is not a pass.
fn worst<'a>(v: impl Iterator<Item = &'a str> + Clone) -> &'static str {
    if v.clone().any(|s| s == "failed" || s == "mismatch") {
        "failed"
    } else if v.clone().next().is_some() && v.clone().all(|s| s == "passed" || s == "located") {
        "passed"
    } else {
        "unchecked"
    }
}

fn list(v: &Value) -> impl Iterator<Item = &Value> + Clone {
    v.as_array().into_iter().flatten()
}

/// How far each declared attack path was followed. Derived here from evidence
/// and test results; a specification cannot claim its own paths are tested.
pub fn path_status(case: &Value, sc: &Value, vm: &Value) -> Vec<Value> {
    list(&sc["spec"]["attack_paths"]).map(|p| {
        let id = p["id"].as_str().unwrap_or("");
        let cited: Vec<&Value> = list(&p["evidence"]).collect();
        let supported = !cited.is_empty() && cited.iter().all(|c| list(&sc["evidence"]).any(|e| e["id"] == **c && e["status"] == "located"));
        let tests: Vec<&str> = list(&case["attack_paths"][id]).filter_map(Value::as_str).collect();
        let tested = !tests.is_empty() && tests.iter().all(|t| list(&case["attack"]).any(|a| a == t) && behavior_status(case, vm, t).0 == "passed");
        json!({"id": id, "description": p["description"], "entry_points": p["entry_points"], "identified": true,
               "evidence_located": supported, "mitigation": p["mitigation"], "tests": tests, "tested_successfully": tested})
    }).collect()
}

/// Citations, hook list and call graph describe one kernel, and the tests may
/// run on another: a later stable release or a vendor's build counts, since
/// both carry patches. The id names both, so accepting one pair accepts no other.
fn kernel_assumption(sc: &Value, tested: Option<&str>) -> Option<Value> {
    let (analysed, tested) = (sc["spec"]["source_tree"].as_str()?, tested?);
    (tested != analysed && tested.strip_suffix(".0") != Some(analysed)).then(|| json!([{"id": format!("analysed_{analysed}_tested_{tested}"), "critical": true,
        "statement": format!("the attack paths, hook placement and cited code of Linux {analysed} also hold on the tested kernel {tested}")}]))
}

/// Critical assumptions from the specification, the checker's model and the
/// choice of test kernel, each marked with whether the reviewer accepted it.
pub fn assumptions(case: &Value, sc: &Value, reports: &[&Value], tested: Option<&str>) -> Vec<Value> {
    let ok = reviewed(case, sc["sha256"].as_str());
    let mut out: Vec<Value> = vec![];
    let kernel = kernel_assumption(sc, tested).unwrap_or_default();
    let sources = [("specification", &sc["spec"]["assumptions"]), ("test kernel", &kernel)].into_iter().chain(reports.iter().map(|r| ("checker model", &r["assumptions"])));
    for (from, l) in sources {
        for a in list(l) {
            if out.iter().any(|o| o["id"] == a["id"] && o["source"] == from) {
                continue;
            }
            let accepted = ok && list(&case["review"]["accepted_assumptions"]).any(|x| *x == a["id"]);
            out.push(json!({"id": a["id"], "statement": a["statement"], "critical": a["critical"], "source": from, "accepted": accepted}));
        }
    }
    out
}

/// A review counts only for the exact specification the reviewer saw.
pub fn reviewed(case: &Value, hash: Option<&str>) -> bool {
    let r = &case["review"];
    hash.is_some() && r["spec_sha256"].as_str() == hash && r["by"].as_str().is_some_and(|b| !b.trim().is_empty())
}

/// Bypass routes the reviewer of this exact specification judged unable to
/// carry the attack, as (whole route, reason).
pub fn accepted_routes(case: &Value, hash: Option<&str>) -> Vec<(String, String)> {
    if !reviewed(case, hash) {
        return vec![];
    }
    list(&case["review"]["accepted_routes"]).filter_map(|a| Some((a["route"].as_str()?.to_string(), a["reason"].as_str()?.to_string())))
        .filter(|(route, _)| !route.is_empty()).collect()
}

pub fn checks(case: &Value, sc: &Value, paths: &[Value], assumed: &[Value], translation: &Value) -> Vec<Check> {
    if sc.is_null() {
        return vec![ck(STRUCTURE, "unchecked", "this case has no typed specification (ir), so the bytecode cannot be compared with one")];
    }
    let text = |v: Vec<String>| v.join("\n");
    let problems: Vec<String> = list(&sc["problems"]).filter_map(|p| p.as_str().map(String::from)).collect();
    if !problems.is_empty() {
        let unknown = problems.iter().all(|p| p.starts_with("cannot check"));
        return vec![ck(STRUCTURE, if unknown { "unchecked" } else { "failed" }, text(problems))];
    }
    let mut out = vec![ck(STRUCTURE, "passed", format!("sha256 {}", sc["sha256"].as_str().unwrap_or("?")))];
    let st = |v: &Value| v["status"].as_str().unwrap_or("").to_string();

    let ev: Vec<String> = list(&sc["evidence"]).map(st).collect();
    let bad = list(&sc["evidence"]).filter(|e| e["status"] != "located").map(|e| format!("{}: {}", e["id"], e["detail"])).collect::<Vec<_>>();
    out.push(ck(EVIDENCE, worst(ev.iter().map(String::as_str)), if bad.is_empty() {
        "every quote is where the specification says; whether it supports the predicate is for a reviewer".into()
    } else { text(bad) }));

    let co: Vec<String> = list(&sc["consistency"]).map(st).collect();
    let bad = list(&sc["consistency"]).filter(|e| e["status"] != "passed").map(|e| format!("does not hold: {}", e["rule"])).collect::<Vec<_>>();
    out.push(ck(CONSISTENCY, worst(co.iter().map(String::as_str)), text(bad)));

    let open: Vec<String> = paths.iter().filter_map(|p| {
        let why = if p["mitigation"] != "deny_rule" {
            format!("mitigation is {}", p["mitigation"])
        } else if p["evidence_located"] != true {
            "no located evidence".into()
        } else if p["tested_successfully"] != true {
            "no attack test for this path passed".into()
        } else {
            return None;
        };
        Some(format!("{}: {why}", p["id"]))
    }).collect();
    let done = !paths.is_empty() && open.is_empty();
    out.push(ck(PATHS, if done { "passed" } else { "unchecked" },
                if done { format!("all {} declared paths are mitigated and tested; undeclared paths may exist", paths.len()) } else { text(open) }));

    let open: Vec<String> = assumed.iter().filter(|a| a["critical"] != false && a["accepted"] != true).map(|a| format!("{}: {}", a["id"], a["statement"])).collect();
    out.push(ck(ASSUMPTIONS, if open.is_empty() { "passed" } else { "unchecked" }, text(open)));

    let hash = sc["sha256"].as_str();
    out.push(if reviewed(case, hash) {
        ck(REVIEW, "passed", format!("by {}", case["review"]["by"]))
    } else if case["review"]["spec_sha256"].is_string() {
        ck(REVIEW, "unchecked", "the specification changed after it was reviewed")
    } else {
        ck(REVIEW, "unchecked", "no person has reviewed this specification")
    });

    let a = &sc["model_agreement"];
    let status = match a["status"].as_str() { Some("passed") => "passed", Some("failed") => "failed", _ => "unchecked" };
    out.push(ck(MODEL, status, format!("{} sampled inputs, {} of them denied", a["samples"], a["denied"])));

    let detail = |keep: &str| list(&translation["obligations"]).filter(|o| o["status"] == keep).map(|o| {
        let cex = o["cex"]["model"].as_str().map(|m| format!("; counterexample: {}", crate::model_text(m))).unwrap_or_default();
        format!("does not hold: {}{cex}", o["meaning"].as_str().unwrap_or("?"))
    }).collect::<Vec<_>>();
    match translation["status"].as_str() {
        Some("equivalent") => out.push(ck(TRANSLATION, "passed", "on every input, if kernel reads behave as modeled")),
        Some("mismatch") => out.push(ck(TRANSLATION, "failed", text(detail("refuted")))),
        Some("unsupported") => out.push(ck(TRANSLATION, "unchecked", format!("the validator does not model: {}",
            list(&translation["unsupported"]).filter_map(Value::as_str).collect::<Vec<_>>().join("; ")))),
        Some("unknown") => out.push(ck(TRANSLATION, "unchecked", "z3 gave no answer")),
        _ => out.push(ck(TRANSLATION, "unchecked", "did not run")),
    }
    out
}

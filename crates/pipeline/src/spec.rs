//! Checks on the specification itself, and what they add to the report.

use crate::{Check, behavior_status, ck, lsm_hooks, repo};
use ir::{Spec, evidence};
use serde_json::{Value, json};
use std::path::PathBuf;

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

/// The hook must exist, be able to deny, and have these parameters.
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
    let kinds: Vec<bool> = h.params.iter().map(|p| p.0.ends_with('*')).collect();
    if kinds != spec.args.iter().map(|a| a.pointer).collect::<Vec<_>>() {
        out.push(format!("args do not match {}({})", h.name, crate::signature(&h.params)));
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

/// Critical assumptions from the specification and from the checker's model,
/// each marked with whether the reviewer accepted it.
pub fn assumptions(case: &Value, sc: &Value, reports: &[&Value]) -> Vec<Value> {
    let ok = reviewed(case, sc["sha256"].as_str());
    let mut out: Vec<Value> = vec![];
    let sources = std::iter::once(("specification", &sc["spec"]["assumptions"])).chain(reports.iter().map(|r| ("checker model", &r["assumptions"])));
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

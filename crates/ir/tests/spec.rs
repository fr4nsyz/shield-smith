//! Validation, serialization and evidence checks on the real CVE-2026-53362
//! specification and on broken edits of it.

use ir::{Mitigation, Spec, evidence};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn base() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../pipeline/cases/cve-2026-53362/ir.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn problems(edit: impl FnOnce(&mut Value)) -> String {
    let mut v = base();
    edit(&mut v);
    Spec::parse(&v).expect_err("must be rejected").join("\n")
}

#[track_caller]
fn rejects(edit: impl FnOnce(&mut Value), why: &str) {
    let p = problems(edit);
    assert!(p.contains(why), "expected {why:?} in:\n{p}");
}

#[test]
fn valid_spec_parses() {
    let s = Spec::parse(&base()).unwrap();
    assert_eq!((s.predicates.len(), s.attack_paths.len()), (4, 2));
}

#[test]
fn malformed_specs_are_rejected() {
    assert!(Spec::parse(&json!(null)).is_err());
    assert!(Spec::parse(&json!([])).is_err());
    rejects(|v| v["schema_version"] = json!(2), "only version 1");
    rejects(|v| v["predicates"] = json!("x"), "must be an array");
    rejects(|v| v["extra"] = json!(1), "unsupported key \"extra\"");
    rejects(|v| v["state"][0]["name"] = json!("x) (assert false"), "is not a name");
    rejects(|v| v["state"][0]["from"][1][1] = json!("sk; evil()"), "is not a C name");
    rejects(|v| v["predicates"][1]["id"] = json!("ipv6"), "duplicate name");
}

#[test]
fn every_top_level_key_is_required() {
    for k in base().as_object().unwrap().keys() {
        let mut v = base();
        v.as_object_mut().unwrap().remove(k);
        assert!(Spec::parse(&v).is_err(), "accepted without {k}");
    }
}

#[test]
fn nothing_permissive_is_assumed() {
    rejects(|v| { v["deny"].as_object_mut().unwrap().remove("on_read_failure"); }, "on_read_failure");
    rejects(|v| v["default"] = json!("deny"), "default");
    rejects(|v| v["affected"]["versions"] = Value::Null, "affected.versions");
    rejects(|v| v["affected"]["versions"] = json!({"unknown": ""}), "affected.versions.unknown");
}

#[test]
fn missing_predicates_are_rejected() {
    rejects(|v| { v["predicates"].as_array_mut().unwrap().remove(3); }, "undeclared predicate \"splice_pages\"");
    rejects(|v| v["invariants"] = json!([]), "invariants: needs at least 1");
    rejects(|v| v["invariants"][0]["predicates"] = json!(["vulnerable_protocol"]), "nothing enforces it");
    // A condition the author declared but forgot to use.
    rejects(|v| v["attack"] = json!(["and", ["pred", "ipv6"], ["pred", "splice_pages"]]), "no rule uses it");
}

#[test]
fn unsupported_operations_are_rejected() {
    rejects(|v| v["predicates"][0]["expr"] = json!(["matches", "family", {"u16": 10}]), "unsupported operator");
    rejects(|v| v["predicates"][0]["expr"] = json!(["and"]), "at least one operand");
    rejects(|v| v["deny"]["errno"] = json!("ENOKEY"), "unsupported errno");
    rejects(|v| v["state"][0]["from"] = json!({"map": "owners"}), "from must be");
    rejects(|v| v["state"][0]["type"] = json!("bitfield"), "unsupported type");
    rejects(|v| v["deny"]["when"] = json!(["eq", "family", {"u16": 10}]), "comparison outside a predicate");
}

#[test]
fn wrong_types_are_rejected() {
    rejects(|v| v["predicates"][0]["expr"] = json!(["eq", "family", {"u32": 10}]), "type mismatch");
    rejects(|v| v["predicates"][0]["expr"] = json!(["eq", "family", {"u16": 70000}]), "does not fit");
    rejects(|v| v["predicates"][0]["expr"] = json!(["eq", "nope", {"u16": 10}]), "undeclared state");
    rejects(|v| v["predicates"][0]["expr"] = json!(["or", ["eq", "family", {"u16": 10}], ["eq", "family", "flags"]]), "type mismatch");
    rejects(|v| v["state"][0]["from"] = json!(["size", ["socket", "sk"]]), "is a scalar");
    rejects(|v| {
        v["state"][0] = json!({"name": "family", "type": "ptr", "from": ["sock"]});
        v["predicates"][0]["expr"] = json!(["lt", "family", {"ptr": 0}]);
    }, "not defined for ptr");
}

/// A failed read through a NULL argument would otherwise decide the call silently.
#[test]
fn the_meaning_of_a_null_argument_must_be_stated() {
    rejects(|v| { v["args"][0].as_object_mut().unwrap().remove("null"); }, "\"sock\" is read through");
    rejects(|v| v["args"][0]["null"] = json!("maybe"), "null must be");
    rejects(|v| v["args"][2]["null"] = json!("allow"), "\"size\" is not read through");
    for rule in ["never", "allow", "deny"] {
        let mut v = base();
        v["args"][0]["null"] = json!(rule);
        assert_eq!(Spec::parse(&v).unwrap().to_json()["args"][0]["null"], rule);
    }
}

#[test]
fn evidence_is_required_for_every_predicate() {
    rejects(|v| v["predicates"][0]["evidence"] = json!([]), "evidence: needs at least 1");
    rejects(|v| v["predicates"][0]["evidence"] = json!(["gone"]), "undeclared evidence");
    rejects(|v| v["evidence"][0]["quote"] = json!(""), "quote");
}

#[test]
fn evidence_must_be_specific() {
    rejects(|v| v["evidence"][0]["quote"] = json!("*"), "too short");
    rejects(|v| v["evidence"][0]["quote"] = json!("{\n\t}\n\t\t}"), "too short");
    rejects(|v| v["evidence"][0]["lines"] = json!([1, 100]), "at most 20 lines");
}

#[test]
fn the_cve_id_cannot_carry_code() {
    for id in ["x**//\nint injected;\n/*", "CVE-2026-53362\n", "CVE-26-1", "cve-2026-53362", "CVE-2026-53362-1"] {
        rejects(|v| v["cve"] = json!(id), "is not a CVE id");
    }
}

#[test]
fn unknown_paths_stay_visible() {
    let mut v = base();
    v["attack_paths"].as_array_mut().unwrap().push(json!({"id": "other", "description": "senders not traced on this kernel",
        "entry_points": ["unknown"], "mitigation": "unknown", "evidence": []}));
    let s = Spec::parse(&v).unwrap();
    assert_eq!(s.attack_paths[2].mitigation, Mitigation::Unknown);
    rejects(|v| for p in v["attack_paths"].as_array_mut().unwrap() { p["mitigation"] = json!("none") }, "no path is mitigated");
}

#[test]
fn serialization_is_deterministic() {
    let s = Spec::parse(&base()).unwrap();
    let again = Spec::parse(&serde_json::from_str(&s.canonical()).unwrap()).unwrap();
    assert_eq!(s, again);
    assert_eq!(s.canonical(), again.canonical());
    // The same constant written differently is the same specification.
    let mut v = base();
    v["predicates"][3]["expr"] = json!(["any_bits", "flags", {"u32": 0x8000000}]);
    assert_eq!(Spec::parse(&v).unwrap().hash(), s.hash());
    v["deny"]["errno"] = json!("EPERM");
    assert_ne!(Spec::parse(&v).unwrap().hash(), s.hash());
}

#[test]
fn compilation_is_deterministic() {
    let (a, b) = (Spec::parse(&base()).unwrap(), Spec::parse(&base()).unwrap());
    assert_eq!(a.to_c(), b.to_c());
    assert_eq!(a.to_model().to_string(), b.to_model().to_string());
    assert!(a.to_c().contains(&a.hash()));
}

fn tree(name: &str, version: u32) -> PathBuf {
    let d = std::env::temp_dir().join(format!("shieldsmith-tree-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("Makefile"), format!("VERSION = {version}\nPATCHLEVEL = 2\n")).unwrap();
    std::fs::write(d.join("a.c"), "int f(int x)\n{\n\treturn x\t+ 1;\n}\n\nint g(void)\n{\n\treturn f(2) + 1;\n}\n").unwrap();
    d
}

fn check_one(name: &str, version: u32, ev: Value) -> String {
    let mut v = base();
    v["evidence"][0] = ev;
    v["evidence"][0]["id"] = json!("splice_branch");
    v["evidence"][0]["supports"] = json!("x");
    let d = tree(name, version);
    let r = evidence::check(&Spec::parse(&v).unwrap(), &d);
    std::fs::remove_dir_all(d).unwrap();
    r[0]["status"].as_str().unwrap().to_string()
}

#[test]
fn evidence_must_be_where_it_says() {
    let ev = |f: &str, func: Value, l: [u64; 2], q: &str| json!({"file": f, "function": func, "lines": l, "quote": q});
    assert_eq!(check_one("ok", 7, ev("a.c", json!("f"), [3, 3], "return x + 1;")), "located");
    assert_eq!(check_one("quote", 7, ev("a.c", json!("f"), [3, 3], "return x + 2;")), "mismatch");
    assert_eq!(check_one("line", 7, ev("a.c", json!("f"), [2, 2], "return x + 1;")), "mismatch");
    assert_eq!(check_one("func", 7, ev("a.c", json!("f"), [8, 8], "return f(2) + 1;")), "mismatch");
    assert_eq!(check_one("span", 7, ev("a.c", json!("f"), [3, 8], "return f(2) + 1;")), "mismatch");
    assert_eq!(check_one("file", 7, ev("b.c", json!("f"), [3, 3], "return x + 1;")), "mismatch");
    assert_eq!(check_one("escape", 7, ev("../a.c", json!("f"), [3, 3], "return x + 1;")), "mismatch");
    assert_eq!(check_one("version", 6, ev("a.c", json!("f"), [3, 3], "return x + 1;")), "not_checked");
}

#[test]
fn cve_2026_53362_evidence_is_genuine() {
    let t = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party/linux-v7.2");
    if evidence::tree_version(&t).is_none() {
        assert!(std::env::var_os("SHIELDSMITH_NO_SKIP").is_none(), "no kernel tree (scripts/setup.sh)");
        eprintln!("skipped: no kernel tree at {}", t.display());
        return;
    }
    for r in evidence::check(&Spec::parse(&base()).unwrap(), &t) {
        assert_eq!(r["status"], "located", "{r}");
    }
}

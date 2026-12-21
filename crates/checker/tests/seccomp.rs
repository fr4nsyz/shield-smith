//! The seccomp (classic BPF) verifier: a real filter proves, a filter that
//! leaves clone3 open is refuted.

use std::path::Path;

fn repo() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn status(rep: &serde_json::Value, obl: &str) -> String {
    rep["results"].as_array().unwrap().iter()
        .find(|r| r["obligation"] == obl)
        .map(|r| r["status"].as_str().unwrap().to_string())
        .unwrap_or_else(|| "MISSING".into())
}

#[test]
fn clone_newuser_filter() {
    let spec: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo().join("pipeline/cases/cve-2021-3493/seccomp.json")).unwrap()).unwrap();
    let filter = checker::seccomp::parse_filter(&spec["filter"]).unwrap();
    let rep = checker::seccomp::verify(&filter, &spec).unwrap();
    assert_eq!(status(&rep, "attack_denied"), "proved", "{rep:#}");
    assert_eq!(status(&rep, "benign_allowed"), "proved", "{rep:#}");
    for o in ["attack_sat", "benign_sat", "attack_benign_disjoint"] {
        assert_eq!(status(&rep, o), "ok", "{o}");
    }

    // A well-formed filter that omits the clone3 guard (its flags are behind a
    // pointer seccomp cannot read, so a complete filter must block it outright).
    // The attack names clone3, so the checker must refute: it catches the gap.
    let no_clone3: Vec<(u16, u8, u8, u32)> = vec![
        (32, 0, 0, 0),           // LD  ABS nr
        (21, 1, 0, 272),         // JEQ unshare -> load flags
        (21, 0, 3, 56),          // JEQ clone   -> load flags, else ALLOW
        (32, 0, 0, 16),          // LD  ABS arg0 low (flags)
        (69, 0, 1, 268435456),   // JSET CLONE_NEWUSER -> KILL, else ALLOW
        (6, 0, 0, 2147483648),   // RET KILL_PROCESS
        (6, 0, 0, 2147418112),   // RET ALLOW
    ];
    let rep2 = checker::seccomp::verify(&no_clone3, &spec).unwrap();
    assert_eq!(status(&rep2, "attack_denied"), "refuted", "omitting the clone3 guard must refute: {rep2:#}");
}

#[test]
fn unknown_is_not_a_proof() {
    use checker::seccomp::Solved::{self, Sat, Unknown, Unsat};
    // z3's answer: only "unsat" discharges a proof obligation; a timeout
    // ("unknown"), a solver error, or anything else must not read as unsat.
    assert_eq!(checker::seccomp::classify("unsat"), Unsat);
    assert_eq!(checker::seccomp::classify("sat"), Sat);
    assert_eq!(checker::seccomp::classify("unknown"), Unknown);
    assert_eq!(checker::seccomp::classify(""), Unknown);

    // Folding per-path results into an obligation: a refutation (any Sat)
    // wins; an undecided path (Unknown) blocks a proof; only all-Unsat proves.
    let v = checker::seccomp::verdict;
    assert_eq!(v(&[Unsat, Unsat]), "proved");
    assert_eq!(v(&[Unsat, Unknown]), "unknown", "an unknown path must not prove");
    assert_eq!(v(&[Sat, Unsat]), "refuted");
    assert_eq!(v(&[Unknown, Sat]), "refuted", "a refutation outranks an unknown");
    assert_eq!(v(&[] as &[Solved]), "proved");
}

//! Regression: Shirudo's Copy Fail shield and 7 seeded mutants must get the
//! verdicts the original Python checker gave, under the readable-fields assumption.

use std::collections::BTreeSet;
use std::process::Command;

const FAMILY: &str = "BPF_CORE_READ(sock, sk, __sk_common.skc_family) != AF_ALG";
const FLAGS: &str = "if (BPF_CORE_READ(msg, msg_flags) & MSG_SPLICE_PAGES)";

fn repo() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

#[test]
fn copy_fail_mutants() {
    let root = repo();
    let inc = root.join("third_party/shirudo/upatches/kernel-cve");
    let src = inc.join("sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-alg-splice-block.bpf.c");
    let base = std::fs::read_to_string(&src).expect("shirudo source");
    let spec: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("experiments/e1-copyfail/spec-copyfail.json")).unwrap()).unwrap();
    let flags_eq = "if (BPF_CORE_READ(msg, msg_flags) == MSG_SPLICE_PAGES)".to_string();
    let inverted = "BPF_CORE_READ(sock, sk, __sk_common.skc_family) == AF_ALG".to_string();
    let signed_fam = format!("(signed char){FAMILY}");
    let mutants: Vec<(&str, Vec<(&str, String)>, Vec<&str>)> = vec![
        ("original", vec![], vec![]),
        ("flags_eq", vec![(FLAGS, flags_eq)], vec!["attack_denied"]),
        ("wrong_bit", vec![("#define MSG_SPLICE_PAGES\t0x8000000", "#define MSG_SPLICE_PAGES\t0x800000".into())], vec!["attack_denied", "benign_allowed"]),
        ("ret_pos", vec![("return -EACCES;", "return 1;".into())], vec!["attack_denied", "ret_valid", "deny_path_exists"]),
        ("wrong_field", vec![(FAMILY, "BPF_CORE_READ(sock, type) != AF_ALG".into())], vec!["attack_denied", "benign_allowed"]),
        ("overblock", vec![(FLAGS, "if (1)".into())], vec!["benign_allowed"]),
        ("inverted", vec![(FAMILY, inverted)], vec!["attack_denied", "benign_allowed"]),
        ("signed_family", vec![(FAMILY, signed_fam)], vec!["benign_allowed"]),
    ];
    let out = std::env::temp_dir().join("shieldsmith-mutants");
    std::fs::create_dir_all(&out).unwrap();
    let mut bad = vec![];
    for (name, edits, expect) in mutants {
        let mut s = base.clone();
        for (old, new) in &edits {
            assert_eq!(s.matches(old).count(), 1, "{name}: edit target not unique");
            s = s.replace(old, new);
        }
        let c = out.join(format!("{name}.bpf.c"));
        let o = out.join(format!("{name}.o"));
        std::fs::write(&c, s).unwrap();
        let st = Command::new("clang")
            .args(["-O2", "-g", "-w", "-target", "bpf", "-D__TARGET_ARCH_x86", "-I"])
            .arg(&inc)
            .arg("-I")
            .arg(root.join("third_party/shirudo/vendor/libbpf"))
            .arg("-c").arg(&c).arg("-o").arg(&o)
            .status().unwrap();
        assert!(st.success(), "{name}: compile");
        let rep = checker::verify(o.to_str().unwrap(), &spec, inc.to_str().unwrap()).unwrap();
        let refuted: BTreeSet<String> = rep["results"].as_array().unwrap().iter()
            .filter(|r| r["assume"] == "spec_fields_readable" && (r["status"] == "refuted" || r["status"] == "FAILED"))
            .map(|r| r["obligation"].as_str().unwrap().to_string())
            .collect();
        let want: BTreeSet<String> = expect.iter().map(|s| s.to_string()).collect();
        println!("{name:14} refuted {refuted:?}");
        if refuted != want {
            bad.push(format!("{name}: got {refuted:?}, want {want:?}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Regression: the two stateful lock shields prove, and seeded breakages fail.
/// Guards the concrete-map model and the claim-path-restricted attack_denied.
fn lock_shield(only: &str) {
    let root = repo();
    let inc = root.join("third_party/shirudo/upatches/kernel-cve");
    let libbpf = root.join("third_party/shirudo/vendor/libbpf");
    let out = std::env::temp_dir().join("shieldsmith-lock");
    std::fs::create_dir_all(&out).unwrap();

    let obl = |rep: &serde_json::Value, assume: &str, name: &str| -> String {
        rep["results"].as_array().unwrap().iter()
            .find(|r| r["assume"] == assume && r["obligation"] == name)
            .map(|r| r["status"].as_str().unwrap().to_string())
            .unwrap_or_else(|| format!("MISSING {name}"))
    };

    // (name, shield source, spec, source edits, expected attack_denied verdict)
    let afalg = "experiments/shieldgen-independent/cve-2025-39964-afalg-concurrent/shield.bpf.c";
    let afalg_spec = "pipeline/cases/cve-2025-39964/spec.json";
    let reuse = "experiments/shieldgen-independent/cve-2026-52910-reuseport/shield-compile-repaired.bpf.c";
    let reuse_spec = "pipeline/cases/cve-2026-52910/spec.json";
    let cases: Vec<(&str, &str, &str, Vec<(&str, &str)>, &str)> = vec![
        ("afalg", afalg, afalg_spec, vec![], "proved"),
        ("afalg_never_deny", afalg, afalg_spec, vec![("return -EBUSY;", "return 0;")], "refuted"),
        ("afalg_no_claim", afalg, afalg_spec, vec![("&skey, &tid, BPF_NOEXIST", "&skey, &tid, BPF_ANY")], "FAILED"),
        ("afalg_no_claim_at_all", afalg, afalg_spec, vec![("&skey, &tid, BPF_NOEXIST", "&skey, &tid, BPF_ANY"); 2], "FAILED"),
        // Two maps, named by its author.
        ("afalg_recorded", "pipeline/runs/cve-2025-39964/20261220-020133/round-2/shield.bpf.c", afalg_spec, vec![], "proved"),
        ("reuse", reuse, reuse_spec, vec![], "proved"),
        ("reuse_never_deny", reuse, reuse_spec, vec![("ret = -EPERM;", "ret = 0;")], "refuted"),
    ];

    let mut bad = vec![];
    let cases: Vec<_> = cases.into_iter().filter(|c| c.0 == only).collect();
    assert_eq!(cases.len(), 1, "{only}");
    for (name, src, spec_path, edits, want_ad) in cases {
        let mut s = std::fs::read_to_string(root.join(src)).unwrap();
        for (o, n) in &edits {
            assert!(s.matches(o).count() >= 1, "{name}: edit target {o:?} missing");
            s = s.replacen(o, n, 1);
        }
        let c = out.join(format!("{name}.bpf.c"));
        let o = out.join(format!("{name}.o"));
        std::fs::write(&c, s).unwrap();
        let st = Command::new("clang")
            .args(["-O2", "-g", "-w", "-target", "bpf", "-D__TARGET_ARCH_x86", "-I"])
            .arg(&inc).arg("-I").arg(&libbpf)
            .arg("-c").arg(&c).arg("-o").arg(&o)
            .status().unwrap();
        assert!(st.success(), "{name}: compile");
        let spec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(root.join(spec_path)).unwrap()).unwrap();
        let rep = checker::verify(o.to_str().unwrap(), &spec, inc.to_str().unwrap()).unwrap();
        let ad = obl(&rep, "spec_fields_readable", "attack_denied");
        if ad != want_ad {
            bad.push(format!("{name}: attack_denied {ad}, want {want_ad}"));
        }
        // The lock pattern invariant must prove whenever the shield claims.
        if edits.is_empty() {
            for p in ["pattern_lock_mutual_exclusion", "pattern_lock_no_deadlock_on_free_slot", "pattern_lock_held_by_other_denied"] {
                let s = obl(&rep, "noexist_atomic", p);
                if s != "proved" {
                    bad.push(format!("{name}: {p} {s}, want proved"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn lock_afalg() {
    lock_shield("afalg");
}

#[test]
fn lock_afalg_never_deny() {
    lock_shield("afalg_never_deny");
}

#[test]
fn lock_afalg_no_claim() {
    lock_shield("afalg_no_claim");
}

#[test]
fn lock_afalg_recorded() {
    lock_shield("afalg_recorded");
}

#[test]
fn lock_afalg_no_claim_at_all() {
    lock_shield("afalg_no_claim_at_all");
}

#[test]
fn lock_reuse() {
    lock_shield("reuse");
}

#[test]
fn lock_reuse_never_deny() {
    lock_shield("reuse_never_deny");
}

//! The compiled shield against its specification: the generated one matches,
//! and every kind of wrong or unmodeled program is caught.

use ir::Spec;
use serde_json::{Value, json};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const INC: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/include");
const CASE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../pipeline/cases/cve-2026-53362/ir.json");

fn base() -> Value {
    serde_json::from_str(&std::fs::read_to_string(CASE).unwrap()).unwrap()
}

fn spec() -> Spec {
    Spec::parse(&base()).unwrap()
}

fn compile(src: &str) -> String {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = std::env::temp_dir().join(format!("shieldsmith-tv-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let (c, o) = (p.with_extension("c"), p.with_extension("o"));
    std::fs::write(&c, src).unwrap();
    let r = Command::new("clang").args(["-O2", "-g", "-w", "-target", "bpf", "-I", INC, "-c"]).arg(&c).arg("-o").arg(&o).output().unwrap();
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    std::fs::remove_file(c).unwrap();
    o.display().to_string()
}

fn edited(from: &str, to: &str) -> String {
    let c = spec().to_c();
    assert_eq!(c.matches(from).count(), 1, "edit target {from:?}");
    compile(&c.replace(from, to))
}

/// Overwrites the first instruction `pick` accepts in the shield's section.
fn patched(pick: impl Fn(&[u8]) -> bool, new: impl Fn(&mut [u8])) -> String {
    let path = compile(&spec().to_c());
    let mut d = std::fs::read(&path).unwrap();
    let o = checker::elf::Object::parse(&d).unwrap();
    let (at, len) = { let s = o.program("lsm/socket_sendmsg").unwrap().1; (s.at, s.data.len()) };
    let i = (0..len).step_by(8).find(|i| pick(&d[at + i..at + i + 8])).expect("no such instruction");
    new(&mut d[at + i..at + i + 8]);
    std::fs::write(&path, d).unwrap();
    path
}

fn status(obj: &str) -> (String, Value) {
    let r = checker::translate::validate(obj, &spec(), INC);
    (r["status"].as_str().unwrap().to_string(), r)
}

#[track_caller]
fn expect(obj: &str, want: &str) -> Value {
    let (s, r) = status(obj);
    assert_eq!(s, want, "{r:#}");
    r
}

#[test]
fn generated_shield_matches_its_specification() {
    let r = expect(&compile(&spec().to_c()), "equivalent");
    assert_eq!(r["obligations"].as_array().unwrap().len(), 6);
}

#[test]
fn wrong_translations_are_mismatches() {
    for (from, to, broken) in [
        // A condition lost: every IPv6 datagram send is denied.
        ("if (p_ipv6 && p_datagram && p_splice_pages)", "if (p_ipv6 && p_datagram)", "allows_otherwise"),
        // A narrower rule than specified.
        ("if (p_ipv6 && p_datagram && p_splice_pages)", "if (p_ipv6 && p_datagram && p_splice_pages && s_protocol == 17)", "denies_when_specified"),
        ("ret = -13;", "ret = -1;", "denies_when_specified"),
        ("ret = -13;", "ret = 13;", "denies_when_specified"),
        ("(__u32)0x8000000ULL", "(__u32)0x800000ULL", "denies_when_specified"),
        ("p_ipv6 = (s_family ==", "p_ipv6 = (s_family !=", "denies_when_specified"),
        ("\tif (READ(s_flags, msghdr, p, msg_flags))\n\t\treturn -13;", "\tif (READ(s_flags, msghdr, p, msg_flags))\n\t\treturn 0;", "read_failure"),
        // The right test on the wrong argument.
        ("p = ctx[1];", "p = ctx[0];", "denies_when_specified"),
    ] {
        let r = expect(&edited(from, to), "mismatch");
        let o = r["obligations"].as_array().unwrap().iter().find(|o| o["obligation"] == broken).unwrap();
        assert_eq!(o["status"], "refuted", "{to}: {r:#}");
        assert!(o["cex"]["model"].as_str().unwrap().contains("s_flags"), "no counterexample values: {o}");
    }
}

#[test]
fn null_arguments_follow_the_specification() {
    for (rule, ret, other) in [("allow", "0", "-13"), ("deny", "-13", "0")] {
        let mut v = base();
        v["args"][1]["null"] = json!(rule);
        let s = Spec::parse(&v).unwrap();
        let check = format!("\tif (!a_msg)\n\t\treturn {ret};\n");
        let c = s.to_c();
        assert_eq!(c.matches(&check).count(), 1, "{c}");
        let run = |c: &str| checker::translate::validate(&compile(c), &s, INC)["status"].clone();
        assert_eq!(run(&c), "equivalent", "{rule}");
        assert_eq!(run(&c.replace(&check, "")), "mismatch", "{rule}: no NULL check");
        assert_eq!(run(&c.replace(&check, &check.replace(ret, other))), "mismatch", "{rule}: the opposite");
        let r = checker::verify(&compile(&c), &s.to_model(), INC).unwrap();
        for o in ["attack_denied", "benign_allowed"] {
            assert_eq!(obligation(&r, o), "proved", "{rule} {o}");
        }
        let a = r["assumptions"].as_array().unwrap().iter().find(|a| a["id"] == "null_msg").expect("no assumption for msg");
        assert_eq!(a["critical"], true);
        let (script, _) = s.agreement_script(128);
        assert!(checker::z3(&script).unwrap().lines().all(|l| l == "unsat"), "{rule}: evaluator disagrees");
    }
}

/// The kernel verifier takes hook arguments to be non-NULL and may delete a
/// test of one, so a shield must not depend on such a test.
#[test]
fn a_null_test_the_kernel_may_delete_is_a_mismatch() {
    let copy = "\t__u64 a_msg = 0;\n\tprobe_read_kernel(&a_msg, sizeof(a_msg), &args[1]);\n\tif (!a_msg)\n";
    let direct = "\tif (!ctx[1])\n";
    for rule in ["allow", "deny"] {
        let mut v = base();
        v["args"][1]["null"] = json!(rule);
        let s = Spec::parse(&v).unwrap();
        let c = s.to_c().replace(copy, direct);
        assert_eq!(c.matches(direct).count(), 1, "{c}");
        let run = |c: &str| checker::translate::validate(&compile(c), &s, INC)["status"].clone();
        assert_eq!(run(&c), "mismatch", "{rule}: tested directly");
        assert_eq!(run(&c.replace(direct, "\tvolatile __u64 a = ctx[1];\n\tif (!a)\n")), "mismatch", "{rule}: tested after a spill");
        assert_eq!(run(&s.to_c()), "equivalent", "{rule}: as generated");
    }
}

#[test]
fn unsupported_instructions_are_not_a_pass() {
    // The first 64-bit register move becomes an instruction the model lacks.
    for (what, op, off) in [("byte swap", 0xd7u8, 0u8), ("sign-extending move", 0xbf, 8), ("atomic", 0xdb, 0), ("undefined opcode", 0xff, 0), ("long jump", 0x06, 0)] {
        let r = expect(&patched(|i| i[0] == 0xbf, |i| { i[0] = op; i[2] = off; }), "unsupported");
        assert!(!r["unsupported"].as_array().unwrap().is_empty(), "{what}: {r}");
    }
}

#[test]
fn helper_calls_are_identified_exactly() {
    let call = |i: &[u8]| i[0] == 0x85;
    // probe_read_user (112) reads a different address space than the model assumes.
    let r = expect(&patched(call, |i| i[4] = 112), "unsupported");
    assert!(r["unsupported"][0].as_str().unwrap().contains("call 112"), "{r}");
    // Same number, but a call to the program's own code or to a kfunc.
    for src in [1u8, 2] {
        expect(&patched(call, |i| i[1] = src << 4), "unsupported");
    }
}

#[test]
fn unmodeled_objects_are_not_a_pass() {
    let extra = |s: &str| compile(&(spec().to_c() + s));
    let global = "static volatile int off;\n";
    for (what, obj) in [
        ("second program at the hook", extra("SEC(\"lsm/socket_sendmsg\") int two(void *c) { return -1; }\n")),
        ("program at another hook", extra("SEC(\"fentry/tcp_close\") int two(void *c) { return 0; }\n")),
        ("global variable", compile(&spec().to_c().replace("SEC(\"lsm/", &format!("{global}SEC(\"lsm/")).replace("return ret;", "return off ? 0 : ret;"))),
        ("field existence check", edited("return ret;", "return __builtin_preserve_field_info(((struct msghdr *)p)->msg_flags, 2) ? ret : 0;")),
        ("no program", compile("char LICENSE[] __attribute__((section(\"license\"), used)) = \"GPL\";")),
    ] {
        let (s, r) = status(&obj);
        assert_eq!(s, "unsupported", "{what}: {r:#}");
    }
    assert_eq!(status("/nonexistent.o").0, "unsupported");
}

fn obligation(rep: &Value, name: &str) -> String {
    rep["results"].as_array().unwrap().iter()
        .find(|r| r["assume"] == "spec_fields_readable" && r["obligation"] == name).unwrap()["status"].as_str().unwrap().into()
}

#[test]
fn solver_proves_the_right_shield_and_refutes_a_wrong_one() {
    let m = spec().to_model();
    let good = checker::verify(&compile(&spec().to_c()), &m, INC).unwrap();
    for o in ["attack_denied", "benign_allowed", "ret_valid"] {
        assert_eq!(obligation(&good, o), "proved", "{o}");
    }
    let bad = checker::verify(&edited("ret = -13;", "ret = 0;"), &m, INC).unwrap();
    assert_eq!(obligation(&bad, "attack_denied"), "refuted");
}

/// The point of the design: a misunderstanding written consistently into the
/// specification yields a shield that matches it perfectly. Only a source other
/// than that specification can expose it.
#[test]
fn consistent_misunderstanding_is_caught_only_by_independent_input() {
    let mut v = base();
    // The CVE text mentions only UDP, so this author never considers L2TP.
    v["predicates"][2]["expr"] = json!(["eq", "protocol", {"u16": 17}]);
    v["deny"]["when"] = v["attack"].clone();
    v["permit"] = json!([{"id": "rest", "description": "everything else", "when": ["not", v["attack"].clone()]}]);
    let wrong = Spec::parse(&v).unwrap();
    let obj = compile(&wrong.to_c());
    assert_eq!(checker::translate::validate(&obj, &wrong, INC)["status"], "equivalent");
    assert_eq!(obligation(&checker::verify(&obj, &wrong.to_model(), INC).unwrap(), "attack_denied"), "proved");

    let other = concat!(env!("CARGO_MANIFEST_DIR"), "/../../experiments/shieldgen/cve-2026-53362-ipv6-splice/spec.json");
    let other: Value = serde_json::from_str(&std::fs::read_to_string(other).unwrap()).unwrap();
    assert_eq!(obligation(&checker::verify(&obj, &other, INC).unwrap(), "attack_denied"), "refuted");
}

#[test]
fn model_agrees_with_the_reference_evaluator() {
    let (script, denied) = spec().agreement_script(256);
    assert!(denied > 10 && denied < 246, "samples are one-sided: {denied}");
    let lines = |s: &str| checker::z3(s).unwrap().lines().map(String::from).collect::<Vec<_>>();
    let out = lines(&script);
    assert!(out.len() == 256 && out.iter().all(|l| l == "unsat"), "{out:?}");
    // A wrong operator in the SMT output is noticed.
    assert!(lines(&script.replace("bvand", "bvor")).iter().any(|l| l == "sat"));
}

#[test]
fn every_operator_means_the_same_in_smt_c_and_the_evaluator() {
    let run = |ty: &str, op: &str, n: Value| {
        let mut v = base();
        let from = if ty == "s32" || ty == "u32" { json!(["msg", ["msghdr", "msg_flags"]]) } else { json!(["sock", ["socket", "sk"], ["sock", "sk_protocol"]]) };
        let unread = if from[0] == "msg" { 0 } else { 1 };
        v["args"][unread].as_object_mut().unwrap().remove("null");
        v["state"] = json!([{"name": "x", "type": ty, "from": from}, {"name": "uid", "type": "u32", "from": {"current": "uid"}}]);
        v["predicates"] = json!([{"id": "p", "description": "d", "expr": [op, "x", {ty: n}], "evidence": ["af_inet6"]},
                                 {"id": "user", "description": "d", "expr": ["ge", "uid", {"u32": 1000}], "evidence": ["af_inet6"]}]);
        v["attack"] = json!(["and", ["pred", "p"], ["pred", "user"]]);
        v["deny"]["when"] = v["attack"].clone();
        v["permit"] = json!([{"id": "q", "description": "d", "when": ["not", ["pred", "user"]]}]);
        v["invariants"][0]["predicates"] = json!(["p"]);
        let s = Spec::parse(&v).unwrap();
        let r = checker::translate::validate(&compile(&s.to_c()), &s, INC);
        assert_eq!(r["status"], "equivalent", "{ty} {op}: {r:#}");
        let out = checker::z3(&s.agreement_script(64).0).unwrap();
        assert!(out.lines().count() == 64 && out.lines().all(|l| l == "unsat"), "{ty} {op}: {out}");
    };
    std::thread::scope(|sc| {
        for op in ["eq", "ne", "lt", "le", "gt", "ge", "any_bits", "no_bits"] {
            sc.spawn(move || {
                run("u16", op, json!(17));
                run("u32", op, json!("0x80000001"));
                run("s32", op, json!(-5));
            });
        }
    });
}

#[test]
fn specification_consistency() {
    let run = |v: &Value| -> Vec<String> {
        Spec::parse(v).unwrap().consistency_scripts().into_iter().filter(|(_, s, want)| checker::z3(s).unwrap() != *want).map(|x| x.0).collect()
    };
    assert_eq!(run(&base()), Vec::<String>::new());
    let mut v = base();
    v["deny"]["when"] = v["attack"].clone();
    v["attack"] = json!(["and", ["pred", "ipv6"], ["pred", "splice_pages"]]);
    assert_eq!(run(&v), ["every attack input is denied"]);
    let mut v = base();
    v["permit"][2]["when"] = json!(["pred", "ipv6"]);
    assert_eq!(run(&v), ["permitted use ipv6_streams is never denied"]);
    let mut v = base();
    v["attack"] = json!(["and", ["pred", "ipv6"], ["not", ["pred", "ipv6"]], ["pred", "vulnerable_protocol"]]);
    assert_eq!(run(&v), ["some input is an attack"]);
}

/// Shapes that used to be "proved" although the shield does not do the job.
#[test]
fn former_false_proofs() {
    let m = spec().to_model();
    let two = compile(&(spec().to_c() + "SEC(\"lsm/socket_sendmsg\") int two(void *c) { return -1; }\n"));
    assert!(checker::verify(&two, &m, INC).unwrap_err().contains("only one is supported"));

    // Claims in map a, then denies only if map b has the key, which it never does.
    let maps = compile(r#"
#include "vmlinux.h"
#define SEC(n) __attribute__((section(n), used))
struct { int (*type)[1]; int (*max_entries)[8]; __u64 *key; __u64 *value; } a SEC(".maps"), b SEC(".maps");
static void *(*lookup)(void *, void *) = (void *)1;
static long (*update)(void *, void *, void *, __u64) = (void *)2;
SEC("lsm/socket_sendmsg") int shield(__u64 *ctx) {
	__u64 k = ctx[0], v = 1;
	update(&a, &k, &v, 0);
	return lookup(&b, &k) ? -13 : 0;
}"#);
    assert_eq!(obligation(&checker::verify(&maps, &m, INC).unwrap(), "attack_denied"), "refuted");
}

const RELOCATED: &str = "__builtin_preserve_access_index(&((struct type *)(base))->member)";

/// Right on this build's struct layout, wrong on another kernel's.
#[test]
fn fixed_field_offsets_are_not_a_pass() {
    let r = expect(&edited(RELOCATED, "(void *)((base) + __builtin_offsetof(struct type, member))"), "unsupported");
    assert!(r["unsupported"].to_string().contains("struct layout"), "{r:#}");
}

#[test]
fn a_relocation_must_name_the_specified_field() {
    // Same offset and size as msghdr.msg_flags here, but libbpf would follow the other field.
    let c = spec().to_c()
        .replace("char LICENSE[]", "struct decoy { __u64 pad; __u32 other; };\nchar LICENSE[]")
        .replace("READ(s_flags, msghdr, p, msg_flags)", "READ(s_flags, decoy, p, other)");
    assert!(c.contains("READ(s_flags, decoy"));
    let r = expect(&compile(&c), "unsupported");
    assert!(r["unsupported"].to_string().contains("struct layout"), "{r:#}");
}

#[test]
fn assumptions_that_can_hide_a_bypass_are_critical() {
    let r = checker::verify(&compile(&spec().to_c()), &spec().to_model(), INC).unwrap();
    for id in ["memory_stable", "pointers_nonnull"] {
        let a = r["assumptions"].as_array().unwrap().iter().find(|a| a["id"] == id).unwrap();
        assert_eq!(a["critical"], true, "{id}");
    }
}

/// A solver that gives up has not shown anything, so nothing may be "FAILED".
#[test]
fn no_solver_answer_is_not_a_failure() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("shieldsmith-noz3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("z3"), "#!/bin/sh\ncat >/dev/null\necho unknown\n").unwrap();
    std::fs::set_permissions(dir.join("z3"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let model = dir.join("model.json");
    std::fs::write(&model, spec().to_model().to_string()).unwrap();
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap());
    let o = Command::new(env!("CARGO_BIN_EXE_shieldsmith-z3")).arg(compile(&spec().to_c())).arg(&model).arg(INC).env("PATH", path).output().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let r: Value = serde_json::from_slice(&o.stdout).unwrap();
    for x in r["results"].as_array().unwrap() {
        assert_eq!(x["status"], "unknown", "{x}");
    }
}

//! Does the compiled shield do what the specification says?
//!
//! Reads the object file, walks every path of its bytecode, and asks z3
//! whether the returned value equals the specification's decision on every
//! input. The generated C is not consulted, so neither the C generator nor
//! clang has to be trusted.
//!
//! Covered: one program at one LSM hook, no maps, globals, function calls,
//! kfuncs, loops beyond the step limit, or helpers other than those in
//! `HELPERS`. Anything else is "unsupported", which is never a pass.
//! Field offsets are also treated as unknowns, so the result holds for any
//! layout libbpf relocates the object to.
//! Not covered: libbpf's own correctness, the kernel verifier's rewrites, and
//! the JIT.

use crate::{ALLOW, Model, Path, R, check, elf::Object, load_prog, model, parallel, verdict_of};
use serde_json::{Value as Json, json};

/// Helpers modeled exactly: probe_read, get_current_uid_gid, probe_read_kernel.
const HELPERS: [i32; 3] = [4, 15, 113];
const CORE_FIELD_BYTE_OFFSET: u32 = 0;

/// Constructs in the object that this validator does not model.
fn unsupported(obj: &str, section: &str) -> R<Vec<String>> {
    let o = Object::read(obj)?;
    let mut out: Vec<String> = o.programs().iter().filter(|(_, s)| s.name != section)
        .map(|(_, s)| format!("additional code in section {}", s.name)).collect();
    let (idx, _) = o.program(section)?;
    out.extend(o.relocs(idx)?.iter().map(|r| format!("reference to {} {} at instruction {}", r.target, r.symbol, r.at / 8)));
    out.extend(o.core_relocs(section)?.iter().filter(|r| r.kind != CORE_FIELD_BYTE_OFFSET).map(|r| format!("CO-RE relocation kind {}", r.kind)));
    if out.is_empty() {
        for (pc, i) in load_prog(obj, section)?.iter().enumerate() {
            if let Some(i) = i.as_ref().filter(|i| i.op == 0x85 && !(i.src == 0 && HELPERS.contains(&i.imm))) {
                out.push(format!("call {} at instruction {pc}", i.imm));
            }
        }
    }
    Ok(out)
}

/// Status is "equivalent", "mismatch", "unsupported" or "unknown".
pub fn validate(obj: &str, spec: &ir::Spec, inc: &str) -> Json {
    let section = format!("lsm/{}", spec.hook);
    let give_up = |why: Vec<String>| json!({"status": "unsupported", "unsupported": why, "obligations": []});
    match unsupported(obj, &section) {
        Err(e) => return give_up(vec![e]),
        Ok(u) if !u.is_empty() => return give_up(u),
        Ok(_) => {}
    }
    // First with this build's field offsets, then with every offset unknown.
    let run = |any_layout| -> Result<(Model, R<Vec<Json>>), String> {
        let m = model(obj, &spec.to_model(), inc, any_layout)?;
        let o = obligations(&m, spec);
        Ok((m, o))
    };
    let (m, mut obs) = match run(false) {
        Err(e) => return give_up(vec![e]),
        Ok((_, Err(e))) => return json!({"status": "unknown", "detail": e, "obligations": []}),
        Ok((m, Ok(o))) => (m, o),
    };
    let mut status = overall(&obs);
    let mut why = vec![];
    if status == "equivalent" {
        let any = match run(true) {
            Err(e) => return give_up(vec![e]),
            Ok((_, Err(_))) => "unknown",
            Ok((_, Ok(o))) => overall(&o),
        };
        // It does what is specified here, so this is not a mismatch; it is
        // just not known to do so on a kernel with other field offsets.
        if any == "mismatch" {
            why.push(LAYOUT);
        }
        status = if any == "mismatch" { "unsupported" } else { any };
        obs.push(json!({"obligation": "any_struct_layout", "meaning": "all of the above holds whatever offsets libbpf finds for the specified fields",
            "status": match any { "equivalent" => "proved", "mismatch" => "refuted", _ => "unknown" }, "cex": null}));
    }
    json!({"status": status, "paths": m.walked, "reachable_paths": m.paths.len(), "obligations": obs, "unsupported": why})
}

const LAYOUT: &str = "correct only for the struct layout it was compiled with: a field is read at a fixed offset, or relocated as a different field than specified";

fn overall(obs: &[Json]) -> &'static str {
    let has = |s: &str| obs.iter().any(|o| o["status"] == s);
    if has("refuted") { "mismatch" } else if has("unknown") { "unknown" } else { "equivalent" }
}

fn obligations(m: &Model, spec: &ir::Spec) -> R<Vec<Json>> {
    let deny = format!("(= ret (bvneg (_ bv{} 32)))", spec.errno_value());
    let on_fail = if spec.deny_on_read_failure { deny.as_str() } else { ALLOW };
    let oks = |p: &Path| format!("(and true {})", p.reads.iter().map(|r| r.1.as_str()).collect::<Vec<_>>().join(" "));
    let all: Vec<&Path> = m.paths.iter().collect();
    let mut out = vec![];

    // Each of these must be unsatisfiable on every path.
    let wrong: [(&str, &str, String); 3] = [
        ("denies_when_specified", "whenever the specification denies, the program returns the specified errno", format!("(and policy_deny (not {deny}))")),
        ("allows_otherwise", "whenever the specification does not deny, the program returns 0", format!("(and (not policy_deny) (not {ALLOW}))")),
        ("read_failure", "if a kernel read fails, the program takes the specified failure action", format!("(not {on_fail})")),
    ];
    for (name, what, bad) in wrong {
        let answers = parallel(&all, |p| {
            let reads = if name == "read_failure" { format!("(not {})", oks(p)) } else { oks(p) };
            check(&m.prelude, &p.conds, &p.r0, &[reads], &bad, &m.show)
        })?;
        let (status, cex) = verdict_of(&all, &answers);
        out.push(json!({"obligation": name, "meaning": what, "status": status, "cex": cex}));
    }

    // The walked paths together account for every input.
    let none = m.paths.iter().map(|p| format!("(not (and true {}))", p.conds.join(" "))).collect::<Vec<_>>();
    let (r, _) = check(&m.prelude, &none, "(_ bv0 32)", &[], "true", &[])?;
    let status = match r.as_str() {
        "unsat" => "proved",
        "sat" => "refuted",
        _ => "unknown",
    };
    out.push(json!({"obligation": "paths_cover_all_inputs", "meaning": "no input falls outside the analysed paths", "status": status, "cex": null}));

    // A specification that denies nothing would make the first obligation empty.
    let answers = parallel(&all, |p| check(&m.prelude, &p.conds, &p.r0, &[oks(p)], &format!("(and policy_deny {deny})"), &[]))?;
    let reached = if answers.iter().any(|a| a.0 == "sat") {
        "proved"
    } else if answers.iter().all(|a| a.0 == "unsat") {
        "refuted"
    } else {
        "unknown"
    };
    out.push(json!({"obligation": "denial_reachable", "meaning": "some input really is denied", "status": reached, "cex": null}));
    Ok(out)
}

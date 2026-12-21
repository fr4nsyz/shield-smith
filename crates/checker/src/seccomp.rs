//! Verify a seccomp classic-BPF filter the same way we verify a BPF-LSM
//! shield: symbolically execute every path over the syscall arguments and ask
//! z3 whether each one denies the attack and allows normal use.
//!
//! A seccomp filter is a different enforcement mechanism from an LSM-eBPF
//! shield (it filters syscalls by number and argument, with no kernel help to
//! follow pointers), but it is the same classification question, so the same
//! obligations apply. Input is the `struct sock_filter[]` as JSON 4-tuples
//! [code, jt, jf, k]; the attack/benign predicates are SMT over the fixed
//! seccomp_data fields: nr (32-bit), arch (32-bit) and arg0..arg5 (64-bit).

use serde_json::{Value as Json, json};

type R<T> = Result<T, String>;

// Classic-BPF opcode classes and fields (uapi/linux/bpf_common.h).
const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;
const SRC_X: u16 = 0x08; // else BPF_K

// Seccomp return actions, high 16 bits (uapi/linux/seccomp.h).
const ACTION_MASK: u64 = 0xffff_0000;
const RET_KILL_THREAD: u64 = 0x0000_0000;
const RET_KILL_PROCESS: u64 = 0x8000_0000;
const RET_TRAP: u64 = 0x0003_0000;
const RET_ERRNO: u64 = 0x0005_0000;
const RET_ALLOW: u64 = 0x7fff_0000;

fn lit32(v: u64) -> String {
    format!("(_ bv{} 32)", v & 0xffff_ffff)
}

/// 32-bit value loaded from seccomp_data at byte offset `k`. Assumes a
/// little-endian target (low word of a 64-bit arg at the lower offset), which
/// holds for x86_64 and aarch64-LE; a big-endian target would swap the halves.
fn data_word(k: u32) -> R<String> {
    Ok(match k {
        0 => "nr".into(),
        4 => "arch".into(),
        8 => "((_ extract 31 0) ip)".into(),
        12 => "((_ extract 63 32) ip)".into(),
        _ if k >= 16 && (k - 16) % 4 == 0 && (k - 16) / 8 < 6 => {
            let i = (k - 16) / 8;
            let hi = ((k - 16) % 8) == 4;
            if hi { format!("((_ extract 63 32) arg{i})") } else { format!("((_ extract 31 0) arg{i})") }
        }
        _ => return Err(format!("load from seccomp_data offset {k} is out of range")),
    })
}

#[derive(Clone)]
struct St {
    a: String,
    x: String,
    mem: [String; 16],
    conds: Vec<String>,
}

struct Path {
    conds: Vec<String>,
    ret: String,
}

fn alu(op: u16, a: &str, b: &str) -> R<String> {
    let name = match op & 0xf0 {
        0x00 => "bvadd",
        0x10 => "bvsub",
        0x20 => "bvmul",
        0x30 => "bvudiv",
        0x40 => "bvor",
        0x50 => "bvand",
        0x60 => "bvshl",
        0x70 => "bvlshr",
        0x90 => "bvurem",
        0xa0 => "bvxor",
        0x80 => return Ok(format!("(bvneg {a})")), // NEG ignores b
        _ => return Err(format!("alu op {:#x}", op & 0xf0)),
    };
    Ok(format!("({name} {a} {b})"))
}

/// Walk the filter, forking at conditional jumps, collecting (conds, ret) per path.
fn run(filter: &[(u16, u8, u8, u32)]) -> R<Vec<Path>> {
    let start = St { a: "a0".into(), x: lit32(0), mem: std::array::from_fn(|_| lit32(0)), conds: vec![] };
    let mut work = vec![(0usize, start)];
    let mut done = vec![];
    let mut steps = 0;
    while let Some((mut pc, mut st)) = work.pop() {
        loop {
            steps += 1;
            if steps > 100_000 {
                return Err("step limit".into());
            }
            let (code, jt, jf, k) = *filter.get(pc).ok_or(format!("pc {pc} past end (no return?)"))?;
            let class = code & 0x07;
            match class {
                RET => {
                    let ret = if code & 0x18 == 0x10 { st.a.clone() } else { lit32(k as u64) };
                    done.push(Path { conds: st.conds, ret });
                    break;
                }
                LD => {
                    st.a = match code & 0xe0 {
                        0x00 => lit32(k as u64),            // IMM
                        0x20 => data_word(k)?,              // ABS
                        0x60 => st.mem[(k & 15) as usize].clone(), // MEM
                        m => return Err(format!("ld mode {m:#x}")),
                    };
                    pc += 1;
                }
                LDX => {
                    st.x = match code & 0xe0 {
                        0x00 => lit32(k as u64),
                        0x60 => st.mem[(k & 15) as usize].clone(),
                        m => return Err(format!("ldx mode {m:#x}")),
                    };
                    pc += 1;
                }
                ST => {
                    st.mem[(k & 15) as usize] = st.a.clone();
                    pc += 1;
                }
                STX => {
                    st.mem[(k & 15) as usize] = st.x.clone();
                    pc += 1;
                }
                ALU => {
                    let b = if code & SRC_X != 0 { st.x.clone() } else { lit32(k as u64) };
                    st.a = alu(code, &st.a.clone(), &b)?;
                    pc += 1;
                }
                JMP => {
                    let op = code & 0xf0;
                    if op == 0x00 {
                        pc += 1 + k as usize; // JA
                        continue;
                    }
                    let b = if code & SRC_X != 0 { st.x.clone() } else { lit32(k as u64) };
                    let cond = match op {
                        0x10 => format!("(= {} {b})", st.a),              // JEQ
                        0x20 => format!("(bvugt {} {b})", st.a),          // JGT
                        0x30 => format!("(bvuge {} {b})", st.a),          // JGE
                        0x40 => format!("(distinct (bvand {} {b}) {})", st.a, lit32(0)), // JSET
                        _ => return Err(format!("jmp op {op:#x}")),
                    };
                    let mut taken = st.clone();
                    taken.conds.push(cond.clone());
                    work.push((pc + 1 + jt as usize, taken));
                    st.conds.push(format!("(not {cond})"));
                    pc += 1 + jf as usize;
                }
                MISC => {
                    // TAX (A->X) / TXA (X->A).
                    if code & 0xf8 == 0x00 {
                        st.x = st.a.clone();
                    } else {
                        st.a = st.x.clone();
                    }
                    pc += 1;
                }
                _ => return Err(format!("class {class:#x}")),
            }
        }
    }
    Ok(done)
}

fn prelude() -> Vec<String> {
    let mut p = vec![
        "(set-logic QF_BV)".to_string(),
        "(declare-const nr (_ BitVec 32))".into(),
        "(declare-const arch (_ BitVec 32))".into(),
        "(declare-const ip (_ BitVec 64))".into(),
        "(declare-const a0 (_ BitVec 32))".into(),
    ];
    for i in 0..6 {
        p.push(format!("(declare-const arg{i} (_ BitVec 64))"));
    }
    p
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Solved {
    Sat,
    Unsat,
    Unknown,
}

/// Classify z3's first output line. Only "unsat" discharges a proof; a
/// timeout ("unknown"), a solver error, or anything else is Unknown, never
/// mistaken for unsat.
pub fn classify(z3_first_line: &str) -> Solved {
    match z3_first_line.trim() {
        "unsat" => Solved::Unsat,
        "sat" => Solved::Sat,
        _ => Solved::Unknown,
    }
}

/// Fold the per-path results of one obligation into a status. A refutation
/// (any Sat) outranks everything; an undecided path (Unknown) blocks a proof;
/// only all-Unsat proves.
pub fn verdict(per_path: &[Solved]) -> &'static str {
    if per_path.contains(&Solved::Sat) {
        "refuted"
    } else if per_path.contains(&Solved::Unknown) {
        "unknown"
    } else {
        "proved"
    }
}

fn solve(prelude: &[String], conds: &[String], extra: &[String], goal: &str) -> R<Solved> {
    let mut s = prelude.to_vec();
    for c in conds.iter().chain(extra).chain(std::iter::once(&goal.to_string())) {
        s.push(format!("(assert {c})"));
    }
    s.push("(check-sat)".into());
    Ok(classify(crate::z3(&s.join("\n"))?.lines().next().unwrap_or("")))
}

fn sat(prelude: &[String], conds: &[String], extra: &[String], goal: &str) -> R<bool> {
    Ok(solve(prelude, conds, extra, goal)? == Solved::Sat)
}

/// A seccomp return is a "deny" if its action is a killing, trap or errno one.
fn deny_expr(ret: &str) -> String {
    let act = format!("(bvand {ret} {})", lit32(ACTION_MASK));
    let any = [RET_KILL_THREAD, RET_KILL_PROCESS, RET_TRAP, RET_ERRNO]
        .map(|a| format!("(= {act} {})", lit32(a)))
        .join(" ");
    format!("(or {any})")
}

fn allow_expr(ret: &str) -> String {
    format!("(= (bvand {ret} {}) {})", lit32(ACTION_MASK), lit32(RET_ALLOW))
}

/// Verify a seccomp filter against attack/benign predicates over seccomp_data.
pub fn verify(filter: &[(u16, u8, u8, u32)], spec: &Json) -> R<Json> {
    let paths = run(filter)?;
    let pre = prelude();
    let attack = spec["attack"].as_str().ok_or("spec.attack")?.to_string();
    let benign = spec["benign"].as_str().ok_or("spec.benign")?.to_string();

    let mut results = vec![];
    // attack_denied: no path lets an attack input through without a deny action.
    // benign_allowed: no benign input is denied. Each obligation proves only
    // when every path's refutation query is unsat; a Sat path is a
    // counterexample (refuted), an Unknown path leaves it undecided.
    for (name, pred, bad) in [
        ("attack_denied", &attack, deny_expr as fn(&str) -> String),
        ("benign_allowed", &benign, allow_expr as fn(&str) -> String),
    ] {
        let mut per_path = Vec::with_capacity(paths.len());
        let mut cex = Json::Null;
        for p in &paths {
            let not_bad = format!("(not {})", bad(&p.ret));
            let r = solve(&pre, &p.conds, &[pred.clone()], &not_bad)?;
            if r == Solved::Sat && cex.is_null() {
                cex = json!({"conds": p.conds, "ret": p.ret});
            }
            per_path.push(r);
        }
        results.push(json!({"obligation": name, "status": verdict(&per_path), "cex": cex}));
    }

    // Sanity: attack and benign are each reachable and disjoint.
    let attack_sat = paths.iter().try_fold(false, |acc, p| Ok::<_, String>(acc || sat(&pre, &p.conds, &[], &attack)?))?;
    let benign_sat = paths.iter().try_fold(false, |acc, p| Ok::<_, String>(acc || sat(&pre, &p.conds, &[], &benign)?))?;
    let disjoint = !sat(&pre, &[], &[], &format!("(and {attack} {benign})"))?;
    results.push(json!({"obligation": "attack_sat", "status": if attack_sat { "ok" } else { "FAILED" }}));
    results.push(json!({"obligation": "benign_sat", "status": if benign_sat { "ok" } else { "FAILED" }}));
    results.push(json!({"obligation": "attack_benign_disjoint", "status": if disjoint { "ok" } else { "FAILED" }}));

    Ok(json!({"mechanism": "seccomp", "paths": paths.len(), "results": results}))
}

/// Parse a filter given as a JSON array of [code, jt, jf, k].
pub fn parse_filter(v: &Json) -> R<Vec<(u16, u8, u8, u32)>> {
    v.as_array()
        .ok_or("filter must be a JSON array of [code, jt, jf, k]")?
        .iter()
        .map(|row| {
            let a = row.as_array().ok_or("each instruction is [code, jt, jf, k]")?;
            if a.len() != 4 {
                return Err("each instruction is [code, jt, jf, k]".into());
            }
            let g = |i: usize| a[i].as_u64().ok_or("instruction fields are numbers");
            Ok((g(0)? as u16, g(1)? as u8, g(2)? as u8, g(3)? as u32))
        })
        .collect()
}

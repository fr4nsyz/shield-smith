//! Check a BPF-LSM shield against an attack/benign spec with z3.
//!
//! Scope: verifier-bounded, single-function programs; probe-read helpers
//! 4/113/115, map lookups (contents unknown) and a few helpers with unknown
//! return values.
//! Kernel memory is one symbolic byte array shared by program and spec, so
//! both refer to the same kernel values.

use serde_json::{Value as Json, json};
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

const MAX_STEPS: usize = 100_000;

pub type Error = String;
type R<T> = Result<T, Error>;

fn lit(v: u64, w: u32) -> String {
    let m = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
    format!("(_ bv{} {})", v & m, w)
}

fn mask(w: u32) -> u64 {
    if w == 64 { u64::MAX } else { (1u64 << w) - 1 }
}

fn signed(v: u64, w: u32) -> i64 {
    let v = v & mask(w);
    if w < 64 && (v >> (w - 1)) & 1 == 1 { v as i64 - (1i64 << w) } else { v as i64 }
}

fn zext(e: &str, w_from: u32) -> String {
    format!("((_ zero_extend {}) {})", 64 - w_from, e)
}

#[derive(Clone, Debug)]
enum Val {
    C(u64),
    T(String),
}

impl Val {
    fn smt(&self, w: u32) -> String {
        match self {
            Val::C(v) => lit(*v, w),
            Val::T(t) if w == 64 => t.clone(),
            Val::T(t) => format!("((_ extract {} 0) {})", w - 1, t),
        }
    }
}

#[derive(Clone, Debug)]
enum Reg {
    Ctx(i64),
    Fp(i64),
    S(Val),
    /// Pointer from bpf_map_lookup_elem; non-NULL iff the Bool `found` holds. Contents unknown.
    MapVal(String),
}

#[derive(Clone, Debug)]
pub struct Insn {
    op: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm: i32,
    imm64: u64,
}

#[derive(Default)]
struct Sym {
    decls: Vec<String>,
    n: usize,
}

impl Sym {
    fn fresh(&mut self, prefix: &str, sort: &str) -> String {
        self.n += 1;
        let name = format!("{prefix}_{}", self.n);
        self.decls.push(format!("(declare-const {name} {sort})"));
        name
    }
}

pub fn load_prog(obj: &str, section: &str) -> R<Vec<Option<Insn>>> {
    let out = std::env::temp_dir().join(format!("shieldsmith-{}-{}.bin", std::process::id(), section.replace('/', "_")));
    let st = Command::new("llvm-objcopy")
        .args(["-O", "binary", &format!("--only-section={section}"), obj])
        .arg(&out)
        .status()
        .map_err(|e| format!("llvm-objcopy: {e}"))?;
    if !st.success() {
        return Err(format!("llvm-objcopy failed for section {section}"));
    }
    let data = std::fs::read(&out).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&out);
    if data.is_empty() {
        return Err(format!("section {section} not found or empty"));
    }
    let rd32 = |i: usize| i32::from_le_bytes(data[i..i + 4].try_into().unwrap());
    let mut insns = Vec::new();
    let mut i = 0;
    while i + 8 <= data.len() {
        let op = data[i];
        let regs = data[i + 1];
        let off = i16::from_le_bytes([data[i + 2], data[i + 3]]);
        let imm = rd32(i + 4);
        let mut ins = Insn { op, dst: regs & 0xF, src: regs >> 4, off, imm, imm64: 0 };
        if op == 0x18 {
            let imm2 = rd32(i + 12);
            ins.imm64 = (imm as u32 as u64) | ((imm2 as u32 as u64) << 32);
            insns.push(Some(ins));
            insns.push(None);
            i += 16;
        } else {
            insns.push(Some(ins));
            i += 8;
        }
    }
    Ok(insns)
}

fn alu_name(code: u8) -> R<&'static str> {
    Ok(match code {
        0x00 => "bvadd",
        0x10 => "bvsub",
        0x20 => "bvmul",
        0x30 => "bvudiv",
        0x40 => "bvor",
        0x50 => "bvand",
        0x60 => "bvshl",
        0x70 => "bvlshr",
        0x90 => "bvurem",
        0xA0 => "bvxor",
        0xC0 => "bvashr",
        _ => return Err(format!("alu op {code:#x}")),
    })
}

fn alu_const(code: u8, a: u64, b: u64, w: u32) -> R<u64> {
    let m = mask(w);
    let (a, b) = (a & m, b & m);
    let sh = (b & (w as u64 - 1)) as u32;
    Ok(match code {
        0x00 => a.wrapping_add(b) & m,
        0x10 => a.wrapping_sub(b) & m,
        0x20 => a.wrapping_mul(b) & m,
        0x30 => a.checked_div(b).unwrap_or(0),
        0x40 => a | b,
        0x50 => a & b,
        0x60 => (a << sh) & m,
        0x70 => a >> sh,
        0x90 => if b == 0 { a } else { a % b },
        0xA0 => a ^ b,
        0xC0 => ((signed(a, w) >> sh) as u64) & m,
        _ => return Err(format!("alu op {code:#x}")),
    })
}

fn alu_sym(code: u8, a: &Val, b: &Val, w: u32) -> R<Val> {
    if let (Val::C(x), Val::C(y)) = (a, b) {
        return Ok(Val::C(alu_const(code, *x, *y, w)?));
    }
    let (aa, mut bb) = (a.smt(w), b.smt(w));
    if matches!(code, 0x60 | 0x70 | 0xC0) {
        bb = format!("(bvand {bb} {})", lit(w as u64 - 1, w));
    }
    let z = lit(0, w);
    let r = match code {
        0x30 => format!("(ite (= {bb} {z}) {z} (bvudiv {aa} {bb}))"),
        0x90 => format!("(ite (= {bb} {z}) {aa} (bvurem {aa} {bb}))"),
        _ => format!("({} {aa} {bb})", alu_name(code)?),
    };
    Ok(Val::T(if w == 64 { r } else { zext(&r, 32) }))
}

enum Cmp {
    Known(bool),
    Sym(String),
}

fn cmp_sym(code: u8, a: &Val, b: &Val, w: u32) -> R<Cmp> {
    if let (Val::C(x), Val::C(y)) = (a, b) {
        let m = mask(w);
        let (x, y) = (x & m, y & m);
        let (sx, sy) = (signed(x, w), signed(y, w));
        return Ok(Cmp::Known(match code {
            0x10 => x == y,
            0x20 => x > y,
            0x30 => x >= y,
            0x40 => x & y != 0,
            0x50 => x != y,
            0x60 => sx > sy,
            0x70 => sx >= sy,
            0xA0 => x < y,
            0xB0 => x <= y,
            0xC0 => sx < sy,
            0xD0 => sx <= sy,
            _ => return Err(format!("jmp op {code:#x}")),
        }));
    }
    let (aa, bb) = (a.smt(w), b.smt(w));
    if code == 0x40 {
        return Ok(Cmp::Sym(format!("(distinct (bvand {aa} {bb}) {})", lit(0, w))));
    }
    let name = match code {
        0x10 => "=",
        0x20 => "bvugt",
        0x30 => "bvuge",
        0x50 => "distinct",
        0x60 => "bvsgt",
        0x70 => "bvsge",
        0xA0 => "bvult",
        0xB0 => "bvule",
        0xC0 => "bvslt",
        0xD0 => "bvsle",
        _ => return Err(format!("jmp op {code:#x}")),
    };
    Ok(Cmp::Sym(format!("({name} {aa} {bb})")))
}

/// Little-endian n-byte read of kernel memory, as an (8n)-bit term.
fn kload(addr: &Val, n: usize) -> String {
    let a = addr.smt(64);
    let parts: Vec<String> = (0..n).map(|i| format!("(select kmem (bvadd {a} {}))", lit(i as u64, 64))).collect();
    if n == 1 { parts[0].clone() } else { format!("(concat {})", parts.into_iter().rev().collect::<Vec<_>>().join(" ")) }
}

/// A kernel read the program made: address, success flag, pc.
type Read = (Val, String, usize);

#[derive(Clone)]
struct State {
    regs: HashMap<u8, Reg>,
    stack: HashMap<i64, String>,
    pc_conds: Vec<String>,
    trace: Vec<usize>,
    reads: Vec<Read>,
}

pub struct Path {
    conds: Vec<String>,
    r0: String,
    trace: Vec<usize>,
    reads: Vec<Read>,
}

fn size_of(op: u8) -> usize {
    match op & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    }
}

fn scalar(r: Option<&Reg>, what: &str, pc: usize) -> R<Val> {
    match r {
        Some(Reg::S(v)) => Ok(v.clone()),
        _ => Err(format!("{what} is not a scalar at {pc}")),
    }
}

fn run(insns: &[Option<Insn>], sym: &mut Sym, args: &[String]) -> R<Vec<Path>> {
    let mut done = Vec::new();
    let init = State {
        regs: HashMap::from([(1, Reg::Ctx(0)), (10, Reg::Fp(0))]),
        stack: HashMap::new(),
        pc_conds: vec![],
        trace: vec![],
        reads: vec![],
    };
    let mut work = vec![(0usize, init)];
    let mut steps = 0;
    while let Some((mut pc, mut st)) = work.pop() {
        loop {
            steps += 1;
            if steps > MAX_STEPS {
                return Err("step limit".into());
            }
            let ins = insns.get(pc).cloned().flatten().ok_or(format!("bad pc {pc}"))?;
            st.trace.push(pc);
            let (op, cls) = (ins.op, ins.op & 7);
            let (code, use_reg) = (op & 0xF0, op & 0x08 != 0);
            let (d, s) = (ins.dst, ins.src);

            if op == 0x18 {
                st.regs.insert(d, Reg::S(Val::C(ins.imm64)));
                pc += 2;
                continue;
            }

            if cls == 4 || cls == 7 {
                let w = if cls == 7 { 64 } else { 32 };
                let src = if use_reg {
                    st.regs.get(&s).cloned().ok_or(format!("read of unset r{s} at {pc}"))?
                } else {
                    Reg::S(Val::C(ins.imm as i64 as u64))
                };
                if ins.off != 0 {
                    return Err(format!("signed alu variant at {pc}"));
                }
                if code == 0xB0 {
                    let v = match src {
                        Reg::S(v) => v,
                        p if w == 64 => {
                            st.regs.insert(d, p);
                            pc += 1;
                            continue;
                        }
                        _ => return Err("mov32 of pointer".into()),
                    };
                    let nv = match (&v, w) {
                        (Val::C(c), 32) => Val::C(c & 0xFFFF_FFFF),
                        (Val::T(_), 32) => Val::T(zext(&v.smt(32), 32)),
                        _ => v,
                    };
                    st.regs.insert(d, Reg::S(nv));
                } else if code == 0x80 {
                    let v = scalar(st.regs.get(&d), "neg operand", pc)?;
                    st.regs.insert(d, Reg::S(alu_sym(0x10, &Val::C(0), &v, w)?));
                } else {
                    let dst = st.regs.get(&d).cloned().ok_or(format!("read of unset r{d} at {pc}"))?;
                    match dst {
                        Reg::Ctx(o) | Reg::Fp(o) => {
                            let k = match (&src, w, code) {
                                (Reg::S(Val::C(c)), 64, 0x00 | 0x10) => signed(*c, 64),
                                _ => return Err(format!("pointer arithmetic at {pc}")),
                            };
                            let no = if code == 0x00 { o + k } else { o - k };
                            st.regs.insert(d, if matches!(dst, Reg::Ctx(_)) { Reg::Ctx(no) } else { Reg::Fp(no) });
                        }
                        // Offset into a map value: still a map value with unknown contents.
                        Reg::MapVal(_) if w == 64 && matches!(code, 0x00 | 0x10) => {}
                        Reg::MapVal(_) => return Err(format!("map value pointer arithmetic at {pc}")),
                        Reg::S(a) => {
                            let b = match src {
                                Reg::S(b) => b,
                                _ => return Err(format!("scalar op pointer at {pc}")),
                            };
                            st.regs.insert(d, Reg::S(alu_sym(code, &a, &b, w)?));
                        }
                    }
                }
                pc += 1;
                continue;
            }

            if cls == 1 && (op & 0xE0) == 0x60 {
                let n = size_of(op);
                let base = st.regs.get(&s).cloned().ok_or(format!("read of unset r{s} at {pc}"))?;
                let v = match base {
                    Reg::Ctx(o) => {
                        let o = o + ins.off as i64;
                        if n != 8 || o % 8 != 0 || o < 0 || (o / 8) as usize > args.len() {
                            return Err(format!("ctx load at {pc}"));
                        }
                        // The slot after the hook's args is the previous BPF-LSM return value: 0 with one shield attached.
                        if (o / 8) as usize == args.len() { Val::C(0) } else { Val::T(args[(o / 8) as usize].clone()) }
                    }
                    Reg::Fp(o) => {
                        let o = o + ins.off as i64;
                        let mut bs = Vec::new();
                        for i in 0..n as i64 {
                            bs.push(st.stack.get(&(o + i)).cloned().ok_or(format!("uninitialized stack read at {pc}"))?);
                        }
                        let t = if n == 1 { bs[0].clone() } else { format!("(concat {})", bs.into_iter().rev().collect::<Vec<_>>().join(" ")) };
                        Val::T(if n == 8 { t } else { zext(&t, 8 * n as u32) })
                    }
                    Reg::MapVal(_) => {
                        let t = sym.fresh("mapval", &format!("(_ BitVec {})", 8 * n));
                        Val::T(if n == 8 { t } else { zext(&t, 8 * n as u32) })
                    }
                    Reg::S(b) => {
                        // BTF pointer deref: faults read as 0, like probe-mem loads.
                        let addr = alu_sym(0x00, &b, &Val::C(ins.off as i64 as u64), 64)?;
                        let ok = sym.fresh("ok", "Bool");
                        let t = kload(&addr, n);
                        let t = if n == 8 { t } else { zext(&t, 8 * n as u32) };
                        st.reads.push((addr, ok.clone(), pc));
                        Val::T(format!("(ite {ok} {t} {})", lit(0, 64)))
                    }
                };
                st.regs.insert(d, Reg::S(v));
                pc += 1;
                continue;
            }

            // Writes into a map value (plain or atomic) do not affect this run's verdict.
            if (cls == 2 || cls == 3) && matches!(op & 0xE0, 0x60 | 0xC0) && matches!(st.regs.get(&d), Some(Reg::MapVal(_))) {
                if op & 0xE0 == 0xC0 && ins.imm & 1 != 0 {
                    let r = if ins.imm == 0xf1 { 0 } else { s };
                    st.regs.insert(r, Reg::S(Val::T(sym.fresh("fetched", "(_ BitVec 64)"))));
                }
                pc += 1;
                continue;
            }
            if (cls == 2 || cls == 3) && (op & 0xE0) == 0x60 {
                let n = size_of(op);
                let o = match st.regs.get(&d) {
                    Some(Reg::Fp(o)) => o + ins.off as i64,
                    _ => return Err(format!("store to non-stack at {pc}")),
                };
                let v = if cls == 3 {
                    match st.regs.get(&s) {
                        Some(Reg::S(v)) => v.clone(),
                        _ => return Err("spilling pointers".into()),
                    }
                } else {
                    Val::C(ins.imm as i64 as u64)
                };
                for i in 0..n {
                    let b = match &v {
                        Val::C(c) => lit((c >> (8 * i)) & 0xFF, 8),
                        Val::T(t) => format!("((_ extract {} {}) {t})", 8 * i + 7, 8 * i),
                    };
                    st.stack.insert(o + i as i64, b);
                }
                pc += 1;
                continue;
            }

            if cls == 5 || cls == 6 {
                if op == 0x95 {
                    let r0 = scalar(st.regs.get(&0), "r0 at exit", pc)?;
                    done.push(Path { conds: st.pc_conds, r0: r0.smt(32), trace: st.trace, reads: st.reads });
                    break;
                }
                if op == 0x85 {
                    helper(ins.imm, &mut st, sym, pc)?;
                    pc += 1;
                    continue;
                }
                if code == 0x00 {
                    pc = (pc as i64 + 1 + ins.off as i64) as usize;
                    continue;
                }
                let w = if cls == 5 { 64 } else { 32 };
                let tgt = (pc as i64 + 1 + ins.off as i64) as usize;
                if let Some(Reg::MapVal(found)) = st.regs.get(&d).cloned() {
                    // NULL check on a lookup result.
                    let c = match (code, use_reg, ins.imm) {
                        (0x10, false, 0) => format!("(not {found})"),
                        (0x50, false, 0) => found.clone(),
                        _ => return Err(format!("map value pointer compare at {pc}")),
                    };
                    let mut other = st.clone();
                    other.pc_conds.push(format!("(not {c})"));
                    work.push((pc + 1, other));
                    st.pc_conds.push(c);
                    pc = tgt;
                    continue;
                }
                let a = scalar(st.regs.get(&d), "compare operand", pc)?;
                let b = if use_reg { scalar(st.regs.get(&s), "compare operand", pc)? } else { Val::C(ins.imm as i64 as u64) };
                match cmp_sym(code, &a, &b, w)? {
                    Cmp::Known(true) => pc = tgt,
                    Cmp::Known(false) => pc += 1,
                    Cmp::Sym(c) => {
                        let mut other = st.clone();
                        other.pc_conds.push(format!("(not {c})"));
                        work.push((pc + 1, other));
                        st.pc_conds.push(c);
                        pc = tgt;
                    }
                }
                continue;
            }
            return Err(format!("opcode {op:#x} at {pc}"));
        }
    }
    Ok(done)
}

/// Helpers whose return value is modeled as an unknown scalar: map update/delete,
/// ktime, trace_printk, pid_tgid, uid_gid, current_task, current_task_btf.
const OPAQUE_HELPERS: [i32; 8] = [2, 3, 5, 6, 14, 15, 35, 158];

fn helper(hid: i32, st: &mut State, sym: &mut Sym, pc: usize) -> R<()> {
    if hid == 1 {
        let found = sym.fresh("found", "Bool");
        st.regs.insert(0, Reg::MapVal(found));
        for r in 1..6 {
            st.regs.remove(&r);
        }
        return Ok(());
    }
    if OPAQUE_HELPERS.contains(&hid) {
        st.regs.insert(0, Reg::S(Val::T(sym.fresh("ret", "(_ BitVec 64)"))));
        for r in 1..6 {
            st.regs.remove(&r);
        }
        return Ok(());
    }
    // 4/113 probe_read[_kernel]: byte copy, return 0 or -errno.
    // 115 probe_read_kernel_str: same byte copy, but returns a string
    // length (>0) or -errno; modeled as an unconstrained signed value so
    // both the found and not-found branches of a name compare stay open.
    if hid != 4 && hid != 113 && hid != 115 {
        return Err(format!("helper {hid} at {pc}"));
    }
    let (dst, size, src) = (st.regs.get(&1).cloned(), st.regs.get(&2).cloned(), st.regs.get(&3).cloned());
    let (Some(Reg::Fp(d)), Some(Reg::S(Val::C(n))), Some(Reg::S(sv))) = (dst, size, src) else {
        return Err(format!("probe_read args at {pc}"));
    };
    let ok = sym.fresh("ok", "Bool");
    let s = sv.smt(64);
    for i in 0..n {
        // bpf_probe_read_kernel zeroes dst on failure.
        st.stack.insert(d + i as i64, format!("(ite {ok} (select kmem (bvadd {s} {})) {})", lit(i, 64), lit(0, 8)));
    }
    st.reads.push((sv, ok.clone(), pc));
    let err = sym.fresh("err", "(_ BitVec 64)");
    let ret = if hid == 115 {
        sym.fresh("strret", "(_ BitVec 64)")
    } else {
        format!("(ite {ok} {} {err})", lit(0, 64))
    };
    st.regs.insert(0, Reg::S(Val::T(ret)));
    for r in 1..6 {
        st.regs.remove(&r);
    }
    Ok(())
}

/// Byte offsets of struct members, computed by clang against vmlinux.h.
fn offsets(pairs: &[(String, String)], inc: &str) -> R<Vec<u64>> {
    let mut src = String::from("#include \"vmlinux.h\"\n");
    for (i, (st, mem)) in pairs.iter().enumerate() {
        src += &format!("unsigned long off_{i} = __builtin_offsetof(struct {st}, {mem});\n");
    }
    let out = pipe(Command::new("clang").args(["-target", "bpf", "-I", inc, "-w", "-x", "c", "-S", "-emit-llvm", "-o", "-", "-"]), &src)?;
    let mut got = HashMap::new();
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("@off_") {
            let idx: usize = rest.split(' ').next().unwrap_or("").parse().map_err(|_| "bad clang output")?;
            if let Some(v) = line.split("global i64 ").nth(1) {
                got.insert(idx, v.split(',').next().unwrap_or("").trim().parse::<u64>().map_err(|_| "bad offset")?);
            }
        }
    }
    (0..pairs.len()).map(|i| got.get(&i).copied().ok_or(format!("no offset for {:?}", pairs[i]))).collect()
}

fn pipe(cmd: &mut Command, input: &str) -> R<String> {
    let mut ch = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
    ch.stdin.take().unwrap().write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    let o = ch.wait_with_output().map_err(|e| e.to_string())?;
    if !o.status.success() {
        return Err(String::from_utf8_lossy(&o.stderr).into_owned());
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

struct Spec {
    defs: Vec<String>,
    field_addrs: Vec<String>,
    fields: Vec<String>,
}

fn build_spec(spec: &Json, args: &[String], inc: &str) -> R<Spec> {
    let arg_names: Vec<&str> = spec["args"].as_array().ok_or("spec.args")?.iter().filter_map(|a| a.as_str()).collect();
    let fields = spec["fields"].as_object().ok_or("spec.fields")?;
    let mut hops = Vec::new();
    for chain in fields.values() {
        for h in chain.as_array().ok_or("field chain")?.iter().skip(1) {
            hops.push((h[0].as_str().ok_or("hop struct")?.to_string(), h[1].as_str().ok_or("hop member")?.to_string()));
        }
    }
    let mut offs = offsets(&hops, inc)?.into_iter();
    let mut out = Spec { defs: vec![], field_addrs: vec![], fields: vec![] };
    for (name, chain) in fields {
        let chain = chain.as_array().unwrap();
        let root = chain[0].as_str().ok_or("field root")?;
        let ai = arg_names.iter().position(|a| *a == root).ok_or(format!("unknown arg {root}"))?;
        let mut v = Val::T(args[ai].clone());
        let hops = &chain[1..];
        for (i, h) in hops.iter().enumerate() {
            let n = h[2].as_u64().ok_or("hop size")? as usize;
            let addr = format!("(bvadd {} {})", v.smt(64), lit(offs.next().unwrap(), 64));
            out.field_addrs.push(addr.clone());
            if i + 1 < hops.len() && n != 8 {
                return Err("intermediate hop must be a pointer".into());
            }
            v = Val::T(kload(&Val::T(addr), n));
            // Pointers the spec follows (e.g. sock->sk) are assumed valid, so non-NULL.
            if i + 1 < hops.len() {
                out.defs.push(format!("(assert (distinct {} {}))", v.smt(64), lit(0, 64)));
            }
        }
        let width = hops.last().map(|h| 8 * h[2].as_u64().unwrap_or(8)).unwrap_or(64);
        out.defs.push(format!("(define-fun {name} () (_ BitVec {width}) {})", v.smt(64)));
        out.fields.push(name.clone());
    }
    // Hook arguments the kernel never passes as NULL.
    for n in spec["nonnull"].as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
        let ai = arg_names.iter().position(|a| *a == n).ok_or(format!("nonnull: unknown arg {n}"))?;
        out.defs.push(format!("(assert (distinct {} {}))", args[ai], lit(0, 64)));
    }
    out.defs.push(format!("(define-fun attack () Bool {})", spec["attack"].as_str().ok_or("spec.attack")?));
    out.defs.push(format!("(define-fun benign () Bool {})", spec["benign"].as_str().ok_or("spec.benign")?));
    Ok(out)
}

const DENY: &str = "(and (bvslt ret (_ bv0 32)) (bvsge ret (bvneg (_ bv4095 32))))";
const ALLOW: &str = "(= ret (_ bv0 32))";

fn z3(script: &str) -> R<String> {
    let mut ch = Command::new("z3").args(["-in", "-T:60"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().map_err(|e| format!("z3: {e}"))?;
    ch.stdin.take().unwrap().write_all(script.as_bytes()).map_err(|e| e.to_string())?;
    let o = ch.wait_with_output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn check(prelude: &[String], conds: &[String], r0: &str, assume: &[String], goal: &str, show: &[String]) -> R<(String, String)> {
    let mut body = prelude.to_vec();
    body.push(format!("(define-fun ret () (_ BitVec 32) {r0})"));
    for c in conds.iter().chain(assume).chain(std::iter::once(&goal.to_string())) {
        body.push(format!("(assert {c})"));
    }
    body.push("(check-sat)".into());
    if !show.is_empty() {
        body.push(format!("(get-value ({} ret))", show.join(" ")));
    }
    let out = z3(&body.join("\n"))?;
    Ok((out.lines().next().unwrap_or("").to_string(), out))
}

/// Run every check. Assumption "spec_fields_readable": reads of the spec's field addresses succeed.
pub fn verify(obj: &str, spec: &Json, inc: &str) -> R<Json> {
    let mut sym = Sym::default();
    let args: Vec<String> = spec["args"].as_array().ok_or("spec.args")?.iter()
        .map(|a| sym.fresh(a.as_str().unwrap_or("arg"), "(_ BitVec 64)")).collect();
    let insns = load_prog(obj, spec["hook"].as_str().ok_or("spec.hook")?)?;
    let paths = run(&insns, &mut sym, &args)?;
    let sp = build_spec(spec, &args, inc)?;
    let mut prelude = vec!["(set-logic QF_ABV)".to_string(), "(declare-const kmem (Array (_ BitVec 64) (_ BitVec 8)))".to_string()];
    prelude.extend(sym.decls.iter().cloned());
    prelude.extend(sp.defs.iter().cloned());
    let show: Vec<String> = args.iter().chain(&sp.fields).cloned().collect();

    let assumptions = |name: &str, p: &Path| -> Vec<String> {
        if name == "none" {
            return vec![];
        }
        p.reads.iter().map(|(a, ok, _)| {
            let a = a.smt(64);
            if sp.field_addrs.len() > 1 {
                let ors: Vec<String> = sp.field_addrs.iter().map(|fa| format!("(= {a} {fa})")).collect();
                format!("(=> (or {}) {ok})", ors.join(" "))
            } else {
                format!("(=> (= {a} {}) {ok})", sp.field_addrs[0])
            }
        }).collect()
    };

    let mut results = Vec::new();
    for aname in ["none", "spec_fields_readable"] {
        let obligations = [
            ("attack_denied", "attack", format!("(not {DENY})")),
            ("benign_allowed", "benign", format!("(not {ALLOW})")),
            ("ret_valid", "true", format!("(not (or {ALLOW} {DENY}))")),
        ];
        for (oname, pre, neg) in obligations {
            let (mut status, mut cex) = ("proved", Json::Null);
            for p in &paths {
                let (r, out) = check(&prelude, &p.conds, &p.r0, &assumptions(aname, p), &format!("(and {pre} {neg})"), &show)?;
                if r == "sat" {
                    status = "refuted";
                    cex = json!({"path": p.trace, "model": out});
                    break;
                }
                if r != "unsat" {
                    status = "unknown";
                    cex = json!({"z3": out});
                    break;
                }
            }
            results.push(json!({"assume": aname, "obligation": oname, "status": status, "cex": cex}));
        }
        for (vname, goal) in [("attack_sat", "attack"), ("benign_sat", "benign"), ("deny_path_exists", DENY), ("allow_path_exists", ALLOW)] {
            let mut sat = false;
            for p in &paths {
                if check(&prelude, &p.conds, &p.r0, &assumptions(aname, p), goal, &[])?.0 == "sat" {
                    sat = true;
                    break;
                }
            }
            results.push(json!({"assume": aname, "obligation": vname, "status": if sat { "ok" } else { "FAILED" }}));
        }
        let disjoint = check(&prelude, &[], &lit(0, 32), &[], "(and attack benign)", &[])?.0 == "unsat";
        results.push(json!({"assume": aname, "obligation": "attack_benign_disjoint", "status": if disjoint { "ok" } else { "FAILED" }}));
    }
    Ok(json!({"object": obj, "paths": paths.len(), "results": results}))
}

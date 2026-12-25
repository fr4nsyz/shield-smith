//! Check a BPF-LSM shield against an attack/benign spec with z3.
//!
//! Scope: verifier-bounded, single-function programs; probe-read helpers
//! 4/113/115, and a few helpers with unknown return values. Each map is
//! modeled concretely as its own pair of z3 arrays, so lookup/update/delete
//! reason about real map state; a spec may state a precondition over one of
//! them and over the current thread id.
//! Kernel memory is one symbolic byte array shared by program and spec, so
//! both refer to the same kernel values.

pub mod btf;
pub mod elf;
pub mod seccomp;
pub mod translate;

use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    /// Address of the named map, from a relocated ld_imm64.
    Map(String),
    /// Pointer from bpf_map_lookup_elem for key `key`, at byte `off` into the
    /// value; non-NULL iff `found`. A load at offset 0 reads the concrete
    /// 8-byte value; any other offset is treated as unknown.
    MapVal { map: String, found: String, key: String, off: i64 },
}

#[derive(Clone, Debug)]
pub struct Insn {
    op: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm: i32,
    imm64: u64,
    /// Name of the map this ld_imm64 loads the address of.
    map: Option<String>,
    /// Field whose offset libbpf writes into this immediate. Set only when the
    /// analysis is to hold for every struct layout.
    field: Option<String>,
}

impl Insn {
    fn imm_val(&self, imm: u64) -> Val {
        self.field.as_deref().map_or(Val::C(imm), |f| Val::T(offset_name(f)))
    }
}

/// The unknown offset of "struct.member", the same for program and spec.
fn offset_name(field: &str) -> String {
    format!("|off:{field}|")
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
    let o = elf::Object::read(obj)?;
    let (idx, sec) = o.program(section)?;
    let data = &sec.data;
    if data.len() % 8 != 0 {
        return Err(format!("section {section} is not a whole number of instructions"));
    }
    let mut maps = HashMap::new();
    for r in o.relocs(idx)? {
        // Calls into other code, globals and kernel symbols all arrive as
        // relocations. Their immediates mean nothing before linking.
        if r.target != ".maps" {
            return Err(format!("unsupported reference to {} {} at {}", r.target, r.symbol, r.at / 8));
        }
        maps.insert(r.at as usize, r.symbol);
    }
    let rd32 = |i: usize| i32::from_le_bytes(data[i..i + 4].try_into().unwrap());
    let mut insns = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let op = data[i];
        let regs = data[i + 1];
        let off = i16::from_le_bytes([data[i + 2], data[i + 3]]);
        let imm = rd32(i + 4);
        let mut ins = Insn { op, dst: regs & 0xF, src: regs >> 4, off, imm, imm64: 0, map: maps.remove(&i), field: None };
        if op == 0x18 {
            if i + 16 > data.len() {
                return Err("truncated ld_imm64".into());
            }
            ins.imm64 = (imm as u32 as u64) | ((rd32(i + 12) as u32 as u64) << 32);
            insns.push(Some(ins));
            insns.push(None);
            i += 16;
        } else {
            insns.push(Some(ins));
            i += 8;
        }
    }
    if !maps.is_empty() {
        return Err("map relocation outside an instruction".into());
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
    /// Per map, two array terms over 64-bit keys: `present` (is the key set)
    /// and `value` (its 8-byte value). Maps are never merged: a merged model
    /// would find in one map what the program stored in another.
    maps: BTreeMap<String, (String, String)>,
    /// Maps this path made an atomic BPF_NOEXIST claim in.
    claims: BTreeSet<String>,
}

/// Read `n` stack bytes at `o` as an (8n)-bit term, or None if any is unset.
fn stack_term(stack: &HashMap<i64, String>, o: i64, n: usize) -> Option<String> {
    let mut bs = Vec::new();
    for i in 0..n as i64 {
        bs.push(stack.get(&(o + i))?.clone());
    }
    Some(if n == 1 { bs[0].clone() } else { format!("(concat {})", bs.into_iter().rev().collect::<Vec<_>>().join(" ")) })
}

pub struct Path {
    conds: Vec<String>,
    r0: String,
    trace: Vec<usize>,
    reads: Vec<Read>,
    claims: BTreeSet<String>,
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

fn maps_used(insns: &[Option<Insn>]) -> Vec<String> {
    let mut m: Vec<String> = insns.iter().flatten().filter_map(|i| i.map.clone()).collect();
    m.sort();
    m.dedup();
    m
}

/// The 64-bit term whose bytes these are, if they were stored together. A
/// pointer filled from the stack is then still known to be that pointer.
fn whole(bytes: &[String]) -> Option<String> {
    let t = bytes.first()?.strip_prefix("((_ extract 7 0) ")?.strip_suffix(')')?;
    (bytes.len() == 8 && (0..8).all(|i| bytes[i] == format!("((_ extract {} {}) {t})", 8 * i + 7, 8 * i))).then(|| t.to_string())
}

/// `pointers` are the hook arguments the kernel verifier takes to be non-NULL.
/// `spec_map` is the map whose pre-invocation state the spec's `map_present`
/// and `map_value` describe.
fn run(insns: &[Option<Insn>], sym: &mut Sym, args: &[String], pointers: &[String], spec_map: Option<&str>) -> R<Vec<Path>> {
    let mut done = Vec::new();
    // Always declared, so a spec may refer to them whatever the program reads.
    for d in ["map_present (Array (_ BitVec 64) Bool)", "map_value (Array (_ BitVec 64) (_ BitVec 64))",
              "self_tid (_ BitVec 64)", "cur_uid_gid (_ BitVec 64)"] {
        sym.decls.push(format!("(declare-const {d})"));
    }
    let mut maps = BTreeMap::new();
    for m in maps_used(insns) {
        let pair = if spec_map == Some(&m) {
            ("map_present".into(), "map_value".into())
        } else {
            (sym.fresh("other_present", "(Array (_ BitVec 64) Bool)"), sym.fresh("other_value", "(Array (_ BitVec 64) (_ BitVec 64))"))
        };
        maps.insert(m, pair);
    }
    let init = State {
        regs: HashMap::from([(1, Reg::Ctx(0)), (10, Reg::Fp(0))]),
        stack: HashMap::new(),
        pc_conds: vec![],
        trace: vec![],
        reads: vec![],
        maps,
        claims: BTreeSet::new(),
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
                if s != 0 {
                    return Err(format!("ld_imm64 pseudo source {s} at {pc}"));
                }
                let v = Reg::S(ins.imm_val(ins.imm64));
                st.regs.insert(d, ins.map.map(Reg::Map).unwrap_or(v));
                pc += 2;
                continue;
            }

            if cls == 4 || cls == 7 {
                let w = if cls == 7 { 64 } else { 32 };
                let src = if use_reg {
                    st.regs.get(&s).cloned().ok_or(format!("read of unset r{s} at {pc}"))?
                } else {
                    Reg::S(ins.imm_val(ins.imm as i64 as u64))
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
                        // Offset into a map value: track the byte offset.
                        Reg::MapVal { map, found, key, off } if w == 64 && matches!(code, 0x00 | 0x10) => {
                            let k = match &src {
                                Reg::S(Val::C(c)) => signed(*c, 64),
                                _ => return Err(format!("non-constant map value offset at {pc}")),
                            };
                            let no = if code == 0x00 { off + k } else { off - k };
                            st.regs.insert(d, Reg::MapVal { map, found, key, off: no });
                        }
                        Reg::MapVal { .. } | Reg::Map(_) => return Err(format!("map pointer arithmetic at {pc}")),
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
                    Reg::Ctx(moved) if moved != 0 => return Err(format!("load through a changed ctx at {pc}, which the kernel refuses")),
                    Reg::Ctx(_) => {
                        let o = ins.off as i64;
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
                        let t = match whole(&bs) {
                            Some(t) => t,
                            None if n == 1 => bs[0].clone(),
                            None => format!("(concat {})", bs.into_iter().rev().collect::<Vec<_>>().join(" ")),
                        };
                        Val::T(if n == 8 { t } else { zext(&t, 8 * n as u32) })
                    }
                    Reg::Map(_) => return Err(format!("load from a map descriptor at {pc}")),
                    Reg::MapVal { map, key, off, .. } => {
                        if n == 8 && off + ins.off as i64 == 0 {
                            Val::T(format!("(select {} {key})", st.maps[&map].1))
                        } else {
                            let t = sym.fresh("mapval", &format!("(_ BitVec {})", 8 * n));
                            Val::T(if n == 8 { t } else { zext(&t, 8 * n as u32) })
                        }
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

            // Writes into a map value (plain or atomic). We do not track which
            // byte is written, so the value at that key becomes unknown.
            if (cls == 2 || cls == 3) && matches!(op & 0xE0, 0x60 | 0xC0) {
                if let Some(Reg::MapVal { map, key, .. }) = st.regs.get(&d).cloned() {
                    let fresh = sym.fresh("stored", "(_ BitVec 64)");
                    let v = &mut st.maps.get_mut(&map).unwrap().1;
                    *v = format!("(store {v} {key} {fresh})");
                    if op & 0xE0 == 0xC0 && ins.imm & 1 != 0 {
                        let r = if ins.imm == 0xf1 { 0 } else { s };
                        st.regs.insert(r, Reg::S(Val::T(sym.fresh("fetched", "(_ BitVec 64)"))));
                    }
                    pc += 1;
                    continue;
                }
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
                    done.push(Path { conds: st.pc_conds, r0: r0.smt(32), trace: st.trace, reads: st.reads, claims: st.claims });
                    break;
                }
                if op == 0x85 {
                    // Calls to the object's own functions (1) and kfuncs (2) put
                    // something other than a helper number in imm.
                    if s != 0 {
                        return Err(format!("non-helper call at {pc}"));
                    }
                    helper(ins.imm, &mut st, sym, args, pc)?;
                    pc += 1;
                    continue;
                }
                if code == 0x00 {
                    if cls == 6 {
                        return Err(format!("long jump at {pc}"));
                    }
                    pc = (pc as i64 + 1 + ins.off as i64) as usize;
                    continue;
                }
                let w = if cls == 5 { 64 } else { 32 };
                let tgt = (pc as i64 + 1 + ins.off as i64) as usize;
                if let Some(Reg::MapVal { found, .. }) = st.regs.get(&d).cloned() {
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
                let mut cond = cmp_sym(code, &a, &b, w)?;
                // The kernel verifier may delete this test of a hook argument,
                // so a NULL there can go either way.
                if let (0x10 | 0x50, (Val::T(p), Val::C(0)) | (Val::C(0), Val::T(p))) = (code, (&a, &b)) {
                    if pointers.contains(p) {
                        let null = format!("(and {} (= {p} {}))", sym.fresh("tested", "Bool"), lit(0, 64));
                        cond = Cmp::Sym(if code == 0x10 { null } else { format!("(not {null})") });
                    }
                }
                match cond {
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

/// Helpers whose return value is modeled as an unknown scalar:
/// ktime, trace_printk, current_task, current_task_btf.
const OPAQUE_HELPERS: [i32; 4] = [5, 6, 35, 158];

/// The 64-bit key a map helper operates on: the 8 bytes at the key pointer
/// (r2, a stack slot). Unknown if we cannot read it, which stays sound.
fn map_key(st: &State, sym: &mut Sym) -> String {
    match st.regs.get(&2) {
        Some(Reg::Fp(o)) => stack_term(&st.stack, *o, 8),
        _ => None,
    }
    .unwrap_or_else(|| sym.fresh("key", "(_ BitVec 64)"))
}

fn clear_args(st: &mut State) {
    for r in 1..6 {
        st.regs.remove(&r);
    }
}

fn helper(hid: i32, st: &mut State, sym: &mut Sym, args: &[String], pc: usize) -> R<()> {
    // pid_tgid and uid_gid: stable within the invocation, referable from the spec.
    if hid == 14 || hid == 15 {
        st.regs.insert(0, Reg::S(Val::T(if hid == 14 { "self_tid" } else { "cur_uid_gid" }.into())));
        clear_args(st);
        return Ok(());
    }
    let map = match st.regs.get(&1) {
        Some(Reg::Map(m)) => Some(m.clone()),
        _ => None,
    };
    let known = |m: Option<String>| m.ok_or_else(|| format!("map helper {hid} on an unknown map at {pc}"));
    // map_lookup_elem: pointer non-NULL iff the key is present.
    if hid == 1 {
        let map = known(map)?;
        let key = map_key(st, sym);
        let found = format!("(select {} {key})", st.maps[&map].0);
        st.regs.insert(0, Reg::MapVal { map, found, key, off: 0 });
        clear_args(st);
        return Ok(());
    }
    // map_update_elem(map, key, value, flags). flags: 0 ANY, 1 NOEXIST, 2 EXIST.
    if hid == 2 {
        let map = known(map)?;
        let (present, value) = st.maps[&map].clone();
        let flags = match st.regs.get(&4) {
            Some(Reg::S(Val::C(f))) => Some(*f),
            _ => None,
        };
        let newval = match st.regs.get(&3) {
            Some(Reg::Fp(o)) => stack_term(&st.stack, *o, 8),
            _ => None,
        };
        match (flags, newval) {
            (Some(flags), Some(newval)) if flags <= 2 => {
                let key = map_key(st, sym);
                let here = format!("(select {present} {key})"); // present before
                let eexist = lit((-17i64) as u64, 64);
                let enoent = lit((-2i64) as u64, 64);
                let set_p = format!("(store {present} {key} true)");
                let set_v = format!("(store {value} {key} {newval})");
                if flags == 1 {
                    st.claims.insert(map.clone());
                }
                let (ret, pres, val) = match flags {
                    1 => (
                        Val::T(format!("(ite {here} {eexist} {})", lit(0, 64))),
                        set_p,
                        format!("(ite {here} {value} {set_v})"),
                    ),
                    2 => (
                        Val::T(format!("(ite {here} {} {enoent})", lit(0, 64))),
                        present.clone(),
                        format!("(ite {here} {set_v} {value})"),
                    ),
                    // BPF_ANY always succeeds: a concrete 0, so the caller's
                    // success test folds instead of forking an infeasible path.
                    _ => (Val::C(0), set_p, set_v),
                };
                st.maps.insert(map, (pres, val));
                st.regs.insert(0, Reg::S(ret));
            }
            _ => return Err(format!("map update with unknown flags or value at {pc}")),
        }
        clear_args(st);
        return Ok(());
    }
    // map_delete_elem: clear the key; 0 if it was present, else -ENOENT.
    if hid == 3 {
        let map = known(map)?;
        let key = map_key(st, sym);
        let present = &mut st.maps.get_mut(&map).unwrap().0;
        let here = format!("(select {present} {key})");
        *present = format!("(store {present} {key} false)");
        let ret = format!("(ite {here} {} {})", lit(0, 64), lit((-2i64) as u64, 64));
        st.regs.insert(0, Reg::S(Val::T(ret)));
        clear_args(st);
        return Ok(());
    }
    if OPAQUE_HELPERS.contains(&hid) {
        st.regs.insert(0, Reg::S(Val::T(sym.fresh("ret", "(_ BitVec 64)"))));
        clear_args(st);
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
    // A copy of a hook argument, taken from the kernel stack, so it cannot
    // fault. The kernel verifier treats the copy as a plain number.
    if let (Some(Reg::Fp(d)), Some(Reg::S(Val::C(8))), Some(Reg::Ctx(o)), 4 | 113) = (&dst, &size, &src, hid) {
        let arg = args.get(*o as usize / 8).filter(|_| *o >= 0 && o % 8 == 0).ok_or(format!("ctx copy at {pc}"))?;
        let copy = sym.fresh("copy", "(_ BitVec 64)");
        sym.decls.push(format!("(assert (= {copy} {arg}))"));
        for i in 0..8 {
            st.stack.insert(d + i, format!("((_ extract {} {}) {copy})", 8 * i + 7, 8 * i));
        }
        st.regs.insert(0, Reg::S(Val::C(0)));
        clear_args(st);
        return Ok(());
    }
    let (Some(Reg::Fp(d)), Some(Reg::S(Val::C(n))), Some(Reg::S(sv))) = (dst, size, src) else {
        return Err(format!("probe_read args at {pc}"));
    };
    let ok = sym.fresh("ok", "Bool");
    let s = sv.smt(64);
    let mut nul = vec![];
    for i in 0..n {
        let mut b = format!("(select kmem (bvadd {s} {}))", lit(i, 64));
        if hid == 115 {
            // The string copy stops at the first NUL and always terminates;
            // what follows the NUL in dst is not the source's bytes.
            let raw = b.clone();
            if i + 1 == n {
                b = lit(0, 8);
            }
            if !nul.is_empty() {
                b = format!("(ite (or {} false) {} {b})", nul.join(" "), sym.fresh("tail", "(_ BitVec 8)"));
            }
            nul.push(format!("(= {raw} {})", lit(0, 8)));
        }
        // Both helpers zero dst on failure.
        st.stack.insert(d + i as i64, format!("(ite {ok} {b} {})", lit(0, 8)));
    }
    st.reads.push((sv, ok.clone(), pc));
    // The only two errors copy_from_kernel_nofault returns: -EFAULT, -ERANGE.
    let err = format!("(ite {} {} {})", sym.fresh("range", "Bool"), lit(-34i64 as u64, 64), lit(-14i64 as u64, 64));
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
    offsets: Vec<String>,
    defs: Vec<String>,
    field_addrs: Vec<String>,
    fields: Vec<String>,
}

fn build_spec(spec: &Json, args: &[String], inc: &str, any_layout: bool) -> R<Spec> {
    let arg_names: Vec<&str> = spec["args"].as_array().ok_or("spec.args")?.iter().filter_map(|a| a.as_str()).collect();
    let fields = spec["fields"].as_object().ok_or("spec.fields")?;
    let mut hops = Vec::new();
    for chain in fields.values() {
        for h in chain.as_array().ok_or("field chain")?.iter().skip(1) {
            hops.push((h[0].as_str().ok_or("hop struct")?.to_string(), h[1].as_str().ok_or("hop member")?.to_string()));
        }
    }
    let offs: Vec<String> = if any_layout {
        hops.iter().map(|(st, mem)| offset_name(&format!("{st}.{mem}"))).collect()
    } else {
        offsets(&hops, inc)?.into_iter().map(|o| lit(o, 64)).collect()
    };
    let mut offs = offs.into_iter();
    let mut out = Spec { offsets: if any_layout { offs.as_slice().to_vec() } else { vec![] }, defs: vec![], field_addrs: vec![], fields: vec![] };
    for (name, chain) in fields {
        let chain = chain.as_array().unwrap();
        let root = chain[0].as_str().ok_or("field root")?;
        let ai = arg_names.iter().position(|a| *a == root).ok_or(format!("unknown arg {root}"))?;
        let mut v = Val::T(args[ai].clone());
        let hops = &chain[1..];
        for (i, h) in hops.iter().enumerate() {
            let n = h[2].as_u64().ok_or("hop size")? as usize;
            let addr = format!("(bvadd {} {})", v.smt(64), offs.next().unwrap());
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
    // [name, sort, body]: definitions a compiled specification brings along.
    for d in spec["define"].as_array().into_iter().flatten() {
        let [Some(n), Some(sort), Some(body)] = [d[0].as_str(), d[1].as_str(), d[2].as_str()] else {
            return Err("spec.define".into());
        };
        out.defs.push(format!("(define-fun {n} () {sort} {body})"));
        if sort != "Bool" {
            out.fields.push(n.into());
        }
    }
    out.defs.push(format!("(define-fun attack () Bool {})", spec["attack"].as_str().ok_or("spec.attack")?));
    out.defs.push(format!("(define-fun benign () Bool {})", spec["benign"].as_str().ok_or("spec.benign")?));
    Ok(out)
}

const DENY: &str = "(and (bvslt ret (_ bv0 32)) (bvsge ret (bvneg (_ bv4095 32))))";
const ALLOW: &str = "(= ret (_ bv0 32))";

/// Limits z3 processes to one per core, however many checks run at once.
struct Slot;

static RUNNING: (std::sync::Mutex<usize>, std::sync::Condvar) = (std::sync::Mutex::new(0), std::sync::Condvar::new());

impl Slot {
    fn take() -> Slot {
        let max = std::thread::available_parallelism().map_or(1, |n| n.get());
        let mut n = RUNNING.1.wait_while(RUNNING.0.lock().unwrap(), |n| *n >= max).unwrap();
        *n += 1;
        Slot
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        *RUNNING.0.lock().unwrap() -= 1;
        RUNNING.1.notify_one();
    }
}

/// z3's output for a script. Only an exact "unsat" may discharge a proof.
pub fn z3(script: &str) -> R<String> {
    let _slot = Slot::take();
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

/// Runs `f` over `items` on up to one thread per core; results keep their order.
fn parallel<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> R<U> + Sync) -> R<Vec<U>> {
    use std::sync::{Mutex, atomic::{AtomicUsize, Ordering}};
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, R<U>)>> = Mutex::new(vec![]);
    let n = std::thread::available_parallelism().map_or(1, |n| n.get()).min(items.len());
    std::thread::scope(|sc| {
        for _ in 0..n {
            sc.spawn(|| while let Some((i, x)) = { let i = next.fetch_add(1, Ordering::Relaxed); items.get(i).map(|x| (i, x)) } {
                let r = f(x);
                out.lock().unwrap().push((i, r));
            });
        }
    });
    let mut v = out.into_inner().unwrap();
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|x| x.1).collect()
}

/// A program's paths together with the spec, ready for queries.
struct Model {
    /// Paths before unreachable ones were dropped.
    walked: usize,
    paths: Vec<Path>,
    sp: Spec,
    prelude: Vec<String>,
    show: Vec<String>,
    maps: Vec<String>,
}

/// With `any_layout`, relocated field offsets are unknowns shared by program and
/// spec instead of this build's numbers, so results hold for every struct layout.
fn model(obj: &str, spec: &Json, inc: &str, any_layout: bool) -> R<Model> {
    let mut sym = Sym::default();
    let args: Vec<String> = spec["args"].as_array().ok_or("spec.args")?.iter()
        .map(|a| sym.fresh(a.as_str().unwrap_or("arg"), "(_ BitVec 64)")).collect();
    // A spec that does not say which arguments are pointers gets the stricter
    // treatment for all of them.
    let pointers: Vec<String> = spec["args"].as_array().into_iter().flatten().zip(&args)
        .filter(|(a, _)| spec["pointers"].as_array().is_none_or(|p| p.contains(a))).map(|(_, s)| s.clone()).collect();
    let section = spec["hook"].as_str().ok_or("spec.hook")?;
    let mut insns = load_prog(obj, section)?;
    if any_layout {
        let o = elf::Object::read(obj)?;
        for r in o.core_relocs(section)? {
            // Only immediates of arithmetic and moves; elsewhere the offset
            // stays a number, which can only make a proof fail.
            if let Some(i) = insns.get_mut(r.at / 8).and_then(|i| i.as_mut()).filter(|i| matches!(i.op & 0xf, 0x4 | 0x7) || i.op == 0x18) {
                i.field = Some(o.core_field(&r)?);
            }
        }
    }
    let maps = maps_used(&insns);
    // The author of a lock shield chooses its map names. The slot the spec
    // describes is the one the shield claims.
    let claimed = if maps.len() > 1 && spec["map"].is_null() && spec["pattern"] == "lock" {
        let claims: BTreeSet<String> = run(&insns, &mut Sym::default(), &args, &pointers, None)?.into_iter().flat_map(|p| p.claims).collect();
        if claims.len() > 1 {
            return Err(format!("the program claims slots in more than one map: {}", claims.into_iter().collect::<Vec<_>>().join(", ")));
        }
        claims.into_iter().next()
    } else {
        None
    };
    let spec_map = match (spec["map"].as_str().or(claimed.as_deref()), &maps[..]) {
        (Some(m), _) if maps.iter().any(|x| x == m) => Some(m),
        (Some(m), _) => return Err(format!("the program does not use map {m}, which the spec describes")),
        (None, [one]) => Some(one.as_str()),
        (None, []) => None,
        (None, _) if spec["pattern"] != "lock" && ["attack", "benign"].iter().any(|k| spec[*k].as_str().is_some_and(|e| e.contains("map_"))) => {
            return Err(format!("the spec must say which map it describes: {}", maps.join(", ")));
        }
        (None, _) => None,
    };
    let paths = run(&insns, &mut sym, &args, &pointers, spec_map)?;
    let sp = build_spec(spec, &args, inc, any_layout)?;
    let mut unknown: Vec<String> = insns.iter().flatten().filter_map(|i| i.field.as_deref().map(offset_name)).chain(sp.offsets.iter().cloned()).collect();
    unknown.sort();
    unknown.dedup();
    for u in unknown {
        sym.decls.push(format!("(declare-const {u} (_ BitVec 64))"));
        sym.decls.push(format!("(assert (bvult {u} {}))", lit(1 << 16, 64)));
    }
    let mut prelude = vec!["(set-logic QF_ABV)".to_string(), "(declare-const kmem (Array (_ BitVec 64) (_ BitVec 8)))".to_string()];
    prelude.extend(sym.decls.iter().cloned());
    prelude.extend(sp.defs.iter().cloned());
    let show: Vec<String> = args.iter().chain(&sp.fields).cloned().collect();
    // A path whose conditions contradict each other is never taken, so it
    // cannot affect any obligation. Unknown counts as reachable.
    let walked = paths.len();
    let reach = parallel(&paths, |p| check(&prelude, &p.conds, &p.r0, &[], "true", &[]))?;
    let paths = paths.into_iter().zip(reach).filter(|(_, r)| r.0 != "unsat").map(|x| x.0).collect();
    Ok(Model { walked, paths, sp, prelude, show, maps })
}

/// The pointers a spec takes to be non-NULL: arguments, and those it follows.
fn never_null(spec: &Json) -> Vec<String> {
    let mut out: Vec<String> = spec["nonnull"].as_array().into_iter().flatten().filter_map(|a| a.as_str().map(String::from)).collect();
    for chain in spec["fields"].as_object().into_iter().flatten().filter_map(|f| f.1.as_array()) {
        let mut name = chain.first().and_then(|r| r.as_str()).unwrap_or("?").to_string();
        for hop in chain.iter().skip(1).take(chain.len().saturating_sub(2)) {
            name += &format!("->{}", hop[1].as_str().unwrap_or("?"));
            out.push(name.clone());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// What every result of this checker takes for granted, as (id, critical,
/// statement). Critical ones can hide a real bypass, so a person must accept
/// them before a shield that relies on them counts as verified.
fn assumptions_of(maps: &[String], spec: &Json) -> Json {
    let pointers = format!("the kernel never passes or stores NULL for: {}", never_null(spec).join(", "));
    let mut out = vec![
        ("fields_relocated", false, "libbpf rewrites field offsets so each access reads the same named field on the running kernel"),
        ("memory_stable", true, "kernel memory does not change between two reads in one invocation, nor between the check and the use"),
        ("pointers_nonnull", true, pointers.as_str()),
        ("single_shield", false, "no other BPF-LSM program is attached to the same hook"),
    ];
    if !maps.is_empty() {
        out.push(("map_never_full", true, "map updates never fail for lack of space or memory; a full map can make a claim fail and open the shield"));
        out.push(("map_is_hash_u64", true, "every map used is a hash map with 8-byte keys"));
    }
    let own = spec["assumptions"].as_array().into_iter().flatten().cloned();
    out.iter().map(|(i, c, s)| json!({"id": i, "critical": c, "statement": s})).chain(own).collect()
}

/// An obligation over many paths: any "sat" refutes it, and only all-"unsat" proves it.
fn verdict_of(paths: &[&Path], answers: &[(String, String)]) -> (&'static str, Json) {
    if let Some(i) = answers.iter().position(|a| a.0 == "sat") {
        return ("refuted", json!({"path": paths[i].trace, "model": answers[i].1}));
    }
    match answers.iter().find(|a| a.0 != "unsat") {
        Some(a) => ("unknown", json!({"z3": a.1})),
        None => ("proved", Json::Null),
    }
}

/// Whether some path can do it: any "sat" shows it, and only all-"unsat" refutes it.
fn exists(answers: &[(String, String)]) -> &'static str {
    if answers.iter().any(|a| a.0 == "sat") {
        "ok"
    } else if answers.iter().all(|a| a.0 == "unsat") {
        "FAILED"
    } else {
        "unknown"
    }
}

/// Run every check. Assumption "spec_fields_readable": reads of the spec's field addresses succeed.
pub fn verify(obj: &str, spec: &Json, inc: &str) -> R<Json> {
    let Model { walked, paths, sp, prelude, show, maps } = model(obj, spec, inc, false)?;

    let assumptions = |name: &str, p: &Path| -> Vec<String> {
        if name == "none" || sp.field_addrs.is_empty() {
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

    // A lock-pattern shield guards only the sockets its classifier selects, so
    // "attack_denied" is a property of the paths that actually take the atomic
    // claim, not of paths that return early (wrong family, not an alg socket).
    let is_lock = spec.get("pattern").and_then(|p| p.as_str()) == Some("lock");
    let claim_paths = paths.iter().filter(|p| !p.claims.is_empty()).count();

    let mut results = Vec::new();
    for aname in ["none", "spec_fields_readable"] {
        let obligations = [
            ("attack_denied", "attack", format!("(not {DENY})")),
            ("benign_allowed", "benign", format!("(not {ALLOW})")),
            ("ret_valid", "true", format!("(not (or {ALLOW} {DENY}))")),
        ];
        for (oname, pre, neg) in obligations {
            // For a lock, attack_denied ranges over the claim paths only. Guard
            // against vacuity: the attack must be satisfiable on some feasible
            // claim path, else "proved" would be empty (no claim, or claim
            // unreachable under the attack).
            if oname == "attack_denied" && is_lock {
                let claims: Vec<&Path> = paths.iter().filter(|p| !p.claims.is_empty()).collect();
                let feasible = exists(&parallel(&claims, |p| check(&prelude, &p.conds, &p.r0, &assumptions(aname, p), "attack", &[]))?);
                if feasible != "ok" {
                    results.push(json!({"assume": aname, "obligation": oname, "status": feasible,
                        "cex": json!({"reason": "no BPF_NOEXIST claim path was shown to satisfy the attack"})}));
                    continue;
                }
            }
            // On a lock, a path that claims nothing is not a lock failure.
            let relevant: Vec<&Path> = paths.iter().filter(|p| oname != "attack_denied" || !is_lock || !p.claims.is_empty()).collect();
            let answers = parallel(&relevant, |p| {
                check(&prelude, &p.conds, &p.r0, &assumptions(aname, p), &format!("(and {pre} {neg})"), &show)
            })?;
            let (status, cex) = verdict_of(&relevant, &answers);
            results.push(json!({"assume": aname, "obligation": oname, "status": status, "cex": cex}));
        }
        for (vname, goal) in [("attack_sat", "attack"), ("benign_sat", "benign"), ("deny_path_exists", DENY), ("allow_path_exists", ALLOW)] {
            let status = exists(&parallel(&paths, |p| check(&prelude, &p.conds, &p.r0, &assumptions(aname, p), goal, &[]))?);
            results.push(json!({"assume": aname, "obligation": vname, "status": status}));
        }
        let disjoint = match check(&prelude, &[], &lit(0, 32), &[], "(and attack benign)", &[])?.0.as_str() {
            "unsat" => "ok",
            "sat" => "FAILED",
            _ => "unknown",
        };
        results.push(json!({"assume": aname, "obligation": "attack_benign_disjoint", "status": disjoint}));
    }
    if is_lock {
        results.extend(lock_pattern_proof()?);
    }
    Ok(json!({"object": obj, "paths": walked, "reachable_paths": paths.len(), "claim_paths": claim_paths, "maps": maps, "assumptions": assumptions_of(&maps, spec), "results": results}))
}

/// Prove the per-object single-entry (lock) pattern once, independent of any
/// shield: two distinct threads contending on one key, with the atomic
/// BPF_NOEXIST update as the kernel provides it (one of two concurrent updates
/// succeeds, the other gets -EEXIST), over every interleaving.
///
/// A claim is: update(key, me, NOEXIST); on -EEXIST, look up the owner and
/// enter only if it is us. "Entered" means the thread was let into the guarded
/// region (claimed the slot or already owned it).
fn lock_pattern_proof() -> R<Vec<Json>> {
    // Interleaving: `first` runs its atomic update before `second`. The slot is
    // present after the first update either way (success sets it, failure means
    // it was already present), so the second update always gets -EEXIST.
    let model = "\
(declare-const t1 (_ BitVec 64))
(declare-const t2 (_ BitVec 64))
(declare-const p0 Bool)
(declare-const owner0 (_ BitVec 64))
(declare-const t1_first Bool)
(define-fun fme () (_ BitVec 64) (ite t1_first t1 t2))
(define-fun sme () (_ BitVec 64) (ite t1_first t2 t1))
(define-fun f_succ () Bool (not p0))
(define-fun owner1 () (_ BitVec 64) (ite f_succ fme owner0))
(define-fun entered_first () Bool (or f_succ (= owner0 fme)))
(define-fun entered_second () Bool (= owner1 sme))
(define-fun e1 () Bool (ite t1_first entered_first entered_second))
(define-fun e2 () Bool (ite t1_first entered_second entered_first))";
    let obligations = [
        // Two distinct threads can never both be inside the guarded region.
        ("mutual_exclusion", "(and (distinct t1 t2) e1 e2)"),
        // On a free slot exactly one of two contenders gets in (no deadlock).
        ("no_deadlock_on_free_slot", "(and (not p0) (distinct t1 t2) (not e1) (not e2))"),
        // A slot held by another thread denies the claimant.
        ("held_by_other_denied", "(and p0 (distinct owner0 fme) (not f_succ) entered_first)"),
    ];
    let mut out = Vec::new();
    for (name, bad) in obligations {
        let script = format!("(set-logic QF_BV)\n{model}\n(assert {bad})\n(check-sat)");
        let r = z3(&script)?;
        out.push(json!({"assume": "noexist_atomic", "obligation": format!("pattern_lock_{name}"),
            "status": if r == "unsat" { "proved" } else if r == "sat" { "refuted" } else { "unknown" }}));
    }
    Ok(out)
}

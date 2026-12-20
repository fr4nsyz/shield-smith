#!/usr/bin/env python3
"""E1: check a BPF-LSM shield against an attack/benign spec with z3.

Usage: symexec.py <obj.o> <spec.json> <vmlinux.h dir>

Scope: verifier-bounded, single-function programs; helpers 4/113 only;
kernel memory is one symbolic byte array shared by program and spec, so
both refer to the same kernel values.
"""
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1
MAX_STEPS = 100000


def lit(v, w):
    return f"(_ bv{v & ((1 << w) - 1)} {w})"


def smt(v, w=64):
    if isinstance(v, int):
        return lit(v, w)
    return v if w == 64 else f"((_ extract {w - 1} 0) {v})"


def zext(e, w_from):
    return f"((_ zero_extend {64 - w_from}) {e})"


def signed(v, w):
    v &= (1 << w) - 1
    return v - (1 << w) if v >> (w - 1) else v


class Sym:
    def __init__(self):
        self.decls = []
        self.n = 0

    def fresh(self, prefix, sort="(_ BitVec 64)"):
        self.n += 1
        name = f"{prefix}_{self.n}"
        self.decls.append(f"(declare-const {name} {sort})")
        return name


def load_prog(obj, section):
    fd, out = tempfile.mkstemp(suffix=".bin")
    os.close(fd)
    try:
        subprocess.run(["llvm-objcopy", "-O", "binary", f"--only-section={section}", obj, out], check=True)
        data = open(out, "rb").read()
    finally:
        os.unlink(out)
    insns = []
    i = 0
    while i < len(data):
        op, regs, off, imm = struct.unpack_from("<BBhi", data, i)
        ins = {"op": op, "dst": regs & 0xF, "src": regs >> 4, "off": off, "imm": imm}
        if op == 0x18:
            imm2 = struct.unpack_from("<i", data, i + 12)[0]
            ins["imm64"] = (imm & M32) | ((imm2 & M32) << 32)
            insns += [ins, None]
            i += 16
        else:
            insns.append(ins)
            i += 8
    return insns


ALU = {0x00: "bvadd", 0x10: "bvsub", 0x20: "bvmul", 0x30: "bvudiv", 0x40: "bvor",
       0x50: "bvand", 0x60: "bvshl", 0x70: "bvlshr", 0x90: "bvurem", 0xA0: "bvxor", 0xC0: "bvashr"}


def alu_const(code, a, b, w):
    m = (1 << w) - 1
    a &= m
    b &= m
    if code == 0x00: return (a + b) & m
    if code == 0x10: return (a - b) & m
    if code == 0x20: return (a * b) & m
    if code == 0x30: return 0 if b == 0 else a // b
    if code == 0x40: return a | b
    if code == 0x50: return a & b
    if code == 0x60: return (a << (b & (w - 1))) & m
    if code == 0x70: return a >> (b & (w - 1))
    if code == 0x90: return a if b == 0 else a % b
    if code == 0xA0: return a ^ b
    if code == 0xC0: return (signed(a, w) >> (b & (w - 1))) & m
    raise NotImplementedError(hex(code))


def alu_sym(code, a, b, w):
    if isinstance(a, int) and isinstance(b, int):
        return alu_const(code, a, b, w)
    A, B = smt(a, w), smt(b, w)
    if code in (0x60, 0x70, 0xC0):
        B = f"(bvand {B} {lit(w - 1, w)})"
    if code == 0x30:
        r = f"(ite (= {B} {lit(0, w)}) {lit(0, w)} (bvudiv {A} {B}))"
    elif code == 0x90:
        r = f"(ite (= {B} {lit(0, w)}) {A} (bvurem {A} {B}))"
    else:
        r = f"({ALU[code]} {A} {B})"
    return r if w == 64 else zext(r, 32)


CMP = {0x10: "=", 0x20: "bvugt", 0x30: "bvuge", 0x50: "distinct", 0x60: "bvsgt",
       0x70: "bvsge", 0xA0: "bvult", 0xB0: "bvule", 0xC0: "bvslt", 0xD0: "bvsle"}


def cmp_const(code, a, b, w):
    m = (1 << w) - 1
    a &= m
    b &= m
    sa, sb = signed(a, w), signed(b, w)
    return {0x10: a == b, 0x20: a > b, 0x30: a >= b, 0x40: (a & b) != 0, 0x50: a != b,
            0x60: sa > sb, 0x70: sa >= sb, 0xA0: a < b, 0xB0: a <= b, 0xC0: sa < sb, 0xD0: sa <= sb}[code]


def cmp_sym(code, a, b, w):
    if isinstance(a, int) and isinstance(b, int):
        return cmp_const(code, a, b, w)
    A, B = smt(a, w), smt(b, w)
    if code == 0x40:
        return f"(distinct (bvand {A} {B}) {lit(0, w)})"
    return f"({CMP[code]} {A} {B})"


def kload(addr, n):
    """Little-endian n-byte read of kernel memory, as an (8n)-bit term."""
    parts = [f"(select kmem (bvadd {smt(addr)} {lit(i, 64)}))" for i in range(n)]
    return parts[0] if n == 1 else f"(concat {' '.join(reversed(parts))})"


class State:
    def __init__(self, nargs):
        self.regs = {1: ("ctx", 0), 10: ("fp", 0)}
        self.stack = {}
        self.pc_conds = []
        self.trace = []
        self.reads = []
        self.nargs = nargs

    def copy(self):
        s = State.__new__(State)
        s.regs = dict(self.regs)
        s.stack = dict(self.stack)
        s.pc_conds = list(self.pc_conds)
        s.trace = list(self.trace)
        s.reads = list(self.reads)
        s.nargs = self.nargs
        return s


SIZES = {0x00: 4, 0x08: 2, 0x10: 1, 0x18: 8}


def run(insns, sym, args):
    """Enumerate all paths; returns list of (path_conds, r0_low32_term, trace, reads)."""
    done = []
    work = [(0, State(len(args)))]
    steps = 0
    while work:
        pc, st = work.pop()
        while True:
            steps += 1
            if steps > MAX_STEPS:
                raise RuntimeError("step limit")
            ins = insns[pc]
            st.trace.append(pc)
            op, cls = ins["op"], ins["op"] & 7
            code, use_reg = op & 0xF0, op & 0x08
            d, s = ins["dst"], ins["src"]

            if op == 0x18:
                st.regs[d] = ("s", ins["imm64"])
                pc += 2
                continue

            if cls in (4, 7):
                w = 64 if cls == 7 else 32
                src = st.regs[s] if use_reg else ("s", ins["imm"] & M64)
                if ins["off"] != 0:
                    raise NotImplementedError(f"signed alu variant at {pc}")
                if code == 0xB0:
                    if src[0] != "s":
                        if w != 64:
                            raise NotImplementedError("mov32 of pointer")
                        st.regs[d] = src
                    else:
                        v = src[1]
                        st.regs[d] = ("s", v & M32 if isinstance(v, int) and w == 32 else
                                      (zext(smt(v, 32), 32) if w == 32 else v))
                elif code == 0x80:
                    v = st.regs[d][1]
                    st.regs[d] = ("s", alu_sym(0x10, 0, v, w))
                else:
                    dst = st.regs[d]
                    if dst[0] in ("ctx", "fp"):
                        if w != 64 or code not in (0x00, 0x10) or src[0] != "s" or not isinstance(src[1], int):
                            raise NotImplementedError(f"pointer arithmetic at {pc}")
                        k = signed(src[1], 64)
                        st.regs[d] = (dst[0], dst[1] + (k if code == 0x00 else -k))
                    else:
                        if src[0] != "s":
                            raise NotImplementedError(f"scalar op pointer at {pc}")
                        st.regs[d] = ("s", alu_sym(code, dst[1], src[1], w))
                pc += 1
                continue

            if cls == 1 and (op & 0xE0) == 0x60:
                n = SIZES[op & 0x18]
                base = st.regs[s]
                if base[0] == "ctx":
                    o = base[1] + ins["off"]
                    if n != 8 or o % 8 or not 0 <= o // 8 < len(args):
                        raise NotImplementedError(f"ctx load at {pc}")
                    st.regs[d] = ("s", args[o // 8])
                elif base[0] == "fp":
                    o = base[1] + ins["off"]
                    bs = [st.stack.get(o + i) for i in range(n)]
                    if any(b is None for b in bs):
                        raise RuntimeError(f"uninitialized stack read at {pc}")
                    t = bs[0] if n == 1 else f"(concat {' '.join(reversed(bs))})"
                    st.regs[d] = ("s", t if n == 8 else zext(t, 8 * n))
                else:
                    # BTF pointer deref: faults read as 0, like probe-mem loads.
                    addr = alu_sym(0x00, base[1], ins["off"] & M64, 64)
                    ok = sym.fresh("ok", "Bool")
                    st.reads.append((addr, ok, pc))
                    t = kload(addr, n)
                    t = t if n == 8 else zext(t, 8 * n)
                    st.regs[d] = ("s", f"(ite {ok} {t} {lit(0, 64)})")
                pc += 1
                continue

            if cls in (2, 3) and (op & 0xE0) == 0x60:
                n = SIZES[op & 0x18]
                base = st.regs[d]
                if base[0] != "fp":
                    raise NotImplementedError(f"store to non-stack at {pc}")
                v = st.regs[s][1] if cls == 3 else ins["imm"] & M64
                if cls == 3 and st.regs[s][0] != "s":
                    raise NotImplementedError("spilling pointers")
                o = base[1] + ins["off"]
                for i in range(n):
                    st.stack[o + i] = (lit((v >> (8 * i)) & 0xFF, 8) if isinstance(v, int)
                                       else f"((_ extract {8 * i + 7} {8 * i}) {v})")
                pc += 1
                continue

            if cls in (5, 6):
                if op == 0x95:
                    r0 = st.regs.get(0)
                    if r0 is None or r0[0] != "s":
                        raise RuntimeError("exit without scalar r0")
                    done.append((st.pc_conds, smt(r0[1], 32), st.trace, st.reads))
                    break
                if op == 0x85:
                    helper(ins["imm"], st, sym, pc)
                    pc += 1
                    continue
                if code == 0x00:
                    pc += 1 + ins["off"]
                    continue
                w = 64 if cls == 5 else 32
                a = st.regs[d]
                b = st.regs[s] if use_reg else ("s", ins["imm"] & M64)
                if a[0] != "s" or b[0] != "s":
                    raise NotImplementedError(f"pointer compare at {pc}")
                c = cmp_sym(code, a[1], b[1], w)
                tgt = pc + 1 + ins["off"]
                if c is True:
                    pc = tgt
                elif c is False:
                    pc += 1
                else:
                    other = st.copy()
                    other.pc_conds.append(f"(not {c})")
                    work.append((pc + 1, other))
                    st.pc_conds.append(c)
                    pc = tgt
                continue

            raise NotImplementedError(f"opcode {op:#x} at {pc}")
    return done


def helper(hid, st, sym, pc):
    if hid not in (4, 113):
        raise NotImplementedError(f"helper {hid} at {pc}")
    dst, size, src = st.regs[1], st.regs[2], st.regs[3]
    if dst[0] != "fp" or size[0] != "s" or not isinstance(size[1], int) or src[0] != "s":
        raise NotImplementedError(f"probe_read args at {pc}")
    ok = sym.fresh("ok", "Bool")
    st.reads.append((src[1], ok, pc))
    for i in range(size[1]):
        # bpf_probe_read_kernel zeroes dst on failure.
        st.stack[dst[1] + i] = f"(ite {ok} (select kmem (bvadd {smt(src[1])} {lit(i, 64)})) {lit(0, 8)})"
    st.regs[0] = ("s", f"(ite {ok} {lit(0, 64)} {sym.fresh('err')})")
    for r in range(1, 6):
        st.regs.pop(r, None)


def offsets(pairs, inc):
    src = '#include "vmlinux.h"\n' + "".join(
        f"unsigned long off_{i} = __builtin_offsetof(struct {st}, {mem});\n" for i, (st, mem) in enumerate(pairs))
    p = subprocess.run(["clang", "-target", "bpf", "-I", inc, "-w", "-x", "c", "-S", "-emit-llvm", "-o", "-", "-"],
                       input=src, capture_output=True, text=True, check=True)
    got = dict(re.findall(r"@off_(\d+) = .*global i64 (\d+)", p.stdout))
    return [int(got[str(i)]) for i in range(len(pairs))]


def build_spec(spec, args, inc):
    hops = [h for f in spec["fields"].values() for h in f[1:]]
    offs = iter(offsets([(h[0], h[1]) for h in hops], inc))
    defs, field_addrs = [], []
    for name, chain in spec["fields"].items():
        v = args[spec["args"].index(chain[0])]
        for i, (_, _, n) in enumerate(chain[1:]):
            addr = f"(bvadd {smt(v)} {lit(next(offs), 64)})"
            field_addrs.append(addr)
            v = kload(addr, n)
            if i < len(chain) - 2:
                if n != 8:
                    raise ValueError("intermediate hop must be a pointer")
        width = 8 * chain[-1][2]
        defs.append(f"(define-fun {name} () (_ BitVec {width}) {v})")
    defs.append(f"(define-fun attack () Bool {spec['attack']})")
    defs.append(f"(define-fun benign () Bool {spec['benign']})")
    return defs, field_addrs


def z3(script):
    p = subprocess.run(["z3", "-in", "-T:60"], input=script, capture_output=True, text=True)
    return p.stdout.strip()


DENY = "(and (bvslt ret (_ bv0 32)) (bvsge ret (bvneg (_ bv4095 32))))"
ALLOW = "(= ret (_ bv0 32))"


def check(prelude, path, assume, goal, show):
    pcs, r0, _, _ = path
    body = prelude + [f"(define-fun ret () (_ BitVec 32) {r0})"]
    body += [f"(assert {c})" for c in pcs + assume + [goal]]
    out = z3("\n".join(body + ["(check-sat)", f"(get-value ({' '.join(show + ['ret'])}))" if show else ""]))
    first = out.split("\n", 1)[0]
    return first, out


def main():
    obj, spec_path, inc = sys.argv[1:4]
    spec = json.load(open(spec_path))
    sym = Sym()
    args = [sym.fresh(a) for a in spec["args"]]
    insns = load_prog(obj, spec["hook"])
    paths = run(insns, sym, args)
    defs, field_addrs = build_spec(spec, args, inc)
    prelude = ["(set-logic QF_ABV)", "(declare-const kmem (Array (_ BitVec 64) (_ BitVec 8)))"] + sym.decls + defs
    fields = list(spec["fields"])
    show = args + fields

    def assumptions(name, path):
        if name == "none":
            return []
        # A1: reads of the spec's field addresses succeed (objects are mapped).
        return [f"(=> (or {' '.join(f'(= {smt(a)} {fa})' for fa in field_addrs)}) {ok})"
                if len(field_addrs) > 1 else f"(=> (= {smt(a)} {field_addrs[0]}) {ok})"
                for a, ok, _ in path[3]]

    report = {"object": os.path.basename(obj), "paths": len(paths), "results": []}
    for aname in ("none", "A1_spec_fields_readable"):
        obligations = {
            "O1_attack_denied": ("attack", f"(not {DENY})"),
            "O2_benign_allowed": ("benign", f"(not {ALLOW})"),
            "ret_valid": ("true", f"(not (or {ALLOW} {DENY}))"),
        }
        for oname, (pre, neg) in obligations.items():
            status, cex = "proved", None
            for path in paths:
                r, out = check(prelude, path, assumptions(aname, path), f"(and {pre} {neg})", show)
                if r == "sat":
                    status, cex = "refuted", {"path": path[2], "model": out}
                    break
                if r != "unsat":
                    status, cex = "unknown", {"z3": out}
                    break
            report["results"].append({"assume": aname, "obligation": oname, "status": status, "cex": cex})
        for vname, goal in (("attack_sat", "attack"), ("benign_sat", "benign"),
                            ("deny_path_exists", DENY), ("allow_path_exists", ALLOW)):
            sat = any(check(prelude, p, assumptions(aname, p), goal, [])[0] == "sat" for p in paths)
            report["results"].append({"assume": aname, "obligation": vname, "status": "ok" if sat else "FAILED"})
        disjoint = check(prelude, ([], lit(0, 32), [], []), [], "(and attack benign)", [])[0] == "unsat"
        report["results"].append({"assume": aname, "obligation": "attack_benign_disjoint",
                                  "status": "ok" if disjoint else "FAILED"})
    json.dump(report, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()

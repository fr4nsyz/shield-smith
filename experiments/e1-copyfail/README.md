# E1: BPF obligations for the Copy Fail shield (CVE-2026-31431)

Question: can the per-program obligations (O1 attack denied, O2 benign allowed) be proved or refuted on compiled bytecode, using a ctx model shared with the spec?

Answer: yes. Measured 2026-12-20 on macOS with clang 23.1.4 and the z3 binary. The full mutant run (8 compiles plus checks) takes about 10s.

## Run

```
python3 symexec.py build/alg-splice-block.o spec-copyfail.json ../../third_party/shirudo/upatches/kernel-cve | python3 show.py
python3 mutants.py     # exit 0 iff every mutant gets its expected verdict
```

Inputs:
- Shirudo commit ae81e2cef042e07d219fb1fc7961422a3af9a5a4: the shield source and `upatches/kernel-cve/vmlinux.h`. The manifest says the kernel is 7.2.0.
- `spec-copyfail.json`: attack = family == AF_ALG and msg_flags has bit 27. benign = not attack.
- `spec-copyfail-afmax.json`: the same spec, with benign also restricted to family < AF_MAX (46).

## Model
- Kernel memory is one SMT array, `kmem`. The spec's fields (`family`, `flags`) and the program's loads both read from it at addresses built from the same hook arguments. That shared array is the implementation-to-spec correspondence.
- `bpf_probe_read_kernel` (helper 113) either copies from `kmem` or zeroes the destination. Which one happens is a free boolean per call, matching the helper's documented failure behavior. BTF pointer derefs are modeled the same way.
- Deny means r0 (as s32) is in [-4095, -1]. Allow means r0 == 0. Anything else is an invalid return.
- Paths are enumerated exhaustively. The kernel verifier bounds them; this shield has 2.
- A1 (trusted kernel assumption): reads at the spec's field addresses succeed.

## Results

Shipped shield, `alg-splice-block.o`:
- Assumption "none":
  - O1 refuted. The sk read fails, the shield reads family 0 and allows. This is not attacker-reachable on a live socket, so it is stated as A1.
  - O2 refuted. Same cause.
- Assumption A1:
  - O1 proved.
  - O2 proved.
  - Return value always valid.
  - Non-vacuity checks pass.

Mutants, all under A1:
- m1, `==` instead of `&`: O1 refuted. Counterexample flags `0x09010026` (splice bit plus other bits) is allowed.
- m2, bit 23 typo: O1 and O2 refuted.
- m3, `return 1`: O1 refuted; return value invalid; no deny path (the vacuity check catches it).
- m4, checks sock->type: O1 and O2 refuted.
- m5, denies all AF_ALG sendmsg: O2 refuted (over-restrictive).
- m6, family check inverted: O1 and O2 refuted.
- m7, `(signed char)` family:
  - O2 refuted with family `0x126`.
  - With the AF_MAX invariant spec: proved.
  - This is a false alarm that goes away once the kernel invariant is stated.

## In-kernel replay (measured 2026-12-20)
Setup: lima VM `shieldsmith`, Ubuntu 24.04, kernel 6.8.0-134-generic arm64, BPF LSM enabled via `lsm=` boot parameter, clang 18.1.3, bpftool 7.4.0. Each variant is built natively, loaded with `bpftool prog loadall ... autoattach`, and exercised with real AF_ALG syscalls. Run with `sudo vm/run.sh`.

| variant | sendmsg | splice | splice + SPLICE_F_MORE | splice, O_NONBLOCK |
|---|---|---|---|---|
| no shield | allowed | allowed | allowed | allowed |
| original | allowed | denied | denied | denied |
| m1 `==` | allowed | denied | **allowed** | **allowed** |
| m2 wrong bit | allowed | allowed | allowed | allowed |
| m3 `return 1` | rejected by verifier: "R0 has smin=0 smax=1 should have been in [-4095, 0]" | | | |
| m4 wrong field | allowed | allowed | allowed | allowed |
| m5 overblock | **denied** | denied | denied | denied |
| m6 inverted | allowed | allowed | allowed | allowed |
| m7 signed char | allowed | denied | denied | denied |

Every z3 verdict matches the kernel:
- **m2, m4 and m6 load and pass the kernel verifier, but never block.**
- **m1 is the important case.** It blocks a plain splice, so a reproducer that only does a plain splice would report it as working. A real attacker bypasses it with `SPLICE_F_MORE` (`fs/splice.c:875`) or a non-blocking socket (`fs/splice.c:879`). Those are exactly the extra-flags counterexamples z3 produced.
- **m5 is caught as over-restrictive**: it breaks plain sendmsg.
- **m7's over-blocking is not visible here**, as predicted: it needs family values above AF_MAX.
- The kernel verifier catches only m3.

## What E1 does not show
- **Not checked against the target kernel's BTF.** Offsets come from Shirudo's vmlinux.h for 7.2. The VM runs 6.8, where libbpf relocates CO-RE, so the in-kernel replay does exercise real 6.8 offsets.
- **Mutants are not yet run on a kernel vulnerable to the CVE itself.** The replay checks shield decisions, not the exploit outcome.
- **Nothing about coverage (O5) or adequacy (O6).** Those are E2 and E3.
- **The spec writer here is the same person as the experimenter.** That is the circularity section 7 of the feasibility doc warns about.

## Finding about Shirudo
- `upatches/kernel-cve/` ships 4 CVE entries. Three are detectors; only Copy Fail has a mitigation, in two variants (`lsm/socket_sendmsg` and `lsm/socket_create`).
- Its manifest records `"predicate_status": "source_derived_unvalidated"` for its entries.
- The supply of real mitigations to benchmark is small, so the benchmark must be hand-built (feasibility doc risk 1).

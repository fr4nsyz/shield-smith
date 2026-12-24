# Mechanisms and the guarantee each one carries

shield-smith verifies mitigations, not one delivery tool. The question it asks
is always the same: *does this mitigation deny every attack input and allow
every normal one, and can the attack reach the bug without hitting it.* What
differs by mechanism is how much of that we can prove rather than test.

Guarantee tiers, strongest first:

- **proved**: z3 shows the obligation holds for every input (and, for a lock
  shield, the pattern invariant holds for every interleaving under the stated
  atomicity assumption).
- **tested**: run on real inputs in a VM, with and without the mitigation.
- **covered**: the whole-kernel call graph shows the attack cannot reach the
  bug without passing the mitigation's hook (sound for chokepoint bugs; see the
  indirect-call limit in the top-level README).
- **none**: no automated check applies yet.

## Implemented

| Mechanism | What it is | Guarantee today |
|---|---|---|
| BPF-LSM shield, stateless filter | An LSM/fmod_ret eBPF program that denies on a predicate over hook arguments | proved (attack denied, normal allowed, return valid; bytecode equals the [typed specification](specification.md) if there is one) + tested + covered |
| BPF-LSM shield, lock pattern | Same, but guards a per-object slot with an atomic `BPF_NOEXIST` claim for race bugs | proved per invocation over the claim paths, plus the lock-pattern invariant proved once across interleavings (assumes `BPF_NOEXIST` atomicity, a kernel hash-map guarantee, and that the map never fills up) + tested + covered |
| seccomp classic-BPF filter | A `sock_filter[]` syscall filter that denies by syscall number and argument | proved (attack denied, normal allowed) over every path |

The two proven BPF patterns and the mechanism-independent pattern proofs live in
[`crates/checker`](../crates/checker); the seccomp verifier is
[`crates/checker/src/seccomp.rs`](../crates/checker/src/seccomp.rs). Run
`./scripts/prove.sh` to reproduce all of them.

## Roadmap, and what each one needs to verify

- **BPF detectors** (watch a corruption path that cannot be safely blocked):
  the honest guarantee is *covered* (does the program observe every route),
  not *proved*. Partly in place through the coverage check.
- **More proven patterns**: a refcount / don't-free-while-in-use guard, and the
  two-class store-then-load exclusion seen in the kTLS "Dirty Wrap" shield. The
  latter holds only under sequential consistency; verifying it on weak-memory
  architectures (arm64, riscv64) needs a memory-model analysis we do not yet
  do, so it is not claimed proven.
- **Tetragon / plain libbpf delivery**: emit a verified stateless shield for a
  general libbpf loader. Reuses every check; the limit is that only
  stateless filters map cleanly onto a `TracingPolicy`.
- **Kernel Livepatch** (replace a function body): on the roadmap, but
  verifying a replacement is program equivalence, a different and much harder
  problem than classification. We will not present a generated Livepatch as
  verified until that is solved; coverage and spec adequacy still apply.
- **Userspace runtime patches** (uprobe/USDT): same classification question at
  a userspace boundary; verification approach carries over, delivery does not.

## What none of these prove

A mitigation that passes every check is not a proof that the bug is
unexploitable. It denies the inputs the spec calls attacks and allows the rest;
getting the spec right (does "attack" cover every way the bug is reached) is
the open problem, checked today by coverage and behavior, not by z3.

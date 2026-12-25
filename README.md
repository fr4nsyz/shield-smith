# shield-smith

Given a Linux kernel CVE, generate a runtime shield (a BPF-LSM program), check it independently of whoever wrote it, and report how far it can be trusted.

## Demo

[![shield-smith: the real pipeline traced on the architecture diagram](docs/demo/shield-smith.gif)](https://github.com/fr4nsyz/shield-smith/raw/main/docs/demo/shield-smith.mp4)

<sub>Click for the full-resolution video.</sub>

A screen recording of the real pipeline for CVE-2025-39964 (AF_ALG), traced phase by phase on the architecture diagram: a shield is generated, compiled and kernel-verified, behavior-tested on a live node (round 1 fails, the counterexample is fed back, round 2 passes), and reported. That run predates the case's spec, so its report lists z3 as unchecked; run on the same shield afterwards, the z3 checker proves every obligation.

That end-to-end run took **2 minutes 48 seconds** wall clock, measured from the run log (`pipeline/runs/cve-2025-39964/20261220-020133`): CVE in, two shield-generation rounds (~160s of the total), with compile, kernel verify, behavior tests, and the report taking seconds. The video compresses the long waits.

## The problem

A kernel CVE can sit unpatched for weeks while a fixed kernel is built, tested and rolled out. A shield closes that window: a small BPF program attached to a kernel security hook that refuses the exploit's trigger. A delivery tool can sign, distribute and attest a shield, but that establishes provenance, not correctness. Nothing checks that a shield actually works.

A shield is correct only if all of these hold:

1. **It denies the attack.** Every input that triggers the bug is refused.
2. **It allows normal use.** Inputs that don't trigger the bug get through.
3. **The attack passes through its hook.** There is no path from userspace to the bug that skips the hook the shield sits on.
4. **Its definition of "attack" is right.** The rule matches every way the bug is reached, not just the one in the CVE text.
5. **It loads and runs.** It compiles, the kernel verifier accepts it, and it returns valid values.

Tests check only the inputs someone thought of. Existing BPF verifiers (the kernel verifier, PREVAIL and others) check memory safety, not whether the shield blocks the bug.

### Evidence the problem is real

All results come from an Ubuntu 24.04 VM (kernel 6.8, arm64) unless marked otherwise.

- **Behavior tests passed a bypassable shield.** For CVE-2025-39964 (AF_ALG concurrent writes), both our shield and one from an independent AI blocked a second concurrent writer in every test. Both are still bypassed: `sendmmsg` skips the `socket_sendmsg` hook for later messages (net/socket.c:2668-2684 in v7.2). [experiments/shieldgen](experiments/shieldgen), [experiments/shieldgen-independent](experiments/shieldgen-independent)
- **A shield written from the CVE text missed a route.** For CVE-2026-53362 (IPv6 splice), the text names UDP. L2TP over IPv6 reaches the same code as an unprivileged user (net/l2tp/l2tp_ip6.c:655). The z3 check found this; the VM tests did not. [experiments/shieldgen/cve-2026-53362-ipv6-splice](experiments/shieldgen/cve-2026-53362-ipv6-splice)
- **AI-written shields fail in ways only real tools catch.** Fresh AI sessions, given one CVE each and no tools, produced:
  - one shield that did not compile;
  - one the kernel verifier rejected;
  - one that loads but is bypassable;
  - one that could not be tested on a patched kernel;
  - no output for the fifth CVE.

  [experiments/shieldgen-independent/README.md](experiments/shieldgen-independent/README.md)
- **The z3 logic check catches wrong rules.** On the Copy Fail shield, it refuted all 7 deliberately broken variants with concrete inputs, and every result matched the in-kernel replay. [experiments/e1-copyfail](experiments/e1-copyfail)

Scope:
- Of 20 random 2026 kernel CVEs, 3 can be blocked precisely from a hook an attacker must pass. [experiments/hookability](experiments/hookability)
- Of 20 actively exploited (CISA KEV) kernel CVEs, 8 can. [experiments/hookability-serious](experiments/hookability-serious)

Shields are a tool for a subset of CVEs, not all of them.

## Scope: now and later

A runtime mitigation can take three forms:

1. **BPF programs** attached to kernel hooks (lsm, fentry/fexit, fmod_ret, kprobe, tp_btf, and the network kinds). They gate or observe a path without changing kernel code.
2. **Kernel Livepatches** that replace a vulnerable function's body, the way kpatch does. This reaches bugs no hook sits in front of, such as memory corruption deep in a driver or the network receive path.
3. **Userspace runtime patches** for application and language runtimes (C/C++, Go, Java) through uprobes and USDT.

**The long-term goal is to generate and verify mitigations across all three.**

**What is implemented today is the BPF-program form**, plus one mechanism outside it (see below). shield-smith generates and checks BPF-LSM shields; it does not yet generate Livepatches or userspace patches. Within the BPF form, two jobs come out of the same pipeline:

- **Preventers.** For a bug an attacker reaches through a syscall or LSM hook (a race or a logic or permission flaw), the shield refuses the trigger. This is where the full set of checks applies: it blocks the attack, and the z3 and coverage checks argue that the block holds.
- **Detectors.** For memory corruption with no hook in front of it, a BPF program can watch the vulnerable path but not safely block it. There "verification" means the coverage check: does the program observe every route to the bug. The real fix for these is a Livepatch, which is future scope.

Real-world shields show the same split: a block for the syscall-reachable AF_ALG bug, and detectors for the e1000, netem and RPL corruption bugs.

**The verification is not tied to any delivery tool or to eBPF.** It asks the same question of any mitigation that classifies and refuses: does it deny every attack input and allow every normal one. As the first step beyond BPF-LSM, the checker also verifies **seccomp** classic-BPF filters: given the `struct sock_filter[]` and the attack/benign predicates over the syscall number and arguments, it symbolically executes every path and proves the obligations with z3. The worked case is CVE-2021-3493 (unprivileged-userns OverlayFS privilege escalation), mitigated by a filter that blocks creating a new user namespace; the checker proves the filter denies `clone`/`unshare` with `CLONE_NEWUSER` and blocks `clone3` outright (its flags sit behind a pointer seccomp cannot read). See [docs/mechanisms.md](docs/mechanisms.md) for the mechanism roadmap and which guarantee each one carries.

## How we solve it

The writer (an AI) is never trusted. Separate checks each answer one of the questions above. Their concrete failures go back to the writer until the shield passes or the loop gives up.

The checks and their rules come from a source other than the writer: the fix diff, a separate session, or a human. A writer that could edit the spec or tests could pass by weakening them.

For stateless shields there is a second way in. An AI proposes a typed specification instead of code; the shield and the z3 model are both compiled from it, and the compiled bytecode is then proved to match it on every input. See [docs/specification.md](docs/specification.md) for the format, what each check does and does not show, and the verdict criteria.

## Architecture

```mermaid
flowchart LR
    CVE[CVE text + fix diff] --> W[Writer]
    W --> C[Compile + kernel verifier]
    C --> B[Behavior tests in VM]
    B --> Z[z3 logic check]
    Z --> V[Coverage check]
    V --> S{Stop?<br/>all pass / N rounds /<br/>same failure twice / no output}
    S --> R[Report<br/>per check: proved, tested,<br/>unchecked, or failed]
    C -. error text .-> W
    B -. failing test .-> W
    Z -. counterexample input .-> W
    V -. path that skips hook .-> W
```

| Piece | Answers | Status | Where |
|---|---|---|---|
| Writer | Produce a shield from the CVE | Fresh session each round, no tools, no user settings | [driver](driver/src/main.rs) |
| Compile + verifier | Does it load? (5) | Automated: clang in the build VM, bpftool load in a test VM | [pipeline crate](crates/pipeline) |
| Behavior tests | Blocks the trigger, allows normal use, on real syscalls (1, 2) | Rust, hand-written per CVE; run with and without the shield | [casetests](crates/casetests) |
| Unpatched test kernels | Can "blocks the attack" be observed at all? | Ubuntu 6.8.0-31 VM; v7.2 built with chosen fixes reverted | [pipeline/kernels](pipeline/kernels) |
| z3 logic check | For every input: attack denied, normal allowed (1, 2) | Rust; probe reads, common helpers; models map state concretely and proves the lock pattern for stateful shields | [checker](crates/checker) |
| Spec | What counts as attack and normal (4) | Typed specification for stateless policies (one CVE so far); hand-written SMT for lock shields and as a second opinion | [ir](crates/ir), `ir.json`, `spec*.json` |
| Translation check | Does the bytecode do what the specification says, on every input? | Stateless, single-program shields; anything else is reported as unsupported | [translate.rs](crates/checker/src/translate.rs) |
| Coverage check | Can the attack reach the bug without the hook? (3) | Manual source tracing; known bypasses recorded per case and turned into behavior tests where possible | [cases](pipeline/cases) |
| Feedback loop | Retry with the failures until it passes | Built: up to N rounds, stops on pass, repeated failure, or no code | [driver](driver/src/main.rs) |
| Report | How far to trust the shield | Per check: passed, failed, unchecked, not observable, needs review. Overall: `VERIFIED`, `PARTIALLY_VERIFIED`, `UNVERIFIED`, `REJECTED` | `summary.txt` per round |

Results of the first loop run: [pipeline/README.md](pipeline/README.md).

The report gives one line per check, not a single score. A single score would hide checks that never ran. The overall verdict is `VERIFIED` only if every mandatory check ran and passed; see [the criteria](docs/specification.md#verdicts).

### Stateful shields: the lock pattern

Some bugs are races. The shield for one (CVE-2025-39964, concurrent AF_ALG writes; CVE-2026-52910, the reuseport check/attach race) guards a per-object slot with an atomic `BPF_NOEXIST` map update: the first caller claims the slot, a second caller is refused. The z3 check verifies these in two parts, both machine-checked:

- **Per invocation.** The checker models each map concretely (two z3 arrays: which keys are set, and their values). On the paths that take the atomic claim, it proves that a slot already held by another thread is denied, and that a free slot or the owner itself is allowed. Restricting to the claim paths is what makes this a property of the shield's locking logic rather than of its socket classifier, which is a separate (coverage and behavior) concern.
- **Across threads.** The lock pattern itself is proved once, independent of any shield: two distinct threads contending on one key, under every interleaving, with the atomic `BPF_NOEXIST` update the kernel provides. It proves mutual exclusion (the two never both enter), no deadlock on a free slot, and that a held slot denies the claimant.

The link between the two is structural: the per-invocation proof only runs over paths that perform a `BPF_NOEXIST` claim, so a shield that does not implement the pattern fails rather than passing vacuously. Seeded breakages (a deny turned into an allow, `BPF_NOEXIST` weakened to `BPF_ANY`) are caught; see [the lock regression test](crates/checker/tests/mutants.rs).

This rests on three assumptions. `BPF_NOEXIST` is atomic, which the kernel guarantees for hash-map updates (a bucket lock). The maps are hash maps with 8-byte keys. And the map is never full: if it is, a claim fails, and a shield that allows on that error is open. The checker does not prove the last two; the report lists them as critical. What sockets the shield chooses to guard (its `skcipher`/`aead` classifier) is not proved here; that is spec adequacy (point 4), checked by behavior and coverage.

### Known limits

- **Indirect calls.** The kernel calls many functions through pointers (`sock->ops->sendmsg`), and a simple call graph misses those edges. That can produce a false "covered".
- **Patched test kernel.** The current VM kernel already contains most of these fixes, so "blocks the real attack" often can't be observed. We need an unpatched test kernel.
- **Spec quality.** The z3 result is only as good as the spec. Getting the spec right (point 4) is the open research problem.
- **Checker model.** One program invocation at a time, and one program per section. Concurrency is reasoned about only through the lock pattern, not by interleaving arbitrary shield code. Stateful shields outside the lock pattern are not yet covered formally.
- **Specification format.** Stateless rules only: no maps, locks, strings, bitfields or capabilities. Lock shields therefore have no typed specification and cannot get past `PARTIALLY_VERIFIED`.
- **Missing output.** Some CVEs get no shield from the writer. The pipeline records that as a result.

## Reproduce the proofs

```
./scripts/setup.sh   # once: fetch third-party sources (see note below)
./scripts/prove.sh
```

`prove.sh` builds the checker and runs it on the four BPF-LSM shields in this tree (two stateless filters, two lock-pattern race shields) plus the seccomp filter, printing every z3 obligation. The seccomp proof needs only `z3`; the BPF proofs also need `clang` (it looks in the usual LLVM install dirs) and `vmlinux.h`.

The verifier was tested against real shields from [Shirudo](https://github.com/shirudo-dev/shirudo). Its `vmlinux.h` and one of the test shields live in `third_party/shirudo`, which is not committed (its own license, and a 4 MB generated header). `scripts/setup.sh` fetches it and the Linux v7.2 source that specifications cite (about 2 GB), both at pinned commits. If the Shirudo tree is unavailable, `prove.sh` still runs the seccomp proof, and you can point the checker's include dir at any recent kernel's `vmlinux.h` (`bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h`) to run the BPF proofs. The checker, pipeline and coverage crates build on any OS; the behavior-test binaries under `casetests` are Linux-only and run in the test VM.

## Layout

- `docs/feasibility.md`: the full feasibility study, prior work, and obligations.
- `docs/specification.md`: the typed specification, its checks, and the verdict criteria.
- `docs/mechanisms.md`: the mechanisms (BPF-LSM, seccomp, and the roadmap) and the guarantee each carries.
- `scripts/prove.sh`: reproduce every shield's z3 result.
- `crates/`: Rust workspace, built in the build VM: `ir` (specification and its compilers), `checker` (z3, translation check), `casetests` (behavior tests), `pipeline` (build-VM and test-VM halves).
- `driver/`: the host driver, standard library only.
- `pipeline/`: cases, kernel patches, and loop runs.
- `experiments/`: one folder per earlier experiment, each with its own README. The Python in them is the record of those experiments; the pipeline doesn't use it.
- `third_party/`: Linux v7.2, Shirudo, and the kernel CVE list. Cloned locally and not committed.

# Pipeline

Writer plus independent checks, in Rust. See the root README for the design.

## Machines

| VM | Kernel | Role |
|---|---|---|
| `shieldsmith-build` | Ubuntu 24.04, 6.8.0-134 | Builds everything (Rust 1.98.1 via rustup, clang 18, z3 4.8.12, bpftool). Only the repo is mounted, writable. |
| `shieldsmith` | 6.8.0-134 (has most fixes) | Default test VM |
| `shieldsmith-ga` | 6.8.0-31, the Ubuntu 24.04 release kernel | Test VM without the AF_ALG fix (CVE-2025-39964) |
| (planned) | v7.2 with `kernels/v7.2-unfixed.patch` | Test VM without the AF_ALG and overlayfs copy-up fixes. The kernel build has not succeeded yet. |

The host (Mac) runs only `driver/`, which uses the standard library and nothing else. Its job:
- run `limactl shell` on each VM in turn;
- carry results between the VMs, which can't reach each other;
- start the writer (`claude -p --safe-mode --tools ""`, launched from an empty directory, so it has no tools, settings, CLAUDE.md or memory).

## Running

```
# build VM: build and run the checker regression (Copy Fail shield + 7 broken variants)
limactl shell shieldsmith-build -- sh -c '. ~/.cargo/env && cd <repo> && cargo build --release && cargo test --release -p checker'

# host
(cd driver && cargo build --release --offline)
driver/target/release/shieldsmith-driver build pipeline/cases/<cve> <work dir>          # shield from ir.json, then every check
driver/target/release/shieldsmith-driver spec pipeline/cases/<cve> [rounds]             # AI drafts ir.json; writes ir.draft.json
driver/target/release/shieldsmith-driver check pipeline/cases/<cve> <shield.bpf.c> <work dir>
driver/target/release/shieldsmith-driver loop pipeline/cases/<cve> [rounds]
```

`build`, `check` and `loop` exit with 0 only for `VERIFIED`: 3 is `REJECTED`, 4 `UNVERIFIED`, 5 `PARTIALLY_VERIFIED`, and anything else means there is no verdict. `build` and `check` first delete earlier results from the work directory.

`SHIELDSMITH_TEST_VM` overrides the case's `test_vm`.

## A case

`cases/<cve>/case.json`:
- `input`: the CVE text and fix diff the writer sees.
- `tests`: the behavior test binary, from `crates/casetests`.
- `expect`: the result each test must give with the shield loaded.
- `attack`: which of those tests are the attack. If the attack is already refused without the shield, that test is reported as "not observable" rather than passed.
- `ir`: path to the typed specification ([format](../docs/specification.md)). Needed for `build`, and for a `VERIFIED` verdict.
- `spec`: optional, path to a hand-written SMT spec. Without `ir` it is the spec for the z3 check. With `ir` it is a second opinion, reported as "independent spec" and needed for `VERIFIED`. A lock spec describes the map the shield claims a slot in; for any other shield with several maps, `map` names the one.
- `attack_paths`: for each attack path in the specification, the behavior tests that exercise it.
- `review`: `{"spec_sha256": ..., "by": ..., "accepted_assumptions": [...], "accepted_routes": [{"route": ..., "reason": ...}]}`, filled in by the person who reviewed the specification. The hash is in the report; editing the specification voids the review. `accepted_routes` are bypass routes judged unable to carry the attack, each spelled in full as the report prints it; run the checks again after adding one.
- `coverage.targets`: optional `[[file, function], ...]`, the bug sites for the coverage check. Default: the functions the fix diff changes.
- `coverage.automatic`: set to `false` for a multiplexed-syscall sink (see below); the graph check is skipped and `manual_trace` is reported instead.
- `coverage.manual_trace`: notes from tracing by hand, used only when `automatic` is false, otherwise kept for comparison.

### What automatic coverage can and cannot do

The coverage check walks a call graph of the whole kernel (built once by `kernels/callgraph.sh`, which compiles v7.2 with `kgraph-cc` in place of clang to emit a call summary per file instead of an object) and asks: can a syscall reach the bug site without first running one of the shield's denying hooks? It is:

- **Sound and automatic** when the bug sits at a chokepoint reached by a dedicated syscall path, e.g. AF_ALG (`af_alg_sendmsg`) and Dirty Wrap (`tls_clone_plaintext_msg`), both reached through `sendmsg`. Here it reproduced the known AF_ALG `sendmmsg` bypass with no hand input.
- **An over-approximation** on data-dependent branches: it reported both `sendmsg` and `sendmmsg` as AF_ALG bypass routes, though only `sendmmsg`'s repeated-address case takes the no-security branch. Routes are "to review", cleared when the shield observes the route (fentry/kprobe/sys_enter) or a behavior test denies it.
- **Not sound** for a multiplexed-syscall sink: `setsockopt`/`ioctl` are one syscall dispatching many operations behind an optname/cmd switch, and `sk_setsockopt` is also called kernel-internally, so the graph flags every caller as reaching the sink. reuseport is such a case and sets `coverage.automatic=false`.

The writer never sees the case file, tests or spec, only the failures they produce.

## Verdicts

`VERIFIED`, `PARTIALLY_VERIFIED`, `UNVERIFIED` or `REJECTED`: see [the criteria](../docs/specification.md#verdicts).

In the test VM, each shield's tests run three times: before loading, with the shield, and after unloading it and then trying to load a deliberately invalid copy. An attack test counts only if the attack worked without the shield.

## Writer-loop results, 2026-12-20 (measured)

At most 4 rounds per CVE, independent writer each round.

| CVE | Rounds | What failed along the way | Final shield: what was actually checked |
|---|---|---|---|
| CVE-2026-52910 reuseport | 1 | nothing | Compiles, loads, and passes behavior tests (replace and detach denied, traffic allowed). No spec, coverage traced by hand only. |
| CVE-2021-3493 overlayfs file caps | 3 | round 1: verifier rejected; round 2: compile error | Compiles and loads only. No behavior test for this CVE yet. |
| CVE-2023-0386 overlayfs copy-up | 1 | nothing | Loads, allows normal copy-up. Blocking the attack was not observable on 6.8.0-134. |
| CVE-2025-39964 AF_ALG | 2 | round 1: the sendmmsg route got past it, and a send before the key was set left a stale slot | On 6.8.0-31 (fix absent), it now denies the second writer on both the sendmsg and the sendmmsg route. The writer fixed the bypass from the test failure alone. |
| CVE-2026-53362 IPv6 splice | 1 | nothing in the loop | Behavior tests pass. The z3 check was added after the loop; see below. |

These runs predate the verdicts above. "pass" in their `verdict.txt` means that no check failed, not that the shield is proved. The summary in each round directory lists which checks were unchecked.

z3 on the IPv6 writer's shield, after the loop:
- **Attack check, refuted.** The counterexample is a kernel-internal socket, which the shield exempts. Userspace can't splice into those, so this is a gap in the spec. The spec format can't yet say "user sockets only".
- **Normal-use check, refuted.** The shield also denies splice into raw IPv6 sockets. That's real over-blocking.

## Checker assumptions (z3)

- Reads of the spec's fields succeed.
- Hook arguments listed in the spec's `nonnull` are never NULL.
- Pointers followed by the spec (for example `sock->sk`) are never NULL.
- The previous BPF-LSM return value is 0, because only one shield is attached.
- Map contents before the call are unknown. A lookup may or may not find an entry.
- Map updates never fail for lack of space, and every map is a hash map with 8-byte keys. Both are listed as critical in the report.

Without the two NULL assumptions, z3 reported NULL-pointer counterexamples that cannot happen in the kernel.

# Pipeline

Writer plus independent checks, in Rust. See the root README for the design.

## Machines

| VM | Kernel | Role |
|---|---|---|
| `shieldsmith-build` | Ubuntu 24.04, 6.8.0-134 | Builds everything (Rust 1.98.1 via rustup, clang 18, z3 4.8.12, bpftool). Only the repo is mounted, writable. |
| `shieldsmith` | 6.8.0-134 (has most fixes) | Default test VM |
| `shieldsmith-ga` | 6.8.0-31, the Ubuntu 24.04 release kernel | Test VM without the AF_ALG fix (CVE-2025-39964) |
| `shieldsmith-unfixed` | v7.2 with `kernels/v7.2-unfixed.patch` | Test VM without the AF_ALG and overlayfs copy-up fixes |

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
driver/target/release/shieldsmith-driver check pipeline/cases/<cve> <shield.bpf.c> <work dir>
driver/target/release/shieldsmith-driver loop pipeline/cases/<cve> [rounds]
```

`SHIELDSMITH_TEST_VM` overrides the case's `test_vm`.

## A case

`cases/<cve>/case.json`:
- `input`: the CVE text and fix diff the writer sees.
- `tests`: the behavior test binary, from `crates/casetests`.
- `expect`: the result each test must give with the shield loaded.
- `attack`: which of those tests are the attack. If the attack is already refused without the shield, that test is reported as "not observable" rather than passed.
- `spec`: optional, for the z3 check.
- `coverage`: optional. Lists bypass paths found by manual tracing. If every denying hook of a shield is one that a listed path skips, the coverage check fails.

The writer never sees the case file, tests or spec, only the failures they produce.

## Writer-loop results, 2026-12-20 (measured)

At most 4 rounds per CVE, independent writer each round.

| CVE | Rounds | What failed along the way | Final shield: what was actually checked |
|---|---|---|---|
| CVE-2026-52910 reuseport | 1 | nothing | Compiles, loads, and passes behavior tests (replace and detach denied, traffic allowed). No spec, coverage traced by hand only. |
| CVE-2021-3493 overlayfs file caps | 3 | round 1: verifier rejected; round 2: compile error | Compiles and loads only. No behavior test for this CVE yet. |
| CVE-2023-0386 overlayfs copy-up | 1 | nothing | Loads, allows normal copy-up. Blocking the attack was not observable on 6.8.0-134. |
| CVE-2025-39964 AF_ALG | 2 | round 1: the sendmmsg route got past it, and a send before the key was set left a stale slot | On 6.8.0-31 (fix absent), it now denies the second writer on both the sendmsg and the sendmmsg route. The writer fixed the bypass from the test failure alone. |
| CVE-2026-53362 IPv6 splice | 1 | nothing in the loop | Behavior tests pass. The z3 check was added after the loop; see below. |

"pass" in `runs/*/*/verdict.txt` means that no check failed, not that the shield is proved. The summary in each round directory lists which checks were unchecked.

z3 on the IPv6 writer's shield, after the loop:
- **Attack check, refuted.** The counterexample is a kernel-internal socket, which the shield exempts. Userspace can't splice into those, so this is a gap in the spec. The spec format can't yet say "user sockets only".
- **Normal-use check, refuted.** The shield also denies splice into raw IPv6 sockets. That's real over-blocking.

## Checker assumptions (z3)

- Reads of the spec's fields succeed.
- Hook arguments listed in the spec's `nonnull` are never NULL.
- Pointers followed by the spec (for example `sock->sk`) are never NULL.
- The previous BPF-LSM return value is 0, because only one shield is attached.
- Map contents are unknown. A lookup may or may not find an entry.

Without the two NULL assumptions, z3 reported NULL-pointer counterexamples that cannot happen in the kernel.

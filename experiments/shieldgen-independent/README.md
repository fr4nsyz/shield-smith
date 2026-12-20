# Shields written by independent AI sessions

Each CVE went to a fresh AI session that saw only the prompt in `PROMPT.md`. Those sessions had no tools and no access to this repo. Every `shield.bpf.c` here is the session's output, unchanged. Where a repair was needed to test the rest of the logic, it lives in a separate `shield-compile-repaired.bpf.c`, and the diff is shown below.

Test VM: lima `shieldsmith`, Ubuntu 24.04, kernel 6.8.0-134 arm64, clang 18.1.3. Source checks use Linux v7.2. All results are measured unless marked otherwise.

| CVE | Compiles | Kernel verifier | Behavior in VM | Coverage / adequacy check |
|---|---|---|---|---|
| CVE-2026-53362 IPv6 splice | no output | - | - | The session was stopped by a safety classifier. No shield was produced. |
| CVE-2025-39964 AF_ALG concurrent writes | yes | accepts | Sequential writes ok. A concurrent second writer is denied. ENOKEY then ok (no stuck-busy bug). | Bypassed by sendmmsg. With the second sendmmsg message blocked in af_alg_sendmsg, the busy map has 0 entries, the same as our hand-written shield. The session claimed sendmmsg is covered; that claim is false. |
| CVE-2026-52910 reuseport cBPF | no | - | After 2 repairs: first cBPF attach allowed; replace and detach denied; UDP send to the group allowed. | Every caller that frees a reuseport prog (filter.c:1578, 1649; sock.c:1512) is reached only through sk_setsockopt. sk_setsockopt runs only after security_socket_setsockopt (socket.c:2345), or from bpf_setsockopt and MPTCP, and neither of those allows SO_ATTACH/DETACH_REUSEPORT_*. Covered (source-verified on v7.2). |
| CVE-2021-3493 overlayfs file caps | yes | rejects | - | The verifier refuses to read the `value` argument (`const void *`) of lsm/inode_setxattr on 6.8: "arg3 type UNKNOWN is not a struct". |
| CVE-2023-0386 overlayfs copy-up | yes | accepts | In a user-namespace overlay mount: copy-up of a file the user owns is ok; a root-owned file gives EOVERFLOW. These are the same results as with no shield. | The shield's deny path cannot be exercised on this kernel. The upstream check (copy_up.c:1152) returns EOVERFLOW before the shield's hook runs (copy_up.c:732). The run does show the shield causes no false denial on mapped files. |

Repairs to the reuseport shield (in `shield-compile-repaired.bpf.c`):
1. `struct rcu_head *head` became `struct callback_head *head`. In vmlinux.h, `rcu_head` is a macro for `callback_head`, so the BPF_PROG wrapper declared conflicting types and clang failed.
2. The final `return -EPERM` goes through an empty `asm volatile`. Without it, clang emits `r0 = -(x & 1)`, and the 6.8 verifier loses the bounds of a negated value, so it rejects the program because the LSM return value might fall outside [-4095, 0].

Scripts (run inside the VM as root):
- `load-all.sh` compiles and loads every shield as written.
- `<cve>/run-vm.sh` runs that shield's behavior tests.
- The copy-up test sets `kernel.apparmor_restrict_unprivileged_userns=0` for the length of the run and restores it on exit.

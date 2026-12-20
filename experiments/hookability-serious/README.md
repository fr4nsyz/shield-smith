# Can a shield block it? 20 kernel CVEs exploited in the wild

Method:
- Population: every Linux kernel entry in CISA's Known Exploited Vulnerabilities catalog (version 2026.12.18), 33 CVEs in total. These are bugs confirmed to be used by real attackers.
- Drew 20 at random with seed 20261220. `fetch.py` reproduces the sample.
- Fix commits:
  - Kernel CVE database where present, otherwise NVD reference links.
  - Five were filled in from memory, each confirmed by matching the commit subject on GitHub: RDS 799c10559d60, binfmt_elf a87938b2e246, nf_tables SET_ID 470ee20e069a, overlayfs 4f11ada10d0a, ALSA 56b88b50565c.
- Read each fix, and confirmed in v7.2 source that every hook named below exists.
- These are my judgments from reading code. No shield here was written or tested, except the Copy Fail one from the earlier experiment.

## Result

| Can a shield block it? | Count |
|---|---|
| Yes, precisely: refuse only the operation that triggers the bug | 8 |
| Yes, by taking the feature away from unprivileged users or user namespaces (root keeps it) | 5 |
| Yes, but only by switching off a narrow feature for everyone | 4 |
| No: the attacker is a malicious USB device | 3 |

17 of 20 can get a blocking shield, and 8 of those can be precise. The random sample of all kernel CVEs gave 5 of 20. The difference is what kind of bug attackers actually use: local syscall bugs, which pass through hooks.

## Each CVE

**Precise**
- **CVE-2026-31431, Copy Fail (AF_ALG crypto sockets plus splice).**
  - Refuse spliced sends to AF_ALG sockets at the socket-send hook.
  - Already built, proved, and tested in the VM.
- **CVE-2026-53362, IPv6 UDP buffer overflow with MSG_MORE plus splice.**
  - Refuse spliced sends to UDP-over-IPv6 sockets at the socket-send hook. It is the same pattern as Copy Fail.
  - Userspace cannot set the splice flag directly, so the `sendmmsg()` hook-skip doesn't apply.
- **CVE-2025-39964, concurrent writes to one AF_ALG socket.**
  - Mark a socket busy at the socket-send hook, clear the mark when `af_alg_sendmsg` returns (a function-exit probe), and refuse a second send while busy.
  - This is precise but needs stored state across two attach points, so it is harder to verify than Copy Fail.
- **CVE-2026-52910, use-after-free when a reuseport classic BPF filter is replaced while packets arrive.**
  - At the setsockopt hook, refuse SO_ATTACH_REUSEPORT_CBPF when the socket group already has a filter, and refuse SO_DETACH_REUSEPORT_BPF. Both are visible in the hook arguments and the socket structure.
  - Collateral: live replacement of reuseport filters, which is rare.
- **CVE-2014-3153, futex requeue (Towelroot).**
  - No security hook covers futex. A modify-return probe on the futex syscall entry can refuse FUTEX_CMP_REQUEUE_PI when both addresses are equal. Syscall entry points allow this, per the `ALLOW_ERROR_INJECTION` macro in include/linux/syscalls.h.
  - The arguments are plain register values, so there is no time-of-check issue.
- **CVE-2017-1000253, stack corruption loading large PIE binaries.**
  - At the exec hook, refuse running setuid or file-capability binaries with oversized argument and environment strings.
  - The threshold is a judgment call.
- **CVE-2021-3493, Ubuntu overlayfs lets unprivileged users set file capabilities.**
  - At the setxattr hook, refuse `security.capability` from inside a user namespace on overlayfs.
- **CVE-2023-0386, overlayfs copies up setuid files from a nosuid mount.**
  - At the copy-up hook, refuse copying setuid, setgid, or file-capability files whose owner isn't mapped in the mounter's namespace.

**Take the feature away from unprivileged users only**
- **CVE-2021-22600, AF_PACKET double free.**
  - Exploited from a user namespace, where an unprivileged user gets CAP_NET_RAW.
  - Refuse AF_PACKET sockets created inside user namespaces. tcpdump as root keeps working.
- **CVE-2022-2586, nf_tables cross-table reference.**
  - Refuse nftables netlink configuration from user namespaces.
  - A precise shield would have to parse nftables netlink batches in the netlink-send hook. That is possible in principle, but large.
- **CVE-2024-1086, nf_tables verdict double free.** Same as above.
- **CVE-2016-5195, Dirty COW.**
  - Refuse unprivileged writes to `/proc/<pid>/mem` and ptrace memory pokes.
  - This breaks debuggers for normal users.
  - Coverage is hard here: every kernel path that writes through FOLL_FORCE has to be found.
- **CVE-2019-13272, PTRACE_TRACEME credential bug.**
  - Refuse PTRACE_TRACEME for unprivileged processes at the ptrace-traceme hook.
  - This breaks `gdb` launching programs.

**Narrow feature off for everyone**
- **CVE-2010-3904, RDS sockets arbitrary write.** Refuse creating RDS sockets, which are rarely used.
- **CVE-2022-0995, watch-queue filter out-of-bounds write.**
  - Refuse the IOC_WATCH_QUEUE_SET_FILTER ioctl.
  - The filter contents are in user memory, so they can't be checked safely at the hook.
- **CVE-2023-0266, ALSA 32-bit control ioctl race.** Refuse the 32-bit compat element read and write ioctls, which breaks 32-bit audio apps.
- **CVE-2025-39682, kernel TLS receive handles zero-length records wrongly.**
  - Refuse turning on kernel TLS receive (setsockopt SOL_TLS, TLS_RX).
  - TLS libraries fall back to userspace decryption.

**Not blockable: malicious USB device**
- CVE-2024-53104, USB webcam driver out-of-bounds write.
- CVE-2024-53150, USB audio out-of-bounds read.
- CVE-2024-53197, USB audio out-of-bounds access.
- These are used with physical access (phone forensics tools). Device input passes no hook a shield can use.

## What this means for the project
- **The pipeline is useful where it counts.** For bugs attackers actually use, a shield is possible in 17 of 20, and precise in 8.
- **Shields fall into a few templates:**
  - refuse spliced sends to socket type X (2 cases);
  - refuse a feature inside user namespaces (3);
  - refuse one ioctl or setsockopt (several).
  A generator and checker built around templates would cover much of this set.
- **The precise cases need more than Copy Fail's model:**
  - stored state across two attach points (the concurrent-writes bug);
  - syscall-entry probes rather than security hooks (futex);
  - reading kernel structures through several pointers (the reuseport and overlayfs ones).
- **Coverage questions are real here too.** Dirty COW has several write paths. The nf_tables ones need every netlink route into nftables covered. These are good benchmark cases for automatic route-checking.
- **Limits of this sample:**
  - The catalog is small (33) and skewed toward famous old privilege-escalation bugs.
  - Most of these have public exploits.
  - None of the shields above, except Copy Fail, has been written or tested.

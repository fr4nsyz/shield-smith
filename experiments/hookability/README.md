# Can a shield block it? 20 random kernel CVEs from 2026

Method:
- Took a random sample of 20 of the 11,133 kernel CVEs published in 2026, from the kernel's own CVE database (git.kernel.org vulns repo, commit e5f17e24). The seed is 20261220; `fetch.py` reproduces the sample.
- Read each CVE description and fix diff, and checked kernel v7.2 source where it mattered.
- Classified each by whether an eBPF program at a kernel security hook could refuse the attack.
- These are my judgments from reading the code. None of them were tested in a VM.

## Result

| Can a shield block it? | Count |
|---|---|
| Yes, precisely (only the attack is refused) | 3 |
| Only by switching off a whole feature | 2 |
| No: the attacker is a remote machine or a device, and no hook sees their input | 6 |
| No shield needed: not triggerable by an unprivileged attacker | 9 |

So 5 of 20 can get a blocking shield, or 5 of the 11 an attacker can actually trigger. With only 20 samples the true rate is wide open: roughly 11% to 47% of all kernel CVEs (95% interval, computed, not measured beyond this sample).

## Each CVE

**Blockable precisely**
- **CVE-2026-139110**, AppArmor lets a confined process disconnect sockets (connect with address family AF_UNSPEC).
  - Shield: the socket-connect hook sees the address family in a kernel copy and can refuse AF_UNSPEC.
  - Would need scoping to the confined processes, or it breaks normal disconnects.
- **CVE-2026-53390**, in-kernel SMB server (ksmbd) reads past a buffer when checking a malformed access-control entry.
  - The malformed data is first stored as a `security.NTACL` extended attribute through `vfs_setxattr`. That path runs the setxattr security hook with the value in kernel memory (fs/xattr.c:309).
  - Shield: parse the attribute at write time and refuse malformed entries. The parsing is complex.
  - It doesn't protect against bad attributes already on disk.
- **CVE-2026-98730**, Intel Bluetooth PCIe driver overflows a 4096-byte buffer on an oversized packet sent through the raw HCI user channel. That channel requires CAP_NET_ADMIN.
  - Shield: the socket-send hook sees the message size; refuse Bluetooth sends over 4092 bytes.
  - **That shield would be bypassable** via the `sendmmsg()` path that skips the send hook (net/socket.c:2668-2684). The Bluetooth send function (net/bluetooth/hci_sock.c:1798) does not reject a destination address, so repeated messages to the same dummy address skip the hook. This is the second real case of that hole. It is predicted from source and not yet tested.

**Blockable only by switching off a feature**
- **CVE-2026-143160**, SMC sockets: a race between a diagnostics read and connection teardown (use-after-free).
  - The trigger is a timing race, which no hook can see. The only option is to refuse creating SMC sockets at all.
- **CVE-2026-45852**, software RDMA driver (rxe): double free when copying a result to user memory fails.
  - The failure depends on the user's memory layout, which no hook sees. The only option is to refuse opening RDMA user devices.

**Not blockable: remote or device attacker**
- **CVE-2026-31393**, Bluetooth L2CAP out-of-bounds read on a short info-response packet from a remote device. Incoming Bluetooth packets pass no security hook.
- **CVE-2026-43378**, ksmbd use-after-free in file open, triggered by a remote SMB client race. The only fix short of patching is turning off ksmbd.
- **CVE-2026-72320**, nftables gives the wrong firewall verdict for inverted set lookups. It affects remote packets, and no hook can correct rule evaluation.
- **CVE-2026-97433**, NVMe driver walks a malformed log from a malicious NVMe device.
- **CVE-2026-98771**, USB storage driver leaks heap bytes through sysfs when a malicious USB device sends a short transfer.
- **CVE-2026-98805**, TIPC encryption reuses AES-GCM nonces when a peer changes keys. This is a protocol flaw in kernel-internal traffic.

**No shield needed: not triggerable by an unprivileged attacker**
- **CVE-2026-138968**, Intel IOMMU shift overflow. Only a 32-bit x86 configuration that isn't deployed in practice.
- **CVE-2026-143246**, GPIO descriptor leak when an allocation fails at driver setup.
- **CVE-2026-23207**, Tegra SPI interrupt-handler race (hardware timing).
- **CVE-2026-53327**, debug-objects lock assertion on real-time kernels.
- **CVE-2026-64020**, NVMe memory leak on peer-to-peer DMA, which needs root-configured P2P memory.
- **CVE-2026-68252**, AMD GPU `BUG_ON` downgraded to a warning. The address comes from driver internals as far as the diff shows; not fully certain.
- **CVE-2026-93253**, boot-time memory free warning with the `nohz_full` boot option.
- **CVE-2026-97963**, stmmac network driver uses an uninitialized lock. It needs CAP_NET_ADMIN to configure traffic scheduling.
- **CVE-2026-98080**, btrfs corruption during balance with quotas. It needs root (the balance ioctl).

## What this means for the project
- **Most kernel CVEs don't need a shield.** The kernel assigns a CVE to nearly every bug fix. A random sample is mostly leaks, races in drivers, and root-only bugs. The pipeline's first job is triage: "no shield needed", "no shield possible", or "shield possible".
- **Remote and device attackers are out of reach for security-hook shields.** Shirudo can also attach to network packet hooks (XDP, netfilter), which might cover some network cases. None of the six here looks fixable that way.
- **The rate that matters is for bugs worth shielding.** This sample measures all kernel CVEs. A second sample drawn from serious bugs would measure what users care about: local privilege escalation with a public exploit, or ones listed in CISA's known-exploited list.

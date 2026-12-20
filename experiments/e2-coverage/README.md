# E2: coverage (O5) for the Copy Fail shield at lsm/socket_sendmsg

Question: on Linux v7.2 (`third_party/linux-v7.2`, shallow clone of tag v7.2), does every user-reachable path that delivers a MSG_SPLICE_PAGES message to an AF_ALG socket's sendmsg op pass `security_socket_sendmsg` with the same msghdr?

Method: manual source reading plus grep. This is the baseline the coverage analyzer must beat. It is not sound: indirect calls, macros and other spellings can be missed.

## Answer for v7.2: covered (manual, not machine-checked)

User-reachable producers of MSG_SPLICE_PAGES (57 references in .c files, triaged):
- `fs/splice.c:874` `splice_to_socket` sets the flag, then calls `sock_sendmsg`. That calls `__sock_sendmsg`, which runs the LSM hook (net/socket.c:785-790). **Covered.**
- `net/core/skbuff.c:3370` (`__skb_send_sock`) calls either `sendmsg_unlocked`, which goes through `sock_sendmsg` and is LSM-checked (skbuff.c:3301-3308), or `sendmsg_locked`, a proto-level op used only by TCP. **Covered, or not reachable for AF_ALG.**
- The remaining setters are in-kernel protocol users on their own TCP or UDP sockets: ceph, rxrpc, sunrpc, tls, kcm, rds, nvme, iscsi, drbd, dlm, ocfs2, espintcp, siw. **Not AF_ALG.**
- Syscall paths strip the flag:
  - `sendmsg`/`sendmmsg`: `flags &= ~MSG_INTERNAL_SENDMSG_FLAGS` at net/socket.c:2248 and 2666.
  - io_uring: io_uring/net.c:704 and 1564.
  - Userspace cannot set it directly.

Direct `sock->ops->sendmsg` calls that skip the hook:
- `net/socket.c:2681`, the sendmmsg repeat-address fast path. MSG_SPLICE_PAGES is already stripped there, so it is **not a bypass for this shield**.
- `net/smc/af_smc.c:2825` sends on the SMC clcsock, which is TCP.
- `drivers/target/iscsi/iscsi_target_util.c:1143` sends on an iscsi TCP connection socket.
- `drivers/vhost/net.c:504/840/942` send only on AF_PACKET, tun, or tap sockets (net.c:1479, 1510, 1513).
- **None of them reach AF_ALG.**

Context fidelity: `__sock_sendmsg` passes the same `msg` object to the hook and then to `ops->sendmsg`, with no user-writable step in between. The `msg_flags` value the shield checks is the value `af_alg_sendmsg` acts on.

## Finding: the general hazard is real
`____sys_sendmsg` (net/socket.c:2668-2684) skips `security_socket_sendmsg` for `sendmmsg()` messages after the first one to a repeated destination address. The kernel comment says: "omit asking LSM's decision". A `socket_sendmsg` shield keyed on anything that differs per message (size, cmsg, payload-derived state) is bypassable through sendmmsg. The Copy Fail shield is safe only because its key flag is kernel-internal and stripped before this point.

## Cost and implication
- About 30 minutes of manual reading for one sink on one kernel version (estimate).
- It needed domain knowledge that a grep-based tool would not encode: which sockets vhost and SMC can hold, and which flags syscalls strip.
- Automating this precisely (indirect calls through `proto_ops`, per-socket-type reachability) is the open research problem.
- Next step: decide whether to build on PeX-style LLVM IR analysis or on CodeQL.

# Live demo: exploit, then shield, in a cluster

A single-node Kubernetes cluster (k3s) standing in for an internal network: a
front-end app that talks to two internal services, plus a workload pod that
plays a compromised container. The node runs a **vulnerable** kernel
(Ubuntu 6.8.0-31, the frozen April-2024 build, which predates the fixes for
all three CVEs below). Containers share the node kernel, so one node-level
BPF-LSM shield protects every pod.

The demo runs each CVE in two phases with a clean environment between:

1. **Bad case.** The workload pod performs the vulnerable action on the
   unpatched node; the outcome is captured.
2. **Reset.** The environment is returned to a clean state.
3. **Good case.** shield-smith's shield is loaded on the node (via Shirudo as
   a signed, attested upatch once that path is wired; via the in-cluster
   loader otherwise), and the same action is denied.

## Honest scope

- The shields block kernel exploit primitives at a syscall/LSM/kernel-function
  hook. They are **not** network microsegmentation between services. The
  services layer is set dressing for a believable cluster; the real beat is a
  compromised pod's kernel action being blocked on the node.
- The **bad-case action** is the operator's to supply (`exploit.cmd` in each
  case). This repo does not author weaponized exploits. For AF_ALG and
  reuseport the existing behavior tests in `crates/casetests` drive the
  vulnerable path at a behavioral level and are wired in as the action; for
  Dirty Wrap the slot is left for the operator.

## CVEs

| CVE | Name | Hook | Action source |
|---|---|---|---|
| CVE-2025-39964 | AF_ALG concurrent writes | lsm/socket_sendmsg + fentry | `casetests` (in repo) |
| CVE-2026-52910 | reuseport prog free race | lsm/socket_setsockopt + fexit | `casetests` (in repo) |
| CVE-2026-145930 | Dirty Wrap (kTLS) | lsm/socket_sendmsg or fentry/tls_* | operator-supplied |

## Layout

- `cluster/` k8s manifests: namespace, two internal services, the app, the workload pod.
- `shield/` the in-cluster shield loader (privileged DaemonSet) and, later, the Shirudo upatch puller.
- `harness/` the two-phase run and reset scripts.

## Running

See `harness/run.sh`. It drives one CVE at a time on the node named by
`SHIELDSMITH_DEMO_VM` (default `shieldsmith-ga`).

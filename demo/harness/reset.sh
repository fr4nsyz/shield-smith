#!/bin/sh
# Return the environment to a clean state between phases: unload any demo
# shield and recreate the workload pod so each phase starts fresh.
#
# A VM snapshot restore would be stronger; Apple vz does not expose lima
# snapshots, so this is a scripted reset. It is sufficient here because the
# path-exercise actions do not persist state (no real corruption).
set -eu
VM=${SHIELDSMITH_DEMO_VM:-shieldsmith-ga}
limactl shell "$VM" -- sudo rm -rf /sys/fs/bpf/shieldsmith_demo 2>/dev/null || true
kube() { limactl shell "$VM" -- env KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl "$@"; }
kube -n shieldsmith-demo rollout restart deploy/workload >/dev/null 2>&1 || true
kube -n shieldsmith-demo rollout status deploy/workload --timeout=60s >/dev/null 2>&1 || true

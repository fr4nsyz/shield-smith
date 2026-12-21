#!/bin/sh
# Two-phase demo for one CVE: bad case (unpatched) -> reset -> good case (shield loaded).
#
#   CVE=cve-2025-39964 demo/harness/run.sh
#
# Env: SHIELDSMITH_DEMO_VM (node, default shieldsmith-ga), REPO (default: two levels up).
# The shield is loaded host-side with bpftool here; Shirudo's signed-upatch pull
# replaces this step once the operator VM is wired (see demo/shield/README.md).
set -eu
REPO=${REPO:-$(cd "$(dirname "$0")/../.." && pwd)}
VM=${SHIELDSMITH_DEMO_VM:-shieldsmith-ga}
PIN=/sys/fs/bpf/shieldsmith_demo
. "$(dirname "$0")/config.sh"

node() { limactl shell "$VM" -- "$@"; }
kube() { limactl shell "$VM" -- env KUBECONFIG=/etc/rancher/k3s/k3s.yaml kubectl "$@"; }
pod()  { kube -n shieldsmith-demo exec deploy/workload -- sh -c "$1"; }

unload() { node sudo rm -rf "$PIN" 2>/dev/null || true; }
load() {
  [ -n "${SHIELD_OBJ:-}" ] || { echo "no shield object for $CVE (set DW_SHIELD_OBJ for Dirty Wrap)"; exit 1; }
  [ -n "$MODULES" ] && node sudo modprobe $MODULES || true
  node sudo bpftool prog loadall "$REPO/$SHIELD_OBJ" "$PIN" autoattach
}

action() {
  [ -n "${ACTION:-}" ] || { echo "(no action wired for $CVE; operator supplies it)"; return 0; }
  pod "$ACTION" 2>&1 || true
}

reset() { "$(dirname "$0")/reset.sh"; }

echo "== $CVE on node $VM =="
echo "-- phase 1: bad case (no shield) --"
unload
BAD=$(action); echo "$BAD"
echo "-- reset --"
reset
echo "-- phase 2: good case (shield loaded) --"
load
GOOD=$(action); echo "$GOOD"
unload
echo
echo "== outcome =="
echo "bad : $BAD"
echo "good: $GOOD"

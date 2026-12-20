# Per-CVE demo config: the shield object, and the bad-case action to run in
# the workload pod. The action for AF_ALG and reuseport is an in-repo
# path-exercise binary (not an exploit). Dirty Wrap's action is operator-supplied.
#
# ACTION runs inside the workload pod. It should exit 0 and print a line the
# harness can show; the shield flips the outcome between bad and good phases.

case "${CVE:?set CVE}" in
  cve-2025-39964)
    SHIELD_OBJ="pipeline/runs/cve-2025-39964/20261220-020133/round-2/shield.o"
    ACTION="/opt/shieldsmith/cve-2025-39964"
    MODULES="algif_skcipher"
    ;;
  cve-2026-52910)
    SHIELD_OBJ="pipeline/runs/cve-2026-52910/20261220-015629/round-1/shield.o"
    ACTION="/opt/shieldsmith/cve-2026-52910"
    MODULES=""
    ;;
  cve-2026-145930)
    # Shield object produced by the pipeline (compile+load pass, coverage needs-review).
    SHIELD_OBJ="${DW_SHIELD_OBJ:-pipeline/runs/cve-2026-145930/20261220-111735/round-2/shield.o}"
    # Operator-supplied bad-case action. Left empty on purpose.
    ACTION="${DW_EXPLOIT_CMD:-}"
    MODULES="tls"
    ;;
  *)
    echo "unknown CVE: $CVE" >&2; exit 2;;
esac

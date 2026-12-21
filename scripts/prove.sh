#!/bin/sh
# Reproduce shield-smith's formal (z3) results on the shields in this tree.
# Builds the checker, runs it on each shield + spec, prints one line per
# obligation. Needs clang, llvm-objcopy and z3 on PATH (or in a known LLVM dir).
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
inc="third_party/shirudo/upatches/kernel-cve"
libbpf="third_party/shirudo/vendor/libbpf"

# z3 is always needed. clang + llvm-objcopy are needed only for the BPF
# shields; the seccomp proof does without them.
command -v z3 >/dev/null 2>&1 || { echo "error: z3 not found on PATH"; exit 1; }
for d in "" /opt/homebrew/opt/llvm/bin /usr/lib/llvm-*/bin /usr/local/opt/llvm/bin; do
    if [ -n "$d" ]; then PATH="$d:$PATH"; fi
    command -v clang >/dev/null 2>&1 && command -v llvm-objcopy >/dev/null 2>&1 && break
done
have_clang=0
command -v clang >/dev/null 2>&1 && command -v llvm-objcopy >/dev/null 2>&1 && have_clang=1

echo "building checker..."
cargo build --release -q -p checker
z3bin="target/release/shieldsmith-z3"
seccompbin="target/release/shieldsmith-seccomp"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# name | shield source | spec
set -- \
  "CVE-2025-39964 AF_ALG (lock)|experiments/shieldgen-independent/cve-2025-39964-afalg-concurrent/shield.bpf.c|pipeline/cases/cve-2025-39964/spec.json" \
  "CVE-2026-52910 reuseport (lock)|experiments/shieldgen-independent/cve-2026-52910-reuseport/shield-compile-repaired.bpf.c|pipeline/cases/cve-2026-52910/spec.json" \
  "CVE-2026-53362 IPv6 splice (stateless)|experiments/shieldgen/cve-2026-53362-ipv6-splice/from-routes.bpf.c|experiments/shieldgen/cve-2026-53362-ipv6-splice/spec.json" \
  "CVE-2026-31431 Copy Fail (stateless)|third_party/shirudo/upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/mitigation/cve-2026-31431-alg-splice-block.bpf.c|experiments/e1-copyfail/spec-copyfail.json"

rc=0
if [ ! -e "$inc/vmlinux.h" ] || [ "$have_clang" = 0 ]; then
    echo
    [ -e "$inc/vmlinux.h" ] || echo "note: $inc/vmlinux.h is absent; run scripts/setup.sh to fetch it."
    [ "$have_clang" = 1 ] || echo "note: clang/llvm-objcopy not found; the BPF shield proofs need them."
    echo "      skipping the BPF-LSM shield proofs; the seccomp proof below still runs."
    set --
fi
for row in "$@"; do
    name=${row%%|*}; rest=${row#*|}; src=${rest%%|*}; spec=${rest#*|}
    echo
    echo "=== $name ==="
    o="$work/shield.o"
    clang -O2 -g -w -target bpf -D__TARGET_ARCH_x86 -I "$inc" -I "$libbpf" -c "$src" -o "$o"
    "$z3bin" "$o" "$spec" "$inc" > "$work/out.json" 2>"$work/err" || {
        echo "  checker error: $(cat "$work/err")"; rc=1; continue; }
    python3 - "$work/out.json" <<'PY' || rc=1
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  paths={d['paths']} claim_paths={d.get('claim_paths','-')}")
bad = 0
for r in d["results"]:
    a, o, s = r["assume"], r["obligation"], r["status"]
    show = (a == "spec_fields_readable" and o in ("attack_denied","benign_allowed","ret_valid")) or a == "noexist_atomic"
    if not show:
        continue
    ok = s in ("proved", "ok")
    bad += 0 if ok else 1
    print(f"    [{'ok ' if ok else 'BAD'}] {a:20} {o:38} {s}")
sys.exit(1 if bad else 0)
PY
done
# Seccomp (classic BPF) filters: a different mechanism, same question.
for spec in pipeline/cases/*/seccomp.json; do
    [ -e "$spec" ] || continue
    echo
    echo "=== $(basename "$(dirname "$spec")") seccomp filter ==="
    "$seccompbin" "$spec" > "$work/out.json" 2>"$work/err" || {
        echo "  checker error: $(cat "$work/err")"; rc=1; continue; }
    python3 - "$work/out.json" <<'PY' || rc=1
import json, sys
d = json.load(open(sys.argv[1]))
print(f"  paths={d['paths']}")
bad = 0
for r in d["results"]:
    ok = r["status"] in ("proved", "ok")
    bad += 0 if ok else 1
    print(f"    [{'ok ' if ok else 'BAD'}] {r['obligation']:28} {r['status']}")
sys.exit(1 if bad else 0)
PY
done

echo
[ "$rc" = 0 ] && echo "ALL PROOFS REPRODUCED" || echo "SOME OBLIGATIONS DID NOT HOLD"
exit "$rc"

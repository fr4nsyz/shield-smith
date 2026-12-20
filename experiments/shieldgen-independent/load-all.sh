#!/bin/sh
# Run inside the VM as root: compile each independent shield as written and try to load it.
HERE=$(cd "$(dirname "$0")" && pwd)
S=$HERE/../..
OUT=/tmp/shieldsmith-indep
mkdir -p "$OUT"
modprobe algif_skcipher 2>/dev/null
for d in "$HERE"/cve-*/; do
    n=$(basename "$d")
    if ! clang -O2 -g -target bpf -I "$S/third_party/shirudo/upatches/kernel-cve" -I "$S/third_party/shirudo/vendor/libbpf" \
         -c "$d/shield.bpf.c" -o "$OUT/$n.o" 2>"$OUT/$n.cc.log"; then
        echo "$n: COMPILE FAILED"; grep -m3 error "$OUT/$n.cc.log"; continue
    fi
    pin=/sys/fs/bpf/indep_$(echo $n | tr - _)
    rm -rf "$pin"
    if bpftool prog loadall "$OUT/$n.o" "$pin" autoattach 2>"$OUT/$n.load.log"; then
        echo "$n: loaded and attached"; rm -rf "$pin"
    else
        echo "$n: LOAD FAILED"; grep -v "^libbpf: prog\|^-- \|^$" "$OUT/$n.load.log" | tail -4
    fi
done

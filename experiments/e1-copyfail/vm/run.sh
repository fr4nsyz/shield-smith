#!/bin/sh
# Run inside the VM as root: builds each shield variant natively, loads it via
# bpftool autoattach, runs replay.py, unloads. Prints one JSON line per variant.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
E1=$(dirname "$HERE")
SHIRUDO=$E1/../../third_party/shirudo
OUT=${OUT:-/tmp/shieldsmith-e1}
mkdir -p "$OUT"

grep -qw bpf /sys/kernel/security/lsm || { echo "BPF LSM not active: $(cat /sys/kernel/security/lsm)"; exit 1; }

echo "{\"variant\": \"none\", \"result\": $(python3 "$HERE/replay.py")}"
for src in "$E1"/build/*.bpf.c; do
    name=$(basename "$src" .bpf.c)
    obj=$OUT/$name.o
    pin=/sys/fs/bpf/shieldsmith_$name
    clang -O2 -g -w -target bpf -I "$SHIRUDO/upatches/kernel-cve" -I "$SHIRUDO/vendor/libbpf" -c "$src" -o "$obj"
    rm -rf "$pin"
    if ! bpftool prog loadall "$obj" "$pin" autoattach 2>"$OUT/$name.load.log"; then
        echo "{\"variant\": \"$name\", \"result\": \"load_rejected\", \"log\": \"$OUT/$name.load.log\"}"
        continue
    fi
    echo "{\"variant\": \"$name\", \"result\": $(python3 "$HERE/replay.py")}"
    rm -rf "$pin"
done

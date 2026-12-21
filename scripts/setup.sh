#!/bin/sh
# Fetch the third-party sources the BPF proofs and pipeline build against.
# They are not committed here (they carry their own licenses and a large
# generated vmlinux.h). The seccomp proof needs none of this.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dst="$root/third_party/shirudo"
# Pin: the Shirudo tree these shields and specs were written against.
rev="ae81e2cef042e07d219fb1fc7961422a3af9a5a4"
url="https://github.com/shirudo-dev/shirudo"

if [ -e "$dst/upatches/kernel-cve/vmlinux.h" ]; then
    echo "already present: $dst"
    exit 0
fi
echo "cloning $url @ $rev"
echo "(Shirudo may be access-restricted; if this fails, you still have the"
echo " seccomp proof, and can point the checker's include dir at any recent"
echo " kernel's vmlinux.h: bpftool btf dump file /sys/kernel/btf/vmlinux format c)"
mkdir -p "$root/third_party"
git clone --filter=blob:none "$url" "$dst"
git -C "$dst" checkout "$rev"
echo "done: $dst"

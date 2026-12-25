#!/bin/sh
# Fetch the third-party sources the BPF proofs and pipeline build against.
# They are not committed here (they carry their own licenses and a large
# generated vmlinux.h). The seccomp proof needs none of this.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

# fetch <directory> <a file it must contain> <url> <commit>
fetch() {
    dst="$root/third_party/$1"
    if [ -e "$dst/$2" ]; then
        echo "already present: $dst"
        return
    fi
    if [ -d "$dst" ] && ! rmdir "$dst"; then
        echo "incomplete: $dst; remove it and run this again"
        return 1
    fi
    echo "fetching $3 @ $4"
    # Renamed once complete, so an interrupted checkout is never used.
    rm -rf "$dst.part"
    git init -q "$dst.part" && git -C "$dst.part" fetch -q --depth 1 "$3" "$4" && git -C "$dst.part" checkout -q FETCH_HEAD && mv "$dst.part" "$dst" || return 1
    echo "done: $dst"
}

# Linux v7.2, the source tree the specifications cite (about 2 GB).
fetch linux-v7.2 Makefile https://github.com/torvalds/linux 8d3ae59288f1e7d58d76558a6ee96d533bc5019f

# The Shirudo tree these shields and specs were written against.
if ! fetch shirudo upatches/kernel-cve/vmlinux.h https://github.com/shirudo-dev/shirudo ae81e2cef042e07d219fb1fc7961422a3af9a5a4; then
    echo "Shirudo may be access-restricted. You still have the seccomp proof, and can"
    echo "point the checker's include dir at any recent kernel's vmlinux.h:"
    echo "bpftool btf dump file /sys/kernel/btf/vmlinux format c"
    exit 1
fi

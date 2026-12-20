#!/bin/sh
# Run in the build VM: call summaries for every C file of v7.2 built with Ubuntu's config.
# Uses kgraph-cc in place of clang, so no real objects are built; link steps fail and are ignored.
# output: ~/kg/cg/**/*.o.cg (input to kgraph cover), ~/kg/cg/_errors, ~/kg/cg/_build.log
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
SRC=$HOME/kg/src
OUT=$HOME/kg/out
CG=$HOME/kg/cg
mkdir -p "$SRC" "$OUT"
rsync -a --delete "$REPO/third_party/linux-v7.2/" "$SRC/"
cp /boot/config-"$(uname -r)" "$OUT/.config"
"$SRC/scripts/config" --file "$OUT/.config" --disable MODVERSIONS --disable DEBUG_INFO_BTF \
    --disable SYSTEM_TRUSTED_KEYS --disable SYSTEM_REVOCATION_KEYS --disable MODULE_SIG_ALL --disable MODULE_SIG
make -s -C "$SRC" O="$OUT" CC=clang olddefconfig
rm -rf "$CG" && mkdir -p "$CG"
cp "$OUT/.config" "$CG/_config"
KGRAPH_OUT=$CG KGRAPH_SRC=$SRC make -k -j"$(nproc)" -C "$SRC" O="$OUT" CC="$REPO/target/release/kgraph-cc" vmlinux modules >"$CG/_build.log" 2>&1 || true
echo "summaries: $(find "$CG" -name '*.cg' | wc -l)  failed: $(find "$CG/_errors" -type f 2>/dev/null | wc -l)"

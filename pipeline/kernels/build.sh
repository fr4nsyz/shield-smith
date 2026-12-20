#!/bin/sh
# Run in the build VM: build v7.2 with a revert patch as Debian packages.
# usage: build.sh <patch>   output: <repo>/build/kernels/*.deb
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
PATCH=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
NAME=$(basename "$PATCH" .patch)
SRC=$HOME/kbuild/$NAME
OUT=$REPO/build/kernels/$NAME
rm -rf "$SRC" && mkdir -p "$SRC" "$OUT"
cp -a "$REPO/third_party/linux-v7.2/." "$SRC/"
cd "$SRC"
patch -p1 --fuzz=0 < "$PATCH"
# Start from the running Ubuntu config, keep only loaded modules plus what the tests need.
sudo modprobe -a overlay algif_skcipher algif_hash 2>/dev/null || true
cp /boot/config-"$(uname -r)" .config
yes "" | make localmodconfig >/dev/null
scripts/config --set-str LOCALVERSION "-$NAME" --disable SYSTEM_TRUSTED_KEYS --disable SYSTEM_REVOCATION_KEYS \
    --enable BPF_LSM --enable DEBUG_INFO_BTF --enable DEBUG_INFO_BTF_MODULES --module OVERLAY_FS \
    --module CRYPTO_USER_API_SKCIPHER --module CRYPTO_USER_API_HASH --enable CRYPTO_CBC --enable CRYPTO_AES \
    --disable MODULE_SIG_ALL --disable MODULE_SIG
make olddefconfig >/dev/null
make -j"$(nproc)" bindeb-pkg >"$OUT/build.log" 2>&1
mv ../linux-image-*"$NAME"*.deb ../linux-headers-*"$NAME"*.deb "$OUT/" 2>/dev/null || true
ls "$OUT"

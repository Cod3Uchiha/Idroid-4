#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the translator, dynarmic with this repository's patch, into build/dynarmic:
#   build/dynarmic/src            its source at the pinned commit, patched
#   build/dynarmic/libjit.a       it and what it needs, in one library
#   scripts/build-dynarmic.sh save   writes the source's changes back to the patch
# Needs git, cmake, ninja, g++ and the Boost headers.
set -e
cd "$(dirname "$0")/.."
PATCH=$PWD/third_party/dynarmic/dynarmic.patch
OUT=$PWD/build/dynarmic
SRC=$OUT/src
COMMIT=a46601580d5512d324104f985b5f0209dc980ddc

if [ "$1" = save ]; then
  git -C "$SRC" add -A -N src
  git -C "$SRC" diff "$COMMIT" -- src > "$PATCH.new"
  mv "$PATCH.new" "$PATCH"
  exit
fi
mkdir -p "$OUT"
if [ ! -d "$SRC" ]; then
  rm -rf "$SRC.part"
  git clone -q https://github.com/azahar-emu/dynarmic "$SRC.part"
  git -C "$SRC.part" -c advice.detachedHead=false checkout -q $COMMIT
  git -C "$SRC.part" submodule -q update --init --depth 1 externals/mcl externals/fmt \
    externals/robin-map externals/xbyak externals/zycore externals/zydis
  git -C "$SRC.part" apply "$PATCH"
  mv "$SRC.part" "$SRC"
fi
cmake -S "$SRC" -B "$OUT/obj" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDYNARMIC_TESTS=OFF -DDYNARMIC_FRONTENDS=A64 -DDYNARMIC_USE_BUNDLED_EXTERNALS=ON -DDYNARMIC_WARNINGS_AS_ERRORS=OFF >/dev/null
cmake --build "$OUT/obj"
if [ -z "$(find "$OUT/libjit.a" -newer "$OUT/obj/src/dynarmic/libdynarmic.a" 2>/dev/null)" ]; then
  {
    echo "CREATE $OUT/libjit.a.new"
    find "$OUT/obj" -name '*.a' | sed 's/^/ADDLIB /'
    printf 'SAVE\nEND\n'
  } | ar -M
  mv "$OUT/libjit.a.new" "$OUT/libjit.a"
fi

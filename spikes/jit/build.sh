#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds jitrun and its guest programs on x86-64 Linux into build/jit. Needs cmake, ninja,
# g++, the Boost headers, aarch64-linux-gnu-gcc and npm (which carries SQLite's source).
set -e
cd "$(dirname "$0")"
HERE=$PWD
OUT=$HERE/../../build/jit
mkdir -p "$OUT/src"
OUT=$(cd "$OUT" && pwd)
SRC=$OUT/src

DYNARMIC=a46601580d5512d324104f985b5f0209dc980ddc
if [ ! -d "$SRC/dynarmic" ]; then
  git clone -q https://github.com/azahar-emu/dynarmic "$SRC/dynarmic.part"
  git -C "$SRC/dynarmic.part" checkout -q $DYNARMIC
  (cd "$SRC/dynarmic.part" &&
    git submodule -q update --init --depth 1 externals/mcl externals/fmt externals/robin-map \
      externals/xbyak externals/zycore externals/zydis &&
    git apply "$HERE/dynarmic.patch")
  mv "$SRC/dynarmic.part" "$SRC/dynarmic"
fi
cmake -S "$SRC/dynarmic" -B "$OUT/dynarmic" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDYNARMIC_TESTS=OFF -DDYNARMIC_USE_BUNDLED_EXTERNALS=ON -DDYNARMIC_WARNINGS_AS_ERRORS=OFF >/dev/null
cmake --build "$OUT/dynarmic"

E=$OUT/dynarmic/externals
g++ -std=c++20 -O2 -Wall -Wextra -mcx16 -I"$SRC/dynarmic/src" jitrun.cpp -o "$OUT/jitrun" \
  -Wl,--start-group "$OUT/dynarmic/src/dynarmic/libdynarmic.a" $(find "$E" -name '*.a') -Wl,--end-group \
  -pthread

if [ ! -d "$SRC/lua" ]; then
  git -c advice.detachedHead=false clone -q --depth 1 -b v5.4.7 https://github.com/lua/lua "$SRC/lua"
fi
if [ ! -d "$SRC/sqlite" ]; then
  (cd "$SRC" && npm pack --silent better-sqlite3@11.7.0 >/dev/null && mkdir -p sqlite.part &&
    tar xzf better-sqlite3-11.7.0.tgz -C sqlite.part && mv sqlite.part sqlite)
fi

SQL=$SRC/sqlite/package/deps/sqlite3
SQLFLAGS="-DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION"
# Linked where iOS's shared cache lies, clear of the host's own mappings.
A64="aarch64-linux-gnu-gcc -O2 -static -no-pie -Wl,-Ttext-segment=0x180000000"
A64E="$A64 -march=armv8.3-a -mbranch-protection=pac-ret"
X64="gcc -O2 -march=x86-64-v3 -ffp-contract=off"
run() { "$@" & PIDS="$PIDS $!"; }
PIDS=
run $A64E -ffp-contract=off guest/bench.c -o "$OUT/bench.a64"
run $X64 guest/bench.c -o "$OUT/bench.x64"
run $A64 guest/conform.c -o "$OUT/conform.a64"
run $A64 -pthread -march=armv8.3-a guest/system.c -o "$OUT/system.a64"
run $X64 -pthread guest/system.c -o "$OUT/system.x64"
run $A64E $SQLFLAGS -I"$SQL" guest/sql.c "$SQL/sqlite3.c" -lm -o "$OUT/sql.a64"
run $X64 $SQLFLAGS -I"$SQL" guest/sql.c "$SQL/sqlite3.c" -lm -o "$OUT/sql.x64"
run $A64E -w "$SRC/lua/onelua.c" -lm -o "$OUT/lua.a64"
run $X64 -w "$SRC/lua/onelua.c" -lm -o "$OUT/lua.x64"
for p in $PIDS; do wait "$p"; done
echo "built $OUT"

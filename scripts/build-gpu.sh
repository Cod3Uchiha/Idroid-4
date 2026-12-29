#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the GPU path's parts into build/gpu (the sources: scripts/gpu-sources.sh).
#   scripts/build-gpu.sh host | bundle
#
#   host    gpu-host (gpu/host) with reims-vgpu's library and its shader compile helper, for this
#           machine: build/gpu/host. Needs rustup, and the packages of reims-vgpu's
#           scripts/install-ctl.sh for SDL: libx11-dev libxext-dev libxrandr-dev libxcursor-dev
#           libxi-dev libxfixes-dev libxss-dev libxtst-dev libxkbcommon-dev libwayland-dev
#           libdecor-0-dev libegl-dev libgbm-dev libdrm-dev libdbus-1-dev.
#   bundle  reims-vgpu's guest Metal bundle for iOS (arm64e), out of its tree:
#           build/gpu/bundle/reims-graphics.bundle. Needs a Mac with the iOS SDK (without one,
#           .github/workflows/gpu-bundle.yml); the private IOGPU framework, which the SDK lacks,
#           is linked against gpu/bundle/compat's stub.
set -eu
. "$(dirname "$0")/../gpu/env.sh"

build_host() {
    local H=$GPU_OUT/host C=$RVG/crates R=$RVG/target/release
    gpu_check_m2v
    (cd "$RVG" && cargo build --release -p reims-vgpu-c --no-default-features &&
        cargo build --release -p reims-vgpu-c -p reims-vgpu-vulkan --no-default-features --bin reims-vgpu-compile)
    mkdir -p "$H"
    strip --strip-debug -o "$H/libreims_vgpu_c.so" "$R/libreims_vgpu_c.so"
    cp "$R/reims-vgpu-compile" "$H/"
    g++ -std=c++20 -O2 -g -Wall -Wextra -Wno-unused-parameter -I "$REPO/gpu/host" -I "$REPO/kernel" \
        -I "$C/reims-vgpu-c/include" -I "$C/reims-vgpu-graphics/include" -I "$RVG/guest/kext/src" \
        "$REPO/gpu/host/gpu-host.cpp" -o "$H/gpu-host" -L "$R" -l:libreims_vgpu_c.so -Wl,-rpath,'$ORIGIN'
    echo "built $H"
}

build_bundle() {
    local SRC=$RVG/guest/bundle OUT=$GPU_OUT/bundle COMPAT=$REPO/gpu/bundle/compat
    local SDK MIN=${IOS_MIN:-27.0} JOBS=${JOBS:-10} OBJ=$GPU_OUT/bundle/obj
    SDK=$(xcrun --sdk iphoneos --show-sdk-path)
    mkdir -p "$OBJ"
    local COMMON="-arch arm64e -isysroot $SDK -miphoneos-version-min=$MIN -std=c++17 -Os -Wall -Wextra -Werror \
      -Wno-unused-parameter -I $COMPAT -I $SRC/src -I $RVG/crates/reims-vgpu-graphics/include"
    local OBJC="-fobjc-arc -Wno-unguarded-availability-new -Wno-deprecated-declarations \
      -Wno-objc-protocol-method-implementation -include $COMPAT/RgfxIOSPrefix.h \
      -Wno-protocol -Wno-incomplete-implementation -Wno-objc-protocol-property-synthesis"
    # Standalone Metal clients have no compiler service. Carry the same turn shader
    # in the iOS bundle when Xcode's optional Metal toolchain is installed.
    if xcrun -sdk iphoneos metal -v >/dev/null 2>&1; then
        sed -n '/^static NSString .*kRgfxRotateSource = @R"(/,/^)";/ { /^static NSString /d; /^)";/d; p; }' \
            "$SRC/src/RgfxRotatedSurface.mm" > "$OBJ/turn.metal"
        test -s "$OBJ/turn.metal"
        xcrun -sdk iphoneos metal -mios-version-min="$MIN" -c "$OBJ/turn.metal" -o "$OBJ/turn.air"
        xcrun -sdk iphoneos metallib "$OBJ/turn.air" -o "$OBJ/turn.metallib"
        xxd -i -n rgfxTurn "$OBJ/turn.metallib" | sed 's/^unsigned/static const unsigned/; /rgfxTurn_len/d' > "$OBJ/RgfxTurn.inc"
        OBJC="$OBJC -DRGFX_EMBED_TURN -I $OBJ"
    fi
    local CORE="RgfxObjectModel RgfxCaps RgfxRingWriter RgfxSerializer RgfxEncoder RgfxWireLayout RgfxRegion
      RgfxReplyReader RgfxLibraryKey RgfxCompletionThread RgfxFunctionConstants RgfxBinaryArchiveFile
      RgfxAirArguments RgfxKnownPipelines RgfxSlabs RgfxIcbSlotTable RgfxLibraryStream
      RgfxMetallibWriter RgfxGLLowering RgfxClMode RgfxLog RgfxFilePages RgfxMemoryShadow RgfxFiles
      RgfxVideoDriver RgfxVideoH264 RgfxVideoH265 RgfxMpsCaller"
    compile() { # source, extra flags
        local src=$1 name
        name=$(basename "${src%.*}")
        # shellcheck disable=SC2086
        if xcrun clang++ $COMMON $2 -ferror-limit=0 -c "$src" -o "$OBJ/$name.o" > "$OBJ/$name.log" 2>&1; then
            echo "ok $name"
        else
            echo "FAIL $name $(grep -c ' error: ' "$OBJ/$name.log")"
        fi
    }
    rm -f "$OBJ"/*.o
    : > "$OBJ/status.txt"
    local running=0 name src
    for name in $CORE; do
        compile "$SRC/src/$name.cpp" "" >> "$OBJ/status.txt" &
        running=$((running + 1)); [ "$running" -lt "$JOBS" ] || { wait; running=0; }
    done
    for src in "$SRC"/src/*.mm; do
        compile "$src" "$OBJC" >> "$OBJ/status.txt" &
        running=$((running + 1)); [ "$running" -lt "$JOBS" ] || { wait; running=0; }
    done
    wait
    sort "$OBJ/status.txt" | grep FAIL || true
    echo "compiled: $(grep -c '^ok' "$OBJ/status.txt") ok, $(grep -c '^FAIL' "$OBJ/status.txt" || true) failed (logs in $OBJ)"
    ! grep -q '^FAIL' "$OBJ/status.txt" || exit 1

    # IOGPU, private (no SDK has it): the device class's superclass is a link-time
    # dependency, bound two-level so dyld loads IOGPU with the bundle; compat's stub names it.
    local B=$OUT/reims-graphics.bundle WIRE
    rm -rf "$B"; mkdir -p "$B"
    xcrun clang -arch arm64e -isysroot "$SDK" -miphoneos-version-min="$MIN" -Os -Wall -Wextra -Werror \
        -fobjc-arc -c "$REPO/gpu/bundle/clock_icon_ticks.m" -o "$OUT/clock-icon-ticks.o"
    xcrun clang++ -arch arm64e -isysroot "$SDK" -miphoneos-version-min="$MIN" -fobjc-arc \
        -Wl,-objc_stubs_small -bundle -undefined dynamic_lookup \
        -framework Metal -framework Foundation -framework IOKit -framework IOSurface \
        -F "$COMPAT" -framework IOGPU "$OBJ"/*.o "$OUT/clock-icon-ticks.o" -o "$B/reims-graphics"
    WIRE=$(sed -n 's/^#define RGFX_VERSION \([0-9][0-9]*\)$/\1/p' \
        "$RVG/crates/reims-vgpu-graphics/include/reims_graphics_wire.h")
    # iOS bundles are flat: the plist and the executable side by side.
    sed -e 's/MacOSX/iPhoneOS/' "$SRC/Info.plist" > "$B/Info.plist"
    : > "$B/wire-version-$WIRE"
    codesign --force --sign - "$B"
    echo "built $B (wire $WIRE)"
}

[ $# -gt 0 ] || { sed -n '4,17p' "$0"; exit 2; }
for part in "$@"; do
    case $part in
        host) build_host ;;
        bundle) build_bundle ;;
        *) echo "build-gpu.sh: no part '$part' (host, bundle)" >&2; exit 2 ;;
    esac
done

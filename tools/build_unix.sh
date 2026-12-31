#!/usr/bin/env bash
# NEKalkan build for Linux (x86_64) and macOS (universal x86_64 + arm64).
# Usage:
#   ./tools/build_unix.sh            # production + test shared library
#   ./tools/build_unix.sh --guard    # also build *_guard_test library
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GUARD=0
for arg in "$@"; do
    case "$arg" in
        --guard) GUARD=1 ;;
    esac
done

OS="$(uname -s)"
CXX="${CXX:-clang++}"
CC_LINK="${CC:-clang}"
if ! command -v "$CXX" >/dev/null 2>&1; then
    CXX="g++"
    CC_LINK="gcc"
fi

mkdir -p build/unix out

COMMON_FLAGS=(
    -std=c++17 -O2 -fPIC -fvisibility=hidden
    -fno-rtti -fno-exceptions -fno-threadsafe-statics
    -Wall -Wextra -Wno-unused-parameter -Werror
    -Isrc
)

SOURCES=()
for f in src/*.cpp; do
    base="$(basename "$f")"
    case "$base" in
        plat_win.cpp|native1c.cpp|capi.cpp) continue ;;
    esac
    SOURCES+=("$f")
done

build_one() {
    local bdir="$1"
    local out_native="$2"
    local out_test="$3"
    shift 3
    local extra=("$@")

    mkdir -p "$bdir"
    local common_objs=()
    for f in "${SOURCES[@]}"; do
        local name
        name="$(basename "$f" .cpp)"
        "$CXX" "${COMMON_FLAGS[@]}" "${extra[@]}" -c "$f" -o "$bdir/$name.o"
        common_objs+=("$bdir/$name.o")
    done
    "$CXX" "${COMMON_FLAGS[@]}" "${extra[@]}" -c src/native1c.cpp -o "$bdir/native1c.o"
    "$CXX" "${COMMON_FLAGS[@]}" "${extra[@]}" -c src/capi.cpp -o "$bdir/capi.o"

    if [ "$OS" = "Darwin" ]; then
        "$CC_LINK" -dynamiclib "${extra[@]}" -install_name "@loader_path/$(basename "$out_native")" \
            -o "$out_native" "${common_objs[@]}" "$bdir/native1c.o"
        "$CC_LINK" -dynamiclib "${extra[@]}" -install_name "@loader_path/$(basename "$out_test")" \
            -o "$out_test" "${common_objs[@]}" "$bdir/capi.o"
    else
        "$CC_LINK" -shared "${extra[@]}" -Wl,--exclude-libs,ALL \
            -o "$out_native" "${common_objs[@]}" "$bdir/native1c.o"
        "$CC_LINK" -shared "${extra[@]}" -Wl,--exclude-libs,ALL \
            -o "$out_test" "${common_objs[@]}" "$bdir/capi.o"
    fi
}

if [ "$OS" = "Linux" ]; then
    build_one build/unix/linux_x64 out/NEKalkan64.so out/NEKalkan64_test.so
    echo "OK [Linux x86_64]: out/NEKalkan64.so ($(wc -c < out/NEKalkan64.so) bytes)"
    if [ "$GUARD" = "1" ]; then
        build_one build/unix/linux_x64_guard out/NEKalkan64_guard_unused.so out/NEKalkan64_guard_test.so -DNEK_GUARD_HEAP
        rm -f out/NEKalkan64_guard_unused.so
        echo "OK [Linux guard]: out/NEKalkan64_guard_test.so"
    fi
elif [ "$OS" = "Darwin" ]; then
    build_one build/unix/mac_x64 out/NEKalkan_mac_x64.dylib out/NEKalkan_mac_x64_test.dylib -arch x86_64 -mmacosx-version-min=11.0
    build_one build/unix/mac_arm64 out/NEKalkan_mac_arm64.dylib out/NEKalkan_mac_arm64_test.dylib -arch arm64 -mmacosx-version-min=11.0
    lipo -create out/NEKalkan_mac_x64.dylib out/NEKalkan_mac_arm64.dylib -output out/NEKalkan64.dylib
    lipo -create out/NEKalkan_mac_x64_test.dylib out/NEKalkan_mac_arm64_test.dylib -output out/NEKalkan64_test.dylib
    rm -f out/NEKalkan_mac_x64.dylib out/NEKalkan_mac_arm64.dylib out/NEKalkan_mac_x64_test.dylib out/NEKalkan_mac_arm64_test.dylib
    codesign --force --sign - out/NEKalkan64.dylib 2>/dev/null || true
    codesign --force --sign - out/NEKalkan64_test.dylib 2>/dev/null || true
    echo "OK [macOS universal]: out/NEKalkan64.dylib ($(wc -c < out/NEKalkan64.dylib) bytes)"
else
    echo "Unsupported OS: $OS" >&2
    exit 1
fi

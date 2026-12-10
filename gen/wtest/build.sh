#!/bin/sh
# Cross-compile Wine's conformance tests (dlls/<dll>/tests) as x86_64 and i386 PE, out of tree.
# usage: gen/wtest/build.sh [dll ...]        (default: the core list in gen/wtest/core.txt)
# The Wine checkout ($WTEST_WINE) is only read: an out-of-tree mingw configure in $WTEST_OUT/wine-build, then
# only the <dll>_test.exe targets (make pulls in the tools, import libraries, IDL headers and helper DLLs they need).
# For tests of a Wine version other than the imported one (tests/conformance/wine, "make conformance").
set -eu
G=$(cd "$(dirname "$0")" && pwd)
WINE=${WTEST_WINE:-$HOME/Projects/titania-deps/wine-upstream/src}
OUT=${WTEST_OUT:-$HOME/.cache/titania-wtest}
[ $# -gt 0 ] || set -- $(grep -v '^#' "$G/core.txt")
[ -x "$WINE/configure" ] || { echo "no Wine source at $WINE (set WTEST_WINE)" >&2; exit 1; }
mkdir -p "$OUT/wine-build"
cd "$OUT/wine-build"
# no host libraries are needed: nothing of Wine's Unix side is built
[ -f Makefile ] || nice -n 10 "$WINE/configure" --enable-archs=x86_64,i386 --without-x --without-freetype \
    --without-wayland --without-alsa --without-pulse --without-gstreamer --without-vulkan --disable-win16 \
    > "$OUT/configure.log" 2>&1 || { echo "configure failed: $OUT/configure.log" >&2; exit 1; }
targets=
for d in "$@"; do
    [ -d "$WINE/dlls/$d/tests" ] || { echo "skipped $d: no dlls/$d/tests in Wine" >&2; continue; }
    for a in x86_64 i386; do targets="$targets dlls/$d/tests/$a-windows/${d}_test.exe"; done
done
# an empty list would make the default target: all of Wine
[ -n "$targets" ] || { echo "nothing to build" >&2; exit 1; }
# -k: one DLL that does not build must not cost the others
nice -n 10 make -k -j"${WTEST_JOBS:-4}" $targets > "$OUT/make.log" 2>&1 || echo "make reported errors: $OUT/make.log" >&2
for t in $targets; do [ -f "$t" ] && echo "built   $OUT/wine-build/$t" || echo "MISSING $t"; done

#!/bin/sh
# Titania's own lsteamclient (packaging/deps.sh, src/proton.cpp): installed (make install into a DESTDIR) under
# <libdir>/titania/lsteamclient/<arch>-{windows,unix}, it is the Steam client bridge (loader.cpp steam_redirect), before
# an installed Proton's (the fallback); TITANIA_BUNDLED=0 and PROTON_DISABLE_LSTEAMCLIENT=1 turn it off,
# TITANIA_WINE_DLLS alone names where it is looked for. Stand-ins: tests/lsteamclient_dll.c as lsteamclient.dll,
# unixtest.so as its Linux half (not loaded: the stand-in makes no unix call), no Steam needed.
# sh tests/sandbox.sh -w "$PWD/build" sh tests/lsteamclient_bundled.sh <build-dir>: build (64-bit programs) or build32 (32-bit, needs build for the install)
# prints LSTEAMCLIENT BUNDLED OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
case $B in /*) ;; *) B=$PWD/$B ;; esac
if [ -d "$B/tests/i386-unix" ]; then A=i386 B64=${B%32} B32=$B; else A=x86_64 B64=$B B32=${B%/build}/build32; fi
[ -x "$B64/titania" ] || { echo "lsteamclient_bundled: no 64-bit build at $B64 (make)"; exit 1; }
[ -x "$B32/titania" ] || B32=$B32.none   # the 64-bit case installs without the 32-bit runtime
[ -f "$B/tests/steamclient.exe" ] && [ -f "$B/tests/lsteamclient.dll" ] && [ -f "$B/tests/$A-unix/unixtest.so" ] ||
    { echo "lsteamclient_bundled: test programs missing in $B/tests (make test-bins)"; exit 1; }
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export HOME=$T/home XDG_DATA_HOME=$T/data XDG_CACHE_HOME=$T/cache TITANIA_VCREDIST=0 TITANIA_PREFIX=$T/prefix
unset TITANIA_DLL_PATH TITANIA_BUNDLED TITANIA_WINE_DLLS PROTON_DISABLE_LSTEAMCLIENT TITANIA_DLLOVERRIDES TITANIA_LOG
mkdir -p "$HOME"
inst() { DESTDIR=$T/dest PREFIX=/usr BUILD=$B64 BUILD32=$B32 DEPS=$T/deps ALLOW_PARTIAL=1 sh packaging/install.sh "$1"; }

# a stand-in for make deps' lsteamclient, for an installed Proton and for TITANIA_WINE_DLLS
lsc() { mkdir -p "$1/$A-windows" "$1/$A-unix" && cp "$B/tests/lsteamclient.dll" "$1/$A-windows/" && cp "$B/tests/$A-unix/unixtest.so" "$1/$A-unix/lsteamclient.so"; }
lsc "$T/deps/lsteamclient" && echo "Steamworks SDK" >"$T/deps/lsteamclient/LICENSE"
lsc "$T/proton/files/lib/wine"
lsc "$T/wine"
mkdir -p "$T/empty"
L=$T/dest/usr/lib/titania
inst install >"$T/inst.log" 2>&1; ck "install with lsteamclient" '[ $? -eq 0 ] || { cat "$T/inst.log"; false; }'
ck "lsteamclient installed with its Linux half and licence" '[ -f "$L/lsteamclient/$A-windows/lsteamclient.dll" ] && [ -f "$L/lsteamclient/$A-unix/lsteamclient.so" ] &&
    [ -f "$L/lsteamclient/LICENSE" ] && grep -qx "/usr/lib/titania/lsteamclient/$A-windows/lsteamclient.dll" "$L/install-manifest"'

# the program without an lsteamclient.dll beside it; 32-bit programs go through the 64-bit runtime's hand-over
SC=$( [ $A = i386 ] && echo steamclient || echo steamclient64 )
mkdir -p "$T/game" && cp "$B/tests/steamclient.exe" "$B/tests/$SC.dll" "$T/game/"
# run <steamclient.exe's mode> <env...>; TITANIA_DEBUG's trace goes to $T/tt.log
run() { mode=$1; shift; rm -f "$T/tt.log"; (cd "$T/game" && env TITANIA_STRICT=1 TITANIA_DEBUG=1 TITANIA_LOG="$T/tt.log" "$@" "$L/x86_64/titania" steamclient.exe $mode 2>&1) | tr -d '\r'; }
uses() { grep -F "$1/lsteamclient.dll" "$T/tt.log" 2>/dev/null | grep -q using; }

out=$(run "" TITANIA_PROTON=0)
ck "TITANIA_PROTON=0: Titania's lsteamclient is the bridge" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" && uses "$L/$A/../lsteamclient/$A-windows" || { echo "$out"; grep -i lsteamclient "$T/tt.log"; false; }'
ck "TITANIA_DEBUG names Titania's lsteamclient" 'grep -q "bundled lsteamclient: .*lsteamclient/$A-windows" "$T/tt.log" || { grep -i lsteamclient "$T/tt.log"; false; }'
out=$(run "" TITANIA_PROTON="$T/proton")
ck "Titania's own lsteamclient wins over an installed Proton's" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" && uses "$L/$A/../lsteamclient/$A-windows" &&
    ! uses "$T/proton/files/lib/wine/$A-windows" || { echo "$out"; grep -i lsteamclient "$T/tt.log"; false; }'
out=$(run "" TITANIA_PROTON="$T/proton" TITANIA_BUNDLED=0)
ck "without Titania's own, an installed Proton's lsteamclient is the fallback" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" && uses "$T/proton/files/lib/wine/$A-windows" || { echo "$out"; grep -i lsteamclient "$T/tt.log"; false; }'
# a Proton whose lsteamclient.dll has no Linux half of this architecture (a WoW64-only one has no i386-unix): its DLL
# would pair with another build's .so, so it is skipped
mkdir -p "$T/proton-nounix/files/lib/wine/$A-windows" && cp "$B/tests/lsteamclient.dll" "$T/proton-nounix/files/lib/wine/$A-windows/"
out=$(run "disabled" TITANIA_PROTON="$T/proton-nounix" TITANIA_BUNDLED=0)
ck "a Proton lsteamclient.dll without its .so is not used" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" && grep -q "lsteamclient.dll not found" "$T/tt.log" &&
    grep -q "skipping $T/proton-nounix/files/lib/wine/$A-windows/lsteamclient.dll: no" "$T/tt.log" || { echo "$out"; grep -i lsteamclient "$T/tt.log"; false; }'
out=$(run "" TITANIA_PROTON=0 TITANIA_WINE_DLLS="$T/wine/$A-windows")
ck "TITANIA_WINE_DLLS names the directory" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" && uses "$T/wine/$A-windows" || { echo "$out"; grep -i lsteamclient "$T/tt.log"; false; }'
# not redirected: the 64-bit client fails to load (tier0_s64.dll exists nowhere), the 32-bit one is the Windows client
out=$(run "disabled" TITANIA_PROTON=0 TITANIA_WINE_DLLS="$T/empty")
ck "TITANIA_WINE_DLLS alone: Titania's lsteamclient is not looked for" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" && grep -q "lsteamclient.dll not found" "$T/tt.log" || { echo "$out"; grep -i lsteamclient "$T/tt.log"; false; }'
out=$(run "disabled" TITANIA_PROTON=0 TITANIA_BUNDLED=0)
ck "TITANIA_BUNDLED=0: no lsteamclient" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" && grep -q "lsteamclient.dll not found" "$T/tt.log" && ! grep -q "bundled lsteamclient" "$T/tt.log" || { echo "$out"; grep -i lsteamclient "$T/tt.log"; false; }'
out=$(run "disabled" TITANIA_PROTON=0 PROTON_DISABLE_LSTEAMCLIENT=1)
ck "PROTON_DISABLE_LSTEAMCLIENT=1: the Windows client is left alone" 'printf "%s" "$out" | grep -qx "STEAMCLIENT OK" || { echo "$out"; false; }'

inst uninstall >"$T/un.log" 2>&1; ck "uninstall removes lsteamclient" '[ ! -e "$L/lsteamclient" ] || { find "$L/lsteamclient"; false; }'
[ $fails -eq 0 ] && echo "LSTEAMCLIENT BUNDLED OK"

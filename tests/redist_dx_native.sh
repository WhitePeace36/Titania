#!/bin/sh
# Microsoft's real DirectX End-User Runtime (June 2010): `titania --install-redist directx` into a fresh prefix (the
# package's DXSETUP.exe on setupapi, cabinets, WOW64 redirection, regsvr32), then tests/redist_dx.c on the installed
# d3dx9_43/d3dcompiler_43/xaudio2_7 (XAudio2 2.7 playing through Microsoft's DLL), 64-bit and 32-bit. The 96 MB package is not downloaded here: it must be in the
# cache ($XDG_CACHE_HOME/titania/redist, where any `titania --install-redist directx` leaves it) or named by
# TITANIA_TEST_DIRECTX_REDIST (a local copy of directx_Jun2010_redist.exe); else this prints a SKIP line.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/redist_dx_native.sh [build-dir]. Prints REDIST DX NATIVE OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
[ -d "$B" ] || { echo "REDIST DX NATIVE FAIL: no build directory $B"; exit 1; }   # (bug: rm -rf got a folder of /)
R=$(cd "$B" && pwd)/titania
P=$(cd "$B" && pwd)/redist-dx-prefix
C=${XDG_CACHE_HOME:-$HOME/.cache}/titania/redist
unset TITANIA_VCREDIST_TEST_ROOT TITANIA_DLL_PATH TITANIA_REDIST_SHA256_DIRECTX_X86 WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
export TITANIA_VCREDIST=0 TITANIA_LOCALE=en-US TITANIA_WINE_DLLS=/nonexistent TITANIA_AUDIO=null
if [ -n "$TITANIA_TEST_DIRECTX_REDIST" ] && [ -f "$TITANIA_TEST_DIRECTX_REDIST" ]; then
    export TITANIA_REDIST_URL_DIRECTX_X86="file://$TITANIA_TEST_DIRECTX_REDIST"
elif [ -f "$C/directx_Jun2010_redist.x86.exe" ] && [ -f "$C/directx_Jun2010_redist.x86.exe.meta" ]; then
    export TITANIA_REDIST_URL_DIRECTX_X86="file:///nonexistent"   # the cached (pinned) copy, never the network
else
    echo "REDIST DX NATIVE SKIP: the DirectX June 2010 package is not cached (titania --install-redist directx downloads it once)"; exit 0
fi
[ -x "${B}32/titania" ] || { echo "REDIST DX NATIVE SKIP: the package is a 32-bit program and the 32-bit runtime is not built (make all32)"; exit 0; }
rm -rf "${P:?}"
out=$("$R" --install-redist directx "$P" 2>&1); rc=$?
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
ck "silent install of both architectures" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "DirectX End-User Runtime is installed (x64 9.29.952, x86 9.29.952)" || { printf "%s\n" "$out" | tail -5; false; }'
ck "DXSETUP says so in its log" 'grep -q "Installation ended with value 0 = Installation succeeded" "$P/drive_c/windows/Logs/DirectX.log"'
ck "the unpacked package is gone" '[ ! -e "$P/drive_c/windows/temp/redist-directx" ]'
ck "XAudio2 2.7 is registered (COM, by regsvr32 and the 32-bit setup)" 'grep -qi "InProcServer32.*" "$P/system.reg" && grep -qi "XAudio2_7.dll" "$P/system.reg"'
run() { (cd "$1" && TITANIA_PREFIX=$P "$R" "$2" 2>&1); }
o=$(run "$B/tests" redist_dx.exe); ck "64-bit: D3DX math, D3DCompile, XAudio2 2.7 playing on Microsoft's DLLs" 'printf "%s" "$o" | grep -q "REDIST DX OK" || { printf "%s\n" "$o" | tail -8; false; }'
if [ -f "${B}32/tests/redist_dx.exe" ]; then
    o=$(run "${B}32/tests" redist_dx.exe); ck "32-bit: the same from SysWOW64, XAudio2 2.7 on Microsoft's xaudio2_7" 'printf "%s" "$o" | grep -q "REDIST DX OK" || { printf "%s\n" "$o" | tail -8; false; }'
fi
rm -rf "${P:?}"
[ $fails -eq 0 ] && echo "REDIST DX NATIVE OK"

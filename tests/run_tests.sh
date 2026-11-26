#!/bin/sh
# Halcyon test runner.
#   ./tests/run_tests.sh             console + headless tests; Wayland tests if WAYLAND_DISPLAY is set
#   HALCYON_TEST_WESTON=1 ...        start a private headless Weston for the Wayland tests
#   HALCYON_DLL_PATH=/path/to/dxvk   also run the Direct3D 11 test through DXVK
cd "$(dirname "$0")/.." || exit 1
B=build; T=$B/tests; RT=$B/halcyon
pass=0; fail=0; skip=0
export HALCYON_PREFIX="${HALCYON_PREFIX:-$PWD/$B/test-prefix}"

run() {  # name expected-marker command...
    name=$1; marker=$2; shift 2
    out=$(cd $T && timeout 120 "$@" 2>&1); rc=$?
    if printf '%s\n' "$out" | grep -q "$marker"; then pass=$((pass+1)); printf '  PASS  %s\n' "$name"
    else fail=$((fail+1)); printf '  FAIL  %s (rc=%s)\n' "$name" "$rc"; printf '%s\n' "$out" | tail -15 | sed 's/^/        /'; fi
}
skip() { skip=$((skip+1)); printf '  SKIP  %s (%s)\n' "$1" "$2"; }

echo "== core runtime"
run "hello (CRT, printf, env, modules, exit code)" "kernel32=yes" ../halcyon hello.exe a "b c"
run "threads (sync objects, SRW, CV, TLS, waits)"  "THREADS OK" ../halcyon threads.exe
run "files (paths, case-insensitivity, find, CRT)" "FILES OK"   ../halcyon files.exe
run "cxx (C++ exceptions, std::thread)"             "CXX OK"     ../halcyon cxx.exe
if [ -f $T/seh.exe ]; then run "seh (__try/__except/__finally, HW faults)" "SEH OK" ../halcyon seh.exe; else skip seh "no clang"; fi

echo "== window manager & Vulkan (headless)"
run "window (classes, messages, timers, SendMessage)" "WINDOW OK" env -u WAYLAND_DISPLAY ../halcyon window.exe
run "vkinfo (vulkan-1.dll bridge)"                     "VKINFO OK" env -u WAYLAND_DISPLAY ../halcyon vkinfo.exe

WPID=
if [ -n "$HALCYON_TEST_WESTON" ] && command -v weston >/dev/null; then
    export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/halcyon-xdg-$$}"; mkdir -p "$XDG_RUNTIME_DIR"; chmod 700 "$XDG_RUNTIME_DIR"
    weston --backend=headless --renderer=pixman --width=1280 --height=720 --socket=halcyon-test --idle-time=0 >/dev/null 2>&1 &
    WPID=$!; sleep 2; export WAYLAND_DISPLAY=halcyon-test
fi
echo "== Wayland"
if [ -n "$WAYLAND_DISPLAY" ]; then
    run "window on Wayland"                          "WINDOW OK"  ../halcyon window.exe
    run "vkclear (win32 surface -> wayland, FIFO)"   "VKCLEAR OK" ../halcyon vkclear.exe 120
    run "vkclear fullscreen 800x600 mode emulation"  "VKCLEAR OK" ../halcyon vkclear.exe 60 fs
    if [ -n "$HALCYON_DLL_PATH" ] && [ -f "$HALCYON_DLL_PATH/d3d11.dll" ]; then
        run "d3d11clear (DXVK d3d11+dxgi)" "D3D11 OK" ../halcyon d3d11clear.exe 60
    else skip d3d11clear "set HALCYON_DLL_PATH to a DXVK build"; fi
else
    skip "Wayland tests" "no WAYLAND_DISPLAY (or set HALCYON_TEST_WESTON=1)"
fi
[ -n "$WPID" ] && kill $WPID 2>/dev/null
echo "== $pass passed, $fail failed, $skip skipped"
[ $fail -eq 0 ]

#!/bin/sh
# Titania test runner.
#   ./tests/run_tests.sh             console + headless tests; Wayland tests if WAYLAND_DISPLAY is set
#   TITANIA_TEST_WESTON=1 ...        start a private headless Weston for the Wayland tests
#   TITANIA_DLL_PATH=/path/to/dxvk   also run the Direct3D 11 test through DXVK
cd "$(dirname "$0")/.." || exit 1
B=build; T=$B/tests; RT=$B/titania
pass=0; fail=0; skip=0
export TITANIA_PREFIX="${TITANIA_PREFIX:-$PWD/$B/test-prefix}"

run() {  # name expected-marker command...
    name=$1; marker=$2; shift 2
    out=$(cd $T && timeout 120 "$@" 2>&1); rc=$?
    if printf '%s\n' "$out" | grep -q "$marker"; then pass=$((pass+1)); printf '  PASS  %s\n' "$name"
    else fail=$((fail+1)); printf '  FAIL  %s (rc=%s)\n' "$name" "$rc"; printf '%s\n' "$out" | tail -15 | sed 's/^/        /'; fi
}
skip() { skip=$((skip+1)); printf '  SKIP  %s (%s)\n' "$1" "$2"; }

echo "== core runtime"
run "hello (CRT, printf, env, modules, exit code)" "kernel32=yes" ../titania hello.exe a "b c"
run "threads (sync objects, SRW, CV, TLS, waits)"  "THREADS OK" ../titania threads.exe
run "files (paths, case-insensitivity, find, CRT)" "FILES OK"   ../titania files.exe
run "cxx (C++ exceptions, std::thread)"             "CXX OK"     ../titania cxx.exe
run "registry (A/W, enum, RegGetValue, defaults)"  "REGISTRY OK" ../titania registry.exe
run "registry persistence (second process)"        "REGISTRY PERSIST OK" ../titania registry.exe verify
run "sockets (TCP v4/v6, select, UDP, WSAPoll, DNS)" "SOCKETS OK" ../titania sockets.exe
# audio: WASAPI into PulseAudio/PipeWire; with pulseaudio installed a private server with a null
# sink is started and the sink's monitor is recorded to prove the tone actually arrived
APID=
if command -v pulseaudio >/dev/null && ! pactl info >/dev/null 2>&1; then
    export PULSE_RUNTIME_PATH="${TMPDIR:-/tmp}/titania-pulse-$$"; mkdir -p "$PULSE_RUNTIME_PATH"
    pulseaudio -n --daemonize=no --exit-idle-time=-1 --load="module-null-sink sink_name=titania_null" \
        --load=module-native-protocol-unix >/dev/null 2>&1 &
    APID=$!; sleep 1.5
fi
if pactl info >/dev/null 2>&1 && command -v parec >/dev/null; then
    sink=$(pactl get-default-sink)
    pacat --raw --latency-msec=10 </dev/zero >/dev/null 2>&1 & KEEP=$!   # keep the null sink in low-latency mode, like hardware
    sleep 2.5                                                                # (an idle null sink renders up to 2 s ahead)
    parec -d "$sink.monitor" --raw --format=s16le --rate=48000 --channels=2 >"$B/audio-capture.raw" 2>/dev/null & REC=$!
    run "audio (WASAPI over PulseAudio/PipeWire)" "AUDIO OK" ../titania audio.exe
    kill $REC $KEEP 2>/dev/null; wait $REC $KEEP 2>/dev/null
    run "audio reached the sink (monitor capture has the tone)" "TONE OK" python3 -I ../../tests/tone_check.py ../audio-capture.raw
else
    run "audio (null endpoint, no sound server)" "AUDIO OK" env TITANIA_AUDIO=null ../titania audio.exe
fi
[ -n "$APID" ] && kill $APID 2>/dev/null
PADDIR=$(mktemp -d)
run "xinput (evdev mapping, hotplug, rumble, two layouts)" "XINPUT OK" sh -c "python3 -I ../../tests/fake_pad.py $PADDIR & TITANIA_INPUT_DIR=$PADDIR ../titania xinput.exe; wait"
rm -rf "$PADDIR"
if [ -f $T/seh.exe ]; then run "seh (__try/__except/__finally, HW faults)" "SEH OK" ../titania seh.exe; else skip seh "no clang"; fi

echo "== window manager & Vulkan (headless)"
run "window (classes, messages, timers, SendMessage)" "WINDOW OK" env -u WAYLAND_DISPLAY ../titania window.exe
run "vkinfo (vulkan-1.dll bridge)"                     "VKINFO OK" env -u WAYLAND_DISPLAY ../titania vkinfo.exe

WPID=
if [ -n "$TITANIA_TEST_WESTON" ] && command -v weston >/dev/null; then
    export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/titania-xdg-$$}"; mkdir -p "$XDG_RUNTIME_DIR"; chmod 700 "$XDG_RUNTIME_DIR"
    weston --backend=headless --renderer=pixman --width=1280 --height=720 --socket=titania-test --idle-time=0 >/dev/null 2>&1 &
    WPID=$!; sleep 2; export WAYLAND_DISPLAY=titania-test
fi
echo "== Wayland"
if [ -n "$WAYLAND_DISPLAY" ]; then
    run "window on Wayland"                          "WINDOW OK"  ../titania window.exe
    run "vkclear (win32 surface -> wayland, FIFO)"   "VKCLEAR OK" ../titania vkclear.exe 120
    run "vkclear fullscreen 800x600 mode emulation"  "VKCLEAR OK" ../titania vkclear.exe 60 fs
    if [ -n "$TITANIA_DLL_PATH" ] && [ -f "$TITANIA_DLL_PATH/d3d11.dll" ]; then
        run "d3d11clear (DXVK d3d11+dxgi)" "D3D11 OK" ../titania d3d11clear.exe 60
    else skip d3d11clear "set TITANIA_DLL_PATH to a DXVK build"; fi
else
    skip "Wayland tests" "no WAYLAND_DISPLAY (or set TITANIA_TEST_WESTON=1)"
fi
[ -n "$WPID" ] && kill $WPID 2>/dev/null
echo "== $pass passed, $fail failed, $skip skipped"
[ $fail -eq 0 ]

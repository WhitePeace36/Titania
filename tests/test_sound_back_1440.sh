#!/bin/sh
# A PipeWire server of its own that starts after the program, is killed and starts again (tests/test_sound_back_1440.c, server).
# usage: test_sound_back_1440.sh RUNTIME    (cwd: the directory of the test programs)
. "$(dirname "$0")/in_sandbox.sh"
conf=$(cd "$(dirname "$0")" && pwd)/pipewire/server.conf
D=$(mktemp -d) || exit 1; chmod 700 "$D"
export PIPEWIRE_RUNTIME_DIR="$D" PIPEWIRE_REMOTE="$D/pipewire-0" DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
srv= prog= bad=
trap 'kill -9 $srv $prog 2>/dev/null; rm -rf "$D"' EXIT
exe=$PWD/test_sound_back_1440.exe rt=$(readlink -f "$1")
cd "$D" || exit 1
TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 "$rt" "$exe" server & prog=$!
until_file() { _i=0; until [ -e "$1" ] || [ $_i -ge 160 ]; do sleep 0.05; _i=$((_i + 1)); done; [ -e "$1" ]; }
start() { pipewire -c "$conf" >"$D/log" 2>&1 & srv=$!; }
until_file sound-back-ready && start
if until_file sound-back-found; then
    pw-cli ls Node | grep -q 'WASAPI stream' || { echo "FAIL: the server has no stream of the program"; bad=1; }
    kill -9 $srv; wait $srv 2>/dev/null; sleep 0.2
    start; : >sound-back-again
fi
wait $prog; rc=$?; prog=
[ -z "$bad" ] || exit 1
exit $rc

#!/bin/sh
# tests/test_session_start_1440.c in a fresh prefix. Run in build*/tests: session_start_1440.sh depend|answers|loading|boot
# RUNTIME: the titania to test
. "$(dirname "$0")/in_sandbox.sh"
T=${RUNTIME:-../titania}
export TITANIA_STRICT=1 TITANIA_TEST_ENV=1 TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server
if [ "$1" = loading ] && [ -z "$2" ]; then   # /proc/locks is not needed (every look at it holds up all file locks of the computer)
    exec bwrap --dev-bind / / --ro-bind /dev/null /proc/locks sh "$0" loading in
fi
P=$(mktemp -d) || exit 1
trap 'rm_prefixes "$T" "$P"' EXIT
export TITANIA_PREFIX="$P" XDG_RUNTIME_DIR="$P/run"
D=$P/out; S=$P/services; ok=1
mkdir -m 700 "$D" "$S" "$P/run" "$P/tasksched" || exit 1
: > "$P/tasksched/test-fast"          # a second of the looks for the session's end is a tenth of one
: > "$P/tasksched/test-short-limit"   # services.exe waits one second for the hosts
fail() { echo "FAIL: $1"; ok=0; }
t() { $T test_session_start_1440.exe "$1" "Z:$D" || fail "part $1: exit code $?"; }
until_() { i=0; until eval "$1"; do [ $i -gt 400 ] && { fail "never: $1"; return 1; }; sleep 0.01; i=$((i+1)); done; }
case $1 in
loading)   # a program that loads holds the prefix's lock from its first steps on, but is not listed yet: the session stays
    $T test_session_start_1440.exe up "Z:$D" & up=$!
    until_ 'f=$(ls "$XDG_RUNTIME_DIR"/titania-*/prefix-live.lock 2>/dev/null)'
    flock -s "$f" sh -c ': > "$0/held"; until [ -e "$0/free" ]; do sleep 0.05; done' "$P" &
    until_ '[ -e "$P/held" ]'
    wait $up || fail "part up: exit code $?"
    read -r h x < "$S/services.pid"
    sleep 1.2
    kill -0 "$h" 2>/dev/null || fail "services.exe ended while a program was loading"
    # the helper program that the service started (session 0) runs on for 8 s and does not hold the session open
    until_ 'grep -q "helper [0-9]* " "$D/order.log"' || fail "no helper"
    helper=$(sed 's/.*helper \([0-9]*\) .*/\1/' "$D/order.log")
    : > "$P/free"
    flock -w 6 "$S/services.lock" true || fail "the session does not end"
    kill -0 "$helper" || fail "a program of a service keeps the session open"
    flock -w 10 "$S/svchost.lock" true || fail "a host does not end"
    kill -KILL "$helper"
    wait ;;
boot)   # the netsvcs host is held up in the start of the first boot service until services.exe has gone: it starts no other
    t boot; flock -w 10 "$S/services.lock" true || fail "the session does not end"
    rm -f "$P/tasksched/autostart-booted"; : > "$D/order.log"
    t none &
    until_ 'grep -q +TssBoot1 "$D/order.log"'
    for f in "$S"/svchost-*.pid; do read -r p x < "$f"; tr '\0' ' ' < "/proc/$p/cmdline" | grep -q 'netsvcs' && break; done
    kill -STOP "$p"
    flock -w 5 "$S/services.lock" true || fail "services.exe waits for good"
    kill -CONT "$p"
    until_ '! kill -0 $p 2>/dev/null'; wait
    ! grep -q TssBoot2 "$D/order.log" || fail "a boot service was started after the session"
    for c in /proc/[0-9]*/cmdline; do tr '\0' ' ' < "$c" 2>/dev/null | grep -q 'test_session_start_1440.exe svc' && fail "a service is left: $c"; done ;;
*) t "$1" ;;
esac
[ $ok = 1 ] && echo "SESSION START SH OK"
[ $ok = 1 ]

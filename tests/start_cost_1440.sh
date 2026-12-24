#!/bin/sh
# What the start of a small program costs (R2). In build*/tests: sh start_cost_1440.sh RUNTIME opens|locales|early|cost
# opens: host libraries it has no use for are not opened. locales: a start does not ask ICU for the user's locale when it is a usual one;
# what a program sees is what ICU says. early: what runs before main(). cost: the whole start, everything in place.
# The environment is a fixed one: each variable costs a start instructions (those of tests/run_tests.sh 1.5 million on i386)
[ "$START_COST_ENV" = 1 ] || exec env -i START_COST_ENV=1 KEEP="$KEEP" PATH="$PATH" DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent \
    DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent PIPEWIRE_REMOTE=titania-no-such-server TITANIA_PROTON=0 sh "$0" "$@"
. "$(dirname "$0")/in_sandbox.sh"
R=${1:-../titania}
T=$(mktemp -d "$PWD/start-cost.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
# (no Proton, no Steam: their folders are the computer's own)
export HOME="$T" TITANIA_PREFIX="$T/p" XDG_RUNTIME_DIR="$T" TITANIA_BUNDLED=0 TITANIA_VCREDIST=0 WAYLAND_DISPLAY=titania-none LC_ALL=en_US.UTF-8
P=test_start_cost_1440.exe
case $("$R" --version) in *i386*) all=0 ;; *) all=1 ;; esac
count() { python3 -I ../../tests/count_instructions.py "$@" 2>&1 | tr -d '\r'; }
# most WHAT MAX CMD...: CMD takes at most MAX instructions
most() {
    what=$1 max=$2; shift 2
    o=$(count "$@"); case $o in *SKIP:*) echo "$o" | grep SKIP:; exit 0 ;; esac
    n=${o##*INSTRUCTIONS }; echo "$what: $n instructions, at most $max"
    [ "${n:-0}" -gt 100000 ] && [ "$n" -le "$max" ] && echo "START COST 1440 OK" && exit 0
    echo "FAIL: $o"; exit 1
}
[ "$2" = early ] || "$R" $P >/dev/null 2>&1   # makes the prefix and starts the services
case $2 in
opens)
    command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null || { echo "SKIP: no strace"; exit 0; }
    strace -f --seccomp-bpf -qq -e trace=open,openat -e signal=none -o "$T/s" "$R" $P | grep -q "START COST started" || { echo "FAIL: it did not start"; exit 1; }
    grep -q 'libc\.so\.6".* = [0-9]' "$T/s" || { echo "FAIL: strace saw no library"; exit 1; }
    unused='icu|sqlite3'; [ $all = 1 ] || unused=sqlite3   # (32-bit programs load ICU while there is room for it: nls.cpp env_locale)
    if grep -E "\"[^\"]*lib($unused)[^\"]*\.so[^\"]*\"" "$T/s"; then echo "FAIL: opened at the start of a program that does not use it"; exit 1; fi
    echo "START COST 1440 OK" ;;
locales)
    LC_ALL=sl_SI.UTF-8 "$R" $P locales >"$T/icu" 2>/dev/null   # (sl-SI is none of the usual ones)
    [ "$(grep -c . "$T/icu")" = 40 ] && ! grep -q error= "$T/icu" || { echo "FAIL:"; cat "$T/icu"; exit 1; }
    while read -r name rest; do
        LC_ALL=$(echo "$name" | tr - _).UTF-8 "$R" $P locale </dev/null 2>/dev/null
    done <"$T/icu" >"$T/own"
    cmp "$T/icu" "$T/own" || { diff "$T/icu" "$T/own" | head; echo "FAIL: the user's locale is not what ICU says"; exit 1; }
    echo "START COST 1440 OK" ;;
early) max=6500000; [ $all = 1 ] && max=5400000   # (now 5.6 and 4.9 million, before 9.5 and 6.4)
    most "before main()" $max "$R" --version ;;
cost)
    # a start that finds one of the services not there yet starts it itself (2.5 million instructions): a program stays, and all are up
    "$R" $P hold >/dev/null 2>&1 &
    i=0; until up=0; for f in "$T"/p/services/*.lock; do flock -n "$f" true || up=$((up+1)); done; [ $up = 10 ]; do
        i=$((i+1)); [ $i -lt 60 ] || { echo "FAIL: $up of the 10 services' locks are held"; exit 1; }; sleep 0.05
    done
    sleep 0.12; "$R" $P >/dev/null 2>&1   # (the comparison of the system32 files is over: start_files_1440.sh)
    export COUNT_NO_CHILDREN=1
    max=113000000; [ $all = 1 ] && max=75000000   # (now 110.9 and 73.1, before 124.8 and 85.0 million)
    most "a warm start" $max "$R" $P ;;
*) exit 1 ;;
esac

#!/bin/sh
# tests/test_process_start_1440.c with what its groups need around them, in a prefix of its own. Run in build*/tests:
# process_start_1440.sh RUNTIME steps|late|syspid|half|stack|calls
# steps (PERF-8): the heap of the program's first thread grew 4 KB at a time: 751 (x64) and 470 (i386) mprotect calls at every start.
. "$(dirname "$0")/in_sandbox.sh"
R=${1:-../titania}
T=$(mktemp -d "$PWD/process-start.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
export TITANIA_PREFIX="$T/p" XDG_RUNTIME_DIR="$T" TITANIA_VCREDIST=0 TITANIA_TEST_HOOKS=1
unset TITANIA_DEBUG
exe=test_process_start_1440.exe
case $2 in
steps)
    command -v strace >/dev/null || { echo "SKIP: no strace"; exit 0; }
    "$R" $exe child 2>/dev/null; [ $? = 42 ] || { echo "FAIL: the program does not start"; exit 1; }
    strace -f -qq -e trace=mprotect -e signal=none -o "$T/calls" "$R" $exe child 2>"$T/err"
    [ $? = 42 ] || { echo "SKIP: strace: $(tail -1 "$T/err")"; exit 0; }
    n=$(grep -c 'mprotect(' "$T/calls"); echo "mprotect calls of a start: $n"
    [ "$n" -gt 10 ] && [ "$n" -lt 200 ] && echo "PROCESS START 1440 OK" && exit 0
    echo "FAIL: not less than 200"; exit 1 ;;
late)
    mkdir "$T/f"; cp $exe "$T/f/late.exe"; cp $exe "$T/f/late.dll"; printf '[a]\nb=5\n' >"$T/f/late.ini"
    touch -d '2040-01-02 03:04:05' "$T"/f/late.*
    "$R" "$T/f/late.exe" child; [ $? = 42 ] || { echo "FAIL: a program dated 2040 does not start"; exit 1; }
    "$R" $exe late "Z:$(echo "$T/f" | tr / '\\')" ;;
syspid)
    # a namespace of process ids: sh is 1, two programs are 2 and 3, Titania is 4
    unshare -Urpf --mount-proc true 2>/dev/null || { echo "SKIP: no namespace of process ids"; exit 0; }
    unshare -Urpf --mount-proc sh -c 'true & wait; true & wait; "$0" "$1" syspid; r=$?; [ $! = 3 ] || { echo "FAIL: not the process 4"; exit 1; }; exit $r' "$R" $exe || exit 1
    # the exit code and a signal go through the process that stands for the program (a command behind it: else sh gives it its own id, 1)
    unshare -Urpf --mount-proc sh -c 'true & wait; true & wait; "$0" "$1" child; r=$?; [ $! = 3 ] || exit 1; exit $r' "$R" $exe; r=$?
    [ $r = 42 ] || { echo "FAIL: exit code $r, not 42"; exit 1; }
    timeout -s KILL 8 unshare -Urpf --kill-child --mount-proc sh -c 'true & wait; true & wait; "$0" "$1" sleep "$2" & [ $! = 4 ] || exit 1
        until [ -s "$3" ]; do sleep 0.05; done; p=$(cat "$3"); [ "$p" != 4 ] && kill -0 "$p" || { echo "FAIL: the program is $p"; exit 1; }
        kill -TERM 4; wait 4; r=$?; ! kill -0 "$p" 2>/dev/null || { echo "FAIL: the program runs on"; exit 1; }; exit $r' \
        "$R" $exe "Z:$(echo "$T/up" | tr / '\\')" "$T/up"; r=$?
    [ $r = 143 ] || { echo "FAIL: SIGTERM to process 4: $r, not 143"; exit 1; }
    # who starts it ignores SIGCHLD, and the program ends while the stand-in is held in its fork (bug: it waited for ever)
    command -v strace >/dev/null || { echo "SKIP: no strace"; exit 0; }
    timeout -s KILL 5 unshare -Urpf --kill-child --mount-proc strace -f -qq -e trace=clone,clone3,fork -e signal=none -e inject=clone,clone3,fork:delay_exit=500000:when=1 -o "$T/forks" \
        sh -c 'echo 3 >/proc/sys/kernel/ns_last_pid; env --ignore-signal=CHLD "$0" --version >/dev/null & [ $! = 4 ] || exit 1; wait 4' "$R"; r=$?
    grep -q '^4 .*DELAYED' "$T/forks" || { echo "FAIL: process 4 was not held: $r"; exit 1; }
    [ $r = 0 ] || { echo "FAIL: SIGCHLD ignored: $r, not 0 (137: it hangs)"; exit 1; } ;;
calls)
    # glibc asks the kernel for the mask of processors only when it can read neither of these
    hide='mount -t tmpfs tmpfs /sys && mount --bind /dev/null /proc/stat'
    unshare -Urm sh -c "$hide" 2>/dev/null || { echo "SKIP: no namespace of mounts"; exit 0; }
    unshare -Urm sh -c "$hide"' && exec "$0" "$1" calls' "$R" $exe ;;
half|stack) "$R" $exe "$2" ;;
*) echo "no such group: $2"; exit 2 ;;
esac

#!/bin/sh
# tests/test_fix_services_1440.c in a fresh prefix. Run in build*/tests: fix_services_1440.sh disk | parts [part ...]
# RUNTIME: the titania to test
T=${RUNTIME:-../titania}
export TITANIA_STRICT=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server
P=$(mktemp -d) || exit 1
export TITANIA_PREFIX="$P"
export XDG_RUNTIME_DIR="$P/run"   # sockets and locks of this prefix alone
D=$P/out; ok=1
mkdir -m 700 "$D" "$P/services" "$P/run" || exit 1
t() { $T test_fix_services_1440.exe "$1" "Z:$D" || { echo "FAIL: part $1: exit code $?"; ok=0; }; }
ended() { flock -w 20 "$P/services/svchost.lock" true || { echo "FAIL: the session does not end"; ok=0; }; }
# hold <file> [test part]: a process holds the file's lock and is stopped (SIGSTOP) while the part runs
hold() {
    python3 -I -c 'import fcntl, os, signal, sys
f = open(sys.argv[1], "a"); fcntl.flock(f, fcntl.LOCK_EX); os.kill(os.getpid(), signal.SIGSTOP)' "$1" & H=$!
    until grep -q '^State:.T' "/proc/$H/status" 2>/dev/null; do kill -0 $H || { echo "FAIL: no holder"; ok=0; return; }; sleep 0.05; done
    t "$2"
    kill -KILL $H; wait $H 2>/dev/null
}
case $1 in
disk)   # <prefix>/services on a file system of 256 KB
    bwrap --dev-bind / / --size 262144 --tmpfs "$P/services" sh "$0" disk-in "$P" "$D" || ok=0 ;;
disk-in)
    rm -rf "$P"; P=$2; D=$3; export TITANIA_PREFIX="$P" XDG_RUNTIME_DIR="$P/run"
    t disk; t disk2; ended
    [ $ok = 1 ]; exit ;;
*)
    shift
    for part in ${*:-config config2 race actions wait held-control held-db held-sched held-stuck up}; do
        case $part in
        held-control)   # the lock file beside the service's socket, named as before wave 1440
            mkdir -p -m 700 "$XDG_RUNTIME_DIR/titania"
            hold "$(python3 -I -c 'import os, sys
st = os.stat(sys.argv[2]); h = 0xcbf29ce484222325
for b in b"tfsheld": h = (h ^ b) * 0x100000001b3 % 2**64
print("%s/svc-%x-%x-%016x.lock" % (sys.argv[1], st.st_dev, st.st_ino, h))' "$XDG_RUNTIME_DIR/titania" "$P")" $part ;;
        held-db) hold "$P/services/scm.lock" $part ;;
        held-sched) hold "$P/services/schedule.lock" $part ;;
        up) # a program that loads for 5 s: it holds the prefix's lock from its first steps on, but is not listed yet
            t up
            for f in "$XDG_RUNTIME_DIR"/titania-*/prefix-live.lock; do flock -s "$f" sleep 5 & done
            wait
            t down ;;
        *) t $part ;;
        esac
    done
    ended ;;
esac
rm -rf "$P"
[ $ok = 1 ] && echo "FIX SERVICES 1440 OK"
[ $ok = 1 ]

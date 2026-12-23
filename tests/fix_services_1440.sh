#!/bin/sh
# tests/test_fix_services_1440.c in a fresh prefix. Run in build*/tests: fix_services_1440.sh disk | parts [part ...]
# RUNTIME: the titania to test
. "$(dirname "$0")/in_sandbox.sh"
T=${RUNTIME:-../titania}
export TITANIA_STRICT=1 TITANIA_TEST_ENV=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server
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
# catch <host>: a process stops the host (services, explorer) of the session that starts next as soon as its pid is known,
# and lets it go on once the test has logged "go"
catch() {
    was=$(cat "$P/services/$1.pid" 2>/dev/null)
    ( i=0; until n=$(cat "$P/services/$1.pid" 2>/dev/null) && [ -n "$n" ] && [ "$n" != "$was" ]; do [ $i -gt 4000 ] && exit; sleep 0.005; i=$((i+1)); done
      kill -STOP "${n%% *}"; echo caught >> "$D/caught.log"
      i=0; until [ -e "$D/go.log" ] || [ $i -gt 400 ]; do sleep 0.05; i=$((i+1)); done
      kill -CONT "${n%% *}" ) &
}
# no_dxvk <part>: in a session with PROTON_NO_D3D11=1. What a service or a task starts in it has the services' environment,
# without that: it must not put DXVK back (a 64-bit program's directory, a 32-bit one's)
no_dxvk() {
    TITANIA_BUNDLED=1 PROTON_NO_D3D11=1 t "$1"
    for d in system32 SysWOW64; do [ ! -e "$P/drive_c/windows/$d/d3d11.dll" ] || { echo "FAIL: $1: DXVK is staged in $d"; ok=0; }; done
}
hosts() { cat "$P"/services/services.pid "$P"/services/explorer.pid "$P"/services/svchost-*.pid; }
case $1 in
disk)   # <prefix>/services on a file system of 256 KB
    bwrap --dev-bind / / --size 262144 --tmpfs "$P/services" sh "$0" disk-in "$P" "$D" || ok=0
    t undo1
    mkdir "$P/services/tfsundonew.conf"
    bwrap --dev-bind / / --bind "$P/services/tfsundo.conf" "$P/services/tfsundo.conf" $T test_fix_services_1440.exe undo2 "Z:$D" || { echo "FAIL: part undo2: exit code $?"; ok=0; }
    rmdir "$P/services/tfsundonew.conf"
    t undo3; ended ;;
disk-in)
    rm -rf "$P"; P=$2; D=$3; export TITANIA_PREFIX="$P" XDG_RUNTIME_DIR="$P/run"
    t disk; t disk2; ended
    [ $ok = 1 ]; exit ;;
*)
    shift
    for part in ${*:-config config2 race actions wait held-control held-db held-sched held-stuck list parent tasks stays quiet old early last look up}; do
        case $part in
        held-control)   # the lock file beside the service's socket, named as before wave 1440
            mkdir -p -m 700 "$XDG_RUNTIME_DIR/titania"
            hold "$(python3 -I -c 'import os, sys
st = os.stat(sys.argv[2]); h = 0xcbf29ce484222325
for b in b"tfsheld": h = (h ^ b) * 0x100000001b3 % 2**64
print("%s/svc-%x-%x-%016x.lock" % (sys.argv[1], st.st_dev, st.st_ino, h))' "$XDG_RUNTIME_DIR/titania" "$P")" $part ;;
        held-db) hold "$P/services/scm.lock" $part ;;
        held-sched) hold "$P/services/schedule.lock" $part ;;
        list) t list; ended; export TITANIA_TEST_SCM_LOOK=TfsLook; t list; ended; unset TITANIA_TEST_SCM_LOOK ;;
        stays)  # a program that a task with InteractiveToken started (here: started and ended, like a launcher) is one of the user's
            # Not elevated, too: a task whose program still runs, and one whose program has started another one and ended
            no_dxvk stays; h=$(hosts)
            mkdir "$P/user"
            for m in failsleep launch; do
                for a in "/create /f /sc once /st 23:59 /tr" /run; do
                    [ "$a" = /run ] && set -- || set -- "\"Z:$PWD/test_fix_services_1440.exe\" $m Z:$P/user"
                    $T "$P/drive_c/windows/system32/schtasks.exe" $a "$@" /tn TfsUser-$m > "$P/user/out" 2>&1 || { cat "$P/user/out"; echo "FAIL: schtasks $a"; ok=0; }
                done
            done
            i=0; until [ -s "$P/user/sleep.log" ] && [ -s "$P/user/sleep-launch.log" ] || [ $i -gt 200 ]; do sleep 0.05; i=$((i+1)); done
            for f in "$D/sleep-launch" "$P/user/sleep-launch" "$P/user/sleep"; do   # each alone keeps the session at last
                g=$(tr -d '\r' < "$f.log"); sleep 6
                grep -q '^State:.[^ZX]' "/proc/$g/status" || { echo "FAIL: the task's program ${f#$P/} was ended"; ok=0; }
                t stayed   # (a program starts the hosts that ended again)
                [ "$(hosts)" = "$h" ] || { echo "FAIL: the session's hosts ended while a task's program ran"; ok=0; }
                kill -KILL "$g"
            done
            ended
            flock -w 20 "$P/tasksched/engine.lock" true || { echo "FAIL: the Schedule service still runs"; ok=0; } ;;
        parent) no_dxvk parent; ended ;;
        quiet) t quiet; ended; t quiet2 ;;
        old) t old; ended; touch -d '+1 hour' "$P/services/tfsoldahead.state"; t old2 ;;
        look) ended; export TITANIA_TEST_SCM_LOOK=TfsLook; t look; ended; unset TITANIA_TEST_SCM_LOOK ;;
        early) ended; catch services; catch explorer; t early; wait ;;
        last)   # the session is over at most a second after its last program, the actions and a failure command with it.
            # What a task of the system, a failure command or a service started runs on (a setup). A task of the user keeps the
            # session: stays
            [ -e "$P/drive_c/windows/system32/schtasks.exe" ] || t config
            mkdir "$P/task"
            for m in failsleep launch; do   # a task that still runs; one that has started a program and ended
                for a in "/create /f /ru SYSTEM /sc once /st 23:59 /tr" /run; do
                    [ "$a" = /run ] && set -- || set -- "\"Z:$PWD/test_fix_services_1440.exe\" $m Z:$P/task"
                    $T "$P/drive_c/windows/system32/schtasks.exe" $a "$@" /tn TfsTask-$m > "$P/task/out" 2>&1 || { cat "$P/task/out"; echo "FAIL: schtasks $a"; ok=0; }
                done
            done
            i=0; until [ -s "$P/task/sleep.log" ] && [ -s "$P/task/sleep-launch.log" ] || [ $i -gt 200 ]; do sleep 0.05; i=$((i+1)); done
            t last; sleep 3.5
            a=$(wc -l < "$D/TfsLast.log"); ended; b=$(wc -l < "$D/TfsLast.log")
            [ "$a" = "$b" ] || { echo "FAIL: $((b - a)) restarts after the session's end"; ok=0; }
            for f in "$D/sleep-command" "$D/sleep-program" "$D/sleep-helper" "$D/sleep-helperstop" "$P/task/sleep" "$P/task/sleep-launch"; do
                c=$(tr -d '\r' < "$f.log"); runs=0
                [ -n "$c" ] || { echo "FAIL: ${f##*/} never ran"; ok=0; continue; }
                if grep -q '^State:.[^ZX]' "/proc/$c/status" 2>/dev/null; then runs=1; kill -KILL "$c"; fi
                case $f$runs in
                */sleep-command1) echo "FAIL: a failure command still runs after the session's end"; ok=0 ;;
                */sleep-command0) ;;
                *0) echo "FAIL: ${f##*/} was ended with the session"; ok=0 ;;
                esac
            done
            # the Schedule service ends some seconds after its last task and writes to the prefix until then
            flock -w 20 "$P/tasksched/engine.lock" true || { echo "FAIL: the Schedule service still runs"; ok=0; } ;;
        up) # a program that loads for 5 s: it holds the prefix's lock from its first steps on, but is not listed yet
            t up; h=$(hosts)
            for f in "$XDG_RUNTIME_DIR"/titania-*/prefix-live.lock; do flock -s "$f" sleep 8 & done
            sleep 5; t down; wait   # (a program starts the hosts that ended again)
            [ "$(hosts)" = "$h" ] || { echo "FAIL: the session's hosts ended while a program was loading"; ok=0; } ;;
        end)    # in real time, without tasksched/test-fast: the hosts of a session end at the third look after its last program, the looks a
                # second apart. The Schedule service, which the last program starts, looks 2, 3 and 4 s after its start (bug:
                # after 2, 4 and 6 s)
            t sched
            a=$(date +%s%N); K=$(grep -lzx TITANIA_SERVICE=Schedule /proc/[0-9]*/environ 2>/dev/null | xargs -r grep -lzxF "TITANIA_PREFIX=$P" 2>/dev/null | tr -dc '0-9\n')
            b=$(sed 's/.*) //' "/proc/$K/stat" | cut -d' ' -f20)   # hundredths of a second since the boot
            [ -e "$P/tasksched/test-fast" ] && { echo "FAIL: the looks are not a second apart"; ok=0; }
            flock -n "$P/tasksched/engine.lock" true && { echo "FAIL: the Schedule service does not run"; ok=0; }
            for l in "$P/services/explorer.lock" "$P"/services/svchost-*.lock; do flock -w 20 "$l" true || { echo "FAIL: $l"; ok=0; }; done; h=$((($(date +%s%N) - a) / 1000000))
            flock -w 20 "$P/tasksched/engine.lock" true; e=$((($(cut -d" " -f1 /proc/uptime | tr -d .) - b) * 10))
            echo "the hosts end $h ms after the last program, the Schedule service $e ms after its start"
            [ $h -ge 1900 ] && [ $h -lt 4000 ] || { echo "FAIL: the hosts end after $h ms, not at the third look (2 to 3 s)"; ok=0; }
            [ $e -ge 3900 ] && [ $e -lt 5000 ] || { echo "FAIL: the Schedule service ends after $e ms, not at its third look without a program (4 s)"; ok=0; }
            $T --kill-prefix "$P" ;;
        *) t $part ;;
        esac
    done
    ended ;;
esac
rm -rf "$P"
[ $ok = 1 ] && echo "FIX SERVICES 1440 OK"
[ $ok = 1 ]

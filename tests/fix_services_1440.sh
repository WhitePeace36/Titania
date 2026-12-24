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
case $2 in end-*) old_prefix "$P" hosts ;; esac   # (these measure a session's end, not a new prefix's first start)
mkdir -p -m 700 "$D" "$P/services" "$P/run" "$P/tasksched" || exit 1
# a session's hosts look for its programs every 0.1 s, not every second (each host asks for this file once, when it starts), and
# end at the third look without one as ever. Every second: the parts end-*, which measure that time, and quiet, the CPU time
export TITANIA_TEST_HOOKS=1; fast=$P/tasksched/test-fast; : > "$fast"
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
# and lets it go on once the test has logged "go". Never while it holds a lock of the prefix: the test program would wait for that
# (SVQ-2: "registry: cannot lock" after 30 s). Then the host goes on for 20 ms more
stopped() { ! grep -L '^State:.[TZX]' /proc/"$1"/task/*/status 2>/dev/null | grep -q .; }
no_locks() { for l in "$P"/*.reg.lock "$P/services/scm.lock"; do [ ! -e "$l" ] || flock -n "$l" true || return 1; done; }
catch() {
    was=$(cat "$P/services/$1.pid" 2>/dev/null)
    ( i=0; until n=$(cat "$P/services/$1.pid" 2>/dev/null) && [ -n "$n" ] && [ "$n" != "$was" ]; do [ $i -gt 4000 ] && exit; sleep 0.005; i=$((i+1)); done
      n=${n%% *}
      i=0; while kill -STOP "$n"; do
          until stopped "$n"; do sleep 0.001; done
          if no_locks; then echo caught >> "$D/caught.log"; break; fi
          kill -CONT "$n"; sleep 0.02
          i=$((i+1)); [ $i -lt 500 ] || { echo "FAIL: $1 keeps a lock of the prefix"; exit; }
      done
      i=0; until [ -e "$D/go.log" ] || [ $i -gt 400 ]; do sleep 0.05; i=$((i+1)); done
      kill -CONT "$n" ) &
}
# no_dxvk <part>: in a session with PROTON_NO_D3D11=1. What a service or a task starts in it has the services' environment,
# without that: it must not put DXVK back (a 64-bit program's directory, a 32-bit one's)
no_dxvk() {
    TITANIA_BUNDLED=1 PROTON_NO_D3D11=1 t "$1"
    for d in system32 SysWOW64; do [ ! -e "$P/drive_c/windows/$d/d3d11.dll" ] || { echo "FAIL: $1: DXVK is staged in $d"; ok=0; }; done
}
# stay [service]: a program starts the session and the service, and keeps them until over
stay() {
    $T test_fix_services_1440.exe "stay-$1" "Z:$D" & u=$!
    i=0; until [ -s "$D/stays.log" ] || [ $i -gt 400 ]; do sleep 0.05; i=$((i+1)); done
}
over() { echo over > "$D/over.log"; wait $u || { echo "FAIL: the program that stays: exit code $?"; ok=0; }; }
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
    for part in ${*:-config config2 race actions wait held-control held-db held-sched held-stuck list wmi parent tasks stays quiet quiet-gone quiet-session old early last look look2 up}; do
        case $part in
        held-control)   # the lock file beside the service's socket, named as before wave 1440
            mkdir -p -m 700 "$XDG_RUNTIME_DIR/titania"
            hold "$(python3 -I -c 'import os, sys
st = os.stat(sys.argv[2]); h = 0xcbf29ce484222325
for b in b"tfsheld": h = (h ^ b) * 0x100000001b3 % 2**64
print("%s/svc-%x-%x-%016x.lock" % (sys.argv[1], st.st_dev, st.st_ino, h))' "$XDG_RUNTIME_DIR/titania" "$P")" $part ;;
        held-db) hold "$P/services/scm.lock" $part ;;
        held-sched) hold "$P/services/schedule.lock" $part ;;
        list) t list; ended; stay TfsLook; export TITANIA_TEST_SCM_LOOK=TfsLook; t list2; unset TITANIA_TEST_SCM_LOOK; over; ended ;;
        wmi) stay TfsLook; export TITANIA_TEST_SCM_LOOK=TfsLook; t wmi; unset TITANIA_TEST_SCM_LOOK; over; ended ;;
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
                g=$(tr -d '\r' < "$f.log"); sleep 1   # (ten looks)
                grep -q '^State:.[^ZX]' "/proc/$g/status" || { echo "FAIL: the task's program ${f#$P/} was ended"; ok=0; }
                t stayed   # (a program starts the hosts that ended again)
                [ "$(hosts)" = "$h" ] || { echo "FAIL: the session's hosts ended while a task's program ran"; ok=0; }
                kill -KILL "$g"
            done
            ended
            flock -w 20 "$P/tasksched/engine.lock" true || { echo "FAIL: the Schedule service still runs"; ok=0; } ;;
        parent) no_dxvk parent; ended ;;
        quiet) rm "$fast"; t quiet-7; $T --kill-prefix "$P" ;;    # after a start, a stop and a crash
        quiet-gone) rm "$fast"; t quiet-24; $T --kill-prefix "$P" ;;   # after a delete and a closed watch
        quiet-session) t quiet-0; ended; rm "$fast"; t quiet2; $T --kill-prefix "$P" ;;
        old) t old; ended; touch -d '+1 hour' "$P/services/tfsoldahead.state"; t old2 ;;
        look) export TITANIA_TEST_SCM_LOOK=TfsLook; stay; unset TITANIA_TEST_SCM_LOOK; t look; over; $T --kill-prefix "$P" ;;   # (its slow end: look2)
        look2)  # (services.exe and this one program wait 500 ms at each look)
            export TITANIA_TEST_SCM_LOOK=TfsLook; stay; unset TITANIA_TEST_SCM_LOOK; t look-start
            export TITANIA_TEST_SCM_LOOK=TfsLook; t look2; unset TITANIA_TEST_SCM_LOOK; t look-count; over; ended ;;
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
            : > "$P/tasksched/test-short-limit"   # services.exe waits 1 s at most for the Schedule service, whose tasks still run, not 10
            t last; sleep 1   # (the third look: after 0.3 s at most)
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
        up) # a program that loads for ten looks: it holds the prefix's lock from its first steps on, but is not listed yet
            stay TfsUp; k= n=0; : > "$D/holds"
            for f in "$XDG_RUNTIME_DIR"/titania-*/prefix-live.lock; do flock -s "$f" sh -c 'echo $$ >> "$0"; exec sleep 8' "$D/holds" >/dev/null 2>&1 & k="$k $!"; n=$((n+1)); done
            i=0; until [ "$(wc -l < "$D/holds")" = $n ] || [ $i -gt 200 ]; do sleep 0.05; i=$((i+1)); done
            over; h=$(hosts); sleep 1; t down   # (a program starts the hosts that ended again)
            kill $k $(cat "$D/holds"); wait   # (flock's child holds the lock too)
            [ "$(hosts)" = "$h" ] || { echo "FAIL: the session's hosts ended while a program was loading"; ok=0; } ;;
        end-hosts)  # in real time: the hosts of a session end at the third look after its last program, the looks a second apart
            rm "$fast"; t sched; a=$(date +%s%N)
            flock -n "$P/tasksched/engine.lock" true && { echo "FAIL: the Schedule service does not run"; ok=0; }
            for l in "$P/services/explorer.lock" "$P"/services/svchost-*.lock; do flock -w 20 "$l" true || { echo "FAIL: $l"; ok=0; }; done; h=$((($(date +%s%N) - a) / 1000000))
            echo "the hosts end $h ms after the last program"
            [ $h -ge 1900 ] && [ $h -lt 4000 ] || { echo "FAIL: the hosts end after $h ms, not at the third look (2 to 3 s)"; ok=0; }
            $T --kill-prefix "$P" ;;
        end-sched)  # the Schedule service, which the last program starts, looks 2, 3 and 4 s after its start (bug: after 2, 4 and 6 s)
            rm "$fast"; t sched
            K=$(grep -lzx TITANIA_SERVICE=Schedule /proc/[0-9]*/environ 2>/dev/null | xargs -r grep -lzxF "TITANIA_PREFIX=$P" 2>/dev/null | tr -dc '0-9\n')
            b=$(sed 's/.*) //' "/proc/$K/stat" | cut -d' ' -f20)   # hundredths of a second since the boot
            flock -n "$P/tasksched/engine.lock" true && { echo "FAIL: the Schedule service does not run"; ok=0; }
            flock -w 20 "$P/tasksched/engine.lock" true; e=$((($(cut -d" " -f1 /proc/uptime | tr -d .) - b) * 10))
            echo "the Schedule service ends $e ms after its start"
            [ $e -ge 3900 ] && [ $e -lt 5000 ] || { echo "FAIL: the Schedule service ends after $e ms, not at its third look without a program (4 s)"; ok=0; }
            $T --kill-prefix "$P" ;;
        deleted-again)  # (0.3 s: the program has read the file and waits for the lock)
            python3 -I -c 'import fcntl, os, sys, time
P, D = sys.argv[1:]
def seen(n):
    end = time.time() + 15
    while not os.path.exists(D + "/" + n + ".log"):
        if time.time() > end: sys.exit(1)
        time.sleep(0.01)
for name, old, new in ("TfsAgain", "deleted=1\n", ""), ("TfsChanged", " svc run ", " svc paused "):
    seen(name + "-hold")
    f = open(P + "/services/scm.lock", "a"); fcntl.flock(f, fcntl.LOCK_EX)
    conf = P + "/services/" + name.lower() + ".conf"; text = open(conf).read(); assert old in text
    open(D + "/" + name + "-held.log", "w").write("held\n")
    seen(name + "-go"); time.sleep(0.3)
    open(conf + ".test", "w").write(text.replace(old, new)); os.replace(conf + ".test", conf)
    f.close()' "$P" "$D" & H=$!
            t deleted-again; wait $H || { echo "FAIL: the holder of the lock"; ok=0; } ;;
        deleted) t deleted; ended; t deleted2 ;;
        *) t $part ;;
        esac
    done
    ended ;;
esac
rm -rf "$P"
[ $ok = 1 ] && echo "FIX SERVICES 1440 OK"
[ $ok = 1 ]

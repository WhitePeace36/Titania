#!/bin/sh
# 1. The boot's auto-start services start with the first program, however short it is (bug: the service host looked for a
#    program once a second, so one that ended before the first look left them to a later one, or to none), and not for a
#    service's status query alone. With no such service the program itself writes the mark tasksched/autostart-booted
#    (nothing writes to the prefix for it later), else the host does, right before it starts them (bug: when the host died
#    first, they waited for the next boot); tasksched/test-late-host (TITANIA_TEST_HOOKS) delays its first look by a second.
# 2. Every svchost.exe ends before services.exe, its parent.
#    The Schedule service's counts until its process has ended, not its socket, and one that hangs holds nothing up for good.
#    Hosts started again change nothing in the prefix but the ids in their .pid files.
# 3. A process stopped while it holds the lock of the D3DKMT records does not hold up the others,
#    and their records go all the same.
# Run from the tests directory: small_batch2.sh <titania> CASE. Prints SMALL BATCH2 SH OK.
# Each case has an entry in run_tests.sh (tests/par_runner_test.sh script_cases)
CASES="boot held auto died query late hang kmt"
. "$(dirname "$0")/in_sandbox.sh"
T=$1; E=test_small_batch2_1440.exe
P=$(mktemp -d "$PWD/small-batch2.XXXXXX") || exit 1
trap 'rm_prefixes "$T" "$P"' EXIT
export TITANIA_PREFIX="$P" TITANIA_VCREDIST=0 TITANIA_TEST_HOOKS=1
S=$P/tasksched; M=$S/autostart-booted; D=$P/drive_c/sb2-served
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
# the state in which all but boot and kmt begin: a prefix whose boot's services are decided, no program and no host. From here on a
# second of the looks for the session's end is a tenth of one
booted() {
    fast_looks
    "$T" $E short || fail "short program: exit code $?"
    hosts_end
    mkfifo "$P/in" "$P/out"
}
install() {
    TITANIA_NO_AUTOSTART_SERVICES=1 "$T" $E install || fail "CreateService: exit code $?"
    hosts_end
}
hosts_end() { for l in "$P/services/services.lock" "$P"/services/svchost-*.lock; do flock -w 20 "$l" true || fail "$l: its host does not end"; done; }

# stops the host $K while each of its threads sleeps (poll, nanosleep, futex, ppoll, accept4), at the same place before and
# after the stop, and it holds neither lock of the registry: every other host would wait for it (it waits for these locks with
# nanosleep too: that alone says nothing). 219, restart_syscall: a sleep that goes on after an attempt that did not fit (bug: that thread
# was refused until its time was over, and the client's 10 s ended first)
stop_host() {
    for i in $(seq 500); do
        kill -0 "$K" || return 1
        x=$(cat "/proc/$K/task"/*/syscall 2>/dev/null)   # (refused for a moment while it starts)
        if ! echo "$x" | grep -Evq '^(7|35|202|219|230|271|288) '; then
            kill -STOP "$K"
            while grep -L '^State:.[Tt]' "/proc/$K/task"/*/status | grep -q .; do sleep 0.01; done
            [ "$(echo "$x" | awk '{print $(NF-1), $NF}')" = "$(cat "/proc/$K/task"/*/syscall | awk '{print $(NF-1), $NF}')" ] &&
                ! grep -Eq " WRITE $K [^ ]*:($(stat -c %i "$P/system.reg.lock")|$(stat -c %i "$P/user.reg.lock")) " /proc/locks && return 0
            kill -CONT "$K"
        fi
        sleep 0.02
    done
    return 1
}

# the program that keeps the session open and asks the Schedule service for something at every line it is sent
client() {
    timeout -k 2 10 "$T" $E resolve <"$P/in" >"$P/out" 2>"$P/v.txt" & C=$!
    exec 3>"$P/in" 4<"$P/out"
    answer ready "no program"
}
answer() { x=; read -r x <&4; case $x in "$1"*) ;; *) fail "$2: ${x:-no answer}"; cat "$P/v.txt"; return 1; esac; }
endpoints() { (echo >&3); answer "80 endpoints, status 0" "$1"; }   # (a subshell: SIGPIPE when the program is gone)
starts() { (echo s >&3); answer "20 starts, error 1056" "$1"; }
client_ends() { exec 3>&- 4<&-; wait $C || fail "the client: exit code $?"; }

done_() {
    hosts_end   # (they would write into the removed prefix)
    [ $fails = 0 ] && echo "SMALL BATCH2 SH OK"
    [ $fails = 0 ]
    exit
}

case $2 in
kmt)
    fast_looks
    R=/tmp/titania-$(id -u); mkdir -p -m 700 "$R"
    flock "$R" sleep 20 & H=$!
    sleep 0.2
    "$T" $E kmt-held >"$P/k.txt" 2>&1 || { fail "a D3DKMT record while its lock is held: exit code $?"; cat "$P/k.txt"; }
    kill -0 $H 2>/dev/null || { fail "a D3DKMT record waited for the lock of a stopped process"; cat "$P/k.txt"; }
    pkill -P $H; wait $H 2>/dev/null
    done_ ;;

boot)
"$T" $E short || fail "short program: exit code $?"
[ -e "$M" ] || fail "a new prefix: the boot's services are not decided when the first program has ended"
for l in "$P"/services/svchost-*.lock; do flock -w 20 "$l" true || fail "$l: its host does not end"; done
flock -n "$P/services/services.lock" true && fail "svchost.exe ends with services.exe or after it"
done_ ;;

held)
booted
# one svchost.exe is held up: its parent stays (the client: the hosts of a short program would be gone before the look)
client
set -- "$P"/services/svchost-*.pid; H=${1%.pid}.lock
read -r K x <"$1"
stop_host || fail "no svchost.exe to stop"
client_ends
for l in "$P"/services/svchost-*.lock; do [ "$l" = "$H" ] || flock -w 20 "$l" true || fail "$l: its host does not end"; done
LC_ALL=C flock -w 0.5 "$P/services/services.lock" true && fail "services.exe ends before a svchost.exe that still runs"
flock -n "$H" true && fail "the stopped svchost.exe has ended"
kill -CONT "$K"
flock -w 20 "$P/services/services.lock" true || fail "services.exe does not end after a svchost.exe that was held up"
flock -n "$H" true || fail "services.exe ends before a svchost.exe that was held up"
done_ ;;

auto)
booted; install
[ -e "$D" ] && fail "auto-start with TITANIA_NO_AUTOSTART_SERVICES"
rm -f "$M"; mkdir -p "$S"; : >"$S/test-late-host"
"$T" $E short || fail "short program: exit code $?"
hosts_end
[ -e "$M" ] || fail "the boot's services are not decided when the hosts have ended"
[ -e "$D" ] || fail "a program that ended before the host's first look: no auto-start"
done_ ;;

died)
booted; install
: >"$S/test-late-host"; rm -f "$D" "$M"
"$T" $E short || fail "short program: exit code $?"
K=
for f in "$P"/services/svchost-*.pid; do
    read -r h x <"$f"
    tr '\0' '\n' <"/proc/$h/environ" 2>/dev/null | grep -qx TITANIA_SERVICE=netsvcs && { K=$h; kill -9 "$h"; }
done
[ "$K" ] || fail "no netsvcs host to kill"
hosts_end
[ -e "$D" ] && fail "the killed host has started the services"
rm -f "$S/test-late-host"
"$T" $E short || fail "short program: exit code $?"
hosts_end
[ -e "$D" ] || fail "the host died before it started the boot's services: the next program does not start them"
rm -f "$D"
echo "1 1" >"$P/svc.tmp"; mv -f "$P/svc.tmp" "$P/services/services.pid"   # as an older version writes it: a new file, no fixed width
kept() { find "$P/services" -name 'svchost*.lock' -o -printf '%p %y %T@ %l\n' | sort; }
kept >"$P/k1.txt"   # (tt_proc_start: the start time + 2)
client
for f in "$P/services/services.pid" "$P"/services/svchost-*.pid; do
    read -r h x <"$f"; [ "$(sed 's/.*) //' "/proc/$h/stat" | cut -d' ' -f20)" = "$((x - 2))" ] || fail "$f does not name its host: $h $x"
done
client_ends
hosts_end
[ -e "$D" ] && fail "the boot's services started a second time"
kept >"$P/k2.txt"
[ -z "$(find "$P/services" -type l)" ] || fail "a link in services/ (older versions refuse to write there: they do not list their hosts)"
diff "$P/k1.txt" "$P/k2.txt" || fail "new hosts change the prefix (their .pid files are written in place, their times stay)"
done_ ;;

query)
booted; install
rm -f "$M"
TITANIA_SERVICE=Sb2 "$T" $E query 500 >"$P/q.txt" 2>&1 || { fail "a service's status query: exit code $?"; cat "$P/q.txt"; }
hosts_end
[ -e "$M" ] || [ -e "$D" ] && fail "auto-start for a service's status query alone"
done_ ;;

late)
booted; install
rm -f "$M"
# at the session's end a service that asks for another one's status (it starts an ended svchost.exe again) and a task of 1 s,
# whose Schedule service stays until tasksched/test-late-end is removed: services.exe ends the service first, then waits for
# its hosts (bug: the other way round it waited for hosts that the service started again; its limit of 10 s hides that)
: >"$S/test-late-end"
"$T" $E poll >"$P/p.txt" 2>&1 || { fail "a service that polls and a task: exit code $?"; cat "$P/p.txt"; }
flock -n "$S/engine.lock" true && fail "the Schedule service does not run"
read -r x x x x x x x K x <"$P/services/sb2poll.state"
grep -q . "/proc/$K/environ" || fail "the service that polls does not run"
for i in $(seq 250); do grep -q . "/proc/$K/environ" 2>/dev/null || break; sleep 0.02; done
[ "$i" -lt 250 ] || fail "services.exe waits for its hosts before it ends a service that starts them again"
LC_ALL=C flock -w 0.5 "$P/services/services.lock" true && fail "services.exe ends before the Schedule service, which has a task"
flock -n "$S/engine.lock" true && fail "the Schedule service has ended: nothing to wait for"
rm "$S/test-late-end"
flock -w 10 "$S/engine.lock" true || fail "the Schedule service does not end"
flock -w 10 "$P/services/services.lock" true || fail "services.exe stays: a service starts the svchost.exe it waits for again"

# the lock that says whether the Schedule service's process is there is looked at right when that process starts: held until
# the process has it open
rm "$S/armed" || fail "no task to watch"   # (with it the program's own start starts the service)
client
flock -n "$S/engine.lock" true || fail "the Schedule service runs before anything asks for it"
exec 5<"$S/engine.lock"; flock -s 5; (echo >&3)
for i in $(seq 100); do
    for K in $(grep -lzx TITANIA_SERVICE=Schedule /proc/[0-9]*/environ 2>/dev/null); do
        find "${K%environ}fd" -lname "$S/engine.lock" 2>/dev/null | grep -q . && break 2
    done
    sleep 0.01
done
[ "$i" -lt 100 ] || fail "no Schedule host asks for the lock"
exec 5<&-
answer "80 endpoints, status 0" "the Schedule service does not start while something looks whether it runs" ||
    endpoints "the Schedule service does not start"
# the Schedule service takes a while to end after its socket is gone (until tasksched/test-late-end is removed)
: >"$S/test-late-end"
A=$(grep -o "/[^ ]*/sched-$(stat -c %D "$P")-$(printf %x "$(stat -c %i "$P")")\$" /proc/net/unix | head -1)
[ -S "$A" ] || fail "the Schedule service's socket is not found"
client_ends
while [ -S "$A" ]; do sleep 0.01; done
LC_ALL=C flock -w 0.5 "$P/services/services.lock" true && fail "services.exe ends before the Schedule service, whose socket is gone"
flock -n "$S/engine.lock" true && fail "the Schedule service has ended: nothing to wait for"
rm "$S/test-late-end"
flock -w 10 "$S/engine.lock" true || fail "the Schedule service does not end after its socket is gone"
flock -w 10 "$P/services/services.lock" true || fail "services.exe stays after the Schedule service"
done_ ;;

hang)
booted
# the Schedule service's svchost.exe hangs at the session's end: it answers no more, and services.exe, which asks whether it
# runs, waits for its limit (tasksched/test-short-limit: a tenth of the 10 s) and no longer
: >"$S/test-short-limit"
client
endpoints "the Schedule service does not start"
K=$(grep -lzx TITANIA_SERVICE=Schedule /proc/[0-9]*/environ 2>/dev/null | xargs -r grep -lzxF "TITANIA_PREFIX=$P" 2>/dev/null | tr -dc '0-9\n')
stop_host || fail "no Schedule host to stop: $K"
endpoints "the RPC endpoint of a service that hangs"
starts "StartService of a service that hangs"
t=$(date +%s%N)
client_ends
flock -w 20 "$P/services/services.lock" true || fail "services.exe stays: it waits for the answer of a Schedule host that hangs"
t=$((($(date +%s%N) - t) / 1000000))
flock -n "$S/engine.lock" true && fail "the stopped Schedule host has ended"
[ $t -ge 1000 ] && [ $t -lt 3000 ] || fail "not the limit of a second ended the wait for the Schedule host: $t ms"
kill -CONT "$K"
flock -w 20 "$S/engine.lock" true || fail "the Schedule host does not end after it went on"
done_ ;;

*) echo "FAIL: small_batch2.sh: no case '$2'"; exit 2 ;;
esac

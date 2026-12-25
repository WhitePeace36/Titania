#!/bin/sh
# Titania ends and opens a process only when it is proven to be the one that was meant and to belong to this prefix
# (src/util/proc_id.h, --kill-prefix, --reset-prefix, OpenProcess). The strangers here are `sleep` processes of this script.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/proc_identity_1440.sh build [CASE...]. Prints PROC IDENTITY OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
S=$PWD/tests/proc_identity_1440.sh B=$(cd "${1:-build}" && pwd) || exit 1
[ $# = 0 ] || shift
R=$B/titania X=$B/tests/procscope_581.exe
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 WAYLAND_DISPLAY=titania-none-$$

ck() { eval "$2" || { echo "FAIL: $_c: $1"; fails=$((fails + 1)); }; }
# start NAME COMMAND...: $T/NAME its process id, $T/NAME.gone its exit code once it has ended
start() { _n=$1; shift; ("$@" >"$T/$_n.out" 2>&1 & echo $! >"$T/$_n"; wait $!; echo $? >"$T/$_n.gone") 2>/dev/null & await "[ -s '$T/$_n' ]"; }
id() { cat "$T/$1"; }
# lives NAME SIGNAL CODE: nobody has ended it: our own signal is what it dies of
lives() { kill "-$2" "${3:-$(id "$1")}" 2>/dev/null; await "[ -s '$T/$1.gone' ]"; [ "$(cat "$T/$1.gone")" = $((128 + $(kill -l "$2"))) ]; }
ended() { _i=0; until [ -s "$T/$1.gone" ] || [ $_i -ge 60 ]; do sleep 0.05; _i=$((_i + 1)); done; [ -s "$T/$1.gone" ]; }
entry() { (cd "$XDG_RUNTIME_DIR"/titania-*/procs 2>/dev/null && ls | grep -v '\.' | grep "^$1-"); }   # ID: its file in the process list
program() { start "$1" "$R" "$X" child; await "[ -n \"\$(entry $(id "$1"))\" ]"; }
end() { timeout -k 2 20 "$R" "$X" end "$1" 2>/dev/null | tr -d '\r'; }
kill_prefix() { timeout -k 2 20 "$R" --kill-prefix "$TITANIA_PREFIX" >"$T/kill.out" 2>&1; }
folders() { export TITANIA_PREFIX="$T/pfx" XDG_RUNTIME_DIR="$T/rt"; mkdir -m 700 "$XDG_RUNTIME_DIR"; old_prefix "$TITANIA_PREFIX"; }
own_ns() { timeout -k 2 40 bwrap --dev-bind / / --unshare-pid --die-with-parent "$@"; }
# without 262|265: a filter that refuses pidfd_open (434) or openat2 (437), for descriptor 9: load the number, is it this?, EPERM, allow
without() { printf "\\040\\0\\0\\0\\0\\0\\0\\0\\025\\0\\0\\001\\$1\\001\\0\\0"'\006\0\0\0\001\0\005\0\006\0\0\0\0\0\377\177' >"$T/filter"; }

# Inside a pid namespace of its own. What a killed session left names two ids that `sleep` has now: as the runtime wrote it, and with
# the start time 1 of a runtime that could not tell. proven: 1: the runtime can tell the processes apart here
strangers() {
    proven=$1 T=$2 _c=$3; folders
    program dead; program live; program other
    e=$(entry "$(id dead)"); kill -9 "$(id dead)"; ended dead
    start s1 sleep 60; start s2 sleep 60; start s3 sleep 60; ns=${e#*-}
    (cd "$XDG_RUNTIME_DIR"/titania-*/procs && cp "$e" "$(id s1)-$ns" && cp "$e" "$(id s3)-$ns" && mv "$e" "$(id s2)-${ns%-*}-1") || exit 1
    for s in s1 s2; do r=$(end "$(id $s)"); ck "OpenProcess of a stranger with a stale entry ($s): $r" '[ "$r" = "REFUSED 87" ]'; done
    if [ "$4" != no-open ]; then r=$(end "$(id other)"); ck "OpenProcess and TerminateProcess of a program of the prefix: $r" '[ "$r" = ENDED ] && ended other'; fi
    kill_prefix; rc=$?
    for s in s1 s2 s3; do ck "a stranger was ended ($s)" "lives $s USR1"; done   # USR1 (never ignored by nohup/SigIgn=1) differs from --kill-prefix's TERM/KILL
    if [ "$proven" = 1 ]; then ck "--kill-prefix left the prefix's program ($rc)" '[ $rc = 0 ] && ended live'
    else ck "--kill-prefix ended what it cannot prove, or did not say so ($rc: $(cat "$T/kill.out"))" '[ $rc = 1 ] && grep -q "still running" "$T/kill.out" && lives live KILL'; fi
    exit $((fails > 0))
}
# no /proc of its own: the one of the computer (bug: the start time was 1 for every process there)
stale() { own_ns sh "$S" "$B" --in strangers 1 "$T" stale || fails=1; }
# neither a /proc of its own nor pidfd_open: nothing is proven, so nobody is ended or opened
blind() { without 262; own_ns --seccomp 9 sh "$S" "$B" --in strangers 0 "$T" blind no-open 9<"$T/filter" || fails=1; }
# a normal /proc, but no pidfd_open: the start time is the proof, as always
filtered() { without 262; own_ns --proc /proc --seccomp 9 sh "$S" "$B" --in strangers 1 "$T" filtered no-open 9<"$T/filter" || fails=1; }

# another prefix with the same path in another mount namespace: by a link to it with a runtime directory of its own, and beside
# this prefix's processes in the same runtime directory
elsewhere() { T=$1; TITANIA_PREFIX=$2 XDG_RUNTIME_DIR=$3; export TITANIA_PREFIX XDG_RUNTIME_DIR; old_prefix "$T/pfx"; exec "$R" "$X" child; }
namesake() {
    folders; mkdir -m 700 "$T/rt2"; ln -s "$T/pfx" "$T/link"
    program own
    for n in 'far link rt2' 'near pfx rt'; do
        set -- $n
        start "$1" bwrap --dev-bind / / --tmpfs "$T/pfx" sh "$S" "$B" --in elsewhere "$T" "$T/$2" "$T/$3"
        await "[ -n \"\$(ls '$T/$3'/titania-*/procs 2>/dev/null | grep -v '\.' | grep -v '^$(id own)-')\" ]"
        ls "$T/$3"/titania-*/procs | grep -v '\.' | grep -v "^$(id own)-" | cut -d- -f1 >"$T/$1.id"
    done
    kill_prefix; rc=$?
    ck "--kill-prefix left the program of the prefix ($rc)" '[ $rc = 0 ] && ended own'
    ck "a program of another prefix at the same path was ended (link)" 'lives far KILL "$(cat "$T/far.id")"'
    ck "a program of another prefix at the same path was ended (same runtime directory)" 'lives near KILL "$(cat "$T/near.id")"'
}
# a program of this very prefix in a pid namespace of its own, below ours: ended like the others
nested() {
    folders
    start inner bwrap --dev-bind / / --unshare-pid --proc /proc --die-with-parent "$R" "$X" child
    await "[ -n \"\$(ls '$T/rt'/titania-*/procs 2>/dev/null | grep -v '\.')\" ]"
    kill_prefix; rc=$?
    ck "--kill-prefix left the program in a PID namespace of its own ($rc: $(cat "$T/kill.out"))" '[ $rc = 0 ] && ended inner'
}
# openat2 is refused: programs that only the look through /proc finds (another runtime directory). In our mount namespace the path
# is enough; in another one nobody knows whose folder it is: left alone and said, and the prefix is not taken from under it
refused() {
    T=$1 _c=no_openat2; folders; mkdir -m 700 "$T/rt2"; XDG_RUNTIME_DIR=$T/rt2; program near; XDG_RUNTIME_DIR=$T/rt
    kill_prefix; rc=$?
    ck "--kill-prefix left the program of the prefix ($rc: $(cat "$T/kill.out"))" '[ $rc = 0 ] && ended near'
    echo keep >"$T/pfx/drive_c/keep.txt"; : >"$T/pfx/.titania-prefix"; rm -rf "$T"/rt2/titania-*
    XDG_RUNTIME_DIR=$T/rt2; start far unshare -Um --map-current-user "$R" "$X" child   # (bwrap cannot do without openat2)
    await "[ -n \"\$(entry $(id far))\" ]"; XDG_RUNTIME_DIR=$T/rt
    kill_prefix; rc=$?
    ck "--kill-prefix does not say that a program is left ($rc: $(cat "$T/kill.out"))" '[ $rc = 1 ] && grep -q "still running" "$T/kill.out"'
    timeout -k 2 20 "$R" --reset-prefix "$T/pfx" >/dev/null 2>&1; rc=$?
    ck "--reset-prefix took the files of a running program ($rc)" '[ $rc = 1 ] && [ -e "$T/pfx/drive_c/keep.txt" ]'
    ck "a program in another mount namespace was ended" 'lives far KILL'
    exit $((fails > 0))
}
no_openat2() { without 265; own_ns --proc /proc --seccomp 9 sh "$S" "$B" --in refused "$T" 9<"$T/filter" || fails=1; }
# the prefix's own programs, of both architectures: each opens and ends the other's, --kill-prefix ends the rest
own() {
    folders; case $B in *build32) o=${B}/../build ;; *) o=$B/../build32 ;; esac
    [ -x "$o/titania" ] && [ -e "$o/tests/procscope_581.exe" ] || { echo "NOTE: no runtime of the other architecture"; o=$B; }
    for n in 1 2 3; do program a$n; done
    R1=$R X1=$X R=$o/titania X=$o/tests/procscope_581.exe
    program b1; program b2; r=$(end "$(id a1)"); ck "the other architecture ends a program: $r" '[ "$r" = ENDED ] && ended a1'
    R=$R1 X=$X1
    r=$(end "$(id b1)"); ck "a program of the other architecture is ended: $r" '[ "$r" = ENDED ] && ended b1'
    r=$(end "$(id a2)"); ck "a program is ended: $r" '[ "$r" = ENDED ] && ended a2'
    kill_prefix; rc=$?; ck "--kill-prefix left a program ($rc)" '[ $rc = 0 ] && ended a3 && ended b2'
}

fails=0
if [ "$1" = --in ]; then shift; "$@"; exit; fi
T=$(mktemp -d /tmp/tt-procid-XXXXXX) || exit 1
trap 'rm -rf "$T"' EXIT
CASES="stale blind filtered namesake nested no_openat2 own"
cases "$@"
[ $fails = 0 ] && echo "PROC IDENTITY OK"
exit $((fails > 0))

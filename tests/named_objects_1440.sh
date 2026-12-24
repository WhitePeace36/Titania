#!/bin/sh
# named_objects_1440.sh RUNTIME CASE...   run in build*/tests (tests/run_tests.sh has an entry for each case)
#   calls    PERF-13: what the host is asked for OpenEvent of a name that does not exist, and for a new event (strace)
#   race     PERF-13-1: ... and that one name is one object while two processes with eight threads each make and close it all the time
#   gap      HTB-6: ... and when a thread stands between the name and the handle of an object it makes or opens; no way out without a
#            handle leaves the name behind
#   lost     ... and that CreateMutex goes on for as long as others make and remove the name under its hands
#   dirs     ... and that the directory of the names is still made again when it is gone, and never used when it is a link, open to
#            others or below a directory others may change
#   errors   E-G: a host without free descriptors is ERROR_TOO_MANY_OPEN_FILES, not "access denied"
#   start    PERF-7: a start looks for no likely script of the user's locale and does not make directories that are there
#   services ... and <prefix>/services is made again when it was deleted while a program runs
#   sort     PERF-20: the sort rules of a locale are built once per prefix; a stored file that is damaged or of another version is not used
#   first    ... and the first CompareString of a process reads them
#   locales  PERF-20: EnumSystemLocales asks ICU for the names once per process
#   launch   SV-16: CoCreateInstance does not wait for ever for another client that starts the same server
#   export   LOCK-7: CoUninitialize after a thread was terminated in the AddRef of an exported object
. "$(dirname "$0")/in_sandbox.sh"
R=$1; shift
H=$(cd "$(dirname "$0")" && pwd) EXE=test_named_objects_1440.exe
CASES="calls race gap lost dirs errors services start sort first locales launch export"
T=$(mktemp -d "$PWD/named-objects.XXXXXX") || exit 1
P=
trap 'exec 3>&-; [ -z "$P" ] || wait $P; rm_prefixes "$R" "$T"' EXIT
export TITANIA_PREFIX="$T/p" XDG_RUNTIME_DIR="$T/run" TITANIA_TEST_TMP="$T/tmp" TITANIA_TEST_HOOKS=1 TITANIA_BUNDLED=0 TITANIA_VCREDIST=0
unset TITANIA_DEBUG TITANIA_LOCALE LC_ALL; export LANG=de_AT.UTF-8
mkdir -m 700 "$T/run" "$T/tmp"; old_prefix "$T/p"
fails=0
bad() { echo "FAIL: $_c: $*"; fails=$((fails + 1)); }
# talk [MODE]: the program waits for commands; say COMMAND ARG WANT...: its answer has to be one of WANT
talk() {
    rm -f "$T/in"; mkfifo "$T/in"; : >"$T/out"
    $PRE "$R" $EXE ${1:-talk} <"$T/in" >"$T/out" 2>"$T/err" 3>&- & P=$!
    exec 3>"$T/in"
    await 'grep -q "^= ready" "$T/out" || ! kill -0 $P 2>/dev/null'
    said=1; W=$(tr -d '\r' <"$T/out" | sed -n 's/^= ready //p')
    [ -n "$W" ] || { bad "the program did not start"; tail -3 "$T/err"; exit 1; }
}
say() {
    echo "$1 $2" >&3; said=$((said + 1)); _i=0
    until [ "$(grep -c '^= ' "$T/out")" -ge $said ] || [ $_i -ge 200 ]; do sleep 0.02; _i=$((_i + 1)); done
    got=$(tr -d '\r' <"$T/out" | sed -n "${said}p"); got=${got##* } _w="$1 $2"; shift 2
    for _x; do [ "$got" != "$_x" ] || return 0; done
    bad "$_w: '$got', not $*"
}
hush() { exec 3>&-; wait $P; P=; }
insn() { python3 -I "$H/count_instructions.py" "$R" $EXE "$@" 2>&1 | tr -d '\r' >"$T/insn"; n=$(sed -n 's/^INSTRUCTIONS //p' "$T/insn"); line=$(grep '^= ' "$T/insn"); }
skips() { grep SKIP: "$T/insn" && return 0; return 1; }

c_calls() {
    command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null || { echo "SKIP: no strace"; return; }
    PRE="strace -f -qq -e signal=none -o $T/log" talk
    say miss tt-none 0; say pairs tt-pair 0; hush
    # the calls of the thread that makes the marks, between them, for one of the 100 rounds
    set -- $(awk -v q='"[^"]*o[.]tt-mark-' '
        $0 ~ q "begin" { if (!on) { on = 1; t = $1 } n = 0; next }
        on && $1 == t && $0 ~ q "end" { print int(n / 100); on = 0; next }
        on && $1 == t && !/resumed>/ { n++ }' "$T/log")
    echo "OpenEvent of a missing name: $1 system calls; a new event and its end: $2"
    [ $fails = 0 ] && [ "${1:-99}" -le 4 ] && [ "${2:-99}" -le 19 ] || awk '/o[.]tt-mark-begin/ { t = $1 } $1 == t && !/resumed>/ { sub(/[(].*/, "", $2); print $2 }' "$T/log" | command sort | uniq -c | command sort -rn | head -20
    [ "${1:-99}" -le 4 ] || bad "OpenEvent of a missing name: $1 system calls, not 4"
    [ "${2:-99}" -le 19 ] || bad "a new event and its end: $2 system calls, not 19"
    # the relay thread is woken when the lock it needs is free: otherwise it sleeps again, and who holds the lock wakes it twice
    m=$(awk '/futex_waitv/ { r[$1] } /FUTEX_WAIT_PRIVATE/ && $1 in r { n++ } END { print n + 0 }' "$T/log")
    echo "the relay met a lock $m times in 100 events"
    [ "$m" -le 10 ] || bad "the relay met a lock $m times in 100 events, not 10 at most"
}
c_race() { "$R" $EXE race 2>&1 | tr -d '\r' >"$T/out"; grep -q '^= race 0' "$T/out" || bad "$(head -20 "$T/out")"; grep '^the name' "$T/out"; }
c_gap() {
    for m in gap ways; do
        TT_TEST_HANDLE_BLOCKS=1 "$R" $EXE $m 2>&1 | tr -d '\r' >"$T/out"; grep -q "^= $m 0" "$T/out" || bad "$(head -60 "$T/out")"
    done
}
# a dangling link in place of the name: nothing to open, but the name is taken; every round of CreateMutex is a lost one. Ten links of
# 2000 "./" each make a round slow (some 0.1 ms): the link goes long after the first rounds and long before the last one
c_lost() {
    talk; say create first 0
    D=$(ls -d "$T"/run/titania-????????-*); dots=$(printf '%02000d' 0 | sed 's|0|./|g')
    for i in 1 2 3 4 5 6 7 8 9 10; do ln -s "$dots$((i + 1))" "$T/$i"; done
    ln -s "$T/1" "$D/o.lost"
    { sleep 0.03; rm "$D/o.lost"; } 3>&- & _rm=$!
    say mutex lost 0; wait $_rm; [ -f "$D/o.lost" ] || bad "no mutex o.lost"
    ln -s none "$D/o.stays"; say mutex stays 5   # a name that nobody can use: an error, not a wait for ever
    hush
}
c_dirs() {
    talk; say create a 0
    D=$(ls -d "$T"/run/titania-????????-*); [ -f "$D/o.a" ] || bad "no $D/o.a"
    N=$T/tmp/${D##*/}-$(id -u)   # where the names go when $D may not be used
    in_dir() { [ -f "$1/o.$2" ] || bad "$2 ($3) is not in $1"; }
    rm -r "$D"; say open none 2; say create b 0; in_dir "$D" b "the directory was deleted"
    [ "$(stat -c %a "$D")" = 700 ] || bad "made again with the mode $(stat -c %a "$D")"
    mv "$D" "$T/old"; say create c 0; in_dir "$D" c "the directory was renamed"
    rm -r "$D"; mkdir -m 700 "$T/other"; ln -s "$T/other" "$D"; say create d 0; in_dir "$N" d "a link in its place"
    rm "$D"; ln -s "$T/old" "$D"; say create e 0; in_dir "$N" e "a link to the directory itself"
    rm "$D"; mkdir -m 777 "$D"; chmod 777 "$D"; say create f 0; in_dir "$N" f "open to others"
    chmod 700 "$D"; say create g 0; in_dir "$D" g "private again"
    chmod 750 "$D"; say create h 0; in_dir "$N" h "the same directory, opened to the group"
    chmod 700 "$D"; chmod 777 "$T/run"; say create i 0; in_dir "$N" i "others may change the directory above"
    chmod 700 "$T/run"; say create j 0; in_dir "$D" j "nobody else may any more"
    hush
}
c_errors() {
    talk; say create first 0
    D=$(ls -d "$T"/run/titania-????????-*); : >"$D/o.locked"; chmod 0 "$D/o.locked"
    say open locked 5
    prlimit --pid "$W" --nofile=3: || bad "prlimit"
    say create second 4; say open third 4; say section fourth 4; say pns fifth 4; say ntpns sixth 3221225759   # STATUS_TOO_MANY_OPENED_FILES
    prlimit --pid "$W" --nofile=1024:
    say create second 0; say open third 2; say section fourth 0; say pns fifth 0
    hush
    chmod 0 "$D/alive"; talk; say create sixth 8; hush; chmod 600 "$D/alive"   # no liveness token: no question of rights
}
c_services() {
    talk; say service tt-one 0; rm -r "$T/p/services"; say service tt-two 0
    [ "$(stat -c %a "$T/p/services")" = 755 ] || bad "the services directory was not made again: $(stat -c %a "$T/p/services")"
    hush
}
c_start() {
    insn start; insn start; a=$n; ! skips || return   # (the first start also sets the prefix up)
    insn script; echo "$line: $((n - a)) instructions"
    [ "$line" = "= script 6 Latn; 3 de" ] || bad "$line"
    [ $((n - a)) -gt 5000000 ] || bad "a start works out the script already: asking for it costs only $((n - a)) instructions"
    command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null || { echo "SKIP: no strace"; return; }
    strace -f --seccomp-bpf -qq -e trace=mkdir -e signal=none -o "$T/log" "$R" $EXE start >/dev/null 2>&1
    sed -n 's/.*mkdir("\([^"]*\)".* EEXIST.*/\1/p' "$T/log" | command sort | uniq -c | command sort -rn >"$T/dirs"
    m=$(awk '{ n += $1 } END { print n + 0 }' "$T/dirs")
    echo "$m mkdir calls for directories that are there"
    [ -s "$T/log" ] && [ "$m" -le 16 ] || { bad "$m mkdir calls for directories that are there, not 16 at most"; head -40 "$T/dirs"; }
}
sort_() { "$R" $EXE sort 2>/dev/null | tr -d '\r'; }
c_sort() {
    C=$T/p/.titania-cache; rm -rf "$C"; : >"$C"
    want=$(sort_); rm "$C"   # nothing stored, nothing read
    case $want in "= sort "*" 0") ;; *) bad "$want" ;; esac
    same() { got=$(sort_); [ "$got" = "$want" ] || bad "$1: $got, not $want"; }
    same "the first process"; same "with the stored rules"
    set -- "$C"/sort-*; [ -f "$1" ] || { bad "nothing is stored"; return; }
    echo "$# rule sets stored, $(cat "$@" | wc -c) bytes"
    python3 -I -c '
import sys
for i, f in enumerate(sys.argv[1:]):   # one after another: a changed byte, cut short, another version, empty
    b = bytearray(open(f, "rb").read())
    if i % 4 == 0: b[len(b) // 2] ^= 0x55
    elif i % 4 == 1: b = b[:-100]
    elif i % 4 == 2: b[8] ^= 1
    else: b = b""
    open(f, "wb").write(b)' "$@"
    cat "$@" | cksum >"$T/before"; same "after the files were damaged"
    [ "$(cat "$@" | cksum)" != "$(cat "$T/before")" ] || bad "damaged files were not replaced"
}
c_first() {
    "$R" $EXE compare >/dev/null 2>&1
    insn start; a=$n; ! skips || return
    insn compare; echo "$line: $((n - a)) instructions"
    [ "$line" = "= compare 3" ] || bad "$line"
    [ $((n - a)) -lt 15000000 ] || bad "the first CompareString costs $((n - a)) instructions, not less than 15000000"
}
c_locales() {
    insn start; insn locales 1; a=$n want=$line; ! skips || return
    insn locales 6; n=$(((n - a) / 5)); echo "$want: $n instructions for each further round of six lists"
    [ -n "$want" ] && [ "$line" = "$want" ] || bad "$line, not $want"
    [ $n -lt 12000000 ] || bad "$n instructions, not less than 12000000"
}
c_launch() {
    grep -q 'COM_LAUNCH_MS = 120000;' "$H/../src/orpc.cpp" || bad "the limit is not Windows' two minutes"
    export TT_TEST_COM_LAUNCH_MS=300
    talk class
    D=$(ls -d "$T"/run/titania-????????????????); mkdir -p -m 700 "$D/com"
    exec 4>"$D/com/class-{5D1B7A10-1440-4C8E-9F61-0D2B3A4C5E13}.lock"; flock 4
    say launch "" 2148007941   # CO_E_SERVER_EXEC_FAILURE
    [ $fails = 0 ] || { kill -9 "$W"; P=; exit 1; }   # it would wait for ever
    exec 4>&-; say launch "" 2148007941   # (the server ends without a class)
    hush
    # the lock comes free after 1.2 s: our own server, which registers after 400 ms, still has the whole 1.5 s
    export TT_TEST_COM_LAUNCH_MS=1500
    talk slow
    exec 4>"$D/com/class-{5D1B7A10-1440-4C8E-9F61-0D2B3A4C5E13}.lock"; flock 4; sleep 1.2 & exec 4>&-   # (sleep has the lock now)
    say launch "" 0
    hush
}
c_export() { "$R" $EXE export 2>&1 | tr -d '\r' >"$T/out"; grep -q '^= export 0' "$T/out" || bad "$(cat "$T/out")"; }
for _c in ${*:-$CASES}; do
    c_$_c
done
[ $fails = 0 ] && echo "NAMED OBJECTS 1440 OK"
[ $fails = 0 ]

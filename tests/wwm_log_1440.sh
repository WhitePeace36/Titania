#!/bin/sh
# test_wwm_log_1440.exe: what the log of a game that Steam started says about its end, at the default level (no TITANIA_DEBUG), and
# the size of the table of descriptors. sh tests/sandbox.sh -w "$PWD/build" sh tests/wwm_log_1440.sh [build-dir [CASE...]]
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="table ends killed"
B=${1:-build}; [ $# = 0 ] || shift
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/wwm-log-test.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails + 1)); printf '%s\n' "$out" | tail -6; tail -6 "$T/err"; fi; }
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 TITANIA_MSGBOX=auto WAYLAND_DISPLAY=titania-none-$$
unset TITANIA_DEBUG TITANIA_FRAME_TRACE TITANIA_LOG
E=$PWD/$B/tests/test_wwm_log_1440.exe; [ "${B#/}" = "$B" ] || E=$B/tests/test_wwm_log_1440.exe

table() {
old_prefix "$T/p"; export TITANIA_PREFIX="$T/p"
out=$("$R" "$E" table 3000 2>"$T/err"); ck "3000 files: the table does not grow" 'printf "%s" "$out" | grep -q "^TABLE OK"'
# a builtin program, and one that steam.exe started
out=$("$R" --builtin cmd /c type 'Z:\proc\self\status' 2>"$T/err"); ck "a builtin program" '[ "$(printf "%s" "$out" | tr -d "\r" | sed -n "s/^FDSize:[^0-9]*//p")" -ge 4096 ]'
out=$("$R" --builtin steam -- "$E" table 3000 2>"$T/err"); ck "a child" 'printf "%s" "$out" | grep -q "^TABLE OK"'
# as large as the limit allows, no more
out=$(ulimit -n 300; "$R" "$E" table 200 2>"$T/err"); ck "a hard limit of 300" 'printf "%s" "$out" | grep -q "^TABLE OK"'
}

said() { grep '\] steam: .* ended: ' "$T/err" 2>/dev/null; }
game() { out=$("$R" --builtin steam -- "$E" "$@" 2>"$T/err"); rc=$?; }
is() { want="$2"; ck "$1" '[ "$(said | wc -l)" = 1 ] && said | grep -q "the game (pid [0-9]*) ended: $want\$"'; }
ends() {
old_prefix "$T/p"; export TITANIA_PREFIX="$T/p" SteamAppId=4000
game quit 42; is "ExitProcess(42)" "exit code 0x2a"; ck "its exit code goes on" '[ $rc = 42 ]'
game quit 0; is "ExitProcess(0)" "exit code 0"
game self 7; is "TerminateProcess of itself" "exit code 0x7"
# (bug: every code from 0xC0000000 on was called a crash)
game self 0xDEADC0DE; is "TerminateProcess of itself with a large code" "exit code 0xdeadc0de"
game quit 0xFFFFFFFF; is "ExitProcess(-1)" "exit code 0xffffffff"
game crash; is "an access violation" "exit code 0xc0000005"; ck "a crash has its own line" 'grep -q "unhandled exception 0xc0000005 " "$T/err"'
}

killed() {
old_prefix "$T/p"; export TITANIA_PREFIX="$T/p" SteamAppId=4000
# from outside (TerminateProcess of another program does that too); by the SIGTERM that Steam's Stop button sends
for s in "KILL 9" "TERM 15"; do
    rm -f "$T/out" "$T/err"   # (the program behind & may empty them after the first look)
    "$R" --builtin steam -- "$E" wait >"$T/out" 2>"$T/err" & l=$!
    await 'grep -q "^WAITS" "$T/out" 2>/dev/null'
    ck "never while it runs" '[ -z "$(said)" ]'
    if [ "${s% *}" = KILL ]; then kill -KILL "$(sed -n 's/^WAITS \([0-9]*\).*/\1/p' "$T/out")"; else kill -TERM $l; fi
    wait $l; is "SIG${s% *}" "exit code 0x[0-9a-f]*, killed by signal ${s#* } ([A-Za-z]*)"
done
# a launcher that ends before the game it started
rm -f "$T/out" "$T/err"
"$R" --builtin steam -- "$E" stage "Z:$T/out" 2>"$T/err" & l=$!
await 'grep -q "^WAITS" "$T/out" 2>/dev/null && [ -n "$(said)" ]'
is "the launcher" "exit code 0x5"
kill -KILL "$(sed -n 's/^WAITS \([0-9]*\).*/\1/p' "$T/out")"; wait $l
ck "then the game" '[ "$(said | wc -l)" = 2 ] && said | tail -1 | grep -q "a program it left behind (pid [0-9]*) ended: killed by signal 9 ([A-Za-z]*)\$"'
}

cases "$@"
[ $fails -eq 0 ] && echo "WWM LOG SH OK"

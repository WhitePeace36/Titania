# . registry_steps.sh after in_sandbox.sh: what tests/registry_save.sh and tests/registry_speed.sh share. $R: the runtime, $EXE: the test
# program, $T: a folder of the test, $what: the case, $fail: 1 once something was wrong.
. "$(dirname "$0")/in_sandbox.sh"
# step NAME [ARG...]: one process, which must say "NAME OK" and end with 0
step() {
    out=$(timeout 60 "$R" "$EXE" "$@" 2>"$T/err"); rc=$?
    if [ $rc != 0 ] || ! printf '%s\n' "$out" | grep -q "^$1 OK"; then
        fail=1; echo "step $* (exit code $rc):"; printf '%s\n' "$out"; tail -3 "$T/err"
    fi
}
# the hosts of a session end 0.3 s after its last program, not 3 s: quiet waits for them
fast_looks() { export TITANIA_TEST_HOOKS=1; mkdir -p "$TITANIA_PREFIX/tasksched"; : >"$TITANIA_PREFIX/tasksched/test-fast"; }
# the first program of a prefix starts services, which write defaults for 2-3 s: wait until they have ended (later ones find
# the defaults there and write nothing)
# (one that has just been started has only the prefix's name in its environment yet, not registry.gen in its memory)
quiet() {
    i=0; while grep -qs "$TITANIA_PREFIX/registry.gen" /proc/[0-9]*/maps || env -u TITANIA_PREFIX grep -qszxF "TITANIA_PREFIX=$TITANIA_PREFIX" /proc/[0-9]*/environ; do
        i=$((i + 1)); [ $i -lt 300 ] || { fail=1; echo "the prefix's background processes did not end"; break; }
        sleep 0.1
    done
}
# serve FD [VAR=VALUE...]: a process that runs on (tell FD COMMAND, expect FD COMMAND RESULT); REGFAULT: with that fault while $T/on exists
serve() {
    fd=$1; shift; rm -f "$T/go$fd"; mkfifo "$T/go$fd"
    : >"$T/out$fd"; env "$@" "$R" "$EXE" serve <"$T/go$fd" >>"$T/out$fd" 2>/dev/null &
    eval "pid$fd=\$!; exec $fd>\"$T/go$fd\" $((fd - 3))<\"$T/out$fd\""   # (5 and 6 read what 8 and 9 answer)
    expect $fd ready
}
tell() { printf '%s\n' "$2" >&$1; }
cr=$(printf '\r')
expect() {
    got= i=0
    while [ $i -lt 1500 ]; do   # 20 s
        if IFS= read -r line <&$(($1 - 3)); then got=${line%"$cr"}; case "$got " in "$2 "*) break;; esac
        else sleep 0.01; i=$((i + 1)); fi
    done
    [ "$got" = "$2${3:+ $3}" ] || { fail=1; echo "$what: expected '$2 $3', got '$got'"; }
}
ask() { tell "$1" "$2"; expect "$@"; }
quit() { tell $1 Quit; eval "exec $1>&-; wait \$pid$1"; }

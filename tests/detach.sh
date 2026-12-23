#!/bin/sh
# Host processes Titania leaves running after the program ends are detached from the program's
# terminal and pipes: the background VC++ redistributable install of a new prefix (src/redist.cpp)
# and the desktop handler ShellExecute starts for URLs and documents (xdg-open, src/shell_ext.cpp).
# Bug: both inherited stdout/stderr, so `titania app.exe | cat` lasted until they ended and their
# output came after the shell prompt. The install uses tests/vcredist_fake.c (slow, then failing:
# VCFAKE_SLEEP, VCFAKE_EXIT) signed by tests/authenticode_sign.py; xdg-open is a stand-in on PATH.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/detach.sh [build-dir]. Prints DETACH OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/detach-test.XXXXXX") || exit 1   # scratch prefixes under the build directory, never the test prefix
cleanup() {   # a job still running from a failed check: only titania processes working on $T
    for p in $(pgrep -f -- "--vcredist-job $T/" 2>/dev/null); do
        [ "$(cat /proc/$p/comm 2>/dev/null)" = titania ] && tr '\0' ' ' </proc/$p/cmdline | grep -q -- "--vcredist-job $T/" && kill "$p"
    done
    [ -n "$KEEP" ] || rm_prefixes "$R" "$T"
}
trap cleanup EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
now_ms() { echo $(($(date +%s%N) / 1000000)); }
S=$T/srv; mkdir -p "$S"
python3 -I tests/authenticode_sign.py "$B/tests/vcredist_fake.exe" "$S/good.exe" --ca "$T/ca" || { echo "FAIL: signing"; exit 1; }
export XDG_CACHE_HOME=$T/cache TITANIA_VCREDIST_TEST_ROOT=$T/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
export TITANIA_VCREDIST_URL_X64="file://$S/good.exe" TITANIA_VCREDIST_URL_X86="file://$S/good.exe"
unset TITANIA_VCREDIST TITANIA_PREFIX TITANIA_DEBUG WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
mysid=$(ps -o sid= -p $$ | tr -d ' ')
job_pid() { for _ in 1 2 3 4 5 6 7 8 9 10; do _p=$(pgrep -f -- "--vcredist-job $1\$" | head -1); [ -n "$_p" ] && break; [ -n "$2" ] || break; sleep 0.2; done; echo "$_p"; }
state() { grep -q "^state=$2\$" "$1/vcredist.state" 2>/dev/null; }
# the job's descriptors and session: no pipe or terminal of ours, its own session, no controlling tty
detached() {
    p=$1
    [ -n "$p" ] && [ "$(cat /proc/$p/comm)" = titania ] || return 1
    ! ls -l /proc/$p/fd 2>/dev/null | grep -q -e 'pipe:' -e '/dev/pts' -e '/dev/tty' || return 1
    [ "$(readlink /proc/$p/fd/0)" = /dev/null ] && [ "$(readlink /proc/$p/fd/2)" = "$(realpath "$2")/vcredist.log" ] || return 1
    set -- $(sed 's/.*) //' /proc/$p/stat)   # state ppid pgrp session tty_nr ...
    [ "$4" != "$mysid" ] && [ "$5" = 0 ]
}
# the job opens pipes of its own for a moment (curl's output while it downloads): an inherited one would stay
settled() { for _ in 1 2 3 4 5 6 7 8 9 10; do detached "$1" "$2" && return 0; sleep 0.3; done; return 1; }

# a new prefix through a pipe: the pipeline ends with the program, not with the install (10 s, or until $T/go is there)
export VCFAKE_SLEEP=10000 VCFAKE_EXIT=1603 VCFAKE_UNTIL="Z:$T/go"
P=$T/piped
t0=$(now_ms)
TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" a 2>&1 | cat >"$T/pipe"
el=$(($(now_ms) - t0))
ck "pipeline ends with the program (took $el ms; the install takes 10 s)" '[ $el -lt 7000 ]'
ck "the program's output went through" 'grep -q "kernel32=yes" "$T/pipe"'
J=$(job_pid "$P" wait)
ck "the job is running, detached (own session, no controlling terminal, stdin /dev/null, output to vcredist.log, no pipes)" 'settled "$J" "$P"'

# a new prefix with output to a file (as a terminal): nothing is written there after the program ends
P2=$T/tofile
TITANIA_PREFIX=$P2 "$R" "$B/tests/hello.exe" a >"$T/file" 2>&1
size=$(wc -c <"$T/file")
J2=$(job_pid "$P2" wait)
ck "second job detached" 'settled "$J2" "$P2"'
: >"$T/go"
i=0; while [ $i -lt 200 ] && ! { state "$P" failed && state "$P2" failed && [ -z "$(job_pid "$P")$(job_pid "$P2")" ]; }; do sleep 0.2; i=$((i+1)); done
ck "the jobs finished (failed as asked)" 'state "$P" failed && state "$P2" failed'
ck "nothing written to the program's output afterwards" '[ "$(wc -c <"$T/file")" -eq "$size" ] && ! grep -q "Visual C++ runtime was not installed" "$T/file" "$T/pipe"'
ck "the job's status is in the log" 'grep -q "failed: x64 installer failed with exit code 1603" "$P/vcredist.log" && grep -q "background install into" "$P2/vcredist.log"'
unset VCFAKE_SLEEP VCFAKE_EXIT VCFAKE_UNTIL

# the foreground install stays interactive: progress and result on stderr
P3=$T/fg
VCFAKE_EXIT=1603 "$R" --install-vcredist "$P3" >"$T/fgout" 2>&1; rc=$?
ck "--install-vcredist prints in the foreground" '[ $rc -ne 0 ] && grep -q "x64: using the cached installer" "$T/fgout" &&
    grep -q "was not installed: x64 installer failed with exit code 1603.*retry: titania --install-vcredist $P3" "$T/fgout"'

# ShellExecute on a URL: xdg-open (here a stand-in that takes 5 s, or until $T/xdg.go is there, and then prints) is detached too
mkdir -p "$T/bin"
cat >"$T/bin/xdg-open" <<EOF
#!/bin/sh
ls -l /proc/\$\$/fd >"$T/xdg.fds" 2>&1
sed 's/.*) //' /proc/\$\$/stat >"$T/xdg.stat"
printf '%s\n' "\$1" >"$T/xdg.arg"
i=0; while [ \$i -lt 100 ] && [ ! -e "$T/xdg.go" ]; do sleep 0.05; i=\$((i+1)); done
echo XDG-LATE-OUT; echo XDG-LATE-ERR >&2
: >"$T/xdg.done"
EOF
chmod +x "$T/bin/xdg-open"
P4=$T/shell
t0=$(now_ms)
PATH=$T/bin:$PATH TITANIA_VCREDIST=0 TITANIA_PREFIX=$P4 "$R" "$B/tests/vcredist_fake.exe" /open https://example.invalid/x 2>&1 | cat >"$T/pipe2"
el=$(($(now_ms) - t0)); : >"$T/xdg.go"
i=0; while [ $i -lt 100 ] && [ ! -e "$T/xdg.done" ]; do sleep 0.1; i=$((i+1)); done
ck "ShellExecute ran xdg-open" 'grep -q "ShellExecute ok" "$T/pipe2" && grep -qx "https://example.invalid/x" "$T/xdg.arg"'
ck "pipeline ends with the program, not with xdg-open (took $el ms; xdg-open takes 5 s)" '[ $el -lt 4000 ]'
ck "xdg-open gets no pipe or terminal of ours, its own session" '! grep -q -e "pipe:" -e /dev/pts "$T/xdg.fds" && grep -q " 1 -> /dev/null" "$T/xdg.fds" &&
    set -- $(cat "$T/xdg.stat") && [ "$4" != "$mysid" ] && [ "$5" = 0 ]'
ck "nothing from xdg-open in the program's output" '! grep -q XDG-LATE "$T/pipe2"'

[ $fails -eq 0 ] && echo "DETACH OK"

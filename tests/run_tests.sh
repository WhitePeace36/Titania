#!/bin/sh
# Titania test runner.
#   ./tests/run_tests.sh             console + headless tests; Wayland tests if WAYLAND_DISPLAY is set
#   TITANIA_TEST_WESTON=1 ...        run the Wayland tests on a private headless Weston (GL, else pixman;
#                                    TITANIA_WESTON_RENDERER=pixman forces it)
#   TITANIA_TEST_KWIN=1 ...          run the Wayland tests on a private kwin_wayland --virtual
#   TITANIA_DLL_PATH=dxvk[:vkd3d]    colon-separated: also run the Direct3D tests (DXVK, VKD3D-Proton)
#   TITANIA_PROTON=/path/to/proton   also run the Direct3D tests on that Proton's components
#   TITANIA_TEST_QUIET=1 ...         (make check QUIET=1) print only failures (the last 40 lines of each one's log
#                                    in $B/test-logs/), one line of skipped tests and the counts; all in test-logs/run.log
#   TITANIA_TEST_ONLY=regex ...      run only the run() tests whose name matches (grep -E), e.g. 'hello|^crt ', with
#                                    only their setup and skips (want/picked below; make check-affected computes it)
#   TITANIA_TEST_MAYBE_NONE=1 ...    a filter that selects nothing is no failure (make check-affected: a change may have
#                                    no test on this architecture)
#   TITANIA_TEST_JOBS=N ...          N tests at a time (default 1: serial); docs/arch/testing.md "Parallel test runner". With 2 or
#                                    more an entry over 5 s fails; with 1, and for entries that run inline, nothing is measured
#   TITANIA_TEST_BUILD=build32 ...   the 32-bit runtime and tests
#   sh tests/sandbox.sh -w "$PWD/build" [env VAR=VALUE...] sh tests/run_tests.sh
#                                    in the sandbox it asks for; TITANIA_TEST_NO_SANDBOX=1: without one, only on a computer
#                                    made for it (.github/ci/run-check.sh)
cd "$(dirname "$0")/.." || exit 1
usage() { sed -n 's/^#  //p; /^cd /q' tests/run_tests.sh; }
case $#:$1 in 0:) ;; 1:-h|1:--help) usage; exit 0 ;; *) { echo "run_tests.sh takes no arguments, only variables:"; usage; } >&2; exit 2 ;; esac
. tests/in_sandbox.sh   # (ends the run outside a sandbox)
B=${TITANIA_TEST_BUILD:-build}; T=$B/tests; RT=$B/titania   # build32: the 32-bit runtime and tests
PAD32=; [ "$B" = build32 ] && PAD32=1   # tests/fake_pad.py writes the 32-bit input_event layout
pass=0; fail=0; skip=0; skipped=
# One run per build directory (two would share its test-logs): this shell holds the lock and runs the runner again in
# the foreground (never as an async job: a non-interactive shell starts those with SIGINT/SIGQUIT ignored, for every
# test). Only this shell has the lock's descriptor, so that it ends with it, however it ends; the inner run then goes too.
# Quiet mode: the inner run's output goes to $LOGS/run.log and a background reader passes on only failures, skips and
# the counts.
LOGS=$PWD/$B/test-logs
if [ -z "$TT_RUN_LOCKED" ]; then
    mkdir -p "$LOGS" && exec 9>"$LOGS/.lock" || exit 1
    flock -n 9 || { echo "run_tests.sh: another test run is using $LOGS (one at a time per build directory)" >&2; exit 3; }
    export TT_RUN_LOCKED=1
    if [ -z "$TITANIA_TEST_QUIET" ] || [ "$TITANIA_TEST_QUIET" = 0 ]; then
        setpriv --pdeathsig TERM sh tests/run_tests.sh 9>&-
        exit $?
    fi
    rm -f "$LOGS"/*.log "$LOGS/.pipe" && : >"$LOGS/run.log" && mkfifo "$LOGS/.pipe" || exit 1
    tail --pid=$$ -n +1 -s 0.2 -f "$LOGS/run.log" >"$LOGS/.pipe" 9>&- &
    tailpid=$!
    awk -v rl="$B/test-logs/run.log" '
        /^  FAIL  / { print; f = 1; fflush(); next }
        /^  SKIP  / { n = substr($0, 9); sub(/ \(.*/, "", n); sk = sk (sk == "" ? "" : ", ") n; f = 0; next }
        /^== [0-9]+ passed, / { if (sk != "") print "  SKIP  " sk " (why: " rl ")"; print; f = 0; fflush(); next }
        /^(ERROR|WARNING): / { print; f = 0; fflush(); next }
        f && /^        / { print; fflush(); next }
        { f = 0 }' <"$LOGS/.pipe" 9>&- &
    awkpid=$!
    trap 'kill $tailpid $awkpid 2>/dev/null; exit 130' INT TERM
    TT_QUIET_RUN=1 setpriv --pdeathsig TERM sh tests/run_tests.sh >"$LOGS/run.log" 2>&1 9>&-; rc=$?
    sleep 0.5   # the reader drains the last lines first
    kill $tailpid; wait $awkpid
    [ $rc = 0 ] || echo "   full output: $LOGS/run.log"
    exit $rc
fi
# Scratch folders of scripts and runs that a time limit killed: prefixes of thousands of files (they filled a disk's metadata). An hour
# old: a script started by hand may be at work beside this run. Not those kept with KEEP=1, nor with a prefix in use
left=$(grep -ohE '/[a-z0-9-]+\.XXXXXX' tests/*.sh | sort -u | sed 's|/||; s/X/?/g; s/^/-o -name /')
set -f; find "$B" -maxdepth 1 -type d -mmin +60 \( -false $left \) ! -exec test -e {}/.keep \; -exec sh -c 'for d; do
    find "$d" -path "*/services/svchost.lock" 2>/dev/null | while IFS= read -r f; do flock -n "$f" true || echo in use; done | grep -q . ||
        rm -rf "$d" 2>/dev/null || { chmod -R u+rwX "$d"; rm -rf "$d"; }; done' sh {} +; set +f
nlog=0
# No test may write what the build made: make inside a test can compile into the folder that is tested (STOOL-1)
built() { find "$B" -maxdepth 1 \( -name '*.o' -o -name '*.so' -o -name titania -o -name .deps-mode \) -printf '%f (%TF %.8TT, %s bytes)\n' | sort; }
BUILT=$(built)
# A test may end by a signal on purpose: no core dump of it (5 s each, and one of the user's older dumps goes). 1 byte: with 0
# the kernel still starts a dump program (core_pattern "|..."). For a dump start the test's program yourself.
prlimit --pid $$ --core=1: 2>/dev/null
# SIGINT ignored on entry (a runner started with & by a non-interactive shell) reaches every test and cannot be
# reset by a shell: the Ctrl+C and child exit code tests fail. Silent when all is well.
case $(( 0x$(sed -n 's/^SigIgn:[[:space:]]*//p' /proc/$$/status) & 2 )) in 0) ;; *) fail=$((fail+1))
    echo "  FAIL  the test runner started with SIGINT ignored (an async job of a non-interactive shell?): the Ctrl+C tests cannot pass";; esac
# Proton discovery (src/proton.cpp) stays off except in the tests that ask for it
TT_PROTON_DIR=${TITANIA_PROTON:-}; [ "$TT_PROTON_DIR" = 0 ] && TT_PROTON_DIR=
export TITANIA_PROTON=0
# so are Titania's own DXVK/VKD3D-Proton (deps/, `make deps`): the Direct3D tests use TITANIA_DLL_PATH
export TITANIA_BUNDLED=0
# no menu entries from the shortcuts tests save (tests/shortcuts.sh turns it on in its own XDG dirs)
export TITANIA_SHORTCUTS=0
# no automatic VC++ redistributable install into the test prefixes (tests/vcredist.sh tests it)
export TITANIA_VCREDIST=0
# message boxes answer themselves (src/user32.cpp tt_msgbox_auto, MessageBox and SHMessageBoxCheck alike): no test
# waits on a box, with or without a compositor; the msgbox tests ask for the dialog with TITANIA_MSGBOX=dialog
export TITANIA_MSGBOX=auto
# the locale tests expect an en-US user (the default locale otherwise follows LC_ALL/LC_TIME/LANG)
export TITANIA_LOCALE="${TITANIA_TEST_LOCALE:-en-US}"
export TITANIA_UI_LANGUAGE="${TITANIA_TEST_UI_LANGUAGE:-en-US}"   # the display language (else LC_MESSAGES/LANG)
export TITANIA_PREFIX="${TITANIA_PREFIX:-$PWD/$B/test-prefix}"
# the tests read the runner's TITANIA_* settings through GetEnvironmentVariable: only with TITANIA_TEST_ENV=1 does
# Titania copy them into a program's environment block (src/process.cpp tt_init_environment)
export TITANIA_TEST_ENV=1
# libwayland prefers an inherited WAYLAND_SOCKET over WAYLAND_DISPLAY: a test given WAYLAND_DISPLAY=titania-none-$$
# (or the private compositor) would still reach the caller's session through it
unset WAYLAND_SOCKET
# FFmpeg for the media tests (src/ffmpeg_libs.h): the 32-bit runtime takes TITANIA_FFMPEG_PATH, else Titania's own
# 32-bit build next to the DXVK in TITANIA_DLL_PATH (<deps>/dxvk/x32 -> <deps>/ffmpeg/i386: make deps' layout, the
# shared titania-built deps), else what the runtime finds itself (Titania's own deps/ffmpeg/<arch>, else the system's).
# The tests that decode run when `titania --ffmpeg` finds one.
if [ "$B" = build32 ] && [ -z "$TITANIA_FFMPEG_PATH" ]; then
    oifs=$IFS; IFS=:
    for d in ${TITANIA_DLL_PATH:-}; do
        [ -f "$d/../../ffmpeg/i386/VERSION" ] && { TITANIA_FFMPEG_PATH=$(cd "$d/../../ffmpeg/i386" && pwd); export TITANIA_FFMPEG_PATH; break; }
    done
    IFS=$oifs
fi
HAVE_AV=   # asked once, and only by a test that runs
have_av() { [ -n "$HAVE_AV" ] || { HAVE_AV=0; "$RT" --ffmpeg >/dev/null 2>&1 && HAVE_AV=1; }; [ $HAVE_AV = 1 ]; }
# Vulkan on this computer for this architecture, found without Titania: the loader and an installed driver that is a
# software one or has a GPU's device node. NO_VK=1: a Vulkan test may skip itself (run's skip=); else its SKIP fails.
have_vulkan() {
    case $B in build32*) _tag='(libc6)' ;; *) _tag='(libc6,x86-64)' ;; esac
    _libs=$(PATH=$PATH:/sbin:/usr/sbin ldconfig -p | grep -F "$_tag" | sed 's/^[[:space:]]*//; s/ .*//')
    printf '%s\n' "$_libs" | grep -qx 'libvulkan\.so\.1' || return 1
    for _j in $(printf '%s' "${VK_DRIVER_FILES:-$VK_ICD_FILENAMES}" | tr : ' ') /usr/share/vulkan/icd.d/*.json /usr/local/share/vulkan/icd.d/*.json /etc/vulkan/icd.d/*.json; do
        _l=$(sed -n 's/.*"library_path"[^"]*"\([^"]*\)".*/\1/p' "$_j" 2>/dev/null); _l=${_l##*/}
        [ -n "$_l" ] && printf '%s\n' "$_libs" | grep -qxF "$_l" || continue
        case $_l in *lvp*|*swrast*|*swiftshader*) return 0 ;; esac
        for _d in /dev/dri/renderD* /dev/nvidiactl; do [ -e "$_d" ] && return 0; done
    done
    return 1
}
NO_VK=; have_vulkan || NO_VK=1
NO_WATCH=; [ "$(cat /proc/sys/kernel/perf_event_paranoid)" -le 2 ] || NO_WATCH=1   # the kernel gives a program no hardware watchpoint

TT_JOBS=${TITANIA_TEST_JOBS:-1}
case "$TT_JOBS" in
    ''|*[!0-9]*|0) echo "WARNING: invalid TITANIA_TEST_JOBS='$TT_JOBS', using 1" >&2; TT_JOBS=1 ;;
esac
PAR_ACTIVE=0; PAR_DIR=; PAR_RT=; PAR_PID=; PAR_QSEQ=0; PAR_SSEQ=0; PAR_GROUP=; PAR_TAIL=; DRMDIR=
if [ "$TT_JOBS" -gt 1 ]; then
    PAR_ACTIVE=1
    SRV_LIFE=1800   # the test servers below wait for the queue (killed by par_defer when it ends)
    PAR_DIR=$(mktemp -d "$PWD/$B/test-par.XXXXXX") || exit 1   # private prefixes on the serial prefix's file system (shfileop: its trash)
    mkdir -p "$PAR_DIR/q" "$PAR_DIR/s" "$PAR_DIR/w" && : >"$B/test-times.tsv" || exit 1
    PAR_RT=$(mktemp -d /tmp/tt-rt.XXXXXX) || exit 1   # short: AF_UNIX paths in the tests' XDG_RUNTIME_DIR and TMPDIR
    # each entry's prefix is a copy of this one (bug: hello.exe ends with 7, that removed it, and every entry made a prefix of its own)
    (cd $T && TITANIA_PREFIX="$PAR_DIR/template" ../titania hello.exe >/dev/null 2>&1); "$RT" --kill-prefix "$PAR_DIR/template" >/dev/null 2>&1
    [ -s "$PAR_DIR/template/system.reg" ] || rm -rf "${PAR_DIR:?}/template"
fi
KWIN_PIDS= KWIN_DIRS= KWIN_BUSES=
PW_PIDS= PW_DIR=
pw_private_stop() {
    for _p in $PW_PIDS; do case "$(cat /proc/$_p/comm 2>/dev/null)" in pipewire|wireplumber) kill $_p 2>/dev/null ;; esac; done
    PW_PIDS=; case "$PW_DIR" in */tmp.*) rm -rf -- "$PW_DIR" ;; esac; PW_DIR=
}
kwin_cleanup() {
    for _p in $KWIN_PIDS $KWIN_BUSES; do   # only ours still running (a reaped pid may be reused)
        case "$(cat /proc/$_p/comm 2>/dev/null)" in kwin_wayland|dbus-daemon) kill $_p 2>/dev/null ;; esac
    done
    for _d in $KWIN_DIRS; do case "$_d" in */tmp.*) rm -rf -- "$_d" ;; esac; done
    pw_private_stop
}
par_run_cleanups() {
    [ -n "$PAR_DIR" ] && [ -s "$PAR_DIR/cleanups" ] || return 0
    _cf=$PAR_DIR/cleanups.run
    mv -f "$PAR_DIR/cleanups" "$_cf" 2>/dev/null || return 0
    . "$_cf"
    rm -f "$_cf"
}
runner_cleanup() {
    [ -n "$PAR_PID" ] && kill -TERM "$PAR_PID" 2>/dev/null && wait "$PAR_PID"; PAR_PID=   # it ends its tests first
    par_run_cleanups
    kwin_cleanup
    [ -n "$PAR_DIR" ] && rm -rf -- "$PAR_DIR"
    [ -n "$PAR_RT" ] && rm -rf -- "$PAR_RT"
    [ -n "$DRMDIR" ] && rm -rf -- "$DRMDIR"
    rm -rf -- "$PWD/$T"/hostpath-*   # the "vm host queries" test's link of the runtime
}
trap runner_cleanup EXIT
trap 'runner_cleanup; exit 130' INT TERM

par_group() { PAR_GROUP=$1; }
par_defer() {
    if [ "$PAR_ACTIVE" = 1 ]; then printf '%s\n' "$1" >>"$PAR_DIR/cleanups"
    else eval "$1"; fi
}
_par_exec_queue() {  # qdir jobs
    _qd=$1 _j=$2
    _logarg=
    [ -n "$TT_QUIET_RUN" ] && _logarg=$LOGS
    # in the background: sh runs its INT/TERM trap only once a foreground child ended, a wait it interrupts
    python3 -I tests/par_run.py --jobs "$_j" --queue "$_qd" --cwd "$PWD/$T" --work "$PAR_DIR/w" --rt "$PAR_RT" \
        --template "$([ -d "$PAR_DIR/template" ] && echo "$PAR_DIR/template")" \
        --nlog "$nlog" --logs "$_logarg" --counts "$PAR_DIR/counts" --times "$PWD/$B/test-times.tsv" &
    PAR_PID=$!; wait "$PAR_PID"; _prc=$?; PAR_PID=
    [ $_prc = 130 ] && exit 130
    _pcnt=0
    if [ -s "$PAR_DIR/counts" ]; then
        { read -r _p _f _n; while IFS= read -r _s; do count_skip "$_s"; done; } <"$PAR_DIR/counts"   # then the skipped tests
        pass=$((pass + _p)); fail=$((fail + _f)); nlog=$_n; _pcnt=1
        rm -f "$PAR_DIR/counts"
    fi
    if [ $_prc != 0 ] || [ $_pcnt = 0 ]; then   # a runner crash: results of the queue may be missing
        fail=$((fail + 1)); echo "  FAIL  parallel runner (par_run.py rc=$_prc): queued results incomplete"
    fi
    rm -f "$_qd"/* "$_qd"/.*.env
}
par_flush() {
    [ "$TT_JOBS" -gt 1 ] || return 0
    if [ "$PAR_QSEQ" -gt 0 ]; then
        _par_exec_queue "$PAR_DIR/q" "$TT_JOBS"
        PAR_QSEQ=0
        (cd $T && timeout 30 ../titania hello.exe >/dev/null 2>&1)   # in this namespace: sweeps the pool's /dev/shm session tables
    fi
    par_run_cleanups
}
par_flush_serial() {
    [ "$TT_JOBS" -gt 1 ] && [ "$PAR_SSEQ" -gt 0 ] || return 0
    echo "== serial (timing-sensitive)"
    _par_exec_queue "$PAR_DIR/s" 1
    PAR_SSEQ=0
}
# a block that runs inline while no queued test runs (they all run at the end): compositors, PipeWire, devices
par_serial_begin() { PAR_ACTIVE=0; }
par_serial_end() { [ "$TT_JOBS" -gt 1 ] && PAR_ACTIVE=1; }

# selected NAME: does TITANIA_TEST_ONLY (grep -E) take the test? A grep for each of 1700 names took 3.4 s of every filtered
# run (50 s with make check-affected's long filters), so bash asks one grep about all names written out below and matches
# the others (names with a variable) itself; another sh asks grep each time.
WANTED= HAVE_DBUS=
if [ -n "$TITANIA_TEST_ONLY" ] && [ -n "$BASH_VERSION" ]; then
    declare -A NAMED
    printf x | grep -qE -- "$TITANIA_TEST_ONLY"; [ $? != 2 ] || exit 2   # no regex: grep has said why
    _all=$(LC_ALL=C grep -aoE '(run|run_serial|run_dxvk|remote_test|skip|kwin_missing) "[^"\\$`]*"' tests/run_tests.sh | sed 's/^[^"]*"//; s/"$//')
    while IFS= read -r _n; do [ -n "$_n" ] && NAMED[$_n]=1; done <<EOT
$(printf '%s\n' "$_all" | grep -vE -- "$TITANIA_TEST_ONLY")
EOT
    while IFS= read -r _n; do [ -n "$_n" ] && NAMED[$_n]=0; done <<EOT
$(printf '%s\n' "$_all" | grep -E -- "$TITANIA_TEST_ONLY")
EOT
    selected() {
        eval '_v=${NAMED[$1]}'
        [ -n "$_v" ] && return "$_v"
        case $TITANIA_TEST_ONLY in *"
"*) ;; *) [[ $1 =~ $TITANIA_TEST_ONLY ]] 2>/dev/null; _v=$?; [ $_v = 2 ] || return $_v ;; esac   # 2: no regex for bash; lines are grep's alternatives
        printf '%s\n' "$1" | grep -qE -- "$TITANIA_TEST_ONLY"
    }
else selected() { [ -z "$TITANIA_TEST_ONLY" ] || printf '%s\n' "$1" | grep -qE -- "$TITANIA_TEST_ONLY"; }; fi
# run name expected-marker [rc=N] [skip=marker] command...
# Passed: the exit code is 0 (rc=N: exactly N, only where the test is about that code), the marker is in the output and
# no line of it is a failed check ("FAIL ...", "[FAIL] ...", "name: FAIL"). A timeout, or a death by SIGKILL, always
# fails. skip=marker: a run that ends well with that marker instead is a SKIP, never a pass; only where this
# computer lacks what the test needs (${NO_VK:+skip="..."}).
# tests/par_run.py judges by the same rules; tests/par_runner_test.sh compares the two.
RUN_TIMEOUT=120
judge() {  # exit-code expected-code marker skip-marker output: sets why (empty: passed) and skip_why
    why= skip_why=
    _fl=$(printf '%s\n' "$5" | grep -aE -m1 '(^[[:blank:]]*\[?|:[[:blank:]]+)FAIL($|[^A-Za-z0-9_-])')
    if [ "$1" = 124 ]; then why="timeout: not ended after $RUN_TIMEOUT s"
    elif [ "$1" = 137 ]; then why="killed by SIGKILL (a timeout that SIGTERM did not end, or from outside)"
    elif [ "$1" != "$2" ]; then
        _s=; [ "$1" -gt 128 ] && [ "$1" -lt 160 ] && _s=$(kill -l $(($1 - 128)) 2>/dev/null)
        why="${_s:+killed by SIG$_s, }exit code $1, expected $2"
    elif [ -n "$_fl" ]; then why="a check failed: $_fl"
    elif [ -n "$4" ] && _s=$(printf '%s\n' "$5" | grep -a -m1 -- "$4"); then skip_why=$_s
    elif ! printf '%s\n' "$5" | grep -q -- "$3"; then why="no \"$3\" in the output"; fi
}
run() {
    name=$1; marker=$2; shift 2
    selected "$name" || return 0
    ci_skip "$name" && return 0
    if [ "$PAR_ACTIVE" = 1 ]; then   # queued with the environment of now (.NNNNN.env); run_serial: the serial tail
        if [ -n "$PAR_TAIL" ]; then PAR_SSEQ=$((PAR_SSEQ + 1)); _qf=s/$(printf '%05d' $PAR_SSEQ); _g=
        else PAR_QSEQ=$((PAR_QSEQ + 1)); _qf=q/$(printf '%05d' $PAR_QSEQ); _g=$PAR_GROUP; fi
        env -0 >"$PAR_DIR/${_qf%/*}/.${_qf#*/}.env"
        printf '%s\0' "$_g" "$name" "$marker" "$@" >"$PAR_DIR/$_qf"; return 0
    fi
    want_rc=0; skip_marker=
    while :; do case $1 in rc=*) want_rc=${1#rc=} ;; skip=*) skip_marker=${1#skip=} ;; *) break ;; esac; shift; done
    out=$(cd $T && timeout -k 10 $RUN_TIMEOUT "$@" 2>&1); rc=$?
    if [ -n "$TT_QUIET_RUN" ]; then   # each test's output in a log of its own
        nlog=$((nlog+1)); log=$LOGS/$(printf '%03d-%s' $nlog "$(printf '%s' "${name%% (*}" | tr -c 'A-Za-z0-9._-' _ | cut -c1-40)").log
        printf '%s\n' "$out" >"$log"
    fi
    judge "$rc" "$want_rc" "$marker" "$skip_marker" "$out"
    if [ -n "$skip_why" ]; then count_skip "$name: $skip_why"; printf '  SKIP  %s (%s)\n' "$name" "$skip_why"
    elif [ -z "$why" ]; then pass=$((pass+1)); printf '  PASS  %s\n' "$name"
        printf '%s\n' "$out" | grep 'no verdict' | sed 's/^/        NOTE: /'   # a check that could not decide (load)
    elif [ -n "$TT_QUIET_RUN" ]; then fail=$((fail+1)); printf '  FAIL  %s (rc=%s): %s\n' "$name" "$rc" "$why"
        tail -40 "$log" | sed 's/^/        /'; printf '        log: %s\n' "$log"
    else fail=$((fail+1)); printf '  FAIL  %s (rc=%s): %s\n' "$name" "$rc" "$why"; printf '%s\n' "$out" | tail -15 | sed 's/^/        /'; fi
}
# timing- or load-sensitive: in parallel mode in the quiet serial tail, after every other test
run_serial() { PAR_TAIL=1; run "$@"; PAR_TAIL=; }
count_skip() { skip=$((skip+1)); skipped="$skipped        $1
"; }
skip() { picked "$1" || return 0; count_skip "$1: $2"; printf '  SKIP  %s (%s)\n' "$1" "$2"; }
# a test that could not run although this computer has what it needs: a failure (call it where the test is selected)
cannot_run() { fail=$((fail+1)); printf '  FAIL  %s: %s\n' "$1" "$2"; }
# after the last flush: what still waits in a queue would never run (bug: run lines below it were dropped, silently)
par_unflushed() {
    [ "$TT_JOBS" -gt 1 ] || return 0
    for _qf in "$PAR_DIR"/q/[0-9]* "$PAR_DIR"/s/[0-9]*; do
        [ -f "$_qf" ] && cannot_run "$(tr '\0' '\n' <"$_qf" | sed -n 2p)" "queued after the last par_flush: it never ran"
    done
}
# TITANIA_CI=1 (.github/workflows/tests.yml): ci_skip NAME skips a test tests/ci_skip.list names (what a CI runner
# cannot do: hardware, Microsoft's redistributables unless TITANIA_CI_REDISTS=1), with its reason
ci_skip() {
    [ -n "$TITANIA_CI" ] || return 1
    _r=$(awk -F'\t' -v n="$1" -v rd="${TITANIA_CI_REDISTS:-0}" '/^#/ || NF < 3 { next }
        ($1 == "always" || ($1 == "redists" && rd != "1")) && n ~ $2 { print $3; exit }' tests/ci_skip.list)
    [ -n "$_r" ] && skip "$1" "CI: $_r"
}
# TITANIA_TEST_ONLY: picked NAME... is any of the names selected; want TAG: has a block between two "#@ TAG" lines
# (all of the tag's blocks) a selected run/skip name, as written here: its setup (servers, compositors, fixtures)
# runs only then. picked takes the run line's whole name: make check-affected selects by ^whole name$
picked() { for _p in "$@"; do selected "$_p" && return 0; done; return 1; }
want() {
    [ -z "$TITANIA_TEST_ONLY" ] && return 0
    if [ -z "$WANTED" ]; then   # all tags at once; "dbus": the lines that need a private session bus (have_dbus)
        WANTED=" "; _tab=$(printf '\t')
        while IFS=$_tab read -r _t _n; do
            case $WANTED in *" $_t "*) ;; *) selected "$_n" && WANTED="$WANTED$_t " ;; esac
        done <<EOT
$(LC_ALL=C awk '{ s = $0; sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s) } s ~ /^#@ [a-z0-9]+$/ { t = substr(s, 4); if (t in on) delete on[t]; else on[t]; next }
    /dbus-run-session/ { print "dbus\t" $0 } { for (t in on) print t "\t" $0 }' tests/run_tests.sh |
    LC_ALL=C sed -n 's/^\([a-z0-9]*\t\).*\(run\|run_serial\|run_dxvk\|remote_test\|skip\|kwin_missing\) "\([^"]*\)".*/\1\3/p' | sed 's/\\\(.\)/\1/g')
EOT
    fi
    case $WANTED in *" $1 "*) ;; *) return 1 ;; esac
}
have_dbus() {   # asked once, and only for a test that runs
    want dbus || return 0
    [ -n "$HAVE_DBUS" ] || { HAVE_DBUS=0; command -v dbus-run-session >/dev/null && python3 -c "import dbus, gi" 2>/dev/null && HAVE_DBUS=1; }
    [ $HAVE_DBUS = 1 ]
}

# A private PipeWire server for the audio tests when none is reachable (headless/CI): its own runtime
# dir (exported, so every later client and titania uses it), tests/pipewire/server.conf (a null sink,
# no hardware) and WirePlumber's "policy" profile for linking and the default devices. Neither may
# reach the user's session bus or their WirePlumber state.
pw_private_start() {
    PW_DIR=$(mktemp -d) || return 1; chmod 700 "$PW_DIR"
    export PIPEWIRE_RUNTIME_DIR="$PW_DIR"; unset PIPEWIRE_REMOTE
    DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent \
        pipewire -c "$PWD/tests/pipewire/server.conf" >"$PW_DIR/pipewire.log" 2>&1 &
    PW_PIDS=$!
    _i=0; until pw-cli info 0 >/dev/null 2>&1 || [ $_i -ge 50 ]; do sleep 0.1; _i=$((_i+1)); done
    XDG_STATE_HOME="$PW_DIR" XDG_CONFIG_HOME="$PW_DIR" DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent \
        wireplumber -p policy >"$PW_DIR/wireplumber.log" 2>&1 &
    PW_PIDS="$PW_PIDS $!"
    # ready once WirePlumber made the null sink the default
    _i=0; until pw-metadata -n default 0 default.audio.sink 2>/dev/null | grep -q titania_null || [ $_i -ge 50 ]; do sleep 0.1; _i=$((_i+1)); done
}

echo "== core runtime"
run "hello (CRT, printf, env, modules, exit code)" "kernel32=yes" rc=7 ../titania hello.exe a "b c"
run "bigexe (a program with 3.5 GiB appended after its sections loads: only headers and sections are mapped)" "BIGEXE OK" sh ../../tests/bigexe.sh "$PWD/$B"
[ "$B" = build ] && run "install (make install/uninstall into a DESTDIR: manifest, layout, 32-bit hand-over, --clean-cache, image cache kept)" "INSTALL OK" sh ../../tests/install.sh "$PWD/$B"
if [ "$B" = build ]; then
    run "steam tool package (make steam-tool: layout, hard links of the runtimes, components of deps/, .vdf files)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" package
    run "steam tool names (VERSION and DISPLAY_NAME, a partial deps/, CDPATH, a missing runtime)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" names
    run "steam tool entry (proton verbs: programs, arguments, paths, shader caches, user name, lock file, broken tools)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" entry
    run "steam tool prefixes (a Wine or Proton prefix in pfx is not touched)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" prefixes
    run "steam tool environment (STEAM_RUNTIME, LD_LIBRARY_PATH, umu, PROTON_LOG)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" environment
    run "steam tool waits (waitforexitandrun waits for earlier programs, TITANIA_STEAM_WAIT)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" waits
    run "steam tool installs (install and uninstall in a compatibilitytools.d)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" installs
    run "steam tool make_install (make steam-tool-install and steam-tool-uninstall)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" make_install
    run "steam tool real (a program through the packaged runtimes, both architectures)" "STEAM TOOL OK" sh ../../tests/steam_tool.sh "$PWD/$B" real
fi
run "self_contained (steam tool refuses a runtime needing host libxkbcommon/OpenSSL, runs with host libxkbcommon hidden; with deps/: static private OpenSSL, ICU/libxml2/libxslt/libturbojpeg/vkd3d/FFmpeg/fonts from deps/ first, strict steam tool)" "SELF CONTAINED OK" sh ../../tests/self_contained.sh "$PWD/$B"
if [ "$B" = build ]; then
    run "lutris tool versions (Lutris' own code finds the tool and its wine)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" versions
    run "lutris tool lutris (Lutris' own code makes a prefix with it, beside the service hosts)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" lutris
    run "lutris tool winekill (Lutris' own code ends the programs of a prefix)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" winekill
    run "lutris tool registry (user.reg rewritten by Lutris and by Titania in turn, Lutris' prelaunch)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" registry
    run "lutris tool killed (a key's security descriptor and the changes of a killed session survive Lutris' rewrite)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" killed
    run "lutris tool wine (files/bin/wine & co.: wineboot -u, programs, arguments, exit codes)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" wine
    run "lutris tool programs (winepath, regedit, reg, cmd, netsh, winecfg)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" programs
    run "lutris tool stops (wineserver -k and -w, wineboot -k act on one prefix)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" stops
    run "lutris tool service (wineserver -w does not wait for a service)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" service
    run "lutris tool verbs (Wine's program names through the proton verbs, as umu passes them on)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" verbs
    run "lutris tool wineprefix (WINEPREFIX=~/.wine or a Wine prefix is left alone)" "LUTRIS TOOL OK" sh ../../tests/lutris_tool.sh "$PWD/$B" wineprefix
fi
[ "$B" = build ] && [ -x build32/titania ] && run "d7vk (Titania's d7vk is ddraw.dll for 32-bit programs by default, before Proton's; the builtin with TITANIA_BUNDLED=0, PROTON_NO_D7VK, for 64-bit; a program's own ddraw.dll wins)" "D7VK OK" env WAYLAND_DISPLAY=titania-none-$$ D7VK_DEPS="${TITANIA_D7VK_DEPS:-$PWD/deps}" sh ../../tests/d7vk.sh "$PWD/$B"
{ [ "$B" = build ] || [ -x build/titania ]; } && run "lsteamclient_bundled (Titania's lsteamclient is the Steam bridge, before an installed Proton's; TITANIA_BUNDLED=0, PROTON_DISABLE_LSTEAMCLIENT, TITANIA_WINE_DLLS)" "LSTEAMCLIENT BUNDLED OK" sh ../../tests/lsteamclient_bundled.sh "$PWD/$B"
[ "$B" = build ] && run "nvapi (Titania's dxvk-nvapi before Proton's, hidden unless NVIDIA or PROTON_FORCE_NVAPI, DXVK/dxvk-nvapi env, nvngx links into system32, NGXCore)" "NVAPI OK" env NVAPI_DEPS="${TITANIA_NVAPI_DEPS:-$PWD/deps}" sh ../../tests/nvapi.sh "$PWD/$B"
[ "$B" = build ] && run "shortcuts (.lnk -> menu entries with icons, removed with the .lnk/prefix/runtime, titania --open, sweep)" "SHORTCUTS OK" sh ../../tests/shortcuts.sh "$PWD/$B" "$PWD/build32"
run "crt (setjmp/longjmp, Unicode wide ctype, strict imports, i386 math helpers from every stack alignment)" "CRT OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania crt.exe
run "builtin export tables (no name exported twice for one DLL)" "no duplicate exports" ../titania --check-exports
run "builtin --resolve (conditional-prefix builtins mscoree, gameinput, amd without tt_prefix)" "RESOLVE OK" sh -c 'out=$(printf "mscoree.dll!CorBindToRuntimeEx\nmscoree.dll!__no_such_export\ngameinput.dll!GameInputCreate\ngameinput.dll!__no_such_export\natiadlxx.dll!__no_such_export\n" | ../titania --resolve) && [ "$out" = "$(printf "mscoree.dll!__no_such_export\ngameinput.dll!__no_such_export\natiadlxx.dll!__no_such_export")" ] && echo "RESOLVE OK"'
run "crtconf (C runtime against Windows-verified values: printf, time, paths, locale, math, heap, exits)" "CRTCONF OK" env TITANIA_STRICT=1 ../titania crtconf.exe
run "__fastfail terminates with STATUS_STACK_BUFFER_OVERRUN" "__fastfail(0x00000007): process terminated" rc=9 ../titania crt.exe fastfail
run "oleaut32 (BSTR, VARIANT, SAFEARRAY, dates)" "OLEAUT32 OK" env TITANIA_STRICT=1 ../titania oleaut32.exe
# MSVC-ABI C++ through the builtin x64 frame handlers, clang's FH3 tables and the same code rewritten to FH4
# (tests/fh4conv.py: per-funclet and separated ip maps, continuation addresses)
for f in fh3 fh4 fh4sep; do
    [ -f "$T/cxxeh64/b-$f/cxxeh64.exe" ] || continue
    run "cxxeh64 $f (builtin frame handler: catch matching, rethrow, unwinding, partial construction, many states, continuations, DLLs, collided unwinds)" "CXXEH64 OK" env TITANIA_STRICT=1 ../titania cxxeh64/b-$f/cxxeh64.exe
    run "cxxeh64 $f noexcept (a throw leaving a noexcept function terminates before unwinding)" "CXXEH64 TERMINATE 0" rc=3 env TITANIA_STRICT=1 ../titania cxxeh64/b-$f/cxxeh64.exe noexcept
    run "cxxeh64 $f dtorthrow (a C++ exception leaving a destructor during unwinding terminates)" "CXXEH64 TERMINATE 1" rc=3 env TITANIA_STRICT=1 ../titania cxxeh64/b-$f/cxxeh64.exe dtorthrow
    run "cxxeh64 $f sehdtorthrow (also with an __except below the frame)" "CXXEH64 TERMINATE 0" rc=3 env TITANIA_STRICT=1 ../titania cxxeh64/b-$f/cxxeh64.exe sehdtorthrow
    run "cxxeh64 $f nesteddtorthrow (also after a collided unwind inside the destructor)" "CXXEH64 TERMINATE 2" rc=3 env TITANIA_STRICT=1 ../titania cxxeh64/b-$f/cxxeh64.exe nesteddtorthrow
done
# msvceh64 and msvcp (MSVC-ABI C++) run on Microsoft's vcruntime140/msvcp140: tests/vcredist_native.sh (Titania has no builtin)
[ -f "$T/msvcp_native/msvcp_native.exe" ] && run "msvcp140 shipped with the program loads (no builtin of it)" "MSVCP NATIVE OK" env TITANIA_STRICT=1 ../titania msvcp_native/msvcp_native.exe
[ -f "$T/msvcp_native/msvcp_native.exe" ] && run "TITANIA_DLLOVERRIDES=msvcp140=b: no builtin of it, the program's copy loads" "MSVCP OVERRIDE OK" env TITANIA_STRICT=1 TITANIA_DLLOVERRIDES=msvcp140=b ../titania msvcp_native/msvcp_native.exe builtin
[ -f "$T/msvcp_native/msvcp_native.exe" ] && run "TITANIA_DLLOVERRIDES: names with .dll, any case, trailing *" "MSVCP OVERRIDE OK" env TITANIA_STRICT=1 "TITANIA_DLLOVERRIDES=d3d11=n;MSVCP140*.DLL,vcruntime140=B" ../titania msvcp_native/msvcp_native.exe builtin
run "TITANIA_DLLOVERRIDES=...=n: no builtin fallback" "FAILED 126" rc=1 env TITANIA_DLLOVERRIDES=d3dcompiler_47=n ../titania dllpath.exe d3dcompiler_47.dll
run "TITANIA_DLLOVERRIDES does not affect system DLLs" "LOADED" env TITANIA_DLLOVERRIDES=kernel32=n ../titania dllpath.exe kernel32.dll
# LoadLibraryEx(path, LOAD_WITH_ALTERED_SEARCH_PATH): the DLL's imports from its own directory (bug: the flag was ignored,
# .NET's WPF did not find D3DCompiler_47_cor3.dll beside wpfgfx_cor3.dll, review N3); without the flag they are not found
ALTD="Z:$(printf %s "$PWD/$T/altdir" | tr / '\\')"
run "LoadLibraryEx LOAD_WITH_ALTERED_SEARCH_PATH: imports from the DLL's directory" "LOADED .*altdir.altmain.dll" ../titania dllpath.exe -x 8 "$ALTD\\altmain.dll"
run "LoadLibraryEx LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: the same" "LOADED .*altdir.altmain.dll" ../titania dllpath.exe -x 100 "$ALTD\\altmain.dll"
run "LoadLibrary without the flag: its import is not found" "FAILED 126" rc=1 ../titania dllpath.exe "$ALTD\\altmain.dll"
# as Windows (review 135): LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR searches only the DLL's directory (and the directories of the
# other LOAD_LIBRARY_SEARCH_* flags given); ALTERED with a SEARCH flag, and DLL_LOAD_DIR with a relative name, are
# ERROR_INVALID_PARAMETER
run "LoadLibraryEx LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: not the program's directory" "FAILED 126" rc=1 ../titania dllpath.exe -x 100 "$ALTD\\altapp.dll"
run "LoadLibraryEx DLL_LOAD_DIR|DEFAULT_DIRS: the program's directory too" "LOADED .*altdir.altapp.dll" ../titania dllpath.exe -x 1100 "$ALTD\\altapp.dll"
run "LoadLibraryEx DLL_LOAD_DIR|APPLICATION_DIR: the program's directory too" "LOADED .*altdir.altapp.dll" ../titania dllpath.exe -x 300 "$ALTD\\altapp.dll"
# a full path with ALTERED|DLL_LOAD_DIR loads on Windows 26100 (golden p10.ldr.loadex.path.0x108 = success; a bare name is 87)
run "LoadLibraryEx ALTERED|DLL_LOAD_DIR with a full path: loads" "LOADED .*altdir.altmain.dll" ../titania dllpath.exe -x 108 "$ALTD\\altmain.dll"
run "LoadLibraryEx ALTERED|SEARCH_SYSTEM32: ERROR_INVALID_PARAMETER" "FAILED 87" rc=1 ../titania dllpath.exe -x 808 fakedll.dll
run "LoadLibraryEx DLL_LOAD_DIR with a relative name: ERROR_INVALID_PARAMETER" "FAILED 87" rc=1 ../titania dllpath.exe -x 100 fakedll.dll
run "LoadLibraryEx DLL_LOAD_DIR with a relative path or drive-relative name: ERROR_INVALID_PARAMETER" "FAILED 87.*FAILED 87" sh -c "../titania dllpath.exe -x 100 'altdir\\altmain.dll' 'C:altmain.dll' | tr -d '\\r' | tr '\\n' ."
# a name rooted on the current drive is a full path for DLL_LOAD_DIR, as Windows (review 135 R2: Wine's module tests)
run "LoadLibraryEx DLL_LOAD_DIR with a rooted name (\\dir\\x.dll): loaded, a missing one not found" "LOADED .*altdir.altmain.dll.*FAILED 126" sh -c "../titania dllpath.exe -x 100 '${ALTD#Z:}\\altmain.dll' '\\nonexistent\\nothere.dll' | tr -d '\\r' | tr '\\n' ."
run "LoadLibraryEx SEARCH_SYSTEM32: not the program's directory" "FAILED 126" rc=1 ../titania dllpath.exe -x 800 fakedll.dll
# the fake D-Bus/sysfs services below say when they are ready (FAKE ... READY in their log): a fixed sleep
# was too short on a loaded machine (filedlg: the portal was not on the bus yet, ~15 checks failed)
# Microsoft's VC++ redistributable: the download/verify/cache/install logic on signed fixtures, then the real
# installers (cached in ~/.cache/titania/redist) and MSVC-ABI C++ on Microsoft's msvcp140/vcruntime140
run "anticheat (Proton EasyAntiCheat/BattlEye runtimes with stand-ins: EAC and BattlEye on by default, opt-in rule, runtime discovery, launchers, EOS bootstrapper)" "ANTICHEAT SH OK" sh ../../tests/anticheat.sh "$PWD/$B"
run "sxs (side-by-side assemblies: winsxs lookup with publisher policy, private assemblies, a DLL's own manifest, FindActCtxSectionString; fixtures)" "SXS OK" sh ../../tests/sxs.sh "$PWD/$B"
if [ "$B" = build32 ]; then   # MSXML 4.0 is 32-bit only
    run "redist msxml (MSXML 4.0 SP3 entry: install checks in both registry views, COM class/ProgID/LoadLibrary triggers wait for the install, no builtin; fixtures)" "REDIST MSXML OK" sh ../../tests/redist_msxml.sh "$PWD/$B" "$PWD/build"
fi
if [ "$B" = build ]; then
    run "vcredist base (download, Authenticode check, cache, install of both architectures, a second install skips it, --clean-cache; fixtures)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" base
    run "vcredist wine (a Wine-made prefix: the x86 runtime goes into windows/syswow64, a Wine builtin msvcp140.dll is no runtime)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" wine
    run "vcredist cached (the cached installer: taken without the network, re-checked when old, thrown away when damaged)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" cached
    run "vcredist table (--list-redist, --install-redist by id, unknown ids, the URL and SHA-256 variables, pins and the cache)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" table
    run "vcredist refused (tampered, unsigned, foreign or non-code signatures, offline, installers below the version floor)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" refused
    run "vcredist failing (the exit codes of a failing installer and its log)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" failing
    run "vcredist newpfx (background install of a new prefix; no job from a Steam helper)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" newpfx
    run "vcredist states (opt-out, existing prefixes, retries after a failure)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" states
    run "vcredist older (the 2010, 2012 and 2013 runtimes; a killed job's installer copy is removed, nothing else)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" older
    run "vcredist sxsless (the 2005 and 2008 runtimes are side-by-side assemblies: no manifest or an older build does not count)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" sxsless
    run "vcredist pins (another file than the pinned one is refused, for each older runtime)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" pins
    run "vcredist imports (a program importing msvcp100.dll: the runtime is installed first; TITANIA_VCREDIST=0, --imports)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" imports
    run "vcredist loads (LoadLibrary of mfc120.dll waits for the install; a full path that does not exist starts none)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" loads
    run "vcredist slow (LoadLibrary waits for an install that takes 3 s)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" slow
    run "vcredist limit (the install at a program's start goes on in the background after the limit)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" limit
    run_serial "vcredist locked (the limit while another install holds the prefix: no second install beside it)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" locked
    run "vcredist ctrlc (Ctrl-C during the install ends the installer too)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" ctrlc
    run "vcredist failed (a failed install: ERROR_MOD_NOT_FOUND, the reason, no retry for a minute, then a new try)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" failed
    run "vcredist vc90 (msvcp90.dll and msvcr90.dll through a manifest, bound to the installed assembly)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" vc90
    run "vcredist directx (the DirectX End-User Runtime: one archive for both architectures, links and files in its way, failures)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" directx
    run "vcredist dxtrig (LoadLibrary of d3dx9_43, d3dcompiler_43 and xaudio2_7 installs it; Windows' own DLLs do not)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" dxtrig
    run "vcredist dxwine (Wine's d3dx9_43.dll is no fallback; a load by path starts no install)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" dxwine
    run "vcredist wow (a prefix from before WOW64 redirection: 32-bit files are copied to SysWOW64 once)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" wow
    run "vcredist none (DLL names that only look like a runtime's start no install)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" none
    run "vcredist env1 (the environment a process started from Linux takes from the registry)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" env1
    if command -v wixl >/dev/null; then
        run "vcredist physx (NVIDIA's package: another signer is refused, msiexec, the registry's Path is read again)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" physx
    else skip "vcredist physx" "wixl (msitools) is not installed"; fi
    run "vcredist all (--install-redist all: what an entry needs goes first, no .NET runtimes, a refusal downloads nothing)" "VCREDIST OK" sh ../../tests/vcredist.sh "$PWD/$B" all
    run "redist ui cli (--install-redist vc2015,directx: one line per step; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" cli
    run "redist ui start (a headless start waits for both runtimes; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" start
    run "redist ui win (the window shows the steps; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" win
    run "redist ui offline (no installer cached: the reason, Retry and Cancel; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" offline
    run "redist ui offline2 (headless: exit code, no retry for a minute; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" offline2
    run "redist ui offline3 (headless: the background attempts are used up; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" offline3
    run "redist ui cached (the cached installer is enough; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" cached
    run "redist ui fresh (a new prefix and a program that needs the runtime: the window, no background job; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" fresh
    run "redist ui fresh2 (a new prefix and a program that does not need the runtime: the install in the background; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" fresh2
    run "redist ui load (LoadLibrary of vcruntime140.dll waits for the install; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" load
    run "redist ui plug (LoadLibrary of a DLL that needs it: the window; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" plug
    run "redist ui plugc (Cancel: 126, once per process; Retry later; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" plugc
    run "redist ui plugh (headless LoadLibrary: 126, no retry for a minute; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" plugh
    run "redist ui two (two threads, one window; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" two
    run "redist ui two2 (the second thread waits for a limited time; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" two2
    run "redist ui two3 (a later load still waits for a running install; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" two3
    run "redist ui attach1 (the window shows the steps of a background install; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" attach1
    run "redist ui attach2 (headless: the same on stderr; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" attach2
    run "redist ui attach3 (the background install fails; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" attach3
    run "redist ui stale (the progress of a killed job is not shown; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" stale
    run "redist ui lock (other threads start and load during an install; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" lock
    run "redist ui die (the window dies, the install goes on; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" die
    run "redist ui nowl (no compositor behind the socket; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" nowl
    run "redist ui sxsdll (a private VC90 assembly needs no install; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" sxsdll
    run "redist ui bad (--redist-ui with an unknown id or none; fixtures)" "REDIST UI OK" skip="REDIST UI SKIP" sh ../../tests/redist_ui.sh "$PWD/$B" bad
    run "redist dotnet48 programs (.NET programs of both architectures and CLR hosts start in mscoree!_CorExeMain, installing the framework first; fixtures)" "REDIST DOTNET OK" sh ../../tests/redist_dotnet.sh "$PWD/$B" programs
    run "redist dotnet48 install (unpack, payload signature, package, state, a second install; fixtures)" "REDIST DOTNET OK" sh ../../tests/redist_dotnet.sh "$PWD/$B" install
    run "redist dotnet48 refused (a changed package, an unsigned program in the payload; fixtures)" "REDIST DOTNET OK" sh ../../tests/redist_dotnet.sh "$PWD/$B" refused
    run "redist dotnet48 failed (an unpacking that fails or lacks the package; fixtures)" "REDIST DOTNET OK" sh ../../tests/redist_dotnet.sh "$PWD/$B" failed
    run "redist dotnet48 killed (the tree of a killed install is removed, not what a link in it names; fixtures)" "REDIST DOTNET OK" sh ../../tests/redist_dotnet.sh "$PWD/$B" killed
    run "redist dotnet48 missing (without the framework: what a .NET program and LoadLibrary say; fixtures)" "REDIST DOTNET OK" sh ../../tests/redist_dotnet.sh "$PWD/$B" missing
    run "redist dotnet48 failed_start (a failed install at the start; fixtures)" "REDIST DOTNET OK" sh ../../tests/redist_dotnet.sh "$PWD/$B" failed_start
    run "redist gameinput (GameInput entry: installer out of a pinned NuGet package, its pin, the package's signed file, MSI service install, gameinput.dll forwarder; fixtures)" "REDIST GAMEINPUT OK" sh ../../tests/redist_gameinput.sh "$PWD/$B"
    run "detach (the background vcredist install and ShellExecute's xdg-open hold no terminal or pipe of the program: | cat ends with it)" "DETACH OK" sh ../../tests/detach.sh "$PWD/$B"
    run "redist netcore policy (the framework and the roll-forward policy of an apphost's runtimeconfig.json pick the major; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" policy
    run "redist netcore groups (--install-redist dotnet,aspnet: all 16, each once; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" groups
    run "redist netcore aspnet (ASP.NET Core alone brings the Desktop Runtime; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" aspnet
    run "redist netcore order (--install-redist aspnet8 needs dotnet8; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" order
    run "redist netcore others (ASP.NET Core with another .NET runtime that is there; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" others
    run "redist netcore both (both frameworks in one run; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" both
    run "redist netcore empty (LatestMajor in an empty prefix; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" empty
    run "redist netcore nothing (self-contained programs, broken JSON, no apphost; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" nothing
    run "redist netcore bundle (a single-file bundle's runtimeconfig.json; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" bundle
    run "redist netcore dotnet (dotnet.exe app.dll and its options; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" dotnet
    run "redist netcore failure (a failed install, no retry for a minute; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" failure
    run "redist netcore x86 (a 32-bit apphost; IL-only images in a 32-bit CoreCLR process; fixtures)" "REDIST NETCORE OK" sh ../../tests/redist_netcore.sh "$PWD/$B" "$PWD/build32" x86
    run "redist webview2 install (the install, EdgeUpdate keys in the 32-bit view, the cache and its re-check by the target of the link; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" install
    run "redist webview2 refused (other signers, versions, products and file names; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" refused
    run "redist webview2 limit (its own download limit; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" limit
    run "redist webview2 failing (no keys, a failing installer; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" failing
    run "redist webview2 trigger (the registry key WebView2Loader opens starts a background install; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" trigger
    run "redist webview2 notrigger (what is no trigger; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" notrigger
    run "redist webview2 own_trigger (no trigger while the program's own bootstrapper runs; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" own_trigger
    run "redist webview2 own (an install waits for the program's own bootstrapper; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" own
    run "redist webview2 exitafter (an error exit with the runtime registered; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" exitafter
    run "redist webview2 trig32 (the trigger from a 32-bit program; fixtures)" "REDIST WEBVIEW2 OK" sh ../../tests/redist_webview2.sh "$PWD/$B" "$PWD/build32" trig32
    #@ vcnative
    if want vcnative && ! ci_skip "vcredist native"; then VN=$(sh tests/vcredist_native.sh "$B" 2>&1)
    VNR=$?; case "$VNR$VN" in
    0*"VCREDIST NATIVE SKIP"*) skip "vcredist native" "$(printf '%s' "$VN" | sed -n 's/.*VCREDIST NATIVE SKIP: //p')" ;;
    *) run "vcredist native (silent install of Microsoft's x64+x86 runtime; detection keys, uninstall entries, SysWOW64; msvcp/msvceh64 on Microsoft's DLLs; uninstall of both bundles leaves nothing behind)" "VCREDIST NATIVE OK" sh -c 'printf "%s\n" "$1"; exit $2' - "$VN" $VNR ;;
    esac; fi
    #@ vcnative
    #@ dxnative
    if want dxnative && ! ci_skip "redist dx native"; then DN=$(sh tests/redist_dx_native.sh "$B" 2>&1)
    DNR=$?; case "$DNR$DN" in
    0*"REDIST DX NATIVE SKIP"*) skip "redist dx native" "$(printf '%s' "$DN" | sed -n 's/.*REDIST DX NATIVE SKIP: //p')" ;;
    *) run "redist dx native (Microsoft's DirectX June 2010 package: DXSETUP on setupapi/cabinets/WOW64; D3DX, D3DCompile, XAudio2 2.7 on its DLLs)" "REDIST DX NATIVE OK" sh -c 'printf "%s\n" "$1"; exit $2' - "$DN" $DNR ;;
    esac; fi
    #@ dxnative
    #@ wpfnative
    if want wpfnative; then WN=$(sh tests/wpf_native.sh "$B" 2>&1)
    WNR=$?; case "$WNR$WN" in
    0*"WPF NATIVE SKIP"*) skip "wpf native" "$(printf '%s' "$WN" | sed -n 's/.*WPF NATIVE SKIP: //p')" ;;
    *) run "wpf native (Microsoft's .NET Framework 4.8 offline install; a WPF program built with its csc.exe on Weston, hardware and software rendering: XAML layout, text, SendInput click and typing, clipboard, modal dialog, DPI, managed exceptions from faults, clean exit)" "WPF NATIVE OK" sh -c 'printf "%s\n" "$1"; exit $2' - "$WN" $WNR ;;
    esac; fi
    #@ wpfnative
fi
# WOW64: 32-bit processes load native DLLs from SysWOW64 (by name and by a system32 path), 64-bit ones from system32
if [ "$B" = build32 ]; then WOWD=SysWOW64 WOWO=system32; else WOWD=system32 WOWO=SysWOW64; fi
run "native DLLs of this architecture's system directory ($WOWD)" "LOADED C:.windows.$WOWD.ttwowtest.dll" sh -c 'W=$TITANIA_PREFIX/drive_c/windows; mkdir -p "$W/system32" "$W/SysWOW64" && cp fakedll.dll "$W/$1/ttwowtest.dll" && echo "not a PE file" >"$W/$2/ttwowtest.dll" && ../titania dllpath.exe ttwowtest.dll; R=$?; rm -f "$W/system32/ttwowtest.dll" "$W/SysWOW64/ttwowtest.dll"; exit $R' sh "$WOWD" "$WOWO"
run "a system32 path loads from this architecture's system directory ($WOWD)" "LOADED C:.windows.$WOWD.ttwowtest.dll" sh -c 'W=$TITANIA_PREFIX/drive_c/windows; mkdir -p "$W/system32" "$W/SysWOW64" && cp fakedll.dll "$W/$1/ttwowtest.dll" && echo "not a PE file" >"$W/$2/ttwowtest.dll" && ../titania dllpath.exe '\''C:\windows\system32\ttwowtest.dll'\''; R=$?; rm -f "$W/system32/ttwowtest.dll" "$W/SysWOW64/ttwowtest.dll"; exit $R' sh "$WOWD" "$WOWO"
# wrappers (DDrawCompat, dxwrapper, mod loaders' dinput8.dll) next to the program load the real DLL by its system path
PX=$T/proxydir; mkdir -p "$PX" && cp "$T/dllpath.exe" "$PX/" && for n in ddraw dinput8 d3d9; do cp "$T/fakedll.dll" "$PX/$n.dll"; done
run "a system-directory path is not the program's copy of that DLL (ddraw, dinput8, d3d9 wrappers; GetModuleHandle by path)" "PROXY OK" env TITANIA_STRICT=1 ../titania proxydir/dllpath.exe proxy ddraw dinput8 d3d9
# with LoadLibraryEx search flags too: a system path (no file there) reaches TITANIA_DLL_PATH even when the flags leave
# out system32 (APPLICATION_DIR only), never the program's copy (merge of 135's flags with 138's system-path search)
SA=$T/sysalt; mkdir -p "$SA" && cp "$T/fakedll.dll" "$SA/ttsysalt.dll" && cp "$T/fakedll.dll" "$PX/ttsysalt.dll"
run "LoadLibraryEx APPLICATION_DIR|DEFAULT_DIRS of a system-directory path: TITANIA_DLL_PATH, not the program's copy" "LOADED .*sysalt.ttsysalt.dll.*LOADED .*sysalt.ttsysalt.dll" sh -c "env TITANIA_DLL_PATH='$PWD/$SA' ../titania proxydir/dllpath.exe -x 200 'C:\\windows\\system32\\ttsysalt.dll' | tr -d '\\r' | tr '\\n' . ; env TITANIA_DLL_PATH='$PWD/$SA' ../titania proxydir/dllpath.exe -x 1000 'C:\\windows\\system32\\ttsysalt.dll' | tr -d '\\r'"
par_defer "rm -rf '${PX:?}' '${SA:?}'"
[ -f "$T/msvceh32.exe" ] && run "msvceh32 (MSVC x86 SEH and C++ EH via msvcrt helpers)" "MSVCEH32 OK" env TITANIA_STRICT=1 ../titania msvceh32.exe
run "appmodel (package IDs/names/paths, Proton-only kernel32/version/setupapi calls)" "APPMODEL OK" env TITANIA_STRICT=1 ../titania appmodel.exe
run "urlmon (FindMimeFromData: signatures, proposals, extensions, scan limits)" "URLMON OK" env TITANIA_STRICT=1 ../titania urlmon.exe
run "rtl (Ldr (resources, loader lock, DLL notifications, directories, relocations, IFEO), environment blocks, Rtl strings/CRC/GUID/time/image/bitmaps/random/IPv4, DOS time, code pages, number formats)" "RTL OK" env TITANIA_STRICT=1 ../titania rtl.exe
run "rtl race (16 threads read an unbuilt export directory while being suspended and resumed: built once, nobody stuck)" "RTL RACE OK" env TITANIA_STRICT=1 ../titania rtl.exe race
run "export_parity (sechost/dsrole/netutils/wkscli/sfc_os, cross-DLL forwarders, win32u forwarders, single-sided A/W twins)" "EXPORT PARITY OK" env TITANIA_STRICT=1 ../titania export_parity.exe
run "licensing (slc, sppc, amsi, wldp, apphelp: licensing policies, SL/AMSI/SDB handle tracking, lockdown policy, appcompat, bad/unaligned pointers)" "LICENSING OK" env TITANIA_STRICT=1 ../titania licensing.exe
run "dssenh (dssenh.dll: DSA/DH/RC4/3DES/SHA1/HMAC CSP keygen, sign/verify, derive, encrypt/decrypt, container lifecycle)" "DSSENH OK" env TITANIA_STRICT=1 ../titania dssenh.exe
run "wintrust_cryptnet (catalog admin/parsing, SIP dispatch, wintrust policy/helpers, cryptnet URL/cache/revocation, softpub, cryptdlg)" "WINTRUST_CRYPTNET OK" env TITANIA_STRICT=1 ../titania wintrust_cryptnet.exe
run "msasn1 (msasn1 BER/DER/CER runtime, intx/cmp/callbacks, mssign32 PVK plain+encrypted, GetCryptProvFromCert, SignerSignEx)" "MSASN1 MSSIGN32 OK" env TITANIA_STRICT=1 ../titania msasn1.exe
run "webservices (all 193 exports, heap/error/URL/DateTime, text+binary XML reader/writer/serialization, SOAP message, HTTP+NetTCP+Proxy loopback)" "WEBSERVICES OK" env TITANIA_STRICT=1 ../titania webservices.exe
run "fltlib (all 29 exports, volume enum, FilterGetDosName, filter/instance/comm-port, bad-pointer probes)" "FLTLIB OK" env TITANIA_STRICT=1 ../titania fltlib.exe
par_group clipboard
run "dialog (templates, modal/modeless dialogs, DefDlgProc, navigation, BUTTON/STATIC/EDIT, caret, z-order)" "DIALOG OK" env TITANIA_STRICT=1 ../titania dialog.exe
run "MessageBox (a modal dialog: buttons, icons, default button, modality, topmost, Ctrl+C, Help, timeout, errors)" "MSGBOX OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_MSGBOX=dialog ../titania dialog.exe msgbox
run "MessageBox answered at once without a compositor or with TITANIA_MSGBOX=auto" "MSGBOX AUTO OK" env -u TITANIA_MSGBOX WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania dialog.exe msgbox-auto
par_group ""
run "msacm (ACM: G.711, IMA/Microsoft ADPCM, PCM converter, stream API, format suggest/details, drivers, format/tag/filter enumeration, format/filter choosers)" "MSACM OK" env TITANIA_STRICT=1 ../titania msacm.exe
run "winmm (waveOut on WASAPI: headers, loops, pause/reset, position, volume; PlaySound; mixer; multimedia timers; waveIn/MIDI input/aux without devices)" "WINMM OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania winmm.exe
run "midi (GS Wavetable Synth + MIDI mapper on the builtin synthesiser: midiOut, SysEx, streams, rendered pitch/volume/resets)" "MIDI OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin TITANIA_MIDI_DUMP=midi_dump.wav ../titania midi.exe
run "mci (mciSendString/Command: waveaudio, sequencer, mpegvideo, cdaudio; parser errors, notifications, auto-open, sysinfo)" "MCI OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin ../titania mci.exe
run_serial "midi with a stalled server (due events leave the ring: senders never wait, close/reset at once)" "MIDI OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin TITANIA_TEST_AUDIO_STALL=500:4000 ../titania midi.exe stall
run_serial "midi dump across a stalled server (lost time is silence in it: hits keep their distance)" "MIDI OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin TITANIA_TEST_AUDIO_STALL=600:500 TITANIA_MIDI_DUMP=midi_dump_stall.wav ../titania midi.exe stalldump
run_serial "midi across a short server stall (the lost 150 ms do not stay as latency)" "MIDI OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin TITANIA_TEST_AUDIO_STALL=600:150 TITANIA_MIDI_DUMP=midi_dump_stall.wav ../titania midi.exe stalldump
if [ "$B" = build32 ]; then FSL="/usr/lib32/libfluidsynth.so.3 /usr/lib/i386-linux-gnu/libfluidsynth.so.3"; else FSL="/usr/lib/libfluidsynth.so.3 /usr/lib/x86_64-linux-gnu/libfluidsynth.so.3"; fi
fsl=; for f in $FSL; do [ -e "$f" ] && fsl=$f; done
if [ -n "$fsl" ]; then
    run "midi on FluidSynth (a generated SoundFont: pitch, bend, volume, SysEx, resets, streams)" "MIDI OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=fluidsynth TITANIA_SOUNDFONT=midi_test.sf2 TITANIA_MIDI_DUMP=midi_dump_fs.wav ../titania midi.exe sound
else skip "midi on FluidSynth" "install fluidsynth (libfluidsynth.so.3) for this architecture"; fi
run_serial "winmm timers raise the KUSER_SHARED_DATA tick for their lifetime (TITANIA_TICK_MS=15.625, a 1 ms timeSetEvent)" "WINMM KUSER OK" env TITANIA_STRICT=1 TITANIA_TICK_MS=15.625 ../titania winmm.exe kuser
run "d3d10 (state-block mask helpers, shader compile/preprocess/disassemble/signature blobs/reflection in d3d10 and d3d10_1)" "D3D10 OK" env TITANIA_STRICT=1 ../titania d3d10.exe
# d3dcompiler needs vkd3d's libvkd3d-utils.so.1 for this runtime's architecture: Titania's own (deps/vkd3d, make deps),
# the distribution's (32-bit: lib32-vkd3d), or TITANIA_VKD3D_PATH=<directory> with one in it
vku=
if [ -n "$TITANIA_VKD3D_PATH" ] && [ "$TITANIA_VKD3D_PATH" != 0 ]; then
    [ -e "$TITANIA_VKD3D_PATH/libvkd3d-utils.so.1" ] && vku="$TITANIA_VKD3D_PATH/libvkd3d-utils.so.1"   # (may hold spaces)
else
    if [ "$B" = build32 ]; then VKU="/usr/lib32/libvkd3d-utils.so.1 /usr/lib/i386-linux-gnu/libvkd3d-utils.so.1"; VKA=x86
    else VKU="/usr/lib/libvkd3d-utils.so.1 /usr/lib/x86_64-linux-gnu/libvkd3d-utils.so.1"; VKA=x64; fi
    for f in $VKU; do [ -e "$f" ] && vku=$f; done
    if [ -e "deps/vkd3d/$VKA/libvkd3d-utils.so.1" ]; then vku="deps/vkd3d/$VKA/libvkd3d-utils.so.1"; fi
fi
par_group d3dcompiler
if [ -n "$vku" ] && [ "$TITANIA_VKD3D_PATH" != 0 ]; then
    run "d3dcompiler (HLSL on vkd3d-shader: compile SM4/5, ImGui's shaders, preprocess, includes, reflection, blobs, files)" "D3DCOMPILER OK" env TITANIA_STRICT=1 ../titania d3dcompiler.exe
else skip "d3dcompiler" "no libvkd3d-utils.so.1 for this architecture: install vkd3d (32-bit: lib32-vkd3d) or set TITANIA_VKD3D_PATH"; fi
run "d3dcompiler without vkd3d (TITANIA_VKD3D_PATH=0: ERROR_MOD_NOT_FOUND, cleared outputs, blobs still work)" "D3DCOMPILER NOLIB OK" env TITANIA_STRICT=1 TITANIA_VKD3D_PATH=0 ../titania d3dcompiler.exe nolib
run "d3dcompiler with TITANIA_VKD3D_PATH not absolute (ignored like a missing library)" "D3DCOMPILER NOLIB OK" env TITANIA_STRICT=1 TITANIA_VKD3D_PATH=lib32 ../titania d3dcompiler.exe nolib
run "d3dcompiler with TITANIA_VKD3D_PATH without vkd3d in it" "D3DCOMPILER NOLIB OK" env TITANIA_STRICT=1 "TITANIA_VKD3D_PATH=/no such dir/" ../titania d3dcompiler.exe nolib
par_group ""
run "d3dcompiler DXBC (blobs, private data, container checksum; no compiler needed)" "D3DCOMPILER DXBC OK" env TITANIA_STRICT=1 ../titania d3dcompiler_dxbc.exe
# (TITANIA_WINE_DLLS: proton.exe stands for one of Proton's modules, which alone resolve the wine_* names, DECISIONS 46)
run "proton (Proton-only ntdll/kernel32/opengl32 exports: unix env, paths, ftrace, UTF-8, tokens, dmabuf)" "PROTON OK" env TITANIA_STRICT=1 TITANIA_WINE_DLLS="$PWD/$T" ../titania proton.exe
# Wine names for Steam's own helpers (iscriptevaluator.exe runs games' install scripts and looks up wine_get_dos_file_name,
# DECISIONS 46): allowed inside STEAM_COMPAT_CLIENT_INSTALL_PATH, hidden for other programs and for a game under its steamapps/
run "wine names: a Steam client helper gets them, and ntdll's __wine_dbg_* (stderr, headers, channels)" "trace:wnames:main WINE NAMES OK" env TITANIA_STRICT=1 WINEDEBUG=trace+wnames STEAM_COMPAT_CLIENT_INSTALL_PATH="$PWD/$T/" ../titania wine_names.exe allowed
run "wine names: hidden from a program outside the Steam client dir" "WINE NAMES HIDDEN OK" env TITANIA_STRICT=1 STEAM_COMPAT_CLIENT_INSTALL_PATH="$PWD/$T/steamapps/common/game/x" ../titania wine_names.exe hidden
run "wine names: hidden from a game under the Steam dir's steamapps/" "WINE NAMES HIDDEN OK" env TITANIA_STRICT=1 STEAM_COMPAT_CLIENT_INSTALL_PATH="$PWD/$T" ../titania steamapps/common/game/wine_names.exe hidden
run "wine names: hidden from a game under an old library's SteamApps/" "WINE NAMES HIDDEN OK" env TITANIA_STRICT=1 STEAM_COMPAT_CLIENT_INSTALL_PATH="$PWD/$T" ../titania SteamApps/common/game/wine_names.exe hidden
run "unixcall (Wine/Proton unix libraries: winecrt0 handshake, host functions, foreign threads, callbacks)" "UNIXCALL OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 LD_PRELOAD="$PWD/$T/forkprobe.so" ../titania unixcall.exe
# topic 268: TITANIA_RELAY=1 wraps code exports only; the dispatcher variable stays itself (bug: a trampoline, winecrt0 faulted)
run "unixcall under TITANIA_RELAY=1: data export __wine_unix_call_dispatcher not wrapped, code export __wine_unix_call relayed (topic 268)" "UNIXCALL RELAY OK" sh -c "env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_DEBUG=1 TITANIA_RELAY=1 ../titania unixcall.exe 2>&1 | tr -d '\r' > unixrelay.out; ok=1
  grep -q '^UNIXCALL OK' unixrelay.out || ok=0
  grep -q 'relay, this thread (oldest first):' unixrelay.out || ok=0
  grep -q ' ntdll.dll!__wine_unix_call\\( \\|\$\\)' unixrelay.out || ok=0
  [ \$ok = 1 ] && echo 'UNIXCALL RELAY OK' || cat unixrelay.out; rm -f unixrelay.out"
run "dbghelp (export symbols, StackWalk64, image helpers, minidumps)" "DBGHELP OK" env TITANIA_STRICT=1 ../titania dbghelp.exe
run "winhier (window enumeration and z-order, FindWindowEx, hit-testing, TrackMouseEvent)" "WINHIER OK" env TITANIA_STRICT=1 ../titania winhier.exe
run "cursoricon (icons and cursors: resources, files, DIB/PNG images, masks, DrawIconEx)" "CURSORICON OK" env TITANIA_STRICT=1 ../titania cursoricon.exe
run "comrt (COM activation: registry servers, CoRegisterClassObject, bind contexts, ROT; OLE registry, storage, advise, in-place menu helpers)" "COMRT OK" env TITANIA_STRICT=1 ../titania comrt.exe
run "gameinput_os (GameInput redistributable's OS side: gameinput.dll forwarder, WNF foreground process, NtQueryLicenseValue, WTS sessions, HSTRING_HEADER)" "GAMEINPUT OS OK" env TITANIA_STRICT=1 TITANIA_VCREDIST=0 ../titania gameinput_os.exe
run "gameinput_os: WTSQueryUserToken in an elevated service under TITANIA_UAC=1 (the filtered token)" "GAMEINPUT OS UAC OK" env TITANIA_STRICT=1 TITANIA_VCREDIST=0 TITANIA_UAC=1 ../titania gameinput_os.exe uac
par_group comlocal
run "comlocal (out-of-process COM: LocalServer32, type library and proxy DLL marshalling, STA/MTA, ROT, server lifetime, Explorer's ShellWindows)" "COMLOCAL OK" env TITANIA_STRICT=1 ../titania comlocal.exe
_other=$([ "$B" = build32 ] && echo build || echo build32)
if [ -e "$_other/tests/comlocal_server.exe" ] && [ -e "$_other/tests/comlocal_ps.dll" ]; then
    run "comlocal across architectures (32 <-> 64-bit client and server)" "COMLOCAL OK" env TITANIA_STRICT=1 ../titania comlocal.exe cross
else skip "comlocal across architectures" "build the other architecture's test-bins"; fi
par_group typelib
run "typelib (LoadTypeLib(Ex), ITypeLib/ITypeInfo/ITypeComp, RegisterTypeLib keys, Invoke/CreateStdDispatch, hostile files)" "TYPELIB OK" env TITANIA_STRICT=1 ../titania typelib.exe
run "typelib: an LCID 0 library under a Russian user (names with W/Y found by name, review 164 F2)" "TYPELIB LCID0 OK" env TITANIA_STRICT=1 TITANIA_LOCALE=ru-RU ../titania typelib.exe lcid0
run "typelib: an LCID 0 library under a Spanish user" "TYPELIB LCID0 OK" env TITANIA_STRICT=1 TITANIA_LOCALE=es-ES ../titania typelib.exe lcid0
par_group ""
run "comlocal: malformed messages from a peer (bounded fuzz) and the private runtime directory checks" "COMLOCAL FUZZ OK" env TITANIA_STRICT=1 taskset -c 0-3 python3 -I ../../tests/comlocal_fuzz.py ../titania
# the parser harnesses (make fuzz, tests/fuzz/): every committed input once, when they are built and up to date
# (stale harnesses would test old code, a build-fuzz/ from before a harness was added lacks it: make -q says so)
if [ ! -d build-fuzz ]; then skip "fuzz-regress" "no build-fuzz (make fuzz)"
elif ! env -u MAKEFLAGS -u MAKELEVEL make -q fuzz >/dev/null 2>&1; then skip "fuzz-regress" "build-fuzz is out of date or incomplete (make fuzz-regress rebuilds it)"
else
    run "fuzz-regress (libFuzzer harnesses of the file parsers: seeds and the inputs of fixed crashes)" "fuzz-regress: .* inputs OK" sh ../../tests/fuzz/run_fuzz.sh regress
fi
run "steamclient (Proton's Steam bridge: steamclient exports jump into lsteamclient, DllMain skipped, tier0 via ntdll)" "STEAMCLIENT OK" env TITANIA_STRICT=1 ../titania steamclient.exe
run "steamclient with PROTON_DISABLE_LSTEAMCLIENT=1" "STEAMCLIENT OK" env PROTON_DISABLE_LSTEAMCLIENT=1 ../titania steamclient.exe disabled
run "steambridge game (a game Steam started: ActiveProcess pid of the running Steam, SteamClientDll(64), client DLLs in the prefix; scratch Steam)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" game
run "steambridge host (the game sees Steam as a process and cannot change it; no call waits for it)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" host
run "steambridge marks (SteamGameId, SteamOverlayGameId, STEAM_COMPAT_APP_ID, steam_appid.txt beside the program)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" marks
run "steambridge restart (a restarted Steam's new pid, dangling links are renewed, pid 0 when it ended)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" restart
run "steambridge badpid (steam.pid names another process, garbage, a FIFO: pid 0)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" badpid
run "steambridge nothing (no Steam game, no Steam, PROTON_DISABLE_LSTEAMCLIENT=1: nothing is written)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" nothing
run "steambridge compat (STEAM_COMPAT_CLIENT_INSTALL_PATH with and without SteamAppId)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" compat
run "steambridge links (links out of the prefix are not followed)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" links
run "steambridge kept (a Windows Steam in the prefix keeps its keys and its steam.exe)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" kept
run "steambridge nols (a Windows Steam client without lsteamclient: tier0_s64.dll is no ntdll stub)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" nols
run "steambridge proton (lsteamclient.dll of a Proton in another Steam library)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" proton
run "steambridge parent (--builtin steam is the game's parent, exit code, pid 0 afterwards)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" parent
run "steambridge stages (--builtin steam waits for a detached grandchild)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" stages
run "steambridge xproc (ActiveProcess pid opened by a program without Steam's variables)" "STEAMBRIDGE SH OK" sh ../../tests/steambridge.sh "$PWD/$B" xproc
par_group crtext
run "crtext (scanf with MSVC rules; _sopen/_stat/_locking/_utime; paths, temp names, time, wide numbers, UTF-8 conversions, _XcptFilter)" "CRTEXT OK" env TITANIA_STRICT=1 ../titania crtext.exe
run "test_crt_numbers_1440 (printf of floats against a plain calculation, in as many digits as the format needs; string compares and searches up to an unreadable page; rounding, square roots, fmin by their bits, errno, _matherr, status flags)" "TEST_CRT_NUMBERS_1440 OK" env TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania test_crt_numbers_1440.exe
run "test_copy_speed_1440 (memcpy, memmove, memset, memcmp, memchr of every size to 300 and the string copies against a plain loop: alignments, unreadable pages, overlaps; what a bad pointer changes, the stack and the registers of one call)" "TEST_COPY_SPEED_1440 OK" env TITANIA_STRICT=1 ../titania test_copy_speed_1440.exe
run "crtext argvhost (arguments from Linux: the command line gives them back)" "CRTEXT ARGVHOST OK" env TITANIA_STRICT=1 ../titania crtext.exe argvhost 'C:\my dir\' 'a\"b' '' 'x\\' '\\"' tail
run "crtext tz (_tzset: Windows defaults, GetTimeZoneInformation names, TZ syntax and US rules, the 32-bit globals)" "CRTEXT TZ OK" env TZ=Europe/Berlin TITANIA_STRICT=1 ../titania crtext.exe tz
run "crtext ftime dstflag (system zone, Sydney)" "CRTEXT FTIME OK" env TZ=Australia/Sydney TITANIA_STRICT=1 ../titania crtext.exe ftimedst
run "crtext ftime dstflag (system zone, New York)" "CRTEXT FTIME OK" env TZ=America/New_York TITANIA_STRICT=1 ../titania crtext.exe ftimedst
[ "$B" = build32 ] && run "crtext on the x87 _ftol path (no fisttp)" "CRTEXT OK" env TITANIA_TEST_FPCONV_X87=1 TITANIA_STRICT=1 ../titania crtext.exe
par_group ""
run "console (no terminal: console input calls fail)" "CONSOLE OK" env TITANIA_STRICT=1 ../titania console.exe </dev/null
if command -v script >/dev/null 2>&1; then
    run "console on a pseudo-terminal (key events from terminal bytes, WriteConsoleInput, ReadConsoleW)" "CONSOLE OK" \
        sh ../../tests/console_type.sh "env TITANIA_STRICT=1 ../titania console.exe tty" reading 'aB\033[A\033[15~\r'
    run "console split UTF-8 (a cancelled line read on a non-canonical terminal keeps a cut-off character's bytes)" "CONSOLE SPLIT OK" \
        sh ../../tests/console_type.sh "stty -icanon; env TITANIA_STRICT=1 ../titania console.exe ttysplit" reading 'x\303' cancelled '\251y\r'
else skip "console on a pseudo-terminal" "script(1) not installed"; fi
run "test_console_input_1440 calls (ReadFile/ReadConsole with small buffers, Ctrl+Z, the rest of a line, waits ended by WriteConsoleInput, bad pointers: as recorded)" "TEST_CONSOLE_INPUT_1440 OK" env TITANIA_STRICT=1 ../titania test_console_input_1440.exe calls </dev/null
run "test_console_input_1440 reads (ReadFile/ReadConsole with small buffers, Ctrl+Z, the rest of a line, waits ended by WriteConsoleInput, bad pointers: as recorded)" "TEST_CONSOLE_INPUT_1440 OK" env TITANIA_STRICT=1 ../titania test_console_input_1440.exe reads </dev/null
run "test_console_input_1440 tty (the same on a pseudo terminal, typed keys: none lost, none twice)" "TEST_CONSOLE_INPUT_1440 TTY OK" env TITANIA_STRICT=1 python3 -I ../../tests/console_pty_1440.py ../titania test_console_input_1440.exe tty
for part in 1/4 2/4 3/4 4/4; do
    run "test_console_input_1440 jobs $part (the terminal's mode after signals, stopped jobs, a parent and its child on one terminal, CancelIoEx, typed ahead without echo)" "CONSOLE JOBS OK" env TITANIA_STRICT=1 python3 -I ../../tests/console_pty_1440.py --jobs $part ../titania test_console_input_1440.exe
done
run "test_console_input_1440 events (closing the terminal and SIGTERM are CTRL_CLOSE_EVENT with its time limit; AttachConsole keeps the terminal, children do not ask it for the cursor)" "CONSOLE JOBS OK" env TITANIA_STRICT=1 python3 -I ../../tests/console_pty_1440.py --jobs events ../titania test_console_input_1440.exe
if have_dbus; then
    run "filedlg (portal file dialogs: GetOpenFileName/GetSaveFileName, SHBrowseForFolder, IFileOpenDialog/IFileSaveDialog, PIDLs, shell items)" "FILEDLG OK" dbus-run-session -- sh -c ": >../fake-portal.log; python3 -I ../../tests/fake_portal.py 60 >../fake-portal.log 2>&1 & P=\$!; i=0; until grep -q 'FAKE PORTAL READY' ../fake-portal.log || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; TITANIA_STRICT=1 ../titania filedlg.exe; R=\$?; kill \$P; exit \$R"
else skip "filedlg" "dbus-run-session or python3-dbus/gi missing"; fi
CREDP=$PWD/$B/cred-prefix; rm -rf "$CREDP"; mkdir -p "$CREDP"
run "httpapi (HttpInitialize/HttpTerminate; URL reservations in the service configuration store: set, query, enumerate, delete)" "HTTPAPI OK" env TITANIA_STRICT=1 ../titania httpapi.exe
par_group credman
run "credman without a Secret Service (encrypted 0600 file store in the prefix, cross-process)" "CREDFILE OK" sh -c "DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent TITANIA_PREFIX='$CREDP' TITANIA_STRICT=1 ../titania credman.exe && [ \"\$(stat -c %a '$CREDP/credentials.dat')\" = 600 ] && ! grep -qaP 'k\\x00e\\x00p\\x00t' '$CREDP/credentials.dat' && echo CREDFILE OK"
run "credman: a credentials.dat that does not decrypt is kept as .bad-<time>, the store starts empty (review S3)" "CREDBAD OK" sh -c "printf XXXXXXXX | dd of='$CREDP/credentials.dat' bs=1 seek=40 conv=notrunc 2>/dev/null && command cp -f '$CREDP/credentials.dat' '$CREDP.damaged' && DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent TITANIA_PREFIX='$CREDP' TITANIA_STRICT=1 ../titania credman.exe badstore && [ \"\$(ls '$CREDP' | grep -c '^credentials.dat.bad-')\" = 1 ] && cmp '$CREDP'/credentials.dat.bad-* '$CREDP.damaged' && echo CREDBAD OK"
par_group ""
if have_dbus && { if [ "$B" = build32 ]; then ls /usr/lib32/libsecret-1.so.0 /usr/lib/i386-linux-gnu/libsecret-1.so.0; else ls /usr/lib/libsecret-1.so.0 /usr/lib64/libsecret-1.so.0 /usr/lib/x86_64-linux-gnu/libsecret-1.so.0; fi; } 2>/dev/null | grep -q .; then
    CREDP_SS=$PWD/$B/cred-ss-prefix; rm -rf "$CREDP_SS"; mkdir -p "$CREDP_SS"
    run "credman on a Secret Service (libsecret, private fake service, nothing in the prefix)" "CREDSS OK" dbus-run-session -- sh -c "L=\${TMPDIR:-/tmp}/fake-secrets-\$\$.log; : >\"\$L\"; python3 -I ../../tests/fake_secrets.py 60 >\"\$L\" 2>&1 & P=\$!; i=0; until grep -q '^READY' \"\$L\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; TITANIA_PREFIX='$CREDP_SS' TITANIA_STRICT=1 ../titania credman.exe; R=\$?; kill \$P; [ \$R = 0 ] && grep -q 'CreateItem Titania: titania/kept' \"\$L\" && [ ! -e '$CREDP_SS/credentials.dat' ] && echo CREDSS OK; rm -f \"\$L\""
    par_defer "rm -rf '$CREDP_SS'"
else skip "credman on a Secret Service" "dbus-run-session, python3-dbus/gi or libsecret missing"; fi
par_defer "rm -rf '$CREDP' '$CREDP.damaged'"
run "trayicon without a session bus (Shell_NotifyIcon: no notification area, NIM_ADD fails as without Explorer)" "TRAYICON NOBUS OK" env DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent TITANIA_STRICT=1 ../titania trayicon.exe nobus
par_group trayicon
if have_dbus; then
    run "trayicon (Shell_NotifyIconW/A as StatusNotifierItems on a fake watcher: properties, icon pixels, clicks back as callback messages in version 0 and 4 form, balloons as notifications, GUID icons, icons of gone windows)" "TRAYICON OK" dbus-run-session -- sh -c ": >../fake-sni.log; python3 -I ../../tests/fake_sni.py 60 >../fake-sni.log 2>&1 & P=\$!; i=0; until grep -q 'FAKE SNI READY' ../fake-sni.log || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; TITANIA_STRICT=1 ../titania trayicon.exe; R=\$?; sleep 0.3; kill \$P; [ \$R = 0 ] || exit \$R; for w in 'PROPS id=trayicon title=go status=Active tip=go icon=16x16 px=ffff0000' 'NOTIFY icon=dialog-warning summary=Hello body=click image=none' 'body=timeout image=16x16' 'CLOSE' 'STATUS Passive' 'STATUS Active' 'GONE org.kde.StatusNotifierItem-' 'PROPS id=trayicon title=cut� status=Active tip=cut�' 'summary=T� body=half�!'; do grep -qF \"\$w\" ../fake-sni.log || { echo \"fake-sni.log lacks: \$w\"; cat ../fake-sni.log; exit 1; }; done; echo TRAYICON OK"
    run "trayicon late (the watcher appears after the program: TaskbarCreated, then NIM_ADD works)" "TRAYICON LATE OK" dbus-run-session -- sh -c ": >../fake-sni.log; rm -f sni-go; python3 -I ../../tests/fake_sni.py late sni-go 60 >../fake-sni.log 2>&1 & P=\$!; i=0; until grep -q 'FAKE SNI READY' ../fake-sni.log || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; TITANIA_STRICT=1 ../titania trayicon.exe late sni-go; R=\$?; kill \$P; rm -f sni-go; exit \$R"
    run "tray_activation_517 (ProvideXdgActivationToken, cursor hints on tray clicks, token TTL, notification ActivationToken)" "TRAY_ACTIVATION_517 OK" dbus-run-session -- sh -c "L=\${TMPDIR:-/tmp}/fake-sni-517-\$\$.log; : >\"\$L\"; python3 -I ../../tests/fake_sni.py 60 >\"\$L\" 2>&1 & P=\$!; i=0; until grep -q 'FAKE SNI READY' \"\$L\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; WAYLAND_DISPLAY=titania-none-\$\$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania tray_activation_517.exe; R=\$?; kill \$P 2>/dev/null; rm -f \"\$L\"; exit \$R"
    run_serial "trayicon slow bus (the first call stops waiting after 3 s; the watcher already there then still brings TaskbarCreated)" "TRAYICON LATE OK" dbus-run-session -- sh -c "S=\${TMPDIR:-/tmp}/titania-slow-bus-\$\$.sock; : >../fake-sni.log; : >../slow-bus.log; python3 -I ../../tests/fake_sni.py 60 >../fake-sni.log 2>&1 & P=\$!; python3 -I ../../tests/slow_bus.py \"\$S\" 4 60 >../slow-bus.log 2>&1 & Q=\$!; i=0; until { grep -q 'FAKE SNI READY' ../fake-sni.log && grep -q 'SLOW BUS READY' ../slow-bus.log; } || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; DBUS_SESSION_BUS_ADDRESS=unix:path=\"\$S\" TITANIA_STRICT=1 ../titania trayicon.exe late; R=\$?; kill \$P \$Q; rm -f \"\$S\"; exit \$R"
else skip "trayicon" "dbus-run-session or python3-dbus/gi missing"; fi
par_group ""
run "eventlog (RegisterEventSource/ReportEvent/OpenEventLog/ReadEventLog/ClearEventLog: the prefix store, A/W, another process, threads)" "EVENTLOG OK" env TITANIA_STRICT=1 ../titania eventlog.exe
run "etw (ETW providers, real sessions/controllers/consumers via advapi32+sechost, EventAccess, tdh.dll, ntdll Etw*)" "ETW OK" env TITANIA_STRICT=1 ../titania etw.exe
run "debugapi (the debugger API: DEBUG_PROCESS, attach/detach, events, first/second chance, initial breakpoint, thread contexts, single step, hardware breakpoints, kill-on-exit, debug port queries, MiniDumpWriteDump of another process)" "DEBUGAPI OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania debugapi.exe part=rest
run "debugapi attach (DebugActiveProcess, detach, attach again, kill-on-exit on and off, a reply later while suspended)" "DEBUGAPI OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania debugapi.exe part=test_attach,kill_on_exit,keep_on_exit,test_reply_later_suspended,test_reattach
run "debugapi loader lock (attach to a process that holds its loader lock, that denies rights, whose breakin fails)" "DEBUGAPI OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania debugapi.exe part=test_attach_loader_lock,test_low_attach,test_breakin_fails
run "debugapi hostile (a debuggee that works against its debugger; frozen threads; waits while single-stepping)" "DEBUGAPI OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania debugapi.exe part=test_hostile,test_freeze,test_wait_single_step
# printing: only "Microsoft Print to PDF" (never the host's CUPS queues) and no portal (its save dialog: cancelled)
run "printing (winspool printers/DEVMODE/forms/raw jobs, printer DCs to PDF, StartDoc/EndPage/AbortDoc/escapes, PrintDlg/PrintDlgEx/PageSetupDlg)" "PRINTING OK" env TITANIA_PRINT_CUPS=0 DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent TITANIA_STRICT=1 ../titania printing.exe
run "wtsapi send (WTSSendMessageW/A: answers, IDASYNC, session 0 IDTIMEOUT, bad server/session/style/arguments)" "WTSAPI SEND OK" env TITANIA_MSGBOX=auto TITANIA_STRICT=1 ../titania wtsapi.exe send
run "wtsapi without a system bus (WTSRegisterSessionNotification(Ex) succeeds, nothing arrives; bad windows, flags, servers)" "WTSAPI NOBUS OK" env DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent TITANIA_STRICT=1 ../titania wtsapi.exe nobus
if have_dbus; then
    run "wtsapi (WM_WTSSESSION_CHANGE from a fake logind: lock, unlock, console disconnect/connect, unregistration)" "WTSAPI OK" dbus-run-session -- sh -c "L=\${TMPDIR:-/tmp}/fake-logind-\$\$.log; : >\"\$L\"; python3 -I ../../tests/fake_logind.py 60 >\"\$L\" 2>&1 & P=\$!; i=0; until grep -q 'FAKE LOGIND READY' \"\$L\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; DBUS_SYSTEM_BUS_ADDRESS=\$DBUS_SESSION_BUS_ADDRESS TITANIA_STRICT=1 ../titania wtsapi.exe; R=\$?; kill \$P; rm -f \"\$L\"; exit \$R"
    run "wtsapi locked (the session is locked at registration: the first change, the unlock, arrives)" "WTSAPI LOCKED OK" dbus-run-session -- sh -c "L=\${TMPDIR:-/tmp}/fake-logind-\$\$.log; : >\"\$L\"; python3 -I ../../tests/fake_logind.py locked 60 >\"\$L\" 2>&1 & P=\$!; i=0; until grep -q 'FAKE LOGIND READY' \"\$L\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; DBUS_SYSTEM_BUS_ADDRESS=\$DBUS_SESSION_BUS_ADDRESS TITANIA_STRICT=1 ../titania wtsapi.exe locked; R=\$?; kill \$P; rm -f \"\$L\"; exit \$R"
else skip "wtsapi" "dbus-run-session or python3-dbus/gi missing"; fi
run "filedlg without a portal (dialogs fail cleanly)" "FILEDLG NOPORTAL OK" env DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent TITANIA_STRICT=1 ../titania filedlg.exe noportal
run "marshal (CoMarshalInterface, free-threaded marshaller, BSTR/VARIANT/SAFEARRAY/handle wire formats, proxy/stub DLLs)" "MARSHAL OK" env TITANIA_STRICT=1 ../titania marshal.exe
run "mfplat (Media Foundation attributes, media types, buffers, samples, async results, events, MFTs, PropVariantTo*)" "MFPLAT OK" env TITANIA_STRICT=1 ../titania mfplat.exe
run "rtworkq (Real-Time Work Queue builtin: serial/shared queues, waits, timers, periodic callbacks, MMCSS, join, deadlines)" "RTWORKQ OK" env TITANIA_STRICT=1 ../titania rtworkq.exe
run "dxva2 (Direct3D 9 device manager, video services without decoders, physical monitors without DDC/CI)" "DXVA2 OK" env TITANIA_STRICT=1 ../titania dxva2.exe
run "mfwriter (2D buffers, MFCreateMediaBufferFromMediaType, tracked samples, video sample allocator, sink writer arguments)" "MFWRITER OK" env TITANIA_STRICT=1 ../titania mfwriter.exe
# where FFmpeg comes from: TITANIA_FFMPEG=0, TITANIA_FFMPEG_PATH (the 32-bit deps, this arch's deps/ffmpeg, or the 64-bit
# system's directory), no half sets
FFDIR=${TITANIA_FFMPEG_PATH:-}; case $B in build32*) FFA=i386 ;; *) FFA=x86_64 ;; esac
[ -z "$FFDIR" ] && [ -f "deps/ffmpeg/$FFA/VERSION" ] && FFDIR=$PWD/deps/ffmpeg/$FFA
[ -z "$FFDIR" ] && [ "$B" = build ] && have_av && [ -d /usr/lib ] && ls /usr/lib/libavcodec.so.* >/dev/null 2>&1 && FFDIR=/usr/lib
run "ffmpeg libraries (titania --ffmpeg: TITANIA_FFMPEG=0, TITANIA_FFMPEG_PATH first, fall-through, never a half set)" "FFMPEG LIBS OK" sh ../../tests/ffmpeg_libs.sh "$PWD/$RT" "$FFDIR"
# the source reader decodes with FFmpeg: test clips made by ffmpeg(1), in a runtime that has FFmpeg (HAVE_AV)
#@ mfmedia
if ! want mfmedia; then :
elif command -v ffmpeg >/dev/null && have_av; then
    (cd $T && ffmpeg -loglevel error -y -f lavfi -i color=c=red:s=64x48:r=10 -f lavfi -i sine=frequency=440:sample_rate=44100 -t 1 -ac 2 -c:v libx264 -pix_fmt yuv420p -c:a aac mftest.mp4 \
        && ffmpeg -loglevel error -y -f lavfi -i sine=frequency=1000:sample_rate=8000 -t 0.5 -ac 1 -c:a pcm_s16le mftest.wav)
    run "mfplat source reader (FFmpeg: native types, RGB32/NV12/PCM output, seeking, async, byte streams)" "MFPLAT MEDIA OK" env TITANIA_STRICT=1 ../titania mfplat.exe media
    MWN="mfwriter sink writer (FFmpeg: H.264/AAC MP4 from RGB32/NV12/PCM read back, async callback on a byte stream, sample grabber sink)"
    if picked "$MWN" && ! ci_skip "$MWN"; then MW=$(cd $T && timeout 120 env TITANIA_STRICT=1 ../titania mfwriter.exe media 2>&1)
    MWR=$?; _avf=$("$RT" --ffmpeg 2>/dev/null | sed -n 's/^FFmpeg .* from //p')/libavformat.so
    grep -qF 'MP4 (MPEG-4 Part 14)' "$_avf"* 2>/dev/null && grep -qF audio/x-wav "$_avf"* && MWR=has-muxers$MWR
    case "$MWR$MW" in   # a 32-bit FFmpeg without the mp4/wav muxers: SKIP with the reason
    0*"MFWRITER MEDIA SKIP: "*) skip "mfwriter sink writer" "$(printf '%s' "$MW" | sed -n 's/.*MFWRITER MEDIA SKIP: //p')" ;;
    *) run "$MWN" "MFWRITER MEDIA OK" sh -c 'printf "%s\n" "$1"; exit $2' - "$MW" ${MWR#has-muxers} ;;
    esac; fi
else skip "mfplat source reader" "no ffmpeg(1), or no FFmpeg for this runtime (titania --ffmpeg; 32-bit: lib32-ffmpeg or make deps)"; fi
#@ mfmedia
run "exelib (LoadLibrary of a program file: no entry point, imports or TLS; a DLL that wipes its header still gets thread/detach calls)" "EXELIB OK" env TITANIA_STRICT=1 ../titania exelib.exe
run "unload (FreeLibrary: DLL_PROCESS_DETACH, atexit, TLS callbacks, dependencies, unmapping, PIN, LdrUnloadDll, lookups racing FreeLibrary)" "UNLOAD OK" env TITANIA_STRICT=1 TITANIA_LOADER_POISON=1 ../titania unload.exe
run "loader_reentrant (re-entrant LoadLibraryExW inside DllMain does not prematurely attach pending static imports)" "LOADER_REENTRANT OK" env TITANIA_STRICT=1 ../titania loader_reentrant.exe
run "wldap32 (ordinals, BER round-trip, UTF-8/DN/filter helpers, controls, options, TCP LDAPv3 wire bind/search/unbind)" "WLDAP32 OK" env TITANIA_STRICT=1 ../titania wldap32.exe
run "combobox (simple/drop-down/drop-down list, CB_* and CBN_*, keyboard and mouse, edit, owner-draw, templates, ANSI)" "COMBOBOX OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania combobox.exe
run "compat (atoms, INI, actctx, mmio, normalization, topology, WMI, listbox, hooks)" "COMPAT OK" env TITANIA_STRICT=1 ../titania compat.exe
# bug: every process read the CPU topology's cores, caches, packages and nodes from sysfs (~3000 system calls) in main();
# now on the first GetLogicalProcessorInformation(Ex) only (hello.exe exits with 7). The watched directory is that of the first CPU the run may use.
run "compat: CPU topology detail from sysfs on first use, not at process start" "TOPO LAZY OK" sh -c 'D=/sys/devices/system/cpu/cpu$(python3 -I -c "import os; print(min(os.sched_getaffinity(0)))")/topology; a=$(python3 -I ../../tests/dir_opens.py --entries "$D" ../titania hello.exe | tr -d "\r"); b=$(python3 -I ../../tests/dir_opens.py --entries "$D" env TITANIA_STRICT=1 ../titania compat.exe topology | tr -d "\r"); printf "%s\n%s\n" "$a" "$b" | grep -E "^OPENS|OK|fail"; printf "%s" "$a" | grep -q "^OPENS 0$" && printf "%s" "$a" | grep -q "^RC 7$" && ! printf "%s" "$b" | grep -q "^OPENS 0$" && printf "%s" "$b" | grep -q "^COMPAT TOPOLOGY OK" && echo TOPO LAZY OK'
run "builtin stubs (no marker in the files; older stubs rewritten, a program's own file kept; the stub runs its builtin)" "BUILTIN STUBS OK" sh ../../tests/builtin_stubs.sh "$PWD/$B"
run "prefix case (a Wine/Proton/Lutris-made prefix's windows/syswow64: no SysWOW64 twin, native x86 DLLs load from it, Wine's builtin files are no native DLLs, an older twin merged; Windows' case; a Titania-made prefix unchanged)" "PREFIX CASE OK" sh ../../tests/prefix_case.sh "$PWD/$B"
run "fingerprint (identity values: the same in two starts and on a fake host as tests/fingerprint.golden; APIs agree; GetComputerName, GetVolumeInformation)" "FINGERPRINT SH OK" sh ../../tests/fingerprint.sh "$PWD/$B"
# its own fresh prefix: what the runtime presents, whatever the tests before it left in the shared one (bug: it failed
# on the keys of tests that name theirs "Titania...", e.g. msi's perf service, when they ran first: serial runs)
LEAKP=$PWD/$B/leak-prefix; rm -rf "$LEAKP"
run "presentation leak (no Wine/Proton/Titania export names, registry keys, host-only variables or Unix module paths; Windows version resources)" "PRESENTATION LEAK OK" env -u TITANIA_TEST_ENV TITANIA_STRICT=1 TITANIA_PREFIX="$LEAKP" HOME="${HOME:-/root}" XDG_DATA_HOME=/tmp/x WINEPREFIX=/tmp/pfx WINESERVER=/usr/bin/wineserver WINELOADER=/usr/bin/wine WINEDLLPATH=/usr/lib/wine WINEDEBUG=-all WINEESYNC=1 WINE_LARGE_ADDRESS_AWARE=1 WINEX=1 DXVK_TT_TEST=1 TITANIA_WINENV_WINE_TT_WANTED=2 ../titania presentation.exe leak
run "presentation version (GetVersionEx 6.2.9200 without a manifest; RtlGetVersion, KUSER_SHARED_DATA, PEB, registry CurrentVersion, WMI: one Windows 11 build)" "PRESENTATION VERSION OK" env TITANIA_STRICT=1 ../titania presentation.exe version
run "presentation memory (GlobalMemoryStatusEx, GetPerformanceInfo, NtQuerySystemInformation basic/performance, KUSER, WMI agree)" "PRESENTATION MEMORY OK" env TITANIA_STRICT=1 ../titania presentation.exe memory
run "presentation memfake (a fake /proc/meminfo: every memory API reports exactly its values)" "PRESENTATION MEMFAKE OK" sh -c 'printf "MemTotal: 8388608 kB\nMemFree: 1048576 kB\nMemAvailable: 4194304 kB\nBuffers: 0 kB\nCached: 2097152 kB\nSwapTotal: 2097152 kB\nSwapFree: 2097152 kB\nCommitted_AS: 3145728 kB\n" >../presentation-meminfo; TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_MEMINFO="$PWD/../presentation-meminfo" ../titania presentation.exe memfake'
run "presentation memover (a fake meminfo of a swapless overcommitted machine, longer than one read, its last line without a newline: what is left of the commit limit is what is free)" "PRESENTATION MEMOVER OK" sh -c '{ printf "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n"; i=0; while [ $i -lt 400 ]; do printf "Filler%03d: 0 kB\n" $i; i=$((i+1)); done; printf "Committed_AS: 12582912 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB"; } >../presentation-meminfo2; TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_MEMINFO="$PWD/../presentation-meminfo2" ../titania presentation.exe memover'
run "presentation cpu (CPUID, CentralProcessor keys, GetSystemInfo/GetNativeSystemInfo, GetLogicalProcessorInformation(Ex), KUSER, environment, WMI agree)" "PRESENTATION CPU OK" env TITANIA_STRICT=1 ../titania presentation.exe cpu
run "skeleton (a fresh prefix has a fresh Windows 10's folders, drivers\\etc files and registry entries; a second start writes nothing; an older prefix is brought up to date once, user data kept; titania --check-prefix)" "SKELETON SH OK" sh ../../tests/skeleton.sh "$PWD/$B"
run "atom (local/global atoms, Rtl atom tables, Nt*Atom, the session tables shared by processes, RegisterWindowMessage/RegisterClipboardFormat, dead lock owners)" "ATOM OK" env TITANIA_STRICT=1 ../titania atom.exe
run_serial "kernelext (heap interop, toolhelp, psapi, thread pool, formats, time zones)" "KERNELEXT OK" env TITANIA_STRICT=1 ../titania kernelext.exe
# Ctrl+C: after a declining handler the default handler ends the process by SIGINT for a host parent (bug: exit
# status 0x3A, so shell loops ran on); a second SIGINT while a handler hangs ends it at once (bug: queued forever).
# set -m: a background job of a non-interactive shell would start with SIGINT ignored.
run_serial "kernelext ctrl (Ctrl+C default handler ends by SIGINT, a second SIGINT while a handler hangs escalates)" "CTRL SIGINT OK" bash -c '
    env TITANIA_STRICT=1 ../titania kernelext.exe ctrl handler-false; r=$?; [ $r = 130 ] || { echo "default handler: status $r, want 130 (SIGINT)"; exit 1; }
    set -m; rm -f ctrl-slow-ready ctrl-slow-busy
    env TITANIA_STRICT=1 ../titania kernelext.exe ctrl slow & p=$!
    i=0; while [ ! -e ctrl-slow-ready ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
    kill -INT $p; i=0; while [ ! -e ctrl-slow-busy ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done
    s=$(date +%s); kill -INT $p; wait $p; r=$?; e=$(( $(date +%s) - s ))
    rm -f ctrl-slow-ready ctrl-slow-busy
    if [ $r = 130 ] && [ $e -lt 5 ]; then echo CTRL SIGINT OK; else echo "second SIGINT: status $r after ${e}s"; fi'
# a host SIGINT reaches the handlers only of a process with a console; without one it is the default end (SIGINT:
# STATUS_CONTROL_C_EXIT), no handler runs (bug: a GUI game's crash reporter took Steam's stop for a crash). A console
# program has its console with stdio redirected too (rev-829: it lost its Ctrl+C when not on a terminal).
run_serial "kernelext ctrl (a host SIGINT: the handlers with a console, the default end without one)" "CTRL CONSOLE OK" bash -c '
    set -m
    for m in nocon con; do
        rm -f ctrl-sig-ready
        env TITANIA_STRICT=1 ../titania kernelext.exe ctrl sig-$m </dev/null >ctrl-sig-$m.log 2>&1 & p=$!
        i=0; while [ ! -e ctrl-sig-ready ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
        kill -INT $p; wait $p; eval "r_$m=\$?"
    done
    rm -f ctrl-sig-ready; cat ctrl-sig-nocon.log ctrl-sig-con.log; rm -f ctrl-sig-nocon.log ctrl-sig-con.log
    if [ $r_nocon = 130 ] && [ $r_con = 42 ]; then echo CTRL CONSOLE OK; else echo "no console: status $r_nocon (want 130), console: $r_con (want 42)"; fi'
par_group kernelext
run "kernelext geo (GeoIDs: GetGeoInfo/Ex, EnumSystemGeoID, the user's nation from the host locale in HKCU Geo, Set/GetUserGeoID/Name)" "KERNELEXT GEO OK" env TITANIA_LOCALE=de-DE TITANIA_UI_LANGUAGE=en-US TITANIA_STRICT=1 ../titania kernelext.exe geo
run "kernelext tz (GetTimeZoneInformation rules and names for Europe/Berlin)" "KERNELEXT TZ OK" env TZ=Europe/Berlin TITANIA_STRICT=1 ../titania kernelext.exe tz
run "kernelext tz-key (Asia/Tomsk: the host zone's Time Zones key from the tzdata of now equals kernel32's rules every year)" "KERNELEXT TZ KEY OK" env TZ=Asia/Tomsk TITANIA_STRICT=1 ../titania kernelext.exe tz-key
run_serial "kernelext tick-coarse (TITANIA_TICK_MS=15.625: KUSER_SHARED_DATA at Windows' 15.6 ms tick, timeBeginPeriod; GetTickCount stays 1 ms)" "KERNELEXT TICK COARSE OK" env TITANIA_TICK_MS=15.625 TITANIA_STRICT=1 ../titania kernelext.exe tick-coarse
printf 'MemTotal:        1000000 kB\nMemAvailable:     400000 kB\nBuffers:           20000 kB\nCached:           100000 kB\nSwapTotal:        500000 kB\nSReclaimable:       8000 kB\nSUnreclaim:         4000 kB\nCommitted_AS:    2000000 kB\n' >"$B/fake-meminfo"
# in a prefix of its own: other tests' processes that end meanwhile are in the thread count it compares
run "kernelext commit (an overcommitted machine: one commit charge and limit in NtQuerySystemInformation, GetPerformanceInfo and PDH, the limit never below the charge)" "KERNELEXT COMMIT OK" sh -c 'P=$(mktemp -d) || exit 1; TITANIA_PREFIX="$P" TITANIA_TEST_HOOKS=1 TITANIA_TEST_MEMINFO="$1" TITANIA_STRICT=1 ../titania kernelext.exe commit; r=$?; rm -rf "$P"; exit $r' sh "$PWD/$B/fake-meminfo"
run "kernelext gaps (topic 251: A forms, app model policies, disk space, scatter/gather, NUMA, cycle times, PSS walk markers)" "KERNELEXT GAPS OK" env TITANIA_STRICT=1 ../titania kernelext.exe gaps
run_serial "kernelext tp-race (a submit always gets a worker: two back-to-back submits with one idle worker that wakes slowly, a raised maximum)" "KERNELEXT TP RACE OK" env TITANIA_TEST_HOOKS=1 TITANIA_TEST_TP_WAKE_MS=200 TITANIA_STRICT=1 ../titania kernelext.exe tp-race
run "kernelext tp-waits (threadpool waits: no callback after UnregisterWait(Ex), shared waiter threads, mutexes refused and abandoned, cancel and re-arm, timeouts)" "KERNELEXT TP WAITS OK" env TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania kernelext.exe tp-waits
run_serial "kernelext tick-wrap (TITANIA_TICK_START_MS: GetTickCount/timeGetTime wrap at 2^32 ms, the page's carries)" "KERNELEXT TICK WRAP OK" env TITANIA_TICK_START_MS=4294962296 TITANIA_STRICT=1 ../titania kernelext.exe tick-wrap
# the test knob itself: a plain decimal number of ms is where the tick count starts, anything else is ignored (tick-child 0 0: the tick count is QPC's)
run "kernelext TITANIA_TICK_START_MS (valid values shift the tick count, invalid ones are ignored)" "TICK START OK" sh -c 'for v in "" abc -5 +5 " 5" 12x 1e3 0x10 99999999999999999999999 922337203685478; do TITANIA_TICK_START_MS="$v" ../titania kernelext.exe tick-child 0 0 || { echo "not ignored: $v"; exit 1; }; done
    TITANIA_TICK_START_MS=1000000 ../titania kernelext.exe tick-child 1000000 1060000 && TITANIA_TICK_START_MS=0 ../titania kernelext.exe tick-child 0 60000 &&
    TITANIA_TICK_START_MS=922337203685477 ../titania kernelext.exe tick-child 922337203685477 922337203745477 &&
    { TITANIA_TICK_START_MS=1000000 ../titania kernelext.exe tick-child 0 0; [ $? = 3 ]; } && echo TICK START OK'   # 3: refused, not a crash
run_serial "kernelext tick-suspend (TITANIA_TEST_SUSPEND_OFFSET_MS: GetTickCount, timeGetTime, QPC, interrupt time and message times count host suspend; unbiased interrupt time and waits do not; Nt/RtlQueryPerformanceCounter)" "KERNELEXT TICK SUSPEND OK" env TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 TITANIA_STRICT=1 ../titania kernelext.exe tick-suspend
run_serial "kernelext tick-resume (a simulated resume while the clocks are read: one jump, QPC and GetTickCount together, never backwards, InterruptTimeBias follows)" "KERNELEXT TICK RESUME OK" env TITANIA_TEST_SUSPEND_OFFSET_MS=600000@3000 TITANIA_STRICT=1 ../titania kernelext.exe tick-resume
# clock reads as slow as a clocksource that is a system call (hpet, acpi_pm): the resume must still be noticed
run_serial "kernelext tick-resume with slow clock reads (TITANIA_TEST_SLOW_CLOCK_US: the bias follows a resume whatever a clock read costs)" "KERNELEXT TICK RESUME OK" env TITANIA_TEST_SLOW_CLOCK_US=3 TITANIA_TEST_SUSPEND_OFFSET_MS=600000@3000 TITANIA_STRICT=1 ../titania kernelext.exe tick-resume
run "kernelext TITANIA_TEST_SUSPEND_OFFSET_MS (invalid values are ignored; with TITANIA_TICK_START_MS)" "SUSPEND KNOB OK" sh -c 'for v in "" abc - -x --5 -5@5 5@-5 +5 " 5" 5@ @5 5@x 5@@5 1e3 0x10 2147483648 -2147483648 4294967296 99999999999; do TITANIA_TEST_SUSPEND_OFFSET_MS="$v" ../titania kernelext.exe tick-gap 0 2>/dev/null || { echo "not ignored: $v"; exit 1; }; done
    TITANIA_TEST_SUSPEND_OFFSET_MS=2147483647 ../titania kernelext.exe tick-gap 2147483647 && TITANIA_TEST_SUSPEND_OFFSET_MS=7 ../titania kernelext.exe tick-gap 7 &&
    { TITANIA_TEST_SUSPEND_OFFSET_MS=7 ../titania kernelext.exe tick-gap 0 2>/dev/null >/dev/null; [ $? = 5 ]; } &&
    TITANIA_TEST_SUSPEND_OFFSET_MS=5000 TITANIA_TICK_START_MS=1000000 ../titania kernelext.exe tick-child 1000000 1060000 && echo SUSPEND KNOB OK'
# CLOCK_BOOTTIME behind CLOCK_MONOTONIC (a time namespace): the conversions keep the negative difference (bug: clamped to 0, ahead of QPC)
run_serial "kernelext tick-behind (TITANIA_TEST_SUSPEND_OFFSET_MS=-5000: CLOCK_BOOTTIME behind CLOCK_MONOTONIC, InterruptTimeBias 0)" "KERNELEXT TICK BEHIND OK" env TITANIA_TEST_SUSPEND_OFFSET_MS=-5000 TITANIA_STRICT=1 ../titania kernelext.exe tick-behind 5000
run "kernelext with a German user (TITANIA_LOCALE=de-DE: default LCIDs, ConvertDefaultLocale, formats)" "NLS DE OK" env TITANIA_STRICT=1 TITANIA_LOCALE=de-DE ../titania kernelext.exe nls-de
run "kernelext with a German user from LC_ALL=de_DE.UTF-8" "NLS DE OK" env -u TITANIA_LOCALE LC_ALL=de_DE.UTF-8 TITANIA_STRICT=1 ../titania kernelext.exe nls-de
par_group ""
run_serial "kernelext from a shell with LANG/LC_TIME=de_AT (no TITANIA_LOCALE)" "KERNELEXT OK" env -u TITANIA_LOCALE -u LC_ALL LANG=de_AT.UTF-8 LC_TIME=de_AT.UTF-8 TITANIA_STRICT=1 ../titania kernelext.exe
par_group security
run "security (tokens, SIDs, privileges, CryptoAPI, CNG, cert stores, DPAPI)" "SECURITY OK" env TITANIA_STRICT=1 ../titania security.exe
par_group ""
C32P=$PWD/$B/crypt32-prefix; rm -rf "$C32P"
# automatic root update over HTTP: a local server (tests/http_server.py) that serves the test's directory under /files
#@ crypt32http
if want crypt32http; then
C32HTTP=$(mktemp); python3 -I tests/http_server.py "$C32HTTP" ${SRV_LIFE:-120} "$PWD/$T" & C32HTTPPID=$!
for i in 1 2 3 4 5 6 7 8 9 10; do [ -s "$C32HTTP" ] && break; sleep 0.2; done
run "crypt32 (ASN.1, contexts, stores incl. registry/file/serialized/PKCS#7, properties, find, names, chains, policies, revocation)" "CRYPT32 OK" env TITANIA_PREFIX="$C32P" TITANIA_STRICT=1 ../titania crypt32.exe "$(cat $C32HTTP)"
run "crypt32: TITANIA_DEBUG SSL client-auth policy trace" "CRYPT32 POLICY DEBUG OK" env TITANIA_DEBUG=1 TITANIA_STRICT=1 ../titania crypt32.exe policy_debug
par_defer "kill $C32HTTPPID 2>/dev/null; rm -f '$C32HTTP'"
fi
#@ crypt32http
run "bcrypt (handle lifetime, DES/3DES/DESX/RC2/RC4/AES modes/XTS/ChaCha20-Poly1305, MD2/MD4, DH, DSA, ECC curves, KDFs, properties)" "BCRYPT OK" env TITANIA_STRICT=1 ../titania bcrypt.exe
run "ncrypt (key storage provider: properties, handles, persisted keys, PKCS#8, ECCFULL, secret agreement)" "NCRYPT OK" env TITANIA_STRICT=1 ../titania ncrypt.exe
par_group security
run "security with TITANIA_UAC=1 (UAC: the filtered administrator token, run levels, compatibility layers)" "SECURITY OK" env TITANIA_STRICT=1 TITANIA_UAC=1 ../titania security.exe
par_group ""
run "security: RunAsInvoker starts a program with the filtered token in the default (elevated) mode" "UACCHILD FILTERED" sh -c '__COMPAT_LAYER=RunAsInvoker TITANIA_STRICT=1 ../titania uacchild.exe; [ $? = 1 ] && echo UACCHILD FILTERED' 
run "security: Wine's user.wine.sd file security xattr (read what Wine wrote, ignore malformed ones, write Wine's layout)" "SDXATTR WINE LAYOUT OK" env TITANIA_UAC=0 python3 ../../tests/sd_xattr.py run   # owner BUILTIN\Administrators: elevated
par_group services
run "services (CreateService, a real service process, controls, DeleteService)" "SERVICES OK" env TITANIA_STRICT=1 ../titania services.exe
run "services: the standard services' svchost.exe runs before a program's entry point (a fresh prefix; AION 2 NCGuard)" "SERVICES HOSTSTART OK" sh -c 'P=$(mktemp -d) || exit 1; TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania services.exe hoststart; r=$?; rm -rf "$P"; exit $r'
run "services: SERVICE_AUTO_START services start once per boot, at the first session's, without StartService (dependencies first, a cycle and a delayed, demand, svchost.exe or missing image not started; stopped ones stay stopped in a later session; a fresh prefix)" "SERVICES AUTOSTART OK" sh -c 'P=$(mktemp -d) || exit 1; export TITANIA_STRICT=1 TITANIA_PREFIX="$P"; TITANIA_NO_AUTOSTART_SERVICES=1 ../titania services.exe autoinstall || { rm -rf "$P"; exit 1; }; sed -i "s/^deps=\$/deps=TitaniaAutoD;/" "$P/services/titaniaautoc.conf"; flock -w 20 "$P/services/svchost.lock" true || echo "the first session did not end"; ../titania services.exe autocheck; r=$?; flock -w 20 "$P/services/svchost.lock" true || echo "the second session did not end"; ../titania services.exe autoagain || r=1; rm -rf "$P"; [ "$r" = 0 ] && echo "SERVICES AUTOSTART OK"; exit $r'
# review 162: a service's control channel (a socket in the private runtime directory, named after the prefix's device
# and inode and the service) serves Titania processes of this user only, and another protocol version is refused cleanly
run "services: the control channel refuses a program that is not Titania and a client of another protocol" "SERVICES PEER OK" env TITANIA_STRICT=1 sh -c 'w=$PWD/../svcpeer; rm -rf "$w" && mkdir "$w" || exit 1; ../titania services.exe peer "Z:$w" & P=$!; i=0; while [ ! -s "$w/ready" ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done; d="$XDG_RUNTIME_DIR/titania"; [ -n "$XDG_RUNTIME_DIR" ] && [ -d "$d" ] || d=/tmp/titania-$(id -u); r=$(python3 -I ../../tests/tasksched_peer.py "$d/svc-$(stat -L -c "%d %i" "$TITANIA_PREFIX" | awk "{printf \"%x-%x\", \$1, \$2}")-*" "tsc2\t200\n" "$(cat "$w/ready")"); echo "$r"; touch "$w/go"; wait $P; R=$?; rm -rf "$w"; case "$r" in *"PEER SERVED"*) echo "FAIL: the foreign program was served"; exit 1 ;; *"PEER REFUSED") exit $R ;; esac; echo "FAIL: the channel of the test service was not found"; exit 1'
if [ -e "$_other/tests/services.exe" ]; then
    run "services: the other architecture's program as the service (start, controls, stop across 32/64-bit)" "SERVICES CROSS OK" env TITANIA_STRICT=1 ../titania services.exe cross "Z:$PWD/$_other/tests/services.exe"
else skip "services: the other architecture's program as the service" "build the other architecture's test-bins"; fi
run "services with TITANIA_UAC=1 (SCM and service rights of an unelevated caller, a descriptor that lets users start a service)" "SERVICES UAC OK" env TITANIA_STRICT=1 TITANIA_UAC=1 sh -c '../titania services.exe uac-setup && __COMPAT_LAYER=RunAsInvoker ../titania services.exe uac-user; R=$?; ../titania services.exe uac-cleanup; exit $R'
par_serial_begin   # the Schedule service outlives each test (and checks a real pid)
TSP=$PWD/$B/tasksched-prefix; rm -rf "$TSP"; mkdir -p "$TSP"   # the Schedule service lives and ends with this prefix's processes
run "tasksched (Task Scheduler 2.0: folders, XML registration and round trip, Run, IDispatch by name, time triggers with RandomDelay, registration triggers, the Schedule service, schtasks.exe)" "TASKSCHED OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_PREFIX="$TSP" ../titania tasksched.exe
run "tasksched logon and boot triggers (the next session's first process starts the Schedule service, once per host login)" "LOGON AGAIN OK" env TITANIA_STRICT=1 TITANIA_PREFIX="$TSP" sh -c '../titania tasksched.exe logon-setup && sleep 6 && ../titania tasksched.exe logon-check && sleep 6 && ../titania tasksched.exe logon-again'
run "tasksched run times (GetRunTimes: DST in Europe/Berlin, weekly masks, month ends, monthly triggers, repetition)" "TASKSCHED RUNTIMES OK" env TITANIA_STRICT=1 TITANIA_PREFIX="$TSP" TZ=Europe/Berlin ../titania tasksched.exe runtimes
# H1: the scheduler's socket (in the private runtime directory, named after the prefix's device and inode) serves Titania processes only
run "tasksched: the scheduler refuses a program that is not Titania" "H1 OK" env TITANIA_STRICT=1 TITANIA_PREFIX="$TSP" sh -c '../titania tasksched.exe h1-setup && { d="$XDG_RUNTIME_DIR/titania"; [ -n "$XDG_RUNTIME_DIR" ] && [ -d "$d" ] || d=/tmp/titania-$(id -u); } && r=$(python3 ../../tests/tasksched_peer.py "$(printf "%s/sched-%x-%x" "$d" $(stat -L -c "%d %i" "$TITANIA_PREFIX"))"); echo "$r"; [ "$r" = "PEER REFUSED" ] && ../titania tasksched.exe h1-check'
par_serial_end
TSU=$PWD/$B/tasksched-uac; rm -rf "$TSU"; mkdir -p "$TSU"
run "tasksched with TITANIA_UAC=1 (who may register elevated and SYSTEM tasks, what they run with)" "TASKSCHED UAC OK" env TITANIA_STRICT=1 TITANIA_UAC=1 TITANIA_PREFIX="$TSU" ../titania tasksched.exe uac
TSH=$PWD/$B/tasksched-hostile; rm -rf "$TSH"; mkdir -p "$TSH/drive_c/windows/system32/Tasks/Evil"
ln -s / "$TSH/drive_c/windows/system32/Tasks/Evil/Root"; ln -s . "$TSH/drive_c/windows/system32/Tasks/Evil/Loop"
printf '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Actions><Exec><Command>a</Command></Exec></Actions></Task>' >"$TSH/outside.xml"
ln -s "$TSH/outside.xml" "$TSH/drive_c/windows/system32/Tasks/Evil/Linked"
run "tasksched with hostile files in the store (symlinks out of it and in a loop, a nesting bomb, a file over 1 MiB)" "TASKSCHED HOSTILE OK" env TITANIA_STRICT=1 TITANIA_PREFIX="$TSH" ../titania tasksched.exe hostile
# TITANIA_SYSCALL_DISPATCH=0: the affinity checks read the Linux affinity with Linux system calls from the program
# (with dispatch on, the program's "syscall" is a Windows system call: syscall.exe)
run "ntdll (Nt file/directory/volume, system, process, thread, registry, waits)" "NTDLL OK" env TITANIA_STRICT=1 TITANIA_SYSCALL_DISPATCH=0 ../titania ntdll.exe
run "ntdll chkstk under TITANIA_RELAY=1 (-norelay: preserves registers/flags and probes guard pages)" "NTDLL CHKSTK OK" env TITANIA_STRICT=1 TITANIA_RELAY=1 ../titania ntdll.exe chkstk
run "ntdll chkstk under TITANIA_RELAY=count (-norelay: preserves registers/flags and RtlCaptureContext)" "NTDLL CHKSTK OK" env TITANIA_STRICT=1 TITANIA_RELAY=count ../titania ntdll.exe chkstk
run "ntdll RtlPcToFileHeader/GetModuleHandleEx(FROM_ADDRESS) + MD5 SEH under TITANIA_RELAY=1" "NTDLL MODADDR OK" env TITANIA_STRICT=1 TITANIA_RELAY=1 ../titania ntdll.exe modaddr
run "ntdll RtlPcToFileHeader/GetModuleHandleEx(FROM_ADDRESS) + MD5 SEH under TITANIA_RELAY=count" "NTDLL MODADDR OK" env TITANIA_STRICT=1 TITANIA_RELAY=count ../titania ntdll.exe modaddr
run "ntdll fastfail under TITANIA_LOG + TITANIA_RELAY=1 (signal-safe log_fd + relay dump)" "NTDLL FASTFAIL LOG OK" sh -c "rm -f ff.log; env TITANIA_LOG=ff.log TITANIA_RELAY=1 ../titania ntdll.exe fastfail >/dev/null 2>&1; ec=\$?; ok=1; [ \$ec -eq 9 ] || ok=0; grep -q '__fastfail(0x00000007)' ff.log || ok=0; grep -q 'relay, this thread' ff.log || ok=0; [ \$ok = 1 ] && echo 'NTDLL FASTFAIL LOG OK' || { echo ec=\$ec; cat ff.log; }; rm -f ff.log"
run "ntdll NtQueryAttributesFile on host objects: a FIFO does not block, an unreadable directory answers, symlinks (review 258 L1), reparse points (topic 263)" "NTDLL QATTR OK" sh -c 'd=$(mktemp -d) || exit 1; mkfifo "$d/fifo" && mkdir "$d/locked" && chmod 000 "$d/locked" && printf 12345 > "$d/target" && ln -s target "$d/link" && ln -s nowhere "$d/dangling" && mkdir "$d/tdir" && ln -s tdir "$d/dlink" || exit 1; timeout 60 env TITANIA_STRICT=1 ../titania ntdll.exe qattr "Z:$d"; R=$?; chmod 700 "$d/locked"; rm -rf "$d"; exit $R'
run "vm (64-bit layout: bottom-up placement below 8 TB, heaps, views, stacks; guard pages; image regions; placeholders)" "VM OK" env TITANIA_STRICT=1 ../titania vm.exe
run "test_vm_free_unlocked_1440 (other threads allocate while a large range is freed, decommitted, discarded or unmapped, and nobody finds its pages meanwhile)" "VM FREE UNLOCKED OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_VM_TEST=pause ../titania test_vm_free_unlocked_1440.exe
run "test_vm_free_unlocked_1440 refused (a kernel that does not move pages: tried once, freed the old way)" "VM FREE REFUSED OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_VM_TEST=refuse ../titania test_vm_free_unlocked_1440.exe refused
run "test_addresses_1440 low (a program that is not large-address-aware, 64-bit too, sees nothing above 2 GiB: stacks, TEB, PEB, heaps, DLLs, views, VirtualAlloc)" "ADDRESSES OK" env TITANIA_STRICT=1 ../titania test_addresses_1440.exe low
run "test_addresses_1440 full (such a program gets an error when its 2 GiB are used up; what it asks for by address stays possible; a DLL that does not fit is not called corrupt)" "ADDRESSES OK" env TITANIA_STRICT=1 ../titania test_addresses_1440.exe full
run "test_addresses_1440 denied (LoadLibrary of a file that may not be read, and of a folder: access denied; missing and corrupt files as before)" "ADDRESSES OK" sh -c 'd=$(mktemp -d) || exit 1; trap "rm -rf $d" EXIT; echo x >$d/unreadable.dll; chmod 000 $d/unreadable.dll; echo x >$d/corrupt.dll; mkdir $d/folder.dll; TITANIA_STRICT=1 ../titania test_addresses_1440.exe denied "Z:$d"'
run_serial "test_addresses_1440 turn (a thread gets its turn at the memory manager during a long MEM_RESET)" "ADDRESSES OK" env TITANIA_STRICT=1 ../titania test_addresses_1440.exe turn
run "test_first_write_1440 cost (many first writes in a row to an image's pages: no signal for each)" "FIRST WRITE COST OK" skip="FIRST WRITE COST SKIP" sh -c 'python3 -I -c "import ctypes, fcntl, struct; fcntl.ioctl(ctypes.CDLL(None).syscall(323, 0o2004001), 0xC018AA3F, struct.pack(\"QQQ\", 0xAA, 0xA000, 0))" 2>/dev/null || { echo "FIRST WRITE COST SKIP: the kernel cannot tell which pages were written (Linux 6.7, userfaultfd)"; exit 0; }; n() { o=$(TITANIA_STRICT=1 python3 -I ../../tests/count_instructions.py ../titania test_first_write_1440.exe cost $1); r=$?; printf "%s\n" "$o" >&2; [ $r = 0 ] && printf "%s\n" "$o" | sed -n "s/^INSTRUCTIONS //p"; }; n 0 >/dev/null 2>&1; a=$(n 0) && b=$(n 24000) || { echo "FAIL: the measured program ended with an error"; exit 1; }; [ -n "$a" ] && [ -n "$b" ] || { echo "FIRST WRITE COST SKIP: no instruction counter"; exit 0; }; c=$(((b - a) / 24000)); echo "$c instructions for each page"; [ $c -lt 500 ] && echo "FIRST WRITE COST OK"'
run "test_first_write_1440 image (VirtualQuery, VirtualProtect, QueryWorkingSetEx tell which of an image's pages were written, whoever wrote and asks meanwhile)" "FIRST WRITE OK" env TITANIA_STRICT=1 ../titania test_first_write_1440.exe image
run "test_first_write_1440 full (the same when there is no room for one more mapping, as at vm.max_map_count)" "FIRST WRITE OK" timeout -k 1 5 env TITANIA_STRICT=1 TITANIA_VM_TEST=cowfull ../titania test_first_write_1440.exe full
run "test_first_write_1440 edge (VirtualQuery, VirtualAlloc, VirtualFree wait for the memory manager's lock with any part of a page of stack left)" "FIRST WRITE OK" env TITANIA_STRICT=1 ../titania test_first_write_1440.exe edge
run "vm with the parse of /proc/self/maps (kernels without PROCMAP_QUERY: host memory, stacks, images)" "VM OK" env TITANIA_STRICT=1 TITANIA_VM_TEST=mapsparse ../titania vm.exe
run "lmdb_env_poe2 (LMDB 0.9 and master environment open: lock file, NULL-DACL Global mutexes, MEM_RESERVE view past the file grown by VirtualAlloc)" "LMDB_ENV_POE2 OK" env TITANIA_STRICT=1 ../titania lmdb_env_poe2.exe
run "rtlheap_growable_aoe3 (RtlCreateHeap(HEAP_GROWABLE) with a ReserveSize grows past it; without the flag the heap is fixed)" "RTLHEAP_GROWABLE_AOE3 OK" env TITANIA_STRICT=1 ../titania rtlheap_growable_aoe3.exe
run "stubburn_game_core (last P1 game-core/video stubs at Win11 26100 parity: GdiComment EMF records, UpdateICMRegKey, Win9x kernel32 leftovers, DwmEnableComposition, ImmReleaseContext, CLIPFORMAT_UserFree, CoSetState/CoInitialize, WMCreateBackupRestorer, SHInvokePrinterCommand)" "STUBBURN_GAME_CORE OK" env TITANIA_PRINT_CUPS=0 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania stubburn_game_core.exe
# AllocationSize is exact on a private tmpfs without huge pages (tests/nohuge.sh); the same on the prefix's file system, unless that is a tmpfs
[ "$(stat -f -c %T "$TITANIA_PREFIX" 2>/dev/null)" = tmpfs ] || run "audit_vm_seh (a MEM_RESERVE file view committed from four threads while others change protections, take heap guard faults and churn the heap; a view unmapped while its file grows; NtExtendSection/CreateFileMapping allocate the new tail, STATUS_DISK_FULL)" "AUDIT_VM_SEH OK" env TITANIA_STRICT=1 ../titania audit_vm_seh.exe
run "audit_vm_seh on tmpfs (a MEM_RESERVE file view committed from four threads while others change protections, take heap guard faults and churn the heap; a view unmapped while its file grows; NtExtendSection/CreateFileMapping allocate the new tail, STATUS_DISK_FULL; the largest file and section; a growing file never shrinks; AllocationSize of a sparse file)" "AUDIT_VM_SEH OK" env TITANIA_STRICT=1 sh ../../tests/nohuge.sh ../titania audit_vm_seh.exe
run "audit_vm_seh file size limit (RLIMIT_FSIZE, SIGXFSZ: WriteFile, NtWriteFile, SetEndOfFile, sections, NtExtendSection and a view's commit past it from two threads: STATUS_DISK_FULL / ERROR_DISK_FULL)" "AUDIT_VM_SEH OK" prlimit --fsize=67108864 env TITANIA_STRICT=1 ../titania audit_vm_seh.exe filelimit
run "audit_vm_seh without fallocate (a file that other threads and processes grow while a section grows it)" "AUDIT_VM_SEH OK" python3 -I ../../tests/no_fallocate.py env TITANIA_STRICT=1 ../titania audit_vm_seh.exe grow
_other=$([ "$B" = build32 ] && echo build || echo build32); _lw="Z:$PWD/$_other/tests/lockwait.exe"
[ -e "$_other/tests/lockwait.exe" ] || { _lw=; skip "lockwait across architectures" "build the other architecture's test-bins"; }
run_serial "lockwait (LockFileEx while another process holds the range: no polling, woken by its unlock, close, exit and kill, 32- and 64-bit; cancel, close and thread end leave no lock)" "LOCKWAIT OK" env TITANIA_STRICT=1 TT_LOCK_UID="$(id -u)" ../titania lockwait.exe ${_lw:+"$_lw"}
run_serial "lockwait where the kernel does not wait for locks (F_OFD_SETLKW fails with ENOLCK: a look every 5 ms, cancel, close and thread end as ever)" "LOCKWAIT OK" python3 -I ../../tests/no_lock_wait.py env TITANIA_STRICT=1 TT_LOCK_UID="$(id -u)" ../titania lockwait.exe poll
run "hostsignals (xdg-open and curl started by Titania have the default SIGPIPE and SIGXFSZ)" "HOSTSIGNALS OK" sh ../../tests/hostsignals.sh "$PWD/$B"
run "crypt_bigfile (WinVerifyTrust, IsCatalogFile, CryptSIPRetrieveSubjectGuid, CalcHashFromFileHandle, CryptQueryObject on a 2 GiB sparse PE; SIP Put appends then patches, Remove in place)" "CRYPT_BIGFILE OK" env TITANIA_STRICT=1 ../titania crypt_bigfile.exe
run "esent (committed rows persist across JetTerm/reload, saves leave no temp files beside the database, SDK JET_err values)" "ESENT OK" env TITANIA_STRICT=1 ../titania esent.exe
# the runtime under a path of over 300 bytes (a deep Steam library): its code's mapping has a name longer than any
# buffer, and its queries must still be the ioctl's (a hard link: the same file, no copy).
# runner_cleanup removes it: it would keep the old runtime's 800 MB once the runtime is linked again
if picked "vm host queries with the runtime under a path of over 300 bytes (PROCMAP_QUERY, no parse)"; then
    hp=$PWD/$B/tests/hostpath-$(printf '%0150d' 0)/$(printf '%0150d' 0)
    if mkdir -p "$hp" && ln -f "$RT" "$hp/titania"; then
        run "vm host queries with the runtime under a path of over 300 bytes (PROCMAP_QUERY, no parse)" "VM OK" env TITANIA_STRICT=1 "$hp/titania" vm.exe hostquery
    else cannot_run "vm host queries with the runtime under a path of over 300 bytes (PROCMAP_QUERY, no parse)" "no hard link of the runtime"; fi
fi
if [ "$B" = build ]; then
    run "vm without /HIGHENTROPYVA (allocations start below 4 GiB)" "VM OK" env TITANIA_STRICT=1 ../titania vm_lowva.exe
    run "vm with TITANIA_ASLR=0 (no random start)" "VM OK" env TITANIA_STRICT=1 TITANIA_ASLR=0 ../titania vm_lowva.exe
    # the kernel's bottom-up mmap layout (ADDR_COMPAT_LAYOUT): the window left to the host is out of the kernel's reach
    if command -v setarch >/dev/null 2>&1 && setarch -L true 2>/dev/null; then
        run "vm under setarch -L (bottom-up kernel layout: starts, in the legacy layout)" "VM COMPAT OK legacy" env TITANIA_STRICT=1 setarch -L ../titania vm.exe compat
    else skip "vm under setarch -L" "no setarch"; fi
    run "vm compat in the normal layout" "VM COMPAT OK low" env TITANIA_STRICT=1 ../titania vm.exe compat
    run "vm when a released range cannot be mapped afresh (as at vm.max_map_count)" "VM REMAPFAIL OK" env TITANIA_STRICT=1 TITANIA_VM_TEST=remapfail ../titania vm.exe remapfail
fi
run "addrspace (nothing above lpMaximumApplicationAddress: heaps, stacks, TEBs, views, DLLs, a full address space; the limit itself)" "ADDRSPACE OK" env TITANIA_STRICT=1 ../titania addrspace.exe
if [ "$B" = build32 ]; then
    run "addrspace, large-address-aware (4 GiB: the upper half is used)" "ADDRSPACE OK" env TITANIA_STRICT=1 ../titania addrspace_laa.exe
    run "test_vm_free_unlocked_1440 full (hardly any address space left: the moved pages do not cost another thread its allocation)" "VM FREE FULL OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_VM_TEST=pause PROTON_FORCE_LARGE_ADDRESS_AWARE=1 ../titania test_vm_free_unlocked_1440.exe full
    run "test_vm_free_unlocked_1440 full, late (the moved pages are gone when the failed allocation looks for them)" "VM FREE FULL OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_VM_TEST=late PROTON_FORCE_LARGE_ADDRESS_AWARE=1 ../titania test_vm_free_unlocked_1440.exe full
    run "addrspace under PROTON_FORCE_LARGE_ADDRESS_AWARE" "ADDRSPACE OK" env TITANIA_STRICT=1 PROTON_FORCE_LARGE_ADDRESS_AWARE=1 ../titania addrspace.exe forced
    run "addrspace under ulimit -s unlimited (the legacy mmap layout: the runtime starts again with a stack limit)" "ADDRSPACE OK" sh -c 'ulimit -s unlimited && TITANIA_STRICT=1 exec ../titania addrspace.exe'
    run "addrspace: host libraries of a Vulkan instance stay above 2 GiB (loaded before the reservation)" "ADDRSPACE HOSTLIBS OK" ${NO_VK:+skip="ADDRSPACE HOSTLIBS SKIP"} env TITANIA_PRELOAD_GPU=1 ../titania addrspace.exe hostlibs
    run "addrspace: the same for a GUI program on its own (no import of a graphics DLL, no TITANIA_PRELOAD_GPU)" "ADDRSPACE HOSTLIBS OK" ${NO_VK:+skip="ADDRSPACE HOSTLIBS SKIP"} ../titania addrspace_gui.exe hostlibs
fi
run "heapexec (HeapCreate(HEAP_CREATE_ENABLE_EXECUTE): blocks run code, as Mono's JIT needs for dynamic methods; other heaps stay non-executable)" "HEAPEXEC OK" env TITANIA_STRICT=1 ../titania heapexec.exe
run "syscall (Windows system calls the program makes itself: syscall/int 0x2e with Windows numbers, ntdll's Nt stubs, copies, indirect calls; WOW64 call fs:[0xC0])" "SYSCALL OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania syscall.exe
run "instrcb (ProcessInstrumentationCallback: called after ntdll's system call stubs, direct system calls, exception and APC dispatch, a new thread's start; never after NtContinue; another process's; 32-bit: STATUS_NOT_SUPPORTED)" "INSTRCB OK" env TITANIA_STRICT=1 ../titania instrcb.exe
run "perflib (performance counter providers & consumers v2 via advapi32+kernelbase: counter sets, instances, live queries, wildcards, reg info)" "PERFLIB OK" env TITANIA_STRICT=1 ../titania perflib.exe
run "rpcrt4 (UUIDs, kernel32/kernelbase GetProcAddress split)" "RPCRT4 OK" env TITANIA_STRICT=1 ../titania rpcrt4.exe
par_group rpcndr
run "rpcndr (NDR engine: stubless proxies, interpreted stubs, every type class, hostile messages; plain RPC over ncalrpc/ncacn_np, endpoint mapper, context handle rundown; COM through a proxy/stub DLL)" "RPCNDR OK" env TITANIA_STRICT=1 ../titania rpcndr.exe
# bug: a call was over for RpcMgmtWaitServerListen before its reply was written, so the server of Stop() could exit
# first and the client's call failed with RPC_S_CALL_FAILED (unhandled 0x6be, about one cross-architecture run in ten)
run "rpcndr: a call is complete when its reply is sent (late replies: the server's exit waits for Stop's)" "RPCNDR OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_RPC_REPLY_DELAY=3 ../titania rpcndr.exe
if [ -e "$_other/tests/rpcndr.exe" ] && [ -e "$_other/tests/rpcndr_ps.dll" ]; then
    run "rpcndr across architectures (32 <-> 64-bit client and server)" "RPCNDR OK" env TITANIA_STRICT=1 ../titania rpcndr.exe cross
else skip "rpcndr across architectures" "build the other architecture's test-bins"; fi
par_group ""
run "shlwapi (Path*, Str*, Url*, SH* registry, user-specific and shell keys, MIME database, file and memory streams, IStream_/IUnknown_ helpers, connection points, colors, wsprintf)" "SHLWAPI OK" env TITANIA_STRICT=1 ../titania shlwapi.exe
run "shlwapi ShellMessageBoxA/W: FormatMessage inserts (ANSI strings for A)" "MessageBox \[CapA\]: ansi abcdef n=42" env TITANIA_STRICT=1 ../titania shlwapi.exe msgbox
run "shlwapi ShellMessageBoxW inserts" "MessageBox \[CapW\]: wide uvwxyz n=7" env TITANIA_STRICT=1 ../titania shlwapi.exe msgbox
# TMPDIR is host-only: proclist_entry looks there. The parts with an upper time limit are serial,
# but for test_exit_watchdog: it may take 9 s for its 5
run "process (a DLL detach or a registry save that hangs: the watchdog ends the process after 5 s, the output is kept)" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_exit_watchdog
run "process: threads that end or are killed while another thread waits, opens and closes them" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_thread_lifetime,test_thread_races
run "process: thousands of threads with a name leave no memory behind" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_threads_named
run "process: thousands of threads that were suspended leave no memory behind" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_threads_suspended
run "process: thousands of threads start with empty TLS slots and leave no memory behind" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_thread_memory
run "process: threads started on six threads at once; a stack that cannot be reserved" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_thread_creators
run "process: a child killed 40 times while it uses a named event" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_robust_shared
run "process: image names, NtCreateUserProcess, the parent, GLOBALROOT paths, creation times, bad startup data" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_query_full_image_name,test_nt_create_user_process,test_immutable_parent_pid,test_globalroot_paths,test_relative_exe_with_cwd,test_parent_sysinfo_toolhelp,test_create_times,test_bad_reserved2
run_serial "process: CreateProcess, pipes, environment, suspended start, TerminateProcess" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=rest
run_serial "process: the main thread of a child" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_child_thread
run_serial "process: stream locks at the exit, jobs, timers, TerminateThread in a region" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_exit_locks,test_exit_flush_suspended_holder,test_jobs,test_time_timer_probes,test_deferred_termination
run_serial "process: Nt thread and job calls, TerminateThread of new threads and their creators" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_nt_threads,test_terminate_starting_thread,test_terminate_thread_creator
run_serial "process: SuspendThread in locks, in libc and in LoadLibrary, initial contexts" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_suspend_in_locks,test_suspend_edges,test_suspend_in_libc,test_initial_context,test_suspend_in_dlopen,test_open_ended_thread
run_serial "process: SuspendThread of a thread inside a region of the runtime" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_regions
run_serial "process: the context of a thread inside a region: read, written back, sent elsewhere" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_region_contexts
run_serial "process: threads that are just starting, contexts inside calls into the runtime" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_thread_start_windows,test_pe_frame_context
run_serial "process: results of calls under suspension, ExitProcess with 24 threads in regions" "PROCESS OK" sh -c 'TITANIA_WINENV_TMPDIR="${TMPDIR:-/tmp}" exec "$@"' sh env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania process.exe part=test_suspend_return_rules,test_exit_in_regions
run "process: no TITANIA_* host setting and no host-only variable (HOME, PWD, LD_*, XDG_*, QT_*, VK_*, ...) in the environment block, the child's either (as Windows)" "PROCESS NOENV OK" env -u TITANIA_TEST_ENV TITANIA_STRICT=1 HOME="${HOME:-/root}" TMPDIR=/tmp PWD=/tmp OLDPWD= SHLVL=2 SHELL=/bin/sh USER=tt LOGNAME=tt LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-/nonexistent}" XDG_TT_TEST=1 DBUS_TT_TEST=1 WAYLAND_TT_TEST=1 QT_QPA_PLATFORM=wayland VK_TT_TEST=1 SSH_AUTH_SOCK=/nonexistent KDE_FULL_SESSION=true XCURSOR_SIZE=24 DISPLAY=:99 DXVK_TT_TEST=1 VKD3D_TT_TEST=2 PROTON_TT_TEST=3 SteamGameId=480 TERM=xterm LANG=C.UTF-8 HOMEDRIVE_TT=4 LD=5 XDG=6 __GL_TT_TEST=7 VKX_TT=8 MANGOHUD=0 SDL_VIDEODRIVER=wayland,x11 SDL_AUDIODRIVER=pipewire GDK_BACKEND=x11 SDL_GAMECONTROLLERCONFIG=tt SDL_AUDIO_DRIVER=pulseaudio,wasapi INVOCATION_ID=1 GTK_MODULES=x TITANIA_WINENV_HOME=C:/home TITANIA_WINENV_QT_SCALE_FACTOR=2 ../titania process.exe noenv
run "process: unimplemented-import stubs are never writable and executable (review S2)" "PROCESS STUBPAGE OK" ../titania process.exe stubpage
run "process: an unimplemented-import stub aborts under TITANIA_STRICT" "TITANIA_STRICT set, aborting" rc=134 env TITANIA_STRICT=1 ../titania process.exe stubpage
run "process: an unimplemented-import stub logs the failure it returns (audit 5.1)" "unimplemented: SHELL32.dll!SHCreateDefClassObject called, returning E_NOTIMPL" ../titania process.exe stubpage
run "process: an unresolved import is logged at load, before any call (topic 231)" "stubpage_dll.dll: import kernel32.dll!TtNoSuchExportS2 unresolved, stubbing" ../titania process.exe stubpage
run "process: an unresolved import is logged once per process, reloads count it (review 231 L3)" "^1 2 OK$" sh -c "../titania process.exe stubpage-reload 2>&1 | tr -d '\\r' > stubreload.out; printf '%s %s %s\\n' \"\$(grep -c 'import kernel32.dll!TtNoSuchExportS2 unresolved' stubreload.out)\" \"\$(grep -c 'more unresolved imports, already logged' stubreload.out)\" \"\$(grep -o 'STUBRELOAD OK' stubreload.out | cut -c12-)\"; rm -f stubreload.out"
# topic 258: a protector that resolves kernel32 itself and ends the process quietly; under TITANIA_DEBUG=1 TITANIA_RELAY=1 the log
# names the caller, the stack, the variable asked for, the builtin address looked at and every thread's recent calls (x86-64: the
# walked exports through the relay too)
run "process: TITANIA_DEBUG names who ended the process, with stack, env lookups, builtin-address probes, all threads' relay (topic 258)" "EXITTRACE DIAG OK" sh -c "env TITANIA_DEBUG=1 TITANIA_RELAY=1 ../titania process.exe exittrace 2>&1 | tr -d '\r' > exittrace.out; ok=1
  grep -q 'EXITTRACE x64\|EXITTRACE i386' exittrace.out || ok=0
  grep -q '^[0-9]\{8\}\.[0-9]\{3\} \[titania:[0-9]*\] TerminateProcess(0xffffffffffffffff, 0) from process.exe+0x[0-9a-f]*, thread' exittrace.out || grep -q '^[0-9]\{8\}\.[0-9]\{3\} \[titania:[0-9]*\] TerminateProcess(0xffffffff, 0) from process.exe+0x[0-9a-f]*, thread' exittrace.out || ok=0
  grep -q 'stack (return addresses into program modules, innermost first):.* process.exe+0x' exittrace.out || ok=0
  grep -q 'GetEnvironmentVariableA(TT_EXITTRACE_PROBE) from process.exe+0x[0-9a-f]*: not set' exittrace.out || ok=0
  grep -q 'VirtualQuery(\\(titania\\|relay\\)+0x[0-9a-f]*) from process.exe+0x[0-9a-f]*: an address of a builtin function' exittrace.out || ok=0
  grep -q 'VirtualQuery(gdi32\.dll+0x[0-9a-f]*) from process.exe+0x[0-9a-f]*: an address of a builtin function' exittrace.out || ok=0
  grep -q 'relay, thread [0-9]* (oldest first):.*!Sleep .*kernel32.dll!GetVersion' exittrace.out || ok=0
  if grep -q 'EXITTRACE x64' exittrace.out; then grep -q 'kernel32.dll!CloseHandle kernel32.dll!GetEnvironmentVariableA' exittrace.out || ok=0; fi
  [ \$ok = 1 ] && echo 'EXITTRACE DIAG OK' || cat exittrace.out; rm -f exittrace.out"
# review 258 M3: the program's own PE header zeroed and PAGE_NOACCESS (a protector's): the trace still names the caller and the stack
run "process: TITANIA_DEBUG exit trace survives a zeroed, inaccessible PE header (review 258 M3)" "EXITTRACE NOHEADER OK" sh -c "env TITANIA_DEBUG=1 TITANIA_RELAY=1 ../titania process.exe exittrace noheader 2>&1 | tr -d '\r' > exittrace2.out; ok=1
  grep -q 'EXITTRACE \\(x64\\|i386\\) noheader' exittrace2.out || ok=0
  grep -q '^[0-9.]* \\[titania:[0-9]*\\] TerminateProcess(0xf*, 0) from process.exe+0x[0-9a-f]*, thread' exittrace2.out || ok=0
  grep -q 'stack (return addresses into program modules, innermost first):.* process.exe+0x' exittrace2.out || ok=0
  grep -q 'relay, thread [0-9]* (oldest first):' exittrace2.out || ok=0
  [ \$ok = 1 ] && echo 'EXITTRACE NOHEADER OK' || cat exittrace2.out; rm -f exittrace2.out"
run "process: a stub of a function with no known prototype says so under TITANIA_DEBUG (audit 5.1)" "TtNoSuchExportS2: no prototype known" env TITANIA_DEBUG=1 ../titania process.exe stubpage
run_serial "process: the handle broker refuses a non-Titania program of the user (GET, PUT, CLOSE; review S1)" "HBROKER INTRUDER OK" sh -c "rm -f hbhold.txt hbhold.done; TITANIA_STRICT=1 ../titania process.exe hbhold >../hbhold.log 2>&1 & P=\$!; i=0; until [ -s hbhold.txt ] || [ \$i -ge 300 ]; do sleep 0.1; i=\$((i+1)); done; ./hbroker_intruder \$(cat hbhold.txt); R=\$?; : >hbhold.done; wait \$P; H=\$?; cat ../hbhold.log; [ \$R = 0 ] && [ \$H = 0 ] && echo HBROKER INTRUDER OK"
# review 141 H1 and M2: 8 silent clients from a Titania process (hbroker_stall.so preloaded into a runtime) do not hold
# up a request (they cost 8 x 250 ms before); a request sent by a program that is not Titania on a connection a process
# made before it ran Titania is refused (the sender of each request is checked, not the process that connected)
run_serial "process: the handle broker checks each request's sender and is not held up by silent clients (review 141 H1, M2)" "HBROKER EXEC OK" sh -c "rm -f hbhold.txt hbhold.done hbstall.ready; TITANIA_STRICT=1 ../titania process.exe hbhold >../hbhold.log 2>&1 & P=\$!; i=0; until [ -s hbhold.txt ] || [ \$i -ge 300 ]; do sleep 0.1; i=\$((i+1)); done; set -- \$(cat hbhold.txt); stall() { rm -f hbstall.ready; HB_STALL_PID=\$1 HB_STALL_N=8 HB_STALL_READY=\$PWD/hbstall.ready LD_PRELOAD=\$PWD/hbroker_stall.so ../titania nonexistent.exe & S=\$!; i=0; until [ -e hbstall.ready ] || [ \$i -ge 100 ]; do sleep 0.1; i=\$((i+1)); done; }; stall \$1; ./hbroker_intruder exec \$1 \$2 \$PWD/../titania; E=\$?; kill \$S; wait \$S; stall \$1; ./hbroker_intruder timed \$1 \$2; T=\$?; kill \$S; wait \$S; : >hbhold.done; wait \$P; H=\$?; rm -f hbstall.ready; cat ../hbhold.log; [ \$T = 0 ] && [ \$E = 0 ] && [ \$H = 0 ] && echo HBROKER EXEC OK"
# review 141 R1: a request sent right after accept, before the listener's check (test hooks: the listener sleeps 300 ms
# there, the client sends 100 ms after connecting) still carries its sender's credentials and is served
run_serial "process: the handle broker serves a request sent between accept and its check (review 141 R1)" "HBROKER FETCH OK" sh -c "rm -f hbhold.txt hbhold.done; TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=300 ../titania process.exe hbhold >../hbhold.log 2>&1 & P=\$!; i=0; until [ -s hbhold.txt ] || [ \$i -ge 300 ]; do sleep 0.1; i=\$((i+1)); done; set -- \$(cat hbhold.txt); TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_SEND_DELAY=100 ../titania process.exe hbfetch \$1 \$2; R=\$?; : >hbhold.done; wait \$P; H=\$?; cat ../hbhold.log; [ \$R = 0 ] && [ \$H = 0 ] && echo HBROKER FETCH OK"
# review 141 M1: the 64-bit runtime as a copy outside the standard layout (TITANIA32 names the 32-bit one) resumes and
# duplicates into its 32-bit child: the child's broker must know its parent's runtime (TITANIA64 from the hand-over)
if [ "$B" = build ] && [ -x build32/titania ] && [ -e build32/tests/process.exe ]; then
    run "process: a 64-bit runtime outside the standard layout drives its 32-bit child (review 141 M1)" "PROCESS XARCH OK" sh -c "X=\$PWD/../m1-runtime; rm -rf \"\$X\" && mkdir \"\$X\" && command cp -f ../titania \"\$X/titania\" && ln -s \"\$PWD/../ntdll.so\" \"\$X/ntdll.so\" && TITANIA32=\$PWD/../../build32/titania TITANIA_STRICT=1 \"\$X/titania\" process.exe xarch \"Z:\$(cd ../../build32/tests && pwd)/process.exe\"; R=\$?; rm -rf \"\$X\"; exit \$R"
else skip "process: a 64-bit runtime outside the standard layout drives its 32-bit child (review 141 M1)" "build the 32-bit runtime and test-bins"; fi
if [ -e "$_other/tests/process.exe" ]; then
    run "process: VirtualAllocEx & co. between the 32- and the 64-bit runtime" "PROCESS REMOTEVM CROSS OK" env TITANIA_STRICT=1 ../titania process.exe remotevm-cross "Z:$PWD/$_other/tests/process.exe"
    run "remote_state_1440: memory and thread calls between the 32- and the 64-bit runtime" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania remote_state_1440.exe "Z:$PWD/$_other/tests/remote_state_1440.exe"
    run "remote_state_1440: settings of a slow process between the 32- and the 64-bit runtime" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=400 ../titania remote_state_1440.exe quick "Z:$PWD/$_other/tests/remote_state_1440.exe"
    run "remote_state_1440: failed reads of a slow process between the 32- and the 64-bit runtime (a guard page)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=400 ../titania remote_state_1440.exe reads-guard "Z:$PWD/$_other/tests/remote_state_1440.exe"
    run "remote_state_1440: failed reads of a slow process between the 32- and the 64-bit runtime (PAGE_NOACCESS)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=400 ../titania remote_state_1440.exe reads-noaccess "Z:$PWD/$_other/tests/remote_state_1440.exe"
else skip "process: VirtualAllocEx & co. between the 32- and the 64-bit runtime" "build the other architecture's test-bins"; skip "remote_state_1440: memory and thread calls between the 32- and the 64-bit runtime" "build the other architecture's test-bins"; fi
run "remote_state_1440 (memory, thread, context and APC calls into a process that is created suspended, starting, suspended as a whole or ending)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania remote_state_1440.exe
run "remote_state_1440: a process that answers after 6 s is waited for" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_BUSY=6000 ../titania remote_state_1440.exe slow
run "remote_state_1440: settings of a process that is slow to answer are quick" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=400 ../titania remote_state_1440.exe quick
run "remote_state_1440: failed reads of a process that is slow to answer are quick" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=400 ../titania remote_state_1440.exe reads
run "remote_state_1440: a process that is slow to answer does not keep the end of another one back" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=1800 ../titania remote_state_1440.exe monitor
run "remote_state_1440: a DLL is read as soon as the other process has it, its export directory at the first read" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_SLOW_DLL=version.dll ../titania remote_state_1440.exe dlls
run "remote_state_1440: an export directory of a process that is still starting is read while its program begins" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_DIR_RACE=win32u ../titania remote_state_1440.exe early
run "remote_state_1440: queries of a slow process do not connect each time, and leave nothing open" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=40 ../titania remote_state_1440.exe keep
run "remote_state_1440: more askers than a process keeps connections" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_CLIENTS=2 ../titania remote_state_1440.exe askers
run "remote_state_1440: what DuplicateHandle took out of a process or put into it is not held there after the call" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_SENT_DELAY=30 ../titania remote_state_1440.exe closed
run "remote_state_1440: a process of another Titania installation is asked once" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_FOREIGN=1 ../titania remote_state_1440.exe foreign
run "remote_state_1440: a process of another Titania installation that takes a request and refuses it: no call succeeds" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_FOREIGN=2 ../titania remote_state_1440.exe foreign
run "remote_state_1440: a call that ends the process it is made on has worked" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_WORK_DELAY=200 ../titania remote_state_1440.exe ended
run_serial "remote_state_1440: a call that failed on a process stopped from Linux is not done afterwards (while it is stopped, with signals; DuplicateHandle into it)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_WORK_DELAY=200 sh -c '../titania remote_state_1440.exe late-stopped | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run_serial "remote_state_1440: a call that failed on a process stopped from Linux is not done afterwards (SuspendThread, ResumeThread)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_WORK_DELAY=200 sh -c '../titania remote_state_1440.exe late-threads | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run_serial "remote_state_1440: a call that failed on a process stopped from Linux is not done afterwards (NtSuspendProcess, NtResumeProcess, its first thread)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_WORK_DELAY=200 sh -c '../titania remote_state_1440.exe late-process | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run_serial "remote_state_1440: a call that failed on a process stopped from Linux is not done afterwards (CreateRemoteThread, DebugActiveProcess)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_WORK_DELAY=200 sh -c '../titania remote_state_1440.exe late-debugger | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run_serial "remote_state_1440: a call that failed on a process stopped from Linux is not done afterwards (CreateRemoteThread, the other rounds)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_WORK_DELAY=200 sh -c '../titania remote_state_1440.exe late-new | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run_serial "remote_state_1440: a call that failed on a process stopped from Linux is not done afterwards (DuplicateHandle out of it, VirtualAllocEx, NtMapViewOfSection)" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_WORK_DELAY=200 sh -c '../titania remote_state_1440.exe late-memory | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run_serial "remote_state_1440: a read that failed while the process was stopped is not remembered" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 sh -c '../titania remote_state_1440.exe gen | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run "handle_list_1440 (the handles of every process: NtQuerySystemInformation 64 and 16, sweep160)" "HANDLE_LIST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania handle_list_1440.exe
run_serial "handle_list_1440: the handles of a process stopped from Linux" "HANDLE_LIST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 sh -c '../titania handle_list_1440.exe stopped | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
if [ -e "$_other/tests/handle_list_1440.exe" ]; then
    run "handle_list_1440: the handles of a process of the other architecture" "HANDLE_LIST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania handle_list_1440.exe "Z:$PWD/$_other/tests/handle_list_1440.exe"
else skip "handle_list_1440: the handles of a process of the other architecture" "build the other architecture's test-bins"; fi
run "handle_list_1440: the Linux Steam client that a game is shown has no list, and nobody waits for one" "HANDLE_LIST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 sh -c '
    d=$(mktemp -d "$PWD/handle-steam.XXXXXX") || exit 1; p=
    trap "kill \$p 2>/dev/null; ../titania --kill-prefix \"\$d/pfx\" >/dev/null 2>&1; rm -rf \"\$d\"" EXIT
    mkdir "$d/.steam" "$d/pfx"; command cp -f "$(command -v sleep)" "$d/steam"
    "$d/steam" 60 & p=$!
    echo $p >"$d/.steam/steam.pid"
    HOME="$d" TITANIA_PREFIX="$d/pfx" ../titania handle_list_1440.exe steam $p'
run "remote_state_1440: a child that gets on and ends between two looks at it" "REMOTE_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_LOOK_DELAY=1500 ../titania remote_state_1440.exe look
run "remote_state_1440: the system DLLs lie at the same addresses in every process, whatever address space the kernel draws, and one started again keeps its name" "REMOTE_STATE_1440 BASES OK" sh -c 'a=$(../titania remote_state_1440.exe bases) && b=$(setarch -R ../titania remote_state_1440.exe bases) && c=$(TITANIA_TEST_HOOKS=1 TITANIA_VM_TEST=coretaken ../titania remote_state_1440.exe bases) && d=$(ulimit -S -s unlimited; ../titania remote_state_1440.exe bases) && echo "$a $b $c $d" && [ -n "$a" ] && [ "$a" = "$b" ] && [ "$a" = "$c" ] && [ "$a" = "$d" ] && echo REMOTE_STATE_1440 BASES OK'
run "remote_threads_1440 (names of another process's threads; sweep161)" "REMOTE_THREADS_1440 OK" env TITANIA_STRICT=1 ../titania remote_threads_1440.exe
if [ -e "$_other/tests/remote_threads_1440.exe" ]; then
    run "remote_threads_1440: between the 32- and the 64-bit runtime" "REMOTE_THREADS_1440 OK" env TITANIA_STRICT=1 ../titania remote_threads_1440.exe "Z:$PWD/$_other/tests/remote_threads_1440.exe"
else skip "remote_threads_1440: between the 32- and the 64-bit runtime" "build the other architecture's test-bins"; fi
par_group iocp
run "iocp (completion ports, overlapped file I/O, notification modes, job messages)" "IOCP OK" env TITANIA_STRICT=1 ../titania iocp.exe
run "iocp thread-pool I/O (CreateThreadpoolIo: start/cancel counting, waits, close, cleanup groups; BindIoCompletionCallback)" "IOCP TPIO OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania iocp.exe tpio
par_group ""
run "pipe (named pipes: overlapped server, IOCP, messages, cancel, broken pipe, cross-process client)" "PIPE OK" env TITANIA_STRICT=1 ../titania pipe.exe
run "pipe without io_uring (TITANIA_IO_URING=0: the poll path, POLLERR of a peer gone with unread data)" "PIPE OK" env TITANIA_STRICT=1 TITANIA_IO_URING=0 ../titania pipe.exe
# without XDG_RUNTIME_DIR the pipe and share-lock directories are made in /tmp, whatever TMPDIR says (processes with
# different TMPDIR must meet): one someone else put there first (a symlink, a directory open to others) is not used, a
# private <name>-<uid>.1 is, by every process (bug: a plain mkdir used it). TITANIA_TEST_TMP (test hooks) stands for /tmp.
# (A fresh mktemp directory in /tmp: socket paths must fit sun_path.)
run "pipe without XDG_RUNTIME_DIR: planted /tmp/titania-pipes-<uid> (symlink) and titania-share-<uid> (0777) are not used; TMPDIR is not followed (TITANIA_TEST_TMP stands for /tmp)" "TMPFB OK" sh -c 'T=$(mktemp -d /tmp/ttfb.XXXXXX) || exit 1; U=$(id -u); mkdir -p "$T/elsewhere" "$T/other" && ln -s "$T/elsewhere" "$T/titania-pipes-$U" && mkdir -m 777 "$T/titania-share-$U" && env -u XDG_RUNTIME_DIR TMPDIR="$T/other" TITANIA_TEST_HOOKS=1 TITANIA_TEST_TMP="$T" TITANIA_STRICT=1 ../titania pipe.exe | grep -q "PIPE OK" && [ -z "$(find "$T/elsewhere" "$T/titania-share-$U" -mindepth 1)" ] && [ -z "$(find "$T/other" -name "titania-pipes*" -o -name "titania-share*")" ] && [ -d "$T/titania-pipes-$U.1" ] && rm -rf "$T" && echo TMPFB OK'
run_serial "shared (inherited handles, handle lists, named mutexes/sections across processes, abandoned mutexes, 500 and 10000 shared events: wake latency, relay CPU and threads, create/delete churn)" "SHARED OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania shared.exe
if [ -e "$_other/tests/shared.exe" ]; then
    run "shared across architectures (named events/mutexes/semaphores/sections plain, Global\\ and Local\\ both ways, inherited, duplicated, abandoned, a page lock of a dead process)" "SHARED XARCH OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania shared.exe xarch
else skip "shared across architectures" "build the other architecture's test-bins"; fi
run "shared relay start failures (TT_TEST_RELAY_STARTS=1: objects share the one running relay, none unwatched)" "SHARED RELAYFAIL OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TT_TEST_RELAY_STARTS=1 ../titania shared.exe relayfail
run "shared: inherited handles under a descriptor limit of 1024 (bug 269: none arrived, Burn's clean room failed with ERROR_INVALID_HANDLE)" "SHARED LOWFD OK" sh -c 'ulimit -n 1024 && TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 exec ../titania shared.exe lowfd'
run "shared without a liveness token (TT_TEST_NO_TOKEN=5: named objects fail with ERROR_TOO_MANY_OPEN_FILES, no lock, the retry recovers)" "SHARED NOTOKEN OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TT_TEST_NO_TOKEN=5 ../titania shared.exe notoken
run "shared: two creators of one name while the first initialises it (TT_TEST_NS_CREATE_DELAY=300: the second gets the same object and ERROR_ALREADY_EXISTS, nobody hangs)" "SHARED NSRACE OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TT_TEST_NS_CREATE_DELAY=300 ../titania shared.exe nsrace
run "fiber (switching, fiber data, per-fiber FLS, FP state, stacks, deletion)" "FIBER OK" env TITANIA_STRICT=1 ../titania fiber.exe
run "stackalign (i386: builtins, callbacks, fork entered at every esp mod 16)" "STACKALIGN OK" env TITANIA_STRICT=1 ../titania stackalign.exe
# HarfBuzz for this architecture (the runtime loads it at run time; without it the cmap shaper)
case $B in build32) hb_pat='libharfbuzz.so.0 (libc6)' ;; *) hb_pat='libharfbuzz.so.0 (libc6,x86-64)' ;; esac
DW_HB=0; PATH=$PATH:/sbin:/usr/sbin ldconfig -p 2>/dev/null | grep -qF "$hb_pat" && DW_HB=1
par_group dwrite
run "dwrite (system collection, names, matching, faces, tables, loaders, outlines, rasterization, GDI interop, text analyzer, shaping, typography, layouts)" "DWRITE OK" env TITANIA_STRICT=1 TITANIA_TEST_HARFBUZZ=$DW_HB ../titania dwrite.exe
run "dwrite without HarfBuzz (the cmap shaper)" "DWRITE OK" env TITANIA_STRICT=1 TITANIA_DWRITE_NO_HARFBUZZ=1 ../titania dwrite.exe
run "dwrite2 (DirectWrite 1 and 2: font and face metrics, ranges, kerning, vertical glyphs, rendering modes, fallback, color glyph runs, text analyzer 1/2, damaged tables)" "DWRITE2 OK" env TITANIA_STRICT=1 TITANIA_TEST_HARFBUZZ=$DW_HB ../titania dwrite2.exe
run "dwrite3 (DirectWrite 3: factory3, fontset, builder, fontfaceref, fontface3, font3, fontlist1, fontfamily1, collection1, stringlist, downloadqueue, gdiinterop1)" "DWRITE3 OK" env TITANIA_STRICT=1 ../titania dwrite3.exe
par_group ""
run "wic (windowscodecs: factory, streams, palettes, bitmaps, converter exactness, scaler/clipper/flip, PNG/BMP/JPEG round trips, GIF/ICO/TIFF/DDS, metadata queries, component infos)" "WIC OK" env TITANIA_STRICT=1 ../titania wic.exe
run "wic_conf_603 (windowscodecs conformance: IMILBitmap/Scaler, NULL REFGUIDs, IWICComponentFactory, metadata handlers, PropertyBag2, TIFF/GIF encoders, QueryCapability, PNG/ICO/Palette/Stream)" "WIC_CONF_603 OK" env TITANIA_STRICT=1 ../titania wic_conf_603.exe
run "gdiplus (startup, PNG/BMP/JPEG decode from strict streams and files, LockBits, drawing to bitmaps and DIB HDCs, text, codecs, save round trips, NotImplemented where Windows has it)" "GDIPLUS OK" ../titania gdiplus.exe
run "gdiplusext (all 630 exports by name and ordinal, property items, RotateFlip, effects, gradients, pens, containers, image attributes, fonts, string formats, metafiles)" "GDIPLUSEXT OK" ../titania gdiplusext.exe
run "gdiplus order: the builtin by default even with a Wine gdiplus (TITANIA_WINE_DLLS)" "GDIPLUS ORDER 0" env TITANIA_WINE_DLLS="$PWD/$T/gdiplus_wine" ../titania gdiplus_order.exe
run "gdiplus order: TITANIA_GDIPLUS=proton prefers Wine's/Proton's PE gdiplus" "GDIPLUS ORDER 42" env TITANIA_GDIPLUS=proton TITANIA_WINE_DLLS="$PWD/$T/gdiplus_wine" ../titania gdiplus_order.exe
run "gdiplus order: TITANIA_GDIPLUS=builtin forces the builtin" "GDIPLUS ORDER 0" env TITANIA_GDIPLUS=builtin TITANIA_WINE_DLLS="$PWD/$T/gdiplus_wine" ../titania gdiplus_order.exe
run "gdiplus order: the builtin without a Wine gdiplus" "GDIPLUS ORDER 0" env TITANIA_WINE_DLLS="$PWD/$T/gdiplus_none" ../titania gdiplus_order.exe
run "comctl32 (control classes, subclass chains, image lists, ordinals, list view and header, tree view, progress bar, status bar, trackbar, up-down, hot key, tooltips, masked image lists, toolbar, tab control, property sheets and wizards, label editing, insert marks, SysLink, DPA/DSA)" "COMCTL32 OK" env TITANIA_STRICT=1 ../titania comctl32.exe
par_group clipboard
run "user32 resources, menus, accelerators, clipboard, SendNotifyMessage/SendMessageCallback across threads, RegisterHotKey/WM_HOTKEY" "USER32EXT OK" ../titania user32ext.exe
par_group ""
run "ANSI entry points and MFC imports (CharUpperBuffA, DrawState, GrayString, DDE lParams, ...)" "ANSICOMPAT OK" ../titania ansicompat.exe
# (TITANIA_WINE_DLLS: opengl.exe stands for Proton's module that uses the wglWine* dmabuf export, DECISIONS 46)
run "opengl (WGL on EGL: pixel formats, legacy/core/debug contexts, read-back, shared lists, font lists)" "OPENGL OK" env TITANIA_STRICT=1 TITANIA_WINE_DLLS="$PWD/$T" ../titania opengl.exe
run "glu (glu32 imported: strings, projection, tessellator callbacks, quadrics, mipmaps, gluScaleImage, NURBS)" "GLU OK" env TITANIA_STRICT=1 ../titania glu.exe
run "gdifont (face cache: matching, sizes, quality, threads, fallback; glyph metrics; font resources; enumeration; kerning; charsets)" "GDIFONT OK" env TITANIA_STRICT=1 ../titania gdifont.exe
run "gdi32 (DIBs, blits, ROPs, shapes, regions, mapping, paths, alpha, text, window DCs, metafiles)" "GDI OK" ../titania gdi.exe
par_group codepage
run "codepage (legacy code pages: SBCS/DBCS tables, best fit, GetCPInfo, lead bytes)" "CODEPAGE OK" env TITANIA_STRICT=1 ../titania codepage.exe
run "codepage acp (ACP/OEMCP from the system locale, TITANIA_ACP, console code pages)" "CODEPAGE ACP OK" sh -c 'for l in ja-JP:932:932 de-DE:1252:850 ru_RU.UTF-8:1251:866 en-US:1252:437 hi-IN:65001:65001 zh-TW:950:950 sr_RS@latin:1250:852 C:1252:437; do
    loc=${l%%:*}; rest=${l#*:}; a=${rest%%:*}; o=${rest#*:}
    TITANIA_LOCALE=$loc TITANIA_STRICT=1 ../titania codepage.exe acp $a $o | grep -q "CODEPAGE ACP OK" || { echo "wrong for $loc"; exit 1; }; done
    TITANIA_LOCALE=de-DE TITANIA_ACP=932 ../titania codepage.exe acp 932 932 | grep -q "CODEPAGE ACP OK" || { echo "TITANIA_ACP ignored"; exit 1; }
    TITANIA_LOCALE=ja-JP TITANIA_ACP=utf8 ../titania codepage.exe acp 65001 65001 | grep -q "CODEPAGE ACP OK" || { echo "TITANIA_ACP=utf8 ignored"; exit 1; }
    TITANIA_LOCALE=ja-JP TITANIA_ACP=4711 ../titania codepage.exe acp 932 932 2>/dev/null | grep -q "CODEPAGE ACP OK" || { echo "a bad TITANIA_ACP was not ignored"; exit 1; }
    echo CODEPAGE ACP OK'
run "codepage utf8 manifest (activeCodePage UTF-8 makes the ANSI and OEM code page 65001)" "CODEPAGE ACP OK" env TITANIA_LOCALE=ja-JP TITANIA_STRICT=1 ../titania codepage_utf8.exe acp 65001 65001
run "codepage ansi 932 (A functions in Shift-JIS: files, CRT, ini, environment, registry, shlwapi paths, command line)" "CODEPAGE ANSI OK" env TITANIA_LOCALE=ja-JP TITANIA_STRICT=1 ../titania codepage.exe ansi 932 "$(printf '\343\201\202')"
run "codepage ansi 1252 (the same in Windows-1252, user32 character functions)" "CODEPAGE ANSI OK" env TITANIA_LOCALE=de-DE TITANIA_STRICT=1 ../titania codepage.exe ansi 1252 "$(printf '\303\244')"
run "codepage user 1252 (user names in the ANSI code page)" "CODEPAGE USER OK" env TITANIA_LOCALE=de-DE TITANIA_STRICT=1 USER="$(printf 'us\303\244r')" ../titania codepage.exe user 1252
command -v script >/dev/null 2>&1 && run "codepage conwrite (terminal output in console code page 932: a lead byte split over two WriteFile calls, an embedded NUL)" "CONWRITE OK" sh -c 'script -qefc "env TITANIA_LOCALE=ja-JP TITANIA_STRICT=1 ../titania codepage.exe conwrite" /dev/null </dev/null | python3 -c "import sys; d=sys.stdin.buffer.read().replace(b\"\\x1b[6n\", b\"\"); print(\"CONWRITE OK\" if b\"[\\xe3\\x81\\x82]A\\x00B\" in d else repr(d[-60:]))"'
run "codepage editchar (characters typed into an EDIT, plain and under A/W subclasses of A- and W-made controls: 1252, 1251, 932)" "CODEPAGE EDITCHAR OK" sh -c 'for t in de-DE:1252:20ac ru-RU:1251:44f ja-JP:932:3042; do
    loc=${t%%:*}; rest=${t#*:}; TITANIA_LOCALE=$loc TITANIA_STRICT=1 ../titania codepage.exe editchar ${rest%%:*} ${rest#*:} | grep -q "CODEPAGE EDITCHAR OK" || { echo "wrong for $loc"; exit 1; }; done; echo CODEPAGE EDITCHAR OK'
run "codepage awmsg (A/W message translation: SendMessageA/W, PostMessageA, Get/PeekMessageA, DispatchMessageA/W, CallWindowProcA/W, procedure handles, controls: 1252, 1251, 932)" "CODEPAGE AWMSG OK" sh -c 'for t in de-DE:1252:20ac ru-RU:1251:44f ja-JP:932:3042; do
    loc=${t%%:*}; rest=${t#*:}; TITANIA_LOCALE=$loc TITANIA_STRICT=1 ../titania codepage.exe awmsg ${rest%%:*} ${rest#*:} | grep -q "CODEPAGE AWMSG OK" || { echo "wrong for $loc"; exit 1; }; done; echo CODEPAGE AWMSG OK'
par_group ""
run "pathcch (PathCch* path API set)" "PATHCCH OK" env TITANIA_STRICT=1 ../titania pathcch.exe
run "k32conf_584 (GetTempPath, GetOverlappedResult on hEvent, bad LockSemaphore, TEB actctx frames, update handle, faulting DllMain, stack growth, pipe connect and listener restart, HeapLock of a NO_SERIALIZE heap, SetThreadContext without the architecture bit)" "K32CONF OK" env TITANIA_STRICT=1 ../titania k32conf_584.exe
run "followups_589 (stack overflow on a program's stack and a fiber's, alertable GetOverlappedResultEx, activation context frames, names beyond ASCII)" "FOLLOWUPS_589 OK" env TITANIA_STRICT=1 ../titania followups_589.exe
# TITANIA_TICK_MS=15.625: the NtSetTimerResolution checks need a coarse default to see requests change the page's tick
run_serial "threads (sync objects, SRW, CV, TLS, waits)"  "THREADS OK" env TITANIA_TICK_MS=15.625 ../titania threads.exe
run_serial "threads: another process's settings while its handle broker is busy (review 248 R-M1)" "PINFO BUSY OK" env TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=400 ../titania threads.exe pinfo-busy
run_serial "threads: a child stopped from Linux (SIGSTOP) costs no wait and is not changed late" "LINUX STOPPED OK" sh -c '../titania threads.exe linux-stopped | while IFS= read -r l; do
        printf "%s\n" "$l"; set -- $l; case "$1" in STOPME) kill -STOP $2 ;; CONTME) kill -CONT $2 ;; esac; done'
run "files (paths, case-insensitivity, find, CRT)" "FILES OK"   ../titania files.exe part=rest
par_group files_suspended   # the same files: side by side the second one found the first one's lock and ended
run "files suspended 1 (SuspendThread of a thread inside the lock check hangs no other transfer; the first 2.5 s of 5)" "FILES OK" ../titania files.exe part=suspended_io_1
run "files suspended 2 (the same, the other 2.5 s)" "FILES OK" ../titania files.exe part=suspended_io_2
par_group ""
run "files lock spinners (an unlock or a lock conversion lets no other process in between)" "FILES OK" ../titania files.exe part=test_lock_review_fixes
run "files across processes (LockFile ranges, transfers on locked ranges and file ids seen by another process)" "FILES OK" ../titania files.exe part=lock_cross,lock_io,file_ids
run "files truncate read (TRUNCATE_EXISTING without write access is refused, the file keeps its content)" "FILES OK" ../titania files.exe part=truncate_read
run "files ntpaths (NT paths and QueryDosDevice without a listing of all drives and disks; links and drives that come and go)" "FILES NTPATHS OK" env TITANIA_TEST_HOOKS=1 ../titania files.exe ntpaths
run "files far-future and pre-1601 host file times (clamped to the FILETIME range, never negative)" "FILES FARTIME OK" sh -c 'd=$(mktemp -d /dev/shm/tt-fartime.XXXXXX 2>/dev/null || mktemp -d) || exit 1; touch "$d/far" "$d/edge" "$d/old"; touch -m -d @1000000000000 "$d/far" && touch -m -d @910692730085.999999999 "$d/edge" && touch -m -d @-20000000000 "$d/old"; if [ "$(stat -c %Y "$d/far" "$d/old" | tr "\n" " ")" != "1000000000000 -20000000000 " ]; then echo "file system without 64-bit times: FILES FARTIME OK (skipped)"; rm -rf "$d"; exit 0; fi; ../titania files.exe fartime "Z:$d"; R=$?; rm -rf "$d"; exit $R'
run "files syncfail (a flush the disk refuses fails: ERROR_DISK_FULL, STATUS_DISK_FULL)" "FILES SYNCFAIL OK" sh -c 'LD_PRELOAD="$0" ../titania files.exe syncfail 2>tt_syncfail_full.err; R=$?; [ $R = 0 ] || cat tt_syncfail_full.err; rm -f tt_syncfail_full.err; exit $R' "$PWD/$T/syncfail.so"
run "comm (serial ports on a loopback pty: DCB, timeouts, queues, events, overlapped I/O, BuildCommDCB)" "COMM OK" sh -c 'exec env TITANIA_STRICT=1 python3 ../../tests/serial_loop.py "$TITANIA_PREFIX/dosdevices/com7" ../titania comm.exe'
run "cxx (C++ exceptions, std::thread)"             "CXX OK"     ../titania cxx.exe
par_group pfx:registry
run "registry (A/W, enum, RegGetValue, defaults; running processes share changes and notifications, volatile keys, compaction, path rules; access checks, key handles across processes, Low integrity)" "REGISTRY OK" env TITANIA_TEST_HOOKS=1 ../titania registry.exe
run "registry persistence (second process)"        "REGISTRY PERSIST OK" ../titania registry.exe verify
run "registry of a Wine-made prefix (long binary data, Wine's escapes, links, key times; the same once Titania has written the file)" "REGISTRY WINE OK" sh -c 'P=$(mktemp -d) && mkdir "$P/drive_c" && cp ../../tests/wine_hive.reg "$P/system.reg" && export TITANIA_PREFIX="$P" && ../titania registry.exe wine-hive && grep -q "^TITANIA REGISTRY" "$P/system.reg" && ../titania registry.exe wine-hive; r=$?; rm -rf "$P"; exit $r'
run "registry shared between processes (child sees parent, parent sees child, no lost writes)" "REGISTRY SHARE VERIFY OK" sh -c "../titania registry.exe share && ../titania registry.exe share-verify"
run "registry with TITANIA_UAC=1 (access checks: HKLM read-only for the filtered token, HKCU the user's, HKCR placement, privileges)" "REGISTRY UAC OK" env TITANIA_UAC=1 ../titania registry.exe uac
par_group ""
run "sockets (TCP v4/v6, select, UDP, WSAPoll, DNS)" "SOCKETS OK" ../titania sockets.exe
run "async sockets (event select, overlapped/IOCP, AcceptEx/ConnectEx, APCs)" "SOCKASYNC OK" ../titania sockasync.exe
run "message sockets (WSAAsyncSelect, WSAAsyncGetXByY, wsock32 ordinals)" "SOCKMSG OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania sockmsg.exe
run "qwave (qWAVE flows: handles, flow ids, DSCP marking through IP_TOS/IPV6_TCLASS, error codes)" "QWAVE OK" env TITANIA_STRICT=1 ../titania qwave.exe
run "rasapi32 (RAS client without devices or connections: enumeration of every ras.h size and .NET's, dial; the phonebook: entries, subentries, both system phonebooks and named ones, unknown keys kept, malformed files, two writer processes; credentials and dial parameters outside the file; error strings, statistics, Autodial, notification)" "RASAPI32 OK" env TITANIA_STRICT=1 ../titania rasapi32.exe
run "activeds (ADSI helpers: ordinals, memory and strings, per-thread last error, binary encoding, variant arrays, enumerators, no provider for a path)" "ACTIVEDS OK" env TITANIA_STRICT=1 ../titania activeds.exe
run "icu (icu.dll: __cdecl on x86, casing, collation, default time zone)" "ICU OK" env TITANIA_STRICT=1 ../titania icu.exe
run "Winsock follow-ups (shared socket handles, network events, select checks, extension functions)" "SOCKEXT OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sockext.exe
run "\\Device\\Afd ioctls and NT asynchronous I/O (polls, pipes, files, completion ports)" "AFD OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania afd.exe
run "runtime_av_606 (GDI+, D2D1, OpenGL32, AVIFIL32, MF/WASAPI, OLEACC, OLEDB32, NINPUT, INETCOMM runtime crash regressions)" "RUNTIME_AV_606 OK" env PIPEWIRE_REMOTE=titania-no-such-server ../titania runtime_av_606.exe
run "script_task_612 (xmllite invalid char refs & deferred writer encoding, mstask IPersistFile & deferred registration, scrrun IProvideClassInfo, jscript/vbscript IDispatchEx/IVariantChangeType/ITypeInfo/IActiveScriptError)" "SCRIPT_TASK_612 OK" env PIPEWIRE_REMOTE=titania-no-such-server ../titania script_task_612.exe
run "media_misc_618 (DirectMusic port download/band track/audiopath buffer/perf graph/synth sink, qasf asfreader/dmowrapper, qdvd navigator, wmp media/oleobj, devenum PropertyBag byte SAFEARRAY, wmvcore WMCreateWriter)" "MEDIA_MISC_618 OK" env PIPEWIRE_REMOTE=titania-no-such-server ../titania media_misc_618.exe
run "com_task_wmi_619 (taskschd folder paths, wbemdisp MethodSet/Next, wmiutils FTM, sxs ClrGuid, adsldp IADs/LDAP, comsvcs NewMoniker, packager Package_Alt/Ole10Native, scrobj DllInstall/WSC, wshom ProvideClassInfo, msscript OLE control, itss aggregation, wintrust prov_data)" "COM_TASK_WMI_619 OK" env PIPEWIRE_REMOTE=titania-no-such-server ../titania com_task_wmi_619.exe
par_group clipboard
run "sec_crash_620 (secondary Wine conformance crashes: dwrite loaders/ellipsis locale, riched20 GetClipboardData, msi _Storages, wbemprox Win32_Process methods, cross-process clipboard, webservices SOAP 1.1 fault/xmlns, ole32 cross-apt proxy, gdiplus GetDC/CloneBitmapArea/CreateMetafileFromWmfFile)" "SEC_CRASH_620 OK" env PIPEWIRE_REMOTE=titania-no-such-server ../titania sec_crash_620.exe
par_group ""
run "sec_crash_624 (jscript/vbscript IVariantChangeType/caller/reopen/NULL-out/named-items, scrrun DoOpenPipeStream, dxdiagn empty child, dmime Perf2/tracks, devenum cm: PropertyBag)" "SEC_CRASH_624 OK" env PIPEWIRE_REMOTE=titania-no-such-server ../titania sec_crash_624.exe
run "Winsock robustness (bad pointers fail with WSAEFAULT, closesocket ends blocking calls, UDP and ICMP port unreachable)" "SOCKROBUST OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sockrobust.exe
run "Directory change notifications (ReadDirectoryChangesW, FindFirstChangeNotification)" "DIRWATCH OK" ../titania dirwatch.exe
run "Directory change notifications, changes by a native process (created and renamed at once, moved into a new directory, out of the tree and back, queue overflow, many moves out of two directories)" "DIRWATCH EXT OK" python3 -I ../../tests/dirwatch_ext.py ../titania dirwatch.exe
# a host (non-Titania) process with a TCP listener: no owner PID of a connection table may be one (audit2 3.6)
run "IP helper (adapters, interface tables, LUIDs, notifications; DnsQuery against a loopback responder; owners only Titania processes)" "IPHLPAPI OK" sh -c "rm -f iphl-host.ready; python3 -I -c 'import socket,time,sys; s=socket.socket(); s.bind((\"127.0.0.1\",0)); s.listen(1); open(sys.argv[1],\"w\").close(); time.sleep(120)' iphl-host.ready & P=\$!; i=0; until [ -e iphl-host.ready ] || [ \$i -ge 100 ]; do sleep 0.05; i=\$((i+1)); done; env TITANIA_TEST_HOOKS=1 ../titania iphlpapi.exe; R=\$?; kill \$P; rm -f iphl-host.ready; exit \$R"
run "nsi_dns (nsi.dll builtin, iphlpapi NetIO/*2 APIs, dnsapi config/DNS-SD/record-set)" "NSI_DNS OK" env TITANIA_STRICT=1 ../titania nsi_dns.exe
run "netprofm (Network List Manager: networks, connections, connectivity as iphlpapi reports it, connection points, cost)" "NETPROFM OK" ../titania netprofm.exe
run "network carrier (in a network namespace: an adapter without a carrier is down in iphlpapi, absent from SIO_ADDRESS_LIST_QUERY, NLA and NLM; carrier changes fire NotifyAddrChange, SIO_ADDRESS_LIST_CHANGE, NotifyIpInterfaceChange, NLM events)" "NETCARRIER OK" skip="NETCARRIER SKIP" sh ../../tests/netcarrier.sh "$PWD/$B"
# HTTP(S) through libcurl: a local server on a free port (tests/http_server.py)
#@ http
if want http; then
HTTPPORT=$(mktemp); python3 -I tests/http_server.py "$HTTPPORT" ${SRV_LIFE:-120} & HTTPPID=$!
HTTPSPORT=; HTTPSPID=
if command -v openssl >/dev/null; then HTTPSPORT=$(mktemp); python3 -I tests/http_server.py --tls "$HTTPSPORT" ${SRV_LIFE:-120} & HTTPSPID=$!; fi
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [ -s "$HTTPPORT" ] && { [ -z "$HTTPSPORT" ] || [ -s "$HTTPSPORT" ]; } && break; sleep 0.2; done
HTTPSARG=; [ -n "$HTTPSPORT" ] && [ -s "$HTTPSPORT" ] && HTTPSARG=$(cat "$HTTPSPORT")   # empty: the TLS server did not come up (openssl < 3.0), its tests skip
par_group http
run "WinINet (sync/async HTTP, headers, cookies, URLs)" "WININET OK" ../titania wininet.exe "$(cat $HTTPPORT)" ${HTTPSARG:+"$HTTPSARG"}
run "WinHTTP (sync/async callbacks, options, cookies, TLS server certificate)" "WINHTTP OK" ../titania winhttp.exe "$(cat $HTTPPORT)" ${HTTPSARG:+"$HTTPSARG"}
if [ -n "$HTTPSARG" ]; then
run "test_mshtml_https_1440 (Wave 1440: pictures and style sheets of a page over https: no request to a server with an unknown certificate, error instead of load)" "TEST_MSHTML_HTTPS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_mshtml_https_1440.exe "$HTTPSARG"
run "test_winhttprequest_redirect_1440 (Wave 1440: WinHttpRequest does not follow a redirect from https to http unless Option(EnableHttpsToHttpRedirects) says so)" "TEST_WINHTTPREQUEST_REDIRECT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_winhttprequest_redirect_1440.exe "$HTTPSARG"
else skip "test_mshtml_https_1440, test_winhttprequest_redirect_1440" "no openssl command (3.0+) for the test server"; fi
run "wave_1353_heap_web_mailslot_siblings (Wave 1353: Pass-5C GlobalReAlloc/LocalReAlloc MEM_BUSY+SEH, Pass-4B KeyedEvent alertable APC, Pass-5D WinINet TLS/guards + WinHTTP CONNECTION_INFO)" "WAVE_1353_HEAP_WEB_MAILSLOT_SIBLINGS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1353_heap_web_mailslot_siblings.exe "$(cat $HTTPPORT)" ${HTTPSARG:+"$HTTPSARG"}
par_group ""
run "WinHTTP WebSockets (upgrade, frames, fragments, close handshake, async) against an in-test loopback server" "WINHTTPWS OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania winhttpws.exe
if command -v openssl >/dev/null && ldconfig -p | grep -q 'libssl\.so'; then
    WSSPORT=$(mktemp -u); python3 -I tests/wss_keys.py "$WSSPORT" ${SRV_LIFE:-60} & WSSPID=$!
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [ -s "$WSSPORT" ] && break; sleep 0.2; done
    run "test_winhttpws_keys_1440 (WinHTTP WebSockets over TLS 1.3 while the server changes its keys: a flood of KeyUpdates holds up no sender, a KeyUpdate answered beside a blocked sender)" "TEST_WINHTTPWS_KEYS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_winhttpws_keys_1440.exe $(cat "$WSSPORT")
    par_defer "kill $WSSPID 2>/dev/null; rm -f '$WSSPORT'"
else skip "test_winhttpws_keys_1440" "no openssl command or libssl for the test server"; fi
run "test_http_curl_share_mt_1440 (8 threads of WinHTTP and WinINet requests on one session: libcurl shares neither connections nor cookies between threads, keep-alive, cookies per host, path and redirect, a failure after the send, idle connections closed with the session)" "TEST_HTTP_CURL_SHARE_MT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_curl_share_mt_1440.exe
run "test_http_curl_share_mt_1440 nopsl (cookies for a public suffix without the list libcurl uses: the built-in rule)" "TEST_HTTP_CURL_SHARE_MT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_NO_PSL=1 ../titania test_http_curl_share_mt_1440.exe nopsl
run "test_http_cookies_1440 (WinHTTP and WinINet cookies as recorded on Windows: dates, length of the Cookie line, hosts without a dot, ImportCookieFile and ExportCookieFile, IsDomainLegalCookieDomain, redirects to another origin)" "TEST_HTTP_COOKIES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_cookies_1440.exe
MSXTLS=; MSXTLSPID=
if command -v openssl >/dev/null; then
    MSXTLS=$(mktemp); python3 -I tests/tls_echo.py "$MSXTLS" ${SRV_LIFE:-60} & MSXTLSPID=$!
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do [ -s "$MSXTLS" ] && break; sleep 0.2; done
fi
par_group http
run "msxml (DOM on libxml2: parse, XPath, edit, save, errors, properties, DTD validation, XSLT, XMLHTTP)" "MSXML OK" env TITANIA_STRICT=1 ../titania msxml.exe "$(cat $HTTPPORT)" ${MSXTLS:+"$(cat $MSXTLS)"}
par_group ""
[ -n "$MSXTLSPID" ] && par_defer "kill $MSXTLSPID 2>/dev/null"
[ -n "$MSXTLS" ] && par_defer "rm -f '$MSXTLS'"
par_defer "kill $HTTPPID 2>/dev/null; rm -f '$HTTPPORT'"
[ -n "$HTTPSPID" ] && par_defer "kill $HTTPSPID 2>/dev/null; rm -f '$HTTPSPORT'"
fi
#@ http
#@ tls
if want tls; then
# TLS through SSPI/Schannel (OpenSSL): a local TLS echo server with a fresh self-signed certificate
if command -v openssl >/dev/null; then
    TLSPORT=$(mktemp); TLSCHAIN=$(mktemp); python3 -I tests/tls_echo.py "$TLSPORT" ${SRV_LIFE:-60} "$TLSCHAIN" & TLSPID=$!
    for i in $(seq 1 25); do [ -s "$TLSPORT" ] && [ -s "$TLSCHAIN" ] && break; sleep 0.2; done
    run "Schannel (SSPI TLS client: handshake, stream messages, certificates)" "SCHANNEL OK" ../titania schannel.exe "$(cat $TLSPORT)" "$(cat $TLSCHAIN)"
    par_defer "kill $TLSPID 2>/dev/null; rm -f '$TLSPORT' '$TLSCHAIN'"
else skip schannel "no openssl command for the test certificate"; fi
# https that one thread reads while another writes; the server talks to libssl itself (KeyUpdate, renegotiation)
if command -v openssl >/dev/null && python3 -I -c 'import ctypes.util,sys; sys.exit(not ctypes.util.find_library("ssl"))'; then
    DUPPORT=$(mktemp -u); DUPCERT=$(mktemp); python3 -I tests/tls_duplex.py "$DUPPORT" "$DUPCERT" ${SRV_LIFE:-60} & DUPPID=$!
    for i in $(seq 1 25); do [ -s "$DUPPORT" ] && break; sleep 0.2; done
    run "test_ws_tls_duplex_1440 (Wave 1440: a webservices https channel read and written by two threads at once, KeyUpdate and renegotiation, abort/close/timeout with a blocked writer, responses in one piece)" "test_ws_tls_duplex_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_tls_duplex_1440.exe $(cat "$DUPPORT") "$DUPCERT"
    run "test_winhttprequest_protocols_1440 (Wave 1440: WinHttpRequest hands Option(SecureProtocols) to WinHTTP)" "TEST_WINHTTPREQUEST_PROTOCOLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_winhttprequest_protocols_1440.exe $(cat "$DUPPORT")
    run "test_ws_security_1440 tls (Wave 1440: webservices SSL binding over https: the certificate and protocol properties, header authentication beside it, the templates)" "TEST_WS_SECURITY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_security_1440.exe $(cat "$DUPPORT") "$DUPCERT"
    run "test_ldap_shared_1440 tls keys (Wave 1440: a search, ldap_unbind and a large request at a TLS server that sends KeyUpdates without a pause or takes no answers)" "test_ldap_shared_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ldap_shared_1440.exe $(cut -d' ' -f1 "$DUPPORT") 0
    run "test_ldap_shared_1440 tls full (Wave 1440: ldap_unbind does not wait for a TLS server that has stopped reading)" "test_ldap_shared_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ldap_shared_1440.exe $(cut -d' ' -f1 "$DUPPORT") 1
    run "test_ldap_shared_1440 tls callback (Wave 1440: calls of the certificate callback on the session itself, nothing plain goes into the handshake)" "test_ldap_shared_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ldap_shared_1440.exe $(cut -d' ' -f1 "$DUPPORT") 2
    run "test_ldap_shared_1440 tls tickets (Wave 1440: threads that share an LDAP session over TLS 1.3, KeyUpdates beside a large request)" "test_ldap_shared_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ldap_shared_1440.exe $(cut -d' ' -f1 "$DUPPORT") 3
    run "test_ldap_rows_1440 tls (Wave 1440: a lost TLS or StartTLS connection of an LDAP session never goes on in clear text; ldap_stop_tls_s and a StartTLS without a server: the recorded Windows 11 answers, call by call and on the wire)" "test_ldap_rows_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ldap_rows_1440.exe $(cut -d' ' -f1 "$DUPPORT")
    run "test_ldap_rows_1440 limit tls (Wave 1440: ldap_stop_tls_s and a server that neither answers nor closes: no clear text)" "test_ldap_rows_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_LDAP_STARTTLS_MS=1500 ../titania test_ldap_rows_1440.exe limit $(cut -d' ' -f1 "$DUPPORT")
    par_defer "kill $DUPPID 2>/dev/null; rm -f '$DUPPORT' '$DUPCERT'"
else skip "test_ws_tls_duplex_1440, test_ws_security_1440 tls, test_winhttprequest_protocols_1440, test_ldap_shared_1440 tls, test_ldap_rows_1440 tls" "no openssl command or libssl for the test server"; fi
# https servers with certificates of one test CA: good, revoked, without a list, with a list that nobody serves
if command -v openssl >/dev/null; then
    REVPORT=$(mktemp); REVCA=$(mktemp); python3 -I tests/revocation_server.py "$REVPORT" "$REVCA" ${SRV_LIFE:-60} & REVPID=$!
    for i in $(seq 1 25); do [ -s "$REVPORT" ] && break; sleep 0.2; done
    run "test_tls_revocation_1440 (Wave 1440: the certificate revocation check of WinHTTP and WinHttpRequest: a server with a revoked certificate gets no request)" "TEST_TLS_REVOCATION_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tls_revocation_1440.exe "$REVCA" $(cat "$REVPORT")
    run "test_tls_1440 revoke (Wave 1440: the SCH_CRED_REVOCATION_CHECK_* flags of Schannel)" "TEST_TLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tls_1440.exe revoke "$REVCA" $(cat "$REVPORT")
    par_defer "kill $REVPID 2>/dev/null; rm -f '$REVPORT' '$REVCA'"
else skip "test_tls_revocation_1440, test_tls_1440 revoke" "no openssl command for the test certificates"; fi
fi
#@ tls
# Authenticode: a copy of hello.exe signed with a throwaway certificate, one with a changed byte
#@ authenticode
if want authenticode; then
if command -v openssl >/dev/null && python3 -I tests/authenticode_sign.py $T/hello.exe $T/signed.exe 2>/dev/null; then
    python3 -I -c "import sys; d=bytearray(open(sys.argv[1],'rb').read()); d[0x400]^=1; open(sys.argv[2],'wb').write(d)" $T/signed.exe $T/tampered.exe
    # timestamped copies (RFC 3161, countersignature now / in two days / broken) and one whose signer names a listed root as issuer
    for k in ts:rfc3161 tsl:legacy tsfut:legacy-future tsbad:legacy-bad tsnoeku:legacy-noeku tsraw:legacy-raw tsrawbad:legacy-raw-bad tsrawexp:legacy-raw-expired tsrawexpbad:legacy-raw-expired-bad; do python3 -I tests/authenticode_sign.py $T/hello.exe $T/signed_${k%%:*}.exe --timestamp ${k#*:} 2>/dev/null; done
    python3 -I tests/crypt32_trust_fixtures.py fetch3_root $T/fetch3_root.der && python3 -I tests/authenticode_sign.py $T/hello.exe $T/signed_fake.exe --issuer-der $T/fetch3_root.der 2>/dev/null
    par_group authenticode
    run "Authenticode (WinVerifyTrust, CryptQueryObject, signer info)" "AUTHENTICODE OK" env TITANIA_STRICT=1 ../titania authenticode.exe signed.exe tampered.exe hello.exe
    if python3 -I tests/authenticode_pkg.py $T 2>/dev/null; then
        run "Authenticode of Windows Installer packages and cabinets (stream digest, extended signature, cabinet reserve; the signer's chain)" "AUTHENTICODE PKG OK" env TITANIA_STRICT=1 ../titania authenticode.exe pkg
    else echo "  FAIL  authenticode packages: tests/authenticode_pkg.py"; fail=$((fail+1)); fi
    par_group ""
else skip authenticode "no openssl command to sign the test program"; fi
fi
#@ authenticode
# avrt (MMCSS): no rtkit/portal reachable, then against a fake rtkit/portal with no realtime/nice limits of
# its own (prlimit), so every request goes over D-Bus; the RLIMIT_RTTIME demotion needs RLIMIT_RTPRIO > 0
run_serial "avrt (MMCSS: task names/indexes, handles, error codes, SystemResponsiveness, registry tasks, thread ordering groups; Linux scheduling within this process's limits)" "AVRT OK" \
    env DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent TITANIA_STRICT=1 ../titania avrt.exe
if command -v prlimit >/dev/null && have_dbus; then
    for m in rtkit portal refuse; do
        # rtkit lives on the system bus: the private bus stands in for it, and no session bus (no real portal)
        sys='DBUS_SYSTEM_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent'
        [ $m = portal ] && sys=DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent
        L=$PWD/$B/rtkit-$m.log; rm -f "$L"
        run "avrt through a fake $m (MakeThreadRealtime/HighPriority requests, RLIMIT_RTTIME)" "AVRT BROKER OK" dbus-run-session -- sh -c \
            "python3 -I ../../tests/fake_rtkit.py $m '$L' >/dev/null 2>&1 & P=\$!; i=0; while [ ! -e '$L' ] && [ \$i -lt 50 ]; do sleep 0.1; i=\$((i+1)); done; $sys TITANIA_TEST_RTKIT_LOG='$L' TITANIA_STRICT=1 prlimit --rtprio=0 --nice=0 ../titania avrt.exe $m; R=\$?; kill \$P; exit \$R"
    done
else skip "avrt through a fake rtkit/portal" "dbus-run-session, prlimit or python3-dbus/gi missing"; fi
if [ "$(ulimit -r)" != 0 ]; then
    run_serial "avrt: a realtime thread that never sleeps is demoted at RLIMIT_RTTIME, the process lives" "AVRT XCPU OK" \
        env DBUS_SYSTEM_BUS_ADDRESS=unix:path=/nonexistent DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent ../titania avrt.exe xcpu
else skip "avrt RLIMIT_RTTIME demotion" "RLIMIT_RTPRIO is 0 (needs a realtime group or CAP_SYS_NICE)"; fi
# audio: WASAPI into PipeWire (Titania's only sound server). Without a reachable server a private one
# is started (tests/pipewire/server.conf: a null sink on the dummy driver, WirePlumber's "policy"
# profile, no hardware); the sink's monitor is recorded to prove the tone actually arrived
#@ audio
if want audio; then
par_serial_begin
pw_up() { pw-cli info 0 >/dev/null 2>&1; }
if ! pw_up && command -v pipewire >/dev/null && command -v wireplumber >/dev/null; then pw_private_start; fi
if pw_up && command -v pw-record >/dev/null && command -v wpctl >/dev/null; then
    # the default sink's monitor, pinned: a stream without a target would follow the default source the tests add
    sink=$(pw-metadata -n default 0 default.audio.sink 2>/dev/null | sed -n 's/.*"name":"\([^"]*\)".*/\1/p' | head -1)
    rm -f "$B/audio-capture.raw"
    pw-record --target "$sink" -P '{ stream.capture.sink = true node.dont-reconnect = true }' --raw --format s16 --rate 48000 --channels 2 - \
        2>/dev/null >"$B/audio-capture.raw" & REC=$!
    # (once it records: a kill right after the fork can be lost, and the wait below never ended when no test ran in between)
    i=0; until [ -s "$B/audio-capture.raw" ] || [ $i -ge 50 ]; do sleep 0.1; i=$((i+1)); done
    pwq=$(pw-metadata -n settings 0 clock.min-quantum 2>/dev/null | sed -n "s/.*value:'\([0-9]*\)'.*/\1/p" | head -1)
    # the granted quantum is checked against the server's clock.min-quantum; after an hour of host suspend: QPC positions
    run "audio on PipeWire (render, capture, loopback, endpoint volume, sessions, hotplug, low latency)" "AUDIO DEVICES OK" \
        env TITANIA_TEST_PW_MIN_QUANTUM=${pwq:-32} TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 sh ../../tests/audio_devices.sh ../titania audio.exe
    kill $REC 2>/dev/null; wait $REC 2>/dev/null
    run "midi on the server (onsets keep the spacing they were sent with, whatever the server's quantum)" "MIDI OK" env TITANIA_STRICT=1 TITANIA_MIDI_SYNTH=builtin TITANIA_MIDI_DUMP=midi_dump_srv.wav sh ../../tests/audio_devices.sh --mic-only ../titania midi.exe jitter
    run "winmm on the server (waveOut on the default sink, waveIn records a test source)" "AUDIO DEVICES OK" env TITANIA_STRICT=1 sh ../../tests/audio_devices.sh --mic-only ../titania winmm.exe
    run "audio reached the sink (monitor capture has the tone)" "TONE OK" python3 -I ../../tests/tone_check.py ../audio-capture.raw
else
    skip "audio on PipeWire" "no PipeWire server, and pipewire/wireplumber/pw-record/wpctl missing to start one"
    run "audio (null endpoint, no sound server)" "AUDIO OK" env TITANIA_AUDIO=null TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 ../titania audio.exe
fi
# no server at all (headless): one log line, then the null endpoint; the program still runs
run "audio: no PipeWire server -> null endpoint" "null endpoint" \
    env PIPEWIRE_REMOTE=titania-no-such-server ../titania audio.exe
# a server that accepts the connection and never answers (bug: 4 s stall in the first MMDevAPI call, then
# success with no devices and no log line): the null endpoint, at most ~2 s later than without a server
# (started and ended by the test itself, once it listens: a signal right after the fork can be lost, and the wait for it took 600 s)
run_serial "audio: a PipeWire server that never answers -> null endpoint within the 2 s deadline" "HUNG SERVER OK" sh -c '
    d=$(mktemp -d) || exit 1; python3 -I -c "import socket, sys, time; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(16); time.sleep(600)" "$d/sock" & p=$!
    i=0; until [ -S "$d/sock" ] || [ $i -ge 100 ]; do sleep 0.1; i=$((i+1)); done
    t0=$(date +%s%N); TITANIA_AUDIO=null ../titania audio.exe >/dev/null 2>&1; t1=$(date +%s%N)
    out=$(PIPEWIRE_REMOTE="$d/sock" ../titania audio.exe 2>&1); t2=$(date +%s%N)
    kill $p; wait $p 2>/dev/null; rm -rf "$d"
    extra=$(( (t2 - t1 - (t1 - t0)) / 1000000 )); printf "%s\n" "$out" | grep "audio:"; echo "the hung server cost $extra ms"
    case "$out" in *"does not answer; using the null endpoint"*"AUDIO OK"*) [ $extra -lt 3500 ] && echo "HUNG SERVER OK" ;; esac'
run "audio: TITANIA_AUDIO=null -> null endpoint without connecting" "AUDIO OK" env TITANIA_AUDIO=null PIPEWIRE_REMOTE=titania-no-such-server ../titania audio.exe
run_serial "audio quantum pacing (q=1024/512/768/2048/256, 48k/44.1k, low-latency, exclusive, immediate drain, zero underruns)" "AUDIO QUANTUM OK" \
    env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 PIPEWIRE_REMOTE=titania-no-such-server ../titania audio.exe quantum
run "mmdevapi (ActivateAudioInterfaceAsync, DllGetClassObject, IMMDeviceActivator, winmm driver entry points; ksuser; MediaDevice ids, selectors, events)" "MMDEVAPI OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania mmdevapi.exe
MMDP=$PWD/$B/mmdevapi-prefix; rm -rf "$MMDP"   # its own store: the run above deletes and rewrites the same endpoint key
run "mmdevapi: MMDevices endpoint store with a live backend (stale endpoints NOTPRESENT, written by an unelevated process)" "MMDEVAPI REGISTRY OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 PIPEWIRE_REMOTE=titania-no-such-server TITANIA_PREFIX="$MMDP" ../titania mmdevapi.exe registry
# the default source changes only on the private server: the desktop's default device is never touched
if [ -n "$PW_DIR" ] && command -v wpctl >/dev/null && command -v pw-cli >/dev/null; then
    run "mmdevapi: DefaultAudioCaptureDeviceChanged follows the server's default source" "MMDEVAPI DEFCHANGE OK" env TITANIA_STRICT=1 PIPEWIRE_REMOTE="$PW_DIR/pipewire-0" sh ../../tests/audio_default.sh ../titania mmdevapi.exe defchange
else skip "mmdevapi: DefaultAudioCaptureDeviceChanged" "needs the private PipeWire server (no server reachable, pipewire and wireplumber installed)"; fi
par_serial_end
fi
#@ audio
par_serial_begin   # (fake_pad gives the program 0.5 s; in the pool it misses that, cause unknown)
run "xinput (evdev mapping, hotplug, rumble, two layouts)" "XINPUT OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; FAKE_PAD_32=$PAD32 python3 -I ../../tests/fake_pad.py \"\$D\" & TITANIA_INPUT_DIR=\"\$D\" ../titania xinput.exe; R=\$?; wait; exit \$R"
par_serial_end
run_serial "xusb (XUSB interface of XInput pads: enumeration, containers, IOCTL_XUSB_*, waits, unplug)" "XUSB OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; : >\"\$D/log\"; FAKE_PAD_32=$PAD32 python3 -I ../../tests/fake_xusb.py \"\$D\" 60 >\"\$D/log\" 2>&1 & i=0; until grep -q 'FAKE XUSB READY' \"\$D/log\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_INPUT_DIR=\"\$D/input\" TITANIA_HID_ROOT=\"\$D/hid\" ../titania xusb.exe; R=\$?; wait; exit \$R"
run "dinput (DirectInput 8/7: keyboard and mouse via SendInput, a synthetic flight stick, force feedback)" "DINPUT OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; FAKE_PAD_32=$PAD32 python3 -I ../../tests/fake_joy.py \"\$D\" & TITANIA_STRICT=1 TITANIA_INPUT_DIR=\"\$D\" ../titania dinput.exe; R=\$?; wait; exit \$R"
run "dinput stress (Acquire/Unacquire/Poll/GetDeviceState on 4 threads while the stick streams and unplugs: no lock-order deadlock)" "DINPUT STRESS OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; FAKE_PAD_32=$PAD32 python3 -I ../../tests/fake_joy.py \"\$D\" stress & TITANIA_STRICT=1 TITANIA_INPUT_DIR=\"\$D\" ../titania dinput.exe stress; R=\$?; wait; exit \$R"
run "dinput gap (the pad unplugs between Acquire's controller read and its lock: DIERR_INPUTLOST, not frozen data)" "DINPUT GAP OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; FAKE_PAD_32=$PAD32 python3 -I ../../tests/fake_joy.py \"\$D\" stress & TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_INPUT_DIR=\"\$D\" ../titania dinput.exe gap; R=\$?; wait; exit \$R"
run_serial "hid (setupapi/cfgmgr32 device tree, hid.dll HidD/HidP, report I/O, hotplug notifications)" "HID OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; : >\"\$D/log\"; python3 -I ../../tests/fake_hid.py \"\$D\" 60 >\"\$D/log\" 2>&1 & i=0; until grep -q 'FAKE HID READY' \"\$D/log\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; TITANIA_STRICT=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT=\"\$D\" ../titania hid.exe; R=\$?; wait; exit \$R"
DRMDIR=$(mktemp -d) && python3 -I tests/fake_drm.py "$DRMDIR" >/dev/null
run "display (EnumDisplayDevices, monitor/adapter devices with EDID, QueryDisplayConfig, DisplayConfigGetDeviceInfo)" "DISPLAY OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DRM_ROOT="$DRMDIR" ../titania display.exe
run "dxcore (dxcore.dll IDXCoreAdapterFactory/List/Adapter, gdi32/win32u D3DKMT adapter/query/occlusion/limit/statistics)" "DXCORE OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DRM_ROOT="$DRMDIR" ../titania dxcore.exe
run "dxcore multi (multi-GPU fake DRM: D3DKMTEnumAdapters/2, OpenAdapterFromDeviceName, IDXCoreAdapterList::Sort MinimumPower/HighPerformance)" "DXCORE MULTI OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"$D\"" EXIT; mkdir -p "$D/devices/pci0000:00/0000:00:02.0" "$D/devices/pci0000:00/0000:03:00.0" "$D/card0" "$D/card1"; for f in "vendor:0x8086" "device:0x9a49" "subsystem_vendor:0x8086" "subsystem_device:0x0001" "revision:0x01" "class:0x030000"; do printf "%s\n" "${f#*:}" > "$D/devices/pci0000:00/0000:00:02.0/${f%%:*}"; done; for f in "vendor:0x1002" "device:0x744c" "subsystem_vendor:0x1002" "subsystem_device:0x0e3a" "revision:0xc8" "class:0x030000" "mem_info_vram_total:8589934592" "mem_info_vram_used:67108864"; do printf "%s\n" "${f#*:}" > "$D/devices/pci0000:00/0000:03:00.0/${f%%:*}"; done; ln -s "$D/devices/pci0000:00/0000:00:02.0" "$D/card0/device"; ln -s "$D/devices/pci0000:00/0000:03:00.0" "$D/card1/device"; env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D" ../titania dxcore.exe multi'
run_serial "dwm (vblank timing headless: DwmFlush, DwmGetCompositionTimingInfo, D3DKMTGetScanLine/WaitForVerticalBlankEvent, injected feedback)" "DWM OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_DRM_ROOT="$DRMDIR" ../titania dwm.exe
run_serial "dwm with CLOCK_BOOTTIME behind CLOCK_MONOTONIC (a time namespace: qpcVBlank never ahead of QPC; bug: clamped bias, 5 s ahead)" "DWM OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_SUSPEND_OFFSET_MS=-5000 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_DRM_ROOT="$DRMDIR" ../titania dwm.exe
run_serial "dwm resume (a simulated host resume while pacing on vblanks: the grid follows QPC's jump, no stall, cRefresh does not jump, feedback in QPC time)" "DWM RESUME OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_SUSPEND_OFFSET_MS=600000@1500 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_DRM_ROOT="$DRMDIR" ../titania dwm.exe resume
run_serial "dwm resume with slow clock reads and without the tick updater (a simulated host resume while pacing on vblanks: the grid follows QPC's jump, no stall, cRefresh does not jump, feedback in QPC time)" "DWM RESUME OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_SLOW_CLOCK_US=3 TITANIA_TEST_NO_TICK_UPDATER=1 TITANIA_TEST_SUSPEND_OFFSET_MS=600000@1500 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_DRM_ROOT="$DRMDIR" ../titania dwm.exe resume
run_serial "pace (commit pacing of GDI frames: the queueing logic on synthetic times, hook misuse, a window without a compositor)" "PACE OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania pace.exe
# a real kernel HID device through /dev/uhid (HIDIOC* feature/input/output reports); needs access to
# /dev/uhid and to the hidraw node it makes (setup in tests/uhid_dev.py)
if [ -w /dev/uhid ]; then
    par_serial_begin
    run "hid on a uhid kernel device (feature, input and output reports via hidraw)" "HID UHID OK" sh -c "python3 -I ../../tests/uhid_dev.py 20 >../uhid-dev.log 2>&1 & sleep 0.5; ../titania hid.exe uhid; R=\$?; wait; exit \$R"
    par_serial_end
else skip "hid on a uhid kernel device" "/dev/uhid not writable"; fi
# a real kernel pad through /dev/uinput (evdev ioctls, udev hotplug, FF upload); needs
# write access to /dev/uinput, e.g. `sudo setfacl -m u:$USER:rw /dev/uinput`
if [ -w /dev/uinput ]; then
    par_serial_begin
    run "xinput on a uinput kernel pad (hotplug, ioctls, rumble)" "XINPUT UINPUT OK" sh -c "python3 -I ../../tests/uinput_pad.py 20 >../uinput-pad.log 2>&1 & ../titania xinput.exe uinput; R=\$?; wait; exit \$R"
    run "uinput pad received the rumble (strong=40000 weak=20000)" "UINPUT RUMBLE play strong=40000 weak=20000" cat ../uinput-pad.log
    par_serial_end
else skip "xinput on a uinput kernel pad" "/dev/uinput not writable"; fi
if [ "$B" = build32 ]; then
    run "seh32 (fs:[0] frames: access violations, integer, x87 and SSE faults, RaiseException)" "SEH32 OK" env -u TITANIA_DEBUG TITANIA_TEST_HOOKS=1 ../titania seh32.exe
    run "seh32: TITANIA_DEBUG delay-load, C++ and Delphi dispatch diagnostics" "SEH32 DIAG OK" env TITANIA_DEBUG=1 ../titania seh32.exe diagdbg
elif [ -f $T/seh.exe ]; then
    run "seh (__try/__except/__finally, HW faults, dynamic function tables)" "SEH OK" env -u TITANIA_DEBUG TITANIA_TEST_HOOKS=1 ../titania seh.exe
    run "seh: TITANIA_DEBUG delay-load, C++ and Delphi dispatch diagnostics" "SEH DIAG OK" env TITANIA_DEBUG=1 ../titania seh.exe diagdbg
else skip seh "no clang"; fi

echo "== window manager & Vulkan (headless)"
run "window (classes, messages, timers, SendMessage)" "WINDOW OK" env WAYLAND_DISPLAY=titania-none-$$ ../titania window.exe
run "user32 struct sizes (SystemParametersInfo cbSize structs, GetMonitorInfo, DEVMODE, DISPLAY_DEVICE, WINDOWINFO, TITLEBARINFO, CURSORINFO, MENUITEMINFO old/new, MENUINFO, CHANGEFILTERSTRUCT: accepted sizes, guard bytes, wrong sizes)" "USER32SIZES OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user32sizes.exe
run "ddraw (DirectDraw: modes, flip chains, Lock, Blt/BltFast with colour keys, stretch, mirror, 8-bit palettes, GetDC, clippers, lost surfaces, flip pacing; headless)" "DDRAW OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ddraw.exe
run "d3drm (d3drm.dll: all 20 color/vector/quaternion/matrix math exports, Direct3DRMCreate, COM scene graph, frames/meshes/lights/materials/devices/viewports/animations)" "D3DRM OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania d3drm.exe
cp "$T/ddraw.exe" "$T/ddwrap/" && run "ddraw Direct3D shells (IDirect3D3/7, a device, IDirect3DTexture/2 and their Loads, only for a native ddraw.dll wrapping the builtin: d7vk)" "DDRAW SHELLS OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ddwrap/ddraw.exe wrap
cp "$T/ddraw.exe" "$T/ddwrap_other/" && run "ddraw: no Direct3D shells for another ddraw.dll wrapper (not d7vk)" "DDRAW OTHER WRAPPER OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ddwrap_other/ddraw.exe wrapother
run "wlhints (GetCursorPos/SetCursorPos/ClipCursor: clamping, WM_MOUSEMOVE, no raw input; WM_SETICON/WM_GETICON)" "WLHINTS OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe
long_token=$(printf 'x%.0s' $(seq 600))
run "wlhints startup token (XDG_ACTIVATION_TOKEN taken once, hidden from Windows, handed to a child)" "WLHINTS OK" env WAYLAND_DISPLAY=titania-none-$$ XDG_ACTIVATION_TOKEN=test-token TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe startup 1
run "wlhints startup token: empty and 600-byte tokens are none" "WLHINTS OK" sh -c "env WAYLAND_DISPLAY=titania-none-$$ XDG_ACTIVATION_TOKEN= TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe startup 0 && env WAYLAND_DISPLAY=titania-none-$$ XDG_ACTIVATION_TOKEN=$long_token TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe startup 0"
run "dpi (awareness contexts: process/thread/window, SetParent mixing, per-DPI metrics and frames, monitor DPI, points)" "DPI OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania dpi.exe
run "dpi manifest <dpiAwareness> list (PerMonitorV2 wins over dpiAware; set before the program runs)" "DPI MANIFEST OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania dpi_pm.exe pm
run "dpi manifest <dpiAware> only (system aware)" "DPI MANIFEST OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania dpi_sys.exe sys
run "msgqueue (GetQueueStatus, PM_QS_* and hWnd filters, posted/input/paint/timer order, MsgWaitForMultipleObjectsEx, WaitMessage)" "MSGQUEUE OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania msgqueue.exe
run_serial "msgqueue send stress (cross-thread SendMessage vs PeekMessage + MsgWaitForMultipleObjects on one CPU: no stall)" "MSGQUEUE OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 taskset -c 0 ../titania msgqueue.exe sendstress
run "xwindow (session-wide HWNDs: another process's window queried, stale handles rejected; messages, Find/Enum, SetParent/SetWindowPos across processes; SendMessage deadlock and timeouts; dmabuf feedback tranches, modifier choice)" "XWINDOW OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania xwindow.exe
run "parallel test runner pool (par_run.py: jobs side by side, isolation, waits for nothing, prefix template, queued environment)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh pool
run "parallel test runner groups (order inside a group, shared prefixes, BRE markers, failure reports, the time limit ends the whole group)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh groups
run "parallel test runner limit (an entry ends within 5 s: the list and the verdict, 3 jobs)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh limit
run "parallel test runner limit1 (the same with 1 job; tests/long_entries.txt)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh limit1
run "parallel test runner limit_early (an entry is looked at from its start)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh limit_early
run "parallel test runner verdicts (exit code, FAIL lines, crash, timeout and SKIP give one verdict in run and in par_run.py)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh verdicts
run "parallel test runner end (the summary, its list of skips and the exit code)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh end
run "parallel test runner filter (TITANIA_TEST_ONLY selects what grep -E does)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh filter
run "parallel test runner sandbox (tests/sandbox.sh: writable paths, network, buses, refusals; no core dumps)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh sandbox
run "parallel test runner start (run_tests.sh refuses arguments and unsafe surroundings, cleans up, makes the prefix template)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh start
run "parallel test runner refuse (the scripts that start Titania ask for a sandbox first; diff_run.py)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh refuse
run "parallel test runner corpus_sh (gen/corpus.sh: its sandbox and the prefixes it refuses)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh corpus_sh
run "parallel test runner sockets (live_lists.sh, run_san.sh, run_oracle.py have no network and no session; missing build directories; rm_prefixes)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh sockets
run "parallel test runner makefile (TEST_JOBS from -j, JOBS and the environment)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh makefile
run "parallel test runner affected (affected.py and its map against the run lines, markers, programs that never run)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh affected
run "parallel test runner maps (affected.py selects this test for shell scripts and run_oracle.py)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh maps
run "parallel test runner script_cases (cases and alone of tests/in_sandbox.sh; each case of a script has an entry)" "PAR RUNNER OK" sh ../../tests/par_runner_test.sh script_cases
run "vkinfo (vulkan-1.dll bridge)"                     "VKINFO OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 ../titania vkinfo.exe   # after an hour of host suspend: calibrated QPC timestamps
run "vkinfo with CLOCK_BOOTTIME behind CLOCK_MONOTONIC (a time namespace: calibrated QPC timestamps between two QPC reads; bug: 5 s ahead)" "VKINFO OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_SUSPEND_OFFSET_MS=-5000 ../titania vkinfo.exe
run_serial "vkinfo suspend-init (SuspendThread inside a static's first initialisation, then the suspender uses it)" "VKINFO SUSPEND OK" env WAYLAND_DISPLAY=titania-none-$$ ../titania vkinfo.exe suspend-init
run_serial "vkinfo resume (calibrated QPC timestamps across a simulated host resume: never behind, ahead or backwards)" "VKINFO RESUME OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_SUSPEND_OFFSET_MS=600000@3000 ../titania vkinfo.exe resume
run_serial "vkinfo resume without the tick updater, slow clock reads" "VKINFO RESUME OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_NO_TICK_UPDATER=1 TITANIA_TEST_SLOW_CLOCK_US=3 TITANIA_TEST_SUSPEND_OFFSET_MS=600000@3000 ../titania vkinfo.exe resume
run "nonclient (frames and WM_NCCALCSIZE, hit-testing and mouse routing, WM_SETCURSOR/WM_MOUSEACTIVATE/WM_PARENTNOTIFY, double clicks, WM_NCPAINT, scroll bars and SCROLLBAR, ScrollWindowEx, menu bars and popup menus)" "NONCLIENT OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania nonclient.exe

have_dll() {  # is $1 in one of the colon-separated TITANIA_DLL_PATH directories?
    ( IFS=:; for d in $TITANIA_DLL_PATH; do [ -f "$d/$1" ] && exit 0; done; exit 1 )
}
# DXVK's Present returns S_OK even when its presenter fails, so a test that presents through
# DXVK's presenter also fails when DXVK logged presenter errors.
DXLOG=$PWD/$B/dxvk-logs
run_dxvk() {  # name marker command... (inline in parallel mode too: the GPU, presentation timing, $DXLOG)
    rm -rf "$DXLOG"; mkdir -p "$DXLOG"
    dname=$1
    _pa=$PAR_ACTIVE; PAR_ACTIVE=0; _pf=$fail; run "$@"; PAR_ACTIVE=$_pa
    if grep -q '^err: *Presenter' "$DXLOG"/*.log 2>/dev/null; then
        [ $fail = $_pf ] && { pass=$((pass-1)); fail=$((fail+1)); }; printf '  FAIL  %s: DXVK presenter errors\n' "$dname"
        grep -h '^err' "$DXLOG"/*.log | sort | uniq -c | head -5 | sed 's/^/        /'
    fi
}
# DirectStorage (no compositor needed): Microsoft's dstorage.dll/dstoragecore.dll (NuGet, cached) on Titania's file I/O and VKD3D-Proton
#@ dstorage
if ! want dstorage || ci_skip "redist dstorage"; then :
elif have_dll d3d12.dll && have_dll d3d12core.dll; then
    DS=$(sh tests/redist_dstorage.sh "$B" 2>&1)
    DSR=$?; case "${NO_VK:-0}$DSR$DS" in   # no D3D12 device: only without Vulkan
    00*"REDIST DSTORAGE SKIP: no D3D12 device"*) run "redist dstorage" "REDIST DSTORAGE OK" echo "$DS" ;;
    [01]0*"REDIST DSTORAGE SKIP"*) skip "redist dstorage" "$(printf '%s' "$DS" | sed -n 's/.*REDIST DSTORAGE SKIP: //p')" ;;
    *) run "redist dstorage (Microsoft's DirectStorage 1.4.0 and 1.2.3: unbuffered overlapped reads on a completion port, fences, status arrays, error records, cancellation, GDeflate on the GPU and the CPU)" "REDIST DSTORAGE OK" sh -c 'printf "%s\n" "$1"; exit $2' - "$DS" $DSR ;;
    esac
else skip "redist dstorage" "add a VKD3D-Proton directory to TITANIA_DLL_PATH"; fi
#@ dstorage
#@ wayland
#@ remote
# vkclear into another process's window (dmabufs to the owner). $1 label, $2 mode, $3 sync|nosync|any:
# whether the frames must (not) be explicitly synchronised (linux-drm-syncobj-v1), rest: environment
remote_test() {
    rt_label=$1; rt_mode=$2; rt_want=$3; shift 3
    rt_ok="VKCLEAR REMOTE OK"; case "$rt_mode" in lost|kill) rt_ok="VKCLEAR LOST OK" ;; esac
    rt_sync=true
    [ "$rt_want" = sync ] && rt_sync="printf '%s\n' \"\$out\" | grep -q 'milestone: frame (another process, explicit sync)'"
    [ "$rt_want" = nosync ] && rt_sync="! printf '%s\n' \"\$out\" | grep -q 'explicit sync)'"
    run "$rt_label" "REMOTE FRAMES OK" env TITANIA_TEST_HOOKS=1 TITANIA_MILESTONES=1 "$@" \
        sh -c "out=\$(../titania vkclear.exe 120 remote $rt_mode 2>&1); rc=\$?; printf '%s\n' \"\$out\"; printf '%s\n' \"\$out\" | grep -q '$rt_ok' && printf '%s\n' \"\$out\" | grep -q 'milestone: frame (another process)' && ! printf '%s\n' \"\$out\" | grep -q -i 'connection lost\|xp stats' && $rt_sync && echo REMOTE FRAMES OK; exit \$rc"
}
# with the compositor's wp_linux_drm_syncobj_manager_v1 (KWin) the frames carry acquire and release
# points and nothing waits for the GPU on the CPU; without it (headless Weston), or with
# TITANIA_EXPLICIT_SYNC=0, they are implicitly synchronised as before
remote_tests() {
    rs=any; rn="unknown"
    if command -v wayland-info >/dev/null; then
        if wayland-info 2>/dev/null | grep -q wp_linux_drm_syncobj_manager_v1; then rs=sync; rn="explicit sync"; sync_tested=1; else rs=nosync; rn="no linux-drm-syncobj: implicit sync"; fi
    else skip "remote swapchains: whether the frames are explicitly synchronised is NOT checked" "no wayland-info(1) to ask the compositor for linux-drm-syncobj-v1"; fi
    remote_test "vkclear into another process's window (dmabufs to the owner, frame-callback FIFO; $rn)" "" $rs
    remote_test "remote swapchain: every image acquired at once, one more is NOT_READY / TIMEOUT" hold $rs
    remote_test "remote swapchain: recreated with oldSwapchain and after destroying the old one" recreate $rs
    remote_test "remote swapchain: MAILBOX (frames the owner drops come back)" mailbox $rs
    remote_test "remote swapchain: IMMEDIATE" immediate $rs
    remote_test "remote swapchain: a presenter with wrong explicit-sync messages; DRM syncobj helpers" misuse $rs
    remote_test "remote swapchain: the presenter dies with frames in flight, a second one presents" crash $rs
    remote_test "remote swapchain: the owner presents into the window itself (frames come back, the connection stays), then not any more" local $rs
    # bug 266: the owner's swapchain IMMEDIATE (Mesa's tearing control on the surface) and TITANIA_ALLOW_TEARING:
    # the other process's frames on it (no linux-drm-syncobj) added Titania's tearing control too (tearing_control_exists)
    remote_test "remote swapchain: the owner presents IMMEDIATE itself, TITANIA_ALLOW_TEARING=1: no second tearing control (bug 266)" local $rs TITANIA_ALLOW_TEARING=1 VKCLEAR_OWNER_IMMEDIATE=1
    remote_test "remote swapchain: the owner starts presenting into the window itself: VK_SUBOPTIMAL_KHR with explicit sync, the new swapchain works" appear any
    remote_test "remote swapchain: the owner stops presenting into the window itself: with explicit sync VK_SUBOPTIMAL_KHR and the new swapchain has it, else VK_SUCCESS" leave $rs
    remote_test "remote swapchain: an image acquired before the last one is presented, three images, the owner's surface never commits: no acquire hangs" ahead any
    remote_test "remote swapchain: a surface the owner makes and destroys at once (a capability query) costs no VK_SUBOPTIMAL_KHR" probe $rs
    remote_test "remote swapchain: the last frame presented while the owner presents itself is kept and shown when the owner stops" lastframe any
    remote_test "remote swapchain with TITANIA_COMMIT_PACING=both: hides that replace the toplevel surface keep the content surface, its explicit sync and the frames" rehide $rs TITANIA_COMMIT_PACING=both
    if printf '%s\n' "$out" | grep -q 'VKCLEAR NOTE: no surface was replaced'; then
        _g=$(wayland-info 2>/dev/null)
        if printf '%s\n' "$_g" | grep -q wp_fifo_manager_v1 && printf '%s\n' "$_g" | grep -q wp_commit_timing_manager_v1; then
            cannot_run "remote swapchain with TITANIA_COMMIT_PACING=both" "no hide found a paced frame queued, although the compositor has fifo-v1 and commit-timing-v1"
        else skip "remote swapchain across a REPLACED surface was not exercised" "no hide found a paced frame queued (no fifo-v1/commit-timing-v1)"; fi
    fi
    remote_test "remote swapchain: an idle presenter with a full socket and a changing list of formats does not block the owner (a second swapchain works)" flood $rs
    remote_test "remote swapchain on a child window embedded in another process's window (dmabufs on the host's subsurface for that child)" embed any
    remote_test "remote swapchain on an embedded WS_EX_NOREDIRECTIONBITMAP child window (only its GDI frames are dropped)" embed any VKCLEAR_NOREDIR=1
    remote_test "remote swapchain of a third process on a child of an embedded child (topic 107: the host composes it, above the embedded child)" nested any
    run "vkclear remote reparent: a window with a Vulkan surface re-parented into another process's window stays unmapped across ShowWindow, maps again on the desktop (review 107 R-L4)" "VKCLEAR REMOTE OK" env TITANIA_TEST_HOOKS=1 ../titania vkclear.exe 10 remote reparent
    remote_test "remote swapchain on an embedded child that stops presenting: its last frame comes back after the host hides and shows it" embedidle any
    remote_test "remote swapchain: the window goes fullscreen: VK_SUBOPTIMAL_KHR once, a new swapchain is quiet (scan-out modifiers that are not the swapchain's)" fullscreen $rs
    remote_test "remote swapchain: a changed list of formats that a new swapchain gains nothing from is not VK_SUBOPTIMAL_KHR" samechoice $rs
    remote_test "remote swapchain: the driver refuses the scan-out modifiers (the others are tried), or all of them" fallback $rs
    rt_expect=; [ $rs = sync ] && rt_expect=VKCLEAR_EXPECT_SYNC=1
    remote_test "remote swapchain: present fences are not signalled before the frame is rendered (with explicit sync: and pending when the present returns)" pfence $rs VKCLEAR_LOAD=12 $rt_expect
    if printf '%s\n' "$out" | grep -q 'VKCLEAR SKIP: the device has no VK_EXT_swapchain_maintenance1'; then skip "remote swapchain: present fences were NOT checked" "the device has no VK_EXT_swapchain_maintenance1"; fi
    remote_test "remote swapchain: one present for it and a window of the presenter's own: the present id reaches the own swapchain" mixed any
    remote_test "remote swapchain: the same with the own swapchain first, present fences and present modes" mixed2 any
    remote_test "remote swapchain: the window is destroyed (VK_ERROR_SURFACE_LOST_KHR)" lost $rs
    remote_test "remote swapchain: the owning process dies (VK_ERROR_SURFACE_LOST_KHR)" kill $rs
    # TITANIA_XP_STATS=1: both sides say what the frames cost. With a GPU load of several ms per frame
    # (VKCLEAR_LOAD blits) no explicitly synchronised present waits for it on the CPU (the presenter
    # counts them), frames are handed over while they still render, and a present is cheaper than the
    # same one with TITANIA_EXPLICIT_SYNC=0; without explicit sync every present waits
    run "remote swapchain: TITANIA_XP_STATS (presents that wait for the GPU, time in vkQueuePresentKHR, present-to-commit/-display; $rn)" "XP STATS OK" \
        sh ../../tests/xp_stats.sh $rs ../titania vkclear.exe
    if [ $rs = sync ]; then
        remote_test "remote swapchain: TITANIA_EXPLICIT_SYNC=0 keeps implicit sync" "" nosync TITANIA_EXPLICIT_SYNC=0
        remote_test "remote swapchain: TITANIA_EXPLICIT_SYNC=0, MAILBOX" mailbox nosync TITANIA_EXPLICIT_SYNC=0
        remote_test "remote swapchain: explicit sync with timed waits (no syncobj eventfd, before Linux 6.6)" "" sync TITANIA_EXPLICIT_SYNC=poll
        remote_test "remote swapchain: explicit sync with timed waits, MAILBOX" mailbox sync TITANIA_EXPLICIT_SYNC=poll
        remote_test "remote swapchain: explicit sync with timed waits, all images held" hold sync TITANIA_EXPLICIT_SYNC=poll
    fi
}
#@ remote
dshow_clips() {  # DirectShow test clips in $T (tests/dshow.c); codecs the minimal 32-bit FFmpeg decodes too
    [ -f $T/dshow_odd2.avi ] && ffprobe -v error -show_entries stream=codec_name -of csv=p=0 $T/dshow_odd2.avi 2>/dev/null | grep -qx h264 && return 0
    (cd $T && ffmpeg -loglevel error -y -f lavfi -i color=c=red:s=64x24:r=10,pad=64:48:0:0:blue -f lavfi -i sine=frequency=440:sample_rate=44100 -t 2 -ac 2 \
            -c:v libx264 -g 5 -pix_fmt yuv420p -c:a aac dshow.mp4 \
        && ffmpeg -loglevel error -y -f lavfi -i color=c=red:s=64x24:r=10,pad=64:48:0:0:blue -t 2 -c:v mpeg4 -q:v 2 dshow.avi \
        && ffmpeg -loglevel error -y -f lavfi -i sine=frequency=1000:sample_rate=8000 -t 0.5 -ac 1 -c:a pcm_s16le dshow.wav \
        && ffmpeg -loglevel error -y -f lavfi -i color=c=blue:s=640x481:r=5,drawbox=x=0:y=0:w=640:h=240:color=red:t=fill -t 0.6 -c:v libx264 -qp 0 -bf 0 -pix_fmt yuv444p dshow_odd1.avi \
        && ffmpeg -loglevel error -y -f lavfi -i color=c=blue:s=853x481:r=5,drawbox=x=0:y=0:w=853:h=240:color=red:t=fill -t 0.6 -c:v libx264 -qp 0 -bf 0 -pix_fmt yuv444p dshow_odd2.avi \
        && echo "not a media file" > notmedia.txt)
}
# until the program $gp has written $1 to $sd/out: a fixed sleep took the picture too early on a loaded computer
shown() { i=0; while [ $i -lt 600 ] && kill -0 $gp 2>/dev/null && ! grep -q "$1" "$sd/out"; do sleep 0.1; i=$((i+1)); done; }
wayland_tests() {  # compositor-label
    echo "== Wayland ($1)"
    [ -z "$WL_SHOT" ] || command -v weston-screenshooter >/dev/null || skip "pixels on screen" "weston-screenshooter not installed"
    run "window on Wayland"                          "WINDOW OK"  ../titania window.exe
    run "MessageBox on Wayland (a modal xdg dialog of its owner)" "MSGBOX OK" env TITANIA_STRICT=1 TITANIA_MSGBOX=dialog ../titania dialog.exe msgbox
    run "MessageBox with TITANIA_MSGBOX=auto on Wayland: answered at once" "MSGBOX AUTO OK" env TITANIA_STRICT=1 TITANIA_MSGBOX=auto ../titania dialog.exe msgbox-auto
    run "MessageBox with a host TITANIA_MSGBOX=auto (not in the environment block) on Wayland: answered at once (review 170 M2)" "MSGBOX AUTO OK" env -u TITANIA_TEST_ENV TITANIA_STRICT=1 TITANIA_MSGBOX=auto ../titania dialog.exe msgbox-auto
    run "combobox on Wayland (the drop-down list as an xdg_popup)" "COMBOBOX OK" env TITANIA_STRICT=1 ../titania combobox.exe
    run "wave_am_comctl_combo_1439 on Wayland (ComboBox xdg_popup open/close/destroy & ListBox LB_RESETCONTENT)" "TEST_WAVE_AM_COMCTL_COMBO_1439 OK" env TITANIA_STRICT=1 ../titania test_wave_am_comctl_combo_1439.exe
    run "windows shown, hidden and shown again, painted at once (no buffer before the configure)" "^RESHOW CLEAN" sh -c 'o=$(../titania repaint.exe reshow 2>&1); r=$?; echo "$o"; echo "$o" | grep -q "RESHOW OK" && ! echo "$o" | grep -q "error 3\|connection lost\|never been configured" && echo RESHOW CLEAN; exit $r'
    run "repaint on Wayland (invalidation, keys to the focus window)" "REPAINT OK" env TITANIA_TEST_HOOKS=1 ../titania repaint.exe
    run "test_wheel_paint_1440 jump (a longjmp or an exception out of WM_PAINT inside UpdateWindow: what is drawn later appears)" "TEST_WHEEL_PAINT_1440 OK" env TITANIA_TEST_HOOKS=1 ../titania test_wheel_paint_1440.exe jump
    run "layered windows and window regions on Wayland (constant alpha by wp_alpha_modifier_v1 or premultiplied pixels, colour key, UpdateLayeredWindow, SetWindowRgn input/visual clip)" "LAYERED OK" env TITANIA_TEST_HOOKS=1 ../titania repaint.exe layered
    run "layered windows without wp_alpha_modifier_v1 (the alpha multiplied into the pixels)" "LAYERED OK" env TITANIA_TEST_HOOKS=1 TITANIA_TEST_NO_ALPHA_MODIFIER=1 ../titania repaint.exe layered
    run "test_wwm_layered_clickthrough_1440 on Wayland (WS_EX_LAYERED|WS_EX_TRANSPARENT & LWA_ALPHA==0 empty input region, SetWindowRgn/SWP_FRAMECHANGED restore, post_mouse click-through)" "TEST_WWM_LAYERED_CLICKTHROUGH_1440 OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wwm_layered_clickthrough_1440.exe
    run "test_ww_layered_noredir_1440 windows on Wayland (unredirected layered window transparent until its content, no GDI frames of WS_EX_NOREDIRECTIONBITMAP toplevels, letterbox bars stay black, CreateProcess errors)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe windows
    run "test_ww_layered_noredir_1440 toplevels on Wayland (what toplevels with WS_EX_LAYERED and WS_EX_NOREDIRECTIONBITMAP show)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe toplevels
    run "test_ww_layered_noredir_1440 pictures on Wayland (the picture of UpdateLayeredWindow through minimize and hide, and while other threads draw or resize)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe pictures
    run "test_ww_layered_noredir_1440 children on Wayland (what children with these styles show)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe children
    run "test_ww_layered_noredir_1440 embedded1 on Wayland (what children of another process show, first quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe embedded1
    run "test_ww_layered_noredir_1440 embedded2 on Wayland (what children of another process show, second quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe embedded2
    run "test_ww_layered_noredir_1440 embedded3 on Wayland (what children of another process show, third quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe embedded3
    run "test_ww_layered_noredir_1440 embedded4 on Wayland (what children of another process show, last quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe embedded4
    run "test_ww_layered_noredir_1440 embedded-again on Wayland (children of another process when the window is hidden and shown again)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe embedded-again
    run "test_ww_layered_noredir_1440 embedded-paint on Wayland (children of another process that draw in WM_PAINT, after SetLayeredWindowAttributes on the window)" "TEST_WW_LAYERED_NOREDIR_1440 OK (wayland=1)" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 WW1440_NEED_WAYLAND=1 ../titania test_ww_layered_noredir_1440.exe embedded-paint
    run "oledrag on Wayland (drop targets under wl_data_device; injected offers)" "OLEDRAG OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania oledrag.exe
    run "ime on Wayland (text-input-v3 enabled for the focus window; injected input method events)" "IME OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania ime.exe
    run "xwindow embed on Wayland (another process's child window: its GDI frames on a subsurface of the host at its place, clipped, moved, hidden, gone with its process; clicks and keys routed to it)" "XWINDOW EMBED OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania xwindow.exe embed
    run "test_embedded_paint_1440 on Wayland (the messages, update regions and WM_PAINT of a child in another process's window)" "TEST_EMBEDDED_PAINT_1440 OK" env TITANIA_STRICT=1 ../titania test_embedded_paint_1440.exe
    run "test_embedded_windows_1440 both on Wayland (a child in another process's window draws with GDI while it has a swapchain: both show)" "TEST_EMBEDDED_WINDOWS_1440 OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_embedded_windows_1440.exe both
    run "xwindow nested on Wayland (a third process's window under an embedded child: composed by the host above it, clipped, moved, hidden, gone with its parent; clicks routed to it; forged nested requests refused)" "XWINDOW NESTED OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania xwindow.exe nested
    run "comctl32 on Wayland (tooltips as xdg_popups)" "COMCTL32 OK" env TITANIA_STRICT=1 ../titania comctl32.exe
    run "gdiwl (GDI-painted window -> wl_shm)"      "GDIWL OK"   ../titania gdiwl.exe 1500
    run "nonclient on Wayland (frames, scroll bars, popup menus as xdg_popups)" "NONCLIENT OK" env TITANIA_STRICT=1 ../titania nonclient.exe
    run "ddraw on Wayland (a captioned window made fullscreen by DirectDraw; GDI presentation)" "DDRAW OK" env TITANIA_STRICT=1 ../titania ddraw.exe
    [ "$B" = build ] && [ -x build32/titania ] && run "d7vk draws a Direct3D 7 frame (z-tested triangles with 16/24/32-bit z, read back; needs a cached d7vk and a Vulkan device)" "D7VK DRAW OK" \
        env D7VK_DEPS="${TITANIA_D7VK_DEPS:-$PWD/deps}" sh ../../tests/d7vk.sh "$PWD/$B" draw
    # DirectDraw's last frame on screen: fullscreen 640x480x8 scaled to the output, top half red, bottom half blue,
    # green squares from a palette change after the flip
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "DirectDraw pixels on screen (8-bit flip chain, palette, scaled fullscreen)"; then
        sd=$(mktemp -d)
        (cd $T && TITANIA_STRICT=1 exec ../titania ddraw.exe 3000 popup >"$sd/out" 2>&1) & gp=$!
        i=0; while [ $i -lt 600 ] && kill -0 $gp 2>/dev/null && ! grep -q 'DDRAW SHOWN' "$sd/out"; do sleep 0.1; i=$((i+1)); done
        sleep 0.7; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "DirectDraw pixels on screen (8-bit flip chain, palette, scaled fullscreen)" "its program ended with exit code $?"
        png=$(ls "$sd"/*.png 2>/dev/null | head -1)
        if [ -n "$png" ]; then
            run "DirectDraw pixels on screen (8-bit flip chain, palette, scaled fullscreen)" "^ok" sh -c "cat '$sd/out'; grep -q 'DDRAW OK' '$sd/out' && python3 ../../gen/png_colors.py '$png' ff0000:300000 0000ff:300000 00ff00:6000 && echo ok"
        else cannot_run "DirectDraw pixels on screen (8-bit flip chain, palette, scaled fullscreen)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    wv2n="WebView2 with Chromium's sandbox (restricted tokens, initial thread token, ntdll patched in suspended targets, handle closer)"
    if [ "$B" = build ] && [ -f "${TITANIA_TEST_WEBVIEW2_LOADER:-/nonexistent}" ] && [ -d "${TITANIA_TEST_WEBVIEW2_PREFIX:-/nonexistent}/drive_c/Program Files (x86)/Microsoft/EdgeWebView" ] && have_dll d3d11.dll; then
        run "$wv2n" "WEBVIEW2 SANDBOX OK" sh ../../tests/webview2_sandbox.sh "$PWD/$B"
    else skip "$wv2n" "needs Microsoft's runtime installed in TITANIA_TEST_WEBVIEW2_PREFIX, the SDK's WebView2Loader.dll in TITANIA_TEST_WEBVIEW2_LOADER and DXVK (x64)"; fi
    # the pixels themselves: a compositor screenshot (Weston started with --debug) while it runs
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "GDI pixels on screen (WM_PAINT fill, GetDC drawing)"; then
        sd=$(mktemp -d)
        (cd $T && exec ../titania gdiwl.exe 3000 >"$sd/out" 2>&1) & gp=$!
        shown 'GDIWL SHOWN'; sleep 0.5; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "GDI pixels on screen (WM_PAINT fill, GetDC drawing)" "its program ended with exit code $?"
        png=$(ls "$sd"/*.png 2>/dev/null | head -1)
        if [ -n "$png" ]; then
            run "GDI pixels on screen (WM_PAINT fill, GetDC drawing)" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' ff0080:20000 00c800:5000 0000ff:5000 && echo ok"
        else cannot_run "GDI pixels on screen (WM_PAINT fill, GetDC drawing)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    # another process's child window in a host window: its pixels on screen (the compositor's screenshot)
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "embedded child of another process on screen (its red and blue halves)"; then
        sd=$(mktemp -d)
        # the screenshot once the test says the child is on screen (its process first runs crafted channels
        # for some seconds: a fixed sleep took the picture before the child existed)
        (cd $T && TITANIA_TEST_HOOKS=1 XWINDOW_EMBED_HOLD=3000 exec ../titania xwindow.exe embed >"$sd/out" 2>&1) & gp=$!
        i=0; while [ $i -lt 600 ] && kill -0 $gp 2>/dev/null && ! grep -q 'XWINDOW EMBED SHOWN' "$sd/out"; do sleep 0.1; i=$((i+1)); done
        sleep 0.5; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "embedded child of another process on screen (its red and blue halves)" "its program ended with exit code $?"; rm -f "$sd/out"
        png=$(ls "$sd"/*.png 2>/dev/null | head -1)
        if [ -n "$png" ]; then
            run "embedded child of another process on screen (its red and blue halves)" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' ff0000:3500 0000ff:3500 && echo ok"
        else cannot_run "embedded child of another process on screen (its red and blue halves)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    # a window of a third process under the embedded child: its pixels on screen too (topic 107)
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "nested child of a third process on screen (its magenta and cyan halves over the embedded child)"; then
        sd=$(mktemp -d)
        (cd $T && TITANIA_TEST_HOOKS=1 XWINDOW_EMBED_HOLD=3000 exec ../titania xwindow.exe nested >"$sd/out" 2>&1) & gp=$!
        i=0; while [ $i -lt 600 ] && kill -0 $gp 2>/dev/null && ! grep -q 'XWINDOW NESTED SHOWN' "$sd/out"; do sleep 0.1; i=$((i+1)); done
        sleep 0.5; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "nested child of a third process on screen (its magenta and cyan halves over the embedded child)" "its program ended with exit code $?"; rm -f "$sd/out"
        png=$(ls "$sd"/*.png 2>/dev/null | head -1)
        if [ -n "$png" ]; then
            run "nested child of a third process on screen (its magenta and cyan halves over the embedded child)" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' ff00ff:2000 00ffff:2000 0000ff:2400 && echo ok"
        else cannot_run "nested child of a third process on screen (its magenta and cyan halves over the embedded child)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    # a popup menu is an xdg_popup: it reaches beyond its 160x100 owner (more orange than the owner's area)
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "popup menu on screen beyond its owner (xdg_popup)"; then
        sd=$(mktemp -d)
        (cd $T && exec ../titania nonclient.exe popupshot 3000 >/dev/null 2>&1) & gp=$!
        sleep 2; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "popup menu on screen beyond its owner (xdg_popup)" "its program ended with exit code $?"
        png=$(ls "$sd"/*.png 2>/dev/null | head -1)
        if [ -n "$png" ]; then
            run "popup menu on screen beyond its owner (xdg_popup)" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' ff8000:40000 && echo ok"
        else cannot_run "popup menu on screen beyond its owner (xdg_popup)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    # a combo box's list opened over a panel and closed again: the panel is whole (as an xdg_popup and as
    # the child list of the fallback; the 4Classic installer's language dialog kept the list's pixels)
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null; then
        for xp in 1 0; do
            picked "combo box list closed: what it covered is painted again (TITANIA_XDG_POPUP=$xp)" || continue
            sd=$(mktemp -d)
            (cd $T && exec env TITANIA_XDG_POPUP=$xp ../titania repaint.exe combo 2500 >"$sd/out" 2>&1) & gp=$!
            shown 'COMBOSHOT SHOWN'; sleep 0.5; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "combo box list closed: what it covered is painted again (TITANIA_XDG_POPUP=$xp)" "its program ended with exit code $?"
            png=$(ls "$sd"/*.png 2>/dev/null | head -1)
            if [ -n "$png" ]; then
                run "combo box list closed: what it covered is painted again (TITANIA_XDG_POPUP=$xp)" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' 10b050:42000 && echo ok"
            else cannot_run "combo box list closed: what it covered is painted again (TITANIA_XDG_POPUP=$xp)" "weston-screenshooter failed"; fi
            rm -rf "$sd"
        done
    fi
    # commit pacing: a hide with a queued GDI frame gives the window a fresh surface; the OpenGL
    # content (red, swapped once before) must come along and stay on screen after the show
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "pace: content subsurface on screen after a hide that replaced the surface (TITANIA_COMMIT_PACING=fifo)"; then
        sd=$(mktemp -d)
        (cd $T && exec env TITANIA_TEST_HOOKS=1 TITANIA_COMMIT_PACING=fifo ../titania pace.exe content 3500 >"$sd/out.txt" 2>&1) & gp=$!
        sleep 2.5; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "pace: content subsurface on screen after a hide that replaced the surface (TITANIA_COMMIT_PACING=fifo)" "its program ended with exit code $?"
        png=$(ls "$sd"/*.png 2>/dev/null | head -1)
        if [ -n "$png" ]; then
            run "pace: content subsurface on screen after a hide that replaced the surface (TITANIA_COMMIT_PACING=fifo)" "^ok" sh -c "cat '$sd/out.txt'; grep -q 'PACE CONTENT OK' '$sd/out.txt' && python3 ../../gen/png_colors.py '$png' ff0000:20000 && echo ok"
        else cannot_run "pace: content subsurface on screen after a hide that replaced the surface (TITANIA_COMMIT_PACING=fifo)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    # the clipboard between two processes through wl_data_device (needs a seat with a keyboard: KWin, not headless Weston)
    if ! picked "clipboard across processes (wl_data_device: text, PNG image, uri-list files, registered format)"; then :
    elif command -v wayland-info >/dev/null && wayland-info 2>/dev/null | grep -A1 "'wl_seat'" | grep -q keyboard && wayland-info 2>/dev/null | grep -q wl_data_device_manager; then
        (cd $T && exec ../titania clipboard.exe serve 8000 >/dev/null 2>&1) & cp=$!
        sleep 3
        run "clipboard across processes (wl_data_device: text, PNG image, uri-list files, registered format)" "CLIPBOARD CROSS OK" env TITANIA_STRICT=1 ../titania clipboard.exe read
        kill $cp 2>/dev/null; wait $cp 2>/dev/null
    else skip "clipboard across processes" "the compositor has no seat with a keyboard (headless Weston)"; fi
    run "opengl on Wayland (window surface, swap pacing, resize)" "OPENGL OK" env TT_GL_PACING=$WL_SHOT TITANIA_WINE_DLLS="$PWD/$T" ../titania opengl.exe
    run "test_frame_trace_1440 gl on Wayland (SwapBuffers: one hitch line)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh gl
    run "test_frame_trace_1440 glwait on Wayland (SwapBuffers waits for the compositor: present, not other waits)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh glwait
    run "test_gl_picture_1440 interval (SwapBuffers with swap interval 2, 3, -3, 4, 8 takes that many refreshes)" "GL PICTURE OK" env TITANIA_STRICT=1 ../titania test_gl_picture_1440.exe interval
    run "test_picture_1440 minimized (SwapBuffers with swap interval 1 without frame callbacks: one refresh a frame)" "^PICTURE OK" env TITANIA_STRICT=1 ../titania test_picture_1440.exe minimized
    # Titania's own tearing hint stays on its own presenters (EGL has none of its own)
    run "opengl on Wayland with TITANIA_ALLOW_TEARING=1" "OPENGL OK" env TITANIA_ALLOW_TEARING=1 TITANIA_WINE_DLLS="$PWD/$T" ../titania opengl.exe
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "OpenGL pixels on screen (wglSwapBuffers -> wl_egl_window)"; then
        sd=$(mktemp -d)
        (cd $T && exec ../titania opengl.exe present >/dev/null 2>&1) & gp=$!
        sleep 2; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "OpenGL pixels on screen (wglSwapBuffers -> wl_egl_window)" "its program ended with exit code $?"
        png=$(ls "$sd"/*.png 2>/dev/null | head -1)
        if [ -n "$png" ]; then
            run "OpenGL pixels on screen (wglSwapBuffers -> wl_egl_window)" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' 0080ff:20000 && echo ok"
        else cannot_run "OpenGL pixels on screen (wglSwapBuffers -> wl_egl_window)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    run "vkclear (win32 surface -> wayland, FIFO)"   "VKCLEAR OK" ../titania vkclear.exe 120
    run "vkclear fullscreen 800x600 mode emulation"  "VKCLEAR OK" ../titania vkclear.exe 60 fs
    # vsync off: IMMEDIATE (MAILBOX without tearing-control) must run above the refresh rate. With
    # TITANIA_ALLOW_TEARING Titania used to add its own wp_tearing_control to the surface Mesa's WSI owns:
    # a protocol error ("Surface already has a tearing controller") that killed the Wayland connection.
    run "vkclear vsync off (IMMEDIATE/MAILBOX)" "VKCLEAR OK" ../titania vkclear.exe 300 immediate ${WL_UNPACED:+unpaced}
    run "vkclear vsync off with TITANIA_ALLOW_TEARING=1 (the WSI owns tearing-control)" "TEARING OK" \
        sh -c "out=\$(TITANIA_ALLOW_TEARING=1 ../titania vkclear.exe 120 immediate 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost\|tearing controller'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'VKCLEAR OK' && echo TEARING OK; exit \$rc"
    # bug 266 (BattleBit): a second swapchain on a window (another VkSurfaceKHR or device) got a second
    # wp_fifo_v1 from Mesa's WSI on the window's one wl_surface: protocol error already_exists ended the program;
    # bug 282: refusing it left the game's window black. Each VkSurfaceKHR has its own content subsurface now
    run "vkwsi: several swapchains on one window (own subsurfaces, never a second wp_fifo_v1; oldSwapchain hand-over, resize)" "VKWSI DONE" ${NO_VK:+skip="VKWSI SKIP"} \
        sh -c "out=\$(TITANIA_ALLOW_TEARING=1 TITANIA_TEST_HOOKS=1 ../titania vkwsi.exe 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'VKWSI OK' && echo VKWSI DONE; exit \$rc"
    # the same with a non-sRGB colour space: Mesa adds a wp_color_management_surface_v1 (one per wl_surface) where
    # the compositor has colour management (KWin), and a wp_linux_drm_syncobj_surface_v1 with explicit sync
    no_cm=$NO_VK; command -v wayland-info >/dev/null && wayland-info 2>/dev/null | grep -q wp_color_manager_v1 || no_cm=1
    run "vkwsi: several swapchains on one window, non-sRGB colour space (colour-management and syncobj surface objects)" "VKWSI DONE" ${no_cm:+skip="VKWSI SKIP"} \
        sh -c "out=\$(../titania vkwsi.exe hdr 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'VKWSI OK' && echo VKWSI DONE; exit \$rc"
    run "wave_970 on Wayland (Deep Audit #7 Wayland/Vulkan WSI concurrency, popup owner & cb_queue)" "WAVE_970 DONE" \
        sh -c "out=\$(TITANIA_STRICT=1 TITANIA_COMMIT_PACING=both ../titania wave_970.exe 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'WAVE_970 OK' && echo WAVE_970 DONE; exit \$rc"
    run "wave_1234_vk_resize_suboptimal on Wayland (AoE IV fullscreen resize: local Vulkan swapchain VK_SUBOPTIMAL_KHR on resize, VK_SUCCESS after recreate & when minimized/0x0)" "WAVE_1234 DONE" ${NO_VK:+skip="WAVE_1234 SKIP"} \
        sh -c "out=\$(TITANIA_STRICT=1 ../titania wave_1234_vk_resize_suboptimal.exe 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'WAVE_1234 OK' && echo WAVE_1234 DONE; exit \$rc"
    run "wave_1390_vk_child_wsi on Wayland (WS_CHILD Vulkan subsurface WSI, IMMEDIATE+tearing, resize, minimize, reparent, child/parent DestroyWindow before vkDestroySurfaceKHR)" "WAVE_1390_WL DONE" ${NO_VK:+skip="WAVE_1390_VK_CHILD_WSI SKIP"} \
        sh -c "out=\$(TITANIA_ALLOW_TEARING=1 TITANIA_DEBUG=1 TITANIA_STRICT=1 ../titania wave_1390_vk_child_wsi.exe wl 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost\|tearing controller\|protocol error'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'WAVE_1390_VK_CHILD_WSI OK' && printf '%s\n' \"\$out\" | grep -q 'wayland child surface' && echo WAVE_1390_WL DONE; exit \$rc"
    run "conf_d3d_vk_1434 on Wayland (Wave 1434: Vulkan WSI supportedUsageFlags parity, DestroyWindow before first present acquire/fence, dead Wayland caps/CreateSwapchain, minimized 0x0 swapchain clamp)" "CONF_D3D_VK_1434_WL DONE" ${NO_VK:+skip="CONF_D3D_VK_1434 SKIP"} \
        sh -c "out=\$(TITANIA_STRICT=1 ../titania test_conf_d3d_vk_1434.exe wl 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost\|protocol error'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'CONF_D3D_VK_1434 OK' && echo CONF_D3D_VK_1434_WL DONE; exit \$rc"
    run "test_perf_storm_wayland_wsi_1440 on Wayland (Wave 1440 Performance Storm Suite 7c: GDI & UpdateLayeredWindow commits, xdg_popup/toplevel popup/ComboBox churn 1T/8T, Vulkan FIFO/MAILBOX present pacing)" "TEST_PERF_STORM_WAYLAND_WSI_1440 OK" env PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_perf_storm_wayland_wsi_1440.exe
    run "wave_1271_zero_cost_logging on Wayland (TITANIA_MILESTONES=1 emits window/GDI milestones; TITANIA_MILESTONES=0/unset emits none)" "WAVE_1271_WL OK" sh -c '
        ok=1
        o_on=$(env -u TITANIA_DEBUG TITANIA_MILESTONES=1 ../titania wave_1271_zero_cost_logging.exe milestone 2>&1 | tr -d "\r")
        printf "%s\n" "$o_on" | grep -q "^WAVE_1271_MILESTONE OK$" || ok=0
        printf "%s\n" "$o_on" | grep -q "milestone: window" || ok=0
        printf "%s\n" "$o_on" | grep -q "milestone: frame (GDI)" || ok=0
        o_off=$(env -u TITANIA_DEBUG TITANIA_MILESTONES=0 ../titania wave_1271_zero_cost_logging.exe milestone 2>&1 | tr -d "\r")
        printf "%s\n" "$o_off" | grep -q "^WAVE_1271_MILESTONE OK$" || ok=0
        if printf "%s\n" "$o_off" | grep -q "milestone:"; then ok=0; fi
        if [ "$ok" = 1 ]; then echo "WAVE_1271_WL OK"; else printf "ON:\n%s\nOFF:\n%s\n" "$o_on" "$o_off"; fi
    '
    # bug 282: the second surface's frames are on screen while the first swapchain lives (green), and the
    # first one's again once it presents (blue: the latest presenter is raised)
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "vkwsi: a second surface's swapchain on screen while the first lives, then the first again (bug 282)"; then
        sd=$(mktemp -d)
        (cd $T && exec ../titania vkwsi.exe shot >"$sd/out" 2>&1) & gp=$!
        for n in 1 2; do
            i=0; while [ $i -lt 600 ] && kill -0 $gp 2>/dev/null && ! grep -q "VKWSI SHOWN $n" "$sd/out"; do sleep 0.1; i=$((i+1)); done
            sleep 0.5; mkdir "$sd/$n"; (cd "$sd/$n" && weston-screenshooter >/dev/null 2>&1)
        done
        wait $gp || cannot_run "vkwsi: a second surface's swapchain on screen while the first lives, then the first again (bug 282)" "its program ended with exit code $?"
        p1=$(ls "$sd"/1/*.png 2>/dev/null | head -1); p2=$(ls "$sd"/2/*.png 2>/dev/null | head -1)
        if [ -n "$NO_VK" ] && grep -q 'VKWSI SKIP' "$sd/out"; then skip "vkwsi: second surface on screen" "no Vulkan presentation"
        elif [ -n "$p1" ] && [ -n "$p2" ]; then
            run "vkwsi: a second surface's swapchain on screen while the first lives, then the first again (bug 282)" "^ok" \
                sh -c "cat '$sd/out'; grep -q 'VKWSI OK' '$sd/out' && python3 ../../gen/png_colors.py '$p1' 00ff00:20000 && ! python3 ../../gen/png_colors.py '$p1' ff0000:2000 && python3 ../../gen/png_colors.py '$p2' 0000ff:20000 && ! python3 ../../gen/png_colors.py '$p2' 00ff00:2000 && echo ok"
        else cannot_run "vkwsi: a second surface's swapchain on screen while the first lives, then the first again (bug 282)" "weston-screenshooter failed"; fi
        rm -rf "$sd"
    fi
    if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "test_covered_paint_1440 on screen (GDI paints after the swapchain is gone; its last frame until then)"; then
        sd=$(mktemp -d)
        (cd $T && exec ../titania test_covered_paint_1440.exe "Z:$sd" >"$sd/out" 2>&1) & gp=$!
        for n in painted kept; do
            shown "MARK $n"; mkdir "$sd/$n.d"; (cd "$sd/$n.d" && weston-screenshooter >/dev/null 2>&1); : >"$sd/$n"
        done
        wait $gp || cannot_run "test_covered_paint_1440 on screen (GDI paints after the swapchain is gone; its last frame until then)" "its program ended with exit code $?"
        run "test_covered_paint_1440 on screen (GDI paints after the swapchain is gone; its last frame until then)" "^ok" ${NO_VK:+skip="COVERED PAINT SKIP"} \
            sh -c "cat '$sd/out'; is() { python3 ../../gen/png_colors.py '$sd'/\$1.d/*.png \$2:\$3; }; grep -q 'COVERED PAINT OK' '$sd/out' && is painted 8000ff 120000 && is kept 00ff00 120000 && echo ok"
        rm -rf "$sd"
    fi
    # Chromium's GPU process presents into the browser's window: swapchains on another process's HWND (64-bit)
    [ "$B" = build ] && remote_tests
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run_dxvk "d3d11clear (DXVK d3d11+dxgi)" "D3D11 OK" env DXVK_LOG_PATH="$DXLOG" ../titania d3d11clear.exe 60
        run_dxvk "d3d11clear vsync off (sync interval 0)" "D3D11 OK" env DXVK_LOG_PATH="$DXLOG" ../titania d3d11clear.exe 300 0 ${WL_UNPACED:+unpaced}
        # bug 266 (BattleBit): a second device + swapchain on the window while the first lives ended the
        # program (Wayland protocol error, a second wp_fifo_v1 on one surface); both present now (bug 282)
        run "d3d11clear: two devices and swapchains on one window (bugs 266, 282)" "D3D11 TWO DONE" \
            sh -c "out=\$(../titania d3d11clear.exe 30 1 two 2>&1); rc=\$?; printf '%s\n' \"\$out\"; if printf '%s\n' \"\$out\" | grep -q -i 'connection lost'; then exit 1; fi; printf '%s\n' \"\$out\" | grep -q 'D3D11 TWO OK' && echo D3D11 TWO DONE; exit \$rc"
        run_dxvk "dcomp (DirectComposition: devices, targets, visual trees, surfaces, a composition swapchain shown in a window, paced)" "DCOMP OK" env DXVK_LOG_PATH="$DXLOG" TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania dcomp.exe
        run "dcomp: TITANIA_DCOMP=0 turns DirectComposition off (E_NOTIMPL)" "DCOMP OFF OK" env TITANIA_DCOMP=0 TITANIA_STRICT=1 ../titania dcomp.exe off
        # the composed window on screen: the swapchain's red, the clipped surface's 60x80 green at 100,50
        if [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "DirectComposition on screen (a composition swapchain and a clipped surface)"; then
            sd=$(mktemp -d)
            (cd $T && TITANIA_TEST_HOOKS=1 DCOMP_HOLD=2000 exec ../titania dcomp.exe >"$sd/out" 2>&1) & gp=$!
            i=0; while [ $i -lt 600 ] && kill -0 $gp 2>/dev/null && ! grep -q 'DCOMP SHOWN' "$sd/out"; do sleep 0.1; i=$((i+1)); done
            sleep 0.5; (cd "$sd" && weston-screenshooter >/dev/null 2>&1); wait $gp || cannot_run "DirectComposition on screen (a composition swapchain and a clipped surface)" "its program ended with exit code $?"; rm -f "$sd/out"
            png=$(ls "$sd"/*.png 2>/dev/null | head -1)
            if [ -n "$png" ]; then
                run "DirectComposition on screen (a composition swapchain and a clipped surface)" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' ff0000:100000 00ff00:4800 0000ff:1200 ffff00:100 && echo ok"
            else cannot_run "DirectComposition on screen (a composition swapchain and a clipped surface)" "weston-screenshooter failed"; fi
            rm -rf "$sd"
        fi
        # what shows through it (the round corners of a launcher were black): exact pixels of the compositor's picture
        for dm in own layered remote nested again popup d3d12 gl; do
            dn="test_dcomp_alpha_1440 $dm (transparent pixels of DirectComposition content show what is below, on screen)"
            [ -n "$WL_SHOT" ] && command -v weston-screenshooter >/dev/null && picked "$dn" || continue
            sd=$(mktemp -d); mkdir "$sd/p"
            (cd $T && TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 exec ../titania test_dcomp_alpha_1440.exe $dm "$sd" >"$sd/out" 2>&1) & gp=$!
            i=0; while [ $i -lt 400 ] && kill -0 $gp 2>/dev/null && ! grep -q 'DCOMP ALPHA SHOWN' "$sd/out"; do sleep 0.1; i=$((i+1)); done
            sleep 0.5; (cd "$sd/p" && weston-screenshooter >/dev/null 2>&1); : >"$sd/go"; wait $gp; dr=$?
            png=$(ls "$sd"/p/*.png 2>/dev/null | head -1)
            case $dm in
                popup) dc="00ff00:868240 0000ff:11600 807f00:800" ;;
                gl) dc="00ff00:293200 0000ff:14000" ;;
                d3d12) dc="00ff00:280800 0000ff:11600 807f00:800 ff00ff:11600 400040:1600 800000:800" ;;
                *) dc="00ff00:221000 807f00:2400 800000:2400 400040:4800 0000ff:11600 0060ff:11600 ff00ff:11600 00ffff:11600 ffff00:11600 ff8000:11600 c0c0ff:7000" ;;
            esac
            if [ $dr != 0 ]; then cannot_run "$dn" "its program ended with exit code $dr: $(grep -m1 FAIL "$sd/out")"
            elif [ -n "$NO_VK" ] && grep -q 'DCOMP ALPHA SKIP' "$sd/out"; then skip "$dn" "$(grep -m1 -o 'SKIP.*' "$sd/out")"
            elif ! grep -q 'DCOMP ALPHA OK' "$sd/out"; then cannot_run "$dn" "its program did not get ready: $(tail -1 "$sd/out")"
            elif [ -z "$png" ]; then cannot_run "$dn" "weston-screenshooter failed"
            else run "$dn" "^ok" sh -c "python3 ../../gen/png_colors.py '$png' $dc && echo ok"; fi
            rm -rf "$sd"
        done
        # ... and what covers its window stays opaque for the compositor (no blending, direct scan-out): only buffers
        # without alpha of the windows' size, as many as before
        for dm in opaque opaque-remote; do
            run "test_dcomp_alpha_1440 $dm (swapchains of opaque windows: buffers without alpha, opaque regions; WAYLAND_DEBUG)" "OPAQUE WIRE OK" ${NO_VK:+skip="DCOMP ALPHA SKIP"} \
                sh -c "out=\$(WAYLAND_DEBUG=1 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_dcomp_alpha_1440.exe $dm 2>&1); rc=\$?; printf '%s\n' \"\$out\" | awk -v regions=$([ $dm = opaque ] && echo 3 || echo 0) -f ../../tests/opaque_wire.awk || exit 1; exit \$rc"
        done
        # a child window that changes between an opaque and a transparent swapchain keeps its surface (it was gone for up to 100 ms)
        run "test_dcomp_alpha_1440 switch (a child window keeps its picture while its tree becomes transparent or opaque; WAYLAND_DEBUG)" "SWITCH WIRE OK" ${NO_VK:+skip="DCOMP ALPHA SKIP"} \
            sh -c "out=\$(WAYLAND_DEBUG=1 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_dcomp_alpha_1440.exe switch 2>&1); rc=\$?; printf '%s\n' \"\$out\" | awk -f ../../tests/switch_wire.awk || exit 1; exit \$rc"
        run "test_dcomp_alpha_1440 devices (another D3D11 device after a transparent swapchain could not be made)" "DCOMP DEVICES OK" ${NO_VK:+skip="DCOMP ALPHA SKIP"} \
            env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_dcomp_alpha_1440.exe devices
    else skip d3d11clear "set TITANIA_DLL_PATH to a DXVK build"; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "d2d1 (Direct2D on DXVK: geometry, shapes, brushes, bitmaps, paths, strokes, layers, text, DXGI/context/DC/WIC/HWND targets)" "D2D1 OK" env TITANIA_STRICT=1 ../titania d2d1.exe
    else run "d2d1 (Direct2D without a GPU: factory, geometry, matrices)" "D2D1 OK" env TITANIA_STRICT=1 ../titania d2d1.exe nogpu; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "d2d1_geom (Direct2D geometry operations: combine, outline, compare, tessellate; meshes on DXVK)" "D2D1 GEOM OK" env TITANIA_STRICT=1 ../titania d2d1_geom.exe
    else run "d2d1_geom (Direct2D geometry operations without a GPU)" "D2D1 GEOM OK" env TITANIA_STRICT=1 ../titania d2d1_geom.exe nogpu; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "d2d1_effect (Direct2D's built-in effects: properties, graphs, bounds, the pixels of each)" "D2D1 EFFECT OK" env TITANIA_STRICT=1 ../titania d2d1_effect.exe
    else run "d2d1_effect (Direct2D's built-in effects without a GPU: registry, properties)" "D2D1 EFFECT OK" env TITANIA_STRICT=1 ../titania d2d1_effect.exe nogpu; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "d2d1_factory7 (Direct2D 1.3 versions: ID2D1Factory7/Device6/DeviceContext6 slots, ColorContext1, BlendImage)" "D2D1 FACTORY7 OK" env TITANIA_STRICT=1 ../titania d2d1_factory7.exe
    else run "d2d1_factory7 (Direct2D 1.3 factory versions without a GPU)" "D2D1 FACTORY7 OK" env TITANIA_STRICT=1 ../titania d2d1_factory7.exe nogpu; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "d2d1_ink (Direct2D sprite batches, ink and WIC image sources on a WIC target, in command lists)" "D2D1 INK OK" env TITANIA_STRICT=1 ../titania d2d1_ink.exe
    else skip d2d1_ink "set TITANIA_DLL_PATH to a DXVK build"; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "d2d1_svg (Direct2D SVG documents: parsing, DOM, attributes, Serialize/Deserialize, DrawSvgDocument pixels)" "D2D1 SVG OK" env TITANIA_STRICT=1 ../titania d2d1_svg.exe
    else run "d2d1_svg (Direct2D SVG documents without a GPU: nothing)" "D2D1 SVG OK" env TITANIA_STRICT=1 ../titania d2d1_svg.exe nogpu; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "wave_1034_d2d1_imgsrc (Direct2D DXGI and transformed image sources: orientations, scale, bounds, pixels, image brushes, other factories)" "D2D1 IMGSRC OK" env TITANIA_STRICT=1 ../titania wave_1034_d2d1_imgsrc.exe
    else skip wave_1034_d2d1_imgsrc "set TITANIA_DLL_PATH to a DXVK build"; fi
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "wave_1187_d2d1_complete_100 (Direct2D 100% interface closure: Factory8/Device7/DC7, SvgGlyphStyle, GradientMesh, GdiMetafile, PrintControl, EffectAuthor transforms/infos/ResourceTexture)" "WAVE_1187_D2D1_COMPLETE_100 OK" env TITANIA_STRICT=1 ../titania wave_1187_d2d1_complete_100.exe
    else run "wave_1187_d2d1_complete_100 (Direct2D 100% interface closure without a GPU: Factory8, GdiMetafile)" "WAVE_1187_D2D1_COMPLETE_100 OK" env TITANIA_STRICT=1 ../titania wave_1187_d2d1_complete_100.exe nogpu; fi
    # the same draw-heavy workload on every DXVK front end (d3d10.dll is Titania's, over d3d10core)
    if have_dll d3d8.dll && have_dll d3d9.dll && have_dll d3d10core.dll && have_dll d3d11.dll; then
        for api in d3d8 d3d9 d3d10 d3d11; do
            run_dxvk "d3dbench $api (2000 draws/frame, DXVK)" "D3DBENCH OK" env DXVK_LOG_PATH="$DXLOG" ../titania d3dbench.exe $api 2 2000
        done
    else skip "d3dbench d3d8/9/10/11" "set TITANIA_DLL_PATH to a DXVK build with d3d8/d3d9/d3d10core/d3d11"; fi
    #@ dshow
    # DirectShow video on screen: the video window as a child of the game's window, VMR-9 windowless, VMR-9 renderless into DXVK d3d9 textures
    if command -v ffmpeg >/dev/null && have_av && have_dll d3d9.dll; then
        want dshow && dshow_clips
        run_dxvk "dshow VMR-9 (video window child, windowless, renderless allocator-presenter with DXVK d3d9)" "DSHOW VMR9 OK" env DXVK_LOG_PATH="$DXLOG" TITANIA_AUDIO=null ../titania dshow.exe vmr9
    else skip "dshow VMR-9" "no ffmpeg(1), no FFmpeg for this runtime (titania --ffmpeg), or no DXVK d3d9.dll in TITANIA_DLL_PATH"; fi
    #@ dshow
    # D3D12: VKD3D-Proton (d3d12 + d3d12core) presents itself; DXGI comes from DXVK's dxgi.dll
    if have_dll d3d12.dll && have_dll d3d12core.dll && have_dll dxgi.dll; then
        run "d3d12clear (VKD3D-Proton d3d12, DXVK dxgi)" "D3D12 OK" ../titania d3d12clear.exe 120
        run "d3d12clear vsync off (sync interval 0)" "D3D12 OK" ../titania d3d12clear.exe 300 0 ${WL_UNPACED:+unpaced}
    else skip d3d12clear "add a VKD3D-Proton x64 directory to TITANIA_DLL_PATH"; fi
    # AMD's driver libraries: AGS for every interface version (in place of a game's amd_ags DLL), ADL, amdxc64;
    # D3D11/D3D12 devices through AGS when DXVK / VKD3D-Proton are in TITANIA_DLL_PATH
    run "amdlibs (AGS 3.2-6.3 builtin for the game's DLL, ADL, amdxc64, D3D through AGS)" "AMDLIBS OK" ../titania amdlibs.exe
    run "amdlibs native (TITANIA_DLLOVERRIDES: the game's own AGS, no ADL)" "AMDLIBS NATIVE OK" env TITANIA_DLLOVERRIDES="amd_ags_x64,amd_ags_x86,atiadlxx=n" ../titania amdlibs.exe native
    run "amdlibs =b (TITANIA_DLLOVERRIDES: the builtin still reads the game's AGS version)" "AMDLIBS BUILTIN OK" env TITANIA_DLLOVERRIDES="amd_ags_x64,amd_ags_x86=b" ../titania amdlibs.exe builtin
    # an installed Proton's components, found without TITANIA_DLL_PATH (src/proton.cpp)
    if [ -n "$TT_PROTON_DIR" ]; then
        run "d3d11clear (Proton's DXVK, no TITANIA_DLL_PATH)" "D3D11 OK" env -u TITANIA_DLL_PATH TITANIA_PROTON="$TT_PROTON_DIR" ../titania d3d11clear.exe 60
        run "PROTON_NO_D3D11 disables d3d11" "cannot load dependency d3d11.dll" rc=53 env -u TITANIA_DLL_PATH TITANIA_PROTON="$TT_PROTON_DIR" PROTON_NO_D3D11=1 ../titania d3d11clear.exe 10
        [ "$B" = build ] && run "d3d12clear (Proton's VKD3D-Proton)" "D3D12 OK" env -u TITANIA_DLL_PATH TITANIA_PROTON="$TT_PROTON_DIR" ../titania d3d12clear.exe 120
    else skip "Proton integration" "set TITANIA_PROTON to a Proton directory"; fi
    # Titania's own DXVK / VKD3D-Proton (make deps -> deps/), used by default: no TITANIA_DLL_PATH
    # and no Proton, so they are the only copies the loader can find; TITANIA_BUNDLED=0 hides them
    dxa=x64; vka=x64; [ "$B" = build32 ] && { dxa=x32; vka=x86; }
    if [ -f deps/dxvk/$dxa/d3d11.dll ]; then
        run_dxvk "d3d11clear (Titania's own DXVK, the default)" "D3D11 OK" env -u TITANIA_DLL_PATH -u TITANIA_BUNDLED DXVK_LOG_PATH="$DXLOG" ../titania d3d11clear.exe 60
        run "TITANIA_BUNDLED=0 hides Titania's own DXVK" "cannot load dependency d3d11.dll" rc=53 env -u TITANIA_DLL_PATH TITANIA_BUNDLED=0 ../titania d3d11clear.exe 10
    else skip "d3d11clear (Titania's own DXVK)" "make deps"; fi
    if [ -f deps/vkd3d-proton/$vka/d3d12.dll ] && [ -f deps/dxvk/$dxa/dxgi.dll ] && [ "$B" = build ]; then
        run "d3d12clear (Titania's own VKD3D-Proton, the default)" "D3D12 OK" env -u TITANIA_DLL_PATH -u TITANIA_BUNDLED ../titania d3d12clear.exe 120
    fi
}
#@ wayland

export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/tmp/titania-xdg-$$}"; mkdir -p "$XDG_RUNTIME_DIR"; chmod 700 "$XDG_RUNTIME_DIR"
# a private kwin_wayland --virtual: kwin_start socket config-dir dbus-address [args...] sets KPID (empty: it did
# not come up). --no-lockscreen: KWin's screen locker follows the logind session it inherits (XDG_SESSION_ID); a
# session with LockedHint set (by the user's lock, or left behind by an earlier KWin that locked and was killed)
# made every test KWin start locked (kscreenlocker_greet --immediateLock): no keyboard focus or pointer for any
# client and every frame discarded, so the KWin tests failed in every run on that session (bug, topic 108).
# The config dir is private: KWin wrote kwinrc/kwinoutputconfig.json into the user's ~/.config, and a host
# /etc/xdg/kwinrc may start an input method (an on-screen keyboard client) that the empty InputMethod turns off.
kwin_start() {
    _ks=$1 _kc=$2 _kb=$3; shift 3
    KPID=; KWIN_WHY="kwin_wayland (or a private dbus-daemon) failed to start"
    # never without the private dir: an empty XDG_CONFIG_HOME is the user's ~/.config again
    if [ -z "$_kc" ] || [ ! -d "$_kc" ]; then KWIN_WHY="no private config directory for KWin (mktemp failed)"; return; fi
    KWIN_DIRS="$KWIN_DIRS $_kc"
    [ -f "$_kc/kwinrc" ] || printf '[Wayland]\nInputMethod=\n' > "$_kc/kwinrc"
    XDG_CONFIG_HOME=$_kc DBUS_SESSION_BUS_ADDRESS=$_kb kwin_wayland --virtual --no-lockscreen "$@" --socket $_ks --width 1280 --height 720 >/dev/null 2>&1 &
    KPID=$!; KWIN_PIDS="$KWIN_PIDS $KPID"
    # ready when a client sees its globals (the socket comes before the seat and outputs; a fixed sleep
    # was too short under load); without wayland-info: the socket and 2 s
    _ki=0; _up=
    while [ $_ki -lt 150 ] && kill -0 $KPID 2>/dev/null; do
        if [ -S "$XDG_RUNTIME_DIR/$_ks" ]; then
            if ! command -v wayland-info >/dev/null; then sleep 2; _up=1; break; fi
            _wi=$(WAYLAND_DISPLAY=$_ks timeout 5 wayland-info 2>/dev/null)
            if printf '%s\n' "$_wi" | grep -q "'xdg_wm_base'" && printf '%s\n' "$_wi" | grep -q "'wl_seat'" && printf '%s\n' "$_wi" | grep -q "'wl_output'"; then _up=1; break; fi
        fi
        sleep 0.1; _ki=$((_ki+1))
    done
    if [ -z "$_up" ]; then
        kill -0 $KPID 2>/dev/null && KWIN_WHY="kwin_wayland did not offer its globals within 15 s" || KWIN_WHY="kwin_wayland exited at its start"
        kill $KPID 2>/dev/null; wait $KPID 2>/dev/null; KPID=
    fi
}
# an installed KWin that did not come up: a failure; a skip only without dbus-daemon (TITANIA_TEST_KWIN=1: a failure too)
kwin_missing() {
    [ -n "$KBUS_ADDR" ] || KWIN_WHY="no private dbus-daemon for KWin"
    if [ -n "$TITANIA_TEST_KWIN" ] || command -v dbus-daemon >/dev/null; then cannot_run "$1" "$KWIN_WHY"
    else skip "$1" "$KWIN_WHY"; fi
}
ran_wayland=
par_serial_begin   # the compositor blocks
# an existing session (e.g. Plasma) is used unless a private compositor was requested
if [ -n "$WAYLAND_DISPLAY" ] && [ -z "$TITANIA_TEST_WESTON$TITANIA_TEST_KWIN" ] && want wayland; then
    wayland_tests "$WAYLAND_DISPLAY"; ran_wayland=1
fi
#@ wayland
if [ -n "$TITANIA_TEST_WESTON" ] && command -v weston >/dev/null && want wayland; then
    # GL renderer first: it advertises linux-dmabuf, which hardware Vulkan WSI (RADV, ANV, NVIDIA)
    # needs to present. pixman only offers wl_shm, which only software drivers (lavapipe) can use.
    WPID=
    for r in ${TITANIA_WESTON_RENDERER:-gl pixman}; do
        weston --backend=headless --renderer=$r --width=1280 --height=720 --socket=titania-weston-$$ --idle-time=0 --debug >/dev/null 2>&1 &
        WPID=$!; sleep 2
        if kill -0 $WPID 2>/dev/null; then break; fi
        WPID=
    done
    if [ -n "$WPID" ]; then
        WL_SHOT=1 WL_UNPACED=1 WAYLAND_DISPLAY=titania-weston-$$ wayland_tests "headless Weston, $r renderer"; ran_wayland=1
        # a compositor without the optional hint protocols (and without a seat): nothing is sent
        run "wlhints on Weston (none of the hint globals, no seat)" "WLHINTS OK" env WAYLAND_DISPLAY=titania-weston-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe
        run "wlhints startup token on Weston (the first mapped window uses XDG_ACTIVATION_TOKEN)" "WLHINTS OK" env WAYLAND_DISPLAY=titania-weston-$$ XDG_ACTIVATION_TOKEN=test-token TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe startup 1
        run "test_small_batch1_1440 title on Weston (window titles over 4 KB of UTF-8, WAYLAND_DEBUG checked by tests/title_wire.py)" "TITLE_WIRE OK" \
            sh -c "WAYLAND_DISPLAY=titania-weston-$$ WAYLAND_DEBUG=1 TITANIA_STRICT=1 ../titania test_small_batch1_1440.exe title 2>&1 | python3 -I ../../tests/title_wire.py"
        run "wlhints requests on Weston (WAYLAND_DEBUG checked by tests/wlproto.py: reshown toplevels keep title, app id, maximized, fullscreen; xdg parents of owned windows, dialogs, no cycles)" "WLPROTO OK" \
            sh -c "WAYLAND_DISPLAY=titania-weston-$$ WAYLAND_DEBUG=1 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe proto 2>&1 | python3 -I ../../tests/wlproto.py"
        kill $WPID 2>/dev/null; wait $WPID 2>/dev/null
    else cannot_run "Wayland tests on Weston" "weston failed to start"; fi
fi
#@ wayland
#@ clipseat
# the clipboard and drag and drop on a seat with a keyboard: headless Weston's fake seat (the focus follows the
# newest toplevel; there is no pointer input, so drags are tested through the test hooks)
if [ -n "$TITANIA_TEST_WESTON" ] && command -v weston >/dev/null && want clipseat; then
    weston --backend=headless --renderer=pixman --fake-seat --width=1280 --height=720 --socket=titania-clip-$$ --idle-time=0 >/dev/null 2>&1 &
    CPID=$!   # waits on the socket and on the server's SERVING, not fixed sleeps (load)
    timeout 20 sh -c 'until [ -S "$1" ] || ! kill -0 $2 2>/dev/null; do sleep 0.1; done' - "${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/titania-clip-$$" $CPID
    if kill -0 $CPID 2>/dev/null; then
        if picked "clipboard across processes on a seat (wl_data_device: text, PNG, uri-list, cut, HTML Format, RTF, registered and delayed formats)"; then
            sout=$(mktemp)
            (cd $T && WAYLAND_DISPLAY=titania-clip-$$ exec ../titania clipboard.exe serve 9000 >"$sout" 2>&1) & cp=$!
            timeout 30 sh -c 'until grep -q SERVING "$1" || ! kill -0 $2 2>/dev/null; do sleep 0.1; done' - "$sout" $cp
            rm -f -- "$sout"
        fi
        run "clipboard across processes on a seat (wl_data_device: text, PNG, uri-list, cut, HTML Format, RTF, registered and delayed formats)" "CLIPBOARD CROSS OK" \
            env WAYLAND_DISPLAY=titania-clip-$$ TITANIA_STRICT=1 ../titania clipboard.exe read
        [ -n "$cp" ] && { kill $cp 2>/dev/null; wait $cp 2>/dev/null; cp=; }
        run "clipboard with a native Wayland client (tests/wlpeer: MIME types both ways, focus rule, WM_DESTROYCLIPBOARD, WM_RENDERALLFORMATS)" "CLIPNATIVE OK" \
            env WAYLAND_DISPLAY=titania-clip-$$ ../../tests/clipnative.sh ../titania
        run "oledrag on a Wayland seat (injected offers, a drag the compositor refuses ends, the icon committed after start_drag: tests/dragicon.awk)" "OLEDRAG OK, icon" \
            sh -c "WAYLAND_DISPLAY=titania-clip-$$ WAYLAND_DEBUG=1 OLEDRAG_SEAT=1 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania oledrag.exe 2>&1 | awk -f ../../tests/dragicon.awk"
        kill $CPID 2>/dev/null; wait $CPID 2>/dev/null
    else cannot_run "clipboard with a native Wayland client" "weston --fake-seat failed to start"; fi
fi
#@ clipseat
#@ wayland
if [ -n "$TITANIA_TEST_KWIN" ] && command -v kwin_wayland >/dev/null && want wayland; then
    # KDE's compositor on its virtual backend (also exercises kde_output_order_v1), on a private D-Bus:
    # on the user's session bus it would take org.kde.KWin and org.freedesktop.ScreenSaver from Plasma
    KBUS=$(dbus-daemon --session --fork --print-address=1 --print-pid=1 2>/dev/null)
    KBUS_ADDR=$(echo "$KBUS" | sed -n 1p); KBUS_PID=$(echo "$KBUS" | sed -n 2p); KWIN_BUSES="$KWIN_BUSES $KBUS_PID"
    if [ -n "$KBUS_ADDR" ]; then
        KCFG=$(mktemp -d); kwin_start titania-kwin-$$ "$KCFG" "$KBUS_ADDR"
    else KPID=; KCFG=; fi
    if [ -n "$KPID" ] && kill -0 $KPID 2>/dev/null; then
        WAYLAND_DISPLAY=titania-kwin-$$ wayland_tests "KWin virtual"; ran_wayland=1
        kill $KPID 2>/dev/null; wait $KPID 2>/dev/null
    else kwin_missing "Wayland tests on KWin"; fi
    [ -n "$KBUS_PID" ] && kill $KBUS_PID 2>/dev/null
    [ -n "$KCFG" ] && rm -rf -- "$KCFG"
fi
#@ wayland
# vblank timing from real wp_presentation feedback: a private headless Weston at 144 Hz (DwmFlush
# paces at 144 Hz, the grid follows the compositor), and KWin with two outputs (one grid per source)
#@ weston144
if [ -n "$TITANIA_TEST_WESTON" ] && command -v weston >/dev/null && want weston144; then
    WR=${TITANIA_WESTON_RENDERER:-gl}; WR=${WR%% *}
    weston --backend=headless --renderer=$WR --width=1280 --height=720 --refresh-rate=144000 --socket=titania-weston144-$$ --idle-time=0 >/dev/null 2>&1 &
    WPID=$!; sleep 2
    if kill -0 $WPID 2>/dev/null; then
        # an hour of host suspend before the start: the compositor's CLOCK_MONOTONIC feedback is reported in QPC time (CLOCK_BOOTTIME)
        run "dwm on Weston at 144 Hz (presentation feedback anchors the vblank grid; after a host suspend)" "DWM WAYLAND OK" env WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania dwm.exe wayland 144
        run "dwm resume on Weston at 144 Hz (a simulated host resume while presenting: feedback, grid and QPC stay consistent)" "DWM RESUME OK" env WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_TEST_SUSPEND_OFFSET_MS=600000@1500 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania dwm.exe resume wayland 144
        # commit pacing of GDI frames (TITANIA_COMMIT_PACING): off by default, fifo-v1 barriers, commit-timing-v1
        # timestamps, both, and only the bookkeeping; each uses what the compositor has (Weston 15: both protocols)
        run "pace off by default on Weston at 144 Hz (no protocol objects, no bookkeeping)" "PACE WAYLAND OK" env WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania pace.exe wayland 144 off
        run "pace with TITANIA_COMMIT_PACING=fifo (GDI frames queue behind each other; hide/resize/destroy with a queued frame, hide while minimised, concurrent show/hide)" "PACE WAYLAND OK" env WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_COMMIT_PACING=fifo ../titania pace.exe wayland 144 fifo
        # a protocol error ends the process (rc 1); the event thread spun on the dead connection before.
        # The cause (interface, id, code) goes through tt_log, not only libwayland's stderr line
        run "a Wayland protocol error ends the process instead of hanging" "^PROTOERR OK" sh -c "out=\$(WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_TEST_HOOKS=1 timeout 60 ../titania pace.exe protoerr 2>&1); rc=\$?; printf '%s\\n' \"\$out\"; echo rc=\$rc; [ \$rc -eq 1 ] && printf '%s\\n' \"\$out\" | grep -q 'titania:.*Wayland connection lost: protocol error [0-9]* on [a-z_0-9]*@[0-9]' && echo PROTOERR OK"
        # bug: a hangup in the same poll as the error event (a slow event thread on a loaded machine) left
        # "Wayland connection lost" without the cause: the queued error event was never dispatched
        run "a Wayland protocol error with the hangup in the same poll still names the cause" "^PROTOERR OK" sh -c "out=\$(WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_TEST_HOOKS=1 TITANIA_TEST_WL_SLOW_POLL_MS=150 timeout 60 ../titania pace.exe protoerr 2>&1); rc=\$?; printf '%s\\n' \"\$out\"; echo rc=\$rc; [ \$rc -eq 1 ] && printf '%s\\n' \"\$out\" | grep -q 'titania:.*Wayland connection lost: protocol error [0-9]* on [a-z_0-9]*@[0-9]' && echo PROTOERR OK"
        run "pace with TITANIA_COMMIT_PACING=time" "PACE WAYLAND OK" env WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_COMMIT_PACING=time ../titania pace.exe wayland 144 time
        run "pace with TITANIA_COMMIT_PACING=both" "PACE WAYLAND OK" env WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_COMMIT_PACING=both ../titania pace.exe wayland 144 both
        run "pace with TITANIA_COMMIT_PACING=track (nothing asked of the compositor)" "PACE WAYLAND OK" env WAYLAND_DISPLAY=titania-weston144-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_COMMIT_PACING=track ../titania pace.exe wayland 144 none
        kill $WPID 2>/dev/null; wait $WPID 2>/dev/null
    else cannot_run "dwm on Weston at 144 Hz" "weston failed to start"; fi
fi
#@ weston144
# DPI on a scaled output: a private headless Weston at scale 2 (2560x1440 pixels, 1280x720 logical);
# geometry and DPI values follow the awareness a program chose by API, not the manifest's
#@ westonx2
if [ -n "$TITANIA_TEST_WESTON" ] && command -v weston >/dev/null && want westonx2; then
    WR=${TITANIA_WESTON_RENDERER:-gl}; WR=${WR%% *}
    weston --backend=headless --renderer=$WR --width=1280 --height=720 --scale=2 --socket=titania-westonx2-$$ --idle-time=0 >/dev/null 2>&1 &
    WPID=$!; sleep 2
    if kill -0 $WPID 2>/dev/null; then
        for how in unaware api unawareapi thread; do
            run "dpi on Weston at scale 2 ($how)" "DPI WAYLAND OK" env WAYLAND_DISPLAY=titania-westonx2-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania dpi.exe wl 2 $how
        done
        run "dpi on Weston at scale 2 (manifest PerMonitorV2 only: logical units, 96 DPI)" "DPI WAYLAND OK" env WAYLAND_DISPLAY=titania-westonx2-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania dpi_pm.exe wl 2 manifest
        kill $WPID 2>/dev/null; wait $WPID 2>/dev/null
    else cannot_run "dpi on Weston at scale 2" "weston failed to start"; fi
fi
#@ westonx2
#@ kwin2
if [ -n "$TITANIA_TEST_WESTON$TITANIA_TEST_KWIN" ] && command -v kwin_wayland >/dev/null && want kwin2; then
    KBUS=$(dbus-daemon --session --fork --print-address=1 --print-pid=1 2>/dev/null)
    KBUS_ADDR=$(echo "$KBUS" | sed -n 1p); KBUS_PID=$(echo "$KBUS" | sed -n 2p); KWIN_BUSES="$KWIN_BUSES $KBUS_PID"
    KPID= KCFG=
    if [ -n "$KBUS_ADDR" ]; then
        KCFG=$(mktemp -d); kwin_start titania-kwin2-$$ "$KCFG" "$KBUS_ADDR" --output-count 2
    fi
    if [ -n "$KPID" ] && kill -0 $KPID 2>/dev/null; then
        run "dwm on KWin with two outputs (a vblank grid per VidPn source)" "DWM MULTI OK" env WAYLAND_DISPLAY=titania-kwin2-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania dwm.exe multi
        run "pace on KWin with TITANIA_COMMIT_PACING=both (fifo-v1; no commit-timing-v1 on the virtual backend; a minimised window holds its frames: hide must not wait)" "PACE WAYLAND OK" env WAYLAND_DISPLAY=titania-kwin2-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_COMMIT_PACING=both ../titania pace.exe wayland 60 both
        kill $KPID 2>/dev/null; wait $KPID 2>/dev/null
    else kwin_missing "dwm on KWin with two outputs"; fi
    [ -n "$KBUS_PID" ] && kill $KBUS_PID 2>/dev/null
    [ -n "$KCFG" ] && rm -rf -- "$KCFG"
elif [ -n "$TITANIA_TEST_WESTON$TITANIA_TEST_KWIN" ]; then skip "dwm on KWin with two outputs" "kwin_wayland not installed"
fi
#@ kwin2
# swapchains on another process's window with explicit sync: KWin has linux-drm-syncobj-v1 (headless
# Weston, above, does not), on its virtual backend and a private D-Bus
#@ remote
if [ -n "$TITANIA_TEST_WESTON" ] && [ -z "$TITANIA_TEST_KWIN" ] && [ "$B" = build ] && command -v kwin_wayland >/dev/null && want remote; then
    KBUS=$(dbus-daemon --session --fork --print-address=1 --print-pid=1 2>/dev/null)
    KBUS_ADDR=$(echo "$KBUS" | sed -n 1p); KBUS_PID=$(echo "$KBUS" | sed -n 2p); KWIN_BUSES="$KWIN_BUSES $KBUS_PID"
    KPID= KCFG=
    if [ -n "$KBUS_ADDR" ]; then
        KCFG=$(mktemp -d); kwin_start titania-kwin-sync-$$ "$KCFG" "$KBUS_ADDR"
    fi
    if [ -n "$KPID" ] && kill -0 $KPID 2>/dev/null; then
        echo "== Remote swapchains (KWin virtual)"
        WAYLAND_DISPLAY=titania-kwin-sync-$$ remote_tests
        kill $KPID 2>/dev/null; wait $KPID 2>/dev/null
    else kwin_missing "remote swapchains on KWin (explicit sync)"; fi
    [ -n "$KBUS_PID" ] && kill $KBUS_PID 2>/dev/null
    [ -n "$KCFG" ] && rm -rf -- "$KCFG"
fi
#@ remote
# Explicit sync is only covered where a compositor with linux-drm-syncobj-v1 ran the remote tests.
# A run that was meant to cover the Wayland paths says so when it did not, instead of passing
# silently; TITANIA_REQUIRE_SYNC=1 makes that a failure.
if [ -n "$ran_wayland" ] && [ "$B" = build ] && [ -z "$sync_tested" ] && [ -z "$TITANIA_TEST_ONLY" ]; then
    if [ -n "$TITANIA_REQUIRE_SYNC" ]; then fail=$((fail+1)); printf '  FAIL  explicit sync (linux-drm-syncobj-v1) was not tested: no compositor with it ran the remote swapchain tests (TITANIA_REQUIRE_SYNC)\n'
    else skip "EXPLICIT SYNC NOT TESTED (linux-drm-syncobj-v1)" "no compositor with it ran the remote swapchain tests: kwin_wayland and wayland-info are needed; TITANIA_REQUIRE_SYNC=1 makes this a failure"; fi
fi
# the same with the compositor's keymap: KWin (headless Weston has no seat) with a German layout in
# its private config; keys go through Titania's xkb state as wl_keyboard delivers them. The optional
# protocols headless Weston lacks (pointer warp, ...) are tested on the same KWin.
#@ kwinde
if [ -n "$TITANIA_TEST_WESTON$TITANIA_TEST_KWIN" ] && command -v kwin_wayland >/dev/null && want kwinde; then
    KCFG=$(mktemp -d) && printf '[Layout]\nLayoutList=de\nUse=true\n' > "$KCFG/kxkbrc"
    KBUS=$(dbus-daemon --session --fork --print-address=1 --print-pid=1 2>/dev/null)
    KBUS_ADDR=$(echo "$KBUS" | sed -n 1p); KBUS_PID=$(echo "$KBUS" | sed -n 2p); KWIN_BUSES="$KWIN_BUSES $KBUS_PID"
    KPID=
    if [ -n "$KBUS_ADDR" ]; then
        kwin_start titania-kwin-de-$$ "$KCFG" "$KBUS_ADDR"
    fi
    if [ -n "$KPID" ] && kill -0 $KPID 2>/dev/null; then
        run "keyboard on KWin with a German keymap (the compositor's layout, keys through the xkb state)" "KEYBOARD OK" \
            env -u XKB_DEFAULT_LAYOUT WAYLAND_DISPLAY=titania-kwin-de-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania keyboard.exe
        run "wlhints on KWin (SetCursorPos warps the pointer: wp_pointer_warp_v1, no echo, mouse-look loop, locked-pointer hint; content-type-v1 game; no shortcuts inhibitor by default; toplevel icons; owned windows as xdg children and dialogs)" "WLHINTS OK" \
            env WAYLAND_DISPLAY=titania-kwin-de-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe wayland
        run "wlhints startup token on KWin (the first mapped window uses XDG_ACTIVATION_TOKEN; a focused process makes its child one)" "WLHINTS OK" \
            env WAYLAND_DISPLAY=titania-kwin-de-$$ XDG_ACTIVATION_TOKEN=test-token TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe startup 1
        for ks in 0 1 yes; do
            run "wlhints on KWin with TITANIA_INHIBIT_SHORTCUTS=$ks (keyboard-shortcuts-inhibit: only =1 inhibits, while fullscreen and focused)" "WLHINTS OK" \
                env WAYLAND_DISPLAY=titania-kwin-de-$$ TITANIA_INHIBIT_SHORTCUTS=$ks TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe inhibit
        done
        for ct in video none; do
            run "wlhints on KWin with TITANIA_CONTENT_TYPE=$ct (content-type-v1 on swapchain windows)" "WLHINTS OK" \
                env WAYLAND_DISPLAY=titania-kwin-de-$$ TITANIA_CONTENT_TYPE=$ct TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe content
        done
        for nw in 0 1; do
            run "wlhints on KWin, pointer on a content-surface (OpenGL) window, TITANIA_TEST_NO_POINTER_WARP=$nw (warp; unlock place through the warp / the content surface's lock hint)" "WLHINTS OK" \
                env WAYLAND_DISPLAY=titania-kwin-de-$$ TITANIA_TEST_NO_POINTER_WARP=$nw TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe glptr
        done
        run "wlhints requests on KWin (WAYLAND_DEBUG checked by tests/wlproto.py: reshown toplevels keep title, app id, maximized, fullscreen; xdg parents of owned windows, dialogs, no cycles)" "WLPROTO OK" \
            sh -c "WAYLAND_DISPLAY=titania-kwin-de-$$ WAYLAND_DEBUG=1 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wlhints.exe proto 2>&1 | python3 -I ../../tests/wlproto.py"
        if have_dbus; then
            run "tray_activation_517 on KWin (ProvideXdgActivationToken + zwlr_layer_shell_v1 positioned tray popup + SetWindowPos + Activate restore)" "TRAY_ACTIVATION_517 OK" dbus-run-session -- \
                sh -c "L=\${TMPDIR:-/tmp}/fake-sni-517wl-\$\$.log; : >\"\$L\"; python3 -I ../../tests/fake_sni.py 60 >\"\$L\" 2>&1 & P=\$!; i=0; until grep -q 'FAKE SNI READY' \"\$L\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; WAYLAND_DISPLAY=titania-kwin-de-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania tray_activation_517.exe wayland; R=\$?; kill \$P 2>/dev/null; rm -f \"\$L\"; exit \$R"
            run "tray_activation_517 on KWin fallback (TITANIA_TEST_NO_LAYER_SHELL=1: xdg_toplevel + xdg_activation_v1)" "TRAY_ACTIVATION_517 OK" dbus-run-session -- \
                sh -c "L=\${TMPDIR:-/tmp}/fake-sni-517fb-\$\$.log; : >\"\$L\"; python3 -I ../../tests/fake_sni.py 60 >\"\$L\" 2>&1 & P=\$!; i=0; until grep -q 'FAKE SNI READY' \"\$L\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; WAYLAND_DISPLAY=titania-kwin-de-$$ TITANIA_TEST_NO_LAYER_SHELL=1 TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania tray_activation_517.exe wayland; R=\$?; kill \$P 2>/dev/null; rm -f \"\$L\"; exit \$R"
        fi
        kill $KPID 2>/dev/null; wait $KPID 2>/dev/null
    else kwin_missing "keyboard and wlhints on KWin"; fi
    [ -n "$KBUS_PID" ] && kill $KBUS_PID 2>/dev/null
    rm -rf "$KCFG"
elif [ -n "$TITANIA_TEST_WESTON$TITANIA_TEST_KWIN" ]; then skip "keyboard and wlhints on KWin (pointer warp, content type, shortcuts inhibitor, icons, owned windows)" "kwin_wayland not installed"
fi
#@ kwinde
par_serial_end
run "xaudio2 (builtin XAudio2 2.9: voices, buffers, loops, rate conversion, matrices, filters, XAPOs; X3DAudio; hrtfapo; no 2.7 builtin)" "XAUDIO2 OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania xaudio2.exe
run "xaudio2 lifetime (operation sets of destroyed voices, DestroyVoice from callbacks, threads, Release from a callback, device loss -> OnCriticalError)" "XAUDIO2 LIFETIME OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_AUDIO=null ../titania xaudio2.exe lifetime
run_serial "dsound (DirectSound on WASAPI: buffers, cursors, looping, notifications, duplicates, primary buffer, cooperative levels, 3D, effects and their DMO interfaces; capture/duplex without devices)" "DSOUND OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dsound.exe
run_serial "dsound calls while it mixes (Lock, SetVolume, GetCurrentPosition, Play, Stop, Release return before the mixing pass ends and count; a thread ended or suspended while SetFX waits for an effect)" "DSOUND BUSY OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dsound.exe busy
#@ dsoundsrv
if want dsoundsrv; then
par_serial_begin
# the same on the sound server: the mix is recorded through WASAPI loopback (volume, pan, frequency, 3D, effects), capture records a test source
if ! pw-cli info 0 >/dev/null 2>&1 && command -v pipewire >/dev/null && command -v wireplumber >/dev/null; then pw_private_start; fi
if pw-cli info 0 >/dev/null 2>&1 && command -v wpctl >/dev/null; then
    run "dsound on the sound server (loopback-verified mixing, 3D and effects; DirectSoundCapture of a test source; full duplex)" "AUDIO DEVICES OK" \
        env TITANIA_STRICT=1 sh ../../tests/audio_devices.sh --mic-only ../titania dsound.exe
else skip "dsound on the sound server" "no PipeWire server (and none could be started)"; fi
par_serial_end
fi
#@ dsoundsrv
#@ xwma
if want xwma; then
# xWMA source voices decode with FFmpeg: test packets from FFmpeg's WMA v2 encoder
if command -v ffmpeg >/dev/null && have_av; then
    (cd $T && ffmpeg -loglevel error -y -f lavfi -i sine=frequency=1000:sample_rate=44100 -t 1 -ac 2 -c:a wmav2 -b:a 128k -f asf xwma.wma \
        && ffmpeg -loglevel error -y -i xwma.wma -map 0:a -c copy -f data xwma.raw)
    run "xaudio2 xWMA and XMA2 (FFmpeg: packet tables, play and loop regions, format checks)" "XAUDIO2 XWMA OK" env TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania xaudio2.exe xwma
else skip "xaudio2 xWMA" "no ffmpeg(1), or no FFmpeg for this runtime (titania --ffmpeg; 32-bit: lib32-ffmpeg or make deps)"; fi
fi
#@ xwma
run_serial "sync (events, mutexes, semaphores, waits, SignalObjectAndWait, APCs; per-object lock stress)" "SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sync.exe 3 part=rest
run_serial "sync stress (per-object lock stress, three rounds)" "SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sync.exe 3 part=stress
run_serial "sync clock (timers and a clock that is set, WaitOnAddress order and time limits)" "SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sync.exe 3 part=test_timer_clock_set,test_wait_on_address_fifo_and_stress
run_serial "sync waits (WaitForSingleObject, waitable timers, condition variables)" "SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sync.exe 3 part=test_wait_single,test_timers,test_condvars
run "sync events (events and semaphores)" "SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sync.exe 3 part=test_events,test_semaphores
run "sync names (a name ends with its last handle; timers far in the future)" "SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania sync.exe 3 part=test_name_ends_with_last_handle,test_timer_far_due
# topic 265: TITANIA_DEBUG=1 logs the named objects a program opens (and creates that exist or fail): name escaped, access,
# handle, error/status, caller; Titania's own calls (ntdll's through kernel32) and new objects are left out
run "sync: TITANIA_DEBUG traces named object opens with the caller (topic 265)" "OBJTRACE DIAG OK" sh -c "env TITANIA_DEBUG=1 ../titania sync.exe objtrace 2>&1 | tr -d '\r' > objtrace.out; ok=1
  grep -q 'OBJTRACE x64\|OBJTRACE i386' objtrace.out || ok=0
  grep -q 'CreateMutexW(\"TtTraceMx\", access 0) = 0x[0-9a-f]*, error 0xb7 from sync.exe+0x' objtrace.out || ok=0
  grep -qF 'OpenMutexW(\"Global\\TtTrace\\x22Q\\x01'\$(printf '\303\251')'\", access 0x100000) = (nil), error 0x2 from sync.exe+0x' objtrace.out || ok=0
  grep -q 'OpenEventA(\"TtTraceMx\", access 0x2) = (nil), error 0x6 from sync.exe+0x' objtrace.out || ok=0
  grep -q 'OpenMutexA(NULL, access 0x100000) = (nil), error 0x57 from sync.exe+0x' objtrace.out || ok=0
  grep -qF 'NtOpenMutant(\"\\Sessions\\1\\BaseNamedObjects\\TtTraceMx\", access 0x100000) = 0x' objtrace.out || ok=0
  grep -qF 'NtOpenMutant(\"\\BaseNamedObjects\\TtTraceMx\", access 0x100000) = (nil), status 0xc0000034 from sync.exe+0x' objtrace.out || ok=0
  grep -qF 'NtOpenMutant(NULL, access 0x100000) = (nil), status 0xc0000005 from sync.exe+0x' objtrace.out || ok=0
  grep -qF 'NtOpenMutant[root 0xdead0](NULL, access 0x100000) = (nil), status 0xc0000005' objtrace.out || ok=0
  grep -q 'CreateMutexA(\|OpenMutexW(\"TtTraceMx\"' objtrace.out && ok=0
  [ \$ok = 1 ] && echo 'OBJTRACE DIAG OK' || cat objtrace.out; rm -f objtrace.out"
par_group iocp
run "iocp async files on io_uring (every request pends: TITANIA_IO_URING=always)" "IOCP ASYNC OK" env TITANIA_STRICT=1 TITANIA_IO_URING=always ../titania iocp.exe async
run "iocp thread-pool I/O on io_uring (every file request pends: completions from the ring thread)" "IOCP TPIO OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_IO_URING=always ../titania iocp.exe tpio
run "iocp async files without io_uring (TITANIA_IO_URING=0)" "IOCP ASYNC OK" env TITANIA_STRICT=1 TITANIA_IO_URING=0 ../titania iocp.exe async
run "iocp: FILE_FLAG_NO_BUFFERING without io_uring still pends, one packet each (TITANIA_IO_URING=0)" "IOCP UNBUFFERED OK" env TITANIA_STRICT=1 TITANIA_IO_URING=0 ../titania iocp.exe unbuffered
run "iocp: CancelIoEx after part of a read: aborted, with the bytes read (TITANIA_IO_URING=short test hook)" "IOCP CANCELPART OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_IO_URING=short ../titania iocp.exe cancelpart
run "iocp: an overlapped write that fails after a part fails (ERROR_DISK_FULL; TITANIA_IO_URING=wfail test hook)" "IOCP WFAIL OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_IO_URING=wfail ../titania iocp.exe wfail
# an overlapped read of a file whose start alone is in the page cache completes whole (RWF_NOWAIT reads the cached
# part; the rest comes from the ring). GNU dd's nocache flags evict it (posix_fadvise DONTNEED).
if ! picked "iocp: an overlapped read of a partly cached file completes whole" "iocp partly cached read"; then :
elif dd if=/dev/zero of="$T/partial.bin" bs=1M count=8 oflag=nocache conv=fdatasync 2>/dev/null && dd if="$T/partial.bin" of=/dev/null bs=1M count=8 iflag=nocache 2>/dev/null \
        && dd if="$T/partial.bin" of=/dev/null bs=4096 count=1 2>/dev/null; then
    run "iocp: an overlapped read of a partly cached file completes whole" "IOCP PARTIAL OK" env TITANIA_STRICT=1 ../titania iocp.exe partial partial.bin
    par_defer "rm -f '$T/partial.bin'"
else skip "iocp partly cached read" "dd without iflag/oflag=nocache"; fi
# the same programs with the working directory on tmpfs, wherever the build lives (bug: tmpfs has no
# RWF_NOWAIT for reads and every overlapped read pended; iocp.exe tmpfs checks /dev/shm itself)
if [ -d /dev/shm ] && [ -w /dev/shm ]; then
    run "iocp on tmpfs (working directory in /dev/shm: overlapped file I/O completes at once, as on disk)" "IOCP OK" sh -c 'D=$(mktemp -d /dev/shm/titania-iocp.XXXXXX) || exit 1; trap "rm -rf \"\$D\"" EXIT; cd "$D" && env TITANIA_STRICT=1 "$1/../titania" "$1/iocp.exe"' sh "$PWD/$T"
    run "iocp async files on tmpfs (TITANIA_IO_URING=always)" "IOCP ASYNC OK" sh -c 'D=$(mktemp -d /dev/shm/titania-iocp.XXXXXX) || exit 1; trap "rm -rf \"\$D\"" EXIT; cd "$D" && env TITANIA_STRICT=1 TITANIA_IO_URING=always "$1/../titania" "$1/iocp.exe" async' sh "$PWD/$T"
    run "iocp tmpfs without io_uring (TITANIA_IO_URING=0)" "IOCP TMPFS OK" env TITANIA_STRICT=1 TITANIA_IO_URING=0 ../titania iocp.exe tmpfs
else skip "iocp on tmpfs" "no /dev/shm"; fi
par_group ""
run "gameinput (Windows.Gaming.Input gamepad/raw controller/racing wheel/flight stick, events, vibration; winmm joysticks and capture)" "GAMEINPUT OK" \
    sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; FAKE_PAD_32=$PAD32 python3 -I ../../tests/fake_gi.py \"\$D\" & env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 TITANIA_INPUT_DIR=\"\$D\" TITANIA_SYSFS=\"\$D\" ../titania gameinput.exe; R=\$?; wait; exit \$R"
par_group clipboard
run "clipboard (text and image synthesis, delayed rendering, owners, listeners, registered formats; DragAcceptFiles/DragQueryFile; the OLE clipboard)" "CLIPBOARD OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania clipboard.exe
par_group ""
run "ime (imm32 contexts and composition strings, WM_IME_* and the WM_CHAR fallback, injected text-input-v3 events)" "IME OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania ime.exe
run "oledrag (RegisterDragDrop/RevokeDragDrop, DoDragDrop mouse tracking, IDropTarget and IDataObject for injected Wayland offers)" "OLEDRAG OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania oledrag.exe
run "repaint (invalidation of children, hidden pages, WM_SETREDRAW, keys to the focus window)" "REPAINT OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 ../titania repaint.exe
run "rawinput (RegisterRawInputDevices/GetRegisteredRawInputDevices, GetRawInputBuffer batches and WOW64 blocks, a raw input thread, RIDEV_NOLEGACY/PAGEONLY/EXCLUDE/DEVNOTIFY, per-device targets)" "RAWINPUT OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania rawinput.exe
# keyboard layouts on a German xkb keymap from the environment (no compositor)
run "keyboard (German layout from XKB_DEFAULT_LAYOUT: HKL/KLID, MapVirtualKey, VkKeyScan, ToUnicode/ToAscii with AltGr and dead keys, AltGr as Ctrl+Alt messages, Load/ActivateKeyboardLayout, GetKeyNameText)" "KEYBOARD OK" \
    env -u XKB_DEFAULT_RULES -u XKB_DEFAULT_MODEL -u XKB_DEFAULT_VARIANT -u XKB_DEFAULT_OPTIONS WAYLAND_DISPLAY=titania-none-$$ XKB_DEFAULT_LAYOUT=de TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania keyboard.exe
par_group imgcache
run "imgcache (PE images mapped from the image cache: contents, relocation, copy-on-write, protections, invalidation)" "IMGCACHE OK" env TITANIA_STRICT=1 XDG_CACHE_HOME=$PWD/$B/test-cache ../titania imgcache.exe
run "imgcache without the cache (TITANIA_IMAGE_CACHE=0)" "IMGCACHE OK" env TITANIA_STRICT=1 TITANIA_IMAGE_CACHE=0 ../titania imgcache.exe
run "imgcache changed (a file changed with its size and date kept, or just now, never gives the old copy)" "IMGCACHE OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkdir "$D/c"; XDG_CACHE_HOME=$D/c TITANIA_STRICT=1 ../titania imgcache.exe changed' "$PWD/$T/syncfail.so"
run "imgcache kept (a copy gets its lasting name and the next process uses it)" "IMGCACHE OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkdir "$D/c"; XDG_CACHE_HOME=$D/c TITANIA_STRICT=1 ../titania imgcache.exe kept' "$PWD/$T/syncfail.so"
run "imgcache refused (a copy the disk does not have gets no lasting name: zeros after a power loss)" "IMGCACHE OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkdir "$D/tt_syncfail_full"; LD_PRELOAD="$0" XDG_CACHE_HOME=$D/tt_syncfail_full TITANIA_STRICT=1 ../titania imgcache.exe refused' "$PWD/$T/syncfail.so"
par_group ""
run "pipe with a thread per pending operation (TITANIA_IO_URING=0)" "PIPE OK" env TITANIA_STRICT=1 TITANIA_IO_URING=0 ../titania pipe.exe
run "mfsession (Media Foundation topologies, presentation clock, MFT enumeration, media session and sinks without media)" "MFSESSION OK" env TITANIA_STRICT=1 TITANIA_TEST_SUSPEND_OFFSET_MS=3600000 ../titania mfsession.exe
#@ mfsession
if want mfsession; then
# playback decodes with FFmpeg: clips made by ffmpeg(1) (H.264/AAC MP4 with keyframes every 0.5 s, VP9/Opus WebM, WMV2/WMA2 ASF, HEVC/MP3 MKV)
if command -v ffmpeg >/dev/null && have_av; then
    (cd $T && ffmpeg -loglevel error -y -f lavfi -i color=c=red:s=64x48:r=10 -f lavfi -i sine=frequency=440:sample_rate=44100 -t 2 -ac 2 -c:v libx264 -g 5 -pix_fmt yuv420p -c:a aac mfsess.mp4 \
        && ffmpeg -loglevel error -y -f lavfi -i sine=frequency=1000:sample_rate=8000 -t 0.5 -ac 1 -c:a pcm_s16le mftest.wav \
        && echo "not a media file" > notmedia.txt
     ffmpeg -loglevel error -y -f lavfi -i color=c=blue:s=64x48:r=10 -f lavfi -i sine=frequency=660:sample_rate=48000 -t 1 -ac 2 -c:v libvpx-vp9 -pix_fmt yuv420p -c:a libopus mfsess.webm 2>/dev/null || rm -f mfsess.webm
     ffmpeg -loglevel error -y -f lavfi -i color=c=0x008000:s=64x48:r=10 -f lavfi -i sine=frequency=880:sample_rate=44100 -t 1 -ac 2 -c:v wmv2 -c:a wmav2 mfsess.wmv 2>/dev/null || rm -f mfsess.wmv
     ffmpeg -loglevel error -y -f lavfi -i color=c=yellow:s=64x48:r=10 -f lavfi -i sine=frequency=550:sample_rate=44100 -t 1 -ac 2 -c:v libx265 -x265-params log-level=error -pix_fmt yuv420p -c:a libmp3lame mfsess.mkv 2>/dev/null || rm -f mfsess.mkv)
    run "mfsession playback (FFmpeg: source resolver, media source, decoder/converter MFTs, session into sample grabbers, pause/seek/stop/rate, audio renderer, video renderer)" "MFSESSION MEDIA OK" \
        env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania mfsession.exe media
    run_serial "mfsession resume (a session plays through a simulated host resume: the audio renderer's clock does not leap, nothing is dropped)" "MFSESSION RESUME OK" \
        env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_TEST_SUSPEND_OFFSET_MS=600000@3000 ../titania mfsession.exe resume
else skip "mfsession playback" "no ffmpeg(1), or no FFmpeg for this runtime (titania --ffmpeg; 32-bit: lib32-ffmpeg or make deps)"; fi
fi
#@ mfsession
# (the EVR's mixer needs Direct3D 9: Titania's own DXVK, which TITANIA_BUNDLED=0 above hides)
run "mfengine (media engine class factory, time ranges, errors, engine state and Shutdown without media)" "MFENGINE OK" env -u TITANIA_BUNDLED TITANIA_STRICT=1 ../titania mfengine.exe
#@ mfengine
if want mfengine; then
# mfeng.mp4: 64x48 H.264 + AAC, 1 s red then 1 s blue, a keyframe every 0.5 s (in a runtime that has FFmpeg, HAVE_AV)
if command -v ffmpeg >/dev/null && have_av; then
    (cd $T && ffmpeg -loglevel error -y -f lavfi -i "color=c=red:s=64x48:r=10:d=1[r];color=c=blue:s=64x48:r=10:d=1[b];[r][b]concat=n=2:v=1:a=0" \
        -f lavfi -i sine=frequency=440:sample_rate=44100 -t 2 -ac 2 -c:v libx264 -g 5 -pix_fmt yuv420p -c:a aac mfeng.mp4 \
        && ffmpeg -loglevel error -y -f lavfi -i color=c=red:s=64x48:r=10:d=1 -f lavfi -i sine=frequency=440:sample_rate=44100:duration=4 \
            -ac 2 -c:v libx264 -g 5 -pix_fmt yuv420p -c:a aac mfeng_short.mp4 \
        && echo "not a media file" > notmedia.txt)
    run "mfengine playback (FFmpeg: load events in order on the engine's thread, audio mode to the end, frame server into WIC bitmaps with letterboxing, paused seek, loop, autoplay from a byte stream, bad sources)" "MFENGINE MEDIA OK" \
        env -u TITANIA_BUNDLED WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania mfengine.exe media
    if have_dll d3d11.dll && have_dll dxgi.dll; then
        run "mfengine D3D11 (DXVK: DXGI device manager, DXGI surface buffers, source reader into textures, media engine frame server with TransferVideoFrame into BGRA/RGBA/NV12 textures)" "MFENGINE D3D OK" \
            env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null DXVK_LOG_LEVEL=warn ../titania mfengine.exe d3d
    else skip "mfengine D3D11" "set TITANIA_DLL_PATH to a DXVK build"; fi
else skip "mfengine playback" "no ffmpeg(1), or no FFmpeg for this runtime (titania --ffmpeg; 32-bit: lib32-ffmpeg or make deps)"; fi
fi
#@ mfengine
par_group dshow
run "dshow (DirectShow: filter graph manager, events, system clock, allocator, File Source, renderers and Sample Grabber without media)" "DSHOW OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dshow.exe
#@ dshow
if want dshow; then
# playback decodes with FFmpeg (a runtime that has it, HAVE_AV): clips made by ffmpeg(1), top half red, bottom half blue
if command -v ffmpeg >/dev/null && have_av; then
    dshow_clips
    run "dshow playback files (FFmpeg splitter: RenderFile to EC_COMPLETE, raw AVI and WAV files, odd sizes, stale pins)" "DSHOW MEDIA OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dshow.exe media part=test_files,test_render_mp4
    run "dshow playback RGB24 (sample grabber colours, seeking, Stop/Run, stop position, one-shot)" "DSHOW MEDIA OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dshow.exe media part=test_grabber_24
    run "dshow playback RGB32 (the same with RGB32)" "DSHOW MEDIA OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dshow.exe media part=test_grabber_32
    run "dshow playback I420 (the same with I420)" "DSHOW MEDIA OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dshow.exe media part=test_grabber_12
    run "dshow playback window (video window as a child window)" "DSHOW MEDIA OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dshow.exe media part=test_video_window
    run "dshow playback VMR-9 (VMR-9 windowless; a one-shot grabber that is no renderer)" "DSHOW MEDIA OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania dshow.exe media part=test_vmr9_windowless,test_oneshot_not_renderer
    for st in audio video scaler; do
        run "dshow without the $st decoder (that stream ends at once, the graph completes; scaler: EC_ERRORABORT)" "DSHOW NODECODER OK" \
            env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_TEST_DSHOW_DECODER_FAIL=$st ../titania dshow.exe nodecoder
    done
else skip "dshow playback" "no ffmpeg(1), or no FFmpeg for this runtime (titania --ffmpeg; 32-bit: lib32-ffmpeg or make deps)"; fi
fi
#@ dshow
par_group ""
run "wmvcore (Windows Media Format SDK: sync/async reader API without media, profile manager, editor, writer stubs, URL helpers)" "WMVCORE OK" env TITANIA_STRICT=1 ../titania wmvcore.exe
#@ wmvcore
if want wmvcore; then
# a WMV2/WMA2 ASF clip by ffmpeg(1): 64x48 at 10 fps, top half red for 1 s then green, bottom half blue, key frames every
# 0.5 s, a stereo sine, title/author tags; in a runtime that has FFmpeg (HAVE_AV)
if command -v ffmpeg >/dev/null && have_av; then
    (cd $T && ffmpeg -loglevel error -y -f lavfi -i "color=c=red:s=64x48:r=10:d=1,format=yuv420p[a];color=c=green:s=64x48:r=10:d=1,format=yuv420p[b];[a][b]concat=n=2:v=1:a=0,drawbox=y=24:w=64:h=24:color=blue:t=fill" \
        -f lavfi -i sine=frequency=440:sample_rate=44100 -t 2 -ac 2 -c:v wmv2 -g 5 -b:v 300k -c:a wmav2 -metadata title="Titania test" -metadata author="Tester" wmvcore.wmv \
     && echo "not a media file" > wmvcore_notmedia.txt) || rm -f $T/wmvcore.wmv
    if [ -f $T/wmvcore.wmv ]; then
        run "wmvcore media (IWMSyncReader on a WMV2/WMA2 clip: outputs, colours, seeking, selection, compressed samples, allocators; IWMReader callbacks, pacing, user clock, pause; editor)" "WMVCORE MEDIA OK" \
            env TITANIA_STRICT=1 ../titania wmvcore.exe media wmvcore.wmv wmvcore_notmedia.txt
    elif ffmpeg -hide_banner -encoders 2>/dev/null | grep -q ' wmv2 '; then cannot_run "wmvcore media" "ffmpeg(1) could not make the WMV2/WMA2 clip"
    else skip "wmvcore media" "this ffmpeg(1) has no WMV2 encoder"; fi
else skip "wmvcore media" "no ffmpeg(1), or no FFmpeg for this runtime (titania --ffmpeg; 32-bit: lib32-ffmpeg or make deps)"; fi
fi
#@ wmvcore
run "formatmsg (FormatMessage: system/ntdll/module message tables, inserts, formats, wrapping, languages, errors)" "FORMATMSG OK" env TITANIA_STRICT=1 ../titania formatmsg.exe
par_group clipboard
run "richedit (riched20/msftedit/riched32: classes, text and RTF in/out, selections, formats, links and EN_LINK, read-only license display with scrolling, lines, find, undo, notifications)" "RICHEDIT OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania richedit.exe
par_group ""
par_group usp10
run "usp10 (Uniscribe: itemization and bidi levels, shaping with HarfBuzz and the cmap fallback, placement, drawing, carets, breaks, digit substitution, OpenType tags, script caches, ScriptString)" "USP10 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania usp10.exe
run "usp10 without HarfBuzz (the cmap/ICU fallback shaper)" "USP10 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_USP10_NO_HARFBUZZ=1 ../titania usp10.exe
par_group ""
run "shelllink (IShellLinkW/A, IPersistFile, IPersistStream on real .lnk files; links from other writers; SHGetFileInfo, ExtractIcon)" "SHELLLINK OK" env TITANIA_STRICT=1 ../titania shelllink.exe
par_group shfileop
run "shfileop (SHFileOperation: delete/rename/copy/move rules, FOF_FILESONLY, RENAMEONCOLLISION + name mappings, ALLOWUNDO to a test XDG trash, directory symlinks never entered, read-only/open files)" "SHFILEOP OK" env TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 XDG_DATA_HOME=$PWD/$B/titania-test-trash ../titania shfileop.exe
# review 227 H1: the $HOME guard, against a fake home only (a regression loses that, never the real one): HOME as its
# real path, then through the alias home -> var/home (the Fedora Atomic layout); the prefix stays TITANIA_PREFIX
run "shfileop guard (\$HOME, its ancestors and their linked spellings are never deleted or moved; fake HOME)" "SHFILEOP GUARD OK" sh -c "G='$PWD/$B/titania-test-home'; rm -rf \"\$G\" && mkdir -p \"\$G/var/home/u\" && echo canary > \"\$G/var/home/u/canary.txt\" && ln -s var/home \"\$G/home\" && for h in \"\$G/var/home/u\" \"\$G/home/u\"; do o=\$(HOME=\"\$h\" TITANIA_STRICT=1 XDG_DATA_HOME='$PWD/$B/titania-test-trash-guard' ../titania shfileop.exe guard \"Z:\$G\" 2>&1); echo \"\$o\"; echo \"\$o\" | grep -q '^SHFILEOP GUARD PASS' || exit 1; [ -f \"\$G/var/home/u/canary.txt\" ] || exit 1; done; echo SHFILEOP GUARD OK"
run "delguard_590 (deletes that must not reach the user's files: cmd rd/del, DelNode, scrrun, SHFileOperation; [ ] and host names in FindFirstFile)" "DELGUARD OK" sh ../../tests/delguard_590.sh "$PWD/$B"
par_group ""
# ShellExecute opens documents and URLs in the desktop's handler: a stand-in xdg-open that logs its
# arguments comes first on PATH (the tests never start the real one); a desktop session is named (headless has no
# handler: SE_ERR_NOASSOC since c9863e76), titania-none-$$ so no compositor is reached
FAKEXDG=$(mktemp -d) && printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"$TT_FAKE_XDG_LOG"\n' >"$FAKEXDG/xdg-open" && chmod +x "$FAKEXDG/xdg-open" && : >"$FAKEXDG/log" && : >"$FAKEXDG/a\" --inject \"b.ttshx" &&
run "shelldefaults (Explorer\\Shell Folders and User Shell Folders as on a fresh Windows, consistent with SHGetFolderPath/SHGetKnownFolderPath; redirection; HKCR default handlers, ShellExecute through HKCR verbs, hostopen.exe)" "SHELLDEFAULTS OK" env WAYLAND_DISPLAY=titania-none-$$ PATH="$FAKEXDG:$PATH" TT_FAKE_XDG_LOG="$FAKEXDG/log" TT_QUOTE_FILE="$FAKEXDG/a\" --inject \"b.ttshx" TITANIA_STRICT=1 ../titania shelldefaults.exe
par_defer "[ -d '$FAKEXDG' ] && rm -rf '$FAKEXDG'"
run "setupapi (INF parsing and queries, file queues, INF section installs from files and cabinets, SetupIterateCabinet, SetupCopyOEMInf, OS components, SetupDiSetDeviceRegistryProperty; advpack, sfc, regsvr32, WOW64 redirection)" "SETUPAPI OK" env TITANIA_STRICT=1 ../titania setupapi.exe
par_group msi
run "msi (Windows Installer: database API and SQL, packages, conditions, formatting, install/repair/upgrade/remove, registration queries, msiexec, ShellExecute; cabinet.dll FDI)" "MSI OK" env TITANIA_STRICT=1 ../titania msi.exe
run "msi names (RemoveRegistry and Registry rows whose key formats to nothing, to the key above or to one beside it delete nothing)" "MSI NAMES OK" sh -c 'P=$(mktemp -d) || exit 1; TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania msi.exe names; r=$?; rm -rf "$P"; exit $r'
run "msi patches (transforms: MsiDatabaseApplyTransform, TRANSFORMS; .msp: PATCH=, MsiApplyPatch, MsiApplyMultiplePatches, MsiRemovePatches, patch queries and registration, msiexec /p /update /uninstall)" "MSI PATCH OK" env TITANIA_STRICT=1 ../titania msi_patch.exe
run "msi: the builtin msiexec runs elevated with TITANIA_UAC=1 (its custom actions)" "MSI MSIEXEC UAC OK" env TITANIA_STRICT=1 TITANIA_UAC=1 ../titania msi.exe msiexecuac
par_group ""
run "storage (structured storage: compound files v3/v4, IStorage/IStream, transactions, share modes, ILockBytes, damaged files; property sets; OLE persistence; monikers)" "STORAGE OK" env TITANIA_STRICT=1 ../titania storage.exe
run "propsys (PSCreateMemoryPropertyStore, InitPropVariantFrom*, VariantCompare, PropVariantCompareEx, PSGetPropertyKeyFromName, PSStringFromPropertyKey, PropVariantTo*)" "PROPSYS OK" env TITANIA_STRICT=1 ../titania propsys.exe
run "wmi (wbemprox COM interfaces + async queries + refresher, wmiutils IWbemPath/StatusCodeText, wbemdisp SWbemLocator/IDispatch/WinMGMTS, wmi.dll ETW/WMI exports)" "WMI OK" env TITANIA_STRICT=1 ../titania wmi.exe
run "fusion (GetCachePath, ClearDownloadCache, InitializeFusion, CreateAssemblyNameObject/IAssemblyName, CreateAssemblyCache/IAssemblyCache, CreateAssemblyEnum/IAssemblyEnum, CreateInstallReferenceEnum, CreateApplicationContext, the .NET 4 constant answers: history trio, InstallCustomModule, NukeDownloadedCache)" "FUSION OK" env TITANIA_STRICT=1 ../titania fusion.exe
run "netapi32 (netapi32.dll + netutils/wkscli + mpr.dll: NetApiBuffer, Wksta/Server/TOD/Disks/Shares/Uses/Users/Groups/LocalGroups/Schedule/WebDAV/NetBIOS/DC, WNet/Multinet)" "NETAPI32 OK" env TITANIA_STRICT=1 ../titania netapi32.exe
run "msctf_scard (msctf.dll TSF COM/exports/InputScope, winscard.dll PC/SC DB/PCI/GetStatusChange/Cancel/Cache, avicap32.dll VFW capture window/V4L2)" "MSCTF_SCARD OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania msctf_scard.exe
run "p1_closure_434 (p1-2 audio drivers/ACM/MCI/midimap/msacm32.drv/dmusic32, p1-4 VFW codecs/MCI/wmvcore/avicap32, p1-5 DirectPlay/DirectPlay8/NATHelp/Voice/dpwsockx)" "P1_CLOSURE_434 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania p1_closure_434.exe
run "p2_ui_435 (windowscodecs 100 IWIC*_Proxy, windowscodecsext, shdocvw, DCompositionCreateSurfaceHandle, DwmEnableMMCSS, msctf TF_*)" "P2_UI_435 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p2_ui_435.exe
run "p2_web_436 (xmllite reader/writer round-trip, hlink COM/APIs, urlmon streams/downloads/stubs, iertutil, ieframe, mshtml/npmshtml, bcp47langs, scrrun)" "P2_WEB_436 OK" env TITANIA_STRICT=1 ../titania p2_web_436.exe
run "p2_sec_439 (wldap32 61 aliases, mpr, credui, cryptui, authz, ntdsapi, ncrypt, srvcli, davclnt, scardsvr, kerberos, msv1_0, schannel, wtsapi32, winscard)" "P2_SEC_439 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p2_sec_439.exe
run "p2_inst_440 (setupapi 73 remaining exports, updspapi 74 exports, advpack 81 exports + NeedReboot, sfc/sfc_os SfcIsKeyProtected/SRSetRestorePoint, difxapi 12 exports)" "P2_INST_440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p2_inst_440.exe
run "p2_diag_441 (faultrep, wimgapi, sxs, mstask, mspatcha, pdh Vb*, rstrtmgr RmReserveHeap, dbghelp, imagehlp, msi)" "P2 DIAG 441 OK" env TITANIA_STRICT=1 ../titania p2_diag_441.exe
run "shellns_590 (shell32: item ID lists, virtual folders, IShellFolder, IShellLinkDataList, stock icons)" "shellns_590: all tests passed" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 XDG_DATA_HOME=$PWD/$B/titania-test-trash-ns ../titania shellns_590.exe
run "p3_shell32_444 (shell32 202 REAL-Wine closure: PIDLs, IShellFolder2, IShellItem2/Array, CIDA, env subst, paths, drives, recycle bin, SHReg/SHPropStg, IImageList, menus/views, ChangeNotify lock, settings/localized/links)" "P3_SHELL32_444 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_shell32_444.exe
run "p3_kernel_sat_445 (esent, mscms, atl/Registrar, atlthunk W^X, powrprof, icu/icuuc/icuin, userenv, version, winsta, vssapi, tbs, virtdisk, cldapi, vdmdbg, srclient, wofutil)" "P3_KERNEL_SAT_445 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_kernel_sat_445.exe
run "p3_ui_core_446 (msftedit/riched20 CreateTextServices + IIDs, user32 112, gdi32 46, imm32 62, uxtheme 36, dwmapi 13, comctl32 16, usp10 3, msimg32 2)" "P3_UI_CORE_446 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_ui_core_446.exe
run "p3_com_oleaut_451 (oleaut32 270 REAL-Wine closure: VARIANT matrix/arith/dec/cy/format/udate/font/picture/CreateDispTypeInfo/CreateTypeLib2 + 10 COM satellite DLLs)" "P3_COM_OLEAUT_451 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_com_oleaut_451.exe
run "p3_kernel_453 (kernelbase + kernel32 + sechost REAL-Wine closure: AWE physical pages, VM/Heap/FromApp, aux counters, TZ Ex, DeriveCapabilitySidsFromName, Resource EnumEx/UpdateResource, NLS/MUI, volumes/DOS devices/transacted/backup/mailslots, console aliases/ConPTY, UMS, tape, thunks, sechost I_Sc*)" "P3_KERNEL_453 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania p3_kernel_453.exe; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'   # (a prefix of its own: the time zone it sets is that of the whole prefix)
run "eat_sparse_p0_467 (12 P0 Security/Device/COM satellites 100% Wine .spec EAT closure: cfgmgr32 Dev*/SwDevice*/CM_*, coml2 Stg*, oleacc IID/Proxy/Acc*, mpr pwcache/WNet*, dbgeng, amsi Uac*, slc/sppc SAM/SLp*, wintrust WVTAsn1/WTHelper/CI, tdh, wevtapi, authz)" "EAT_SPARSE_P0_467 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania eat_sparse_p0_467.exe
run "wine_impl_sec_bt_snmp_474 (19 DLLs 100% Wine .spec closure: ntdsapi/davclnt/kerberos/msv1_0/scardsvr + bluetoothapis/bthprops.cpl/irprops.cpl + snmpapi/wsnmp32/inetmib1/mgmtapi/wsdapi/clusapi/ndfapi/query/mprapi/msports/traffic)" "WINE_IMPL_SEC_BT_SNMP_474 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wine_impl_sec_bt_snmp_474.exe
par_group msi
#@ wixl
if want wixl; then
if command -v wixl >/dev/null 2>&1; then
    (cd $T && printf 'hello\r\n' > msi_wixl_hello.txt && wixl -o msi_wixl.msi ../../tests/msi_wixl.wxs)
    run "msi with a package built by wixl (msitools): query, install, remove" "MSI WIXL OK" env TITANIA_STRICT=1 ../titania msi.exe wixl msi_wixl.msi
    (cd $T && printf 'not a program' >msi_svc_bad.txt && wixl -D Kind=good -D Src=services.exe -D Code={6A2B3C4D-5E6F-4071-8293-A4B5C6D70001} -o msi_svc_good.msi ../../tests/msi_svc.wxs &&
        wixl -D Kind=driver -D Src=msi_svc_bad.txt -D Code={6A2B3C4D-5E6F-4071-8293-A4B5C6D70002} -o msi_svc_driver.msi ../../tests/msi_svc.wxs &&
        wixl -D Kind=bad -D Src=msi_svc_bad.txt -D Code={6A2B3C4D-5E6F-4071-8293-A4B5C6D70003} -o msi_svc_bad.msi ../../tests/msi_svc.wxs)
    run "msi service actions (InstallServices, StartServices, StopServices, DeleteServices; a driver is not started, a failed start fails the install and removes the service)" "MSI SERVICES OK" env TITANIA_STRICT=1 ../titania msi.exe services msi_svc_good.msi msi_svc_driver.msi msi_svc_bad.msi
    (cd $T && wixl -o msi_ca.msi ../../tests/msi_ca.wxs)
    run "msi custom action server (DLL actions of the other architecture in a server process: session, database and record calls over the pipe; failures, a crash, nested and deferred actions)" "MSI CASERVER OK" env TITANIA_STRICT=1 ../titania msi.exe caserver msi_ca.msi
else skip "msi with a wixl package" "msitools (wixl) not installed"; fi
fi
#@ wixl
if command -v msiinfo >/dev/null 2>&1; then
    run "msi: a database Titania writes reads back in msitools" "Weight" sh -c "../titania msi.exe write msi_written.msi && msiinfo tables msi_written.msi | grep -qx Blob && msiinfo streams msi_written.msi | grep -qx rawstream && msiinfo export msi_written.msi Fruit"
else skip "msi: database read back by msitools" "msitools (msiinfo) not installed"; fi
par_group ""
run "builtinprog (builtin system32\\netsh.exe: advfirewall rules in the registry, profiles, the firewall context, http urlacl, winsock, interface)" "NETSH OK" ../titania builtinprog.exe
run "regedit (builtin regedit.exe: /s import of REGEDIT4 and Version 5.00 files, deletions, hex types, /e and /a export round trip)" "REGEDIT OK" ../titania regedit.exe
run "regexe (builtin reg.exe: add/query/delete/copy/import/export, output, exit codes, /reg:32)" "REG OK" ../titania regexe.exe
run "regexe views (reg delete and reg import /reg:32 and /reg:64 of a key directly below a root leave the other view's key; what refuses to go stays whole; names with a NUL in a .reg file)" "REG VIEWS OK" sh -c 'P=$(mktemp -d) || exit 1; TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania regexe.exe views; r=$?; rm -rf "$P"; exit $r'
run "regexe views, the default prefix (a test that deletes whole parts of the registry refuses it, also when it is named and when HOME is another directory)" "REFUSED EACH TIME" sh -c 'H=$(mktemp -d) || exit 1; r=0
  for h in "$H" "$H/other"; do for p in "" "$H/.local/share/titania/default"; do o=$(HOME="$h" TITANIA_STRICT=1 TITANIA_PREFIX="$p" ../titania regexe.exe views); [ $? = 2 ] && [ "${o#FAIL: this test deletes }" != "$o" ] || r=1; done; done
  rm -rf "$H"; [ $r = 0 ] && echo "REFUSED EACH TIME"; exit $r'
par_group shfileop
run "cmdexe (builtin cmd.exe: cmd /c, batch files, expansion, if/for/goto/call, redirection, pipes, PATHEXT, .bat through CreateProcess)" "CMD OK" ../titania cmdexe.exe
par_group ""
run "ntdll_ext_433 (cryptbase, msisip, dbgeng, ALPC/LPC, IOCP/Reserve, dir/symlink, transactions, EA, security, NLS, WOW64 work list)" "NTDLL_EXT_433 OK" ../titania ntdll_ext_433.exe
run "p3_shell_443 (shlwapi MUI/CMAP/streams/property bags/templates/ordinals, shcore scale/WinRT streams/feature staging, builtin url.dll)" "P3_SHELL_443 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_shell_443.exe
run "p3_sec_442 (advapi32 ACL/ObjectACE/Trustee/Audit/LSA/TrustedDomain/SAFER/EFS/WCT/EventLog/Services/CredMan/SHA1/MD4 + crypt32 OID/stores/CTL/TLS/LRU)" "P3_SEC_442 OK" ../titania p3_sec_442.exe
run "apiset_parity_447 (API-set redirection, PEB->ApiSetMap v6, sibling PE EATs, tt_load_exe NTSTATUS exit, VirtualQuery MEM_FREE coalescing, WMI IS [NOT] NULL/SystemDriver/PointingDevice, CryptCATAdminCalcHash size query)" "APISET_PARITY_447 OK" env TITANIA_STRICT=1 ../titania apiset_parity_447.exe
run "p3_ui_print_449 (winspool/spoolss/localspl/winprint/localui/printui, prntvpt, t2embed/fontsub/fntcache, wing32, comdlg32 Find/Replace/Color/Font, dciman32/compstui/magnification/icmui)" "P3_UI_PRINT_449 OK" env TITANIA_PRINT_CUPS=0 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_ui_print_449.exe
run "p3_ntdll_452 (ntdll 100% REAL-Wine closure: SID/ACL/SD/ObjectACE, LZNT1/XPRESS compression, ALPC, handle tables, NLS/OEM/CustomCP/IDN, registry, timezones, extended context, heap, threadpool, actctx, path, wow64, WinSqm, alerts, SEH)" "P3_NTDLL_452 OK" env TITANIA_STRICT=1 ../titania p3_ntdll_452.exe
run "p3_com_450 (rpcrt4 14 stubs + NDR/Mes/Tower/Async/Auth, ole32 DataCache/Monikers/Props/UserMarshal, combase WinRT strings/HSTRING/IROT)" "P3_COM_450 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_com_450.exe
run "sibling_sweep_455 (Nt* precedence/exit-code/VM hiding + loader group isolation/PE EATs/Ldr*/API-set v6/system32 stubs)" "SIBLING_SWEEP_455 OK" env TITANIA_STRICT=1 ../titania sibling_sweep_455.exe
run "p3_crt_456 (CRT stub burn: matherr, _set_error_mode, isleadbyte, tls exe atexit, _seh_filter_exe/dll + ucrtbase/msvcrt complex/fpieee/ecvt/fcvt/gcvt/I10_OUTPUT/locale/mbcs/scanf/spawn/cxx)" "P3_CRT_456 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_crt_456.exe
run "sibling_com_ipa_457 (COM IPA devirt H1-H4/M1, UserMarshal wire/bounds/VT_BYREF/NDR64 H5-H9/M2-M5/L2, WASAPI CoTaskMemAlloc H10-H11)" "SIBLING_COM_IPA_457 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania sibling_com_ipa_457.exe
run "p4_win32u_458 (rasapi32 RasHangUp active table + win32u 100% REAL-Wine closure: NtGdi*, NtGdiDdDDI*, NtUser*, bad-pointer/handle safety)" "P4_WIN32U_458 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p4_win32u_458.exe
run "p4_db_459 (winsqlite3 294 + odbc32 118 + odbccp32 52 + odbccu32 36: SQLite CRUD/callbacks/collation/destructor/printf/open16/backup/blob + ODBC handles/attrs/diags/registry DSNs/drivers/installer)" "P4_DB_459 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p4_db_459.exe
run "p3_legacy_crt_461 (crtdll *_dll/__GetMainArgs/_str*, msvcrtd debug heap/checkpoints/hooks/reporting, msvcr70/71 security/RTC/aligned/C++/swprintf/i386 fdiv/chkesp)" "P3_LEGACY_CRT_461 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_legacy_crt_461.exe
run "p4_other_460 (mapi32/mapistub, wpcap, wintab32, nddeapi, ctl3d32, wminet_utils, inetcomm, cards, cryptdll, pstorec, twain, mscat32 + 19 satellites)" "P4_OTHER_460 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p4_other_460.exe
run "realgame_parity_463 (AION 2 live PEB->Ldr truth & init/detach order, ARC Raiders red-zone-free syscall stack & SEC_IMAGE no double-reloc, FragPunk tbs.dll 21/21 EAT & TLS ExitProcess guard)" "REALGAME_PARITY_463 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_parity_463.exe
run "p3_msvcirt_462 (msvcirt classic iostreams hierarchy, cin/cout/cerr/clog, strstream/fstream/filebuf/stdiobuf, msvcrt40 x87 FDIV/amblksiz, msvcrt20 _tcs*/__getmainargs/_matherr)" "P3_MSVCIRT_462 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p3_msvcirt_462.exe
run "realgame_bdo_heap_464 (isolated LFH ProcessHeap slabs <=16 KiB, PEB->ProcessParameters->Environment, universal PROTON_HEAP_ZERO_MEMORY)" "REALGAME_BDO_HEAP_464 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_bdo_heap_464.exe
run "deadlock_smoothness_465 (UDP burst WSAEventSelect deferred re-arm, SystemTimeOfDayInformation len=32, QPC/timeGetTime parity, WaitOnAddress/CS spin, O(1) WM_MOUSEMOVE+1000 WM_INPUT, lock-free IAudioClock::GetPosition, EfficiencyClass)" "DEADLOCK_SMOOTHNESS_465 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania deadlock_smoothness_465.exe
run "realgame_gw2_cef_466 (GW2 CEF DuplicateHandle/hbroker/spawn dead-peer & exit-sync parity, token/exited-proc export, IsWow64Process/DebugBreakProcess PID-reuse, CryptAcquireContext flags/providers/long-containers)" "REALGAME_GW2_CEF_466 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_gw2_cef_466.exe
run "eat_sparse_p1_468 (15 P1/P2 satellites 100% Wine .spec EAT parity: ktmw32, wer, faultrep, wimgapi, mstask, credui, httpapi, fwpuclnt, pdh, propsys, msisip, newdev, cryptdlg, cryptui, cryptnet)" "EAT_SPARSE_P1_468 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania eat_sparse_p1_468.exe
run "eat_sparse_p2_469 (13 kernel/storage/UI satellites 100% Wine .spec EAT + IShellItem2::GetPropertyStore PS-2 + COM QI-2/QI-3)" "EAT_SPARSE_P2_469 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania eat_sparse_p2_469.exe
run "eat_sparse_p4_471 (13 satellites 100% Wine .spec EAT closure: rpcrt4/iphlpapi/crypt32/msasn1/imm32/hlink/qwave/msdmo/comdlg32/spoolss/localspl/printui/winprint)" "EAT_SPARSE_P4_471 OK" env TITANIA_PRINT_CUPS=0 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania eat_sparse_p4_471.exe
run "eat_sparse_grouped_472 (100% Wine .spec PE EAT parity across 6 grouped security/SFC satellites + 12 small isolated satellites)" "EAT_SPARSE_GROUPED_472 OK" env TITANIA_PRINT_CUPS=0 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania eat_sparse_grouped_472.exe
run "eat_sparse_p3_470 (11 sparse satellites -> 100% Wine spec EAT parity: esent/rasapi32/mscms/t2embed/coremessaging/twinapi.appcore/bcp47langs/activeds/srvcli/windows.networking.*)" "EAT_SPARSE_P3_470 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania eat_sparse_p3_470.exe
run "wine_impl_cng_dbg_tapi_473 (bcrypt 62/62 CNG config, ncrypt 138/138 DPAPI-NG + KeyProtector + 34 Ssl* OpenSSL provider, dbghelp 215+ SRCSRV/symbols/minidump, tapi32 183/183 line/phone/translate)" "WINE_IMPL_CNG_DBG_TAPI_473 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wine_impl_cng_dbg_tapi_473.exe
run "hardening_ovf_lp64_478 (i386/x64 mul/add/signed overflow & LP64 ABI hardening: DPAPI, version, wininet, user32, mmio, gdi, codepage, crypt_asn1, msvcrt __doserrno, cryptnet, updown, propsys)" "HARDENING_OVF_LP64_478 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania hardening_ovf_lp64_478.exe
run "wine_impl_storage_icu_wsock_475 (windows.storage 82/82 + WinRT streams, icu/icuuc/icuin +18, wsock32 +17 + RNR, shell32 +3, winusb/winmm/advpack stub burn)" "WINE_IMPL_475 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wine_impl_storage_icu_wsock_475.exe
run "stub_burn_476 (74 burned stubs across 18 DLLs + olecli32 56/56, olesvr32 12/12, wintypes 8/8, urlmon 88/88 EAT & functional parity)" "STUB_BURN_476 OK" env TITANIA_PRINT_CUPS=0 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania stub_burn_476.exe
run "setupapi_and_stubs_477 (setupapi.dll 617/617 Wine .spec EAT closure, SetupDi*/DriverStore*/CM_*/pSetup*, non-stub CheckSignatureInFile/SystemFunction035/Win31/NotifyBootConfigStatus/_CorImageUnloading, msacm32!acmMessage32)" "SETUPAPI_AND_STUBS_477 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania setupapi_and_stubs_477.exe
run "netapi_final_sparse_eat_479 (netapi32 300/300, wkscli 23/23, netutils 22/22 isolated PE EATs + mscms!SpoolerCopyFileEvent)" "NETAPI_FINAL_SPARSE_EAT_479 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania netapi_final_sparse_eat_479.exe
run "hardening_safe_cstrnlen_481 (tt_safe_cstrnlen/cwcsnlen NUL-termination guard-page SIGSEGV hardening across msvcrt_printf %.*ls, winsqlite3, rasapi32, eventlog, credman, crypt32_ext, mapi32, shdocvw, rpcrt4_ext, normaliz, wintrust, activeds, shcore, odbc32, winscard, nddeapi)" "HARDENING_SAFE_CSTRNLEN_481 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania hardening_safe_cstrnlen_481.exe
run "p1_2_audio_dmusic_480 (DirectMusic 9 isolated DLLs, all 48 COM classes, DirectMusic8/Performance8/Segment8/Loader8/Synth8/SynthSink/Script/Wave)" "P1_2_AUDIO_DMUSIC_480 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania p1_2_audio_dmusic_480.exe
run "p1_4_video_mf_482 (16 MF/EVR COM classes + DllGetClassObject, IMFReadWriteClassFactory, IMFSchemeHandler, IMFByteStreamHandler, CMSH264EncoderMFT, msmpeg2vdec/mp3dmod/wmasf/wmvcore/mf/evr/mfplat/mfplay exports)" "P1_4_VIDEO_MF_482 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p1_4_video_mf_482.exe
run "hardening_safe_cstrnlen_part2_485 (unterminated tt_safe_strnlen/wcsnlen guard-page hardening: crypt_asn1, ntdll_rtl_ext, wininet, advpack, actctx, winspool_ext)" "HARDENING_SAFE_CSTRNLEN_PART2_485 OK" env TITANIA_PRINT_CUPS=0 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania hardening_safe_cstrnlen_part2_485.exe
run "p1_4_video_dshow_483 (44 DirectShow/WMP/devenum COM classes + ksproxy.ax/strmdll/msdmo/msvfw32/quartz/avicap32/dxva2 exports)" "P1_4_VIDEO_DSHOW_483 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p1_4_video_dshow_483.exe
run "dshow_conf_600 (DirectShow/EVR COM aggregation, pin IDs, MemAllocator lActual, IObjectWithSite/IGraphVersion/IVideoFrameStep, DeviceMoniker/IAMFilterData, AMMultiMediaStream, AviDest, VFW compressor enum, DMOWrapper agg)" "DSHOW_CONF_600 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania dshow_conf_600.exe
run "amstream (IAMMultiMediaStream set-up, IAudioData/stream/sample argument checks, OpenFile WAV -> IAudioStreamSample::Update PCM + MS_S_ENDOFSTREAM + end-of-stream event, AVI -> IDirectDrawStreamSample::Update frames upright)" "AMSTREAM OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania amstream.exe
run "p2_1_launcher_ui_classes_484 (52 COM + 6 WinRT P2-1 launcher UI classes, 6 isolated DLLs)" "P2_1_LAUNCHER_UI_CLASSES_484 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p2_1_launcher_ui_classes_484.exe
run "p2_2_web_mshtml_487 (all 45 unique mshtml/urlmon/iertutil/ieframe COM classes: HTMLDocument, HTMLPopup, PersistentZoneIdentifier, Http/Https/Ftp/About/Res/JS/Mailto protocols, CUri, HTMLLoadOptions, IImgCtx, 7 PropertyPages)" "P2_2_WEB_MSHTML_487 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p2_2_web_mshtml_487.exe
run "p2_2_web_xml_script_486 (59 P2-2 web/XML/scripting COM classes across 11 DLLs: scrrun, wshom, vbscript, jscript, msscript, msxml3/6, itss, hhctrl, scrobj, infosoft)" "P2_2_WEB_XML_SCRIPT_486 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p2_2_web_xml_script_486.exe
run "p2_2_web_ifaces_495 (all 58 P2-2 COM interfaces: 16 URL monikers + 42 MSXML SAX/Schema/DOM/XHR)" "P2_2_WEB_IFACES_495 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p2_2_web_ifaces_495.exe
run "p1_game_core_stub_burn_491 (P1-2/3/4 100% functions + P1-8 game-core stub burn + P2-1 launcher-UI missing functions)" "P1_GAME_CORE_STUB_BURN_491 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania p1_game_core_stub_burn_491.exe
run "p123_com_classes_489 (all 29 remaining non-WinRT P1/P2/P3 COM classes across 11 DLLs: ddrawex, winhttp, dpnet, msxml, msi, activeds, adsldp, ole32, oleaut32, comsvcs, packager)" "P123_COM_CLASSES_489 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p123_com_classes_489.exe
run "p4_com_classes_490 (all 46 P4 non-WinRT COM classes across 17 isolated DLLs: dxdiagn, gameux, wuapi, msado15, oledb32, msdasql, dhtmled.ocx, msvdsp, mfwmaaec, msttsengine, objsel, rtscom, msident, dsuiext, mmcndmgr, sapi, dx8vb)" "P4_COM_CLASSES_490 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p4_com_classes_490.exe
run "winrt_classes_closure_488 (all 57 remaining WinRT runtime classes across 32 DLLs: ApiInformation, DataWriter, PropertyValue, CryptographicBuffer, Globalization, DisplayInformation, DesignMode, Package, ThreadPool, Toast, Json, Devices, Media)" "WINRT_CLASSES_CLOSURE_488 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania winrt_classes_closure_488.exe
run "privacy_leaks_492 (guest-visible Titania fingerprint leak sweep across 16 modules)" "PRIVACY_LEAKS_492 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PRINT_CUPS=0 ../titania privacy_leaks_492.exe
run "p1_stub_zero_ndrmarshal_493 (zero P1 stubs + bcp47langs + 100% p3-3-com NDR UserMarshal + P2-3/P2-4/P4-other doc+Wine closure)" "P1_STUB_ZERO_NDRMARSHAL_493 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania p1_stub_zero_ndrmarshal_493.exe
run "com_conformance_586 (VarCmp operand rules, STGMEDIUM TYMED_NULL wire, NDR server pointers, FTM CLSID, stdole2 StdFunctions/IFontDisp type info)" "COM_CONFORMANCE_586 OK" env WAYLAND_DISPLAY=titania-none-$$ ../titania com_conformance_586.exe
run "p1_4_video_ifaces_494 (ALL 55 remaining P1-4 video COM interfaces: 2 DXVA2 + 53 Media Foundation)" "P1_4_VIDEO_IFACES_494 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania p1_4_video_ifaces_494.exe
run "realgame_arc_probe_496 (ARC Raiders 7-step probe + 67 Group A probe-before-handle + A2 zero-out + Group B preservation)" "REALGAME_ARC_PROBE_496 OK" env TITANIA_STRICT=1 ../titania realgame_arc_probe_496.exe
run "realgame_aion2_bdo_fp_497 (AION 2 JIT leaf SEH, BDO shell32->windows.storage & module_base_by_path, FragPunk SystemModuleInformation cls=11/77 & ProcessDebugObjectHandle align)" "REALGAME_AION2_BDO_FP_497 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_aion2_bdo_fp_497.exe
run "deadlock_mouse_498 (1x1 ClipCursor zero-WM_MOUSEMOVE rawinput parity, no-op ClipCursor fast path, lock-free MsgWait QS_RAWINPUT/MWMO_INPUTAVAILABLE, batched dispatch wakes)" "DEADLOCK_MOUSE_498 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania deadlock_mouse_498.exe
run "realgame_run13_499 (ARC Raiders keyed-event precedence, AION 2 PF_INSTR custom/normal stack VEH, FragPunk system32 ntoskrnl.exe & hal.dll stubs)" "REALGAME_RUN13_499 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_run13_499.exe
run "i386_user_limit_500 (32-bit non-LAA high-gap reseal + pthread_attr_setstack bypassing glibc stack_cache + guest mmap sweep)" "I386_USER_LIMIT_500 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania i386_user_limit_500.exe
run "realgame_run14_501 (32/64-bit remote Vulkan swapchain hooks + SEH zero-red-zone fault_frame placement & unwritable-stack hardening)" "REALGAME_RUN14_501 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania realgame_run14_501.exe
run "test_rswap_ended_1440 (LOCK-5: a thread ended in vkAcquireNextImageKHR holds up no vkDestroySwapchainKHR)" "RSWAP_ENDED OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania test_rswap_ended_1440.exe
run "vk_rswap_timing_504 (rswap real wp_presentation XP_PRESENTED feedback, vkWaitForPresentKHR/2KHR, VK_EXT_present_timing)" "VK_RSWAP_TIMING_504 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania vk_rswap_timing_504.exe
run "vk_external_win32_502 (VK_KHR_external_{memory,semaphore,fence}_win32 + D3DKMT NT/KMT/Escape handle bridge)" "VK_EXTERNAL_WIN32_502 OK (0 failures)" ${NO_VK:+skip="VK_EXTERNAL_WIN32_502 OK (skipped"} env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania vk_external_win32_502.exe
run "vk32_tagged_unions_505 (32-bit Vulkan discriminated tagged-union struct conversion + un-hidden extensions)" "VK32_TAGGED_UNIONS_505 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania vk32_tagged_unions_505.exe
run "test_vk32_layout_1440 (every kind of member of the 32-bit Vulkan conversion arrives at a driver as its own compiler lays it out, both ways; a count is read once; what 8 descriptor writes cost)" "TEST_VK32_LAYOUT_1440 OK" ${NO_VK:+skip="TEST_VK32_LAYOUT_1440 SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server VK_DRIVER_FILES="$PWD/$T/vk32_layout_icd.json" TITANIA_STRICT=1 ../titania test_vk32_layout_1440.exe
run "vk_keyed_mutex_xproc_503 (VK_{KHR,NV}_win32_keyed_mutex + VkD3D12FenceSubmitInfoKHR + VK_NV_external_memory_win32 + cross-process KMT_NT_KIND)" "VK_KEYED_MUTEX_XPROC_503 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania vk_keyed_mutex_xproc_503.exe
run "realgame_run15_507 (AION 2 CS=0x23 Heaven's Gate SEH/iretq, Battle.net xembed WS_DISABLED/WS_EX_TRANSPARENT click-through, custom-chrome WM_NCCALCSIZE + Wayland CSD/SSD)" "REALGAME_RUN15_507 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania realgame_run15_507.exe
run "kmt_keyed_mutex_shm_506 (cross-process memfd-backed kmt_mutex_obj: D3DKMT + Vulkan keyed mutex sync, timeout & crash abandonment)" "KMT_KEYED_MUTEX_SHM_506 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kmt_keyed_mutex_shm_506.exe
run "keyed_event_probe_508 (Embark 7-call keyed-event timeout-probe-before-handle + Nt* wait/timeout siblings)" "KEYED_EVENT_PROBE_508 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania keyed_event_probe_508.exe
run "keyed_event_probe_508: TITANIA_TRACE_SYSCALLS=1 (direct syscall + guest GetModuleHandle/GetProcAddress trace; silent when unset)" "SYSCALL_TRACE_508 OK" sh -c "env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania keyed_event_probe_508.exe --trace-child >tr508_off.out 2>tr508_off.err; ec0=\$?; env -u TITANIA_DEBUG TITANIA_TRACE_SYSCALLS=1 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania keyed_event_probe_508.exe --trace-child >tr508_on.out 2>tr508_on.err; ec1=\$?; ok=1; [ \$ec0 -eq 0 ] && [ \$ec1 -eq 0 ] || ok=0; grep -q 'TRACE_CHILD OK' tr508_off.out && grep -q 'TRACE_CHILD OK' tr508_on.out || ok=0; ! grep -q 'syscall: #0x' tr508_off.err || ok=0; ! grep -q 'GetModuleHandleA(ntdll.dll)' tr508_off.err || ok=0; grep -q 'syscall: #0x1e5 (NtWaitForKeyedEvent).*-> 0xc0000005 from ' tr508_on.err || ok=0; grep -q 'GetModuleHandleA(ntdll.dll) -> 0x.* from ' tr508_on.err || ok=0; grep -q 'GetModuleHandleW(kernel32.dll) -> 0x.* from ' tr508_on.err || ok=0; grep -q 'GetModuleHandleA(nonexistent_mod_508.dll) -> NULL from ' tr508_on.err || ok=0; grep -q 'GetProcAddress(ntdll.dll, NonExistentProc508) -> .* from ' tr508_on.err || ok=0; grep -q 'GetProcAddress(opengl32.dll, wglWineExportDmaBufWINE) -> .* from ' tr508_on.err || ok=0; grep -q 'GetProcAddress(0xdead0000, ABC\.\.\.) -> .* from ' tr508_on.err || ok=0; grep -q 'GetProcAddress(ntdll.dll, NtClose) -> 0x.* from ' tr508_on.err || ok=0; [ \$ok = 1 ] && echo 'SYSCALL_TRACE_508 OK' || { echo ec0=\$ec0 ec1=\$ec1; echo '--- off.err ---'; cat tr508_off.err; echo '--- on.err ---'; cat tr508_on.err; }; rm -f tr508_off.out tr508_off.err tr508_on.out tr508_on.err"
run "hostfault (a bad pointer in an API call: the program's access violation, vectored/frame/top-level handlers, continue)" "HOSTFAULT OK" env -u TITANIA_DEBUG TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ ../titania hostfault.exe
run "hostfault log (a host fault is never silent: one line per site, repeats are not; the runtime's own faults stay fatal)" "HOSTFAULT LOG OK" sh -c "ulimit -c 0; rm -f hostfault.log; for m in many held sigstack hostmem; do env -u TITANIA_DEBUG TITANIA_LOG=hostfault.log TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ ../titania hostfault.exe \$m >/dev/null 2>&1; echo \"\$m rc=\$?\"; done >hostfault.rc; ok=1; grep -q '^many rc=0\$' hostfault.rc || ok=0; grep -Eq '^(held|sigstack|hostmem) rc=(6[0-9]|7[0-9])\$' hostfault.rc && ok=0; [ \$(grep -c 'host fault: signal 11 at 0x.* thread 0x.* addr=0x6100010[0-9a-f]: dispatched to the program' hostfault.log) = 1 ] || ok=0; [ \$(grep -c 'host fault: signal 11 at 0x.* thread 0x.* addr=0x6100020[0-9a-f]: dispatched to the program' hostfault.log) = 1 ] || ok=0; [ \$(grep -c 'host fault: signal 11 at 0x.* thread 0x.* addr=0x6101010[0-9a-f]: dispatched to the program' hostfault.log) = 1 ] || ok=0; grep -q 'further host faults dispatched to the program are not logged' hostfault.log && ok=0; grep -q 'addr=0x6100010[0-9a-f]: fatal, the runtime holds a lock' hostfault.log || ok=0; grep -q 'addr=0x61000100: fatal, it is on the signal stack' hostfault.log || ok=0; grep -q \"fatal, the address is the runtime's own memory\" hostfault.log || ok=0; [ \$ok = 1 ] && echo 'HOSTFAULT LOG OK' || { cat hostfault.rc hostfault.log; }; rm -f hostfault.log hostfault.rc"
[ "$B" = build ] && run "hostfault core (a fatal host fault leaves the address space reservations out of the core dump; bug: the kernel walked up to 128 TB of them for hours)" "HOSTFAULT CORE OK" sh -c "env -u TITANIA_DEBUG TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ ../titania hostfault.exe core >/dev/null 2>&1 & p=\$!; n=0; until grep -q '^State:.T' /proc/\$p/status || [ \$n = 100 ]; do sleep 0.1; n=\$((n+1)); done; awk '/^[0-9a-f]+-[0-9a-f]+ /{r=\$2} /^Size:/{s=\$2} /^VmFlags:/ && r ~ /^---/ && s >= 1048576 {if (/ dd/) d++; else b++} END{if (d && !b) print \"HOSTFAULT CORE OK\"; else print d+0 \" left out, \" b+0 \" in the dump\"}' /proc/\$p/smaps; kill -9 \$p"
run "hostfault lost (the fault handler faults in itself, again and again: one line in the log, then the signal's own end; bug: the process was gone without a word)" "HOSTFAULT LOST OK" sh -c "ulimit -c 0; rm -f hostfault-lost.log; env -u TITANIA_DEBUG TITANIA_LOG=hostfault-lost.log TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ ../titania hostfault.exe lost >/dev/null 2>&1; rc=\$?; n=\$(grep -Ec '^titania: the fault handler faulted in itself: signal 11 at 0x[0-9a-f]{16} \\(titania\\+0x[0-9a-f]{8}\\), address 0x[0-9a-f]{16}\$' hostfault-lost.log); [ \$rc = 139 ] && [ \$n = 1 ] && echo 'HOSTFAULT LOST OK' || { echo \"rc=\$rc, \$n lines\"; tail -5 hostfault-lost.log; }; rm -f hostfault-lost.log"
[ "$B" = build ] && run "hostfault lostcore (so does a fault handler that faults in itself, the thread data being out of reach; bug: the dead process stayed for a minute and more)" "HOSTFAULT LOSTCORE OK" sh -c "env -u TITANIA_DEBUG TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ ../titania hostfault.exe lostcore >/dev/null 2>&1 & p=\$!; n=0; until grep -q '^State:.T' /proc/\$p/status || [ \$n = 100 ]; do sleep 0.1; n=\$((n+1)); done; awk '/^[0-9a-f]+-[0-9a-f]+ /{r=\$2} /^Size:/{s=\$2} /^VmFlags:/ && r ~ /^---/ && s >= 1048576 {if (/ dd/) d++; else b++} END{if (d && !b) print \"HOSTFAULT LOSTCORE OK\"; else print d+0 \" left out, \" b+0 \" in the dump\"}' /proc/\$p/smaps; kill -9 \$p"
run "hostfault icb log (TITANIA_DEBUG: a fault the instrumentation callback gets is logged once per address and process; execute faults on PAGE_NOACCESS are not, also not straddling into it; other execute faults name [rsp])" "HOSTFAULT ICB OK" sh -c "rm -f hostfault-icb.log; w=\$(env TITANIA_DEBUG=1 TITANIA_LOG=hostfault-icb.log TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ ../titania hostfault.exe icb 2>/dev/null | tr -d '\\r' | grep '^ICB'); ok=1; [ \"\$w\" = 'ICB 1' -o \"\$w\" = 'ICB 0' ] || ok=0; [ \"\$(grep -c 'exception 0xc0000005 at 0x.*, read of 0x61000100: to the instrumentation callback' hostfault-icb.log)\" = \"\${w#ICB }\" ] || ok=0; grep -q 'execute at 0x6100[47]000[:,]' hostfault-icb.log && ok=0; [ \"\${w#ICB }\" = 0 ] || grep -q 'execute at 0x[0-9a-f]*, \\[rsp\\] 0x[0-9a-f]* (hostfault.exe+0x[0-9a-f]*): to the instrumentation callback' hostfault-icb.log || ok=0; [ \$ok = 1 ] && echo 'HOSTFAULT ICB OK' || { echo \"\$w\"; grep 'instrumentation callback' hostfault-icb.log | head; }; rm -f hostfault-icb.log"
run "seh_noaccess_unwind_509 (AION 2 PAGE_NOACCESS .pdata execute VEH + fault-safe RtlVirtualUnwind/RtlVirtualUnwind2/FS:[0])" "SEH_NOACCESS_UNWIND_509 OK" env -u TITANIA_DEBUG WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania seh_noaccess_unwind_509.exe
run "seh_noaccess_unwind_509: TITANIA_DEBUG=1 (pe_frames unwind on PAGE_NOACCESS PC before VEH)" "SEH_NOACCESS_UNWIND_509 OK" env TITANIA_DEBUG=1 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania seh_noaccess_unwind_509.exe
run "unmap_pe_image_510 (BOCW Arxan/Blizzard self-remap: NtUnmapViewOfSection/UnmapViewOfFile(Ex)/2 on loaded native PE MEM_IMAGE + SEC_NO_CHANGE + FreeLibrary safety)" "UNMAP_PE_IMAGE_510 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania unmap_pe_image_510.exe
run "xproc_vm_mapped_name_511 (cross-process NtQueryVirtualMemory cls=2/3 + K32/psapi GetMappedFileNameW/A + sibling process-handle validation)" "XPROC_VM_MAPPED_NAME_511 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania xproc_vm_mapped_name_511.exe
run "ntdll_pe_cls30_512 (ntdll LdrGetProcedureAddressEx/ForCaller, RtlImageNtHeaderEx, CsrGetProcessId, builtin_headers PE parity, cls=30 ReturnLength=0 + siblings)" "NTDLL_PE_CLS30_512 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_pe_cls30_512.exe
run "ntdll_wcp_timer2_513 (WaitCompletionPacket, Timer2/IRTimer, NtFlushWriteBuffer, NtGetCurrentProcessorNumberEx, NtExtendSection)" "NTDLL_WCP_TIMER2_513 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wcp_timer2_513.exe
run "dotted_dll_wmi_515 (dotted WinRT system32 DLL names, non-.dll extensions, Win32_Process.CreationDate DMTF, NtCreateFile/NtOpenFile fault-safe probe)" "DOTTED_DLL_WMI_515 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania dotted_dll_wmi_515.exe
run "dotted_dll_wmi_515: TITANIA_TRACE_SYSCALLS=1 (guest NtCreateFile/NtOpenFile path tracing + bad-OA safety; silent when unset)" "TRACE_FILE_515 OK" sh -c "env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania dotted_dll_wmi_515.exe --trace-child >tr515_off.out 2>tr515_off.err; ec0=\$?; env -u TITANIA_DEBUG TITANIA_TRACE_SYSCALLS=1 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania dotted_dll_wmi_515.exe --trace-child >tr515_on.out 2>tr515_on.err; ec1=\$?; ok=1; [ \$ec0 -eq 0 ] && [ \$ec1 -eq 0 ] || ok=0; grep -q 'TRACE_CHILD_515 OK' tr515_off.out && grep -q 'TRACE_CHILD_515 OK' tr515_on.out || ok=0; ! grep -q 'NtOpenFile(path=' tr515_off.err || ok=0; ! grep -q 'NtCreateFile(path=' tr515_off.err || ok=0; grep -qi 'NtOpenFile(path=C:\\\\windows\\\\system32\\\\ntdll.dll, access=0x.*) -> 0x0 from ' tr515_on.err || ok=0; grep -qi 'NtCreateFile(path=C:\\\\titania_trace_probe_515.tmp, access=0x.*, disp=1) -> 0xc0000034 from ' tr515_on.err || ok=0; grep -q 'NtOpenFile(path=(bad-oa), access=0x.*) -> 0xc0000005 from ' tr515_on.err || ok=0; [ \$ok = 1 ] && echo 'TRACE_FILE_515 OK' || { echo ec0=\$ec0 ec1=\$ec1; echo '--- off.err ---'; cat tr515_off.err; echo '--- on.err ---'; cat tr515_on.err; }; rm -f tr515_off.out tr515_off.err tr515_on.out tr515_on.err"
run "wine_exports_514 (public Wine APIs in ntdll/kernel32 + in-memory/on-disk EATs while __wine_*/wglWine* stay gated)" "WINE_EXPORTS_514 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wine_exports_514.exe
run "x64_thunk_prologue_516 (universal 24-byte x64 thunk prologue without 0F 1F, on-disk parity, hook trampoline, tt_builtin_thunk_target)" "X64_THUNK_PROLOGUE_516 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania x64_thunk_prologue_516.exe
run "x64_thunk_prologue_516: TITANIA_DEBUG=1 (VirtualQuery is_builtin_pe_thunk_safe probe on ntdll & gdi32)" "THUNK_PROBE_516 OK" sh -c "env TITANIA_DEBUG=1 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania x64_thunk_prologue_516.exe >tp516.out 2>tp516.err; ec=\$?; ok=1; [ \$ec -eq 0 ] || ok=0; grep -q 'X64_THUNK_PROLOGUE_516 OK' tp516.out || ok=0; grep -q 'VirtualQuery(ntdll.dll+0x.*) from .*: an address of a builtin function (in-image thunk)' tp516.err || ok=0; grep -q 'VirtualQuery(gdi32.dll+0x.*) from .*: an address of a builtin function (in-image thunk)' tp516.err || ok=0; [ \$ok = 1 ] && echo 'THUNK_PROBE_516 OK' || { echo ec=\$ec; cat tp516.out; cat tp516.err; }; rm -f tp516.out tp516.err"
run "x64_thunk_dispatch_1440 (builtin export thunks: single-stepped and suspended at every instruction, 5/12/14-byte hooks, file parity, .pdata, Nt stub number and copy)" "X64_THUNK_DISPATCH_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania x64_thunk_dispatch_1440.exe
run "test_stack_growth_1440 (functions that block every signal, called from every position of a program's stack: WriteFile on a pipe that starts a thread; pthread_create, posix_spawn, fork, popen, system, pthread_cancel, a full signal mask, getrandom, isatty; int 0x80; at the end of the stack: an overflow, not the end of the process)" "STACK GROWTH 1440 OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_stack_growth_1440.exe"
run "test_context_flags_1440 (NtContinue, RtlRestoreContext with and without a longjmp record, NtSetContextThread and SetThreadContext of the calling thread: only the parts ContextFlags name, the thread's own registers for the rest)" "TEST_CONTEXT_FLAGS_1440 OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_context_flags_1440.exe"
run "test_debug_answers_1440 (GetThreadContext with XSTATE after vzeroupper, XMM registers over a thread's first suspension by itself, user APCs of a 32-bit program through KiUserApcDispatcher and its alertable flag; a debugger: CloseHandle of NULL and -3, RIP_EVENT, a refused output string twice, YMM upper halves read and set from outside)" "DEBUG_ANSWERS_1440 OK" env TITANIA_STRICT=1 ../titania test_debug_answers_1440.exe
if [ -e "$_other/tests/test_debug_answers_1440.exe" ] && [ "$B" != build32 ]; then
    run "test_debug_answers_1440: a 64-bit debugger and a 32-bit program" "DEBUG_ANSWERS_1440 OK" env TITANIA_STRICT=1 ../titania test_debug_answers_1440.exe debug "Z:$PWD/$_other/tests/test_debug_answers_1440.exe"
else skip "test_debug_answers_1440: a 64-bit debugger and a 32-bit program" "needs the 64-bit runtime and the 32-bit test-bins"; fi
run "test_small_objects_1440 (LHashValOfNameSys as recorded; IFileDialog::Unadvise and IPropertyChangeArray with objects that call back; a thread that ends in IInternetProtocol::Read; HeaderWait, EntityBody and IdleConnection of the HTTP server API)" "TEST_SMALL_OBJECTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_small_objects_1440.exe
run "test_small_objects_1440 clone (--clone-prefix: copy_file_range that answers 0 before the end of the file)" "TEST_SMALL_OBJECTS_1440 CLONE OK" sh -c 'D=$(mktemp -d /tmp/tt-small-XXXXXX); mkdir "$D/src"; printf 0123456789 >"$D/src/tt_copyzero"; LD_PRELOAD="$0" ../titania --clone-prefix "$D/src" "$D/dst" && cmp "$D/src/tt_copyzero" "$D/dst/tt_copyzero" && echo TEST_SMALL_OBJECTS_1440 CLONE OK; R=$?; rm -rf "$D"; exit $R' "$PWD/$T/syncfail.so"
if have_dbus; then
    run "test_small_objects_1440 dialog (a file chosen in the host dialog whose name ends in a dot, lies in such a folder, is no Windows name or an existing one in other case)" "TEST_SMALL_OBJECTS_1440 OK" dbus-run-session -- sh -c "rm -rf sodlg socase so:share=docs; mkdir so:share=docs; : >../fake-portal-small.log; python3 -I ../../tests/fake_portal.py 60 >../fake-portal-small.log 2>&1 & P=\$!; i=0; until grep -q 'FAKE PORTAL READY' ../fake-portal-small.log || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; TITANIA_MSGBOX=dialog TITANIA_STRICT=1 ../titania test_small_objects_1440.exe dialog; R=\$?; kill \$P; rm -rf so:share=docs; exit \$R"
else skip "test_small_objects_1440 dialog" "dbus-run-session or python3-dbus/gi missing"; fi
run "test_main_stack_1440 (the stack a program is told is its own holds nothing of the runtime: DllMain, a TLS callback, the entry point, main and a thread pool callback clear it from StackBase down and go on; what lies above the entry point, and how a program ends after the wipe, as recorded on Windows; 40 MB of a 64 MB stack)" "MAIN STACK 1440 OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_main_stack_1440.exe"
run_serial "test_idle_clock_1440 (Wave 1440: a waiting program, one that waits for messages and the service hosts hardly wake up; the times of KUSER_SHARED_DATA are current after a pause, a blocked read, on a socket, in timers' callbacks and after any other wait, never go back and follow timeBeginPeriod; another process' page)" "IDLE CLOCK 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_idle_clock_1440.exe
mkdir -p "$B/no-input"; run_serial "test_idle_threads_1440 (Wave 1440: threads that wait do not look around in between: a blocking read from another process' pipe, with writes larger than its buffer and DisconnectNamedPipe, and two reads that share a message; XInput without a pad; a Media Foundation renderer; WaitForNext)" "IDLE THREADS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_INPUT_DIR="$PWD/$B/no-input" TITANIA_STRICT=1 ../titania test_idle_threads_1440.exe
run "test_stack_layout_1440 (the stacks of the main thread and of CreateThread threads for four pairs of sizes in the header, as recorded on Windows: reserved, guard pages, committed; the runtime's code uses megabytes on them, also at their end, and the program notices nothing; its own overflows, with _resetstkoflw)" "STACK LAYOUT 1440 OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_stack_layout_1440.exe"
run "test_segment_registers_1440 (programs that write FS, GS, DS, ES: API calls, exceptions, system calls, suspension, threads, messages, fibers go on; selector 53h; recorded rows q1440.fs.* and gs.*)" "TEST_SEGMENT_REGISTERS_1440 OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_segment_registers_1440.exe"
run "test_segment_registers_1440 relay (the same with TITANIA_RELAY=1: the relay's trampolines read the host's thread data too)" "TEST_SEGMENT_REGISTERS_1440 OK" sh -c "ulimit -c 0; exec env TITANIA_RELAY=1 WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_segment_registers_1440.exe"
run "test_segment_registers_1440 log (TITANIA_DEBUG=1 names the FS base, i386: the GS selector, that the fault handler replaced by the host's: at most four lines a thread; none without it)" "SEGMENT LOG CHECKED" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 sh -c '
    ulimit -c 0
    lines() { printf "%s\n" "$out" | grep -E "\] (FS base|GS) put back for the host, it was 0x[0-9a-f]+, at 0x"; }
    out=$(TITANIA_DEBUG=1 ../titania test_segment_registers_1440.exe 2>&1); rc=$?; lines | head -5; [ $rc = 0 ] || { printf "%s\n" "$out" | tail -20; exit 1; }
    most=$(lines | grep -o "\[titania:[0-9]*\]" | sort | uniq -c | sort -rn | sed -n "1s/ *\([0-9]*\) .*/\1/p"); echo "at most ${most:-no} lines a thread"; [ "${most:-0}" -ge 1 ] && [ "$most" -le 4 ] || exit 1
    out=$(env -u TITANIA_DEBUG ../titania test_segment_registers_1440.exe 2>&1); rc=$?; lines; [ $rc = 0 ] && ! lines >/dev/null && echo "SEGMENT LOG CHECKED"'
run "test_segment_registers_1440 storm (signals from outside while the program writes FS, i386: GS: none makes the host's fault the program's)" "SEGMENT STORM OK" sh -c '
    env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_segment_registers_1440.exe storm & p=$!
    n=0; until grep -qE "^SigCgt:.[0-9a-f]{9}[89a-f][0-9a-f]{6}$" /proc/$p/status || [ $n = 100 ]; do sleep 0.05; n=$((n+1)); done
    [ $n -lt 100 ] || { echo "no handler of SIGWINCH within 5 s"; kill $p; wait $p; exit 1; }
    while kill -WINCH $p 2>/dev/null; do :; done; wait $p'
[ "$B" = build ] && run "test_segment_registers_1440 window (what sees a store at fs:[0] slows the CPU's fast copy: not in a program that only catches loads, and not for long; what a later thread sees; a store that may be lost is said once, without TITANIA_DEBUG)" "SEGMENT WINDOW SAID ONCE" sh -c '
    out=$(env -u TITANIA_DEBUG WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_segment_registers_1440.exe window 2>&1); rc=$?; printf "%s\n" "$out"
    n=1; [ "$(cat /proc/sys/kernel/perf_event_paranoid)" -le 2 ] || n=0   # (without a watchpoint none is known)
    [ $rc = 0 ] && printf "%s\n" "$out" | grep -q "SEGMENT WINDOW OK" && [ "$(printf "%s\n" "$out" | grep -c "] a store of the program at fs:\[0\] may have raised no access violation")" = $n ] && echo "SEGMENT WINDOW SAID ONCE"'
[ "$B" = build ] && run "test_segment_registers_1440 places (the known stores and the program's debug registers take all four places of the CPU: a store by a new instruction still raises; the watchpoint opened by two at once, a timer signal while there is a new reason for it)" "SEGMENT PLACES OK" ${NO_WATCH:+skip="SEGMENT PLACES SKIP"} env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_segment_registers_1440.exe places
[ "$B" = build ] && run "test_segment_registers_1440 store log (TITANIA_DEBUG=1 says where the program wrote fs:[0], the instruction's bytes, raised or only repaired, with a watchpoint or not; nothing without it)" "STORE LOG CHECKED" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 sh -c '
    ulimit -c 0
    lines() { printf "%s\n" "$out" | grep -E "\] program wrote fs:\[0\] "; }
    out=$(TITANIA_DEBUG=1 ../titania test_segment_registers_1440.exe 2>&1); rc=$?; lines | head -5; [ $rc = 0 ] || { printf "%s\n" "$out" | tail -20; exit 1; }
    lines | grep -qE "at 0x[0-9a-f]+.*, bytes 64 48 89 0c 25 00 00 00 00, raised, watchpoint yes, value 0x" ||
        { [ "$(cat /proc/sys/kernel/perf_event_paranoid)" -gt 2 ] && lines | grep -qE "some time before 0x[0-9a-f]+.*, only repaired, watchpoint no: refused, error [0-9]+, value 0x"; } || exit 1
    most=$(lines | grep -o "\[titania:[0-9]*\]" | sort | uniq -c | sort -rn | sed -n "1s/ *\([0-9]*\) .*/\1/p"); echo "at most $most lines a thread"; [ "$most" -le 4 ] || exit 1
    out=$(env -u TITANIA_DEBUG ../titania test_segment_registers_1440.exe 2>&1); rc=$?; lines; [ $rc = 0 ] && ! lines >/dev/null && echo "STORE LOG CHECKED"'
run "ntdll_hook_space_518 (x64 ntdll >= 64 MiB upward VirtualAlloc headroom, 24-byte clean prologue, E9 rel32 + FF 25 detours)" "NTDLL_HOOK_SPACE_518 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_hook_space_518.exe
run "user32_docgaps (CalculatePopupWindowPosition, EndTask, feedback settings, EvaluateProximityToPolygon, CreateDesktopEx)" "USER32_DOCGAPS OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user32_docgaps.exe
run "user32_585 (windows and classes over the end of threads and modules, faults under locks, menus, font files)" "USER32_585 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user32_585.exe
run "user32_hooks (SetWindowsHookEx: every type that fires, parameters, dropping, threads, chain, low-level hooks from the event thread)" "USER32_HOOKS OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania user32_hooks.exe
run "wndproc_image_575 (system class procedures read back as addresses in the owning DLL's image: user32, comctl32, RichEdit; subclass and CallWindowProc round trip)" "WNDPROC_IMAGE_575 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wndproc_image_575.exe
run "mssip32_lru_521 (mssip32.dll P1 SIP parity + crypt32 refcounted I_Crypt*Lru* cache)" "MSSIP32_LRU_521 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania mssip32_lru_521.exe
run "ac_probes_527 (zero-syscall tt_probe_*, PAGE_GUARD, pseudo-token parity in NtCallbackReturn/NtCreateUserProcess/NtPowerInformation/NtRaiseException)" "AC_PROBES_527 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ac_probes_527.exe
run "ac_nt_parity_526 (NtClose protected-handle status, NtRead/WriteVirtualMemory probing, FileRename overflow, file/dir access rights, NtSetInformationThread unknown classes, non-waitable wait parity, OBJECT_ATTRIBUTES Length/Attributes validation)" "AC_NT_PARITY_526 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ac_nt_parity_526.exe
run "manual_map_builtin_525 (signal-safe manual-mapped x64 builtins: gdi32/kernel32/ntdll/gdiplus, RWX & RO .data, XMM0-15, concurrency, pre-hooked thunk, forged sentinel SEH)" "MANUAL_MAP_BUILTIN_525 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania manual_map_builtin_525.exe
run "ntdll_wave1_530 (builtin PE .text-first at 0x1000, sorted .pdata & RtlLookupFunctionEntry, PE CheckSum, Win10 LDR_DATA_TABLE_ENTRY/PEB_LDR_DATA, LdrSystemDllInitBlock/_fltused/KiFastSystemCall*)" "NTDLL_WAVE1_530 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave1_530.exe
run "ac_syscalls_528 (anti-cheat syscalls: access/guard-page hardening, signing levels, WNF names, private namespaces, IRTimer/TimerEx, syscall arities)" "AC_SYSCALLS_528 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ac_syscalls_528.exe
run "ntdll_wave2_529 (65 non-syscall ntdll Wave 2 exports: Ldr checksum/res/OOP/MUI/SxS, Dbg/EH/Verifier/TraceDB, Rtl proc/heap/lock/timer/secMem)" "NTDLL_WAVE2_529 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave2_529.exe
run "ntdll_wave3_531 (ntdll Wave 3: 37 syscalls - WNF completion, WorkerFactory, VM/AWE/Partition/PSS, Security/Token/Audit/Signing)" "NTDLL_WAVE3_531 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave3_531.exe
run "seh_parity_577 (ARC Raiders: the trap flag across a system call, int 2d / int 2c, ICEBP and int3, the calling thread's own SetThreadContext)" "SEH_PARITY_577 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania seh_parity_577.exe
run "procscope_581 (one world of processes: every enumerated pid/tid opens or is protected, every other id is no process: OpenProcess/NtOpenProcess/OpenThread/ProcessIdToSessionId vs EnumProcesses/Toolhelp/NtQuerySystemInformation/WTS)" "PROCSCOPE_581 OK" env WAYLAND_DISPLAY=titania-none-$$ ../titania procscope_581.exe
run "procscope_581 prefix (the windows of another prefix's programs are not there)" "PROCSCOPE PREFIX OK" sh ../../tests/procscope_prefix.sh "$PWD/$B"
run "ntdll_file_hooks (Denuvo-style 5-byte detours on NtCreateFile/NtReadFile/NtWriteFile/Nt*InformationFile/NtFlushBuffersFile/NtClose: the Win32 file calls go through them, and stop once the original bytes are back)" "NTDLL_FILE_HOOKS OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_file_hooks.exe
run "privinsn_570 (Cold War: privileged instructions raise STATUS_PRIVILEGED_INSTRUCTION, other #GPs stay access violations)" "PRIVINSN_570 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania privinsn_570.exe
run "arc_ntremoveio_536 (ARC Raiders / The Finals E111000D: NtRemoveIoCompletion/Ex/Query handle-before-probe + alignment-aware syscall probing)" "ARC_NTREMOVEIO_536 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania arc_ntremoveio_536.exe
run "comctl32_v6_520 (DrawShadowText, ImageList_CoCreateInstance + CLSID_ImageList, ImageList_WriteEx/ReadEx ILP_NORMAL/ILP_DOWNLEVEL)" "COMCTL32_V6_520 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania comctl32_v6_520.exe
run "comctl32_conf_602 (DPA streams/heap, DllGetVersion, SxS class redirection, ImageList_SetColorTable, MRU, Edit EM_GETHANDLE, Static 32bpp premult, Tab itemData, MonthCal, PropertySheet bad-class)" "COMCTL32_CONF_602 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania comctl32_conf_602.exe
run "user_gdi_610 (PEB->GdiSharedHandleTable, NtUserBuildHwndList, GL Win32 device enum guard, CharPrev/Next, GdiConvertToDevmodeW, DrawTextEx, GCLP_MENUNAME, MenuItemInfo, Static extra, MDICREATESTRUCT, FontFileInfo)" "USER_GDI_610 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user_gdi_610.exe
run "game_blockers_535 (builtin .data RW + nt_body_ptrs off .data+0, no host ELF leaks on kernelbase/combase/user32, api-ms-win-core-fibers-l1-1-2 + FlsGetValue2 LastError, D3DKMT type 0, FlushFileBuffers RO check, Winsock EISCONN)" "GAME_BLOCKERS_535 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania game_blockers_535.exe
run "ntdll_wave4_533 (ntdll Wave 4: 56 syscalls - ALPC/LPC, EventPair, Enclave, Profiling/AuxCounter, File/Quota/Copy, Proc/Obj/Session)" "NTDLL_WAVE4_533 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave4_533.exe
run "ntdll_wave5_532 (56 non-syscall ntdll Wave 5 exports: Security/SD/ACL 15, Path/String/NLS/BootStatus 25, RangeList 12, PfxPrefixTable 4)" "NTDLL_WAVE5_532 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave5_532.exe
run "ntdll_wave6_534 (63 non-syscall ntdll Wave 6 exports: CSRSS client, RtlMemoryStream, RtlPropertySet, RtlRXact; no Nt/ZwGetPlugPlayEvent)" "NTDLL_WAVE6_534 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave6_534.exe
run "base_fwd_538 (kernelbase cross-DLL forwards + kernelbase_only hygiene, sechost 100%, NtRead/WriteFile IOSB align, Win11 24H2 API-sets)" "BASE_FWD_538 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania base_fwd_538.exe
run "advapi32_etw_elf_537 (Wave ADV-2: 82 advapi32 exports — OperationStart/End, RegDeleteKeyTransactedA, ETW scenarios, PerfReg, WMI trace cursors/multi, Elf* EventLog, NpGetUserName, BaseReg/RemoteReg, SCM group/idle)" "ADVAPI32_ETW_ELF_537 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania advapi32_etw_elf_537.exe
run "ntdll_wave7_539 (ntdll Wave 7: 45 syscalls - registry admin, boot/UEFI/driver entries, power/MUI/licensing/PnP/VDM - + LdrAlternateResourcesEnabled)" "NTDLL_WAVE7_539 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave7_539.exe
run "ntdll_wave7_539 with TITANIA_UAC=1 (Wave 7 privilege gates of an unelevated caller: SeBackup/SeRestore/SeSystemEnvironment not held)" "NTDLL_WAVE7_539 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_UAC=1 ../titania ntdll_wave7_539.exe
run "game_p0_540 (ntdll stub-first .text layout & NtReleaseSemaphore parity, Battle.net Mojo process-exit race, WMI IP4RouteTable & ASSOCIATORS OF, ProcessConsoleHostProcess & RtlAreLongPathsEnabled)" "GAME_P0_540 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania game_p0_540.exe
run "ntdll_wave8_541 (ntdll Wave 8: final 41 KTM & RegistryTransaction syscalls -> 474/474 100% syscall closure)" "NTDLL_WAVE8_541 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_wave8_541.exe
run "advapi32_sec_audit_544 (Wave ADV-1: 64 advapi32 Security/ACL/SD/Audit/Inheritance/Trustee exports + 11 shared kernelbase)" "ADVAPI32_SEC_AUDIT_544 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania advapi32_sec_audit_544.exe
run "kernelbase_w1_542 (kernelbase Wave KB-1: 48 KB-1 + 5 Win10/11 API-set exports — Enclave, CFG/CET, Signing, BadMem, ProtectedPolicy, DelayLoad, Wow64, ACE/TokenCap + processthreads-l1-1-4)" "KERNELBASE_W1_542 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kernelbase_w1_542.exe
run "kernel32_win10_txf_543 (Wave K32-1: 48 kernel32-only exports — TxF, AWE scatter, ThreadProfiling, VolumeMountPoint, Bandwidth, ShortName, UMS, JobSet, NUMA, PipeAttr, Debug)" "KERNEL32_WIN10_TXF_543 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kernel32_win10_txf_543.exe
run "advapi32_lsa_efs_546 (Wave ADV-3: final 75 advapi32 exports — LSA Account/TD/DomainPolicy/CAP/Sec, LogonUserEx/CredRename/MSChap, Safer/CodeAuthz, EFS, AppMgmt -> advapi32 100%)" "ADVAPI32_LSA_EFS_546 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania advapi32_lsa_efs_546.exe
run "kernelbase_appmodel_547 (kernelbase Wave KB-2: 108 kernelbase-only AppModel, Packaging, AppContainer, AppX & PSM exports)" "KERNELBASE_APPMODEL_547 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kernelbase_appmodel_547.exe
run "siblings_545 (Topic 545: 123 host-pointer-to-tt_probe_* fixes across 39 files + 12 tt_handle_close_if TOCTOU/state-before-close APIs)" "SIBLINGS_545 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania siblings_545.exe
run "ntdll_conf_583 (Topic 583: ntdll character functions, PEB TLS bitmap/current directory, heap environment blocks, object names, alerts, port close, self-closing pool objects, LPC_CLIENT_DIED, overlapped directory notify)" "NTDLL_CONF_583 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ntdll_conf_583.exe
run "kernelbase_state_548 (kernelbase Wave KB-3: 95 kernelbase-only State Repository/Roaming, Bem, Stm, Quirks & Group Policy Internal exports)" "KERNELBASE_STATE_548 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kernelbase_state_548.exe
run "kernelbase_nls_549 (kernelbase Wave KB-4: 56 NLS, Locale, MUI, TimeZone, String, Console & Shlwapi exports — 18 shared kernel32 + 38 kb-only)" "KERNELBASE_NLS_549 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania kernelbase_nls_549.exe; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'   # (a prefix of its own: the time zone it sets is that of the whole prefix)
run "kernelbase_internal_550 (kernelbase Wave KB-5: final 78 exports — Ds NGC, Pcw*, RegKrn*, Base*/AppCompat/File/Pipe/WER/CRT-3 + 11 shared kernel32)" "KERNELBASE_INTERNAL_550 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kernelbase_internal_550.exe
run "kernel32_console_vdm_552 (Wave K32-3: final 71 kernel32-only exports — Console Internals, VDM/WOW16/SessionPath, Base*/AppCompat/Elevation/WER/LS-SL -> kernel32 100%)" "KERNEL32_CONSOLE_VDM_552 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kernel32_console_vdm_552.exe
run "kernel32_nls_cal_551 (kernel32 Wave K32-2: 70 kernel32-only exports — GetDurationFormat, CALDATETIME/NLS/Sort/MUI/UAW, Heap/VirtualBuffer, AltComputerNames/LZ/Ini/ComPlus/EventLog)" "KERNEL32_NLS_CAL_551 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania kernel32_nls_cal_551.exe
run "combase_proxy_554 (Wave CB-1: 73 combase exports — ObjectStublessClient3..32, NdrProxyForwardingFunction3..32, 4 MIDL/NDR ext, 4 HSTRING_User*64, + 5 shared ole32∩combase)" "COMBASE_PROXY_554 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania combase_proxy_554.exe
run "codepage_siblings_553 (Topic 553: pseudo-CP resolution, CP_THREAD_ACP, CP_SYMBOL size-query, NTDLL/RTL ACP parity, RichEdit pseudo-CP & Wingdings, MAPI32 OpenStreamOnFile)" "CODEPAGE_SIBLINGS_553 OK" sh -c 'for loc in de-DE ja-JP ru-RU; do
    WAYLAND_DISPLAY=titania-none-$$ TITANIA_LOCALE=$loc TITANIA_STRICT=1 ../titania codepage_siblings_553.exe | grep -q "CODEPAGE_SIBLINGS_553 OK" || { echo "failed for $loc"; exit 1; }; done
    WAYLAND_DISPLAY=titania-none-$$ TITANIA_LOCALE=de-DE TITANIA_ACP=utf8 TITANIA_STRICT=1 ../titania codepage_siblings_553.exe | grep -q "CODEPAGE_SIBLINGS_553 OK" || { echo "failed for utf8"; exit 1; }
    echo CODEPAGE_SIBLINGS_553 OK'
run "gdi_opm_icm_555 (gdi32 Wave GDI-1: 50 exports — ICM/ColorMatch/Gamut, OPM/COPP/Certs, PhysicalMonitors, DX/DWM surfaces & SessionDIB, DPI scaling, Bitmap/Brush attrs, PolyPatBlt, SetLayoutWidth, ScreenDC)" "GDI_OPM_ICM_555 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania gdi_opm_icm_555.exe
run "user32_dwm_band_556 (Wave U32-1: 59 user32 exports + SetProcessRestrictionExemption stub fix — gSharedInfo/gapfnScSendMessage, bands, DComp/DWM, win32u wrappers, shell actions)" "USER32_DWM_BAND_556 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user32_dwm_band_556.exe
run "combase_winrt_co_557 (Wave CB-2: 45 combase exports — 20 remaining DOC Ro*/WinRT/Strings/CoCancel*/Security/Marshal + 25 undoc ServiceDomain/Verifier/Lifecycle/TLS/Catalog/FuncDescs)" "COMBASE_WINRT_CO_557 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania combase_winrt_co_557.exe
run "gdi_font_emf_558 (gdi32 Wave GDI-2: 54 exports — Fonts/EUDC/Glyphs/VariationStore/UFI + EMF Spooling/Forms/Printer/Script/GLS/DeviceCapabilitiesEx)" "GDI_FONT_EMF_558 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania gdi_font_emf_558.exe
run "user32_rim_inject_559 (Wave U32-2: 52 user32 exports — 23 RIM* + 11 Input Injection + 18 Delegated/Handwriting/Inertia/InputSpace/MIT/Cursor/DManip)" "USER32_RIM_INJECT_559 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user32_rim_inject_559.exe
run "gdi_ddi_local_561 (gdi32 Wave GDI-3: final 74 exports -> gdi32 100.0% — GdiEntry1..16, GdiDci*/GdiWinWatch*, GdiConvert*/Local*, Tracking/UMPD/QueryTable)" "GDI_DDI_LOCAL_561 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania gdi_ddi_local_561.exe
run "combase_internal_560 (Wave CB-3: final 34 combase exports -> 100.0% — ExceptionFilters, ClassCache/DDE, ObjRef/OXID/Identity, STA/StubInvoke/CallCtrl, Surrogate/Disconnect/WinProp/DD/WOW/Hook)" "COMBASE_INTERNAL_560 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania combase_internal_560.exe
run "ole_wave1_573 (Wave OLE-1: ole32 MonikerRelativePathTo, OleCreate*Ex, OLESTREAM Ex, IFillLockBytes, \\1Ole stream, IsValid*; oleaut32 LPSAFEARRAY_Size/Marshal/Unmarshal, OACreateTypeLib2, OleLoadPictureFileEx)" "OLE_WAVE1_573 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania ole_wave1_573.exe
run "user32_mag_desk_ime_562 (Wave U32-3: 55 user32 exports — 13 Magnification/ColorTransform + 8 Shutdown/Reasons + 16 Desktop/WinSta/Session/MMCSS + 18 IME/LPK/TSF/DBCS/MBCS/RemoteFonts)" "USER32_MAG_DESK_IME_562 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user32_mag_desk_ime_562.exe
run "game_p0_563 (Topic 563: Black Ops Cold War exact-length NtQuery*, ARC Raiders/THE FINALS manual PE with PAGE_NOACCESS gap resources+exports, OpenSSL prefix cert.pem)" "GAME_P0_563 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania game_p0_563.exe
run "user32_shell_legacy_564 (Wave U32-4: final 58 user32 exports -> 100.0% — Shell/Caps/Ghost/Frost/BSDR/Clipboard/Queue/CSR/Menus/Drawing/DDE/Sound/Display/OneCore)" "USER32_SHELL_LEGACY_564 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania user32_shell_legacy_564.exe
run "runtime_av_605 (Topic 605: 14 runtime AV & RIP=0 fixes across crypt32, secur32, ws2_32, wininet, urlmon, webservices, version, shcore, propsys, fiber, opengl)" "RUNTIME_AV_605 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania runtime_av_605.exe
run "guardrail_burndown_608 (Topic 608 guardrail burndown: GlobalLock bounds, NULL-GUID WINAPI exports, live file symlink RO-clear fallback, CreateFileMapping tt_fd_fill & INI hex parse)" "GUARDRAIL_BURNDOWN_608 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania guardrail_burndown_608.exe
run "text_msi_wmi_609 (Topic 609 conformance crashes: dwrite NumberSubst/BitmapRenderTarget/FontFaceFromHdc/singular GDI layout, riched20 EM_GETOLEINTERFACE/IRichEditOle/TOM/txtsrv, msi empty DB & CA SEH, wbemprox IClientSecurity/semi-sync/LocalTime/namespaces)" "TEXT_MSI_WMI_609 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania text_msi_wmi_609.exe
run "guardrail_burndown_613 (Topic 613 guardrail burndown Wave 2: ddraw/marshal/wic NULL-GUID exports, UTF-16 case folding, webservices WS_WSZ_TYPE repeating/union)" "GUARDRAIL_BURNDOWN_613 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania guardrail_burndown_613.exe
run "shell_ui_611 (Topic 611 conformance crash fixes: ItemDialog, TaskbarList, NamespaceTreeControl, AutoComplete, ExplorerBrowser, ShellDispatch, ShellView/CDefView/NewMenu, OpenFileName)" "SHELL_UI_611 OK" env WAYLAND_DISPLAY=titania-none-$$ DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent PIPEWIRE_REMOTE=titania-no-such-server ../titania shell_ui_611.exe
run "core_ntdll_614 (Wave 614 core OS conformance crash fixes: reparse dir/dangling, RtlVirtualUnwind2, VM placeholders, KiUserExceptionDispatcher prologue, ActCtx ProgID/section headers, cross-process CreateRemoteThread, perflib, MiniDump ThreadNames/streams)" "CORE_NTDLL_614 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania core_ntdll_614.exe
run "winrt_uia_616 (Topic 616 WinRT & UIA conformance crashes: Buffer, PropertyValue IReference<T>, Crypto NULL buffer, IWeakReferenceSource, PackageManager2, BtSigFilter, SMTC Interop, MediaPlayer2, Speech, OnlineId, JSON parser, DragDropInterop, ShellLink IPropertyStore, rometadata IMetaDataTables, UIA IMarshal)" "WINRT_UIA_616 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania winrt_uia_616.exe
run "sys_net_misc_617 (Topic 617 conformance crashes: imm32 IMCC init, setupapi unregistered custom node retirement, version VerQueryValue failure semantics, pdh PdhGetCounterInfo sizeof fast path, wtsapi32 WTSSessionInfo, shcore PEB WindowTitle, propsys VT_ARRAY strings, winhttp SERVER_CBT, netprofm shared refcount, hlink async Navigate, atl AtlAxWin + WebBrowser)" "SYS_NET_MISC_617 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania sys_net_misc_617.exe
run "net_db_speech_615 (Wave 615 Wine conformance net/db/speech/avi: crypt32 OCSP, dnsapi KEY/DNSKEY, urlmon BSCB holder, oledb32 convert/MSDASQL, inetcomm MIME, dpnet COM, sapi token/voice/SSML, avifil32 agg/stream lifetime)" "NET_DB_SPEECH_615 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania net_db_speech_615.exe
run "gfx_vk_621 (Wave 621 conformance crash fixes: D2D1 GdiInterop, D3DRM X-file Load, DDrawEx IDirectDraw3, D3D10 StateBlock & CompileEffect, Vulkan NULL-HWND surface & DXCore LUID agreement)" "GFX_VK_621 OK" env WAYLAND_DISPLAY=titania-none-$$ DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent PIPEWIRE_REMOTE=titania-no-such-server ../titania gfx_vk_621.exe
run "sec_crash_622 (Wave 622 secondary conformance crashes: PackageManager FindPackages, SpeechSynthesizer singleton & SynthesizeTextToStreamAsync, DataWriter DetachBuffer/StoreAsync/Close, UIA UiaNodeFromProvider & ProviderDescription, IMM32 ImmGetCandidateListW/A, ShellFolderViewDual3/ShellWindows/DesktopDispatch TypeInfo+IWebBrowser2, CLSID_MyComputer)" "SEC_CRASH_622 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania sec_crash_622.exe
run "sec_crash_623 (Wave 623 secondary conformance crashes: ntdll:virtual cross-process SEC_IMAGE+offset+zero_bits, kernel32:actctx+sxs eager resolve/windowClass/CLR/QueryActCtxW/UTF-16BE, kernel32:debugger nested-call+AeDebug, xmllite:reader PI/QName validation)" "SEC_CRASH_623 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania sec_crash_623.exe
run "sec_crash_626 (Wave 626 secondary conformance crashes: dwrite CreateFontFileReference/Analyze/CreateFontFace, webservices TRANSPORT WS_WSZ_TYPE & xmlns localName, ole32 StdGlobalInterfaceTable DllGetClassObject, gdiplus DisposeImage live-set & CreateCustomLineCap LineCapCustom)" "SEC_CRASH_626 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania sec_crash_626.exe
run "sec_crash_625 (Wave 625 secondary conformance crashes/timeout: avifil32 AVIFileInit OleInitialize, dplayx EnumConnections/CreateCompoundAddress, inetcomm MimeOleObjectFromMoniker/MimeHtmlProtocol, urlmon ComposeWith http://, taskschd non-root RegisterTask/get_Triggers, qasf DMOWrapperFilter Pause/Stop/streaming)" "SEC_CRASH_625 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania sec_crash_625.exe
run "timeouts_627 (Wave 627 conformance timeouts + winhttp crash: propsheet PSN_QUERYINITIALFOCUS/WC_DIALOG/hotkeys, PrintDlg hooks, dbghelp StackWalk64 termination, msvcirt filebuf open/setbuf, ntdll pipe alertable listen, winhttp SendRequest context preservation, wininet recursive close + status code, ws2_32 afd poll thread-exit cancel)" "TIMEOUTS_627 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania timeouts_627.exe
run "realgame_631 (Wave 631 real-game blockers: NtQuerySystemInformationEx SystemCpuSetInformation NULL/qlen=0, multi-button TaskDialogIndirect, NtQueryInformationThread ThreadTimes/ThreadCycleTime/ThreadNameInformation, uxtheme dark mode #133/#135)" "REALGAME_631 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_631.exe
run "crash_sweep_634 (Wave 634 conformance crash sweep: ddraw1 manual flip wrap-around, ddraw2/4/7 stale exclusive + FlipToGDISurface, ddrawex DATAEXCHANGE + GetDC/Lock/ReleaseDC, d2d1 CreateSharedBitmap IDXGISurface1, vulkan non-exportable Win32 handle guard, wic section auto-stride + non-NULL VT_EMPTY metadata schema, win32u/user32 TIMERPROC SEH guard, d3d10 effect arg validation)" "CRASH_SWEEP_634 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania crash_sweep_634.exe
run "crash_sweep_632 (Wave 632 Titania-internal crash sweep: NLS CompareStringW page-edge & bad-ptr probing, shlwapi IStream_* NULL guards, gdiplus flatten MXCSR FP mask, riched20 InsertObject layout dirty flag, devenum DirectSound moniker parse, dshow SmartTee/AviSplitter/WAVEParser media types, UIA UiaGetUpdatedCache TreeScope_Children, DDE result preservation)" "CRASH_SWEEP_632 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania crash_sweep_632.exe
run "crash_sweep_633 (Wave 633 Wine conformance crash sweep: MSXML DOM IObjectWithSite/IObjectSafety/IDispatchEx/XSLPattern!, XMLDocument uppercase+noblanks, SAX IDispatchEx+reader attrs, ole32 ManualResetEvent/FileMoniker/DataCache DIB-BMP/MoveElementTo, JScript TypeInfo+eval, VBScript Class TypeInfo+host PROPERTYPUT)" "CRASH_SWEEP_633 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania crash_sweep_633.exe
run "crash_sweep_635 (Wave 635 Wine conformance crashes: PresentationClock IMFShutdown, TopologyNode symmetric refs, wmadec E_NOTIMPL GetAttributes, mp3dmod IMediaObject, MediaSource rate control, app-source MFCreateSourceReaderFromMediaSource, RtwqShutdown pending ref, PFX legacy provider, Windows.Foundation.Uri, PackageManager RegisterPackageAsync, InMemoryRandomAccessStream ReadAsync error op)" "CRASH_SWEEP_635 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania crash_sweep_635.exe
run "crash_sweep_636 (Wave 636 OS/MSI/RPC/DWrite/WebServices/URLMon/P4 COM crash sweep: ACLMulti IEnumString, CoGetObject new:ProgID, DWrite GdiMemLoader 4B key, QueryActCtxW oversized size, ADOConnectionConstruction15, MSDASQL IPersist, SpVoice IConnectionPointContainer, orpc CoGetPSClsid, IUri IPersistStream, WsReadType ELEMENT_CONTENT struct)" "CRASH_SWEEP_636 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania crash_sweep_636.exe
run "crash_sweep_639 (Wave 639 DirectShow/Quartz/QCap/QEdit/AMStream/EVR crash sweep: IEnumFilters version sync/Reset, EVR IMFVideoRenderer/IMediaEventSink/IMediaPosition, VideoRenderer/VMR7 RGB8/565/24/32, DSoundRender IBasicAudio GetTypeInfo, AudioRecord/AVICo IPersistPropertyBag, AviDest IConfigInterleaving/IMediaSeeking, CaptureGraphBuilder2 FindPin category, SampleGrabber Out IMediaPosition, AMTimelineGroup, AVIDec/ColorConv/MPEG1Splitter media types, BasePin IQualityControl, AMMultiMediaStream auto-graph & MS_E_PURPOSEID)" "CRASH_SWEEP_639 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania crash_sweep_639.exe
run "timeout_sweep_640 (Wave 640 Wine timeout sweep: NtTerminateProcess loader lock, CREATE_SUSPENDED OpenThread/ResumeThread, DebugActiveProcess sync attach queue, FlushFileBuffers close/disconnect, TrackPopupMenu WM_CANCELMODE/WM_CAPTURECHANGED/GUI_INMENUMODE, WaitForInputIdle exited, ShellExecute noassoc/envsubst/quotes, WinHttpSendRequest hlen=0 + QueryAuthSchemes, WinINet INTERNET_OPTION_CALLBACK, WS2_32 UDP shutdown + WSAPoll POLLHUP)" "TIMEOUT_SWEEP_640 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania timeout_sweep_640.exe
run "crash_sweep_642 (Wave 642 Wine misc/COM crash & behavioral sweep: dsdmo COM aggregation, d3drm 0x0 viewport & BADOBJECT/Builder/CreateObject parity, oleacc get_accFocus/IEnumVARIANT/LresultFromObject/GetRoleText/GetStateText, vulkan vkAllocateMemory zero-on-fail, msvcirt stdiobuf underflow/overflow, dmime SMF tracks & PlaySegment graph dispatch)" "CRASH_SWEEP_642 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania crash_sweep_642.exe
run "realgame_643 (Wave 643 real-game fixes: CoD Cold War XAudio2 Win10 SWD#MMDEVAPI & DEVINTERFACE_AUDIO_RENDER path resolution, bogus IDs -> XAUDIO2_E_DEVICE_INVALIDATED)" "REALGAME_643 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania realgame_643.exe
run "realgame_644 (Wave 644 Embers fixes: SEH 0x406d1388 relay-dump exemption + C++ last_error trace, IcmpSendEcho exact reply size + async IcmpParseReplies Reserved=0 on failure, cold FormatMessage/AFD/IOCP/uring resource-exhaustion traces)" "REALGAME_644 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_644.exe
run "realgame_646 (Wave 646 PoE2 ReleaseCapture deadlock fix, real AttachThreadInput graph + per-queue focus/active/capture gating, non-blocking send_notify + cross-thread ShowWindowAsync/SWP_ASYNCWINDOWPOS/DestroyWindow/UpdateWindow/EmptyClipboard/BroadcastSystemMessage)" "REALGAME_646 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_646.exe
run "realgame_647 (Wave 647 ARC Raiders/The Finals fixes: SEH Phase-1 nested LanguageHandler fault, x64 KUED Windows prologue + Wow64PrepareForException [rsp+8] + E8 RtlDispatchException, instrcb RCX preservation + CONTEXT_SEGMENTS, sysinfo 149/163)" "REALGAME_647 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_647.exe
run "realgame_648 (Wave 648 AION 2 NCGuard thread parity: SystemProcessInformation StartAddress==RtlUserThreadStart + CreateTime + ContextSwitches, immutable ETHREAD.Win32StartAddress across PEB->Ldr EntryPoint zeroing, NtSetInformationThread cls=9)" "REALGAME_648 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania realgame_648.exe
run "win26100_errcodes_749 (Wave 749 Windows 10.0.26100 error-code coverage: ntdll/kernel32, netapi32, bcrypt/ncrypt/crypt32/wintrust/secur32, ole32/propsys/d3dcompiler/cabinet/msacm32/version/credui/virtdisk/wevtapi)" "WIN26100_ERRCODES_749 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania win26100_errcodes_749.exe
run "win26100_errcodes_767 (Wave 767 Windows 10.0.26100 error-code coverage: ordinal-only exports, uxtheme, d3d10 FX, httpapi/cryptxml/wldap32/mscms, oledb32, crypt32 string conversion, pipes, storage, dirwatch, winrt)" "WIN26100_ERRCODES_767 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania win26100_errcodes_767.exe
run "win26100_errcodes_786 (Wave 786 Windows 10.0.26100 error-code coverage: ws2_32, dnsapi, secur32/schannel, dinput, msvcrt/ucrtbase, ntdll/kernel32 VM/pipes/locale, oleaut32, msi)" "WIN26100_ERRCODES_786 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania win26100_errcodes_786.exe
run "wave_810 (Wave 810 real-game parity: cross-process TT_OBJ_THREAD DuplicateHandle, Early-Bird APC delivery + SKIP_LOADER_INIT, Nt*Information* class/length-before-handle, GetThreadContext ContextFlags/GLE parity, exception DF clearing, System32\\drivers PE stubs & Spooler stopped)" "WAVE_810 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_810.exe
par_group clipboard
run "wave_813 (Wave 813 Windows 26100 oracle pass 9: ShowWindow / WM_WINDOWPOSCHANGED, destroy order, clip and DC errors, CoInitializeEx, malformed manifest, AddDllDirectory, LoadLibraryEx, socket options, NTLM negotiate, IdnToAscii)" "WAVE_813 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_813.exe
par_group ""
run "wave_820 (Wave 820 Windows 26100 oracle: SID/SDDL, device opens, SetFilePointer, WinHTTP dates, CommandLineToArgvW, DestroyWindow, XInput, GDI under WOW64, SM_MEDIACENTER last errors; Wow64GetThreadContext on a suspended 32-bit child)" "WAVE_820 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_820.exe
run "wave_825 (Wave 825: Windows 11 win32u calls in the win32k table, foreground/keyboard-thread/touchpad results, i386 ntdll LARGE_INTEGER helpers and byte swaps, thread classes kept by kernel32, process protection/subsystem/groups/cycle time/device map/command line, Query*CycleTime, GetProcessGroupAffinity)" "WAVE_825 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_825.exe
run "wave_830 (Wave 830 Wine kernel32/ntdll/advapi32 conformance: RtlNtStatusToDosError table, selector entries, NtSystemDebugControl, APC before a signaled object in alertable waits, barrier flags, short-buffer environment expansion, SEC_IMAGE section size, DuplicateHandle CLOSE_SOURCE/SAME_ATTRIBUTES, inherited std handles)" "WAVE_830 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_830.exe
run "wave_832 (Wave 832: pre-Vista programs' frames and padded border, AdjustWindowRectEx extended frames, CreateWindowEx size messages and CBT style, focus on activation, WM_STYLECHANGING for an unchanged style, EndDialog enabling the owner, OBJID_QUERYCLASSNAMEIDX, comctl32 class styles)" "WAVE_832 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_832.exe
run "wave_833 (Wave 833: VBScript host calls get variables by reference, MsgBox constants, Chr/Asc/CStr, script engine IObjectSafety, GetIDsOfNames with argument names; msxml3 XSLPattern with SelectionNamespaces prefixes, XDR schema data types, typed values and validation; dsound SetFX with an application DMO)" "WAVE_833 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_833.exe
run "wave_834 (Wave 834: x64 KiUserExceptionDispatcher MACHINE_FRAME at rsp + 0x590 and its ALLOC_LARGE + PUSH_MACHFRAME unwind to the fault, KiUserApcDispatcher MACHINE_FRAME)" "WAVE_834 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_834.exe
run "wave_834 offstack (NtTerminateProcess on a heap stack outside the TEB's bounds: TITANIA_DEBUG=1's exit trace scans 4 KiB of it)" "innermost first): wave_834.exe+" rc=77 env WAYLAND_DISPLAY=titania-none-$$ TITANIA_DEBUG=1 ../titania wave_834.exe offstack
run "wave_837 (Wave 837: every loaded builtin's FullDllName a PE file of its architecture on disk (xinput1_3, winevulkan, atiadlxx, wbem\\wbemprox), NtCreateFile/NtOpenFile of \\??\\C: with FILE_NON_DIRECTORY_FILE open the volume)" "WAVE_837 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_837.exe
run "wave_836 (Wave 836: a top-level process's parent is 0 or openable, never a hidden host pid; OutputDebugStringA/W raise DBG_PRINTEXCEPTION_C / _WIDE_C to vectored handlers)" "WAVE_836 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_836.exe
run "wave_839 (Wave 839: Battle.net CEF: DuplicateHandle from a process another handle just terminated fails ERROR_ACCESS_DENIED with RtlGetLastNtStatus STATUS_PROCESS_IS_TERMINATING (mojo TransferHandle), the handle signalled with its exit code; CreateProcess/DuplicateHandle/OpenProcess handles, dead target, live bad handle)" "WAVE_839 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_839.exe
run "wave_846 (Wave 846: Concurrency Hardening Domain B: WinHTTP/WinINet concurrent USER_AGENT+callback+ctx+request stress, HTTP backpressure pause/resume, MF IMFAttributes::CopyAllItems & IMFTopologyNode/IMFTopology::CloneFrom AB-BA deadlock stress, Schannel DeleteSecurityContext/FreeCredentialsHandle close-vs-IO stress, Vulkan rswap destroy-vs-wait)" "WAVE_846 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania wave_846.exe
run "runtime_invariants (Wave 840: every loaded builtin's FullDllName an image of its architecture on disk, parent 0 or openable with an image name (top-level and child), dispatcher .pdata machine frames and OutputDebugString exceptions, volume/device opens consistent, TerminateProcess vs DuplicateHandle dead-peer status)" "RUNTIME INVARIANTS OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania runtime_invariants.exe
run "runtime_invariants log budget (Wave 840: TITANIA_DEBUG=2, a child's 400 failing OpenProcess calls log at most 200 lines and one closing line)" "LOG BUDGET OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DEBUG=2 ../titania runtime_invariants.exe logbudget
run "wave_843 (Wave 843: rsaenh/bcrypt/wintrust/crypt32 conformance: WVTAsn1 OID dispatch, multi-sig PE SIP get/put/remove, CAPI flags/hash-state/salt/OFB/TLS1/RSA bitlen + CNG/NCrypt/crypt32 siblings)" "WAVE_843 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_843.exe
run "wave_844 (Wave 844 Wine rpcrt4/cfgmgr32/setupapi conformance: NDR full pointer xlat/pMemoryList/fBufferValid/CorrDespIncrement, I_RpcBindingInqLocalClientPID, CM_Get_Class_Property/Device_ID_List/Open_Device_Interface_Key/DevGetObjects EMPTY filter, SetupDi device/interface/INF install parity)" "WAVE_844 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_844.exe
run "wave_845 (Wave 845: rev-824/830/832/836 follow-ups + reg/regedit/uxtheme Wine conformance burn-down)" "WAVE_845 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_845.exe
run "wave_841 (Wave 841: ws2_32 and iphlpapi Wine conformance pass: unified WSAGetLastError, socket options/bind/SO_EXCLUSIVEADDRUSE, shutdown/getpeername/TCP RST persistence, AcceptEx/WSAIoctl/WSARecv/select/WSAPoll, iphlpapi NDIS names/routes/owner module/ICMP/notifications)" "WAVE_841 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_841.exe
run "wave_842 (Wave 842: MSI Wine conformance pass: SQL PK/temp/HOLD/FREE/CR/string-cmp/_Streams/ASSIGN/join-modify/_TransformView/merge, two-pass MsiFormatRecord/MsiProcessMessage, MsiSourceList parity, CostInitialize vs CostFinalize, MsiEnumComponentCosts/MsiGetFeatureCost, MsiPublishAssemblies, MoveFiles, PID_TEMPLATE)" "WAVE_842 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_842.exe
run "wave_848 (Wave 848: Domain C concurrency fixes: crypt32 collection add_target/RESYNC, CryptMsgUpdate reset vs Dup/Close, DataAdviseHolder/OleAdviseHolder locking, dirwatch handle-slot churn, oleclip owner_window, file_reparse rebind vs share/path readers)" "WAVE_848 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_848.exe
run "wave_847 (Wave 847: Domain A core kernel/VM/SEH/sync/loader race-condition fixes: fault_handler SIG_SUSPEND mask, PAGE_WRITECOPY atomic mremap COW, SetThreadDescription /proc comm, FLS callback lock+snapshot, KTM+sibling pthread_mutex_t, deferred terminate_thread teardown, threadpool cancel_queued reap, LdrEnumerateLoadedModules pin)" "WAVE_847 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_847.exe
run "wave_852 (Wave 852: Win11 26100 parity: SSPI NTLM 3-leg loopback + sign/verify + encrypt/decrypt, BCrypt SHA3-256/384/512 + bad curve INVALID_PARAMETER, Authenticode CryptQueryObject CRYPT_E_NO_MATCH + WinVerifyTrust CRYPT_E_BAD_MSG)" "WAVE_852 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_852.exe
run "wave_854 (Wave 854: Windows 10.0.26100 oracle parity for D2D1, GDI, User32, WIC TIFF IFD, D3DCompiler, MFPlat, WTS, WinMM, ODBC, WinSCard)" "WAVE_854 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_854.exe
run "wave_853 (Wave 853: Win26100 oracle parity for COM class revoke/singleuse/DispInvoke/MallocSpy/CoTaskMemRealloc/monikers, RPC MES alignment, WMI GetObject/projected __PATH, iphlpapi/ICMP/DNS, powrprof, CfgMgr32)" "WAVE_853 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_853.exe
run "wave_850 (Wave 850: Win11 26100 Oracle parity: volume/device opens, QVM cls 3/5/6, QSI cls 33, QIP/QIT/IOCP, NtExtendSection, FlushViewOfFile, VirtualLock, NtMapViewOfSectionEx, NtQueryDirectoryFileEx, NtReadVirtualMemory, QueueUserAPC2 special, \\Driver NS, SCM drivers, PEB heaps, LdrGetProcedureAddress, NtSystemDebugControl, RtlIsNameInExpression DOS wildcards)" "WAVE_850 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_850.exe
run "wave_851 (Wave 851: Win26100 oracle parity for x64 dispatcher .pdata/VEH unwind, RtlRaiseStatus, #DE overflow, file LSV/invalid-chars/POSIX-del/symlink/ADS, sparse zero-data, RDC overflow, CallNamedPipeW busy, ImpersonateNamedPipeClient before-read, RegCopyTree/dangling reg link)" "WAVE_851 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_851.exe
run "wave_855 (Wave 855: Windows 10.0.26100 oracle parity for Passes 23-24: ESENT, HTTPAPI, MSXML/XMLLite, WinINet, UrlMon, JSProxy, MSACM, D2D1 Effect, D3D10, DirectMusic, Quartz, AVIFIL32)" "WAVE_855 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_855.exe
run "wave_849 (Wave 849: Win26100 oracle parity for TEB.LastStatusValue core, K32 Process/VM/Sync/Wait/Job/DebugStr/DbgPrintEx, CopyContext, ProcessAppMemoryInfo, StackGuarantee & WoW64 NULL AV)" "WAVE_849 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_849.exe
run "wave_860 (Wave 860: Win26100 surface oracle parity: API-Set Schema v6, WinRT 19/19, COM PSFactoryBuffer & Moniker QI)" "WAVE_860 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_860.exe
run "wave_861 (Wave 861: Synthetic PE EAT overhaul: ordinals, generic DATA exports, data-driven forwarders, kernel32 hygiene)" "WAVE_861 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_861.exe
run "wave_856 (Wave 856: Win26100 Pass 25 oracle parity for comdlg32, dcomp, mscms, prntvpt, propsys/mfplat, richedit, shcore, msctf, uiautomationcore)" "WAVE_856 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_856.exe
run "wave_857 (Wave 857: Pass 26 Win11 26100 parity: Secur32/Schannel WDigest/algs/cipher_strengths, Advapi32 EFS/LSA/Safer/TDH, WLDAP32 v2/dn2ufn/ufn2dn, NetAPI/MPR, CredUI/ImageHlp/LZ32/AppHelp)" "WAVE_857 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_857.exe
run "wave_858 (Wave 858: Pass 26 KTM + NT Deep Win26100 parity: per-tx TxF file staging/commit/rollback/cleanup, KTM state-machine error codes 6704/6705/6715 & idempotent rollback, RtlQueryAtomInAtomTable NULL len AV, NtSetTimer2 STATUS_INVALID_PARAMETER_3, NtQueryWnfStateData NULL state AV & state-name format validation)" "WAVE_858 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_858.exe
run "wave_862 (Wave 862: Win11 26100 matrix error-code parity for tapi32, winscard, gdi32, user32)" "WAVE_862 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_862.exe
run "wave_859 (Wave 859: x86 abi_delta stack balance + matrix host-crash & hang safety across shlwapi/threadpool/gdiplus/usp10/winsqlite3/dnsapi/rpcrt4/etw/huge-allocs)" "WAVE_859 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_859.exe
run "wave_866 (Wave 866: Pass 27 Win26100 invariants: kernel32 EAT ordinals #1/#97, DuplicateHandle/NtDuplicateObject -4/-5/-6 rejection, RtlIsNameInExpression mid DOS_STAR, RtlQueryAtomInAtomTable NULL name len preservation, WNF well-known unwritten 0xC0000034, C:\\:evil ERROR_FILE_NOT_FOUND, RichEdit GTL_NUMBYTES CP_ACP, ProcessAppMemoryInfo/GetExitCodeThread AV & LSV, WinRT DecodeFromBase64String empty/unpadded)" "WAVE_866 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_866.exe
run "wave_864 (Wave 864: Win26100 COM surface parity: FTM IMarshal/IAgileObject, cross-apartment STA-in-MTA proxy activation, QI & CLSID registration)" "WAVE_864 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_864.exe
run "wave_863 (Wave 863: Matrix High-Multiplier OK->OK Error-Code & GLE Parity: wininet, msi, setupapi, wldap32, iphlpapi, uxtheme, advpack, rasapi32, pdh)" "WAVE_863 OK" sh ../../tests/with_net.sh env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_863.exe
run "wave_865 (Wave 865: Matrix High-Multiplier OK->OK Error-Code & GLE Parity Part 3: odbc32, avifil32, mfplat, netapi32, advapi32)" "WAVE_865 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_865.exe
par_group clipboard
run "wave_859b (Wave 859b: x86 ABI stack-pop balance + gdi32/user32/win32u crash/hang safety)" "WAVE_859B OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_859b.exe
par_group ""
run "wave_867 (Wave 867: Win11 26100 matrix error-code & GLE parity for ws2_32, winhttp, wtsapi32, mscms, powrprof, httpapi, msacm32, dwmapi, rsaenh)" "WAVE_867 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_867.exe
run "wave_870 (Wave 870: DefaultHandler unconnected marshal, QSI procperf length parity, JScript runtime error reporting, stack overflow + _resetstkoflw)" "WAVE_870 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_870.exe
run "wave_868 (Wave 868: Win11 26100 matrix OK->OK error-code & GLE parity across dbghelp/crypt32/shlwapi/winmm/imm32/wintrust/comctl32/urlmon)" "WAVE_868 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_868.exe
run "wave_871 (Wave 871: Win26100 errcode_oracle parity: DPI AdjustWindowRectExForDpi, iphlpapi/WMI GLE, bad SD revision STATUS_UNKNOWN_REVISION, wsock32 #1001)" "WAVE_871 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_871.exe
run "wave_872 (Wave 872: Win11 26100 matrix error-code, GLE & crash parity for winsqlite3, mpr, hid, ncrypt, nddeapi, msvfw32, dnsapi, odbccp32)" "WAVE_872 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_872.exe
run "wave_869 (Wave 869: Win26100 Matrix error-code parity for oleaut32/shell32/windows.storage/usp10/spoolss/rpcrt4 + Oracle p7 IOCP/Job xproc dup & p16 Ldr LastStatusValue)" "WAVE_869 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_869.exe
run "wave_873 (Wave 873: Win11 26100 matrix error-code, GLE & crash parity for propsys, schannel, wic, atl, imagehlp, uiautomation, bluetoothapis, psapi, wevtapi, userenv + wmi ETW)" "WAVE_873 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_873.exe
run "wave_874 (Wave 874: Win11 26100 matrix parity for combase, bcrypt, wsock32, ws2_32_ws1, mspatcha, snmpapi, gdiplus, mf, version, lz32)" "WAVE_874 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_874.exe
run "wave_876 (Wave 876: Win11 26100 Matrix OK->OK & OK->EXC parity across 18 disjoint satellite DLLs)" "WAVE_876 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_876.exe
run "wave_879 (Wave 879: UDP bound_fd cache, io_uring single-lock CQE reap, lock-free TrackMouseEvent track_motion)" "WAVE_879 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_IO_URING=always ../titania wave_879.exe
run "wave_877 (Wave 877: whole-codebase systemic safety siblings - Class A i386 non-LAA, Class C mul overflow, Class B mutex probe lifts)" "WAVE_877 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_877.exe
run "wave_875 (Wave 875: Win11 26100 matrix OK->OK & crash-safety parity across ole32/kernel32/kernelbase + Part B native test fixes)" "WAVE_875 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_875.exe
run "wave_880a (Wave 880A: VM protect host-pointer fix, final 3 pthread_mutex conversions, Class B fault safety)" "WAVE_880A OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_880a.exe
run "wave_880b (Wave 880B: zero-syscall memprobe + concurrent IsBadWritePtr + lock-free threadpool + mailslot c->mu lift)" "WAVE_880B OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_880b.exe
run "wave_881 (Wave 881: Schannel lock-free atomic slot table + Class B Tier 2 mutex probe lifts)" "WAVE_881 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_881.exe
run "wave_883 (Wave 883: filtered GetMessage no-spin, WM_INPUT headroom/merge wake, GdiAlphaBlend 1:1 direct row + TLS scratch, winmm TIME_PERIODIC hitch rebase)" "WAVE_883 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_883.exe
run "wave_882 (Wave 882: core runtime stability, async-signal-safety, handle exhaustion & mmap/O_CLOEXEC hardening)" "WAVE_882 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TT_TEST_HANDLE_BLOCKS=1 TITANIA_STRICT=1 ../titania wave_882.exe
run "wave_884 (Wave 884: Audit #5 memory-safety & parser hardening + disjoint fopen O_CLOEXEC sweep)" "WAVE_884 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_884.exe
run "wave_886a (Wave 886A: fresh-segment heap zero fast path, CUPS non-blocking enum, winmm exec/flag safety, gdiplus heap/handle safety)" "WAVE_886A OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_886a.exe
run "wave_886b (Wave 886B: x86 WoW64 NtQuery* parity, Win10+ BCP-47 transient locales, CertCreateSelfSignCertificate key-info parity)" "WAVE_886B OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_886b.exe
run "wave_887 (Wave 887: Combined Wine Conformance Pass for oleaut32 — Win11 26100 parity)" "WAVE_887 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_887.exe
run "wave_892 (Wave 892: combined comctl32 Wine conformance Win11 26100 pass)" "WAVE_892 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_892.exe
run "wave_891 (Wave 891: gdi32 Wine conformance + Win11 26100 matrix OK->EXC zero-kill)" "WAVE_891 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_891.exe
run "wave_893 (Wave 893: advapi32 Wine conformance Win11 26100 parity + advapi32 Matrix OK->EXC zero-kill)" "WAVE_893 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_893.exe
run "wave_888 (Wave 888: Combined shell32 Wine conformance pass - Win11 26100 verified)" "WAVE_888 OK" env WAYLAND_DISPLAY=titania-none-$$ DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent TITANIA_STRICT=1 ../titania wave_888.exe
run "wave_895 (Wave 895: O(1) HeapWalk/RtlWalkHeap across 500+ LFH slabs & multi-segment xheap)" "WAVE_895 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_895.exe
run "wave_890 (Wave 890: user32 Wine conformance burn-down + Matrix OK->EXC zero-kill)" "WAVE_890 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_890.exe
run "wave_894 (Wave 894: on-disk driver/kernel/service stubs synced with SCM, SystemModuleInformation, WMI & DxDiag + tt_builtin_own_file .sys fix)" "WAVE_894 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_894.exe
run "wave_897 (Wave 897: O(N^2)/O(N^3) anti-cheat & runtime iterator freeze killers)" "WAVE_897 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_897.exe
run "wave_889 (Wave 889: Win11 26100 Oracle Pass 28 parity across vm/rtl/kernelbase/ole32/codepage/wininet/wintrust)" "WAVE_889 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_889.exe
run "wave_901 (Wave 901: shlwapi Wine conformance + Win11 26100 Matrix OK->EXC zero-kill & parity)" "WAVE_901 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_901.exe
run "wave_899 (Wave 899: combined windowscodecs Wine conformance Win11 26100 pass)" "WAVE_899 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_899.exe
run "wave_896 (Wave 896: PEB KernelCallbackTable, x64 TlsExpansionBitmap 0x238, Win11 26100 PEB parity & BO4 cross-process HWND siblings)" "WAVE_896 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_896.exe
run "wave_898 (Wave 898: BDO WM_CREATE fullscreen, cross-process HWND siblings, SDL3 BI_ALPHABITFIELDS)" "WAVE_898 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_898.exe
run "wave_900 (Wave 900: Combined gdiplus Wine conformance pass - Win11 26100 verified)" "WAVE_900 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_900.exe
run "wave_903 (Wave 903: Combined Wine conformance pass for msvcrt + ucrtbase — Win11 26100 parity)" "WAVE_903 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_903.exe
run "wave_904 (Wave 904: Win11 26100 ole32 Wine conformance + Matrix OK->EXC zero-kill)" "WAVE_904 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_904.exe
run "wave_905 (Wave 905: ntdll Wine conformance Win11 26100 parity, Matrix OK->EXC zero-kill, QIT(9) & DelayLoadFailureHook)" "WAVE_905 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_905.exe
run "wave_907 (Wave 907: urlmon+wininet+winhttp Wine conformance & Win11 26100 Matrix OK->EXC zero-kill)" "WAVE_907 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_907.exe
run "wave_906 (Wave 906: kernel32+kernelbase Wine conformance & Win11 26100 parity + Matrix OK->EXC zero-kill)" "WAVE_906 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_906.exe
run "wave_906 version (its VerifyVersionInfo and calendar part in a program with a manifest for Windows 10)" "WAVE_906 VERSION OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_906_win10.exe version
run "wave_908 (Wave 908: DirectShow quartz+qcap Wine conformance Win11 26100 pass & Matrix OK->EXC zero-kill)" "WAVE_908 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_908.exe
run "wave_909 (Wave 909: Win11 26100 dinput + ddraw Wine conformance + Matrix OK->EXC zero-kill)" "WAVE_909 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_BUNDLED=0 TITANIA_STRICT=1 ../titania wave_909.exe
run "wave_913 (Wave 913: Cross-DLL Matrix OK->EXC/TIMEOUT zero-kill & conformance carryovers)" "WAVE_913 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_913.exe
run "wave_910 (Wave 910: crypt32/wintrust/bcrypt/rsaenh Wine conformance Win11 26100 parity, Matrix OK->EXC zero-kill & AION 2 cross-signed chain)" "WAVE_910 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_910.exe
run "wave_912 (Wave 912: drive_c symlink win_path/MemoryMappedFilenameInformation + Win32_SystemDriver SCM parity)" "WAVE_912 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_912.exe
run "wave_912_staging (Wave 912: Proton PE DLL staging, source refresh, user-file non-clobber, PROTON_NO_D3D11/TITANIA_BUNDLED=0 isolation)" "WAVE_912_STAGING OK" sh -c '
set -e
T=$(mktemp -d)
# services of this prefix are still writing to it: a failed clean-up must not become the exit code
trap "../titania --kill-prefix \"\$T/pfx\" >/dev/null 2>&1 || :; rm -rf \"\$T\" || :" EXIT
if [ -d i386-unix ]; then ARCH=i386-windows; SYS=SysWOW64; else ARCH=x86_64-windows; SYS=system32; fi
P=$T/pfx; PR=$T/proton; DX=$PR/files/lib/wine/dxvk/$ARCH
mkdir -p "$P/drive_c/windows/$SYS" "$DX"
cp fakedll.dll "$DX/d3d11.dll"; printf "W912_SRC_V1_0001" >>"$DX/d3d11.dll"
cp fakedll.dll "$DX/dxgi.dll";  printf "W912_DXGI_PROTON" >>"$DX/dxgi.dll"
cp fakedll.dll "$P/drive_c/windows/$SYS/dxgi.dll"; printf "W912_USER_CUSTOM" >>"$P/drive_c/windows/$SYS/dxgi.dll"
# 1. Stage d3d11.dll into system32/SysWOW64 as regular file (not symlink) and load from C:\
out=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_BUNDLED=0 TITANIA_PREFIX="$P" TITANIA_PROTON="$PR" ../titania wave_912.exe --probe-dll d3d11.dll)
echo "$out" | grep -q "PROBE_OK .* W912_SRC_V1_0001" || { echo "FAIL stage v1: $out"; exit 1; }
[ -f "$P/drive_c/windows/$SYS/d3d11.dll" ] && [ ! -L "$P/drive_c/windows/$SYS/d3d11.dll" ] || { echo "FAIL not regular file"; exit 1; }
# 2. Refresh staged copy when source changes
cp fakedll.dll "$DX/d3d11.dll"; printf "W912_SRC_V2_0002" >>"$DX/d3d11.dll"; printf "EXTRA" >>"$DX/d3d11.dll"
out=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_BUNDLED=0 TITANIA_PREFIX="$P" TITANIA_PROTON="$PR" ../titania wave_912.exe --probe-dll d3d11.dll)
echo "$out" | grep -q "PROBE_OK .* SRC_V2_0002EXTRA" || { echo "FAIL refresh v2: $out"; exit 1; }
# 3. User-dropped custom dxgi.dll is NEVER clobbered and is loaded as-is
out=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_BUNDLED=0 TITANIA_PREFIX="$P" TITANIA_PROTON="$PR" ../titania wave_912.exe --probe-dll dxgi.dll)
echo "$out" | grep -q "PROBE_OK .* W912_USER_CUSTOM" || { echo "FAIL user non-clobber: $out"; exit 1; }
# 4. PROTON_NO_D3D11=1 removes staged d3d11.dll and fails load with 126
out=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_BUNDLED=0 TITANIA_PREFIX="$P" TITANIA_PROTON="$PR" PROTON_NO_D3D11=1 ../titania wave_912.exe --probe-dll d3d11.dll --expect-fail)
echo "$out" | grep -q "PROBE_FAIL_OK d3d11.dll" && [ ! -e "$P/drive_c/windows/$SYS/d3d11.dll" ] || { echo "FAIL PROTON_NO_D3D11: $out"; exit 1; }
# 5. Re-stage, then TITANIA_BUNDLED=0 + TITANIA_PROTON=0 removes staged d3d11.dll and fails load
env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_BUNDLED=0 TITANIA_PREFIX="$P" TITANIA_PROTON="$PR" ../titania wave_912.exe --probe-dll d3d11.dll >/dev/null
[ -f "$P/drive_c/windows/$SYS/d3d11.dll" ] || { echo "FAIL restage"; exit 1; }
out=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_BUNDLED=0 TITANIA_PREFIX="$P" TITANIA_PROTON=0 ../titania wave_912.exe --probe-dll d3d11.dll --expect-fail)
echo "$out" | grep -q "PROBE_FAIL_OK d3d11.dll" && [ ! -e "$P/drive_c/windows/$SYS/d3d11.dll" ] || { echo "FAIL TITANIA_BUNDLED=0 isolation: $out"; exit 1; }
echo "WAVE_912_STAGING OK"
'
run "wave_912_restage (a staged DLL whose source changed with the same size and date is staged again, a record without the source's inode and change time too; one the disk refuses is not staged)" "WAVE_912_RESTAGE OK" sh -c '
set -e
T=$(mktemp -d)
trap "../titania --kill-prefix \"\$T/pfx\" >/dev/null 2>&1 || :; ../titania --kill-prefix \"\$T/pfx2\" >/dev/null 2>&1 || :; rm -rf \"\$T\" || :" EXIT
if [ -d i386-unix ]; then ARCH=i386-windows; SYS=SysWOW64; M=.titania-proton-dlls-32; else ARCH=x86_64-windows; SYS=system32; M=.titania-proton-dlls-64; fi
P=$T/pfx; PR=$T/proton; DX=$PR/files/lib/wine/dxvk/$ARCH; W=drive_c/windows
mkdir -p "$P/$W/$SYS" "$DX" "$T/pfx2/$W/tt_syncfail_full"
probe() { env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_BUNDLED=0 TITANIA_PROTON="$PR" TITANIA_PREFIX="$@"; }
cp fakedll.dll "$DX/d3d11.dll"; printf "W912_SRC_V1_0001" >>"$DX/d3d11.dll"; touch -d @1000000000 "$DX/d3d11.dll"
probe "$P" ../titania wave_912.exe --probe-dll d3d11.dll | grep "PROBE_OK .* W912_SRC_V1_0001"
# an update that keeps size and date, as packages do whose files all have one date
cp fakedll.dll "$DX/next"; printf "W912_SRC_V2_0002" >>"$DX/next"; touch -d @1000000000 "$DX/next"; mv -f "$DX/next" "$DX/d3d11.dll"
probe "$P" ../titania wave_912.exe --probe-dll d3d11.dll | grep "PROBE_OK .* W912_SRC_V2_0002"
# nothing changed: the same staged file stays; a record of an older Titania (without inode and change time): staged once more
I=$(stat -c %i "$P/$W/$SYS/d3d11.dll")
probe "$P" ../titania wave_912.exe --probe-dll d3d11.dll | grep "PROBE_OK .* W912_SRC_V2_0002"
[ "$(stat -c %i "$P/$W/$SYS/d3d11.dll")" = "$I" ] || { echo "FAIL staged again without a change"; exit 1; }
grep -q "	1000000000	0:" "$P/$M" || { echo "FAIL no inode and change time in the record"; exit 1; }
sed -i "s/	1000000000	0:[0-9:]*	/	1000000000	0	/" "$P/$M"
probe "$P" ../titania wave_912.exe --probe-dll d3d11.dll | grep "PROBE_OK .* W912_SRC_V2_0002"
[ "$(stat -c %i "$P/$W/$SYS/d3d11.dll")" != "$I" ] && grep -q "	1000000000	0:" "$P/$M" || { echo "FAIL an old record counts as current"; exit 1; }
# the disk refuses the copy when it is flushed
ln -s tt_syncfail_full "$T/pfx2/$W/$SYS"
probe "$T/pfx2" env LD_PRELOAD="$0" ../titania wave_912.exe --probe-dll d3d11.dll | grep "PROBE_OK .* W912_SRC_V2_0002"
[ ! -e "$T/pfx2/$W/tt_syncfail_full/d3d11.dll" ] || { echo "FAIL staged although the disk does not have it"; exit 1; }
echo "WAVE_912_RESTAGE OK"
' "$PWD/$T/syncfail.so"
run "wave_911 (Wave 911: THE FINALS start==NULL threads, NamedPipe dir enum & PoE2 cursor GetDIBits fix)" "WAVE_911 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_911.exe
run "wave_914 (Wave 914: ws2_32+iphlpapi+dnsapi+mswsock Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_914 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_914.exe
run "wave_921 (Wave 921: d3dcompiler+webservices Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_921 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_921.exe
run "wave_902 (Wave 902: winmm Win11 26100 Wine conformance — MCI video window/frames/step, PlaySound GSM610/MP2/MP3)" "WAVE_902 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_902.exe
run "wave_916 (Wave 916: Win11 10.0.26100 Oracle Pass 29 parity & GetDesktopWindow HWND parity)" "WAVE_916 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_916.exe
run "wave_915 (Wave 915: Win11 26100 rpcrt4 + secur32 + schannel conformance + Matrix OK->EXC zero-kill)" "WAVE_915 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_BUNDLED=0 TITANIA_STRICT=1 ../titania wave_915.exe
run "wave_919 (Wave 919: comdlg32 + msi Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_919 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_919.exe
run "wave_917 (Wave 917: msxml3+msxml6+xmllite Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_917 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_917.exe
run "wave_918 (Wave 918: dwrite/usp10/riched20 Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_918 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_918.exe
run "wave_920 (Wave 920: mf+mfplat+mfreadwrite+evr Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_920 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_920.exe
run "wave_925 (Wave 925: THE FINALS NtSystemDebugControl + anti-debug/remote-QIP siblings + BO4 diagnostics)" "WAVE_925 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_925.exe
run "wave_925_diag (Wave 925 BO4 VirtualProtect RW->RWX caller-RVA, off-TEB tt_trace_exit real TEB stack scan, VirtualQuery(Ex) results and #UD code bytes)" "WAVE_925_DIAG OK" sh -c '
out1=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DEBUG=2 ../titania wave_925.exe --diag-vp 2>&1)
echo "$out1" | grep -q "DIAG_VP OK" || { echo "FAIL diag-vp run: $out1"; exit 1; }
echo "$out1" | grep -q "exec granted.*wave_925.exe+" || { echo "FAIL diag-vp trace: $out1"; exit 1; }
out2=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DEBUG=1 ../titania wave_925.exe --diag-offteb 2>&1)
echo "$out2" | grep -q "real TEB stack .*wave_925.exe+" || { echo "FAIL diag-offteb trace: $out2"; exit 1; }
out3=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DEBUG=2 ../titania wave_925.exe --diag-vq 2>&1)
echo "$out3" | grep -q "DIAG_VQ OK" || { echo "FAIL diag-vq run: $out3"; exit 1; }
echo "$out3" | grep -q "VirtualQuery(p=.*cls=0) -> 0 region=.* type=0x1000000 from wave_925.exe+" || { echo "FAIL diag-vq VirtualQuery trace: $out3"; exit 1; }
echo "$out3" | grep -q "VirtualQueryEx(p=.*cls=0) -> 0 region=.* type=0x1000000 from wave_925.exe+" || { echo "FAIL diag-vq VirtualQueryEx trace: $out3"; exit 1; }
echo "$out3" | grep -q "  code: 0f 0b" || { echo "FAIL diag-vq #UD code bytes: $out3"; exit 1; }
echo "WAVE_925_DIAG OK"
'
run "wave_924 (Wave 924: wldap32 + wmvcore + credui + explorerframe + oledb32 Win11 26100 conformance)" "WAVE_924 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_924.exe
run "wave_926 (Wave 926: Software\\Wine registry + session-0 svchost CreateTime consistency across NtQSI/GetProcessTimes/WMI)" "WAVE_926 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_926.exe
run "wave_922 (Wave 922: setupapi+cfgmgr32+dbghelp+version+cabinet Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_922 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_922.exe
run "wave_923 (Wave 923: propsys/d2d1/mmdevapi/dsound/netapi32/mstask Win11 26100 conformance & Matrix OK->EXC zero-kill)" "WAVE_923 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_923.exe
run "wave_927 (Wave 927: carryover sweep qedit/rpcrt4/usp10/file/dbghelp/msxml3/msi)" "WAVE_927 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_927.exe
run "wave_928 (Wave 928: Final 17-DLL Matrix OK->EXC zero-kill)" "WAVE_928 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_928.exe
run "wave_932 (Wave 932: NtQueryInformationToken Win11 26100 parity + rtworkq periodic release race)" "WAVE_932 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_932.exe
run "wave_931 (Wave 931: Anti-cheat syscall sweep Win11 26100 parity: NtSystemDebugControl, NtSetSystemInformation, UEFI/SystemEnv)" "WAVE_931 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_931.exe
run "wave_929 (Wave 929: Absolute 0/0 Global Matrix OK->EXC + Pass 30 Non-NT Parity)" "WAVE_929 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_929.exe
run "wave_930 (Wave 930: Exhaustive Win11 26100 anti-cheat syscall sweep parity in ntdll)" "WAVE_930 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_930.exe
run "wave_933 (Wave 933: ws2_32 getsockopt/setsockopt/WSAIoctl/ioctlsocket Win11 26100 parity)" "WAVE_933 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_933.exe
run "wave_934 (Wave 934: WinHTTP & WinINet option validation/precedence Win11 26100 parity)" "WAVE_934 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_934.exe
run "wave_937 (Wave 937: Win11 26100 parity for ETW, GetTokenInformation, RegGetValueW, SCM)" "WAVE_937 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_937.exe
run "wave_935 (Wave 935: Win11 26100 NT kernel part 2 + NtQuerySystemInformationEx + Sweep 1-3 parity)" "WAVE_935 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_935.exe
run "wave_936 (Wave 936: Crypto BCrypt/Crypt32/WinVerifyTrust + WMI Schema + ACPI firmware table Win11 26100 parity)" "WAVE_936 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_936.exe
run "wave_939 (Wave 939: Kernel32/Kernelbase File/VM/Handles/Loader/AppModel/NLS/Heap/ThreadContext Win11 26100 parity)" "WAVE_939 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_939.exe
run "wave_938 (Wave 938: Win11 26100 sweep parity for DWM/User32/GDI/SetupAPI/CfgMgr32/Shell/Variant/IOCTL)" "WAVE_938 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_938.exe
run "wave_943 (Wave 943: Win11 26100 sweep 6 parity for LSA/SID/privileges/ACL/NetAPI/NCrypt/CryptoAPI/SSPI/RPC)" "WAVE_943 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_943.exe
run "wave_941 (Wave 941: OBJECT_ATTRIBUTES.RootDirectory DIR_KIND siblings, \\??\\Nsi / \\Device\\Nsi, NtQueryObject dir name)" "WAVE_941 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_941.exe
run "wave_944 (Wave 944: Win11 26100 sweep 7 parity for WinSta/Desktop/Hooks/Clipboard/RawInput/HID/SxS/Paths/Env/FormatMessage/waveOutOpen)" "WAVE_944 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_944.exe
run "wave_945 (Wave 945: Win11 26100 Sweep Pack 8 Core CRT ucrtbase+msvcrt parity)" "WAVE_945 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_945.exe
run "wave_947 (Wave 947: Win11 26100 sweep 10 parity for VarMath/Dates/MemStream/CrackUrl/Shlwapi)" "WAVE_947 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_947.exe
run "wave_942 (Wave 942: Win11 26100 sweep 5 stateful NT parity + RtlLookupFunctionEntry)" "WAVE_942 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_942.exe
run "wave_946 (Wave 946: Win11 26100 sweep 9 parity for User32 Windowing/Menus/Messages and GDI32 Regions/DC/DIBs/GetObjectW)" "WAVE_946 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_946.exe
run "wave_948 (Wave 948: P0/P1 concurrency, deadlock & UAF hardening: threadpool/xaudio2/afd/winmm)" "WAVE_948 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_948.exe
run "wave_950 (Wave 950: Audit #2 P0 unprobed guest pointer & overflow hardening in Winsock/SD/ACL/CryptoAPI)" "WAVE_950 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_950.exe

run "wave_949 (Wave 949: Audit #1/#2 P0/P1 Pipe FD pin, dead-thread APC, IOCP ref leak, NLS cache, VirtualQuery/File probe & overflow, mfreader CLOEXEC)" "WAVE_949 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_949.exe

run "wave_951 (Wave 951: Audit #1/#2 User32/GDI32/Wayland hardening + timer lock-free fast path)" "WAVE_951 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_951.exe

run "wave_952 (Wave 952: Win11 26100 Sweep Pack 14 Codepages/Unicode/Collation/NLS Formatting parity)" "WAVE_952 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_952.exe

run "wave_953 (Wave 953: Win11 26100 sweep 15 parity for CommandLineToArgvW/Shlwapi/SHGetFileInfo/Assoc/OLE/IStream/ImageList/DPA/DSA)" "WAVE_953 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_953.exe

run "wave_955 (Wave 955: Win11 26100 Sweep Pack 12 parity for DirectWrite, WIC, and Media Foundation)" "WAVE_955 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_955.exe

run "wave_954 (Wave 954: Win11 26100 Sweep Pack 13 parity: Base64/Hex/PEM, ASN.1 DER, NT Compression, XML Lite, MSVC Demangler, Version Info ANSI16)" "WAVE_954 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_954.exe

run "wave_957 (Wave 957: Win11 10.0.26100 Oracle NT/SEH/Process/CRT residual parity)" "WAVE_957 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_957.exe

run "wave_958 (Wave 958: Win11 26100 Oracle Pass 1-30 GUI/Win32u/ComCtl32/COM/RPC parity)" "WAVE_958 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_958.exe

run "wave_956 (Wave 956: Win11 26100 Sweep Pack 11 + Oracle overlap Pipe/File/Reg/Proc/Sock parity)" "WAVE_956 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_956.exe

run "wave_959 (Wave 959: Audit #3 Media/COM P0/P1 UAF/OOB/overflow/deadlock hardening)" "WAVE_959 OK" env PIPEWIRE_REMOTE=titania-no-such-server WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_959.exe

run "wave_960 (Wave 960: Audit #4 P0/P1 Crypto/Schannel/ActCtx hardening: BCrypt handles & probes, CCM streaming AAD, CryptMsg/ChainEngine/CertStore UAF, Schannel CBC & probes, ActCtx probes)" "WAVE_960 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_960.exe

run "wave_963 (Wave 963: Audit #5 P0/P1 WMI/Direct2D/MSI/EventLog/ESENT hardening)" "WAVE_963 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_963.exe

run "wave_962 (Wave 962: Deep Audit #5 P0 SEH/C++EH & HTTP/WinHTTP/WinINet hardening)" "WAVE_962 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_962.exe

run "wave_961 (Wave 961: Audit #4 P0/P1 re-entrant unload UAF, over-subscribed barrier, sub-page SectionAlignment, Ldr*/Rtl* pointer & overflow hardening)" "WAVE_961 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_LOADER_POISON=1 ../titania wave_961.exe

run "wave_965 (Wave 965: Deep Audit #6 Heap/Sync/Handle/FLS/IOCP 0-XMM-spill & O(1) FIFO hot paths)" "WAVE_965 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TT_TEST_HANDLE_BLOCKS=1 TITANIA_STRICT=1 ../titania wave_965.exe

run "wave_966 (Wave 966: Path / UI Message-Loop / DirectInput / VirtualQuery / Winsock-Reactor hot-path optimizations)" "WAVE_966 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_966.exe

run "wave_967 (Wave 967: Sweep Pack 18 Win11 parity across DNS/IPHlpApi/WinHTTP/WinINet/SSPI/Services/WTS/Power/Volume)" "WAVE_967 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_967.exe
run "wave_968 (Wave 968: Sweep Pack 16 Win11 sync/timer/job/threadpool/keyed-event parity)" "WAVE_968 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_968.exe
run "wave_969 (Wave 969: Audit #7 P0/P1 Console / DirWatch / Handle Broker / IMM32 hardening)" "WAVE_969 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_969.exe
if command -v script >/dev/null 2>&1; then
    run "wave_969 tty (Wave 969: concurrent ReadConsoleInput woken by WriteConsoleInput)" "WAVE_969 TTY OK" \
        sh -c 'script -qefc "env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_969.exe tty" /dev/null </dev/null'
    run "wave_969 ttynull (Wave 969: /dev/null fd 0 ReadConsoleInput wake without spinning)" "WAVE_969 TTYNULL OK" \
        sh -c 'script -qefc "env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_969.exe ttynull </dev/null" /dev/null </dev/null'
else skip "wave_969 tty" "script(1) not installed"; fi
run "wave_970 (Wave 970: Deep Audit #7 P1 Wayland/Vulkan WSI concurrency, popup owner & cb_queue)" "WAVE_970 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_970.exe

run "wave_971 (Wave 971: Sweep Pack 17 Win11 parity across EncodePointer/Global-Local/Loader/Resources/ActCtx/WoW64 VM)" "WAVE_971 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_971.exe
run "wave_975 (Wave 975: Deep Audit #8 C quartz PullSplitter Stop/seek race + seeking pointer probes, D2D1 1-stop NaN gradient, WinHTTP started-state locking)" "WAVE_975 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_975.exe
run "wave_974 (Wave 974: RichEdit/ListView/ListBox re-entrant destroy UAF, FINDITEM start bounds, guest-pointer probes)" "WAVE_974 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_974.exe
run "wave_973 (Wave 973: Deep Audit #8 A GDI+ INT stride / re-entrant dispose / generic string formats / guest array probes)" "WAVE_973 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_973.exe
run "wave_973: an MZ whose e_lfanew wraps the startup bitness probe's bounds check is refused, not a host fault (process.cpp run_in_other_runtime)" "WAVE_973 WRAP OK" sh -c "{ printf MZ; head -c 58 /dev/zero; printf '\\360\\377\\377\\377'; head -c 448 /dev/zero; } > wave973_wrap.exe; ../titania wave973_wrap.exe >/dev/null 2>&1; rc=\$?; rm -f wave973_wrap.exe; [ \$rc -lt 128 ] && echo 'WAVE_973 WRAP OK'"
run "wave_972 (Wave 972: CloseHandle frees FindFirstChangeNotification inotify watch, FilterGraph IMediaSeeking pointer probes)" "WAVE_972 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_972.exe
run "wave_977 (Wave 977: Deep Audit #9 B+C SHFileOperation/StrRet probes, printf bounds, freopen lock, SetProp/SetTimer destroy race)" "WAVE_977 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_977.exe
run "wave_976 (Wave 976: Deep Audit #9 A RPC binding/cctx refcounting, pipe buffer tracking, COM FTM secret+entries & apt revoke weak-pinner wait, IsAccelerator clamp, InternalIrot probes)" "WAVE_976 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_976.exe
run "wave_978 (Wave 978: Sweep Pack 19 Win11 parity across D2D1, GDI+, USP10, ComCtl32/Edit/ComboBox/ListView/RichEdit)" "WAVE_978 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_978.exe
run "wave_979 (Wave 979: Sweep Pack 20 Win11 10.0.26100 parity across PropSys, DPAPI, Cert/OID, WinTrust, CredMan, LZ32, ImageHlp, PSAPI, MSI)" "WAVE_979 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_979.exe
run "wave_980 (Wave 980: Deep Audit #10 GDI32, User32 window tree cycle & UxTheme BufferedPaint hardening)" "WAVE_980 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_980.exe
run "wave_982 (Wave 982: Sweep Pack 21 Win11 10.0.26100 parity across WinMM/MMIO, MSACM32, MSDMO, Quartz/DirectShow, DevEnum, DirectInput8, XInput)" "WAVE_982 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_982.exe
run "wave_983 (Wave 983: Sweep Pack 23 Win11 10.0.26100 parity across Shell32/PIDL, MSImg32, OleAcc, ComDlg32, WinSpool, ComCtl32 ImageList, OleAut32)" "WAVE_983 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_983.exe
run "wave_984 (Wave 984: Sweep Pack 24 Win11 10.0.26100 parity across PDH, WevtApi, Rm, WER, UserEnv, SLC, SetupAPI, MSCMS, RPC, MPR, IDN, BT, D3DCompiler)" "WAVE_984 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_984.exe
run "wave_987 (Wave 987: Deep Audit #11 Part 1: Winsock / Reactor / Async DNS / Overlapped Socket FileEx)" "WAVE_987 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_987.exe
run "wave_988 (Wave 988: Deep Audit #11 Part 2 Pipe/FileLock/OpenGL/D3DKMT P0/P1 Hardening)" "WAVE_988 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_988.exe
run "wave_989 (Wave 989: Deep Audit #12 Part 1 Loader/PE + Audio/WASAPI + XAudio2 + MF P0/P1 Hardening)" "WAVE_989 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO_NULL=1 TITANIA_STRICT=1 ../titania wave_989.exe
run "wave_990 (Wave 990: Deep Audit #12 Part 2 Security/ACL/Token/SD P0/P1 Hardening)" "WAVE_990 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_990.exe
run "wave_992 (Wave 992: Deep Audit #13 Part 2 WIC TIFF/Palette + DirectSound Primary UAF + DirectWrite OOB/Lock Hardening)" "WAVE_992 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania wave_992.exe
run "wave_991 (Wave 991: Deep Audit #13 Part 1 Heap/Suspend/Spawn/AWE VM/SEH P0/P1 Hardening)" "WAVE_991 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_991.exe
run "wave_993 (Wave 993: Deep Audit #14 Part 1 CpuSets/Threadpool/WaitOnAddress/Services/Registry P0/P1 Hardening)" "WAVE_993 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_ACP=utf8 TITANIA_STRICT=1 ../titania wave_993.exe
run "wave_994 (Wave 994: Deep Audit #14 Part 2 DirectSound FX DMO & Capture P0/P1 Hardening)" "WAVE_994 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_994.exe
run "wave_995 (Wave 995: Deep Audit #15 Part 1 MediaFoundation Pipeline P0/P1 Hardening)" "WAVE_995 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_995.exe
run "wave_995 wav (Wave 995: WavSourceReader lying got > 8192 with TITANIA_FFMPEG=0)" "WAVE_995_WAV OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_FFMPEG=0 TITANIA_STRICT=1 ../titania wave_995.exe --wav-lying
run "wave_996 (Wave 996: Deep Audit #15 Part 2 DirectDraw/Direct2D/OLE32 Storage/TypeLib P0/P1 Hardening)" "WAVE_996 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_996.exe
run "wave_998 (Wave 998: Deep Audit #16 Part 2 WinHTTP WebSocket/WinINet Cache/WinTrust Catalog P0 Hardening)" "WAVE_998 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_998.exe
run "wave_997 (Wave 997: Deep Audit #16 Part 1 HID/DInput/XInput/MF-DXGI/Vulkan P0/P1 Hardening)" "WAVE_997 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_997.exe
run "wave_1000 (Wave 1000: Deep Audit #17 Part 2 TaskSched/WMI/MSI/EventLog/Cabinet P0/P1 Hardening)" "WAVE_1000 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1000.exe
run "wave_999 (Wave 999: Deep Audit #17 Part 1 Clipboard/OleClip/OleDrag/Menu/DComp P0/P1 Hardening)" "WAVE_999 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_999.exe
run "wave_1001_sweep53_54 (Wave 1001: Win11 26100 Sweep 53/54 parity for WinHTTP/pipe APC+IOCP/RaiseException/DuplicateHandle/jobs/file sections/delete-pending)" "WAVE_1001 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1001_sweep53_54.exe
run "wave_1002_ntlm_cab (Wave 1002: NTLM fails honestly against non-loopback servers; cabinet names read in blocks)" "WAVE_1002 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1002_ntlm_cab.exe
run "wave_1002_sweep57_58 (Wave 1002: Win11 26100 parity, Sweep Packs 57/58)" "WAVE_1002 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1002_sweep57_58.exe
run "wave_1003_sweep55_56 (Wave 1003: Win11 26100 Sweep 55/56 parity: DDE, clipboard, printing, GDI paths, d3dcompiler, RPC, IDN, console, psapi/toolhelp)" "WAVE_1003 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1003_sweep55_56.exe
run "wave_1005_state_oracle (Wave 1005: Win11 26100 system-state parity: registry defaults, object namespace, KUSER PF, TEB, info-class sizes, WMI datetimes)" "WAVE_1005 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1005_state_oracle.exe
run "wave_1004_proc_oracle (Wave 1004: Win11 26100 parity, Blueprint #5 processes: HANDLE_LIST, PARENT_PROCESS, detached console, early-bird APC, DebugActiveProcessStop, job members' children, pipe impersonation level)" "WAVE_1004 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1004_proc_oracle.exe
run "wave_1009_sweep59_60 (Wave 1009: Win11 26100 Sweep 59/60 parity: WSAPoll, SafeArray BSTR, WMI class schema, DWrite hit tests, WIC scaler/gray/BMP, MF IsEqual)" "WAVE_1009 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1009_sweep59_60.exe
run "wave_1010_sweep61_63 (Wave 1010: Win11 26100 Sweep 61/63 parity: quartz faults, mmio, crypt32, storage, MSI, LZ, cabinet, setupapi, imagehlp, PDH)" "WAVE_1010 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1010_sweep61_63.exe
run "wave_1008_sweep65_66 (Wave 1008: Win11 26100 Sweep 65/66 parity: VerSetConditionMask, ReplaceFile, thread pool, CAPI, GIT/FTM, NTLM, WinINet/WinHTTP URLs, xmllite/MSXML, DWM/uxtheme, system colours)" "WAVE_1008 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1008_sweep65_66.exe
run "wave_1013_sweep67_68 (Wave 1013: Win11 26100 Sweep 67/68 parity: usp10, cert stores, ShellLink, propsys, WIC, D2D area, RichEdit, httpapi, LUID names, bcrypt ECC/AES, userenv, powrprof)" "WAVE_1013 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1013_sweep67_68.exe
run "wave_1012_audit15_18 (Wave 1012: Deep Audits #15-#18: cross-process KMT fences, D3D10 effect cbuffer upload + SO GS, WWSAPI char-ref/dup attrs, dmusic SMF, WinRT out zeroing, setupapi dynamic strings, ReleaseStgMedium)" "WAVE_1012 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1012_audit15_18.exe
run "wave_1006_trap_seh (Wave 1006: Win11 26100 trap parity: far unwind saves, raise XSTATE contexts, noncontinuable, RtlCaptureContext, exceptions through qsort, VEH stack depth)" "WAVE_1006 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1006_trap_seh.exe
run "wave_1011_go_upstream (Wave 1011: Go 1.27.5 stdlib parity: CancelIoEx on synchronous pipe I/O, WSASend with 1025 buffers, FileLinkInformation(Ex), FileReplaceCompletionInformation, OBJ_DONT_REPARSE, rooted links, C:name, mklink)" "WAVE_1011 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1011_go_upstream.exe
run "wave_1007_sweep62_64 (Wave 1007: Win11 26100 Sweep 62/64 parity: MEM_RESET/write watch, SDDL length, SetEntriesInAcl, well-known SIDs, IP helpers, GWLP_ID, NLS, date/time flags, zone rules, temp names, env, profile, full path, atoms)" "WAVE_1007 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1007_sweep62_64.exe
run "wave_1014_abi_loader (Wave 1014: Win11 26100 parity, Blueprints #2/#3: Rtl CS status, x86 sqrt EDOM, UTF-8 EILSEQ, C-locale %ls, UCRT fopen mode, abort fast-fail, exit via ExitProcess, forwarder/failed-init unload order, SxS name lookup, exe TLS detach last)" "WAVE_1014 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1014_abi_loader.exe
run "wave_1017_audit21_22 (Wave 1017: Deep Audits #21/#22: cross-thread SendMessageTimeout pointer messages, accelerator races, LoadStringW/LoadMenuIndirectW bounds, LPC/ALPC disconnect + late replies, RPC at-most-once, oleaut32 OOM paths)" "WAVE_1017 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1017_audit21_22.exe
run "wave_1015_sweep69_70 (Wave 1015: Win11 26100 Sweep 69/70 parity: dwrite analysis, DECIMAL signed zeros, CryptMsg decode/stream, menus, accelerators, poly fill mode, PathCch, Winsock options, mailslot client, NT file info, UCRT mktime errno)" "WAVE_1015 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1015_sweep69_70.exe
run "wave_1016_sweep71_72 (Wave 1016: Win11 26100 Sweep 71/72 parity: heap info, TreeView/ListView, CredRead, DPAPI, ASN.1, CryptStringToBinary, file monikers, HGLOBAL streams, EMF, registry, NtQuerySection)" "WAVE_1016 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1016_sweep71_72.exe
run "wave_1027_sweep77_78 (Wave 1027: Win11 26100 Sweep 77/78 parity: PathCch buffers, ILCreateFromPath \"..\", NCrypt error order, D3DGetBlobPart, oleacc frame, IDN names, ParseNetworkString, LZNT1 stored chunks, workspace sizes, WS_EX_TOPMOST, critical section spin, msacm PCM, serialized property order)" "WAVE_1027 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1027_sweep77_78.exe
run "wave_1018_audit23_24 (Wave 1018: Deep Audits #23-#24: metafile DC DeleteObject, per-HDC state on reuse, read-once poly counts and gradient meshes, GetFontData at an offset, SetDIBitsToDevice fault keeps the mapping, WinHTTP/WinINet auth retry, credential target and scheme, cert-ignore cookies, long cookies)" "WAVE_1018 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1018_audit23_24.exe
run "wave_1018_audit23_24 http (only its WinHTTP and WinINet half, whatever the GDI half does)" "WAVE_1018 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1018_audit23_24.exe http
run "wave_1021_audit25_loader (Wave 1021: Deep Audit #25: activation context stack past 64 frames, failed ActivateActCtx zeroes the cookie, manual-image GetProcAddress forwarder runs DllMain without leaking references, static TLS slot exhaustion fails the load, NtQuerySection invalid-handle ReturnLength, i386 delay-load failure stub pops its arguments, UnsafeFast frame rebased on actctx stack growth)" "WAVE_1021 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1021_audit25_loader.exe
run "wave_1020_sweep73_74 (Wave 1020: Win11 26100 Sweep 73/74 parity: RPC string bindings, SHReg defaults, atom pin, IMM, caret, classes, CATAdmin, controls, SD sizes, property sets, GDI transforms/clip, FormatMessage)" "WAVE_1020 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1020_sweep73_74.exe
run "wave_1023_go_upstream_v2 (Wave 1023: Go 1.27.5 stdlib parity 2: i386 thread/fiber start routines returning with clobbered registers, //./nul, C: and C:name and \\name, child closing its inherited stdout pipe, cmd quoted switch and quoted PATH entries)" "WAVE_1023 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1023_go_upstream_v2.exe
run "wave_1025_audit27_28 (Wave 1025: Deep Audits #27/#28: CryptGet/EnumKeyIdentifierProperty KEY_PROV_INFO, RtlEncryptMemory block mode + DPAPI keys, chain candidates cap, streamed indefinite CryptMsgUpdate, concurrent CryptMsgGetParam, ASN.1 year 0000, SID/TokenOwner, CredWrite PRESERVE, OLE clipboard CF_METAFILEPICT ownership, DragQueryFile)" "WAVE_1025 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1025_audit27_28.exe
run "wave_1026_stub_burn_p1p2 (Wave 1026: P1/P2 stub burn: user32 #2561/#2705/#2546, comctl32 SendNotify(Ex), SetPathWordBreakProc + edit EM_SET/GETWORDBREAKPROC, Wrap text helpers, shlwapi GetStringType3ExW/CompareStringAltW/UrlCrackW, wininet IsDomainLegalCookieDomain, i386 msvcrt __libm_sse2_*)" "WAVE_1026 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1026_stub_burn_p1p2.exe
run "wave_1028_audit29_31 (Wave 1028: Deep Audits #29-#31: unaligned VirtualAlloc reserve covers the requested pages, no allocation in the first 64 KiB, glibc-shaped bad HeapFree refused, cache-line-straddling i386 barrier, GL context released at thread exit and on a failed wglMakeCurrent, synchronous ReadDirectoryChangesW cancellable, WSARecvMsg/WSASendMsg count read once, SIO_ADDRESS_LIST_CHANGE freed on close, RegLoadKey hive keeps another process's write)" "WAVE_1028 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1028_audit29_31.exe
run "wave_1037_p1_media_install (Wave 1037: P1 media / P2 install exports made real: MsiGetProductCodeFromPackageCode, MsiSourceListForceResolutionEx, MsiSourceListClearMediaDisk, MsiInstallMissingFile, MsiNotifySidChange, MsiVerifyDiskSpace, MFCreateStreamOnMFByteStream(Ex), MFHasLocallyRegistered*/MFIsLocallyRegistered*, MFClearLocalMFTs, SfcIsFileProtected/SfcGetNextProtectedFile, i386 stack balance)" "WAVE_1037 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1037_p1_media_install.exe
run "wave_1028_audit29_31 ads (DeleteFile on Z: removes the stream it made, never a host file named x:keep)" "ADS HOST OK" sh -c 'D=/tmp/tt1028-ads-$$; rm -rf "$D"; mkdir -p "$D" && : >"$D/x" && echo keep >"$D/x:keep" || exit 1; env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1028_audit29_31.exe ads "$D"; R=$?; [ -f "$D/x:keep" ] && [ ! -e "$D/x:s" ] && [ ! -e "$D/x" ] || R=1; rm -rf "$D"; [ $R = 0 ] && echo ADS HOST OK'
run "wave_1024_sweep75_76 (Wave 1024: Win11 26100 Sweep 75/76 parity: trackbar/updown/tab, monikers and ProgIDs, bcrypt HKDF/IV/hash handles, MEM_RESET, section size, GetPixel clip, ColorAdjustLuma, KB sizes, transient locales, CNG-only OIDs, X.500 errors, base64/hex dumps, WinHTTP URLs and times, GDI+ matrix/LockBits)" "WAVE_1024 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1024_sweep75_76.exe
run "wave_1029_audit32_33 (Wave 1029: Deep Audits #32/#33: _mbspbrk stops at a trailing lone lead byte, i386 AbnormalTermination in __finally from an unwind, _fstat/_futime, HID bad buffers ERROR_NOACCESS on fake devices, WIC BMP width beyond LONG)" "WAVE_1029 OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; : >\"\$D/log\"; python3 -I ../../tests/fake_hid.py \"\$D\" 30 >\"\$D/log\" 2>&1 & P=\$!; i=0; until grep -q 'FAKE HID READY' \"\$D/log\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; WAYLAND_DISPLAY=titania-none-\$\$ TITANIA_STRICT=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT=\"\$D\" ../titania wave_1029_audit32_33.exe; R=\$?; kill \$P 2>/dev/null; wait; exit \$R"
run "wave_1031_stub_burn_w2 (Wave 1031: shell32 Win11 ordinal-only APIs: SHRegister/RevokeDragDrop, SHFlushClipboard, SHFreeUnusedLibraries, SHLoadOLE, NTSHChangeNotifyRegister/Deregister new delivery, FileIconInit, SHCreatePropSheetExtArrayEx, SHIsBadInterfacePtr, SHLocalAlloc/Free/ReAlloc, AddCommasW, ShortSizeFormatW; failing ordinals return 0; i386 stdcall argument pops)" "WAVE_1031 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1031_stub_burn_w2.exe
run "wave_1030_sweep80_msxml (Wave 1030: Win11 26100 Sweep 80 parity: key identifier store, X500 name truncation/errors, shlwapi path/assoc, winmm/MCI texts, marshal size/stale release, file moniker folding, composite MK_E_SYNTAX, LCMapStringEx kana with unknown locale; MSXML detached children survive put_text/put_value/setAttribute/removeAttribute)" "WAVE_1030 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1030_sweep80_msxml.exe
run "wave_1033_dwrite_textlayout123 (Wave 1033: IDWriteTextLayout1/2/3 + IDWriteTextFormat2: pair kerning and character spacing ranges in shaping and metrics, DWRITE_TEXT_METRICS1, DWRITE_LINE_SPACING leading/gap usage, DWRITE_LINE_METRICS1, InvalidateLayout)" "WAVE_1033 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1033_dwrite_textlayout123.exe
run "wave_1032_reparse_symlink_junction (Wave 1032: Windows-made file/directory symlinks and junctions keep their reparse tag and kind: FILE_ATTRIBUTE_REPARSE_POINT, FindFirstFileW dwReserved0, FILE_FLAG_OPEN_REPARSE_POINT + FSCTL_GET/SET/DELETE_REPARSE_POINT, GetFinalPathNameByHandleW, DeleteFileW/RemoveDirectoryW keep targets, MoveFileW, mklink /J)" "WAVE_1032 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1032_reparse_symlink_junction.exe
run "wave_1036_stub_burn_w4 (Wave 1036: P1/P2 stub burn 4: shlwapi SHSimulateDrop/IUnknown_HandleIRestrict/SHIsExpandableFolder/SHInvoke(Default)Command/SHMessageBoxCheckExA/W and the #258-#265 wait/timer-queue wrappers, comctl32 SmoothScrollWindow/MirrorIcon, oleaut32 SysAddRefString/SysReleaseString, shell32 She* helpers/SHInitRestricted/PathIsTemporaryW/LinkWindow_(Un)RegisterClass, uxtheme QueryThemeServices/CheckThemeSignature/RefreshImmersiveColorPolicyState, i386 stdcall arity)" "WAVE_1036 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1036_stub_burn_w4.exe
run "wave_1038_crt_winrt_diag (Wave 1038: WerStore* report store over Report.wer folders, IAudioStateMonitor creators, i386 msvcrt/legacy CRT _inp/_outp raise STATUS_PRIVILEGED_INSTRUCTION, __get_app_type, TdhEnumerateProvidersForDecodingSource, Tdh(Un)LoadManifestFromMemory, SymSrvStoreFile(W) and image index by TimeDateStamp+SizeOfImage)" "WAVE_1038 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1038_crt_winrt_diag.exe
run "wave_1035_stub_burn_w3 (Wave 1035: P1/P2 stub burn 3: wininet cookie files/connectoids/DAV ordinals and cache eviction, urlmon ESC/protected-mode ordinals, thread UI language snapshots, DnsValidateServerStatus, BaseIsDosApplication, RtlGetFileMUIPath, userenv group policy forwarding, i386 stack balance)" "WAVE_1035 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1035_stub_burn_w3.exe
run "wave_1039_libuv_v1 (Wave 1039: libuv v1.51.0 upstream suite: connect to the unspecified address WSAEADDRNOTAVAIL, an overlapped oversize datagram completes WSAEMSGSIZE, ReadFile on a directory, symlink loop 1921, GetDiskFreeSpaceW 2/3, CreateDirectory bad names, SetNamedPipeHandleState on a file, empty TMP, a removed watched directory, CONIN\$/CONOUT\$ without a terminal)" "WAVE_1039 OK" sh -c "WAYLAND_DISPLAY=titania-none-\$\$ TITANIA_STRICT=1 ../titania wave_1039_libuv_v1.exe </dev/null"
run "wave_1041_sweep75_80_tail (Wave 1041: Win11 26100 Sweep 75/76/79 tails: Rectangle brush inside the pen, Polygon lattice fill, SetPixel ROP2, file moniker + empty path, WinHttpCreateUrl REJECT_USERPWD/port 0, partial HTTP dates, DWrite BOTTOM_TO_TOP bidi)" "WAVE_1041 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1041_sweep75_80_tail.exe
run "wave_1043_wine_conf_k32 (Wave 1043: Wine kernel32 thread/process/pipe Win11 fixes: thread/process info rights, i386 selector entries, stack limits, ideal processor, in-wait-thread callbacks, startup info, RealClientId, cpu sets, job signal and ports, std handle close, pipe pid and FIFO instances)" "WAVE_1043 OK" env TITANIA_STRICT=1 ../titania wave_1043_wine_conf_k32.exe
run "wave_1046_exit_small_stack (Wave 1046: NtTerminateProcess on a 16 KiB program-made stack: the teardown runs on its own stack, nothing below the program's stack is written, exit code 42 and the registry write kept; a thread faulting all through the exit does not change the code)" "WAVE_1046 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1046_exit_small_stack.exe
run "wave_1047_aoe3de_bcast_seh (Wave 1047: AoE3 DE BattleServer: a UDP socket without SO_BROADCAST connects and sends to 255.255.255.255, SO_BROADCAST still reads 0 and explicit sendto/WSASendTo a broadcast address still fail WSAEACCES, GetBestInterface(255.255.255.255); a 9-site #UD VEH ring)" "WAVE_1047 OK" sh ../../tests/with_net.sh env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1047_aoe3de_bcast_seh.exe
# AoE3DE_s.exe: a 9-site #UD anti-tamper ring logged 273,475 full exceptions in 16 s (the repeat filter knew one site): each site a few times, then counted
run "wave_1047_aoe3de_bcast_seh: TITANIA_DEBUG #UD ring log throttle (9 sites x 200 hits: at most 8 dispatch lines per site, then counts)" "WAVE_1047 UD LOG OK" sh -c "env WAYLAND_DISPLAY=titania-none-$$ TITANIA_DEBUG=1 ../titania wave_1047_aoe3de_bcast_seh.exe ud 2>&1 | tr -d '\r' > wave1047ud.out; ok=1
  grep -q 'WAVE_1047 UD OK' wave1047ud.out || ok=0
  n=\$(grep -c 'dispatching exception 0xc000001d' wave1047ud.out); [ \$n -ge 9 ] && [ \$n -le 72 ] || ok=0
  grep -q 'exception 0xc000001d at .* repeated 128 times (identical lines suppressed)' wave1047ud.out || ok=0
  [ \$ok = 1 ] && echo 'WAVE_1047 UD LOG OK' || { echo 'dispatch lines:' \$n; tail -40 wave1047ud.out; }; rm -f wave1047ud.out"
run "wave_1042_wine_conf_core (Wave 1042: Wine ntdll:wow64 and user32:cursoricon conformance: NtMapViewOfSectionEx ImageMachine, a child thread's Win32StartAddress, RtlWow64GetProcessMachines(NULL), shared CreateIconFromResource icons, GetIconInfoEx system module, CreateIconIndirect without a mask, .ico as a cursor, LR_LOADFROMFILE via SearchPath, .bmp bfOffBits/core/header sizes, monochrome vs 1 bpp colour icons, DrawIconEx XOR under the mask, DrawState icon size, SetCursor/DestroyCursor of the active cursor, GetCursorFrameInfo one frame)" "WAVE_1042 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1042_wine_conf_core.exe
run "wave_1040_sweep81_82 (Wave 1040: Win11 26100 Sweep 81/82 parity: NtAllocateVirtualMemory statuses, MEM_RESET_UNDO, VirtualProtect on reserved pages, ReadDirectoryChangesW errors, UTC calendar times, hex SID authority, CryptProtectMemory, ordinal-only exports, EDIT, MSI modify/keys/summary, VarMod, DirectShow AddFilter/allocator, MBCS lone leads, font errors, cookie names, CoInternetParseIUri)" "WAVE_1040 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1040_sweep81_82.exe
run "wave_1048_mmdevices_svchost (Wave 1048, a fresh prefix: MMDevices\\Audio\\Render/Capture filled before any IMMDeviceEnumerator (RegOpenKeyEx, NtOpenKey/NtQueryKey); every running svchost.exe service's PID is a process whose CommandLine is its PathName, by SCM and WMI, one host per svchost group; again with one group's host killed: started again, its services no pid 0)" "WAVE_1048 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania wave_1048_mmdevices_svchost.exe; r=$?; h=$(cut -d" " -f1 "$P/services/svchost-1.pid" 2>/dev/null); [ -n "$h" ] && grep -qa svchost "/proc/$h/cmdline" && kill -9 "$h"; WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania wave_1048_mmdevices_svchost.exe || r=1; flock -w 20 "$P/services/svchost.lock" true || echo "the session'"'"'s svchost.exe hosts did not end"; rm -rf "$P"; exit $r'
run "wave_1075_aion2_services_wmi (Wave 1075, a fresh prefix: services.exe in session 0 the parent of every svchost.exe in Toolhelp, NtQuerySystemInformation(5) and Win32_Process, started by a program it just ends; ExecutablePath without doubled separators; Win32_VideoController = SetupDi/EnumDisplayDevices; Win32_PhysicalMemory Manufacturer/PartNumber; again with services.exe killed: started again; services.exe and the hosts end with the session)" "WAVE_1075 OK" sh -c 'P=$(mktemp -d) || exit 1; export WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PREFIX="$P"; o=$(../titania wave_1075_aion2_services_wmi.exe 2>&1); echo "$o"; r=1; case $o in *"WAVE_1075 PASS"*) r=0;; esac; h=$(cut -d" " -f1 "$P/services/services.pid" 2>/dev/null); [ -n "$h" ] && grep -qa services.exe "/proc/$h/cmdline" && kill -9 "$h"; o=$(../titania wave_1075_aion2_services_wmi.exe restart 2>&1); echo "$o"; case $o in *"WAVE_1075 RESTART PASS"*) ;; *) r=1;; esac; flock -w 20 "$P/services/svchost.lock" true || { echo "the session'"'"'s services.exe and svchost.exe hosts did not end"; r=1; }; flock -n "$P/services/services.lock" true || { echo "services.exe still holds services.lock"; r=1; }; rm -rf "$P"; [ "$r" = 0 ] && echo "WAVE_1075 OK"; exit $r'
run "wave_1045_ninja_libarchive (Wave 1045: ninja/libarchive upstream suites: builtin attrib.exe, inheritable top-level std handles (cmd 1>&2), cmd dir listing, FindFirstFile ERROR_INVALID_NAME for cc:\\*, GetFullPathNameA MAX_PATH limit, FILE_SUPPORTS_SPARSE_FILES and sparse FSCTLs, host TMPDIR hidden)" "WAVE_1045 OK" sh -c 'unset TITANIA_TEST_ENV; TMPDIR="${TMPDIR:-/tmp}" TITANIA_STRICT=1 exec ../titania wave_1045_ninja_libarchive.exe'
run "wave_1050_kb_hook_trampoline (Wave 1050: Win32 file APIs call a program's \"90 E9\" hooks on ntdll!NtCreateFile/NtReadFile/NtWriteFile/NtClose/NtQuery+SetInformationFile/NtFlushBuffersFile/NtFsControlFile from kernelbase's MEM_IMAGE .text, also from 4 threads racing into different exports; x64: through an FF 15 import call whose slot in kernelbase holds that export, and its .pdata unwinds straight into the Win32 caller with its rsp, rbx-r15 and xmm6-15, no host frame between, callee-saved registers kept; success, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_HANDLE through the hooks)" "WAVE_1050 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1050_kb_hook_trampoline.exe
run "wave_1052_bdo_focus_input (Wave 1052: keys and buttons across a focus change: focus loss releases GetKeyboardState's keys, the other modifier side does not weld VK_SHIFT/VK_CONTROL down, X buttons and double-clicks in the sync state, keys held at wl_keyboard.enter down without WM_KEYDOWN, DirectInput background release and Acquire of held keys)" "WAVE_1052 OK" env -u XKB_DEFAULT_RULES -u XKB_DEFAULT_MODEL -u XKB_DEFAULT_VARIANT -u XKB_DEFAULT_OPTIONS WAYLAND_DISPLAY=titania-none-$$ XKB_DEFAULT_LAYOUT=us TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_1052_bdo_focus_input.exe
run "wave_1105_bdo_clipboard_input (Wave 1105: DirectInput keyboard: a key held across a focus change is pressed again in the buffer too when the focus comes back (GetDeviceData read it up after the focus-loss release), no second press for a key down already, nothing for an unmapped held key, DIERR_NOTACQUIRED before Acquire)" "WAVE_1105 OK" env -u XKB_DEFAULT_RULES -u XKB_DEFAULT_MODEL -u XKB_DEFAULT_VARIANT -u XKB_DEFAULT_OPTIONS WAYLAND_DISPLAY=titania-none-$$ XKB_DEFAULT_LAYOUT=us TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_1105_bdo_clipboard_input.exe
par_group clipboard
run "wave_1053_clip_shm_bridge (Wave 1053: the clipboard between processes without a Wayland seat (/dev/shm): text both ways with CF_TEXT synthesized, EmptyClipboard across processes, three-process copy/read churn without deadlock, ERROR_CLIPBOARD_NOT_OPEN misuse)" "WAVE_1053 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1053_clip_shm_bridge.exe
run "wave_1116_bdo_clip_kbd (Wave 1116: BDO paste in every text box: CF_UNICODETEXT / CF_TEXT / CF_OEMTEXT / CF_LOCALE synthesis in Windows' order, IsClipboardFormatAvailable, GetPriorityClipboardFormat, GlobalSize/GlobalLock, sequence number, both ways across processes without a seat; GetKeyNameText as Win11 26100: scan 0x7F is F16, scan 0 none, extended, truncated)" "WAVE_1116 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1116_bdo_clip_kbd.exe
run "wave_1064_audit38_audio_media (Wave 1064, audit 38: mixerGetDevCaps/mixerGetID/mixerMessage on mixer handles closed by another thread, concurrent IMFByteStream::Read over an IStream reads every byte exactly once, MFTEnum / XAPO GetRegistrationProperties success and E_POINTER)" "WAVE_1064 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1064_audit38_audio_media.exe
run "wave_1068_audit39_oom_siblings (Wave 1068, Deep Audit #39: the APIs whose allocations are now checked keep their contracts: IMFAttributes GetItem/GetItemByIndex/CopyAllItems/GetAllocatedString/GetAllocatedBlob, SetThreadDescription, Toolhelp thread snapshot, DsRoleGetPrimaryDomainInformation, ProgIDFromCLSID, _wfullpath(NULL), _wstat64, CopyFileW, getaddrinfo/GetAddrInfoW/GetAddrInfoExW, memory stream Stat, WIC PBGRA->BGRA unpremultiply, localeconv)" "WAVE_1068 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1068_audit39_oom_siblings.exe
par_group ""
run "wave_1044_sweep83_84 (Wave 1044: Win11 26100 Sweep 83/84 parity: MapDialogRect/SetDlgItemInt, clipboard synthesized slots, Rtl string edges, LSA/SCM, OLE storage and property sets, trackbar/status bar/toolbar/tooltip/up-down, list view groups, GDI+ paths and regions, DirectWrite wrapping/trimming/hit-testing)" "WAVE_1044 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1044_sweep83_84.exe
run "wave_1051_sweep83_84_job_sd (Wave 1051: Win11 26100 Sweep 83/84: job SchedulingClass default/privilege, PriorityClass and working-set reset, PRESERVE_JOB_TIME, UI restriction mask and nesting, LookupAccountName cbSid on success, BUILTIN domain SID lookup)" "WAVE_1051 OK" env TITANIA_STRICT=1 ../titania wave_1051_sweep83_84_job_sd.exe
run "wave_1049_wine_conf_ui_gdi (Wave 1049: Wine gdi32:bitmap/user32:class/user32:sysparams: DIB header sizes, top-down SetDIBitsToDevice, D3DKMTCreateDCFromMemory, class lookup/styles/small icon, settable SystemParametersInfo)" "WAVE_1049 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1049_wine_conf_ui_gdi.exe
run "wave_1055_stub_burn_w5 (Wave 1055: P1/P2 stub burn 5: shlwapi SHPropertyBag_* #493-#535 typed property-bag helpers (scalars with coercion, ReadType/ReadBOOLOld/Delete, Str/BSTR/GUID/Stream, POINTL/POINTS/RECTL sub-properties with rollback), memory-bag round trip, ordinal-only exports, i386 stdcall arity)" "WAVE_1055 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1055_stub_burn_w5.exe
run "wave_1058_audit35_com_oleaut (Wave 1058: Deep Audit #35: CoCreateInstance(Ex) with a factory's S_FALSE, ITypeInfo::Invoke by-reference variant cycles, SafeArrayGetUBound wrap, active objects)" "WAVE_1058 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1058_audit35_com_oleaut.exe
run "wave_1060_audit36_ntdll_reg (Wave 1060, Audit #36: a full handle table fails RegOpenKeyEx/RegCreateKeyEx/HKCR opens/NtOpenKey with no handle (ERROR_NO_SYSTEM_RESOURCES, STATUS_INSUFFICIENT_RESOURCES) and they work once a slot is free; RtlCreateUnicodeString refuses a string past 0xFFFE bytes)" "WAVE_1060 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TT_TEST_HANDLE_BLOCKS=1 TITANIA_STRICT=1 ../titania wave_1060_audit36_ntdll_reg.exe
run "wave_1056_audit34_vm_heap (Wave 1056: Deep Audit #34: MEM_REPLACE_PLACEHOLDER|MEM_COMMIT|MEM_WRITE_WATCH pages watched, MEM_PHYSICAL|MEM_WRITE_WATCH refused (zero_bits/VirtualAlloc2 requirements too), heap user values dropped by LocalFree and moved by LocalReAlloc)" "WAVE_1056 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1056_audit34_vm_heap.exe
run "wave_1062_handle_table_full_siblings (Wave 1062, Deep Audit #37: the handle table full: CreateEvent/OpenEvent, FindFirstFile (dir, NUL), CreateFile(\\\\.\\C:), ReOpenFile, CreateToolhelp32Snapshot, OpenThreadToken, TokenLinkedToken, DuplicateTokenEx, OpenService, LsaOpenPolicy, NotifyAddrChange fail with an error and leak nothing; RtlInitUnicodeString caps Length at 0xFFFC)" "WAVE_1062 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TT_TEST_HANDLE_BLOCKS=1 TITANIA_STRICT=1 ../titania wave_1062_handle_table_full_siblings.exe
run "wave_1074_audit40_runtime_oom (Wave 1074, Deep Audit #40: GetProcAddress cache hits and misses stay stable, a copied EXE maps as a library twice, text/truncated/missing images fail with ERROR_BAD_EXE_FORMAT/ERROR_MOD_NOT_FOUND, case-insensitive and >PATH_MAX path resolution, WOW64 system32/Sysnative redirection in place, kernel objects and threads reused from the free list)" "WAVE_1074 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1074_audit40_runtime_oom.exe
run "wave_1090_wine_conf_crypto_trust_sec (Wave 1090: Wine secur32:ntlm fake server: the NTLM client answers a real server's CHALLENGE with an NTLMv2 AUTHENTICATE from explicit credentials (was SEC_E_UNSUPPORTED_FUNCTION), MS-NLMP sign/seal with key exchange, dummy signatures with only ALWAYS_SIGN, malformed challenges SEC_E_INVALID_TOKEN)" "WAVE_1090 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1090_wine_conf_crypto_trust_sec.exe
run "wave_1091_wine_conf_net_http_dns (Wave 1091: Wine iphlpapi/winhttp/wininet conformance: ICMP short reply buffer IP_GENERAL_FAILURE, 0 ms loopback echo, ICMPv6 unspecified destination/foreign source ERROR_INVALID_NETNAME and hop limit 0, GetOwnerModuleFromTcpEntry pid errors, GetBestRoute2 loopback pin unreachable, GetBestInterfaceEx link-local without scope, WinHTTP/WinINet sync successes leave ERROR_SUCCESS, ReceiveResponse after a failed send, SetCredentials over credential options, WebSocket send buffer < 16, KEEP_CONNECTION Keep-Alive)" "WAVE_1091 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1091_wine_conf_net_http_dns.exe
run "wave_1054_wine_conf_net_crypto (Wave 1054: Wine ws2_32:sock: WSAConnectByName/ByList local port 0, zero-length IP_RTHDR/IPV6_HOPOPTS/IPV6_RTHDR, IPv6 link-local bind zones checked before the host's bind, getpeername/connect/ConnectEx while connecting, AF_UNIX sun_path as a Windows path)" "WAVE_1054 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1054_wine_conf_net_crypto.exe
run "wave_1070_libevent_cares_iocp (Wave 1070: libevent IOCP listener: SO_UPDATE_ACCEPT_CONTEXT on the fresh accept socket leaves it usable for AcceptEx (was WSAEINVAL, libevent leaked a socket per retry until WSAEMFILE); after the accept it succeeds, short optlen WSAEFAULT, AcceptEx on a connected socket WSAEINVAL)" "WAVE_1070 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1070_libevent_cares_iocp.exe
run "wave_1059_stub_burn_w6 (Wave 1059: P1/P2 stub burn 6: shell32 ordinal-only #58 ParseField, #65 InvalidateDriveType, #70 SHCreateDefClassObject, #78/#79/#163 OleStrToStrN/StrToOleStrN/StrToOleStr, #95 SHLogILFromFSIL, #158 PathGetExtension, #181 RegisterShellHook, #186 ILGetDisplayNameEx, #209/#210 Int64ToString/LargeIntegerToString, #525 RealDriveTypeFlags, #653 PathProcessCommand, i386 stdcall arity)" "WAVE_1059 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1059_stub_burn_w6.exe
run "wave_1057_wine_conf_crt (Wave 1057: Wine msvcrt:file / ucrtbase:misc on Win11 26100 terms: _O_U8TEXT _read with room for under 4 units is EINVAL when the 4 bytes read do not fit, i386 libm at full x87 precision under _PC_53/_PC_24, x64 pow underflow ERANGE only without a matherr handler, ucrtbase encoded fenv_t/fexcept_t, _DN_ flush values)" "WAVE_1057 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1057_wine_conf_crt.exe
run "wave_1063_wine_conf_http_wic (Wave 1063: Wine winhttp/wininet/windowscodecs conformance: WIC 8bppGray Y coefficients (cyan 230), decoder-frame negative rect E_INVALIDARG, IsDomainLegalCookieDomainW public suffix, WinHTTP request takes the session's timeouts/WebSocket buffers, own RECEIVE_RESPONSE_TIMEOUT, (PROXY_)USERNAME/PASSWORD options, REQUEST_METHOD before send, AUTOPROXY_HOST_LOWERCASE, raw headers Name: value, credential options race-free)" "WAVE_1063 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1063_wine_conf_http_wic.exe
run "wave_1061_wine_conf_crypt32 (Wave 1061: Wine crypt32 cert/store/encode/chain conformance: CryptDecodeObjectEx(NULL, n) STATUS_ACCESS_VIOLATION, revocation fetches the CRL from the distribution point (cache-only stays off the wire), SSL policy end-only unknown revocation, no Authenticode EKU check, Microsoft root policy ignores time, PFX PKCS12_NO_PERSIST_KEY CryptoAPI key context, CurrentUser\\My certificates as AppData files)" "WAVE_1061 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1061_wine_conf_crypt32.exe
run "wave_1069_bo4_wmi_kuser_diag (Wave 1069, Black Ops 4: SELECT on Win32_DiskDriveToDiskPartition / Win32_LogicalDiskToPartition / Win32_NetworkAdapterSetting gives full CIM reference paths (bug: unknown class), KUSER_SHARED_DATA MitigationPolicies = GetSystemDEPPolicy and SharedDataFlags set (bug: 0), Session Manager\\kernel values)" "WAVE_1069 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1069_bo4_wmi_kuser_diag.exe
run "wave_1069_bo4_wmi_kuser_diag relay: the fastfail dump shows the thread's own last calls after 12000 calls on sibling threads (bug: they evicted them from the shared ring)" "WAVE_1069 RELAY OK" sh -c "rm -f w1069.log; env TITANIA_LOG=w1069.log TITANIA_RELAY=1 ../titania wave_1069_bo4_wmi_kuser_diag.exe relay >/dev/null 2>&1; ok=1; grep -q 'relay, this thread (oldest first):' w1069.log || ok=0; grep -q 'kernel32.dll!GetSystemDEPPolicy' w1069.log || ok=0; [ \$ok = 1 ] && echo 'WAVE_1069 RELAY OK' || cat w1069.log; rm -f w1069.log"
run "wave_1067_abseil_dbghelp_pdb (Wave 1067: SymFromAddr names functions from the PDB next to an image whose RSDS names its build path: S_PUB32 and S_[GL]PROC32[_ID], a function hides its public, SYMOPT_UNDNAME undecorates publics (i386 C decoration too) and applies when toggled after load, MaxNameLen cut (wide too, terminated), the CodeView path itself unless SYMOPT_IGNORE_CVREC, crafted records skipped)" "WAVE_1067 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1067_abseil_dbghelp_pdb.exe
run "wave_1065_sweep83_86_gfx_ui (Wave 1065: Win11 26100 Sweep 83/86 Graphics/UI: list view item outside any group has no rect, TB_PRESSBUTTON on a disabled button, GDI+ combined region pixel bounds, SetPolyFillMode 0, SetArcDirection and poly count errors, CreateIconFromResourceEx/CreateIconIndirect errors, CopyImage box scaling and hotspot rounding, LR_COPYRETURNORG, system cursor module name, DrawIconEx without flags)" "WAVE_1065 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1065_sweep83_86_gfx_ui.exe
run "wave_1072_dbglog_msgbox (AoE3:DE: __wine_dbg_output lines go to TITANIA_LOG, an unfinished one before the MessageBox line it explains; TITANIA_DEBUG logs the box's caller chain on x64)" "WAVE_1072 OK" sh -c "rm -f w1072.log; o=\$(env TITANIA_DEBUG=1 TITANIA_LOG=w1072.log WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1072_dbglog_msgbox.exe 2>/dev/null | tr -d '\\r'); ok=1; echo \"\$o\" | grep -q '^WAVE_1072 RAN\$' || ok=0; grep -q '^wave1072: a full line\$' w1072.log || ok=0; u=\$(grep -n '^wave1072: unfinished line\$' w1072.log | cut -d: -f1); b=\$(grep -n 'MessageBox \\[wave1072 box\\]: Initialization Failed' w1072.log | cut -d: -f1); [ -n \"\$u\" ] && [ -n \"\$b\" ] && [ \"\$u\" -lt \"\$b\" ] || ok=0; if echo \"\$o\" | grep -q '^PTR 8'; then sed -n \"\${b:-1},\\\$p\" w1072.log | grep -qi 'stack:.* wave_1072_dbglog_msgbox.exe+0x' || ok=0; fi; [ \$ok = 1 ] && echo 'WAVE_1072 OK' || { echo \"\$o\"; cat w1072.log; }; rm -f w1072.log"
run "wave_1066_sweep85_86_core (Wave 1066: Win11 26100 Sweep 85/86: sparse 64 KiB units and allocated size, reparse GET/SET/DELETE buffer sizes, volume FS name buffer, ::$INDEX_ALLOCATION, GetDiskFreeSpace on files and missing drives, pipe calls on disk files, SetNamedPipeHandleState order, GetTempPath sizes, AddAccess*AceEx flags, NtDuplicateToken level/type, TokenSource, WER argument checks)" "WAVE_1066 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1066_sweep85_86_core.exe
run "wave_1077_tokio_mio_afd_pipe (Wave 1077: mio/tokio: accept inherits the listener's FIONBIO (the first read was blocking, 9 TCP hangs); CreateNamedPipe(FIRST_PIPE_INSTANCE) while the last instance closes is ERROR_ACCESS_DENIED, not ERROR_NO_SYSTEM_RESOURCES; PIPE_NOWAIT write: a message that does not fit writes 0 bytes, byte mode what fits, ERROR_NO_DATA after the reader closed)" "WAVE_1077 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1077_tokio_mio_afd_pipe.exe
run "wave_1071_sweep85_sh_mf (Wave 1071: sweep85 Win11 26100 parity: shell32 She*/PathIsTemporaryW names and shlwapi #261/#262 gone, #186 SHSimulateDrop ignores DragEnter's HRESULT, #190 IUnknown_HandleIRestrict E_NOTIMPL/NULL-result fault, MF_OPENMODE_RESET_IF_EXIST, closed file byte streams, MFCreateStreamOnMFByteStream(Ex) Seek/Commit/Clone/CopyTo, IMFByteStream::Seek position on failure, MFValidateMediaTypeSize GUID_NULL/unknown, i386 stdcall arity)" "WAVE_1071 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1071_sweep85_sh_mf.exe
run "wave_1078_sweep85_86_tail_ui (Wave 1078: Win11 26100 sweep85/86 UI and ordinal tail: urlmon #111 IsProtectedModeURL stub returning 1 (i386 pops nothing), uxtheme #1 per-arch value and #29 absent on x64, comctl32 SmoothScrollWindow empties the update rect before the dwSize check, MirrorIcon always TRUE with distinct mirrors, DrawState DST_ICON always TRUE and DSS_UNION/DISABLED/MONO masks for DST_BITMAP/DST_COMPLEX, i386 stdcall arity)" "WAVE_1078 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1078_sweep85_86_tail_ui.exe
run "wave_1073_wine_conf_ole_rpc (Wave 1073: Wine ole32/oleaut32 conformance: VarCyFromR8/VariantChangeType VT_CY exact at any x87 precision, I8->CY exact, VT_BOOL 1 -> DECIMAL 1, SysReAllocStringLen(&b, b, longer) keeps b without overreading, StdFont/StdPicture registered for OleRegGetMiscStatus/OleRegEnumVerbs/CoGetTreatAsClass, CoSuspendClassObjects hides local servers in-process too)" "WAVE_1073 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1073_wine_conf_ole_rpc.exe
run "wave_1080_tokio_x86_namedpipe (Wave 1080: Rust mio/tokio named pipes on i386: a large-address-aware program gets memory below 2 GiB first (mio's token << 1 | 1 completion key lost bit 31 of 0xF2xxxxxx heap pointers: tokio crashed), CancelIoEx on a pipe end queues the packet before it returns, the last CloseHandle of an end disconnects at once (write ERROR_NO_DATA, read ERROR_BROKEN_PIPE), a duplicate handle keeps it)" "WAVE_1080 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1080_tokio_x86_namedpipe.exe
run "wave_1076_audit41_objnew_oom (Wave 1076, Deep Audit #41: kernel objects allocated before what they own: busy pipe opens leak no handles, threads, named/file/image sections, ReOpenFile, find/stream/link/change handles, named events, private namespaces, jobs, keys, power requests, OpenProcess, a child process with its thread id, loopback accept)" "WAVE_1076 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1076_audit41_objnew_oom.exe
run "wave_1079_audit42_wsi_input (Audit #42: TITANIA_XINPUT=0 hides the pads from XInputGetKeystroke too: ERROR_DEVICE_NOT_CONNECTED / ERROR_EMPTY, no keystrokes of a pad XInputGetState calls not connected)" "WAVE_1079 OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; FAKE_PAD_32=$PAD32 python3 -I ../../tests/fake_pad.py \"\$D\" & P=\$!; WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_XINPUT=0 TITANIA_INPUT_DIR=\"\$D\" ../titania wave_1079_audit42_wsi_input.exe; R=\$?; kill \$P 2>/dev/null; wait; exit \$R"
run "wave_1081_audit43_dx_gfx_safety (Deep Audit #43: IWICPalette::InitializeCustom, IWICColorContext::InitializeFromMemory and CreateStrokeStyle custom dashes with a count past the array fail E_INVALIDARG instead of terminating; a 1 GiB WIC encoder frame is S_OK or E_OUTOFMEMORY)" "WAVE_1081 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1081_audit43_dx_gfx_safety.exe
run "wave_1076_wine_conf_advapi_user (Wave 1076: Wine user32:win/msg: invalid menu handle, WS_EX_MDICHILD parent, process default layout and RTL inheritance, message-only windows and their root, TOPMOST no-op, WM_WINDOWPOSCHANGED client flags)" "WAVE_1076 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1076_wine_conf_advapi_user.exe
run "wave_1082_wine_conf_setup_msi_dlg (Wave 1082: Wine conformance setupapi/msi/cabinet/winspool: FCI iCabinet from 0, MSI validations need _Validation, winspool A sizes = W sizes, IsValidDevmode field rule, OpenPrinter(\\\\<computer>), WoW64 driver models .NTamd64)" "WAVE_1082 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1082_wine_conf_setup_msi_dlg.exe
run "wave_1083_wine_conf_audio_dshow (Wave 1083: Win11 26100 quartz renderers: pause from running completes with a held sample, VR/VMR Receive codes stopped/flushing, WM_CLOSE abort, IBasicVideo palette/default rects, VMR ideal sizes, VMR-9 last frame after stop, windowless clipping window, AllocateSurfaceHelper)" "WAVE_1083 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null DXVK_LOG_LEVEL=none ../titania wave_1083_wine_conf_audio_dshow.exe
run "wave_1086_wine_conf_storage_rpc_xml (Wave 1086: Wine conformance ole32/xmllite/msxml3: PropVariantCopy VT_ARRAY clears the 8-byte value, item moniker asks its container IsRunning first, WriteAttributeString NULL local name, MSXML create*/child out pointers, substringData/insertData, text trimming, baseName, getAttribute(Node) names, PI \"?>\" and <?xml?> data, put_dataType names)" "WAVE_1086 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1086_wine_conf_storage_rpc_xml.exe
run "wave_1084_user32_mdi_menu (Wave 1084: Wine user32:win/msg: real MDI, MDICLIENT with WM_MDICREATE/DESTROY/ACTIVATE/GETACTIVE/NEXT/MAXIMIZE/RESTORE/TILE/CASCADE/SETMENU/REFRESHMENU, DefFrameProc, DefMDIChildProc, CreateMDIWindow, TranslateMDISysAccel; SetMenu on a child window fails with ERROR_CHILD_WINDOW_MENU)" "WAVE_1084 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1084_user32_mdi_menu.exe
run "wave_1085_wine_conf_nls_locale (Wave 1085, Wine kernel32:locale burn-down: EnumSystemLocales flags/alternate sorts, neutral ar/sr/zh-Hant and LCID 0x1000, A functions in the locale ANSI code page, GetLocaleInfoA SSHORTTIME/genitive flags, EnumTimeFormatsA flags, invariant/EBCDIC values, NORM_IGNORESYMBOLS controls, width maps of arrows, IDN terminator/label checks)" "WAVE_1085 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1085_wine_conf_nls_locale.exe
run "wave_1092_audit45_file_sync (Wave 1092, Deep Audit #45: the last unchecked tt_object_new callers: file_obj (CreateFile files/directories/NUL/links, CreatePipe, std handles), the SCM and service handles, tt_thread_object_new (CreateThread) fail with ERROR_NOT_ENOUGH_MEMORY instead of crashing; success and failure paths, handle count flat over repeated create/close)" "WAVE_1092 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1092_audit45_file_sync.exe
run "wave_1089_wine_conf_richedit_usp10 (Wave 1089: Wine riched20:editor vs Win11 26100: CHARFORMAT2 C++ layout (wWeight at 60/92), bUnderlineType kept, same empty selection keeps the insertion format, SCF_ALL undo+modify, EM_SETPARAFORMAT no modify, EM_STREAMIN modify, EM_SETTEXTMODE errors, plain-text SCF_SELECTION, EM_SETUNDOLIMIT(-1), EM_GETOPTIONS from the creation style, copy without the final mark, Enter at WM_KEYDOWN, dialog-mode DM_GETDEFID/WM_NEXTDLGCTL to the creation parent, typing undo groups, EN_CHANGE/EN_UPDATE/EN_SELCHANGE rules, RTF \\pard defaults, WM_SETFONT(NULL))" "WAVE_1089 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1089_wine_conf_richedit_usp10.exe
run "wave_1088_audit44_core_heap_seh_vm (Wave 1088: Deep Audit #44: i386 RtlUnwind raises STATUS_INVALID_UNWIND_TARGET for a target not on the chain, STATUS_BAD_STACK for a bad frame, and goes on above the frame an ExceptionCollidedUnwind names)" "WAVE_1088 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1088_audit44_core_heap_seh_vm.exe
run "wave_1096_wine_conf_ucrt_msvcrt (Wave 1096: Wine ucrtbase:misc clock() counts from the program's load (LDR LoadTime), not Titania's start-up; racing first calls, msvcrt.dll and ucrtbase agree, advances with real time)" "WAVE_1096 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1096_wine_conf_ucrt_msvcrt.exe
run "wave_1093_wine_conf_comctl32 (Wave 1093: Wine comctl32 conformance: TTM_ADDTOOLA takes hwnd/uId at any cbSize, TTM_SETTOOLINFO does not (un)subclass, TTM_ADJUSTRECT adds margins in v5 only, list view subitem iImage/I_IMAGECALLBACK, LVM_GETSUBITEMRECT for any item, first focus sets the selection mark, header notifications to an ANSI parent as HDN_*A in place and only the forwarded codes, HDN_BEGINDRAG refused without LVS_EX_HEADERDRAGDROP, TB_SETHOTITEM range/separator/disabled, TB_ADDBITMAP keeps every image)" "WAVE_1093 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1093_wine_conf_comctl32.exe
run "wave_1087_wine_conf_quartz (Wine quartz:filtergraph conformance: async Run S_FALSE until filters cue, CANT_CUE precedence, IMediaFilter::Run without pause, RemoveFilter keeps state, circular ConnectDirect, Reconnect NULL type, mapper tries every media type, PARTIAL_RENDER, cached IMediaSeeking, SetPositions chaining, Stop seeks renderers, EC_COMPLETE only while running, NONOTIFY WaitForCompletion)" "WAVE_1087 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_AUDIO=null TITANIA_STRICT=1 ../titania wave_1087_wine_conf_quartz.exe
run "wave_1094_reactos_gdi_u32 (Wave 1094: ReactOS gdi32/user32 apitests that pass on Win11 26100: EqualRgn of empty regions, CombineTransform offset limit and zero offsets through INF/NaN, SetWorldTransform float-precision determinant, font GetObject ENUMLOGFONTEXDV sizes and CreateFontIndirectEx names, mono DDB colour table and 1 bpp SetDIBits, GetRandomRgn unknown codes, builtin class atoms, local over global class, ScrollDC bad region, DefDlgProc dialog classes, GetKeyState in WH_KEYBOARD)" "WAVE_1094 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1094_reactos_gdi_u32.exe
run "wave_1098_sweep88_console_ole_iocp (Wave 1098: Win11 26100 sweep88 + CPython proactor: VarFormat of Empty is empty and rounds half away from zero, VarMod takes a UI4 as its I4 bits, VarDateFromUdate(VAR_VALIDDATE) refuses out-of-range fields, VarDecFromStr with locale-invalid flags uses the default separators, handles without FILE_FLAG_OVERLAPPED take no completion port)" "WAVE_1098 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1098_sweep88_console_ole_iocp.exe
run "wave_1099_user32_ansi_subclass_text (Wave 1099: comctl32 SetWindowSubclass on an ANSI-made EDIT is Unicode: GetWindowTextA/W, SetWindowTextA/W, lengths, custom SUBCLASSPROC text, UpDown ANSI buddy UDM_SETPOS; SetWindowLongPtrW/A subclasses of A/W EDITs with CallWindowProcA/W)" "WAVE_1099 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1099_user32_ansi_subclass_text.exe
run "wave_1095_reactos_nt_k32_ws2 (Wave 1095: Win11 26100 ReactOS apitests: DuplicateTokenEx primary level, RegQueryInfoKey/RegQueryValueExW failure outputs, FindFirstFile names and devices, UTF-8 partial surrogate, SetCurrentDirectory case, x64 OA misalignment, Rtl path helpers, bind broadcast, WSAStartup data/version)" "WAVE_1095 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1095_reactos_nt_k32_ws2.exe
run "wave_1101_bo4_file_kuser_parity (Wave 1101, Black Ops 4: KUSER MitigationPolicies NX = GetSystemDEPPolicy and SEHValidationPolicy ON, regular-file ReadFile/NtReadFile/WriteFile/NtWriteFile move the whole length (bug: one short pread/read returned as is) while a pipe read returns at once, ThreadHideFromDebugger set/query round trip)" "WAVE_1101 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1101_bo4_file_kuser_parity.exe
run "wave_1101_bo4_file_kuser_parity short reads (TITANIA_TEST_SHORT_READ=1: every synchronous regular-file read comes back half first, the rest is read on)" "WAVE_1101 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_SHORT_READ=1 TITANIA_TEST_HOOKS=1 ../titania wave_1101_bo4_file_kuser_parity.exe
run "wave_1100_arc_aoe3_callsite_diag (Wave 1100, AoE3:DE diagnostics under TITANIA_DEBUG + TITANIA_RELAY: the thread's relay ring keeps a call 200 entries back (bug: 128) and logs 1000 repeats of one call as one entry 'GetOEMCP (x1000)', MessageBox logs its caller chain from a stack scan, x64: a return address at its function's .pdata EndAddress unwinds by that function in the exception's stack line)" "WAVE_1100 OK" sh -c "rm -f w1100.log w1100.tail; o=\$(env TITANIA_DEBUG=1 TITANIA_RELAY=1 TITANIA_LOG=w1100.log WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1100_arc_aoe3_callsite_diag.exe 2>/dev/null | tr -d '\\r'); ok=1; echo \"\$o\" | grep -q '^WAVE_1100 RAN\$' || ok=0; b=\$(grep -n 'MessageBox \\[wave1100 box\\]: Initialization Failed' w1100.log | head -1 | cut -d: -f1); [ -n \"\$b\" ] || ok=0; sed -n \"\${b:-1},\\\$p\" w1100.log > w1100.tail; grep -q 'GetLogicalDrives' w1100.tail || ok=0; grep -q 'GetOEMCP (x1000)' w1100.tail || ok=0; grep -qi 'MessageBox caller stack.* wave_1100_arc_aoe3_callsite_diag.exe+0x' w1100.tail || ok=0; e=\$(echo \"\$o\" | sed -n 's/^ENDCALL //p'); if [ -n \"\$e\" ]; then grep '  stack:' w1100.log | grep -qiE \"wave_1100_arc_aoe3_callsite_diag.exe\\+\$e( |\\\$)\" || ok=0; fi; [ \$ok = 1 ] && echo 'WAVE_1100 OK' || { echo \"\$o\"; tail -c 20000 w1100.log; }; rm -f w1100.log w1100.tail"
run "wave_1106_win11_shell_bugp0 (Wave 1106: Win11 26100 shell parity: GetShellSecurityDescriptor keeps the caller's inherit byte, SHFileOperation makes the target folder before failing a too long source, the Control Panel is a desktop item with its own attributes, NSTC first expansion selects the root)" "WAVE_1106 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1106_win11_shell_bugp0.exe
run "wave_1104_cpython_mio_pipe_vol (Wave 1104: a message the client writes and closes as the server's overlapped read starts is read (ERROR_MORE_DATA, the rest, then ERROR_BROKEN_PIPE), not lost to a SOCK_SEQPACKET end seen first (mio read_more_data_race, x86); PeekNamedPipe and zero-byte reads look again once the peer closed; //./PIPE/name names \\\\.\\pipe\\name in CreateNamedPipeW/WaitNamedPipeW (CPython))" "WAVE_1104 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1104_cpython_mio_pipe_vol.exe
run "wave_1107_winreg_nt_reg_tx (Wave 1107: Win11 26100 CPython test_winreg + sweep88 nt_reg_tx: RegEnumValue of the performance keys once the data block fits, their RegQueryInfoKey value-name size, key names up to 256 characters (NtCreateKey/RegCreateKeyEx/NtRenameKey), NtOpenKeyEx access 0 after the lookup, KeyFlagsInformation volatile/link flags)" "WAVE_1107 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1107_winreg_nt_reg_tx.exe
run "wave_1102_sweep88_ws2_dns_afd (Wave 1102: sweep88 ws2_ext_io + ReactOS ws2_32 vs Win11 26100: getnameinfo clears WSAGetLastError on success; getservbyname/getservbyport use Windows' services database (http aliases www/www-http, no http/udp, smtp alias mail, 514/tcp cmd); ConnectEx to an IPv6 address from an IPv4 socket is WSAEADDRNOTAVAIL; TransmitFile: offset 0 of a synchronous file is its file pointer, a count past the end of the file is WSAEINVAL with nothing sent; \\Device\\Afd handles are asynchronous: CreateIoCompletionPort/FileCompletionInformation take them, IOCTL_AFD_POLL posts to the port)" "WAVE_1102 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1102_sweep88_ws2_dns_afd.exe
run "wave_1109_sweep88_ws2_sock_udp (Wave 1109: Win11 26100 sweep88 ws2_ext_io: UDP port unreachable completes a pending receive with STATUS_PORT_UNREACHABLE (CPython 3.13 asyncio), AcceptEx/ConnectEx getpeername/shutdown WSAENOTCONN until SO_UPDATE_*_CONTEXT, reused ConnectEx socket stays bound, WSARecvMsg Control.len on MSG_CTRUNC, WSARecvMsg/WSASendMsg misuse, WSAPoll POLLNVAL, TCP IP_TOS/SO_SNDBUF, hop limit 128)" "WAVE_1109 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1109_sweep88_ws2_sock_udp.exe
run "wave_1097_sweep87_gfx_mf_cng (Wave 1097: Win11 26100 Sweep 87 parity: CryptStringToBinaryW/CryptBinaryToStringW short buffers and size queries, CNG unknown ChainingMode, D2D1 Flush outside BeginDraw and unbalanced pops, WIC indexed palette/gray/NN-through-PBGRA/BGRA->BGR alpha/frame encode states/short GIF/empty ICO/BMP 8bppGray, MF WAVEFORMATEX sizes and round trip, IsEqual without major, QueueEvent(NULL), DisconnectOutput, empty presentation descriptor, DirectWrite narrow-box wrapping, table tag 0, GDI glyph metrics em 0)" "WAVE_1097 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null DXVK_LOG_LEVEL=none ../titania wave_1097_sweep87_gfx_mf_cng.exe
run "wave_1103_aion2_hw_setupdi_smbios (Wave 1103, a fresh prefix: SetupDi has every Win32_VideoController adapter with the same driver (an AMD/NVIDIA/Intel GPU its vendor's, not the 2006 inbox display.inf), the Win32_DiskDrive disks and physical Win32_NetworkAdapter adapters with their service; RSMB has SMBIOS type 16 and a type 17 per Win32_PhysicalMemory module; services.exe FileDescription)" "WAVE_1103 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania wave_1103_aion2_hw_setupdi_smbios.exe; r=$?; rm -rf "$P"; exit $r'
run "wave_1112_aion2_builtin_rsrc (Wave 1112, AION 2 NCGuard: every builtin system DLL but an API set has RT_VERSION in a PE .rsrc section, LoadLibraryEx AS_DATAFILE|AS_IMAGE_RESOURCE + FindResource/LoadResource/VerQueryValue read VS_FIXEDFILEINFO and CompanyName/ProductName/FileDescription, identical in the loaded module and its system32 file, kernel.appcore included)" "WAVE_1112 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1112_aion2_builtin_rsrc.exe
run "wave_1110_u32_msg_hook_bdo_focus (Wave 1110: a key pressed after a focus bounce and taken by a filtered PeekMessage past the queued key-release call stays down (BDO held A/D), a key-up taken first keeps the held-key call from setting it; live Win11 26100 sweep88 u32_msg_hook: WH_CALLWNDPROC/RET wParam 1 from another thread, no WH_CALLWNDPROCRET after ReplyMessage, CallMsgFilter code low word, EnumPropsEx oldest first, RemoveProp bad-window error order, GetWindowTextW of an ANSI window)" "WAVE_1110 OK" env -u XKB_DEFAULT_RULES -u XKB_DEFAULT_MODEL -u XKB_DEFAULT_VARIANT -u XKB_DEFAULT_OPTIONS WAYLAND_DISPLAY=titania-none-$$ XKB_DEFAULT_LAYOUT=us TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_1110_u32_msg_hook_bdo_focus.exe
run "wave_1108_win11_wineisms_core (Wave 1108: Win11 26100 over Wine/XP: RtlQueryAtomInAtomTable NameLength first, CoWaitForMultipleHandles timeout index, cross-apartment CoRevokeClassObject, event log handle first, APCs on idle pool workers and wait threads, GetThreadGroupAffinity NULL, msvcrt strtol errno and gmtime -43200, WldpGetLockdownPolicy, HolographicSpace IID first, PER ASN1 module, GetDllDirectoryA trailing backslash, CreateEnvironmentBlock SystemRoot, GetSecurityIdEx2 NULL buffer, NetWkstaTransportEnum total)" "WAVE_1108 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1108_win11_wineisms_core.exe
run "wave_1115_sweep89_sh_pidl (Wave 1115: Win11 26100 sweep89 item ID lists: version 9 0xBEEF0004 file items, ILCreateFromPathW/SHILCreateFromPath of ::{CLSID}, the Desktop sorts last in IShellItem::Compare and CompareIDs, SHGetPathFromIDListEx cuts a too long path, SHGetFolderPath of no such CSIDL leaves the buffer)" "WAVE_1115 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1115_sweep89_sh_pidl.exe
run "wave_1113_sweep90_gdi_job_fiber (Wave 1113: Win11 26100 sweep90 parity across FLS unallocated slots, high-res waitable timer IRTimer type, GQCS *ov zeroing, overlapped NUL IOCP bind, JobObject time/0x3FF UI limits, GDI 28-bit OffsetRgn/CreatePolygonRgn/GetRegionData/lazy MoveToEx/PathToRegion/ExtCreateRegion/96-DPI SetMapMode/GetGlyphOutlineW format validation)" "WAVE_1113 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1113_sweep90_gdi_job_fiber.exe
run "wave_1117_sweep90_u32_mdi_dlg (Wave 1117: Win11 26100 sweep90 u32_mdi_dlg: MDI WM_MDISETMENU NULL Window menu, new child restores maximized child, WS_MINIMIZE activation, disabled-child Window menu exclusion/renumbering & WM_MDIGETACTIVE/WM_MDIDESTROY maxed state, empty-bar augment/unaugment; CheckMenuRadioItem first>last ERROR_MENU_ITEM_NOT_FOUND; Edit EM_LIMITTEXT returns 1)" "WAVE_1117 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1117_sweep90_u32_mdi_dlg.exe
run "wave_1114_win11_wineisms_w2_reparse (Wave 1114: Win11 26100 parity: GetFileInformationByName opens reparse points without following and sets ReparseTag, rsaenh OFB->ERROR_INTERNAL_ERROR and Base RC2 KP_EFFECTIVE_KEYLEN=40, EMF clip COMPLEXREGION, ANSI-superclassed statusbar WM_GETTEXT)" "WAVE_1114 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1114_win11_wineisms_w2_reparse.exe
run "wave_1119_win11_wineisms_wave3 (Wave 1119: Win11 26100 Wineisms Wave 3 + siblings: EnableScrollBar(SB_CTL) on non-scrollbar keeps LastError, SetScrollInfo(SIF_DISABLENOSCROLL) updates arrows without toggling WS_DISABLED, SCROLLBAR WM_NCCREATE cbWndExtra check & state init, SHWriteDataBlockList short write E_FAIL, SHLockShared refuses cross-process PID, NtReadFileScatter/NtWriteFileGather 64-bit total, RtlDoesFileExists_U/RtlSetCurrentDirectory_U thread-safe static init, TCP closesocket STATUS_CONNECTION_ABORTED)" "WAVE_1119 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1119_win11_wineisms_wave3.exe
run "wave_1111_sweep89_rpc_stg_xml_sec (Wave 1111, live Win11 26100 sweep89: rpcrt4 binding/protseq/UUID argument checks and NULL faults, I_RpcMapWin32Status keeps NTSTATUS errors, SetEntriesInAcl mode before name, >15-subauthority string SIDs, SDDL O:/G: without SID, read-only lock-bytes root, Stat/Destroy/Move/CreateStream check order, property-set read/write/name checks, deleted set reverted, non-simple set drops uncommitted changes, MSXML createNode/PI name checks, XmlLite reader positions and internal entities, writer argument-before-state errors and mixed-content indent)" "WAVE_1111 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1111_sweep89_rpc_stg_xml_sec.exe
run "wave_1122_kuser_shared_data_siblings (Wave 1122: KUSER_SHARED_DATA atomic seqlock tear-free stress, GetSystemTimeAsFileTime/GetTickCount64/QueryInterruptTime consistency, and sibling tt_kuser_system_time callers)" "WAVE_1122 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1122_kuser_shared_data_siblings.exe
run "wave_1122_kuser_shared_data_siblings no-updater (Wave 1122 under TITANIA_TEST_NO_TICK_UPDATER=1: tt_kuser_mapped == false fallback keeps GetSystemTimeAsFileTime/QueryInterruptTime/WinINet cache expiry advancing live)" "WAVE_1122 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_NO_TICK_UPDATER=1 TITANIA_STRICT=1 ../titania wave_1122_kuser_shared_data_siblings.exe
run "wave_1121_cpython_os_ntpath_findfiles (Wave 1121: CPython test_os/test_ntpath + ReactOS kernel32:FindFiles vs Win11 26100: FindFirstFileA/W('C:') strips trailing slash from C:'s cwd so it finds the current subdir with LastError preserved; CreateFileW('\\\\.\\CON'/'//./CON'/'CONIN$'/'CONOUT$') opens FILE_TYPE_CHAR; GetFileInformationByHandle(Ex) on disk/volume handles returns ERROR_INVALID_FUNCTION; symlink FindFirstFile/GetFileAttributesEx/open_link report the link's own timestamps; GetFullPathNameA/W('   ') sets ERROR_INVALID_NAME; \\\\?\\...\\a*.txt returns ERROR_INVALID_NAME)" "WAVE_1121 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1121_cpython_os_ntpath_findfiles.exe
run "wave_1118_sweep90_crt_ucrt_math (Wave 1118: Win11 26100 sweep90 crt_ucrt_math parity: msvcrt vs ucrtbase C99 math/fenv/_d* export split, UCRT lrint/lround out-of-range 0 and remquo quotient 0, msvcrt frexp/modf/ldexp/_logb/_logbf edge cases, _snprintf_s/_snwprintf_s/_snwprintf/UCRT __stdio_common_vsnprintf_s termination/ERANGE/%a)" "WAVE_1118 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1118_sweep90_crt_ucrt_math.exe
run "wave_1126_msvcrt_dshow_kernelext (Wave 1126: Win11 26100 msvcrt vs ucrtbase _wcstombs_l/wcstombs C-locale size query rows 023/172, DirectShow AudioRenderer paused sample buffering/backpressure/flush/stop, MultiByteToWideChar UTF-8 partial surrogate split)" "WAVE_1126 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania wave_1126_msvcrt_dshow_kernelext.exe
run "wave_1125_bo4_uring_shlwapi_parity (Wave 1125, Black Ops 4 + AoE3:DE + AION 2: async overlapped regular-file full & unaligned reads, PathMatchSpec trailing '?', pre-mscms sRGB ICM profile, 64-bit System32 services.exe/svchost.exe)" "WAVE_1125 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania wave_1125_bo4_uring_shlwapi_parity.exe; r=$?; flock -w 20 "$P/services/svchost.lock" true 2>/dev/null; rm -rf "$P"; exit $r'
run "wave_1125_bo4_uring_shlwapi_parity short reads (TITANIA_TEST_SHORT_READ=1: RWF_NOWAIT + EOPNOTSUPP pread fallback loop to full buffer/EOF)" "WAVE_1125 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_SHORT_READ=1 TITANIA_TEST_HOOKS=1 ../titania wave_1125_bo4_uring_shlwapi_parity.exe
run "wave_1125_bo4_uring_shlwapi_parity ring short reads (TITANIA_IO_URING=always + TITANIA_TEST_SHORT_READ=1: unaligned-offset IORING_OP_READ continuation)" "WAVE_1125 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_IO_URING=always TITANIA_TEST_SHORT_READ=1 TITANIA_TEST_HOOKS=1 ../titania wave_1125_bo4_uring_shlwapi_parity.exe
run "wave_1127_memfd_exec_shortread_siblings (Wave 1127: executable memfd MFD_EXEC flags for pagefile mappings/atlthunk/stubs; SEC_IMAGE PE layout/fill and BackupRead full pread loops)" "WAVE_1127 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1127_memfd_exec_shortread_siblings.exe
run "wave_1129_ci_werror_iphlpapi_actctx (Wave 1129: ParseNetworkString preserves prefix on non-IPV4_NETWORK/IPv6 failure branches and sets 0xFF on DNS fallback; FindActCtxSectionStringW handles NULL, empty, long, bad-section, and redirected manifest DLL lookup)" "WAVE_1129 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1129_ci_werror_iphlpapi_actctx.exe
run "wave_1123_reactos_font_regclass_imm (Wave 1123: ReactOS gdi32:CreateFontIndirect Marlett/MS Shell Dlg/SYMBOL/OEM/charset font mapping, user32:RegisterClassEx ScrollBar unregister parity, imm32 stale ime_event drop on focus bounce and CPS_CANCEL)" "WAVE_1123 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_1123_reactos_font_regclass_imm.exe
run "wave_1128_shortread_file_ntdll_rtlpath (Wave 1128: write_at_end 64-bit append loop for WriteFileEx/WriteFile Offset=-1, NtWriteFileGather partial-write STATUS_DISK_FULL + NtWow64ReadVirtualMemory64 pread64 loop, rtl_path UNC unc_root/collapse for CPython test_abspath + ReactOS, FSCTL_GET_REPARSE_POINT <24-byte Win11 26100 parity)" "WAVE_1128 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1128_shortread_file_ntdll_rtlpath.exe
run "wave_1128_shortread_file_ntdll_rtlpath wfail (Wave 1128 under TITANIA_IO_URING=wfail + TITANIA_TEST_HOOKS=1: WriteFileEx and WriteFile Offset=-1 fail with ERROR_DISK_FULL after half write without double-halving)" "WAVE_1128 WFAIL OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_IO_URING=wfail ../titania wave_1128_shortread_file_ntdll_rtlpath.exe wfail
run "wave_1120_cpython_reactos_pipe_async_vol (Wave 1120: ReactOS ws2_32:WSAAsync TIME_WAIT re-bind without SO_REUSEADDR, ReactOS kernel32:Pipes CreateThread(...,NULL) non-stalling startup, CPython test_pipe_overlapped in-process peer read sync, test_stdin_broken_pipe full overlapped byte-mode pipe writes, multiprocessing 16 MiB chunked SOCK_SEQPACKET message pipes, test_sendfile TCP SO_SNDBUF/SO_RCVBUF backpressure + TransmitFile peer-close error, Win32ListdriveTests builtin fsutil.exe volume list)" "WAVE_1120 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1120_cpython_reactos_pipe_async_vol.exe
run "wave_1124_arc_ntcall_guest_stack_iat (Wave 1124, ARC Raiders runtime.dll: tt_ntb_bridge runs on per-thread host bridge stack with zero host ELF frames on guest stack, guest-stack scratch for Nt* params, read-only .rdata IMPORT+IAT on kernelbase.dll for kb_ntcall FF 15, re-entrant Win32 calls and nested SEH unwind)" "WAVE_1124 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1124_arc_ntcall_guest_stack_iat.exe
run "wave_1130_msvc_struct_layout_parity (Wave 1130: MSVC Win11 26100 struct layout parity for TVITEMW/TVITEMEXW/TVINSERTSTRUCTW, Vista LVCOLUMNW, and full DEVMODEW/DEVMODEA with display-prefix bounds)" "WAVE_1130 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1130_msvc_struct_layout_parity.exe
run "wave_1131_fuzz_parser_fixes (Wave 1131: libFuzzer/ASan/UBSan parser fixes — oleaut32_typelib build_disp recursion on dispatch_href upper bits, mfplat WAVEFORMATEXTENSIBLE channel mask shift UB for ch>=32, mfformat MFGetStrideForBitmapInfoHeader INT32_MIN negation and VIH2 rcSource subtraction overflow)" "WAVE_1131 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1131_fuzz_parser_fixes.exe
run "wave_1132_sweep91_u32_gdi (Wave 1132, live Win11 26100 sweep91 u32_winpos_zorder + gdi_dc_clip_xform: StretchDIBits non-SRCCOPY negative sh, off-surface IntersectClipRect + OffsetClipRgn + above-bottom COMPLEXREGION, SetMapMode MM_ISOTROPIC init, message-only z-order isolation, SetWindowPos hwndInsertAfter/SWP_HIDEWINDOW/z-order WPC/topmost promotion/owner z-order, BringWindowToTop child, mixed-parent EndDeferWindowPos, SetParent messages, DestroyWindow child-owned preservation + GA_ROOTOWNER, WM_GETMINMAXINFO min track clamp, child min/max/restore & WindowPlacement, SetWindowLong frame_insets check)" "WAVE_1132 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1132_sweep91_u32_gdi.exe
run "wave_1135_sweep92_comctl_lv_tv (Wave 1135: Win11 26100 sweep92 comctl_lv_tv_tc parity for TabControl SYSTEM_FONT/TCM_GETITEMRECT/TCM_SETITEMSIZE/top-offset, ListView v5/v6 LVM_SETVIEW/GETVIEW + report geometry + LVN_ITEMCHANGING/DELETEITEM + cchTextMax==0 NUL, TreeView sort/min-indent, Trackbar selection clamp, Header HDM_INSERTITEM(-1) AV)" "WAVE_1135 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1135_sweep92_comctl_lv_tv.exe
run "wave_1133_sweep91_wineism_ole_sec (Wave 1133, Win11 26100 sweep91: GlobalAddAtomEx flags, CS_GLOBALCLASS vs built-in system class, GetProcessDEPPolicy NULL AV, dbghelp UnDecorateSymbolName ?bad, ScrollBar cbSize/overflow/range/SB_BOTH, CryptAPI 3DES/RC4/AES/RSA OAEP, OLE monikers GetSizeMax/MkParseDisplayName/ClassMoniker/NewMoniker/ProgID, Security TokenOwner/FindFirstFreeAce/SDDL DU/AccessCheck)" "WAVE_1133 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1133_sweep91_wineism_ole_sec.exe
run "wave_1136_llvm_openssl_curl_parity (Wave 1136: LLVM 20.1.8 \\\\?\\ >255-WCHAR component ERROR_INVALID_NAME, curl 8.24.0 nonblock connect+0-byte send SO_ERROR preservation, WinIDN UTS #46 ContextJ)" "WAVE_1136 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1136_llvm_openssl_curl_parity.exe
run "wave_1138_sweep94_ws_odbc_ldap_avi_wic (Wave 1138: Sweep 94 Win11 26100 parity across websocket.dll, odbc32.dll, wldap32.dll, windowscodecs.dll, and avifil32.dll)" "WAVE_1138 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1138_sweep94_ws_odbc_ldap_avi_wic.exe
run "wave_1134_sweep92_crt_actctx_crypt_sh (Wave 1134, Wave #16 sweep92 live Win11 26100 parity: crt_stdio_fmt, k32_actctx_ldr, crypt_cert_store, sh_assoc_uri)" "WAVE_1134 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1134_sweep92_crt_actctx_crypt_sh.exe
run "wave_1140_sweep91_u32_spi_polish (Wave 1140: Win11 26100 sweep91 u32_winpos_zorder + SPI polish — owned z-order preservation & pre-owner WM_WINDOWPOSCHANGING, promoted topmost owner band, SWP_NOOWNERZORDER topmost isolation, HWND_NOTOPMOST no-op, SetWindowLong WS_VSCROLL no eager WM_NCCALCSIZE, SPI_GETFOCUSBORDER* uiParam validation, SPI_GET/SETFONTSMOOTHINGORIENTATION 0x2012/0x2013, SystemParametersInfoForDpi NCM 543-twip caption width & >480 DPI cap)" "WAVE_1140 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1140_sweep91_u32_spi_polish.exe
run "wave_1137_winrs_winrt_hstring (Wave 1137: Blueprint #23 windows-rs COM/WinRT/ABI + Wave #17 sweep93 winrt_hstring_ro Win11 26100 parity — FormatMessage/NTSTATUS/RPC/RO_E_CLOSED, RoOriginateError CRLF/SUPPRESSSETERRORINFO/empty-msg fallback, PropVariantTo* VT_BSTR & TYPE_E_TYPEMISMATCH, IXmlWriterLite, DataWriter BigEndian default & encoding, PropertyValue IReference class name/zero-out/widening, Uri RFC 3986/CombineUri/bad-URI error/WeakRef/WwwFormUrlDecoder, MemoryBuffer, PropertySet/StringMap, DataReader, Calendar/CalendarIdentifiers/ClockIdentifiers, XmlDocument)" "WAVE_1137 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1137_winrs_winrt_hstring.exe
run "wave_1139_sweep93_esent_mscms_tlb_ws (Wave 1139: Sweep93 Win11 26100 oracle parity for esent.dll, mscms.dll, oleaut32 CreateDispTypeInfo/CreateTypeLib2/LoadTypeLibEx, and webservices.dll heap/channel/reader)" "WAVE_1139 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1139_sweep93_esent_mscms_tlb_ws.exe
run "wave_1141_fuzz_parsers_2 (Wave 1141: libFuzzer Wave 2 ASan/UBSan fixes — msrle32 BI_RLE8+4bpp heap OOB in rle8_decode, msrle32/msvfw32 4bpp/1bpp biClrUsed palette cap OOB, biSize palette bounds, and in-place memmove)" "WAVE_1141 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1141_fuzz_parsers_2.exe
run "wave_1144_sweep96_asn1_etw_dcomp (Wave 1144, Wave #18 sweep96 live Win11 26100 parity: msasn1 CER explicit tag, cryptxml alginfo/ns strip, wintrust CryptCATOpen/WinVerifyTrust NULL AV, wevtapi bookmark/publisher, tdh hex/string, dcomp dev3/surface handle, d3d10 NULL driver)" "WAVE_1144 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1144_sweep96_asn1_etw_dcomp.exe
run "wave_1143_go_stdlib_os_root (Wave 1143: Go 1.27.5 stdlib os/Root/filepath/net Win11 26100 parity + NtQueryDirectoryFile symlink CreationTime)" "WAVE_1143 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1143_go_stdlib_os_root.exe
run "wave_1146_sweep95_re_comctl_uia_ktm_ole (Wave 1146: Sweep95 Win11 26100 oracle parity across richedit/TOM, comctl32 ReBar/IPAddress, uiautomation/msctf, ktmw32, and ole32/oleaut32)" "WAVE_1146 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1146_sweep95_re_comctl_uia_ktm_ole.exe
run "wave_1142_asan_bughunt (Wave 1142: Live ASan bug-hunt fixes — wldap32 ldap_msgfree double-free UAF, registry prune_volatile & drop_closed TrackedMap::keep UAF, kernel32 lstr_scan ASan exact-heap/page-guard scans, SEH tt_seh_frames_left stack unpoisoning & DWARF XMM unwind)" "WAVE_1142 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1142_asan_bughunt.exe
run "wave_1145_tsan_races (Wave 1145, Bug-Hunting Pass #2 SAN=tsan: sync q.signaled/obj_maybe_signaled/handle_access/CS OwningThread, vm seqlock AVL, heap xh_csize/lfh pool/peek_inline, loader modtab, spawn exited, uring/iocp state/InternalHigh, user32 sent/destroyed, winmm WAVEHDR dwFlags)" "WAVE_1145 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1145_tsan_races.exe
run "wave_1148_guardpage_faults (Wave 1148, Bug-Hunting Pass #3 guard-page / PAGE_NOACCESS / PAGE_READONLY fault-injection: zero fatal host SIGSEGV under no-suspend locks and zero recursive-mutex cross-thread deadlocks across kernel32/atom/etw/tdh/shlwapi/registry/qwave/perflib/rpcrt4/avrt/wlanapi/usp10/winmm/dxva2/menu/dbghelp/comm/gdiplus/winrt)" "WAVE_1148 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1148_guardpage_faults.exe
run "wave_1150_go_afunix_acceptex (Wave 1150: Go 1.27.5 stdlib AF_UNIX AcceptEx, pipe dir GetFileInformationByHandle, trailing-slash junction OPEN_REPARSE_POINT, FSCTL_SET_REPARSE_POINT \\\\?\\ targets, FindFirstFileW Volume GUID root, ws2_32 guard-page safety)" "WAVE_1150 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1150_go_afunix_acceptex.exe
run "wave_1149_tsan_gp_followups (Wave 1149: deferred TSan races, suspend_handler errno safety, SetThreadDescription comm race, and lock-held/unprobed-pointer guard-page fixes)" "WAVE_1149 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1149_tsan_gp_followups.exe
run "wave_1151_fuzz_parsers_3 (Wave 1151: libFuzzer Wave 3 ASan/UBSan parser sweep fixes — pdh wild_match_ci O(2^N) backtracking hang, taskschd_model next_fire unbounded day-loop DoS & checked time arithmetic)" "WAVE_1151 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1151_fuzz_parsers_3.exe
run "wave_1152_anticheat_wmi_net_input (Wave 1152, Anti-Cheat Bug-Hunt Audit 2: WMI SMBIOS header strip, AdapterDACType CIM_STRING, FreeVirtualMemory clamp, Enumerator mutex, DnsGetCacheDataTable/DnsFree separate blocks, IPv6 UDP_TABLE_BASIC 24B rows, HID put_string/ioctl probes, RawInput SendInput NULL hDevice + destroy cleanup, GetKeyboardState sync, DInput8 fastpath probe, SystemFirmwareTableInformation status map + CPU set shift guard)" "WAVE_1152 OK" sh -c "D=\$(mktemp -d) || exit 1; trap 'rm -rf \"\$D\"' EXIT; : >\"\$D/log\"; python3 -I ../../tests/fake_hid.py \"\$D\" 30 >\"\$D/log\" 2>&1 & P=\$!; i=0; until grep -q 'FAKE HID READY' \"\$D/log\" || [ \$i -ge 200 ]; do sleep 0.1; i=\$((i+1)); done; WAYLAND_DISPLAY=titania-none-\$\$ TITANIA_STRICT=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT=\"\$D\" ../titania wave_1152_anticheat_wmi_net_input.exe; R=\$?; kill \$P 2>/dev/null; wait; exit \$R"
run "wave_1153_anticheat_tls_wintrust_etw_scm (Wave 1153, Anti-Cheat Bug-Hunt Audit 3: Schannel post-handshake SECBUFFER_EXTRA/TLS 1.3 v5/mTLS/DTLS 13B, WinHTTP chunked streaming & slow upload & MAXREDIRS, CryptMsg/WinTrust malformed PKCS#7 & RSA-PSS & WTD_CHOICE_CERT & PE sorted-section hash, BCrypt chained AEAD AAD & PAD_PSS negative salt & DuplicateKey lock, ETW real-time ProcessTrace blocking/wakeup, SCM ControlServiceEx 9-DWORD & marked-for-delete, CryptCATAdminAcquireContext write-probe)" "WAVE_1153 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1153_anticheat_tls_wintrust_etw_scm.exe
run "wave_1155_wineism_tier1_final (Wave 1155: Tier-1 Win11 26100 wineism cleanup — ApiSetQueryApiSetPresenceEx zeroing outputs, usrmarshal CLIPFORMAT/HGLOBAL/VT_DECIMAL|VT_BYREF, statusbar WM_GETTEXT(0), Win11 DPI_AWARENESS_CONTEXT validation)" "WAVE_1155 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1155_wineism_tier1_final.exe
run "wave_1147_ubsan_bughunt (Wave 1147: UBSan full-corpus hunt — kernel32_heap small-pointer underflow, gdi_blit AlphaBlend/TransparentBlt/BitBlt/StretchBlt/PlgBlt/FrameRgn int overflow, security_aclapi INT64_MIN negation, misc TitaniaVblankTest int64 timestamp overflow)" "WAVE_1147 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania wave_1147_ubsan_bughunt.exe
run "wave_1154_anticheat_seh_ldr_vm_sec (Wave 1154: Anti-Cheat Audit 1 fixes — XSAVE 464B _fpx_sw_bytes no-clobber/no-leak, x64 CHAININFO save_base, JIT stack walking, Ldr* probes/cycle cap/header zero, WorkingSet ReturnLength & remote Ex attrs, RtlUnicodeStringToAnsiString MaxLen=0, CheckTokenMembership restrict_sids, CallNamedPipe retry loop)" "WAVE_1154 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1154_anticheat_seh_ldr_vm_sec.exe
run "wave_1156_netio_lock_contention_1 (Wave 1156, Network & I/O Lock Contention/Deadlock/UAF #1: iphlpapi start_monitor 3-state & CancelIPChangeNotify barrier & IcmpSendEcho2/IcmpCloseHandle cancel/UAF/APC, ws2_32_afd IOCTL_AFD_POLL latched recheck, ws2_32 TransmitFile 64 KiB slicing & defer_release coalescing, dirwatch TerminateThread APC guard & CancelIoEx/CloseHandle completion barrier, winhttp sync WebSocket send_frag serialization, wininet cache index.dat fsync outside g_cache_mu, httpapi O(1) g_conns lookup, file console_rlock release)" "WAVE_1156 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1156_netio_lock_contention_1.exe
run "wave_1159_p2_netapi_twin_cm_bt (Wave 1159: P2 stub burndown — coremessaging, twinapi.appcore, netapi32, bluetoothapis, cryptui, newdev)" "WAVE_1159 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1159_p2_netapi_twin_cm_bt.exe
run "wave_1157_p1_shell_ole_exports (Wave 1157: P1 shell32/ole32/setupapi/comctl32/dwmapi stub burn-down — PrintersGetCommand_RunDLL, MemoryInitialize, InstallStop/Ex, IconCache, Read/WriteStorageProperties, DoReaderMode, SHGetProcessDword, Dwmp*)" "WAVE_1157 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1157_p1_shell_ole_exports.exe
run "wave_1161_netio_pipe_iocp_uring (Wave 1161: Net/IO audit fixes — pipe per-ns lock & non-blocking connect storm without reaper deadlock, uring_poll no premature completion UAF, async pipe close race, CancelSynchronousIo NO_NOWAIT pipes & FlushFileBuffers, persistent overlapped O_NONBLOCK, SystemProcessIdInformation MaxLen & probe-before-mutate)" "WAVE_1161 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1161_netio_pipe_iocp_uring.exe
run "wave_1160_vulkan_poe2_wsi (Wave 1160: PoE2/Vulkan GPU-reset audit — early MESA_PROCESS_NAME + PathOfExile vk_zero_vram, SuspendThread Vulkan/Wayland safety, remote sync-fd import & NULL array guards, complete x64 sType pNext table, VK_EXT_present_timing QPC translation, dev_dispatch_forget stale pointer clear, callback typedef & hidden_ext filtering, wsi_lost_present probes, vk32 iterative 1024-cap pNext)" "WAVE_1160 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1160_vulkan_poe2_wsi.exe
run "wave_1160_vulkan_poe2_wsi (TITANIA_GL_EXE_NAME=0 opt-out)" "WAVE_1160_OPTOUT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_GL_EXE_NAME=0 TITANIA_STRICT=1 ../titania wave_1160_vulkan_poe2_wsi.exe --child optout
run "wave_1160_vulkan_poe2_wsi (MESA_PROCESS_NAME / vk_zero_vram user override)" "WAVE_1160_OVERRIDE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server MESA_PROCESS_NAME=custom_override.exe vk_zero_vram=false TITANIA_STRICT=1 ../titania wave_1160_vulkan_poe2_wsi.exe --child override
run "wave_1163_p1_core_net_gfx_stubs (Wave 1163: P1/P2 core/print/icu/auth/web/msi/d3d stub burn-down & missing exports — ntdll RtlCheckForOrphanedCriticalSections/Rtl*MemoryStream*, kernel32 BasepFreeAppCompatData, winspool PrinterMessageBoxW/SetAllocFailCount, icu Sort*/Grouping*, kerberos/msv1_0, urlmon/ole32 CoInstall/CoInternetGetProtocolFlags, shdocvw DllRegisterWindowClasses, msi MsiSetOfflineContextW, d3dcompiler D3DReturnFailure1/DebugSetMute, d3d10 D3D10GetVersion/D3D10RegisterLayers)" "WAVE_1163 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1163_p1_core_net_gfx_stubs.exe
run "wave_1164_p1_p2_final_tail (Wave 1164: final P1+P2 stub/export tail — wininet, schannel, dplayx, comdlg32, wer, kernelbase/ntdsapi, ucrtbase, ddraw, d3dim, d3dim700)" "WAVE_1164 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1164_p1_p2_final_tail.exe
run "wave_1165_p3_winsta_cld_vss (Wave 1165: P3 system DLL stub burndown & new builtins — winsta, vssapi, cldapi, srclient, resutils, utildll)" "WAVE_1165 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1165_p3_winsta_cld_vss.exe
run "wave_1166_p3_spool_com_url (Wave 1166: P3 stub/export burn-down — dciman32 DCI surface dispatch, comsvcs 16 COM+ runtime exports + CServiceConfig + MiniDumpW, xpsprint StartXpsPrintJob/1, xpssvcs 9 stream/container/buffer exports)" "WAVE_1166 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1166_p3_spool_com_url.exe
run "wave_1167_wayland_u32_gdi_clip_repeat (Wave 1167: Wayland WSI / Input / Clipboard / User32 / GDI audit fixes — PeekMessageW PM_NOREMOVE internal msg race, OLE clipboard synth GetData, open clipboard HGLOBAL survival, GDI/User32 guest ptr probes & GetCharWidthI cap, GdiSharedHandleTable clear, per-thread ToUnicodeEx dead-key)" "WAVE_1167 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1167_wayland_u32_gdi_clip_repeat.exe
run "wave_1158_p1_p2_rpc_dbg_esent_pdh (Wave 1158: P1/P2 stub burn-down across rpcrt4 NDR/pickling/pipes/server/NS/DES, dbghelp 16 WinDbg extension commands, esent 75 backup/restore/snapshot/file/maintenance/reseed APIs, pdh 34 PLA & VB APIs)" "WAVE_1158 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1158_p1_p2_rpc_dbg_esent_pdh.exe
run "wave_1162_p2_winrt_storage_msftedit_qmgr (Wave 1162: P2 WinRT/Storage/MsftEdit/QMGR export closure — windows.storage 147 exports + 6 ordinals, windows.media.mediacontrol 8 AudioStateMonitor, windows.ui CreateControlInput/Ex, qmgr ServiceMain)" "WAVE_1162 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1162_p2_winrt_storage_msftedit_qmgr.exe
run "wave_1168_p3_crt_atl_vdmdbg_msls (Wave 1168: P3 atl AtlDevModeW2A/AtlSetErrorInfo/AtlModuleUnRegisterTypeLib, vdmdbg 13 stubs, msvcirt/msvcrt40/msvcrt20 legacy CRT, msls31 79 exports)" "WAVE_1168 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1168_p3_crt_atl_vdmdbg_msls.exe
run "wave_1169_audio_pw_mf_deadlocks (Wave 1169: Audio/PipeWire/XAudio2/DSound/WinMM & MF/DirectShow audit fixes — PipeWire LoopLock nosuspend, SourceReader to_texture lock order & in_flight SetCurrentPosition & RF_CURRENTMEDIATYPECHANGED, XAudio2 EngineLock nosuspend / DestroyVoice ordering / XAPO bounds & NULL probes, MF Sink/Source refcount cycles & AudioRenderer clock_restart/NaN volume, WinMM lpData probes / device-invalidated drain / midi wrap & g.event race / timer period_ref race, WASAPI 44.1kHz min period, DirectSound 8-bit 0x80 silence, DirectShow WaitForCompletion Stop wakeup)" "WAVE_1169 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1169_audio_pw_mf_deadlocks.exe
run "wave_1172_p3_spool_url_sec (Wave 1172: P3 printing spoolss/localspl/printui, url, and sfc_os stub burn-down)" "WAVE_1172 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1172_p3_spool_url_sec.exe
run "wave_1171_sibling_heaplock_condwait (Wave 1171: Class A2 recursive mutex cond_wait + Class B HeapLock AB-BA sibling deadlock fixes across dcomp, dshow, mfengine, core runtime, LSA, RPC, NetAPI, COM, OLEAUT, MFPlat, MSDMO, ShellLink, URLMon, MSTask)" "WAVE_1171 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1171_sibling_heaplock_condwait.exe
run "wave_1173_reg_file_crypto_com_fixes (Wave 1173: File/Lock/Console, BCrypt/NCrypt/CAPI, Crypt32/WinTrust, OLE1/PropSet audit fixes)" "WAVE_1173 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1173_reg_file_crypto_com_fixes.exe
run "wave_1170_core_vm_sync_loader_fixes (Wave 1170: Core OS VM/Heap/Sync/Threadpool/Loader/Handle P0/P1/P2 + Class A1 nosuspend fixes)" "WAVE_1170 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1170_core_vm_sync_loader_fixes.exe
run "wave_1176_callback_probe_appcall_1 (Wave 1176: guest callback ptr probing + tt::AppCall across authz/shell32/setupapi/crypt32/cryptnet/cryptxml/ole32)" "WAVE_1176 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1176_callback_probe_appcall_1.exe
run "wave_1175_host_free_validation_1 (Wave 1175: Class 1A/1B host free/delete/realloc pointer validation across iphlpapi/credman/ntdll/ws2/wpcap/krb/pss/npp/dwrite/msvcrt/wnf/typeinfo/webservices/crypt_chain/trace_db/atom/shobj/hid/vol + Class 3 p3_com_sat lock-held guest ptr derefs)" "WAVE_1175 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1175_host_free_validation_1.exe
run "wave_1177_callback_probe_free_2 (Wave 1177: Pass 2 Class 1A/2 callback probe + AppCall + wt_free safety across crypt32, crypt32_ext, ole32_ole1, wintrust_cat)" "WAVE_1177 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1177_callback_probe_free_2.exe
run "wave_1179_s98_rpc_dbg_esent_pdh (Wave 1179: Win11 26100 sweep98 Domain 4 parity — dbghelp, pdh, esent, rpcrt4)" "WAVE_1179 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1179_s98_rpc_dbg_esent_pdh.exe
run "wave_1174_p3_samlib_winbio_sec (Wave 1174: P3 samlib 65 exports, winbio 74 exports + ordinals 1-2, pstorec GetPStoreProvider/PStoreEnumProviders, ntdsapi free tracking, activeds SD round-trip)" "WAVE_1174 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1174_p3_samlib_winbio_sec.exe
run "wave_1180_s98_winrt_storage_d3d (Wave 1180: Sweep98 D3+D5 Win11 26100 parity — d3d10, ddraw/d3dim/d3dim700, windows.storage, windows.media.mediacontrol, windows.ui, qmgr)" "WAVE_1180 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_BUNDLED=0 TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1180_s98_winrt_storage_d3d.exe
run "wave_1183_rtworkq_fiber_cb_final (Wave 1183: rtworkq AsyncResult callback lifetime stress + forged-fiber DeleteFiber + CertFindChainInStore/DP8ThreadPool callback probe)" "WAVE_1183 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1183_rtworkq_fiber_cb_final.exe
run "wave_1178_s97_netapi_bt_cm_twin (Wave 1178: Sweep97 Domains 3 & 4 Win11 26100 parity across netapi32, twinapi.appcore, bluetoothapis, cryptui, sfc)" "WAVE_1178 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1178_s97_netapi_bt_cm_twin.exe
run "wave_1182_s98_core_icu_net_sec (Wave 1182: Sweep98 D1+D2 Win11 26100 parity across ntdll, comdlg32, winspool, icu, wininet, dnsapi, kerberos, msv1_0, urlmon, shdocvw, msi)" "WAVE_1182 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1182_s98_core_icu_net_sec.exe
run "wave_1181_s97_setup_shell_ole_ac (Wave 1181: Win11 26100 sweep97 D1/D2/D5 parity — setupapi/shell32/ole32/usrmarshal/comctl32/dwmapi/apiset/ntdll/security/bcrypt/wintrust)" "WAVE_1181 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1181_s97_setup_shell_ole_ac.exe
run "wave_1184_s98_msftedit_win11 (Wave 1184: Win11 26100 sweep98 D5 — msftedit has no RichListBox/ComboBoxWndProc nor REListBox20W/REComboBox20W, windows.storage #5-8/#10/#11 ordinals)" "WAVE_1184 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1184_s98_msftedit_win11.exe
run "wave_1188_w19_udp6_schannel (Wave 1188: Wave 19 residuals — iphlpapi GetExtendedUdpTable ALIGN_SIZE & schannel SslGetMaximumKeySize Win11 26100 parity)" "WAVE_1188 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1188_w19_udp6_schannel.exe
run "wave_1192_s99_crypto_sppc_sign (Wave 1192: Win11 26100 sweep99 D3/D4/D5 — bcryptprimitives/rsaenh/sspicli, sppc/slc/wldp, mssign32/mssip32/softpub/cryptnet parity)" "WAVE_1192 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1192_s99_crypto_sppc_sign.exe
run "wave_1204_w21_winrt (Wave 1204: Win11 26100 sweep102 D1-D3 — WinRT factory GetRuntimeClassName E_ILLEGAL_METHOD_CALL, Launcher/KnownFolders/PathIO/WebError/Http/MediaControl classes, WinRT DLLs, HostName .invalid)" "WAVE_1204 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1204_w21_winrt.exe
run "wave_1185_dcomp_effects_100 (Wave 1185: DirectComposition 100% COM closure — all 14 filter effect interfaces, IDCompositionDevice3 factories, Visual::SetEffect, DCompositionCreateSurfaceHandle round-trip)" "WAVE_1185 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1185_dcomp_effects_100.exe
run "test_socket_security_1440 (Wave 1440: the IPsec calls for sockets answer as on a Windows without IPsec policies)" "TEST_SOCKET_SECURITY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_socket_security_1440.exe
run "wave_1190_s100_fwpuclnt_apphelp (Wave 1190: Sweep100 D1 fwpuclnt built-in providers, NULL engine handle parity, FWP_E_CONNECTIONS_DISABLED + D2 apphelp SDB v3.0, GUEST_TARGET_PLATFORM, SdbInitDatabase flags, NULL AVs)" "WAVE_1190 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1190_s100_fwpuclnt_apphelp.exe
run "wave_1191_s100_adv_pwr_misc (Wave 1191: Sweep100 D3/D4/D5 Win11 26100 parity — advpack, hlink, iertutil, powrprof, cfgmgr32, imagehlp, sxs, faultrep, glu32)" "WAVE_1191 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1191_s100_adv_pwr_misc.exe
run "wave_1186_dwrite_modern_100 (Wave 1186: DirectWrite 100% 32 modern COM interfaces — Factory4-8, FontFace4-7, PaintReader, ColorGlyphRunEnumerator1, FontSet1-4, FontSetBuilder1-2, FontResource, FontFaceReference1, InMemory/Remote loaders, AsyncResult, Collection2-3, Family2, List2, Fallback1, BitmapRenderTarget2-3, TextFormat3, TextLayout4)" "WAVE_1186 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1186_dwrite_modern_100.exe
run "wave_1193_s99_media_usb_shcore (Wave 1193: Sweep99 D1+D2 Win11 26100 parity — rtworkq, evr, quartz, wmvcore, ksuser, winusb, ninput, shcore)" "WAVE_1193 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1193_s99_media_usb_shcore.exe
run "wave_1189_shell_com_100 (Wave 1189: 100% Shell Objects & Property System COM closure — all 45 remaining interfaces)" "WAVE_1189_SHELL_COM_100 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1189_shell_com_100.exe
run "wave_1194_uia_com_100 (Wave 1194: UI Automation 100% COM closure — 125/125 interfaces, Element2..9, Automation2..6, all 34 pattern wrappers, TextRange2/Array, ProxyFactoryMapping/Entry, EventHandlerGroup + COM event dispatch)" "WAVE_1194 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1194_uia_com_100.exe
run "wave_1195_msctf_tsf_aion2 (Wave 1195: AION 2 UE5 TSF msctf.dll — ContextImpl ITfContextOwnerCompositionServices/ITfContextComposition/ITfContextOwnerServices/ITfInsertAtSelection tear-offs + DocumentMgr::CreateContext ITextStoreACP AdviseSink/UnadviseSink lifecycle)" "WAVE_1195 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1195_msctf_tsf_aion2.exe
run "wave_1196_kb_ntcall_regs_file_opts (Wave 1196: ARC Raiders kb_ntcall non-volatile GP+XMM6-15 guest reload & off-register host rsp + create_file_via_nt FILE_OPEN_FOR_BACKUP_INTENT/FILE_OPEN_NO_RECALL/POSIX_SEMANTICS parity)" "WAVE_1196 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1196_kb_ntcall_regs_file_opts.exe
run "wave_1197_kuser_vm_tail_hide (Wave 1197, Black Ops 4: KUSER_SHARED_DATA 0x7FFE1000..0x7FFF0000 PROT_NONE tail hidden as MEM_FREE, no unaligned 0x7FFED000 MEM_RESERVE sliver)" "WAVE_1197 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1197_kuser_vm_tail_hide.exe
run "wave_1197_kuser_vm_tail_hide native stubs (Wave 1197 under TITANIA_NATIVE_STUBS=1)" "WAVE_1197 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_NATIVE_STUBS=1 TITANIA_STRICT=1 ../titania wave_1197_kuser_vm_tail_hide.exe
run "wave_1197_kuser_vm_tail_hide mapsparse (Wave 1197 under TITANIA_VM_TEST=mapsparse)" "WAVE_1197 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_VM_TEST=mapsparse TITANIA_STRICT=1 ../titania wave_1197_kuser_vm_tail_hide.exe
run "wave_1201_msgbox_caller_code (Wave 1201, AoE3:DE: MessageBox under TITANIA_DEBUG=1 dumps live bytes around up to 3 unique stack callers via process_vm_readv without faulting or consuming adjacent PAGE_GUARD pages)" "WAVE_1201 OK" sh -c "rm -f w1201.log w1201.pe w1201.lo w1201.hi; o=\$(env TITANIA_DEBUG=1 TITANIA_LOG=w1201.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1201_msgbox_caller_code.exe 2>/dev/null | tr -d '\\r'); ok=1; echo \"\$o\" | grep -q '^WAVE_1201 RAN\$' || ok=0; stub=\$(echo \"\$o\" | sed -n 's/^STUB_HEX //p'); [ -n \"\$stub\" ] || ok=0; b1=\$(grep -n 'MessageBox \\[wave1201_pe\\]:' w1201.log | head -1 | cut -d: -f1); b2=\$(grep -n 'MessageBox \\[wave1201_guard_lo\\]:' w1201.log | head -1 | cut -d: -f1); b3=\$(grep -n 'MessageBox \\[wave1201_guard_hi\\]:' w1201.log | head -1 | cut -d: -f1); [ -n \"\$b1\" ] && [ -n \"\$b2\" ] && [ -n \"\$b3\" ] || ok=0; if [ \$ok = 1 ]; then sed -n \"\${b1},\${b2}p\" w1201.log > w1201.pe; sed -n \"\${b2},\${b3}p\" w1201.log > w1201.lo; sed -n \"\${b3},\\\$p\" w1201.log > w1201.hi; grep -qiE '\\]   caller code wave_1201_msgbox_caller_code\\.exe\\+0x[0-9a-f]+ \\[@0x[0-9a-f]+ -0x180\\.\\.\\+0x20\\]:' w1201.pe || ok=0; grep -qE '\\]     0x[0-9a-f]+: [0-9a-f]{64}\$' w1201.pe || ok=0; nc=\$(grep -c '\\]   caller code ' w1201.pe); nu=\$(grep '\\]   caller code ' w1201.pe | sed -n 's/.*\\[@\\(0x[0-9a-f]*\\) .*/\\1/p' | sort -u | wc -l); [ \"\$nc\" -ge 1 ] && [ \"\$nc\" -le 3 ] && [ \"\$nc\" -eq \"\$nu\" ] || ok=0; sed -n 's/.*\\]     0x[0-9a-f]*: //p' w1201.lo | tr -d '\\n' | grep -q \"\$stub\" || ok=0; sed -n 's/.*\\]     0x[0-9a-f]*: //p' w1201.hi | tr -d '\\n' | grep -q \"\$stub\" || ok=0; fi; [ \$ok = 1 ] && echo 'WAVE_1201 OK' || { echo \"\$o\"; tail -c 20000 w1201.log; }; rm -f w1201.log w1201.pe w1201.lo w1201.hi"
run "wave_1200_p3_stubs_rest (Wave 1200: P3 stub burn-down across bluetooth/bthprops/irprops, mscms, odbc32/odbccp32, tapi32, rasapi32 + Win11 26100 parity pins)" "WAVE_1200 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1200_p3_stubs_rest.exe
run "wave_1199_p3_stubs_snmp_net (Wave 1199: 317->0 stubs across snmpapi/wsnmp32/inetmib1/mgmtapi/wsdapi/clusapi/ndfapi/query/mprapi/msports/traffic)" "WAVE_1199 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1199_p3_stubs_snmp_net.exe
run "wave_1202_w21_s101_com (Wave 1202: Win11 26100 sweep101 D1-D4 COM parity — msxml3/6, jscript9, vbscript/jscript, VBScript_RegExp, WshShell, msscript WOW64-only, wbemsvc/fastprox/wbemdisp/wmiutils, msauddecmft/mfksproxy/mfsensorgroup, dsdmo/wdmaud.drv, DirectMusic WOW64-only)" "WAVE_1202 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1202_w21_s101_com.exe
run "wave_1203_w21_ui_com_tail (Wave 1203: Wave #21 sweep101 D5 + sweep102 D9/D10 Win11 26100 parity — BITS, DComp, D2D1/DXVA2 AV, HNetCfg, Shdocvw, Actxprxy, Olepro32, Dispex, MLang2, Location, PDA, CoreMessaging, WUAPI, DevObj, XInputUAP, arch gates)" "WAVE_1203 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1203_w21_ui_com_tail.exe
run "wave_1208_conf_p0_timeouts (Wave 1208: Wine/Win11 P0 timeout/crash fixes — d2d1 Grayscale effect, oleaut32 CreateTypeLibView FindName/GetTypeInfoOfGuid self-deadlock, amstream MediaStreamFilter WaitUntil/GetCurrentStreamTime/send_complete weak sink, wininet REQUEST_FLAGS/InternetReadFileEx dwStructSize)" "WAVE_1208 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1208_conf_p0_timeouts.exe
run "wave_1205_game_diag_dumps (Wave 1205, AoE3:DE + ARC Raiders + BO4: 0xCC entry forward +0..+0x600 dump with PAGE_GUARD safety, x64 ICB cold-branch scanner, VirtualQuery high-VA/exec non-MEM_IMAGE trace budget)" "WAVE_1205 OK" sh -c "rm -f w1205.log w1205.full w1205.grd w1205.prev; o=\$(env TITANIA_DEBUG=2 TITANIA_LOG=w1205.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1205_game_diag_dumps.exe 2>/dev/null | tr -d '\\r'); ok=1; echo \"\$o\" | grep -q '^WAVE_1205 RAN\$' || ok=0; b1=\$(grep -n 'MessageBox \\[wave1205_cc_full\\]:' w1205.log | head -1 | cut -d: -f1); b2=\$(grep -n 'MessageBox \\[wave1205_cc_guard\\]:' w1205.log | head -1 | cut -d: -f1); b3=\$(grep -n 'MessageBox \\[wave1205_prev_guard\\]:' w1205.log | head -1 | cut -d: -f1); [ -n \"\$b1\" ] && [ -n \"\$b2\" ] && [ -n \"\$b3\" ] || ok=0; if [ \$ok = 1 ]; then sed -n \"\${b1},\${b2}p\" w1205.log > w1205.full; sed -n \"\${b2},\${b3}p\" w1205.log > w1205.grd; sed -n \"\${b3},\\\$p\" w1205.log > w1205.prev; grep -qE '\\]   caller code .* \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x600\\]:' w1205.full || ok=0; fhex=\$(sed -n 's/.*\\]     0x[0-9a-f]*: //p' w1205.full | tr -d '\\n'); echo \"\$fhex\" | grep -q 'a0e3d00111223344' || ok=0; echo \"\$fhex\" | grep -q 'a0e3d00255667788' || ok=0; grep -qE '\\]   caller code .* \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x600\\]:' w1205.grd || ok=0; ghex=\$(sed -n 's/.*\\]     0x[0-9a-f]*: //p' w1205.grd | tr -d '\\n'); echo \"\$ghex\" | grep -q 'a0e3600199aabbcc' || ok=0; if echo \"\$o\" | grep -q '^ICB_CHECK 1\$'; then ncb=\$(grep -c '  icb cold-branch site ' w1205.log); [ \"\$ncb\" -ge 2 ] || ok=0; grep -q 'b8 fe ca 05 12 85 d2 0f 85' w1205.log || ok=0; grep -q 'b8 be ba 05 12 e9' w1205.log || ok=0; fi; rwa=\$(echo \"\$o\" | sed -n 's/^RW_AFTER //p'); rwx=\$(echo \"\$o\" | sed -n 's/^RWX_PG //p'); hirw=\$(echo \"\$o\" | sed -n 's/^HI_RW //p'); [ -n \"\$rwa\" ] && [ -n \"\$rwx\" ] || ok=0; grep -qi \"VirtualQuery(p=.*base=\$rwa,\" w1205.log && ok=0; grep -qi \"VirtualQuery(p=.*base=\$rwx,\" w1205.log || ok=0; if [ -n \"\$hirw\" ]; then grep -qi \"VirtualQuery(p=.*base=\$hirw,\" w1205.log || ok=0; fi; fi; [ \$ok = 1 ] && echo 'WAVE_1205 OK' || { echo \"\$o\"; tail -c 30000 w1205.log; }; rm -f w1205.log w1205.full w1205.grd w1205.prev"
run "wave_1207_conf_p0_crashes (Wave 1207: Wine/Win11 26100 P0 conformance crashes & parity — dwrite InMemoryFontFileLoader/FontSetBuilder/FontFaceReference1, scrrun BuildPath/GetBaseName/DriveExists/TextStream, crypt32 MS root policy)" "WAVE_1207 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1207_conf_p0_crashes.exe
run "wave_1206_conf_regressions (Wave 1206: Win11 26100 conformance regressions — RtlFormatMessage overflow stop_limit, ReadConsoleA/W oversize probe, GetDiskFreeSpace empty, System font + Rebar header, ODBC DM dispatch, RichEdit 1.0 wrap/Enter, mspatcha error parity, PEB ProcessParameters heap packing, XAudio2 2.8 single IID)" "WAVE_1206 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1206_conf_regressions.exe
run "wave_1210_diag_callee_global (Wave 1210, AoE3:DE + ARC Raiders: 0xCC caller bool-callee dump with PAGE_GUARD safety, x64 ICB back-to-back cold branches + RIP-global value & writer scan)" "WAVE_1210 OK" sh -c "rm -f w1210.log; o=\$(env TITANIA_DEBUG=1 TITANIA_LOG=w1210.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1210_diag_callee_global.exe 2>/dev/null | tr -d '\\r'); ok=1; echo \"\$o\" | grep -q '^WAVE_1210 RAN\$' || ok=0; grep -q 'MessageBox \\[wave1210_bool_callee\\]:' w1210.log || ok=0; if echo \"\$o\" | grep -q '^X64_CHECK 1\$'; then nbc=\$(grep -cE '\\]   caller bool-callee .* \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x800\\]:' w1210.log); [ \"\$nbc\" -eq 2 ] || ok=0; bhex=\$(sed -n 's/.*\\]     0x[0-9a-f]*: //p' w1210.log | tr -d '\\n'); echo \"\$bhex\" | grep -q 'c1ca11ee1210aa55' || ok=0; echo \"\$bhex\" | grep -q 'c1ca11ee1210bb66' || ok=0; echo \"\$bhex\" | grep -q 'c2ca11ee1210cc77' || ok=0; ncb=\$(grep -c '  icb cold-branch site ' w1210.log); [ \"\$ncb\" -ge 2 ] || ok=0; grep -qiE '  icb global 0x[0-9a-f]+ \\(wave_1210_diag_callee_global\\.exe\\+0x[0-9a-f]+\\) = 0x5a\$' w1210.log || ok=0; grep -qiE '  icb global 0x[0-9a-f]+ \\(wave_1210_diag_callee_global\\.exe\\+0x[0-9a-f]+\\) = 0x1210deadbeef0042\$' w1210.log || ok=0; ngw=\$(grep -c '  icb global-writer ' w1210.log); [ \"\$ngw\" -ge 2 ] || ok=0; grep -q 'b8 77 77 10 12' w1210.log || ok=0; fi; [ \$ok = 1 ] && echo 'WAVE_1210 OK' || { echo \"\$o\"; tail -c 30000 w1210.log; }; rm -f w1210.log"
run "wave_1209_host_vma_hide (Wave 1209, Black Ops 4: lock-free tt_vm_unhide_range, 9 internal runtime mmap hides, host VMA filters for shared/special-ino/non-PE/anon-exec/stack)" "WAVE_1209 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1209_host_vma_hide.exe
run "wave_1209_host_vma_hide mapsparse (Wave 1209 under TITANIA_VM_TEST=mapsparse)" "WAVE_1209 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_VM_TEST=mapsparse TITANIA_STRICT=1 ../titania wave_1209_host_vma_hide.exe
run "wave_1209_host_vma_hide native stubs (Wave 1209 under TITANIA_NATIVE_STUBS=1)" "WAVE_1209 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_NATIVE_STUBS=1 TITANIA_STRICT=1 ../titania wave_1209_host_vma_hide.exe
run "wave_1209_host_vma_hide exec trace budget (Wave 1209 under TITANIA_DEBUG=2: high-VA RW queries cannot starve PAGE_EXECUTE* logging)" "WAVE_1209_TRACE OK" sh -c "rm -f w1209.log; o=\$(env WAVE_1209_TRACE_BUDGET=1 TITANIA_DEBUG=2 TITANIA_LOG=w1209.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1209_host_vma_hide.exe 2>/dev/null | tr -d '\\r'); ok=1; echo \"\$o\" | grep -q '^WAVE_1209 OK\$' || ok=0; ep=\$(echo \"\$o\" | sed -n 's/^EXEC_PG //p'); [ -n \"\$ep\" ] || ok=0; [ \$ok = 1 ] && grep -qi \"VirtualQuery(p=.*base=\$ep,\" w1209.log || ok=0; [ \$ok = 1 ] && echo 'WAVE_1209_TRACE OK' || { echo \"\$o\"; tail -c 10000 w1209.log; }; rm -f w1209.log"
run "wave_1213_w22_s104_p3 (Wave 1213: Wave #22 sweep104 P3 Win11 26100 parity — netapi32 NetValidateName, dnsapi DnsQueryConfig, websocket/dbgeng NULL AV, newdev WOW64, tdh TdhLoadManifest, comdlg32 GetFileTitle, ninput default units, esent MaxSessions=126)" "WAVE_1213 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1213_w22_s104_p3.exe
run "wave_1212_w22_s103_ras_tapi (Wave 1212: Wave #22 sweep103 Win11 26100 parity — rasapi32, tapi32, odbc32/odbccp32, mscms, bthprops.cpl, nddeapi)" "WAVE_1212 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1212_w22_s103_ras_tapi.exe
run "wave_1214_debug_flight_recorder (Wave 1214: TITANIA_DEBUG=1 per-thread flight-recorder failure & direct-syscall ring buffers across 15k cap, MessageBox/non-zero ExitProcess caller-code dump, and no-debug safety)" "WAVE_1214 OK" sh -c "rm -f w1214_mb.log w1214_cap.log w1214_exit.log; ok=1; o0=\$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_MSGBOX_AUTO=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1214_debug_flight_recorder.exe msgbox 2>/dev/null | tr -d '\\r'); echo \"\$o0\" | grep -q '^WAVE_1214 RAN\$' || ok=0; o1=\$(env TITANIA_DEBUG=1 TITANIA_MSGBOX_AUTO=1 TITANIA_LOG=w1214_mb.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1214_debug_flight_recorder.exe msgbox 2>/dev/null | tr -d '\\r'); echo \"\$o1\" | grep -q '^WAVE_1214 RAN\$' || ok=0; grep -q 'flight-recorder (MessageBox,' w1214_mb.log || ok=0; grep -q '  fr-fail #[0-9]*: dll:no_such_1214.dll ' w1214_mb.log || ok=0; grep -qi '  fr-fail #[0-9]*: sym:.*!NoSuchSym1214 ' w1214_mb.log || ok=0; grep -q '  fr-fail #[0-9]*: com:{12141214-1214-1214-1214-deadbeef1214} -> 0x80040154 (REGDB_E_CLASSNOTREG) ' w1214_mb.log || ok=0; grep -q '  fr-fail #[0-9]*: winrt:NoSuchWinRT1214.Class -> 0x80040154 (REGDB_E_CLASSNOTREG) ' w1214_mb.log || ok=0; grep -q '  fr-fail #[0-9]*: procinfo:cls=9999 ' w1214_mb.log || ok=0; if echo \"\$o1\" | grep -q '^X64_CHECK 1\$'; then grep -q '  fr-sys #[0-9]*: 0xf (NtClose) args=(0x1214cafe,' w1214_mb.log || ok=0; o2=\$(env TITANIA_DEBUG=1 TITANIA_TRACE_SYSCALLS=1 TITANIA_MSGBOX_AUTO=1 TITANIA_LOG=w1214_cap.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1214_debug_flight_recorder.exe cap 2>/dev/null | tr -d '\\r'); echo \"\$o2\" | grep -q '^WAVE_1214 RAN\$' || ok=0; grep -q 'syscall: trace limit (15000) reached' w1214_cap.log || ok=0; grep -q '  fr-sys #[0-9]*: 0xf (NtClose) args=(0x12143a9c,' w1214_cap.log || ok=0; fi; env TITANIA_DEBUG=1 TITANIA_LOG=w1214_exit.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1214_debug_flight_recorder.exe exit7 >/dev/null 2>&1; ec=\$?; [ \"\$ec\" -eq 7 ] || ok=0; grep -qiE '\\]   caller code wave_1214_debug_flight_recorder\\.exe\\+0x[0-9a-f]+ ' w1214_exit.log || ok=0; grep -q 'flight-recorder (ExitProcess,' w1214_exit.log || ok=0; grep -q '  fr-fail #[0-9]*: dll:no_such_exit_1214.dll ' w1214_exit.log || ok=0; if echo \"\$o1\" | grep -q '^X64_CHECK 1\$'; then grep -q '  fr-sys #[0-9]*: 0xf (NtClose) args=(0x1214e707,' w1214_exit.log || ok=0; fi; [ \$ok = 1 ] && echo 'WAVE_1214 OK' || { echo \"o0=\$o0 o1=\$o1 ec=\$ec\"; tail -c 10000 w1214_mb.log w1214_exit.log w1214_cap.log 2>/dev/null; }; rm -f w1214_mb.log w1214_cap.log w1214_exit.log"
run "wave_1211_w22_s103_snmp_net (Wave 1211: Wave #22 sweep103 Win11 26100 parity — wsdapi HttpAddress/HttpMessageParameters/builtin ns/empty URI, snmpapi AnsiToUnicode/UnicodeToAnsi order+AV, wsnmp32 hostname check, inetmib1 GET/GETNEXT, clusapi AV/enum/notify, traffic Loopback enum, ndfapi HRESULTs, msports ComDB AV/BYTES, query E_NOTIMPL/exports, mprapi 12B/errors/exports)" "WAVE_1211 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1211_w22_s103_snmp_net.exe
run "wave_1218_w23_s105_ui_sat (Wave 1218: Wave #23 sweep105 D1/D5 Win11 26100 parity — gdi32 DPtoLP half-away-from-zero inverse translation, shell32 PathCleanupSpec PCS_REMOVEDCHAR, rtutils TraceDeregister/TracePutsEx/RouterGetErrorString, msdrm DRMGetClientVersion, urlmon FindMimeFromData read-only pBuffer AV)" "WAVE_1218 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1218_w23_s105_ui_sat.exe
run "wave_1216_p3_nobuiltin_b (Wave 1216: P3 no-builtin Batch 2 — slbcsp, sccbase, gpkcsp, netcfgx, pwrshplugin, wuaueng, dxtrans, wlanui, dsquery, sas, wpc)" "WAVE_1216 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1216_p3_nobuiltin_b.exe
run "wave_1215_p3_nobuiltin_a (Wave 1215: 5 new isolated P3 builtins — wdscore, regapi, feclient, drmclien, odbcbcp: all 270 exports & stateful lifecycles)" "WAVE_1215 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1215_p3_nobuiltin_a.exe
run "wave_1221_mt_flight_callee2 (Wave 1221, BO4 + AoE3:DE: multi-thread lock-free flight recorder dumping exited worker failures/syscalls, x64 3-level bool-callee3 +0x800 window with PAGE_GUARD safety, FindFirstFileW caller chain)" "WAVE_1221 OK" sh -c "rm -f w1221.log w1221_find.log; ok=1; o0=\$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_MSGBOX_AUTO=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1221_mt_flight_callee2.exe 2>/dev/null | tr -d '\\r'); echo \"\$o0\" | grep -q '^WAVE_1221 RAN\$' || ok=0; o1=\$(env TITANIA_DEBUG=1 TITANIA_MSGBOX_AUTO=1 TITANIA_LOG=w1221.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1221_mt_flight_callee2.exe 2>/dev/null | tr -d '\\r'); echo \"\$o1\" | grep -q '^WAVE_1221 RAN\$' || ok=0; grep -q 'flight-recorder (MessageBox,' w1221.log || ok=0; grep -qE '  flight-recorder \\(other tid=[0-9]+, fails=[1-9][0-9]*, syscalls=' w1221.log || ok=0; grep -q '    fr-fail #[0-9]*: dll:no_such_worker_1221\\.dll ' w1221.log || ok=0; if echo \"\$o1\" | grep -q '^X64_CHECK 1\$'; then grep -q '    fr-sys #[0-9]*: 0xf (NtClose) args=(0x1221beef,' w1221.log || ok=0; nbc1=\$(grep -cE '\\]   caller bool-callee .* \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x800\\]:' w1221.log); [ \"\$nbc1\" -eq 1 ] || ok=0; nbc2=\$(grep -cE '\\]   caller bool-callee2 .* \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x800\\]:' w1221.log); [ \"\$nbc2\" -eq 2 ] || ok=0; nbc3=\$(grep -cE '\\]   caller bool-callee3 .* \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x800\\]:' w1221.log); [ \"\$nbc3\" -eq 1 ] || ok=0; bhex=\$(sed -n 's/.*\\]     0x[0-9a-f]*: //p' w1221.log | tr -d '\\n'); echo \"\$bhex\" | grep -q 'c12210007800aa11' || ok=0; echo \"\$bhex\" | grep -q 'c2221a007800bb22' || ok=0; echo \"\$bhex\" | grep -q 'c2221b00e000cc33' || ok=0; echo \"\$bhex\" | grep -q 'c3221c002000dd44' || ok=0; fi; o2=\$(env TITANIA_DEBUG=2 TITANIA_LOG=w1221_find.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1221_mt_flight_callee2.exe find 2>/dev/null | tr -d '\\r'); echo \"\$o2\" | grep -q '^WAVE_1221 RAN\$' || ok=0; grep -qiE 'FindFirstFileW\\(no_such_1221_\\*\\.xml\\) no match .* from wave_1221_mt_flight_callee2\\.exe\\+0x[0-9a-f]+( \\[.*\\])?\$' w1221_find.log || ok=0; grep -qiE 'FindFirstFileW\\(wave_1221_mt_flight_callee2\\.exe\\) -> wave_1221_mt_flight_callee2\\.exe from wave_1221_mt_flight_callee2\\.exe\\+0x[0-9a-f]+( \\[.*\\])?\$' w1221_find.log || ok=0; [ \$ok = 1 ] && echo 'WAVE_1221 OK' || { echo \"o0=\$o0 o1=\$o1 o2=\$o2\"; tail -c 25000 w1221.log w1221_find.log 2>/dev/null; }; rm -f w1221.log w1221_find.log"
run "wave_1217_wineism_ntdll_sec_k32 (Wave 1217: Win11 26100 Wineism burn-down in ntdll/secur32/kernel32 — NtCreate/Open/DuplicateToken out-handle untouched, metadata-only pipe non-listening + overlapped server non-signaled, NtQueryDirectoryFile regular-file IOSB, NtAllocateVirtualMemory zb=20 TOP_DOWN, Schannel TLS 1.0/1.1 disabled + SCH_CRED_V3 + ApplyControlToken order, CON TRUNCATE_EXISTING, VerifyConsoleIoHandle, GetConsoleFontSize, ImageDynamicallyRelocated)" "WAVE_1217 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1217_wineism_ntdll_sec_k32.exe
run "wave_1220_p3_nobuiltin_c (Wave 1220: final 2 P3 no-builtin DLLs — chakra 156+4 & npptools 60: JSRT engine, MemProtectHeap, RecyclerNativeHeap, NPP Blobs/filters/NmHeap/events)" "WAVE_1220 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1220_p3_nobuiltin_c.exe
run "wave_1219_peb_crossproc_teb_flags (Wave 1219: PEB.CrossProcessFlags ProcessInitializing/ProcessUsingVEH/ProcessUsingVCH/ProcessInJob, PEB.BitField.IsImageDynamicallyRelocated, TEB.SameTebFlags InitialThread/RanProcessInit/InDebugPrint/HasFiberData)" "WAVE_1219 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1219_peb_crossproc_teb_flags.exe
run "wave_1223_wineism_ui_com (Wave 1223: Win11 26100 Wineism burn-down in oleaut32/gdi32/ddraw/shell32/jscript/user32 — VARIANT_UserMarshal zero-pad, fr-FR VarParseNumFromStr NBSP/NNBSP, x64 DispCallFunc VT_BOOL/VT_VARIANT, GetClipRgn/GetRandomRgn NULL hrgn, CloseMetaFile OBJ_METADC, printer GetDeviceGammaRamp NO_ERROR, ddraw GetDC Vista+ formats & HARDWAREONLY HEL caps, FolderItems2 E_NOINTERFACE, IFolderView pre-window & SetCurrentViewMode, ExtractAssociatedIcon imageres.dll, jscript9legacy ChangeType/OnEnterScript, CF_DIBV5->CF_DIB, modal DialogBoxParam error, empty TrackPopupMenuEx, SPI_SETMOUSE/SPI_GETSCREENSAVEACTIVE, GetRawInputBuffer GetMessageTime)" "WAVE_1223 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1223_wineism_ui_com.exe
run "wave_1222_w23_s105_core (Wave 1222: Win11 26100 sweep105 core parity + sweep106 InitOnceComplete/RtlRunOnceComplete alignment — RtlUnicodeStringToInteger empty/odd, RtlGetFullPathName_UEx small-buf STATUS_SUCCESS, RtlFormatMessage IgnoreInserts !s!, RtlRunOnceComplete/InitOnceExecuteOnce STATUS_INVALID_PARAMETER_3, Schannel SECPKG_CRED_BOTH, LsaLookupAuthenticationPackage 0xFFFFFFFF, SymGetSearchPathW small-buf empty+TRUE, builtin kernel32 AddressOfEntryPoint, GetDiskFreeSpaceW volume ERROR_PATH_NOT_FOUND)" "WAVE_1222 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1222_w23_s105_core.exe
run "wave_1225_wineism_tail (Wave 1225: Win11 26100 Wineism burn-down in advapi32/comctl32/crypt32/dbghelp/msvcrt/ole32 — PP_KEYSET_SEC_DESCR ERROR_INVALID_PARAMETER, v6 ImageList_Add palette preservation, Str_GetPtrA/W n=0 clear & incl-NUL count, CertGetPublicKeyLength RSA NTE_BAD_LEN, SymLoadModuleExW SLMFLAG_NO_SYMBOLS PE TimeDateStamp, setlocale portuguese-brazil NULL, remote HBITMAP_UserSize +4 pad)" "WAVE_1225 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1225_wineism_tail.exe
run "wave_1226_w24_s107_p3 (Wave 1226: Win11 26100 sweep107 P3 parity — chakra out-param/holes/DataView/JsRunScript(NULL), wdscore aliases/dwType=4/diag/log/blackboard/seq, regapi CloseServer/WinStation/UserConfig, feclient EFS/EDP, odbcbcp dbprtype(167)/bcp_batch(NULL))" "WAVE_1226 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1226_w24_s107_p3.exe
run "wave_1227_w24_s108_p3 (Wave 1227: Win11 26100 sweep108 parity — dxtrans DllEnumClassObjects/DXLinearInterpolate/DXDither, netcfgx CLASS_E_CLASSNOTAVAILABLE/NetPropPageProvider AV, wlanui AV/0xE, dsquery DCO/OpenQueryWindow, pwrshplugin NULL parity, RtlRunOnce/InitOnce STATUS_INVALID_PARAMETER_2/3 & NULL pending AV)" "WAVE_1227 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1227_w24_s108_p3.exe
run "wave_1229_peb_post_process_init (Wave 1229, ARC Raiders: PEB->PostProcessInitRoutine invoked after EXE TLS callbacks outside loader lock while ProcessInitializing is still set, without clearing PEB slot, and SEH-safe flag clear)" "WAVE_1229 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1229_peb_post_process_init.exe
run "wave_1230_heap_peb_antidebug (Wave 1230: Win11 26100 _HEAP header prefix on ProcessHeap/private heaps, PEB->ProcessHeaps dynamic sync >16 heaps, debug heap flags under DEBUG_PROCESS, TEB.CurrentLocale, KUSER_SHARED_DATA.TimeZoneId, gdi32!pGdiSharedHandleTable)" "WAVE_1230 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1230_heap_peb_antidebug.exe
run "wave_1228_aoe4_veh_flood_perf (Wave 1228: AoE IV #UD VEH flood perf — 96 distinct #UD sites across 3 threads, concurrent Add/Remove VEH + self/double-remove + sibling remove + >32 heap snapshot + PEB ProcessUsingVEH cleanup)" "WAVE_1228 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1228_aoe4_veh_flood_perf.exe
run "wave_1228_aoe4_veh_flood_perf: TITANIA_DEBUG=2 per-ExceptionCode burst cap (96 #UD sites x 80 rounds <= 32 dispatches, < 128 KiB log, distinct & unhandled exceptions unfiltered)" "WAVE_1228 DEBUG OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DEBUG=2 ../titania wave_1228_aoe4_veh_flood_perf.exe --debug-check
run "wave_1224_p3_zero_empty (Wave 1224: final 10 empty P3 builtin DLLs — adsldpc 175, d3d8thk 56, msdelta 15, svrapi 20+1, olethk32 14, inseng 7+5, ieproxy, qmgrprxy, schedsvc, wevtsvc)" "WAVE_1224 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1224_p3_zero_empty.exe
run "wave_1232_p2p3_safety_nt_out (Wave 1232: P0 lock-held guest probes/writes in odbc32/snmp_net_ext/p3_kernel_sat/rasapi32/mscms/tapi32, P1 tt::AppCall guest callbacks across 17 DLLs, P1 all 14 Nt* syscalls preserve *out sentinel on failure while probing bad *out -> STATUS_ACCESS_VIOLATION)" "WAVE_1232 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1232_p2p3_safety_nt_out.exe
run "wave_1231_ldr_mem_pe_diag (Wave 1231: PEB/TEB/LDR guest MEM_COMMIT metadata, builtin PE EntryPoint/DIR_IMPORT/u32 .pdata/i386 .data RW/mscoree+taskschd+stub_pe parity, and TITANIA_DEBUG CreateFileW ring + FindFirstFileW chain + flight-recorder crowding fix)" "WAVE_1231 OK" sh -c "rm -f w1231_exit.log w1231_mb.log; ok=1; o0=\$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1231_ldr_mem_pe_diag.exe 2>/dev/null | tr -d '\\r'); echo \"\$o0\" | grep -q '^WAVE_1231 OK\$' || ok=0; o1=\$(env TITANIA_DEBUG=1 TITANIA_LOG=w1231_exit.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1231_ldr_mem_pe_diag.exe diag 2>/dev/null | tr -d '\\r'); ec=\$?; [ \"\$ec\" -eq 9 ] || ok=0; grep -q 'recent-CreateFileW (ExitProcess,' w1231_exit.log || ok=0; grep -q 'wave1231_probe_file_' w1231_exit.log || ok=0; grep -qE 'FindFirstFileW\\(.*wave1231_no_such_.*\\[.*wave_1231_ldr_mem_pe_diag\\.exe\\+0x' w1231_exit.log || ok=0; if echo \"\$o1\" | grep -q '^X64_CHECK 1\$'; then grep -q '0x1231cafe' w1231_exit.log || ok=0; fi; o2=\$(env TITANIA_DEBUG=1 TITANIA_MSGBOX_AUTO=1 TITANIA_LOG=w1231_mb.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1231_ldr_mem_pe_diag.exe diag-mb 2>/dev/null | tr -d '\\r'); echo \"\$o2\" | grep -q '^WAVE_1231_DIAG_MB RAN\$' || ok=0; grep -q 'recent-CreateFileW (MessageBox,' w1231_mb.log || ok=0; grep -q 'wave1231_probe_file_' w1231_mb.log || ok=0; [ \$ok = 1 ] && echo 'WAVE_1231 OK' || { echo \"o0=\$o0 o1=\$o1 o2=\$o2 ec=\$ec\"; tail -n 60 w1231_exit.log w1231_mb.log 2>/dev/null; }; rm -f w1231_exit.log w1231_mb.log"
run "wave_1233_hotpath_perf_debug (Wave 1233: lazy APC SEH unwind, page-clamped #DE safe read, O(1) tt_vm_file_is_mapped, dcomp_copy_in probe)" "WAVE_1233 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1233_hotpath_perf_debug.exe
run "wave_1233_hotpath_perf_debug: TITANIA_DEBUG=2 bounded stderr (VirtualProtect exec, CreateWindow leak+cap, ShowWindow, BCryptOpenAlgorithmProvider, COM)" "WAVE_1233 DEBUG OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DEBUG=2 ../titania wave_1233_hotpath_perf_debug.exe --debug-check
run "wave_1234_vk_resize_suboptimal (Wave 1234, AoE IV fullscreen resize: local Vulkan swapchain reports VK_SUBOPTIMAL_KHR on AcquireNextImage/2, QueuePresent+pResults, GetSwapchainStatus after resize; VK_SUCCESS after recreate & when minimized/0x0)" "WAVE_1234 OK" ${NO_VK:+skip="WAVE_1234 SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1234_vk_resize_suboptimal.exe
run "wave_1235_ldr_lifecycle_hooks (Wave 1235: static DllMain lpvReserved, main-thread APC drain, SKIP_THREAD_ATTACH static TLS, ShutdownInProgress+reentrant LdrShutdownProcess, LdrShutdownThread FLS split, DDAG/Flags lifecycle, x64 LdrInitializeThunk/RtlUserThreadStart/BaseThreadInitThunk hooks, ntdll .data MEM_IMAGE PEB globals & forged-RA code-0 dump)" "WAVE_1235 OK" sh -c "rm -f w1235_forged.log; ok=1; o0=\$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1235_ldr_lifecycle_hooks.exe 2>/dev/null | tr -d '\\r'); echo \"\$o0\" | grep -q '^WAVE_1235 OK\$' || ok=0; o1=\$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1235_ldr_lifecycle_hooks.exe shutdown 2>/dev/null | tr -d '\\r'); ec1=\$?; [ \"\$ec1\" -eq 0 ] && echo \"\$o1\" | grep -q '^W1235_SD_FLS_OK\$' || ok=0; o2=\$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1235_ldr_lifecycle_hooks.exe ldr-shutdown 2>/dev/null | tr -d '\\r'); ec2=\$?; [ \"\$ec2\" -eq 0 ] && echo \"\$o2\" | grep -q '^W1235_SD_FLS_OK\$' && echo \"\$o2\" | grep -q '^W1235_LDR_SD_OK\$' || ok=0; env TITANIA_DEBUG=1 TITANIA_LOG=w1235_forged.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1235_ldr_lifecycle_hooks.exe forged-exit >/dev/null 2>&1; ec3=\$?; [ \"\$ec3\" -eq 0 ] || ok=0; grep -q 'recent-CreateFileW (NtTerminateProcess,' w1235_forged.log || ok=0; grep -q 'wave1235_forged_probe_file' w1235_forged.log || ok=0; grep -q 'caller code' w1235_forged.log || ok=0; [ \$ok = 1 ] && echo 'WAVE_1235 OK' || { echo \"o0=\$o0 o1=\$o1 ec1=\$ec1 o2=\$o2 ec2=\$ec2 ec3=\$ec3\"; tail -n 60 w1235_forged.log 2>/dev/null; }; rm -f w1235_forged.log"
run "wave_1236_kb_ntinfo_hook (Wave 1236, ARC Raiders: kernelbase!kb_ntcall IAT + Win32 NtQuery/SetInformationProcess/Thread hook routing with LdrFindEntryForAddress -> kernelbase.dll)" "WAVE_1236 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1236_kb_ntinfo_hook.exe
run "wave_1236_kb_ntinfo_hook diag (Wave 1236 under TITANIA_DEBUG=2: NtProtectVirtualMemory ntdll hook-target resolution & x64 ICB writer-ptr/writer-ref diagnostics)" "WAVE_1236_DIAG OK" sh -c "rm -f w1236.log; o=\$(env TITANIA_DEBUG=2 TITANIA_LOG=w1236.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1236_kb_ntinfo_hook.exe --diag-check 2>/dev/null | tr -d '\\r'); ok=1; echo \"\$o\" | grep -q '^WAVE_1236 OK\$' || ok=0; grep -qiE 'NtProtectVirtualMemory\\(ntdll:.*nearest=NtSetInformationProcess\\+0(x0)? hook=.*wave_1236_kb_ntinfo_hook\\.exe\\+0x[0-9a-f]+' w1236.log || ok=0; if echo \"\$o\" | grep -q '^X64_DIAG 1\$'; then grep -qiE 'icb writer-ptr .*\\[\\+0x20\\] = 0x[0-9a-f]+ \\(kernelbase\\.dll\\+0x0\\)' w1236.log || ok=0; grep -qiE 'icb writer-ref 0x[0-9a-f]+ \\(wave_1236_kb_ntinfo_hook\\.exe\\+0x[0-9a-f]+\\) ->' w1236.log || ok=0; grep -q 'ba bb aa 36 12' w1236.log || ok=0; fi; [ \$ok = 1 ] && echo 'WAVE_1236_DIAG OK' || { echo \"\$o\"; tail -n 80 w1236.log 2>/dev/null; }; rm -f w1236.log"
run "wave_1238_ntdll_internal_qip (Wave 1238, ARC Raiders/AoE IV: in-ntdll tt_ntdll_call5 NtQueryInformationProcess routing for RtlEncodePointer/Remote/process_attach with LdrFindEntryForAddress -> ntdll.dll + WorkingSetWatchEx NO_MORE_ENTRIES)" "WAVE_1238 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1238_ntdll_internal_qip.exe
run "wave_1239_w25_s109_p3 (Wave 1239: Win11 26100 Wave #25 sweep109 parity for adsldpc, d3d8thk, msdelta, olethk32, inseng, ieproxy, qmgrprxy)" "WAVE_1239 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1239_w25_s109_p3.exe
run "wave_1237_conf_core_reg (Wave 1237: 9 core conformance regressions — loader FLS/shutdown/CS, module search/LdrLoadDll, heap vblk/fixed/walk/realloc, pipe NOWAIT pending-read, compobj SxS/PS/urlmon, advpack LDID cleanup, threadpool wait/cancel, pathcch MAX_PATH/drive, virtual SEC_FILE view size)" "WAVE_1237 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1237_conf_core_reg.exe
run "wave_1240_kb_rdata_diag_v2 (Wave 1240: kernelbase.dll DIR_IAT + non-IAT .rdata disk-vs-memory parity & comprehensive TITANIA_DEBUG=2 forensics — PE-header off<0x1000 filter, deduped 10-frame FindFirstFileW, 128-slot flight recorder + reg-open fail + cls=17 deprioritization, NtCreateFile/MapView/Find cross-thread open ring, MapViewOfFile filename+prot, NtReadFile >=64KiB, VEH handler+regs disposition, VirtualProtect exec buf, stack-hex, x64 bool-callee4 + indirect reg/rip call)" "WAVE_1240_ALL OK" sh -c "rm -f w1240.log; ok=1; o0=\$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1240_kb_rdata_diag_v2.exe 2>/dev/null | tr -d '\\r'); echo \"\$o0\" | grep -q '^WAVE_1240 OK\$' || ok=0; o1=\$(env TITANIA_DEBUG=2 TITANIA_MSGBOX_AUTO=1 TITANIA_LOG=w1240.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1240_kb_rdata_diag_v2.exe diag 2>/dev/null | tr -d '\\r'); echo \"\$o1\" | grep -q '^WAVE_1240_DIAG RAN\$' || ok=0; fff=\$(grep 'FindFirstFileW(wave1240_no_such_chain_' w1240.log | head -n 1); [ -n \"\$fff\" ] || ok=0; echo \"\$fff\" | grep -qiE 'wave_1240_kb_rdata_diag_v2\\.exe\\+0x(0|[0-9a-f]{1,3})([^0-9a-f]|\$)' && ok=0; nf=\$(echo \"\$fff\" | grep -oE 'wave_1240_kb_rdata_diag_v2\\.exe\\+0x[0-9a-f]+' | wc -l); [ \"\$nf\" -ge 6 ] || ok=0; grep -q 'MapViewOfFile -> .*prot=0x.*file=.*wave1240_backing_probe\\.bin' w1240.log || ok=0; grep -q 'NtReadFile(len=0x100000, info=0x100000, st=0x00000000, file=.*wave1240_backing_probe\\.bin)' w1240.log || ok=0; grep -qE 'VEH 0xc0000096 at .*handler=wave_1240_kb_rdata_diag_v2\\.exe\\+0x[0-9a-f]+ -> disp=-1 \\(CONTINUE_EXECUTION\\) (Rip|Eip)=0x.* (rax|eax)=0x' w1240.log || ok=0; grep -q '  vp buf 0x.*\\[+0\\.\\.+0x200\\]:' w1240.log || ok=0; grep -q 'deadbabe1240aa55' w1240.log || ok=0; grep -q 'cafe124099887766' w1240.log || ok=0; grep -q 'w1240_t69_missing\\.dll' w1240.log || ok=0; grep -q 'reg-open:Software\\\\Wave1240NoSuchKey' w1240.log || ok=0; grep -q 'reg-val:Wave1240NoValueW' w1240.log || ok=0; grep -q 'reg-val:Wave1240NoValueA' w1240.log || ok=0; grep -q 'recent-CreateFileW (MessageBox, tid=.*, count=0, other_threads=' w1240.log || ok=0; grep -q 'ntopen #' w1240.log || ok=0; grep -q 'map #' w1240.log || ok=0; grep -q 'find-err #' w1240.log || ok=0; grep -q 'wave1240_ntcf_only\\.bin' w1240.log || ok=0; grep -q '  stack-hex rsp \\[@0x' w1240.log || ok=0; mb_stk=\$(grep 'MessageBox caller stack' w1240.log | head -n 1); echo \"\$mb_stk\" | grep -qiE 'wave_1240_kb_rdata_diag_v2\\.exe\\+0x(0|[0-9a-f]{1,3})([^0-9a-f]|\$)' && ok=0; if echo \"\$o1\" | grep -q '^X64_CHECK 1\$'; then grep -qE '\\]   caller bool-callee4 .* \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x800\\]:' w1240.log || ok=0; grep -q 'c41240deadbeef44' w1240.log || ok=0; grep -q 'caller indirect-bool-call .*call \\[rax+0x360\\]' w1240.log || ok=0; grep -qE 'caller indirect-bool-call .*call \\[rip\\+0x[0-9a-f]+\\] \\(slot 0x[0-9a-f]+ -> 0x[0-9a-f]+' w1240.log || ok=0; fi; [ \$ok = 1 ] && echo 'WAVE_1240_ALL OK' || { echo \"o0=\$o0 o1=\$o1 nf=\$nf fff=\$fff\"; tail -n 100 w1240.log 2>/dev/null; }; rm -f w1240.log"
run "wave_1241_w25_s110_core (Wave 1241: Win11 26100 Wave #25 sweep110 parity — heap/PEB, LDR Flags/LoadReason, SKIP_THREAD_ATTACH TLS, 14 Nt* out-ptr syscalls, GetProcessAffinityMask AV, Winsock OF_GET_BYTE)" "WAVE_1241 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1241_w25_s110_core.exe
run "wave_1246_ntqobj_file_overflow (Wave 1246: NtQueryObject ObjectNameInformation FILE_OBJECT STATUS_BUFFER_OVERFLOW on x64+i386)" "WAVE_1246 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1246_ntqobj_file_overflow.exe
run "wave_1244_conf_comctl_mid (Wave 1244: Win11 26100 conformance burn-down — gdi32, mpr, msi, nsi, wic dds, dssenh, msacm32, dmloader, wldap32, comctl32 treeview/combobox/listview)" "WAVE_1244 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1244_conf_comctl_mid.exe
run "wave_1245_sax_file_url (Wave 1245, AoE3:DE: ISAXXMLReader/IVBSAXXMLReader::parseURL file: URL normalization, xmldecl/encoding, FILE_SHARE_WRITE, and IXMLDOMDocument/IXMLDocument/FileProtocol siblings)" "WAVE_1245 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1245_sax_file_url.exe
run "wave_1242_conf_user32 (Wave 1242: Win11 26100 user32 conformance burn-down — ScheduleDispatchNotification, SPI foreground lock/font smoothing DWORD/orientation, AdjustWindowRectExForDpi subsystem border, EnumDisplaySettings small dmSize, CreateWindowEx MINMAXINFO clamping, xproc scroll & RealGetWindowClass, class atoms/ActCtx versioning/user32 hinst, InternalGetWindowIcon copy, GetWindowWord USERDATA, minimize/maximize placement, SetFocus parent activation, DefWindowProc WM_PRINT, PrintWindow, 64 MiB WM_COPYDATA)" "WAVE_1242 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1242_conf_user32.exe
run "wave_1243_conf_k32_ntdll (Wave 1243: kernel32 & ntdll Win11 26100 conformance burndown — locale sortHandle/GUID, volume mount reparse/path/info, CreateSymbolicLinkW, custom/raw reparse points, ntdll:file SYNCHRONIZE/EA/mapped-delete/rename/fsinfo, ntdll:om OA/zero-access/symlinks/QueryDir/QueryObj/Dup/pipe/mailslot)" "WAVE_1243 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1243_conf_k32_ntdll.exe
run "wave_1249_bo4_diag_hooks (Wave 1249: BO4 TITANIA_DEBUG>=1 diagnostics — trace_vp_exec head+tail+multi-frame code across PAGE_NOACCESS boundary, VEH-pre + VEH-NtContinue on x64+i386, NtTerminateProcess self-exit 32-entry stack-hex + caller code)" "WAVE_1249_ALL OK" sh -c "rm -f w1249.log w1249_0.log; ok=1; o0=\$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1249_0.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1249_bo4_diag_hooks.exe 2>/dev/null | tr -d '\\r'); echo \"\$o0\" | grep -q '^WAVE_1249 OK\$' || ok=0; [ ! -s w1249_0.log ] || ok=0; o1=\$(env TITANIA_DEBUG=1 TITANIA_LOG=w1249.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1249_bo4_diag_hooks.exe diag 2>/dev/null | tr -d '\\r'); echo \"\$o1\" | grep -q '^WAVE_1249_DIAG OK\$' || ok=0; grep -q '  vp buf 0x.*\\[+0\\.\\.+0x200\\]:' w1249.log || ok=0; grep -q 'dead1249aabbccdd' w1249.log || ok=0; grep -q '  vp tail 0x.*\\[+0xe00\\.\\.+0x1000\\]:' w1249.log || ok=0; grep -q 'cafe1249eeff1122' w1249.log || ok=0; grep -qE '  vp code\\[1\\] .* \\[-0x80\\.\\.\\+0x40\\]: [0-9a-f]{384}\$' w1249.log || ok=0; grep -qE 'VEH-pre code=0xc0000096 pc=0x.* fn=0x.* \\(wave_1249_bo4_diag_hooks\\.exe\\+0x[0-9a-f]+\\) .*bytes\\[32\\]=[0-9a-f]{64}\$' w1249.log || ok=0; grep -qE 'VEH-pre code=0xc000001d pc=0x.* fn=0x.* \\(wave_1249_bo4_diag_hooks\\.exe\\+0x[0-9a-f]+\\) .*bytes\\[32\\]=[0-9a-f]{64}\$' w1249.log || ok=0; grep -qE 'VEH-NtContinue (rip|eip)=0x.* \\(wave_1249_bo4_diag_hooks\\.exe\\+0x[0-9a-f]+\\) (rsp|esp)=0x.* (rax|eax)=0x12490001 (rcx|ecx)=0x12490002 (rdx|edx)=0x12490003 (rbx|ebx)=0x12490004 code\\[64\\]=[0-9a-f]{128}\$' w1249.log || ok=0; grep -q 'NtTerminateProcess(.*, 0) from ' w1249.log || ok=0; grep -qE '  stack-hex rsp \\[@0x[0-9a-f]+ \\+0\\.\\.\\+0x(100|80)\\]:' w1249.log || ok=0; grep -qE '  caller code wave_1249_bo4_diag_hooks\\.exe\\+0x[0-9a-f]+ \\[@0x' w1249.log || ok=0; [ \$ok = 1 ] && echo 'WAVE_1249_ALL OK' || { echo \"o0=\$o0 o1=\$o1\"; cat w1249_0.log w1249.log 2>/dev/null; }; rm -f w1249.log w1249_0.log"
run "wave_1247_path_url_unify (Wave 1247: unified canonical file: URL parsing across oleaut32, urlmon, shlwapi, cryptnet, dshow, mf, wmvcore, inseng, shdocvw, wpcap, winsqlite3)" "WAVE_1247 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1247_path_url_unify.exe
run "wave_1250_kbd_klid (Wave 1250: Windows 11 26100 regional KLID/HKL parity for at/au/za + bounded TITANIA_DEBUG=1 keyboard diagnostics)" "WAVE_1250_ALL OK" sh -c '
    ok=1
    o0=$(env -u XKB_DEFAULT_RULES -u XKB_DEFAULT_MODEL -u XKB_DEFAULT_VARIANT -u XKB_DEFAULT_OPTIONS WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server XKB_DEFAULT_LAYOUT=at,au,za TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_DEBUG=0 ../titania wave_1250_kbd_klid.exe 2>&1)
    echo "$o0" | tr -d "\015" | grep -q "^WAVE_1250 OK$" || ok=0
    echo "$o0" | grep -qE "kbdlayout: install_keymap|user32: (key_deliver|MapVirtualKey|GetKeyboardLayout|GetKeyNameText|ToUnicode)" && ok=0
    o1=$(env -u XKB_DEFAULT_RULES -u XKB_DEFAULT_MODEL -u XKB_DEFAULT_VARIANT -u XKB_DEFAULT_OPTIONS WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server XKB_DEFAULT_LAYOUT=at,au,za TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_DEBUG=1 ../titania wave_1250_kbd_klid.exe 2>w1250_$$.log)
    echo "$o1" | tr -d "\015" | grep -q "^WAVE_1250 OK$" || ok=0
    grep -q "kbdlayout: install_keymap .*ng=3" w1250_$$.log || ok=0
    grep -q "lang=0x0C07 klid=00000407" w1250_$$.log || ok=0
    grep -q "lang=0x0C09 klid=00000409" w1250_$$.log || ok=0
    grep -q "lang=0x1C09 klid=00000409" w1250_$$.log || ok=0
    [ "$(grep -c "user32: key_deliver " w1250_$$.log)" -eq 64 ] || ok=0
    [ "$(grep -c "user32: MapVirtualKey(" w1250_$$.log)" -eq 32 ] || ok=0
    [ "$(grep -c "user32: GetKeyboardLayout" w1250_$$.log)" -eq 32 ] || ok=0
    [ "$(grep -c "user32: GetKeyNameText(" w1250_$$.log)" -eq 32 ] || ok=0
    [ "$(grep -c "user32: ToUnicode(" w1250_$$.log)" -eq 32 ] || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1250_ALL OK"; else echo "o0=$o0 o1=$o1"; tail -n 60 w1250_$$.log; fi
    rm -f w1250_$$.log
'
run "wave_1248_path_core_win11 (Wave 1248: core Win32/NT file path parsing & resolution Win11 26100 parity — resolve_ci UTF-8 expansion & >255B, tt_name_eq symmetry, \\\\?\\ vs //?/ verbatim, \\??\\ verbatim NtOpenFile/NtQueryAttributesFile, \\\\.\\ local-device & \\\\?\\NUL, current-drive rooted \\foo, UNC ERROR_BAD_NETPATH, whitespace/pure-dot normalization, ADS/invalid-char APIs, SetCurrentDirectoryW \\\\?\\, //./pipe/*, SearchPathW >8192 PATH, 8.3 GetShortPathName/GetLongPathName)" "WAVE_1248 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1248_path_core_win11.exe
run "wave_1251_bdo_freeze_fixes (Wave 1251: core recursive mutex no-suspend regions, dynamic nostop refresh, VEH rwlock no-suspend, sync lock_slow tt_ns_blocked, Vulkan wait-present guards)" "WAVE_1251 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1251_bdo_freeze_fixes.exe
run_serial "wave_1253_bo4_sigint_diag (Wave 1253: BO4/AoE3 TITANIA_DEBUG>=1 — VEH-cont on EXCEPTION_CONTINUE_EXECUTION, widened vp code[0] [-0x580..+0x40] across page boundaries, SIGINT stop-time thread stack dump preserving 0xC000013A and console handlers)" "WAVE_1253_ALL OK" bash -c '
    set -m
    rm -f w1253_0.log w1253_1.log w1253_sig.log w1253_gui.log w1253_con.log w1253_gui.ready w1253_con.ready
    ok=1
    o0=$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1253_0.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1253_bo4_sigint_diag.exe 2>/dev/null | tr -d "\r")
    echo "$o0" | grep -q "^WAVE_1253 OK$" || ok=0
    [ ! -s w1253_0.log ] || ok=0
    o1=$(env TITANIA_DEBUG=1 TITANIA_LOG=w1253_1.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1253_bo4_sigint_diag.exe 2>/dev/null | tr -d "\r")
    echo "$o1" | grep -q "^WAVE_1253 OK$" || ok=0
    grep -qE "VEH-cont code=0xc0000096 orig_pc=0x.* -> (rip|eip)=0x.* \(wave_1253_bo4_sigint_diag\.exe\+0x[0-9a-f]+\) (rsp|esp)=0x.* (rax|eax)=0x12530001 (rcx|ecx)=0x12530002 (rdx|edx)=0x12530003 (rbx|ebx)=0x12530004 code\[64\]=[0-9a-f]{128}$" w1253_1.log || ok=0
    grep -qE "VEH-cont code=0xc000001d orig_pc=0x.* -> (rip|eip)=0x.* \(wave_1253_bo4_sigint_diag\.exe\+0x[0-9a-f]+\) (rsp|esp)=0x.* (rax|eax)=0x12530001 (rcx|ecx)=0x12530002 (rdx|edx)=0x12530003 (rbx|ebx)=0x12530004 code\[64\]=[0-9a-f]{128}$" w1253_1.log || ok=0
    grep -qE "  vp code\[0\] wave_1253_bo4_sigint_diag\.exe\+0x[0-9a-f]+ \[-0x580\.\.\+0x40\] \(1472 bytes @0x[0-9a-f]+\):" w1253_1.log || ok=0
    grep -qE "    0x[0-9a-f]+: [0-9a-f]{1024}$" w1253_1.log || ok=0
    grep -qE "  vp code\[1\] wave_1253_bo4_sigint_diag\.exe\+0x[0-9a-f]+ \[-0x80\.\.\+0x40\]: [0-9a-f]{384}$" w1253_1.log || ok=0
    grep -qE "  vp code\[0\] 0x[0-9a-f]+ \[-0x3[07]\.\.\+0x40\]: [0-9a-f]+$" w1253_1.log || ok=0
    o2=$(env TITANIA_DEBUG=1 TITANIA_LOG=w1253_sig.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1253_bo4_sigint_diag.exe sigint-parent 2>/dev/null | tr -d "\r")
    echo "$o2" | grep -q "^WAVE_1253_SIGINT_PARENT OK$" || ok=0
    grep -q "SIGINT: thread stacks" w1253_sig.log || ok=0
    env TITANIA_DEBUG=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1253_bo4_sigint_diag.exe gui-hang w1253_gui.ready </dev/null >w1253_gui.log 2>&1 & p=$!
    i=0; while [ ! -e w1253_gui.ready ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
    kill -INT $p; wait $p; r_gui=$?
    [ "$r_gui" = 130 ] || ok=0
    grep -q "SIGINT: thread stacks" w1253_gui.log || ok=0
    env TITANIA_DEBUG=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1253_bo4_sigint_diag.exe con-handler w1253_con.ready </dev/null >w1253_con.log 2>&1 & p=$!
    i=0; while [ ! -e w1253_con.ready ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
    kill -INT $p; wait $p; r_con=$?
    [ "$r_con" = 42 ] || ok=0
    grep -q "SIGINT: thread stacks" w1253_con.log && ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1253_ALL OK"; else echo "o0=$o0 o1=$o1 o2=$o2 r_gui=$r_gui r_con=$r_con"; cat w1253_0.log w1253_1.log w1253_sig.log w1253_gui.log w1253_con.log 2>/dev/null; fi
    rm -f w1253_0.log w1253_1.log w1253_sig.log w1253_gui.log w1253_con.log w1253_gui.ready w1253_con.ready
'
run "wave_1252_path_reg_winrt (Wave 1252: kernel32:path SetSearchPathMode/SearchPathW ActCtx/DOS83/LdrGetDllPath, WinRT Windows.Foundation.Uri, Registry SID_Classes/consecutive-backslash/leading-backslash/RegCreateKeyEx-NULL/NtOpenKeyEx-BACKUP_RESTORE)" "WAVE_1252 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1252_path_reg_winrt.exe
run "wave_1254_arc_ov_diag (Wave 1254: ARC Raiders TITANIA_DEBUG>=1 overlapped-I/O diagnostics — rw_nt_ov, nt_io_done, ov_res with separate poll/wait caps, silent under TITANIA_DEBUG=0)" "WAVE_1254_ALL OK" sh -c '
    rm -f w1254_0_$$.log w1254_1_$$.log
    ok=1
    o0=$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1254_0_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1254_arc_ov_diag.exe 2>/dev/null | tr -d "\015")
    echo "$o0" | grep -q "^WAVE_1254 OK$" || ok=0
    [ ! -s w1254_0_$$.log ] || ok=0
    o1=$(env TITANIA_DEBUG=1 TITANIA_LOG=w1254_1_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1254_arc_ov_diag.exe 2>/dev/null | tr -d "\015")
    echo "$o1" | grep -q "^WAVE_1254 OK$" || ok=0
    grep -qE "rw_nt_ov: R h=0x[0-9a-f]+ ov=0x[0-9a-f]+ hEvent=0x[0-9a-f]+ off=0x10 len=32 -> st=0x[0-9a-f]+ int=0x[0-9a-f]+ high=[0-9]+" w1254_1_$$.log || ok=0
    grep -qE "nt_io_done: iosb=0x[0-9a-f]+ ctx=0x[0-9a-f]+ st=0x0 bytes=32 ev=0x[0-9a-f]+ port=0x[0-9a-f]+" w1254_1_$$.log || ok=0
    grep -qE "ov_res: h=0x[0-9a-f]+ \(type=1\) ov=0x[0-9a-f]+ hEvent=0x[0-9a-f]+ wait=4294967295 always=0 int_in=0x[0-9a-f]+ -> ret=1 n=32 int_out=0x0 gle=0" w1254_1_$$.log || ok=0
    grep -qE "ov_res: h=0x[0-9a-f]+ \(type=1\) ov=0x[0-9a-f]+ hEvent=0x[0-9a-f]+ wait=1000 always=1 int_in=0x0 -> ret=1 n=32 int_out=0x0 gle=0" w1254_1_$$.log || ok=0
    [ "$(grep -c "ov_res: .* wait=0 " w1254_1_$$.log)" -eq 32 ] || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1254_ALL OK"; else echo "o0=$o0 o1=$o1"; cat w1254_0_$$.log w1254_1_$$.log 2>/dev/null; fi
    rm -f w1254_0_$$.log w1254_1_$$.log
'
run "wave_1255_farever_text_input (Wave 1255: gate Wayland text-input-v3 off plain game windows, enable on EDIT/RichEdit/caret/explicit Imm opt-in)" "WAVE_1255_FAREVER_TEXT_INPUT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_1255_farever_text_input.exe
run "wave_1256_misc_tail_fixes (Wave 1256: GetDIBits DDB bit-depth validation, ApiSetQueryApiSetPresenceEx NULL AV, TabControl TCM_SETMINTABWIDTH SYSTEM_FONT)" "WAVE_1256 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_HEADLESS=1 TITANIA_STRICT=1 ../titania wave_1256_misc_tail_fixes.exe
run "wave_1257_unify_probe_utf (Wave 1257: unified guest_probe.h page-boundary/unmapped probes & str_conv.h UTF-8/UTF-16 surrogate pairs)" "WAVE_1257 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1257_unify_probe_utf.exe
run "wave_1258_unify_time_crc_pe (Wave 1258: unified CRC32, FILETIME epoch math, and bounds-checked PE header helpers)" "WAVE_1258_UNIFY_TIME_CRC_PE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1258_unify_time_crc_pe.exe
run "wave_1259_unify_guid_b64 (Wave 1259: unified src/util/guid.h, src/util/base64.h, and Batch-1 leftover CRC32/FILETIME migrations)" "WAVE_1259_UNIFY_GUID_B64 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1259_unify_guid_b64.exe
run "wave_1260_unify_util_polish (Wave 1260: unified src/util/ascii.h, src/util/endian.h, and final probe/str_conv stragglers)" "WAVE_1260_UNIFY_UTIL_POLISH OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1260_unify_util_polish.exe
run_serial "wave_1261_arc_ov_grace (Wave 1261: ARC Raiders GetOverlappedResult/WSAGetOverlappedResult post-SetEvent ov->Internal grace + Win11 pending conformance + AoE3 duplicate SIGINT/SIGTERM debug stack dump)" "WAVE_1261_ALL OK" bash -c '
    set -m
    rm -f w1261_int_$$.log w1261_term_$$.log w1261_int_$$.ready w1261_term_$$.ready
    ok=1
    o0=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1261_arc_ov_grace.exe 2>/dev/null | tr -d "\r")
    echo "$o0" | grep -q "^WAVE_1261_ARC_OV_GRACE OK$" || ok=0
    env TITANIA_DEBUG=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1261_arc_ov_grace.exe gui-hang w1261_int_$$.ready </dev/null >w1261_int_$$.log 2>&1 & p=$!
    i=0; while [ ! -e w1261_int_$$.ready ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
    t1=$(date +%s%3N)
    kill -INT $p; sleep 0.02; kill -INT $p 2>/dev/null; wait $p; r_int=$?
    t2=$(date +%s%3N); dt_int=$((t2 - t1))
    [ "$r_int" = 130 ] && [ "$dt_int" -ge 150 ] && grep -q "SIGINT: thread stacks" w1261_int_$$.log || ok=0
    env TITANIA_DEBUG=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1261_arc_ov_grace.exe gui-hang w1261_term_$$.ready </dev/null >w1261_term_$$.log 2>&1 & p=$!
    i=0; while [ ! -e w1261_term_$$.ready ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i+1)); done
    t1=$(date +%s%3N)
    kill -TERM $p; sleep 0.02; kill -TERM $p 2>/dev/null; wait $p; r_term=$?
    t2=$(date +%s%3N); dt_term=$((t2 - t1))
    [ "$r_term" = 143 ] && [ "$dt_term" -ge 150 ] && grep -q "SIGTERM: thread stacks" w1261_term_$$.log || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1261_ALL OK"; else echo "o0=$o0 r_int=$r_int dt_int=$dt_int r_term=$r_term dt_term=$dt_term"; cat w1261_int_$$.log w1261_term_$$.log 2>/dev/null; fi
    rm -f w1261_int_$$.log w1261_term_$$.log w1261_int_$$.ready w1261_term_$$.ready
'
run "wave_1262_vp_recent_sleep_diag (Wave 1262: TITANIA_DEBUG>=1 trace_vp_exec recent-sleep ring, last-2 distinct guest sleep-code, and TEB-bounded frame-hex; zero overhead/log when TITANIA_DEBUG=0)" "WAVE_1262_ALL OK" sh -c '
    rm -f w1262_0_$$.log w1262_1_$$.log
    ok=1
    o0=$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1262_0_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1262_vp_recent_sleep_diag.exe 2>/dev/null | tr -d "\015")
    echo "$o0" | grep -q "^WAVE_1262 OK$" || ok=0
    [ ! -s w1262_0_$$.log ] || ok=0
    o1=$(env TITANIA_DEBUG=1 TITANIA_LOG=w1262_1_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1262_vp_recent_sleep_diag.exe 2>/dev/null | tr -d "\015")
    echo "$o1" | grep -q "^WAVE_1262 OK$" || ok=0
    grep -qE "  vp recent-sleep\[0\]: wave_1262_vp_recent_sleep_diag\.exe\+0x[0-9a-f]+ ms=1$" w1262_1_$$.log || ok=0
    grep -qE "  vp recent-sleep\[1\]: wave_1262_vp_recent_sleep_diag\.exe\+0x[0-9a-f]+ ms=3 x2$" w1262_1_$$.log || ok=0
    sc0=$(grep -E "  vp sleep-code\[0\] wave_1262_vp_recent_sleep_diag\.exe\+0x[0-9a-f]+ \[-0x80\.\.\+0x40\]: [0-9a-f]{384}$" w1262_1_$$.log | head -n 1)
    sc1=$(grep -E "  vp sleep-code\[1\] wave_1262_vp_recent_sleep_diag\.exe\+0x[0-9a-f]+ \[-0x80\.\.\+0x40\]: [0-9a-f]{384}$" w1262_1_$$.log | head -n 1)
    [ -n "$sc0" ] && [ -n "$sc1" ] || ok=0
    pc0=$(echo "$sc0" | grep -oE "wave_1262_vp_recent_sleep_diag\.exe\+0x[0-9a-f]+")
    pc1=$(echo "$sc1" | grep -oE "wave_1262_vp_recent_sleep_diag\.exe\+0x[0-9a-f]+")
    [ -n "$pc0" ] && [ -n "$pc1" ] && [ "$pc0" != "$pc1" ] || ok=0
    grep -qE "  vp frame-hex sp=0x[0-9a-f]+.* \[\+0\.\.\+0x[0-9a-f]+\]:$" w1262_1_$$.log || ok=0
    awk "/  vp frame-hex /{f=1;next} f && /    0x[0-9a-f]+: /{sub(/.*: /,\"\"); printf \"%s\",\$0; next} f{exit}" w1262_1_$$.log | grep -q "ffeeddccbbaa6212" || ok=0
    grep -qE "  vp recent-sleep\[7\]: 0x[0-9a-f]+ ms=0$" w1262_1_$$.log || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1262_ALL OK"; else echo "o0=$o0 o1=$o1 pc0=$pc0 pc1=$pc1"; cat w1262_0_$$.log w1262_1_$$.log 2>/dev/null; fi
    rm -f w1262_0_$$.log w1262_1_$$.log
'
run "wave_1263_sax_pos_linear (Wave 1263, AoE3:DE: SAXXMLReader60/30 O(N) SaxParseCtx::pos_at line-start cache + exact ISAXLocator CRLF/UTF-8/CDATA/comment parity)" "WAVE_1263 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1263_sax_pos_linear.exe
run "wave_1264_steam_svc_exit (Wave 1264: --builtin steam exits promptly with Session-0 user-installed services, services.exe sends SHUTDOWN/STOP and kills stragglers on session end, Session-1 grandchild still waited for)" "WAVE_1264_ALL OK" sh -c '
    P=$(mktemp -d) || exit 1
    ok=1
    dead() { for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done; return 1; }
    o1=$(timeout 15 env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania --builtin steam -- "$PWD/wave_1264_steam_svc_exit.exe" start-svc "C:\\w1264" 2>"$P/e1.log")
    r1=$?
    o1=$(printf "%s\n" "$o1" | tr -d "\015")
    [ "$r1" = 0 ] && echo "$o1" | grep -q "^START_SVC OK$" || { echo "FAIL part1: r1=$r1 o1=$o1"; cat "$P/e1.log"; ok=0; }
    flock -w 20 "$P/services/svchost.lock" true || { echo "FAIL: svchost.lock not released"; ok=0; }
    flock -n "$P/services/services.lock" true || { echo "FAIL: services.lock still held"; ok=0; }
    read p_shut p_stop p_stub < "$P/drive_c/w1264/pids.txt" 2>/dev/null || ok=0
    [ -n "$p_shut" ] && [ -n "$p_stop" ] && [ -n "$p_stub" ] || { echo "FAIL: missing pids.txt"; ok=0; }
    grep -qx "ctrl=5" "$P/drive_c/w1264/shutdown.log" 2>/dev/null || { echo "FAIL: shutdown.log=$(cat "$P/drive_c/w1264/shutdown.log" 2>/dev/null)"; ok=0; }
    grep -qx "ctrl=1" "$P/drive_c/w1264/stoponly.log" 2>/dev/null || { echo "FAIL: stoponly.log=$(cat "$P/drive_c/w1264/stoponly.log" 2>/dev/null)"; ok=0; }
    for sp in $p_shut $p_stop $p_stub; do dead "$sp" || { echo "FAIL: service pid $sp still alive"; ok=0; }; done
    o2=$(timeout 15 env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania --builtin steam -- "$PWD/wave_1264_steam_svc_exit.exe" spawn-gc "C:\\w1264" 2>"$P/e2.log")
    r2=$?
    o2=$(printf "%s\n" "$o2" | tr -d "\015")
    [ "$r2" = 7 ] && echo "$o2" | grep -q "^SPAWN_GC OK$" && grep -qx "GC_DONE" "$P/drive_c/w1264/gc.ok" 2>/dev/null || { echo "FAIL part2: r2=$r2 o2=$o2 gc=$(cat "$P/drive_c/w1264/gc.ok" 2>/dev/null)"; cat "$P/e2.log"; ok=0; }
    flock -w 20 "$P/services/svchost.lock" true 2>/dev/null
    rm -rf "$P"
    [ "$ok" = 1 ] && echo "WAVE_1264_ALL OK"
    [ "$ok" = 1 ]
'
run "wave_1265_vp_jmp_chain_diag (Wave 1265/1267: TITANIA_DEBUG>=1 trace_vp_exec jmp/jcc chain, x64 RIP-rel + movabs indirect-jmp arms + distinct[1] + PAGE_GUARD safety; zero log when TITANIA_DEBUG=0)" "WAVE_1265_ALL OK" sh -c '
    rm -f w1265_0_$$.log w1265_1_$$.log
    ok=1
    o0=$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1265_0_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1265_vp_jmp_chain_diag.exe 2>/dev/null | tr -d "\015")
    echo "$o0" | grep -qE "^WAVE_1265 OK (x64|i386)$" || ok=0
    [ ! -s w1265_0_$$.log ] || ok=0
    o1=$(env TITANIA_DEBUG=1 TITANIA_LOG=w1265_1_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1265_vp_jmp_chain_diag.exe 2>/dev/null | tr -d "\015")
    echo "$o1" | grep -qE "^WAVE_1265 OK (x64|i386)$" || ok=0
    grep -qE "  vp sleep-chain\[0\] hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 6 B\): 90e9(ea|ef)000000 -> jmp 0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[0\] hop\[1\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 11 B\): 90b8e9ebc3908b0424eb35 -> jmp 0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[0\] hop\[2\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 5 B\): 83c8017410 -> jcc taken=0x[0-9a-f]+ \(0x[0-9a-f]+\) fall=0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[0\] hop\[3\] 0x[0-9a-f]+ \(0x[0-9a-f]+, (5|3) B\): (4883c428c3|c20400)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[0\] hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 4 B\): 31c07405 -> jcc taken=0x[0-9a-f]+ \(0x[0-9a-f]+\) fall=0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[0\] hop\[1\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 5 B\): e9f7ffffff -> jmp 0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[0\] br\[0\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, (5|3) B\): (4883c428c3|c20400)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[1\] hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 3 B\): 90eb04 -> jmp 0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
    grep -qE "  vp sleep-chain\[1\] hop\[1\] 0x[0-9a-f]+ \(0x[0-9a-f]+, (5|3) B\): (4883c428c3|c20400)$" w1265_1_$$.log || ok=0
    if echo "$o1" | grep -q "^WAVE_1265 OK x64$"; then
        grep -qE "  vp sleep-chain\[0\] hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 46 B\): 488b05[0-9a-f]+ rip\[0x[0-9a-f]+\]=0x1122334455667788$" w1265_1_$$.log || ok=0
        if grep -q "dead0000beef0001" w1265_1_$$.log; then ok=0; fi
        grep -qE "  vp sleep-chain\[0\] hop\[1\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 4 B\): ff6424f8$" w1265_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[0\] br\[0\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 8 B\): 90904883c4205dc3$" w1265_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[0\] br\[1\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 3 B\): 90eb04 -> jmp 0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[0\] br\[1\] d=1 hop\[1\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 6 B\): 4883c4205dc3$" w1265_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[0\] hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 48 B\): 488b05[0-9a-f]+c3 rip\[0x[0-9a-f]+\]=0x[0-9a-f]+\(kernel32\.dll\+0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[0\] br\[0\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 16 B\): 5048b9[0-9a-f]+48890c24c3$" w1265_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[0\] br\[1\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 8 B\): 9090904883c428c3$" w1265_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[0\] br\[2\] d=2 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 6 B\): 904883c428c3$" w1265_1_$$.log || ok=0
        grep -qE "  vp enumwin-chain hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 19 B\): 488b05[0-9a-f]+4885c07410 -> jcc taken=0x[0-9a-f]+ \(0x[0-9a-f]+\) fall=0x[0-9a-f]+ \(0x[0-9a-f]+\) rip\[0x[0-9a-f]+\]=0x[0-9a-f]+->\[0x7,0xcafebabe\] rip\[0x[0-9a-f]+\]=0x[0-9a-f]+$" w1265_1_$$.log || ok=0
        if grep -qiE "dead1234|beef5678" w1265_1_$$.log; then ok=0; fi
        grep -qE "  vp enumwin-chain hop\[1\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 5 B\): 4883c428c3$" w1265_1_$$.log || ok=0
        grep -qE "  vp enumwin-chain br\[0\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 6 B\): 904883c428c3$" w1265_1_$$.log || ok=0
    else
        grep -qE "  vp sleep-chain\[0\] hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 5 B\): 9090c20400$" w1265_1_$$.log || ok=0
        grep -qE "  vp enumwin-chain hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 5 B\): 83c8017410 -> jcc taken=0x[0-9a-f]+ \(0x[0-9a-f]+\) fall=0x[0-9a-f]+ \(0x[0-9a-f]+\)$" w1265_1_$$.log || ok=0
        grep -qE "  vp enumwin-chain hop\[1\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 1 B\): c3$" w1265_1_$$.log || ok=0
        grep -qE "  vp enumwin-chain br\[0\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 2 B\): 90c3$" w1265_1_$$.log || ok=0
    fi
    grep -qE "  vp recent-sleep\[0\]: 0x[0-9a-f]+ ms=2$" w1265_1_$$.log || ok=0
    grep -qE "  vp recent-sleep\[1\]: 0x[0-9a-f]+ ms=1 x12$" w1265_1_$$.log || ok=0
    if grep -q "  vp sleep-chain\[0\] hop\[4\]" w1265_1_$$.log; then ok=0; fi
    if [ "$ok" = 1 ]; then echo "WAVE_1265_ALL OK"; else echo "o0=$o0 o1=$o1"; cat w1265_0_$$.log w1265_1_$$.log 2>/dev/null; fi
    rm -f w1265_0_$$.log w1265_1_$$.log
'
run "wave_1266_wmi_storage_dg (Wave 1266: WMI DeviceGuard, Storage MSFT_Partition/MSFT_PhysicalDisk, Win32_PageFileUsage, honest Win32_Tpm)" "WAVE_1266_WMI_STORAGE_DG OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1266_wmi_storage_dg.exe
run "wave_1268_quad_data_parsers (Wave 1268: 6 O(N^2) data/parser sibling fixes — ESENT cached order/seek, MSXML dom_gen NodeList/AttrMap, WinRT JsonObject index, ScriptDispatchObj/Dictionary index, httpapi rx_pos chunked, prntvpt bounded colon scan)" "WAVE_1268 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1268_quad_data_parsers.exe
run "wave_1269_quad_ui_controls (Wave 1269: O(N) Win32 EDIT, RichEdit, TreeView, IDWriteTextLayout, ListView icon-view parity & speed)" "WAVE_1269 OK" ../titania wave_1269_quad_ui_controls.exe
run "wave_1272_diskdev_vol_open (Wave 1272: volume RW open, storage/volume IOCTLs, USN/write denial, Steam Language registry key)" "WAVE_1272_DISKDEV_VOL_OPEN OK" sh -c '
    d=$(mktemp -d)
    trap "rm -rf \"$d\"" EXIT
    mkdir -p "$d/steam/legacycompat" "$d/pfx"
    out=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx" STEAM_COMPAT_CLIENT_INSTALL_PATH="$d/steam" SteamAppId=1808500 \
        TITANIA_UI_LANGUAGE=en-US ../titania wave_1272_diskdev_vol_open.exe) || { echo "$out"; exit 1; }
    env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx" STEAM_COMPAT_CLIENT_INSTALL_PATH="$d/steam" SteamAppId=1808500 \
        TITANIA_UI_LANGUAGE=de-DE ../titania wave_1272_diskdev_vol_open.exe --check-lang german --set-french || exit 1
    env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx" STEAM_COMPAT_CLIENT_INSTALL_PATH="$d/steam" SteamAppId=1808500 \
        TITANIA_UI_LANGUAGE=en-US ../titania wave_1272_diskdev_vol_open.exe --check-lang french || exit 1
    printf "%s\n" "$out"
'
run "wave_1271_zero_cost_logging (Wave 1271: zero stderr with TITANIA_DEBUG unset across Sleep(0)/DwmEnableMMCSS/WSASend/WSARecv/RtlDebugPrintTimes/RtlAssert2/CveEventWrite/DelayLoadFailureHook, trace preserved with TITANIA_DEBUG=1, TITANIA_RELAY=0/empty disables relay)" "WAVE_1271 OK" sh -c '
    rm -f w1271_err_$$.log w1271_dbg_$$.log w1271_r0_$$.log w1271_re_$$.log w1271_r1_$$.log
    ok=1
    o0=$(env -u TITANIA_DEBUG -u TITANIA_RELAY -u TITANIA_MILESTONES -u TITANIA_LOG WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1271_zero_cost_logging.exe 2>w1271_err_$$.log | tr -d "\r")
    printf "%s\n" "$o0" | grep -q "^WAVE_1271_BODY OK$" || ok=0
    [ ! -s w1271_err_$$.log ] || ok=0
    o1=$(env -u TITANIA_RELAY -u TITANIA_MILESTONES -u TITANIA_LOG TITANIA_DEBUG=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1271_zero_cost_logging.exe 2>w1271_dbg_$$.log | tr -d "\r")
    printf "%s\n" "$o1" | grep -q "^WAVE_1271_BODY OK$" || ok=0
    grep -q "DwmEnableMMCSS" w1271_dbg_$$.log || ok=0
    grep -q "RtlDebugPrintTimes:" w1271_dbg_$$.log || ok=0
    grep -q "RtlAssert: w1271_expr" w1271_dbg_$$.log || ok=0
    grep -q "VERIFIER STOP 0x1271" w1271_dbg_$$.log || ok=0
    grep -q "CveEventWrite: CVE-2026-1271" w1271_dbg_$$.log || ok=0
    grep -q "delay load failed: nonexistent_w1271.dll!MissingProc" w1271_dbg_$$.log || ok=0
    env TITANIA_LOG=w1271_r0_$$.log TITANIA_RELAY=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ../titania wave_1271_zero_cost_logging.exe fastfail >/dev/null 2>&1
    grep -q "__fastfail(0x00000007)" w1271_r0_$$.log || ok=0
    if grep -q "relay, this thread" w1271_r0_$$.log; then ok=0; fi
    env TITANIA_LOG=w1271_re_$$.log TITANIA_RELAY= WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ../titania wave_1271_zero_cost_logging.exe fastfail >/dev/null 2>&1
    grep -q "__fastfail(0x00000007)" w1271_re_$$.log || ok=0
    if grep -q "relay, this thread" w1271_re_$$.log; then ok=0; fi
    env TITANIA_LOG=w1271_r1_$$.log TITANIA_RELAY=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ../titania wave_1271_zero_cost_logging.exe fastfail >/dev/null 2>&1
    grep -q "__fastfail(0x00000007)" w1271_r1_$$.log || ok=0
    grep -q "relay, this thread" w1271_r1_$$.log || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1271 OK"; else echo "o0=$o0 o1=$o1"; head -n 40 w1271_err_$$.log w1271_dbg_$$.log w1271_r0_$$.log w1271_re_$$.log w1271_r1_$$.log; fi
    rm -f w1271_err_$$.log w1271_dbg_$$.log w1271_r0_$$.log w1271_re_$$.log w1271_r1_$$.log
'
run "wave_1274_ioctl_steam_sibs (Wave 1274: NtFsControlFile/NtDeviceIoControlFile Event+APC+IOCP sync completions, DeviceIoControl OVERLAPPED BUFFER_OVERFLOW, Steam Universe/ActiveUser/RunningAppID/Apps + win_steam Language parity)" "WAVE_1274_IOCTL_STEAM_SIBS OK" sh -c '
    d=$(mktemp -d "$PWD/w1274_XXXXXX")
    trap "rm -rf \"$d\"" EXIT
    mkdir -p "$d/steam/legacycompat" "$d/pfx1" "$d/pfx2"
    out=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx1" STEAM_COMPAT_CLIENT_INSTALL_PATH="$d/steam" SteamAppId=1808500 \
        TITANIA_UI_LANGUAGE=en-US ../titania wave_1274_ioctl_steam_sibs.exe) || { echo "$out"; exit 1; }
    env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx1" STEAM_COMPAT_CLIENT_INSTALL_PATH="$d/steam" SteamAppId=1808500 \
        TITANIA_UI_LANGUAGE=en-US ../titania wave_1274_ioctl_steam_sibs.exe --steam-check 1808500 english 0 || exit 1
    env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx1" STEAM_COMPAT_CLIENT_INSTALL_PATH="$d/steam" STEAM_COMPAT_APP_ID=440 \
        TITANIA_UI_LANGUAGE=en-US ../titania --builtin steam -- wave_1274_ioctl_steam_sibs.exe --steam-check 440 english 0 || exit 1
    env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx1" ../titania wave_1274_ioctl_steam_sibs.exe --steam-check-stopped 440 || exit 1
    env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx2" ../titania wave_1274_ioctl_steam_sibs.exe --steam-preset-win || exit 1
    env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 \
        TITANIA_PREFIX="$d/pfx2" STEAM_COMPAT_CLIENT_INSTALL_PATH="$d/steam" SteamAppId=730 \
        TITANIA_UI_LANGUAGE=de-DE ../titania wave_1274_ioctl_steam_sibs.exe --steam-check 730 german 123456 --win-steam || exit 1
    printf "%s\n" "$out"
'
run "wave_1275_ncrypt_pcp_stub (Wave 1275: Microsoft Platform Crypto Provider lightweight Proton-matching stub + KSP isolation)" "WAVE_1275_NCRYPT_PCP_STUB OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1275_ncrypt_pcp_stub.exe
run "wave_1276_bo4_antidebug_parity (Wave 1276: CONTEXT_DEBUG_REGISTERS LBR/DebugControl zeroing, QIP cls=7/30/31 rights & NULL probe order, QSI cls=11 & System PID 4 HandleCount)" "WAVE_1276_BO4_ANTIDEBUG_PARITY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1276_bo4_antidebug_parity.exe
run "wave_1280_ssn_26100 (Wave 1280: Win11 24H2 26100 ntdll SSN table parity, direct syscall dispatch, fast default dispatch)" "WAVE_1280_SSN_26100 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1280_ssn_26100.exe
run "wave_1277_diag_vp_sleep_chains (Wave 1277: TITANIA_DEBUG>=1 trace_vp_exec all distinct[0..7] sleep-chains + deeper enumwin-chain + ThreadNameInformation trace; zero log when TITANIA_DEBUG=0)" "WAVE_1277_ALL OK" sh -c '
    rm -f w1277_0_$$.log w1277_1_$$.log
    ok=1
    o0=$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1277_0_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1277_diag_vp_sleep_chains.exe 2>/dev/null | tr -d "\015")
    echo "$o0" | grep -qE "^WAVE_1277 OK (x64|i386)$" || ok=0
    [ ! -s w1277_0_$$.log ] || ok=0
    o1=$(env TITANIA_DEBUG=1 TITANIA_LOG=w1277_1_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1277_diag_vp_sleep_chains.exe 2>/dev/null | tr -d "\015")
    echo "$o1" | grep -qE "^WAVE_1277 OK (x64|i386)$" || ok=0
    tids=$(echo "$o1" | awk "/^TIDS /{print \$2, \$3}")
    tm=$(echo "$tids" | awk "{print \$1}")
    tw=$(echo "$tids" | awk "{print \$2}")
    [ -n "$tm" ] && [ -n "$tw" ] || ok=0
    grep -qE "thread name tid=${tm}: Wave1277MainThread$" w1277_1_$$.log || ok=0
    grep -qE "thread name tid=${tw}: VoiceConversionWorker$" w1277_1_$$.log || ok=0
    for s in 0 1 2 3 4; do
        grep -qE "  vp sleep-chain\[${s}\] hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, 5 B\): 83c8017410 -> jcc " w1277_1_$$.log || ok=0
        grep -qE "  vp sleep-chain\[${s}\] br\[0\] d=1 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, (6|4) B\): 90(4883c428c3|c20400)$" w1277_1_$$.log || ok=0
    done
    grep -qE "  vp enumwin-chain br\[6\] d=7 hop\[0\] 0x[0-9a-f]+ \(0x[0-9a-f]+, (7|3) B\): 9090(4883c428c3|c3)$" w1277_1_$$.log || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1277_ALL OK"; else echo "o0=$o0 o1=$o1"; cat w1277_0_$$.log w1277_1_$$.log 2>/dev/null; fi
    rm -f w1277_0_$$.log w1277_1_$$.log
'
run "wave_1278_reg_control_parity (Wave 1278: Win11 HKLM\\SYSTEM\\CurrentControlSet\\Control values, SYSTEM\\Select, HARDWARE\\DESCRIPTION\\System+BIOS, and HARDWARE\\DEVICEMAP Scsi/VIDEO parity)" "WAVE_1278_REG_CONTROL_PARITY OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1278_reg_control_parity.exe
run "wave_1279_ws2_conformance (Wave 1279: Win11 26100 ws2_32:afd + ws2_32:sock conformance: OF_GET_BYTE, IP_MTU_DISCOVER, OBJ_INHERIT, async socket ByteOffset, xproc AFD poll close, AF_UNIX reparse, ConnectEx connect, CloseHandle FD_CLOSE, SO_OOBINLINE/WSAPoll, UDP select, recv(-1))" "WAVE_1279 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1279_ws2_conformance.exe
run "wave_1281_stub_pe_text (Wave 1281: synthetic builtin PE .text section + entry point + SystemModuleInformationEx checksum/timestamp parity)" "WAVE_1281_STUB_PE_TEXT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1281_stub_pe_text.exe
run "wave_1282_reg_tpm_consistency (Wave 1282: SecureBoot/DeviceGuard/Services registry parity + tbs.dll vs WMI Win32_Tpm consistency)" "WAVE_1282_ALL OK" sh -c '
    set -e
    o0=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania wave_1282_reg_tpm_consistency.exe)
    echo "$o0" | grep -q "WAVE_1282_REG_TPM_CONSISTENCY OK"
    td=$(mktemp -d)
    trap "rm -rf \"$td\"" EXIT
    # Absent TPM under mock FP root
    o1=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_FP_ROOT="$td" ../titania wave_1282_reg_tpm_consistency.exe --expect-tpm 0)
    echo "$o1" | grep -q "WAVE_1282_REG_TPM_CONSISTENCY OK"
    # Present TPM 2.0 under mock FP root
    mkdir -p "$td/sys/class/tpm/tpm0/ppi"
    printf "2\n" > "$td/sys/class/tpm/tpm0/tpm_version_major"
    printf "1\n" > "$td/sys/class/tpm/tpm0/enabled"
    printf "1\n" > "$td/sys/class/tpm/tpm0/active"
    printf "1\n" > "$td/sys/class/tpm/tpm0/owned"
    printf "1.3\n" > "$td/sys/class/tpm/tpm0/ppi/version"
    o2=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_FP_ROOT="$td" ../titania wave_1282_reg_tpm_consistency.exe --expect-tpm 2)
    echo "$o2" | grep -q "WAVE_1282_REG_TPM_CONSISTENCY OK"
    # Present TPM 1.2 under mock FP root
    printf "1\n" > "$td/sys/class/tpm/tpm0/tpm_version_major"
    o3=$(env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_FP_ROOT="$td" ../titania wave_1282_reg_tpm_consistency.exe --expect-tpm 1)
    echo "$o3" | grep -q "WAVE_1282_REG_TPM_CONSISTENCY OK"
    echo "WAVE_1282_ALL OK"
'
run "wave_1283_wininet_vk_conformance (Wave 1283: Win11 26100 wininet FormatMessage/InternetGetCookie + vulkan-1 WSI present rects/format ordering/composite alpha)" "WAVE_1283 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1283_wininet_vk_conformance.exe
run "wave_1285_sib_ntquery_probe (Wave 1285: NtQuery* access checks, NULL-buf-after-handle probe order, and OBJ_PROTECT_CLOSE)" "WAVE_1285_SIB_NTQUERY_PROBE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1285_sib_ntquery_probe.exe
run "wave_1284_sib_handles_ctx (Wave 1284: cross-process socket sharing, WSACleanup FD_CLOSE, i386/x64 CONTEXT capture, named IOCP/WCP stress, overlapped comm/socket ByteOffset)" "WAVE_1284_SIB_HANDLES_CTX OK" sh -c 'exec env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 ../../tests/serial_loop.py "$TITANIA_PREFIX/dosdevices/com7" ../titania wave_1284_sib_handles_ctx.exe'
run "wave_1286_sib_reg_video (Wave 1286: DEVICEMAP\\VIDEO target under Control\\Video, HARDWARE\\RESOURCEMAP+ACPI subkeys, Win11 Control\\Class+GraphicsDrivers+SecurityProviders+Memory Management defaults)" "WAVE_1286_SIB_REG_VIDEO OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1286_sib_reg_video.exe
run "wave_1287_gdi32_uxtheme_conformance (Wave 1287: Win11 26100 uxtheme DefWindowProc/v6 SysAnimate32 + gdi32 GetObject GLE/Arc world-flip/StretchBlt/StretchDIBits/SetPixel/ExtFloodFill)" "WAVE_1287 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1287_gdi32_uxtheme_conformance.exe
run "wave_1289_reg_win11_trees (Wave 1289: on-demand PnP Enum\\*, dynamic Fonts, ActiveTimeBias, HKCU Volatile Environment & Themes\\Personalize, volatile BCD00000000, Win11 polish keys)" "WAVE_1289_REG_WIN11_TREES OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1289_reg_win11_trees.exe
run "wave_1288_reg_perfdata (Wave 1288: Win11 HKEY_PERFORMANCE_DATA/TEXT/NLSTEXT PERF_DATA_BLOCK objects & Counter/Help tables)" "WAVE_1288_REG_PERFDATA OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1288_reg_perfdata.exe
run "wave_1291_comctl32_conformance (Wave 1291: Win11 26100 comctl32 static v5/v6 SS_BITMAP, pager PGM_SETCHILD Z-order, SetWindowSubclass WNDPROC handle+CC32SubclassInfo, datetime DTM_SETRANGE, updown UDM_SETBUDDY+WM_PARENTNOTIFY)" "WAVE_1291 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1291_comctl32_conformance.exe
run "wave_1292_reg_hku_regf (Wave 1292: real HKEY_USERS SID enumeration, Windows binary regf hive codec, NtQueryKey KeyFlagsInformation user_flags)" "WAVE_1292_REG_HKU_REGF OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1292_reg_hku_regf.exe
run "wave_1290_kernelbase_conformance (Wave 1290: Win11 26100 kernelbase:process VM/FromApp + kernelbase:path PathCch/shlwapi root parity)" "WAVE_1290_KERNELBASE_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1290_kernelbase_conformance.exe
run "wave_1293_wic_gdiplus_conformance (Wave 1293: Win11 26100 WIC CLSID_WICWmpEncoder pre-init metadata + GDI+ GetPathWorldBounds spectral norm/anchor cap, MeasureString mid-word wrap, EMF EMR_FILLPATH)" "WAVE_1293 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1293_wic_gdiplus_conformance.exe
run "wave_1294_display_guid_tname (Wave 1294: unified Control\\Video display GUID across EnumDisplayDevices/DEVICEMAP/Control\\Video/D3DKMT/DxDiag + SetThreadDescription trace_thread_name zero-cost gating)" "WAVE_1294_ALL OK" sh -c '
    rm -f w1294_0_$$.log w1294_1_$$.log
    td=$(mktemp -d)
    trap "rm -rf \"$td\" w1294_0_$$.log w1294_1_$$.log" EXIT
    ok=1
    # 1. Default/fallback adapter path with TITANIA_DEBUG unset -> zero thread-name debug trace
    o0=$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1294_0_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1294_display_guid_tname.exe 2>/dev/null | tr -d "\015")
    echo "$o0" | grep -q "^WAVE_1294_DISPLAY_GUID_TNAME OK$" || ok=0
    ! grep -q "thread name" w1294_0_$$.log || ok=0
    # 2. Synthetic PCI GPU under TITANIA_DRM_ROOT with TITANIA_DEBUG=1 -> GUID matches + thread names logged once
    mkdir -p "$td/card0/device"
    printf "0x030000\n" > "$td/card0/device/class"
    printf "0x10de\n" > "$td/card0/device/vendor"
    printf "0x2684\n" > "$td/card0/device/device"
    printf "0x1043\n" > "$td/card0/device/subsystem_vendor"
    printf "0x889d\n" > "$td/card0/device/subsystem_device"
    printf "0xa1\n" > "$td/card0/device/revision"
    o1=$(env TITANIA_DRM_ROOT="$td" TITANIA_DEBUG=1 TITANIA_LOG=w1294_1_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1294_display_guid_tname.exe 2>/dev/null | tr -d "\015")
    echo "$o1" | grep -q "^WAVE_1294_DISPLAY_GUID_TNAME OK$" || ok=0
    tids=$(echo "$o1" | awk "/^TIDS /{print \$2, \$3}")
    tm=$(echo "$tids" | awk "{print \$1}")
    tw=$(echo "$tids" | awk "{print \$2}")
    [ -n "$tm" ] && [ -n "$tw" ] || ok=0
    [ "$(grep -cE "thread name tid=${tm}: Wave1294MainDesc$" w1294_1_$$.log)" = 1 ] || ok=0
    [ "$(grep -cE "thread name tid=${tw}: Wave1294WorkerDesc$" w1294_1_$$.log)" = 1 ] || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1294_ALL OK"; else echo "o0=$o0 o1=$o1"; cat w1294_0_$$.log w1294_1_$$.log 2>/dev/null; fi
'
run_serial "wave_1294_sleep_monotonic (Wave 1294: BO4 Sleep(1000) GetTickCount64 monotonicity, short sleeps, alertable APC wakeup, NtDelayExecution, WaitForSingleObject/WaitOnAddress/SleepConditionVariableSRW)" "WAVE_1294_SLEEP_MONOTONIC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1294_sleep_monotonic.exe
run "wave_1298_sid_dosdev_reg (Wave 1298: unified user SID across token/winsta/secur32/ALPC/OpenState/HKU, dosdevices cache invalidation, zero-alloc registry lookups, 0-spill hot-path exports)" "WAVE_1298_SID_DOSDEV_REG OK" sh -c '
    td=$(mktemp -d)
    trap "rm -rf \"$td\"" EXIT
    mkdir -p "$td/pfx/drive_c" "$td/pfx/dosdevices" "$td/ext"
    printf "ok\n" > "$td/ext/probe.txt"
    env TITANIA_PREFIX="$td/pfx" WAVE_1298_PREFIX="$td/pfx" WAVE_1298_EXT="$td/ext" WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1298_sid_dosdev_reg.exe
'
run_serial "wave_1298_wait_monotonic (Wave 1298: QPC-anchored GetTickCount64 timeout monotonicity for GQCS, NtRemoveIoCompletion, NtWaitForKeyedEvent, NtWaitForAlertByThreadId)" "WAVE_1298_WAIT_MONOTONIC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1298_wait_monotonic.exe
run "wave_1297_msxml_conformance (Wave 1297: Win11 26100 msxml3+msxml6 DOMDocument QI/DTD/MultiErrors/DocStream/IsDirty/cloneNode/hasFeature + SAXXMLReader/MXXMLWriter/SAXAttributes parity)" "WAVE_1297_MSXML_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1297_msxml_conformance.exe
run "wave_1295_controls_parity (Wave 1295: Win11 26100 comctl32/user32 tab, trackbar, button v5/v6, combo/ComboBoxEx32, listbox v5/v6 conformance parity)" "WAVE_1295 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1295_controls_parity.exe
run "wave_1299_win11_ac_compliance (Wave 1299: Win11 26100 compliance sweep AC1-AC4/AC6-AC15/AC17-AC18 + PROTON_CPU_TOPOLOGY kuser sync)" "WAVE_1299_ALL OK" sh -c '
    o1=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1299_win11_ac_compliance.exe 2>&1 | tr -d "\r")
    o2=$(env PROTON_CPU_TOPOLOGY=2:0,1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1299_win11_ac_compliance.exe 2>&1 | tr -d "\r")
    if echo "$o1" | grep -q "^WAVE_1299_WIN11_AC_COMPLIANCE OK$" && echo "$o2" | grep -q "^WAVE_1299_WIN11_AC_COMPLIANCE OK$"; then
        echo "WAVE_1299_ALL OK"
    else
        echo "o1=$o1"
        echo "o2=$o2"
    fi
'
run "wave_1296_urlmon_netsec_conformance (Wave 1296: Win11 26100 winhttp CloseHandle GLE, wininet sync HANDLE_CREATED/RAW_HEADERS/secflags, urlmon uri/CUri/IUriBuilder/CoInternet* and url AsyncBindCtx/BSC holder/StdURLMoniker/file/about/URLDownloadToFile)" "WAVE_1296 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1296_urlmon_netsec_conformance.exe
run "wave_1300_track4_audit (Wave 1300: DirectShow/MF re-entrant lock fixes, D3DKMT QUERYREGISTRY/WDDM3.2, DxDiag/DDraw7 Win11 identity, MFTrace 0-spill, MSI sorted PK)" "WAVE_1300_TRACK4_AUDIT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1300_track4_audit.exe
run "wave_1301_ui_hardening (Wave 1301: Track 2 P0 deadlock/LUID/clock/unaligned safety, 0-spill getters, RichEdit build, D2D1 surrogate UTF-8, notify_target)" "WAVE_1301 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1301_ui_hardening.exe
run "wave_1303_track3_safety_perf (Wave 1303: Track 3 AppCache i386/x64 ABI, BCrypt/NCrypt probes, DNS 0x40..0xBF, unaligned security buffers, RasGetAutodialParam, GetFontFallbackLanguageList, httpapi chunked cursor, MAPI RTF flush)" "WAVE_1303 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1303_track3_safety_perf.exe
run "wave_1302_track1_safety_abi (Wave 1302: JobIoRateInfo 40B ABI, unaligned file/pipe/reloc/sysinfo, -2 pseudo-handle, NtSubmitIoRing precedence, access/privilege checks, userenv NULL size queries, UBR, strict GUIDs)" "WAVE_1302_TRACK1_SAFETY_ABI OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1302_track1_safety_abi.exe
run "wave_1304_msi_conformance (Wave 1304: Win11 26100 MSI _StringPool commit, package open/props/conditions/CostFinalize advertised, Registry/Environment/Class/ProgId/Ext/MIME/Publish actions, lowercase squashed GUIDs & ProductInfo parity)" "WAVE_1304_MSI_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1304_msi_conformance.exe
run "wave_1305_edit_gdi_conformance (Wave 1305: Win11 26100 gdi32 dib/gdiobj, gdiplus graphics/image, shared Edit v5/v6, Menu MBI/MFS_HILITE, IMM CPS_COMPLETE, SetFocus parity)" "WAVE_1305 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1305_edit_gdi_conformance.exe
run "wave_1306_urlmon_closure (Wave 1306: urlmon Win11 10.0.26100 sec_mgr/misc/protocol closure — ZoneMap cache, SecurityManager/Ex2, FindMimeFromData, CoInternetParseUrl pluggable LIFO, CopyStgMedium, MkParseDisplayNameEx, FeatureControl, BSC cross-apt proxy, BindProtocolObj/MimeFilter/Redirect)" "WAVE_1306 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1306_urlmon_closure.exe
run "wave_1308_ddraw_conformance (Wave 1308: Win11 26100 DirectDraw WndProc subclass/style, coop versioned mode/lost, multi-ddraw, D3D1/2 EnumDevices/FindDevice, attachments/splice, SetSurfaceDesc/EnumSurfaces/GetDisplayMode/GetSurfaceFromDC/caps/ColorKey)" "WAVE_1308_DDRAW_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1308_ddraw_conformance.exe
run "wave_1307_ntdll_conformance (Wave 1307: dos_wild.h U5, unlocked registry compact L6, ntdll directory/env/rtlstr/rtl/threadpool/info/thread Win11 26100 parity)" "WAVE_1307_NTDLL_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1307_ntdll_conformance.exe
run "wave_1309_comctl32_controls (Wave 1309: Win11 26100 comctl32 misc, rebar, treeview, toolbar, and listview closure)" "WAVE_1309 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1309_comctl32_controls.exe
run "wave_1310_net_crypto_conformance (Wave 1310: Win11 10.0.26100 dssenh DSS/DH CAPI, iphlpapi GetBestRoute2, ws2_32 bind/listen matrix, dup/ov handles, shutdown abort, nonblock send tail, multi-byte OOB ghost suppression, WSAEventSelect 2nd-arrival re-fire)" "WAVE_1310 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1310_net_crypto_conformance.exe
run "wave_1311_d3d_vulkan_conformance (Wave 1311: Win11 26100 d3d10:effect 100% ok & d3d10_1 parity — \$Globals/empty cbuffers, packed defaults, UINT GetFloat/scalar arrays, canonical NULL shaders/88B ISGN/Optimize, pool/child QI/counts, fx_4_0 vs fx_4_1 BlendState, dynamic pass/state & FXLC VM)" "WAVE_1311_D3D_VULKAN_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1311_d3d_vulkan_conformance.exe
run "wave_1312_track1_pass2_audit (Wave 1312: NtTraceControl 0x01d6, EventLog-System ETW, DR0-7 Win11 sanitization, diskdev alignment/seek/mountdev uid, sid.h U2, shcore recursive SharedMutex, i386 rdtsc yield, single-pass sysinfo, 0-XMM hot paths)" "WAVE_1312_TRACK1_PASS2_AUDIT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1312_track1_pass2_audit.exe
run "wave_1314_track3_pass2_audit (Wave 1314: P2-L5 cryptxml lock/handle, P2-S4 samlib/DBCOMMANDTREE i386 ABI, P2-AC1/5/6/10 WMI/SMBIOS/iphlpapi Win11 consistency, P2-AC2/4 WinVerifyTrust expiry/flags, P2-U3/P9 urlmon UA & wininet cache, cryptnet Win11 26100)" "WAVE_1314 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1314_track3_pass2_audit.exe
run "wave_1315_track4_pass2_audit (Wave 1315: Track 4 Pass-2 P0/P1 deadlocks, probing/overflow, E_PROP_ID_UNSUPPORTED, 0-XMM ddraw/shlwapi, O(1) marshal table)" "WAVE_1315_TRACK4_PASS2_AUDIT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1315_track4_pass2_audit.exe
run "wave_1313_track2_pass2_ddraw_ui (Wave 1313: Track 2 Pass-2 P0/P1 audit fixes, 0-XMM hot UI exports, i386 timer ticks, DD1-DD4 & DestroyWindow ordering)" "WAVE_1313_TRACK2_PASS2_DDRAW_UI OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1313_track2_pass2_ddraw_ui.exe
run "wave_1317_track3_conformance_closure (Wave 1317: webservices reader/writer 0 Win11 BUGs, inetcomm mimeole 0 BUGs)" "WAVE_1317 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1317_track3_conformance_closure.exe
run "wave_1316_file_path_volume_conformance (Wave 1316: Win11 10.0.26100 kernel32:path/volume/file + ntdll:file conformance burndown + P2-U6 win_path.h SetVolumeMountPointW)" "WAVE_1316_FILE_PATH_VOLUME_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1316_file_path_volume_conformance.exe
run "wave_1320_scrrun_scrobj_conformance (Wave 1320: scrrun dictionary/filesystem & scrobj Win11 26100 closure, ActiveScript::Clone)" "WAVE_1320 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1320_scrrun_scrobj_conformance.exe
run "wave_1319_imm32_wayland (Wave 1319: W1311-WL xdg_surface geometry bounds + imm32 Win11 26100 lifecycle/cross-thread/NtUserAssociateInputContext/ImmLockIMC/ImmGenerateMessage parity)" "WAVE_1319_IMM32_WAYLAND OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1319_imm32_wayland.exe
run "wave_1318_mf_conformance (Wave 1318: Win11 26100 mf:topology ok & mf:transform burn-down — DMOGetName/Types, CWMAudioAEC, CResizerDMO, MSH264Dec, CWMVDec, CMP3Dec, CColorConv, TopoLoader 2-hop/XVP/optional/SampleCopier)" "WAVE_1318_MF_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1318_mf_conformance.exe
run "wave_1323_richedit_conformance (Wave 1323: riched20 editor/richole + riched32 editor Win11 26100 0-BUG closure)" "WAVE_1323_RICHEDIT_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1323_richedit_conformance.exe
run "wave_1324_track4_pass3_ddraw (Wave 1324: Track 4 Pass-3 P0/P1/P2 audit fixes + ddraw Wave 1313 closure — Vulkan ext cap, ole32 probe, dplay UTF-16 surrogates, 0-XMM oleaut32/mf, unlocked WASAPI, ddraw KMT/RW-vtbl/SetCoop/WM_ACTIVATE)" "WAVE_1324_TRACK4_PASS3_DDRAW OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1324_track4_pass3_ddraw.exe
run "wave_1325_track2_pass3_winstation_cursor (Wave 1325: Track 2 Pass-3 P0/P1 audit fixes, W1323-B1, W1321-OM, user32:winstation & user32:cursoricon Win11 26100 parity)" "WAVE_1325_TRACK2_PASS3_WINSTATION_CURSOR OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1325_track2_pass3_winstation_cursor.exe
run "wave_1321_om_pipe_sync_conformance (Wave 1321: Win11 10.0.26100 kernel32:sync/pipe + ntdll:om/pipe/path conformance burndown + P2-U4)" "WAVE_1321_OM_PIPE_SYNC_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1321_om_pipe_sync_conformance.exe
run "wave_1328_amstream_quartz_conformance (Wave 1328: amstream 300->0 BUGs + quartz 69 Track 4 BUGs Win11 26100 burn-down)" "WAVE_1328_AMSTREAM_QUARTZ_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1328_amstream_quartz_conformance.exe
run "wave_1326_track1_pass3_audit (Wave 1326: Track 1 Pass-3 P0/P1/P2 audit fixes, 30 KiB TLS recovery, 0-XMM msvcrt, Win11 AC parity, 0-BUG ntdll:om + user32:winstation + user32:cursoricon)" "WAVE_1326_TRACK1_PASS3_AUDIT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1326_track1_pass3_audit.exe
if have_dll d3d11.dll && have_dll dxgi.dll; then
    run "wave_1329_d2d1_dwrite_conformance (Wave 1329: Win11 10.0.26100 d2d1 + dwrite analyzer/font/layout conformance burn-down)" "WAVE_1329_D2D1_DWRITE_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1329_d2d1_dwrite_conformance.exe
else
    run "wave_1329_d2d1_dwrite_conformance (Wave 1329: Win11 10.0.26100 d2d1 + dwrite conformance burn-down without a GPU)" "WAVE_1329_D2D1_DWRITE_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1329_d2d1_dwrite_conformance.exe nogpu
fi
run "wave_1322_vbscript_conformance (Wave 1322: vbscript Win11 26100 conformance closure — 349 -> 0 Win11 BUGs)" "WAVE_1322 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1322_vbscript_conformance.exe
run "wave_1331_msi_closure_conformance (Wave 1331: Complete Win11 26100 msi 298->0 BUGs 11/11 ok closure + Spooler STOP + FCI multi-cab splitting)" "WAVE_1331_MSI_CLOSURE_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1331_msi_closure_conformance.exe
run "wave_1330_vm_heap_conformance (Wave 1330: Win11 10.0.26100 ntdll:virtual/kernel32:virtual 0-BUG closure + kernel32:heap 61->1 closure + W1326-PRE)" "WAVE_1330_VM_HEAP_CONFORMANCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1330_vm_heap_conformance.exe
run "wave_1333_ole32_dplayx_closure (Wave 1333: Win11 26100 0-BUG closure of ole32:compobj/ole2/marshal & dplayx:dplayx — 326->0 BUGs)" "WAVE_1333_OLE32_DPLAYX_CLOSURE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1333_ole32_dplayx_closure.exe
run "wave_1332_gdi_gdiplus_closure (Wave 1332: Win11 10.0.26100 gdi32:metafile/font & gdiplus:metafile/font closure + Pass-4 gdi_text probing)" "WAVE_1332_GDI_GDIPLUS_CLOSURE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1332_gdi_gdiplus_closure.exe
run "wave_1334_comctl32_quartz_user32_closure (Wave 1334: Win11 10.0.26100 quartz/user32/comctl32 closure)" "WAVE_1334_COMCTL32_QUARTZ_USER32_CLOSURE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1334_comctl32_quartz_user32_closure.exe
run "wave_1335_track4_pass4_opengl32 (Wave 1335: Track 4 Pass-4 P0/P1/P2 audit fixes + Win11 26100 opengl32 227->26 BUGs burn-down)" "WAVE_1335_TRACK4_PASS4_OPENGL32 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1335_track4_pass4_opengl32.exe
run "wave_1338_win32u_d3dkmt_closure (Wave 1338: Win11 10.0.26100 win32u:d3dkmt/win32u, W1332-W32U NtGdiMakeFontDir, Marlett metrics)" "WAVE_1338_WIN32U_D3DKMT_CLOSURE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1338_win32u_d3dkmt_closure.exe
run "wave_1327_track3_pass3_jscript_closure (Wave 1327: Track 3 Pass-3 audit fixes + jscript Win11 26100 closure — 224 -> 0 Win11 BUGs)" "WAVE_1327 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1327_track3_pass3_jscript_closure.exe
run "wave_1337_msado15_msxml3_closure (Wave 1337: Track 6 P4-S3/P4-U1 + Win11 26100 0-BUG closure of msado15:msado15 & msxml3:domdoc — 381->0 BUGs)" "WAVE_1337_MSADO15_MSXML3_CLOSURE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1337_msado15_msxml3_closure.exe
run "wave_1339_livegame_regressions (Wave 1339: ARC Raiders NtReadFile, Aion 2 TLS/munmap deadlock, BDO xpw Dekker/FIFO, Battle.net tt_pipe_shared migration)" "WAVE_1339_LIVEGAME_REGRESSIONS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1339_livegame_regressions.exe
run "wave_1342_ui_pass4_combo_dce (Wave 1342: UI Pass-4 P0/P1 audit + Pass-2 #1/#9 + W1333-IMM + display GUID + user32:dce/combo + comctl32:combo)" "WAVE_1342_UI_PASS4_COMBO_DCE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1342_ui_pass4_combo_dce.exe
run "wave_1336_track1_pass4_console (Wave 1336: Track 1 Pass-4 audit fixes + Win11 10.0.26100 kernel32:console closure)" "WAVE_1336_TRACK1_PASS4_CONSOLE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1336_track1_pass4_console.exe
run "wave_1341_media_patch_closure (Wave 1341: Win11 10.0.26100 0-BUG closure of mspatcha, msvfw32, mp3dmod, dmusic, mfreadwrite — 324->0 BUGs)" "WAVE_1341_MEDIA_PATCH_CLOSURE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1341_media_patch_closure.exe
run "wave_1344_siblings_handles_dshow (Wave 1344: DirectShow lock-inversions, 1-cycle thread-exit collisions, 127-cycle GDI ABA, D3DKMT/DRM/Job/Console & recycled-HWND side maps)" "WAVE_1344_SIBLINGS_HANDLES_DSHOW OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1344_siblings_handles_dshow.exe
run "wave_1343_track3_siblings_pass4_sax_hlink (Wave 1343: Track 3 siblings SIB-NET1/2 + SIB2-A7/A8/C2 + Pass-4 audits + msxml3/6:saxreader + hlink:hlink 0-BUG closure)" "WAVE_1343_TRACK3_SIBLINGS_PASS4_SAX_HLINK OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1343_track3_siblings_pass4_sax_hlink.exe
run "wave_1340_siblings_async_locks_xproc (Wave 1340: Whole-codebase async/lock/IPC/access sibling closure part 1)" "WAVE_1340_SIBLINGS_ASYNC_LOCKS_XPROC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1340_siblings_async_locks_xproc.exe
run "wave_1345_winstack_livegame_regressions (Wave 1345: ARC Raiders x64 t->win_stack teardown SEH + off-TEB UEF guard, AoE3DE mem_lock stack growth)" "WAVE_1345_WINSTACK_LIVEGAME_REGRESSIONS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1345_winstack_livegame_regressions.exe
run "wave_1347_net_crypto_heap_tp_siblings (Wave 1347: Pass-4C Net/Crypto + Pass-4B Heap/TP + Pass-3C Services 7 sibling fixes)" "WAVE_1347_NET_CRYPTO_HEAP_TP_SIBLINGS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1347_net_crypto_heap_tp_siblings.exe
run "wave_1346_gfx_wsi_audio_siblings (Wave 1346: Pass-4A/4C Graphics/WSI/Vulkan/OpenGL + Audio/MCI/DSound/WinMM sibling closure — SIB4-A1/A2/A3/C1/C2/C7)" "WAVE_1346_GFX_WSI_AUDIO_SIBLINGS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1346_gfx_wsi_audio_siblings.exe
run "wave_1349_reg_pipe_net_dshow (Wave 1349: REG1-2 pipe_conn/FIFO/Ex, REG3-1 SO_REUSEPORT, REG3-2 urlmon policies, REG4-1 VMR-9 YUV/RGB, file/pipe/httpapi/sysinfo/shell siblings)" "WAVE_1349_REG_PIPE_NET_DSHOW OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1349_reg_pipe_net_dshow.exe
run "wave_1348_core_handles_iocp_siblings (Wave 1348: BDO/CEF 0x12019f ValidAccessMask + DuplicateHandle/Open* parity, xproc file/job/AFD, wait_multi/MWMO_WAITALL/FLS/IOCP/mailslot/HID/scatter-gather, DDraw lock-inversion + Win32u/IMM recycled handle cleanup)" "WAVE_1348_CORE_HANDLES_IOCP_SIBLINGS OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_hid.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE HID READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.1; i=$((i+1)); done; WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT="$D" ../titania wave_1348_core_handles_iocp_siblings.exe --hid; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "wave_1351_media_tls_p5_siblings (Wave 1351: Pass-5 Media/ACM/MF/MSVFW + Schannel QueryContextAttributes + ComCtl32 IPAddr/DTP lifetime)" "WAVE_1351_MEDIA_TLS_P5_SIBLINGS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1351_media_tls_p5_siblings.exe
run "wave_1351_media_tls_p5_siblings no-ffmpeg (Wave 1351: MP3 ACM + MPEG DirectShow clean fail under TITANIA_FFMPEG=0)" "WAVE_1351_MEDIA_TLS_P5_SIBLINGS_NOFFMPEG OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_FFMPEG=0 TITANIA_STRICT=1 ../titania wave_1351_media_tls_p5_siblings.exe --no-ffmpeg
run "wave_1350_core_pass5c_siblings (Wave 1350: Pass-5C signal/stack/fiber/VM/loader + remaining core siblings + BO4 cold-path diag)" "WAVE_1350_CORE_PASS5C_SIBLINGS OK" sh -c '
    rm -f w1350_0_$$.log w1350_1_$$.log
    ok=1
    o0=$(env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS TITANIA_LOG=w1350_0_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1350_core_pass5c_siblings.exe 2>/dev/null | tr -d "\015")
    echo "$o0" | grep -q "^WAVE_1350_CORE_PASS5C_SIBLINGS OK$" || ok=0
    [ ! -s w1350_0_$$.log ] || ok=0
    env TITANIA_LOADER_POISON=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1350_core_pass5c_siblings.exe --loader-uaf >/dev/null 2>&1 || ok=0
    env TITANIA_DEBUG=1 TITANIA_LOG=w1350_1_$$.log WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1350_core_pass5c_siblings.exe --debug-bo4 >/dev/null 2>&1 || ok=0
    if file ../titania | grep -q "64-bit"; then
        grep -q "  vp sleep-g-scan G=0x" w1350_1_$$.log || ok=0
        grep -q "  vp sleep-g-load\[0\] RVA +0x" w1350_1_$$.log || ok=0
        grep -q "  vp sleep-g-load\[1\] RVA +0x" w1350_1_$$.log || ok=0
    fi
    if [ "$ok" = 1 ]; then echo "WAVE_1350_CORE_PASS5C_SIBLINGS OK"; else echo "o0=$o0"; cat w1350_0_$$.log w1350_1_$$.log 2>/dev/null; fi
    rm -f w1350_0_$$.log w1350_1_$$.log
'
run "wave_1352_ui_opengl_reg_p5 (Wave 1352: Hunter #2/#4 + Pass-5A/5B UI/Wayland/Focus/Visibility + OpenGL Regression & Sibling Closure)" "WAVE_1352_UI_OPENGL_REG_P5 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1352_ui_opengl_reg_p5.exe
run "wave_1357_hunt1_ui_gdi_safety (Wave 1357: Hunt-1 UI, GDI, Display, Clipboard/Portal, Metafile, PropSheet & MSCMS perf/safety/locks)" "WAVE_1357_HUNT1_UI_GDI_SAFETY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1357_hunt1_ui_gdi_safety.exe
run "wave_1354_arc_imm_apc_final (Wave 1354: ARC-1 Vk/KMT km+sync bundling, ARC-3 ws2/syscall/SurfacePresentModes2EXT, REG2-4 IMM locked_imcs pin, SIB5A-11/13 IMM/Win32u thread exit, SIB5B-15 DDraw Flip unlock, SIB5D-4 FileEx-APC mailslot/COM/HID, SIB3-A4 CancelSynchronousIo flock/COM + Timer2 shared tm_period_ns)" "WAVE_1354_ARC_IMM_APC_FINAL OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_hid.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE HID READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.1; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT="$D" python3 -I ../../tests/serial_loop.py "$TITANIA_PREFIX/dosdevices/com8" ../titania wave_1354_arc_imm_apc_final.exe --comm --hid; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "wave_1361_xproc_section_sd (Wave 1361: preserve object SD across CreateProcess/hbroker mapping/IOCP/Job export and named sections — Battle.net CEF hotfix)" "WAVE_1361_XPROC_SECTION_SD OK" ../titania wave_1361_xproc_section_sd.exe
run "wave_1362_bo4_isdebuggerpresent (Wave 1362: Win11 IsDebuggerPresent returns raw zero-extended PEB.BeingDebugged byte — BO4 hotfix)" "WAVE_1362_BO4_ISDEBUGGERPRESENT OK" ../titania wave_1362_bo4_isdebuggerpresent.exe
run "wave_1356_hunt1_net_pipe_reg (Wave 1356: Hunt-1 ws2 Dekker/AcceptEx, pipe Dekker/suspend, winhttp WS send serializer, registry rwlock/RegGetValue, services flock EINTR, crypto 64-shard rwlocks, crypt_keys PFX/date hardening, msxml_http unlock)" "WAVE_1356_HUNT1_NET_PIPE_REG OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1356_hunt1_net_pipe_reg.exe
run "wave_1360_hunt1_safety_unify_abi (Wave 1360: Hunt-1 shlwapi/setupapi memory safety, i386 COM/OLE/RPC ABI, WinRT contract v19, util guest_probe/str_conv/pe_view/filetime/guid/base64 unification, ETW STATUS_BUFFER_OVERFLOW)" "WAVE_1360_HUNT1_SAFETY_UNIFY_ABI OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1360_hunt1_safety_unify_abi.exe
run "wave_1355_hunt1_core_perf_locks (Wave 1355: Hunt-1 tt_nosuspend/tt_ns_blocked locks, TEB PID/rdtscp CPU/NtDelayExecution, dosdev mask, lock-free native GPA + modtab lname hash, timer min-heaps, hidden spans/lazy export bailout, RtlCreateActivationContext @24, dynamic >64 TLS, file-backed datafile/image-res)" "WAVE_1355_HUNT1_CORE_PERF_LOCKS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1355_hunt1_core_perf_locks.exe
run "wave_1358_hunt1_media_audio_kmt (Wave 1358: Hunt-1 MMIO mu/probes, VideoDeviceHandles off-lock QI, MFPlay off-lock IO, DPlay off-lock join + DirectPlayVoiceCreate@12, WinMM MIDI teardown, DMusic off-lock AddRef, ScopedLock guest-AV parity, D3DKMT futex/stack wait, XAudio2/MSACM probes)" "WAVE_1358_HUNT1_MEDIA_AUDIO_KMT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1358_hunt1_media_audio_kmt.exe
run "wave_1359_hunt1_win11_nt_psapi (Wave 1359: Hunt-1 Win11 26100 parity — remote PSAPI, drivers/KASLR, ProcessHandleInfo/PEBI/LastThread, UEFI, nt_volume_letter, Token 13/22, Volume/Profile, Process/Thread times, PF 20/21/60/61, i386 stdcall ABI, WNF, TPM/TBS)" "WAVE_1359_ALL OK" sh -c '
    ok=1
    o0=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1359_hunt1_win11_nt_psapi.exe)
    printf "%s\n" "$o0" | grep -q "WAVE_1359_HUNT1_WIN11_NT_PSAPI OK" || ok=0
    td=$(mktemp -d) || exit 1
    trap "rm -rf \"$td\"" EXIT
    mkdir -p "$td/sys/class/tpm/tpm0/ppi"
    printf "2\n" > "$td/sys/class/tpm/tpm0/tpm_version_major"
    printf "Manufacturer: 0x414d4400\nFirmware version: 3.92\n" > "$td/sys/class/tpm/tpm0/caps"
    printf "1.3\n" > "$td/sys/class/tpm/tpm0/ppi/version"
    o1=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_FP_ROOT="$td" ../titania wave_1359_hunt1_win11_nt_psapi.exe --tpm-mfg)
    printf "%s\n" "$o1" | grep -q "WAVE_1359_TPM_MFG OK" || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1359_ALL OK"; else printf "o0:\n%s\no1:\n%s\n" "$o0" "$o1"; fi
'
run "wave_1363_net_http_tls_reg_sibs (Wave 1363: Network, HTTP, TLS, Crypto, Registry & Winsock Wave 1-3 sibling closure)" "WAVE_1363_NET_HTTP_TLS_REG_SIBS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1363_net_http_tls_reg_sibs.exe
run "wave_1367_abi_probes_io_sibs (Wave 1367: i386 stdcall/cdecl arity parity, probes/overflows/TOCTOU & HID/XUSB/COMM async completion barriers)" "WAVE_1367_ABI_PROBES_IO_SIBS OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_hid.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE HID READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.1; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT="$D" python3 -I ../../tests/serial_loop.py "$TITANIA_PREFIX/dosdevices/com8" ../titania wave_1367_abi_probes_io_sibs.exe --comm --hid; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "wave_1364_ui_wsi_disp_sibs (Wave 1364: W3-C Vulkan/WSI/Display/Input/OpenGL/XEmbed, W2-B xwindow, W2-C menu/comctl32/win32u, W2-D EINTR/timeout/mutex, W2-A msctf/EditWndProc, SIB-SD-16 WinSta/Desktop SD)" "WAVE_1364_UI_WSI_DISP_SIBS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1364_ui_wsi_disp_sibs.exe
run "wave_1366_loader_seh_ctx_sibs (Wave 1366: Loader/DLL/TLS/SxS, SEH/Unwind/Context/Debug, Fiber float/EH, live PEB/TEB)" "WAVE_1366_LOADER_SEH_CTX_SIBS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1366_loader_seh_ctx_sibs.exe
run "wave_1369_arc_dual_clock (Wave 1369: ARC Raiders ARAV2010 dual-clock jitter, cls=88/64/4/3, RtlGetInterruptTimePrecise/RtlGetMultiTimePrecise, NtPowerInformation 14/15, KUSER no-updater fallback, NetStatisticsGet/NetRemoteTOD)" "WAVE_1369_ALL OK" sh -c '
    ok=1
    o0=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1369_arc_dual_clock.exe)
    printf "%s\n" "$o0" | grep -q "WAVE_1369_ARC_DUAL_CLOCK OK" || ok=0
    o1=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_SUSPEND_OFFSET_MS=5000 ../titania wave_1369_arc_dual_clock.exe --suspend)
    printf "%s\n" "$o1" | grep -q "WAVE_1369_SUSPEND OK" || ok=0
    o2=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_NO_TICK_UPDATER=1 ../titania wave_1369_arc_dual_clock.exe --no-updater)
    printf "%s\n" "$o2" | grep -q "WAVE_1369_NO_UPDATER OK" || ok=0
    o3=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_SUSPEND_OFFSET_MS=2000@150 ../titania wave_1369_arc_dual_clock.exe --live-suspend)
    printf "%s\n" "$o3" | grep -q "WAVE_1369_LIVE_SUSPEND OK" || ok=0
    o4=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_SUSPEND_OFFSET_MS=-5000 ../titania wave_1369_arc_dual_clock.exe --behind)
    printf "%s\n" "$o4" | grep -q "WAVE_1369_BEHIND OK" || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1369_ALL OK"; else printf "o0:\n%s\no1:\n%s\no2:\n%s\no3:\n%s\no4:\n%s\n" "$o0" "$o1" "$o2" "$o3" "$o4"; fi
'
run "wave_1371_conf_msvcirt_com (Wave 1371: Win11 conformance burn-down for msvcirt, dinput, wintypes)" "WAVE_1371_CONF_MSVCIRT_COM OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1371_conf_msvcirt_com.exe
run "wave_1365_sd_dacl_ipc_sibs (Wave 1365: cross-process SD persistence, DupAccess/DACL, SACL, IPC/FD/pipe/job/console/TLS/FLS/PEB siblings)" "WAVE_1365_SD_DACL_IPC_SIBS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ../titania wave_1365_sd_dacl_ipc_sibs.exe
run "test_sd_kept_1440 (a second process gets what an object's descriptor gives it, however long that is: events, mutexes, semaphores, timers, sections, pipes, jobs, private namespaces, inherited handles, CreateProcess)" "TEST_SD_KEPT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sd_kept_1440.exe
run "test_sd_kept_1440 nomemory (no memory for a descriptor: the object refuses everybody else, a change fails; TT_TEST_SD_NO_MEMORY hook)" "TEST_SD_KEPT_1440 NOMEMORY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TT_TEST_SD_NO_MEMORY=1 ../titania test_sd_kept_1440.exe nomemory
run "test_dir_creator_1440 (NtCreateFile for a new directory whose descriptor shuts its creator out: the access asked for, then nobody else's; recorded rows q1440.shut.NtCreateFile.directory.*)" "TEST_DIR_CREATOR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_dir_creator_1440.exe
run "test_sd_ports_1440 (mailslots, LPC and ALPC ports, KTM objects, partitions, worker factories, state changes, surface handles: a damaged descriptor is refused, a good one is kept and asked by every open; recorded rows q1440.sacl.CreateMailslotW.*)" "TEST_SD_PORTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sd_ports_1440.exe
run "test_sd_files_1440 (files, directories and saved keys get the descriptor they are given or are not made; ReplaceFile and transactions keep the replaced file's)" "TEST_SD_FILES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sd_files_1440.exe
run "test_access_lists_1440 (a change of a named object's descriptor cut short leaves the old one; no success when nothing was kept; access lists of any length stay with a file; ReplaceFile on a fiber with 60 KB of stack left)" "TEST_ACCESS_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_access_lists_1440.exe
run "wave_1368_peb_fs_kmt_io_sibs (Wave 1368: Live PEB/TEB/ProcessParameters, W3-D FS + SIB-SD-8/11, W3-A/B loader/context/FSCTL, D3DKMT/DShow/HTTPAPI/SNMP)" "WAVE_1368_PEB_FS_KMT_IO_SIBS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1368_peb_fs_kmt_io_sibs.exe
run "wave_1373_hunt2_perf_locks (Wave 1373: Hunt-2A PipeWire nosuspend, DmoWrapperFilter recursive state_lock_, OpenGL per-group locks, cached CRT FLS, 0-XMM HeapReAlloc & GDI DC fast getters, dplay CLOCK_MONOTONIC, P4-S6/U6/U7/U9/U10)" "WAVE_1373_HUNT2_PERF_LOCKS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1373_hunt2_perf_locks.exe
run "wave_1372_peb_ac_toctou_backlog (Wave 1372: Wave-4 live PEB/TEB, Hunt-2B AC parity/probes/TOCTOU, Audit backlog L6/U11/U9/U4/P3-P9)" "WAVE_1372_PEB_AC_TOCTOU_BACKLOG OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1372_peb_ac_toctou_backlog.exe
run "wave_1370_conf_user32_ui (Wave 1370: Win11 26100 user32/win32u/comctl32 conformance burn-down + pointer dual-clock fix)" "WAVE_1370_CONF_USER32_UI OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1370_conf_user32_ui.exe
run "wave_1375_net_tls_rpc_svc (Wave 1375: Network, TLS, Crypto, RPC, NDR & Services Pass-3C + Pass-2B P0/P1/P2 fixes)" "WAVE_1375_NET_TLS_RPC_SVC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1375_net_tls_rpc_svc.exe
run "wave_1374b_nt_k32_sec_dbg (Wave 1374B: Core NTDLL, Loader, Kernel32, DbgHelp, Security, Threadpool & Wave 1365/1368/1372 follow-ups)" "WAVE_1374B_NT_K32_SEC_DBG OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1374b_nt_k32_sec_dbg.exe
run "wave_1376_media_mf_audio (Wave 1376: Media, Audio, MF, DShow, WMVCore, WinMM, DMusic, DSound, DXVA2, WGI & DPlay Pass-2/Hunt-2/Pass-3D fixes)" "WAVE_1376_MEDIA_MF_AUDIO OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1376_media_mf_audio.exe
run "wave_1379_conf_urlmon_net (Wave 1379: Win11 26100 winspool/urlmon/wldap32/iphlpapi conformance burn-down)" "WAVE_1379_CONF_URLMON_NET OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1379_conf_urlmon_net.exe
run "wave_1377_gfx_com_ole_gdi (Wave 1377: D3DKMT/Vulkan/Wayland/CursorIcon/DInput/OLE/GDI/D2D1/DWrite/WIC/DDraw/DComp/COM/Shell/SetupAPI/PDH fixes)" "WAVE_1377_GFX_COM_OLE_GDI OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1377_gfx_com_ole_gdi.exe
run "wave_1378_ui_comctl_richedit (Wave 1378: ComCtl32 WM_NCDESTROY refcounting, RichEdit/PropSheet TOCTOU, PostMessageW 0-XMM, xproc COPYDATA probes, live TEB->Peb)" "WAVE_1378_UI_COMCTL_RICHEDIT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1378_ui_comctl_richedit.exe
run "wave_1374a_core_io_clocks (Wave 1374A: clocks/TSC micro-suspend, uring/dirwatch/console/WNF off-lock & cancel barriers, IoCancelThreadIo, i386 VEH XMM/YMM, shobj tm_pad, DUPLICATE_CLOSE_SOURCE, TEB CS/IdealProc/RuntimeData, SEC_IMAGE/SACL/MIC)" "WAVE_1374A_ALL OK" sh -c '
    ok=1
    o0=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1374a_core_io_clocks.exe)
    printf "%s\n" "$o0" | grep -q "WAVE_1374A_CORE_IO_CLOCKS OK" || ok=0
    o1=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_SUSPEND_OFFSET_MS=3@60 ../titania wave_1374a_core_io_clocks.exe --child-micro-suspend)
    printf "%s\n" "$o1" | grep -q "WAVE_1374A_MICRO_SUSPEND OK" || ok=0
    if [ "$ok" = 1 ]; then echo "WAVE_1374A_ALL OK"; else printf "o0:\n%s\no1:\n%s\n" "$o0" "$o1"; fi
'
run "wave_1382_p4_ui_imm_dde (Wave 1382: Pass-4 UI Controls, IMM, DDE, Clipboard, Win32u, GDI & WLDAP32 Siblings)" "WAVE_1382_P4_UI_IMM_DDE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1382_p4_ui_imm_dde.exe
run "wave_1381_p4_nt_k32_env_eintr (Wave 1381: Pass-4 Core NTDLL, Kernel32, Security, Loader, Env, AFD & Syscall EINTR Siblings)" "WAVE_1381_P4_NT_K32_ENV_EINTR OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1381_p4_nt_k32_env_eintr.exe
run "wave_1383_p4_net_com_media (Wave 1383: Pass-4 Net, TLS, RPC/ORPC, Media, COM/WinRT & Web Siblings)" "WAVE_1383_P4_NET_COM_MEDIA OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1383_p4_net_com_media.exe
run "wave_1384_p4_gfx_ole_ui2 (Wave 1384: Pass-4 final closure: Vulkan present bounds, OLE32 StgConvertVariantToProperty/DataCache DIB/copy_med, oledrag GlobalLock, ATL AtlModuleTerm writable probe, User32 ActCtx/DispatchMessage 0-XMM/xproc_send probes, ComCtl32 TaskDialog/SmoothScroll/notify_target, WIC PNG read wrap)" "WAVE_1384_P4_GFX_OLE_UI2 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1384_p4_gfx_ole_ui2.exe
run "wave_1380_p4_sec_pipe_sync (Wave 1380: Pass-4 pipe/file/sync/process/shobj/iocp/hbroker/spawn/console/comm/ws2/kuser fixes)" "WAVE_1380_P4_SEC_PIPE_SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1380_p4_sec_pipe_sync.exe
run "wave_1385_conf_script_xml (Wave 1385: Win11 26100 wshom.ocx, itss:protocol CHM/CombineUrl, ddraw WS_MAXIMIZE/SC_MAXIMIZE/refcounts)" "WAVE_1385_CONF_SCRIPT_XML OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1385_conf_script_xml.exe
run "wave_1387_conf_msi_shell (Wave 1387: Win11 26100 msi/shell32/shlwapi conformance burn-down)" "WAVE_1387_CONF_MSI_SHELL OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1387_conf_msi_shell.exe
run "wave_1386_conf_gdi_dwrite (Wave 1386: Win11 26100 GDI32/GDI+ conformance — D3DKMTCreateDCFromMemory formats, Arial/Times VDMX, core font OTM/name-table parity)" "WAVE_1386_CONF_GDI_DWRITE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1386_conf_gdi_dwrite.exe
run "wave_1388_conf_crt_crypto (Wave 1388: Win11 Conformance CRT & Crypto OCSP/AIA/I10_OUTPUT)" "WAVE_1388_CONF_CRT_CRYPTO OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1388_conf_crt_crypto.exe
run "wave_1390_vk_child_wsi (Wave 1390: Vulkan WS_CHILD WSI subsurface lifecycle, resize, minimize, reparent & teardown)" "WAVE_1390_VK_CHILD_WSI OK" ${NO_VK:+skip="WAVE_1390_VK_CHILD_WSI SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1390_vk_child_wsi.exe
run "wave_1391_h3b_core_locks (Wave 1391: Hunt-3B multi-core lock sharding, rwlocks, per-thread BSTR cache, off-lock I/O, per-inode/per-fence futex)" "WAVE_1391_H3B_CORE_LOCKS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1391_h3b_core_locks.exe
run "wave_1389_conf_user32_comctl (Wave 1389: Win11 26100 user32 parent/owner, Tile/Cascade/ArrangeIconicWindows, SendInput hardware, GetMouseMovePointsEx, DestroyWindow pos, WS_VISIBLE style; comctl32 ImageList color table, tab/trackbar painting; imm32 IMCC)" "WAVE_1389_CONF_USER32_COMCTL OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1389_conf_user32_comctl.exe
run "wave_1394_h3b_gdi_dwrite (Wave 1394: Hunt-3B/C/D/E GDI/DWrite unlocked blits & FreeType, zero-alloc extent/SBO text_out, per-thread shape_cache, bounded fallback_lists LRU, overflow-safe dib.h)" "WAVE_1394_H3B_GDI_DWRITE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1394_h3b_gdi_dwrite.exe
run "wave_1393_h3c_core_hotpath (Wave 1393: Hunt-3C hot-path 0-XMM & syscall latency + Hunt-3B msvcrt crt_locks)" "WAVE_1393_H3C_CORE_HOTPATH OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1393_h3c_core_hotpath.exe
run "wave_1393_h3c_core_hotpath gone (the page of a timeSetEvent callback goes between the check and the call; any other fault is still the program's; a synchronous kill waits for an event's signal)" "WAVE_1393_H3C_CORE_HOTPATH gone OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_TIMER_CALL_MS=100 TITANIA_STRICT=1 ../titania wave_1393_h3c_core_hotpath.exe gone
run "wave_1392_h3e_core_scale (Wave 1392: Hunt-3E algorithmic scaling, Hunt-3C pipe eventfd pool, Hunt-3A/3F core fixes)" "WAVE_1392_H3E_CORE_SCALE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1392_h3e_core_scale.exe
run "wave_1392_h3e_core_scale (Wave 1392: Hunt-3E algorithmic scaling, Hunt-3C pipe eventfd pool, Hunt-3A/3F core fixes)" "WAVE_1392_H3E_CORE_SCALE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_1392_h3e_core_scale.exe
run "wave_1395_h3_deadlock_vk_leaks (Wave 1395: Hunt-3A deadlocks, Hunt-3C Vulkan WSI cache, Hunt-3B/E loader/crypt32 scaling, Hunt-3F leaks)" "WAVE_1395_H3_DEADLOCK_VK_LEAKS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1395_h3_deadlock_vk_leaks.exe
run "wave_1396_sib_recmutex_fl (Wave 1396: recursive-mutex tt_nosuspend siblings, Hunt-3E file_lock scaling, Hunt-3C TlsSetValue 0-XMM)" "WAVE_1396_SIB_RECMUTEX_FL OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1396_sib_recmutex_fl.exe
run "wave_1397_h3d_unify_bugs (Wave 1397: Hunt-3D sid/random/poll_eintr/pe_view/winhttp unification & bug fixes + Hunt-3E RegExp global O(N) scaling)" "WAVE_1397_H3D_UNIFY_BUGS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1397_h3d_unify_bugs.exe
run "wave_1400_preexist_urlpct (Wave 1400: Pre-existing Win11 26100 regression fixes, process.cpp lowered-SP attach_sp, Hunt-3D P1-8 url_pct.h across 8 files, P1-5 dib.h across 4 files)" "WAVE_1400_PREEXIST_URLPCT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1400_preexist_urlpct.exe
run "wave_1399_conf_shell_crt (Wave 1399: Win11 26100 shell32 AutoComplete ANSI/Unicode/subclass, SHGetKnownFolderPath X64 on i386, SHBrowseForFolder headless rename, msvcrt __unDName 0x2800)" "WAVE_1399_CONF_SHELL_CRT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1399_conf_shell_crt.exe
run "wave_1401_titania_h_tls (Wave 1401: local-exec TLS, striped modlist, pure tt_ntstatus_to_dos_error, rwlock/random/dib/mpeg_audio cleanups, i386 SysWOW64 explorer fallback)" "WAVE_1401_TITANIA_H_TLS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1401_titania_h_tls.exe
run "wave_1398_h3_ui_scale_0xmm (Wave 1398: Hunt-3A/C/E/F UI scaling, window extra free, 0-XMM hot paths, timer min-heap, WM_PAINT dirty list, RichEdit deferred layout + delta undo, TreeView O(log N) TVI_SORT / O(1) TVI_FIRST)" "WAVE_1398_H3_UI_SCALE_0XMM OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1398_h3_ui_scale_0xmm.exe
run "wave_1402_h4_deadlock_leak (Wave 1402: Hunt-4A deadlocks/freeze-traps, flock_ns, Hunt-4F leaks, LocalLock/Unlock/Size 0-XMM, COM/dshow indexing & rwlocks, fd_io/poll_eintr)" "WAVE_1402_H4_DEADLOCK_LEAK OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1402_h4_deadlock_leak.exe
run "wave_1404_h4_ui_gdi_0xmm (Wave 1404: Hunt-4B/C/E UI/GDI/GDI+/Controls/Shell P0/P1 scaling, off-lock gdi_draw, rwlocks, 0-XMM hot paths, O(1) slot allocators)" "WAVE_1404_H4_UI_GDI_0XMM OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1404_h4_ui_gdi_0xmm.exe
run "wave_1403_h4_core_io_scale (Wave 1403: Hunt-4B/C/D/E core file, wildcards, share rwlock/per-entry, file_map rwlock, registry compact/save_tree/StrA, VM view/image_meta index, threadpool intrusive lists, fusion w==0, ESENT off-lock I/O, actctx rwlock, dbghelp off-lock load)" "WAVE_1403_H4_CORE_IO_SCALE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1403_h4_core_io_scale.exe
run "wave_1407_h4_unify_poll_riff (Wave 1407: Hunt-4D/4E/4B poll_eintr, signed-char UB, winmm_wave unaligned cast, fd_io off_t overflow, RtlNtStatusToDosError parity, url_pct/dib/rwlock/random, O(1) slot allocators & deque FIFOs)" "WAVE_1407_H4_UNIFY_POLL_RIFF OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1407_h4_unify_poll_riff.exe
run "wave_1405_h4_sibs_safety (Wave 1405: Hunt-4A sibling safety/TOCTOU/unwind-locks across 20 files + Hunt-4C/D/E cleanups)" "WAVE_1405_H4_SIBS_SAFETY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1405_h4_sibs_safety.exe
run "wave_1406_h4_k32_crt_net (Wave 1406: Hunt-4B/C/D/E K32/NTDLL/CRT/Winsock/DInput 0-XMM, Audio atomic+LRU, MSXML per-doc locks, Crypto/GIT/DNS rwlocks, WinINet/HTTP/Script/USP10/VFW/Sync)" "WAVE_1406_H4_K32_CRT_NET OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1406_h4_k32_crt_net.exe
run "wave_1408_h4_alloc_unify (Wave 1408: Hunt-4D dynamic allocator lookup elimination + Hunt-4E shell32_pidl/rpcrt4_ext side-table bounds + tt::UnwindLock)" "WAVE_1408_H4_ALLOC_UNIFY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1408_h4_alloc_unify.exe
run "com_server_state_1440 (what makes a process an RPC server for RpcMgmtSetServerStackSize, one process per state; first half)" "COM_SERVER_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania com_server_state_1440.exe -1
run "com_server_state_1440 (second half: what makes a process an RPC server for RpcMgmtSetServerStackSize, one process per state; which objects CoAllowSetForegroundWindow takes; COWAIT_DISPATCH_WINDOW_MESSAGES)" "COM_SERVER_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania com_server_state_1440.exe -2
run "com_wait_1440 (what CoWaitForMultipleHandles takes out of the message queue and what stays, WM_QUIT too; COM calls during the wait; a second CoInitializeSecurity; package dependencies that are not there)" "COM_WAIT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania com_wait_1440.exe
run "wave_1409_h4_tls_apc_iocp (Wave 1409: Hunt-4 Finale — local-exec TLS, APC payload drop on teardown/OOM, lock-free CloseHandle/ExitThread async_io_inflight & httpapi queue count, 0-XMM wmemcpy_s/wmemmove_s)" "WAVE_1409_H4_TLS_APC_IOCP OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1409_h4_tls_apc_iocp.exe
run "wave_1411_h4_sibs_reg_io (Wave 1411: Hunt-4 MountIoState durability barriers, TEB.LastStatusValue parity on dirwatch/iocp/pipe/process_suspend, final builtin allocator unification)" "WAVE_1411_H4_SIBS_REG_IO OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1411_h4_sibs_reg_io.exe
run "wave_1413_conf_net_ws2 (Wave 1413: Win11 26100 ws2_32/winhttp/http/wininet conformance burn-down)" "WAVE_1413_CONF_NET_WS2 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1413_conf_net_ws2.exe
run "wave_1410_h4_sibs_d2d_dshow_flush (Wave 1410: Hunt-4 sibling batches 1+2: crypt32 file_save gens, d2d1 FUnlock/atlas/cycle guard, esent compact durability, atomic key/msi saves, dshow back-pointer pins, XInput guard, LastStatusValue, LRU)" "WAVE_1410_H4_SIBS_D2D_DSHOW_FLUSH OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1410_h4_sibs_d2d_dshow_flush.exe
run "wave_1412_preexist_fixes (Wave 1412: ProcessExecuteFlags 0x9, OleCreateLinkFromData, child WM_MOUSEACTIVATE, GR_USEROBJECTS_PEAK, direct PropVariantClear/Copy, SafeArray 2D)" "WAVE_1412_PREEXIST_FIXES OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1412_preexist_fixes.exe
run "wave_1415_conf_user32 (Wave 1415: Win11 26100 user32/win32u/comctl32 conformance burn-down)" "WAVE_1415_CONF_USER32 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1415_conf_user32.exe
run "wave_1414_conf_nt_psapi (Wave 1414: Win11 26100 Wine conformance burn-down — ntdll, psapi, sxs, dbghelp)" "WAVE_1414_CONF_NT_PSAPI OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1414_conf_nt_psapi.exe
run "wave_1416_conf_user32_dinput (Wave 1416: Win11 26100 user32 + dinput conformance burn-down Pass 2)" "WAVE_1416_CONF_USER32_DINPUT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1416_conf_user32_dinput.exe
run "wave_1417_conf_kernel32 (Wave 1417: Win11 26100 Wine conformance burn-down — kernel32)" "WAVE_1417_CONF_KERNEL32 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1417_conf_kernel32.exe
run "wave_1418_conf_url_setup (Wave 1418: Win11 26100 Wine conformance burn-down — mscms/comdlg32/setupapi/urlmon)" "WAVE_1418_CONF_URL_SETUP OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1418_conf_url_setup.exe
run "test_hunt5_perf_scale (Wave 1421: Hunt-5 P0 perf/scale — D2D1/DWrite 0-XMM locks, Profile rwlock, XWindow O(1) alloc, ESENT tombstones/TOCTOU, RichEdit cf_map/UTF-8, USP10 ABC eviction)" "TEST_HUNT5_PERF_SCALE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_perf_scale.exe
run "test_hunt5_boundary (Wave 1420: guest-boundary safety — unprobed derefs under locks, TOCTOU snapshots, SEH unwind lock/condvar cleanup)" "TEST_HUNT5_BOUNDARY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_boundary.exe
run "wave_1419_hunt5_sync (Wave 1419: Hunt-5 core deadlocks, suspend safety & sync hygiene)" "WAVE_1419_HUNT5_SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania wave_1419_hunt5_sync.exe
run "test_hunt5_vm_sync (Wave 1422: Hunt-5 VM AVL, WriteWatch, rwlocks, 3-state atom futex, AWE off-lock zero, ETW/SEH/CursorIcon, Win11 PAGE_GUARD/LastStatusValue/KUSER parity)" "TEST_HUNT5_VM_SYNC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_vm_sync.exe
run "test_hunt5_hot_misc (Wave 1423: Hunt-5 hot-path 0-XMM CRT/Heap/User32/GDI/OLEAUT/XInput/File + toolbar OOB + cryptxml UTF-8/Base64 + orpc/xaudio2/msi scaling)" "TEST_HUNT5_HOT_MISC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_hot_misc.exe
run "test_hunt5_com_spy (Wave 1424: recursive-mutex UnwindLock, shifting IMallocSpy & PropVariant unification, dshow_source DIB overflow, dshow_classes AVI pin leak & FIFO)" "TEST_HUNT5_COM_SPY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_com_spy.exe
run "test_hunt5_fd_pe_nt (Wave 1425: fd_io.h, pe_view.h, unaligned NtQueryInformationFile, 0-XMM NTDLL hot paths, pipe/wininet/comctl32/threadpool)" "TEST_HUNT5_FD_PE_NT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_fd_pe_nt.exe
run "test_hunt5_teardown_scale (Wave 1427: Hunt-5 empty-table teardown fast-paths, slots/FIFOs/side-tables, setupapi/devenum/dbghelp/d3d10, URL/ctype/ScopedLock)" "TEST_HUNT5_TEARDOWN_SCALE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_teardown_scale.exe
run "test_hunt5_media_spy (Wave 1426: MF/Audio/WinRT/P1-P4 shifting IMallocSpy & PropVariant unification, DestroyWindow fast-path, Pathname deque)" "TEST_HUNT5_MEDIA_SPY OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_media_spy.exe
run "test_hunt5_unify_lru (Wave 1428: fnv1a.h, strict UTF-8 str_conv.h, uiautomation/LRU maps, url_pct/ascii & pthread_mutex_destroy hygiene)" "TEST_HUNT5_UNIFY_LRU OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt5_unify_lru.exe
run "wave_1429_conf_ldap_print_acc_ddraw (Wave 1429: Win11 26100 Wine conformance burn-down — localspl/oleacc/ddraw/wldap32)" "WAVE_1429_CONF_LDAP_PRINT_ACC_DDRAW OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_BUNDLED=0 TITANIA_STRICT=1 ../titania wave_1429_conf_ldap_print_acc_ddraw.exe
run "wave_1430_conf_kernel32 (Wave 1430: Win11 26100 Wine conformance burn-down — kernel32)" "WAVE_1430_CONF_KERNEL32 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1430_conf_kernel32.exe
run "test_p1p2_misc_1433 (Wave 1433: P1/P2 misc missing exports — fusion PreBindAssembly/Ex, updspapi UpdSpSetDynamicStringW/ExA/ExW + UpdSpStringTableEnum, Win11 26100 oracle invariants)" "TEST_P1P2_MISC_1433 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p1p2_misc_1433.exe
run "test_p2_winrt_1433 (Wave 1433: 98 P2 WinRT DLL native exports — windows.ui.xaml, windows.devices.radios, windows.perception.stub, windows.storage.applicationdata, appxdeploymentclient)" "TEST_P2_WINRT_1433 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_winrt_1433.exe
run "test_p3_shell_1433 (Wave 1433: Win11 26100 shell32 ordinal-only closure #76/#160/#177/#187/#197/#206/#211/#212/#643/#646/#648, i386 stdcall arity)" "TEST_P3_SHELL_1433 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p3_shell_1433.exe
run "cli_tools_1433 (Wave 1433: builtin Windows CLIs — xcopy, find, findstr, fc, net, sc, tasklist, timeout, wscript/cscript, conhost)" "CLI_TOOLS_1433 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_cli_tools_1433.exe
run "test_missing_dlls_1433 (Wave 1433: builtin comcat, mlang, opcservices, windows.gaming.ui.gamebar)" "MISSING_DLLS_1433 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_missing_dlls_1433.exe
run "test_dplayx_ws2_1434 (Wave 1434: TIME_WAIT TCP re-listen, Win11 MEM_WRITE_WATCH no-trigger socket recv, offline DNS WSAHOST_NOT_FOUND)" "TEST_DPLAYX_WS2_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_dplayx_ws2_1434.exe
run "test_conf_net_ldap_meta_1434 (Wave 1434: rometadata Win11 IMetaDataImport/Import2/AssemblyImport/Tables + Windows.Foundation.winmd, iphlpapi probes/routes, wldap32 loopback)" "TEST_CONF_NET_LDAP_META_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_net_ldap_meta_1434.exe
run "conf_d3d_vk_1434 (Wave 1434: Vulkan WSI supportedUsageFlags parity, DestroyWindow before first present, dead surface caps/CreateSwapchain, minimized 0x0 swapchain clamp)" "CONF_D3D_VK_1434 OK" ${NO_VK:+skip="CONF_D3D_VK_1434 SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_d3d_vk_1434.exe
run "conf_web_sec_wsd_1434 (Wave 1434: Win11 26100 Wine conformance burn-down — wsdapi, inetmib1, itss/mk, httpapi, nsi, webservices, wintrust, vbscript)" "CONF_WEB_SEC_WSD_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_web_sec_wsd_1434.exe
run "test_conf_dev_dbg_cmd_1434 (Wave 1434: compstui PSPINFO/child UI, serialui port validation, imagehlp digest/bind, cfgmgr32 DEVINST/profile/class keys, hid virtual access, cmd dir/console/goto)" "TEST_CONF_DEV_DBG_CMD_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_dev_dbg_cmd_1434.exe
run "conf_media_sapi_1434 (Wave 1434: Win11 26100 Media/DirectShow/SAPI conformance burn-down — SAPI stream/MMAudioOut, MFPlay, WAVE sink, MFMediaEngine, VMR-7/9, VideoProcessorMFT)" "CONF_MEDIA_SAPI_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_media_sapi_1434.exe
run "test_conf_gfx_d3dkmt_gl_1434 (Wave 1434: Win11 26100 Wine conformance burn-down — win32u:d3dkmt, opengl32, ddraw, d2d1)" "TEST_CONF_GFX_D3DKMT_GL_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_gfx_d3dkmt_gl_1434.exe
run "conf_u32_dde_inp_mon_1435 (Wave 1435: Win11 26100 user32:dde, user32:input, and display orientation conformance fixes)" "CONF_U32_DDE_INP_MON_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_u32_dde_inp_mon_1435.exe
run "test_conf_midtier_tail_1434 (Wave 1434: Win11 26100 mid-tier conformance — localui, prntvpt, lz32, fsutil, odbc32, dmloader, dpvoice/dpnet, services, combobox, wbemprox, windows.devices.enumeration)" "TEST_CONF_MIDTIER_TAIL_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_midtier_tail_1434.exe
run "conf_smalltail_1435 (Wave 1435: Small-Tail Win11 26100 conformance — combase roapi/agile, marshal extconn, adsldp, advpack, msvcirt, pdh, riched20, qmgr BITS)" "CONF_SMALLTAIL_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_smalltail_1435.exe
run "siblings_hardening_a_1435 (Wave 1435: Batch A systemic sibling hardening — safe child names/symlinks, off-lock guest pointers, COM vtable probes + AppCall)" "TEST_SIBLINGS_HARDENING_A_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_siblings_hardening_a_1435.exe
run "wow64_dbghelp_1435 (Wave 1435: self-suspend ntdll leaf frame StackWalk64 + SetThreadContext, x64 WoW64 SYMOPT_INCLUDE_32BIT_MODULES)" "TEST_WOW64_DBGHELP_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wow64_dbghelp_1435.exe
run "siblings_hardening_d_1435 (Wave 1435 Batch D: fusion QI/symlink/off-lock, p2_inst_ext/p3_adsldpc off-lock, combase/mf COM probes + AppCall)" "SIBLINGS_HARDENING_D_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_siblings_hardening_d_1435.exe
run "siblings_hardening_c_1435 (Wave 1435: guest COM vtable validation + off-lock AppCall across shell32_pidl/uiautomation/wic/avifil32/atl/msxml + LogonUserA VIRTUAL)" "SIBLINGS_HARDENING_C_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_siblings_hardening_c_1435.exe
run "u32_gdi_xproc_sibs_1435 (Wave 1435: display DC OBJ_BITMAP/GetDeviceCaps, xproc WM_DDE_EXECUTE HGLOBAL identity, GetKeyNameTextA, COM vtable/AppCall hardening)" "U32_GDI_XPROC_SIBS_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_u32_gdi_xproc_sibs_1435.exe
run "conf_phase1_tail_1435 (Wave 1435: Phase 1 Win11 26100 conformance tail — D3DKMT NT obj types, Segoe UI/GetWindowDC, rebar/toolbar/propsheet, userenv/kbase, netcfgx, schtasks, storage/appmodel, ndis, cmd)" "CONF_PHASE1_TAIL_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_phase1_tail_1435.exe
run "conf_phase1_bails_1435 (Wave 1435: Phase 1 Win11 BAILs — HKLM CTF\\TIP seed, msctf full inputprocessor/TextStore/MTA, Control Panel .cpl enum, PROGMAN DDE server)" "CONF_PHASE1_BAILS_1435 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_phase1_bails_1435.exe
run "test_user32_win_msg_1434 (Wave 1434: Win11 26100 user32:win and user32:msg conformance burn-down)" "TEST_USER32_WIN_MSG_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_user32_win_msg_1434.exe
run "test_conf_k32_ntdll_psapi_1434 (Wave 1434: Win11 26100 kernel32/ntdll/psapi conformance burn-down + spawn pipe-EOF exit race)" "TEST_CONF_K32_NTDLL_PSAPI_1434 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_k32_ntdll_psapi_1434.exe
run "siblings_hardening_e1_1436 (Wave 1436: p2_launcher_ui_classes & p2_web_script_classes off-lock/COM/hostile-QI hardening + kbdlayout FR 0x40c)" "SIBLINGS_HARDENING_E1_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_siblings_hardening_e1_1436.exe
run "hostile_qi_a_1436 (Wave 1436: hostile QI / raw-vtable downcast & non-AddRef UAF hardening — dcomp, dwrite, d3d10, d3dcompiler)" "HOSTILE_QI_A_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hostile_qi_a_1436.exe
run "conf_wia_sched_advapi_1436 (Wave 1436: WIA IWiaDevMgr/IWiaDevMgr2/IEnumWIA_DEV_INFO, EventLog Application startup seed, WTHelperGetKnownUsages dynamic EKU enum)" "CONF_WIA_SCHED_ADVAPI_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_wia_sched_advapi_1436.exe
run "conf_combase_media_1436 (Wave 1436: SAPI i386 ABI & COM hardening, Audio Resampler MFT Win11 parity, VideoProcessorMFT fallback, ASF Extended Stream Properties bitrate)" "CONF_COMBASE_MEDIA_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_combase_media_1436.exe
run "hostile_qi_b_1436 (Wave 1436: hostile QI & spoofed vtable live-set hardening — RTWorkQ/MF/TaskSchd/WIC/OLE32/WBEM)" "HOSTILE_QI_B_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hostile_qi_b_1436.exe
run "marshal_sxs_wmi_sibs_1436 (Wave 1436: WinSxS 4-lane manifest hash, IExternalConnection parity, oleacc Win11 parity, WMI COM hardening, xmllite/shlwapi live-set CAS)" "TEST_MARSHAL_SXS_WMI_SIBS_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_marshal_sxs_wmi_sibs_1436.exe
run "conf_menu_input_gdifont_1437 (Wave 1437: menu bounds_of GetDesktopWindow desktop rect + multi-level mouse menu tracking + hidden-owner TrackPopupMenuEx)" "CONF_MENU_INPUT_GDIFONT_1437 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_menu_input_gdifont_1437.exe
run "services_schedsvc_asn1_1437 (Wave 1437: stisvc/WIA LocalService activation, schedsvc atsvc+ITaskSchedulerService RPC + demand-start + traversal/NDR hardening, Win11 builtin EKU OIDs)" "SERVICES_SCHEDSVC_ASN1_1437 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_services_schedsvc_asn1_1437.exe
run "conf_nls_comctl_gl_1437 (Wave 1437: fr-FR U+202F vs CP1252 0xA0, Win11 collation NORM_IGNORESYMBOLS/fr-FR/tr-TR/AE/kana/Hangul, propsheet DM_REPOSITION/WM_CHILDACTIVATE/wizard caption, treeview WM_KILLFOCUS paint)" "TEST_CONF_NLS_COMCTL_GL_1437 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_nls_comctl_gl_1437.exe
if have_dll d3d11.dll && have_dll dxgi.dll; then
    run "hostile_qi_d2d_ddraw_1436 (Wave 1436: D2D1 live-map pinning + DDraw live-set pinning against hostile QI/vptr downcasts)" "HOSTILE_QI_D2D_DDRAW_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hostile_qi_d2d_ddraw_1436.exe
else
    run "hostile_qi_d2d_ddraw_1436 (Wave 1436: D2D1 live-map pinning + DDraw live-set pinning without a GPU)" "HOSTILE_QI_D2D_DDRAW_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hostile_qi_d2d_ddraw_1436.exe nogpu
fi
run "winrt_cmd_comctl_1437 (Wave 1437: winrt_classes_ext lock/COM hardening, comctl32/shcore live-set lookup, user32_display bpp, combobox CBS_SIMPLE, cmd batch)" "TEST_WINRT_CMD_COMCTL_1437 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_winrt_cmd_comctl_1437.exe
run "hunt6_p0_io_boundary_1438 (Wave 1438: Hunt-6 P0/P1/P2 I/O & boundary hardening — xpw ReadFileEx, mailslot/flocks thread_gone, NtCreateNamedPipeFile INT64_MIN, HID/shobj/MprInfo/ICMP/FatalExit)" "TEST_HUNT6_P0_IO_BOUNDARY_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_p0_io_boundary_1438.exe
run "hunt6_wsi_crt_1438 (Hunt-6: Vulkan acquire timeout/surface-lost, Wayland DPI/scale/vblank/DRM, CRT lock contention, _sleep, 0-XMM locale getters)" "HUNT6_WSI_CRT_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_wsi_crt_1438.exe
run "hunt6_toctou_symlink_clocks_1438 (Wave 1438 Hunt-6: avifil32/powrprof/esent off-lock probes, DPA/winmm/crypt32/msacm/ws TOCTOU, dir_rm/cabinet/cli symlink hardening, audio/winspool/http clocks)" "HUNT6_TOCTOU_SYMLINK_CLOCKS_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 XDG_DATA_HOME=$PWD/$B/titania-test-trash-1438 ../titania test_hunt6_toctou_symlink_clocks_1438.exe
run "hunt6_ws2_ntio_gdi_1438 (Hunt-6: WS2/AFD/WriteWatch/NT-IO/GDI/User32 scaling, 0-XMM & HTMENU dblclk)" "HUNT6_WS2_NTIO_GDI_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_ws2_ntio_gdi_1438.exe
run "test_hunt6_core_ntdll_perf_1438 (Hunt-6 Wave E: Core NTDLL / ABI / Probing / Perf / Clocks / ABA)" "TEST_HUNT6_CORE_NTDLL_PERF_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_core_ntdll_perf_1438.exe
run "test_hunt6_sibs_p0_b1_1438 (Hunt-6 Sibling Scanwave P0 Batch 1: MSI/taskschd/ntdll/actctx/rasapi32/dxva2/dhcpcsvc/mscms/crypt32/httpapi hardening)" "TEST_HUNT6_SIBS_P0_B1_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_sibs_p0_b1_1438.exe
run "test_hunt6_sibs_perf_abi_1438 (Hunt-6 Sibling Scanwave Wave I: 0-XMM hot paths, HiDPI, live PEB/KUSD, RoInitialize, comm ioctl, FS hardening, pthread_destroy)" "TEST_HUNT6_SIBS_PERF_ABI_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_sibs_perf_abi_1438.exe
run "hunt6_opus_p0_1439 (Hunt-6 P0 siblings: modeless propsheet destroyed in WM_SHOWWINDOW/PSN_APPLY, spool symlinks, GetHGlobalFromStream forgery, CryptEncodeObjectEx *len race, es-ES AM/PM + FONTSIGNATURE + USE_CP_ACP/>256 number formats, TerminateThread/NtTerminateProcess(NULL) rundown, CRT new/strings/live-PEB env, Schedule RPC demand start)" "HUNT6_OPUS_P0_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_opus_p0_1439.exe
run "conf_dinput_tail_1436 (Wave 1436: Win11 26100 advpack/pdh/riched20 conformance + oleaut32 COM/TypeInfo hardening)" "TEST_CONF_DINPUT_TAIL_1436 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_dinput_tail_1436.exe
run "hunt6_wave_l_1439 (Wave L Hunt-6: richedit TOCTOU/COM/dead, oleaut32 0-XMM, AccProp 24B wire, MF/DShow/WGI/eventlog/wintrust/wmvcore/advpack/pdh/dinput)" "TEST_HUNT6_WAVE_L_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_wave_l_1439.exe
run "test_hunt6_sibs_batch3_1438 (Wave 1438: Hunt-6 Siblings Batch 3 — BM_CLICK disabled, GetAddrInfoExW timeval/i386, ascii.h, com_box.h, ABA/RENAME_NOREPLACE/O_NONBLOCK)" "TEST_HUNT6_SIBS_BATCH3_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_sibs_batch3_1438.exe
run "hunt6_wave_m_1439 (Hunt-6 Wave M: PEB CWD, 0-XMM ntdll leaves, schannel SecBufferDesc snapshot, xinput/rpcrt4/debugapi/threadpool/suspend siblings, normaliz)" "TEST_HUNT6_WAVE_M_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_wave_m_1439.exe
run "hunt6_wave_n_1439 (Hunt-6 Wave N: PEB StdHandles, CopyFileExW ABA, TreeView vis cache, ORPC run_in UAF/deadlock, ole32 FillLockBytes, COM AppCall)" "TEST_HUNT6_WAVE_N_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_wave_n_1439.exe
run "test_conf_phase1_wave_o_1439 (Wave O 1439: Win11 26100 kernel32:loader + wintypes conformance burn-down)" "TEST_CONF_PHASE1_WAVE_O_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_phase1_wave_o_1439.exe
run "wave_s_conf_media_gl_1439 (Wave S: amstream PullSplitter DDAllocatorSample dynamic GetMediaType upright flip + subrect/pitch + stopped EOS/flush eos_count_ isolation + Receive stopped parity)" "WAVE_S_CONF_MEDIA_GL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_s_conf_media_gl_1439.exe
run "test_hunt6_sibs_p0_b2_1438 (Hunt-6 Sibling Scanwave P0 Batch 2: COM live sets, cyclic JS, RTTI, MSXML/GDI+ iterative, mmio no-clobber, dirwatch nt_busy, NtSubmitIoRing, ATL)" "TEST_HUNT6_SIBS_P0_B2_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_sibs_p0_b2_1438.exe
run "test_hunt6_wave_r_1439 (Wave R 1439: WS2 COW .bss recv EFAULT, getsockopt len TOCTOU, esent symlink/dir, pipe Dekker wake, marshal/mfreader vtable probes, writewatch EINTR)" "TEST_HUNT6_WAVE_R_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_wave_r_1439.exe
run "wave_t_conf_win32u_wsd_1439 (Wave T: Phase 1 Win11 conformance ddraw exclusive focus restore, wsdapi, dmloader, inetmib1, win32u)" "TEST_WAVE_T_CONF_WIN32U_WSD_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_t_conf_win32u_wsd_1439.exe
run "wave_p_u32_d3d9_1439 (Wave P: explorer IShellDispatch2 vtable + AppCall, user32_misc/nonclient/listbox/combobox Win11 parity)" "TEST_WAVE_P_U32_D3D9_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_p_u32_d3d9_1439.exe
run "hunt6_dcomp_sync_com_perf_1438 (Hunt-6 Wave F: dcomp off-lock destroy/compose, sync RWLock/WCP/ABA, fd_io non-regular, COM probes, pthread_destroy, DWM/services)" "HUNT6_DCOMP_SYNC_COM_PERF_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hunt6_dcomp_sync_com_perf_1438.exe
run "test_hunt6_wave_q_1439 (Hunt-6 Wave Q: reg sync-watch UAF/nosuspend/symlink, svc traversal, sync/spawn/misc/ntdll ABA, live PEB env, 0-XMM CoTaskMem/ErrorMode/PropVariant, PV depth cap)" "TEST_HUNT6_WAVE_Q_1439 OK" sh -c 'exec env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 WAVEQ_PFX="$TITANIA_PREFIX" ../titania test_hunt6_wave_q_1439.exe'
run "wave_u_conf_shell_cmd_1439 (Wave U: SHAppBarMessage work-area ABN_POSCHANGED & hardening, lz32 OF_EXIST fallback, cmd dir switches, wbemprox parity, winhttp offline error parity)" "TEST_WAVE_U_CONF_SHELL_CMD_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_u_conf_shell_cmd_1439.exe
run "test_user32_clip_msg_p2_1438 (Wave 1438: user32 clipboard/win/msg/dialog/stdctrls + explorer Shell_TrayWnd + DD3 bg focus)" "TEST_USER32_CLIP_MSG_P2_1438 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_user32_clip_msg_p2_1438.exe
run "test_user32_controls_1440 (user32 for programs of subsystem 6.0: minimized and smallest window sizes, extended styles of a hidden window, trackbar in a hidden parent, menu separators and default item, clipboard and foreign children of an ending thread, toggle bit of a key)" "TEST_USER32_CONTROLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_user32_controls_1440.exe
if have_dll d3d11.dll && have_dll dxgi.dll; then
    run "test_wave_v_conf_tail_1439 (Wave V Phase 1 tail: d2d1 adaptive Linf curve flattening & tangent widening under non-uniform DPI, plus prntvpt/localui/odbc32 parity)" "TEST_WAVE_V_CONF_TAIL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_v_conf_tail_1439.exe
else
    run "test_wave_v_conf_tail_1439 (Wave V Phase 1 tail without DXVK: d2d1 geometry + prntvpt/localui/odbc32 parity)" "TEST_WAVE_V_CONF_TAIL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_v_conf_tail_1439.exe nogpu
fi
run "test_wave_x_cow_ntdll_1439 (Wave X 1439: CoW EFAULT siblings, pipe alertable NtCreateFile, i386 PE32+ NtQuerySection, pinned global atoms, overlapped read & QVM parity)" "TEST_WAVE_X_COW_NTDLL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_x_cow_ntdll_1439.exe
run "wave_y_comctl_advapi_1439 (Wave Y: PropertySheet show/paint Z-order & deferred PSN_QUERYINITIALFOCUS, TreeView visible TVM_SELECTITEM sync WM_PAINT)" "TEST_WAVE_Y_COMCTL_ADVAPI_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_y_comctl_advapi_1439.exe
run "test_wave_ae_k32_vm_loader_1439 (Wave AE: fill_random CoW EFAULT, SEC_IMAGE DYNAMIC_BASE relocation, NtLoadKey3 handle precedence under UAC, NtMakePermanentObject)" "TEST_WAVE_AE_K32_VM_LOADER_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ae_k32_vm_loader_1439.exe
run "wave_ac_u32_menu_sys_1439 (Wave AC: user32 VkKeyScan US '<', hit_test input source, PM_NOREMOVE+RIDEV_NOLEGACY, multi-hop AttachThreadInput, xproc ClipCursor/SwitchDesktop/cursor)" "TEST_WAVE_AC_U32_MENU_SYS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ac_u32_menu_sys_1439.exe
run "wave_z_k32_preexist_1439 (Wave Z: CREATE_SUSPENDED pre-resume PEB/TEB NULL/0 + remote-thread restore, actctx Section 1 full encoded identity)" "WAVE_Z_K32_PREEXIST_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wave_z_k32_preexist_1439.exe
run "test_wave_ag_ntdll_seh_1439 (Wave AG SEH/exception Win11 parity: __fastfail debugger event, KUED routing & breakpoint IP fixup, debugger context isolation, XSTATE AVX INIT_STATE reset, i386 RtlUnwind Eax & RtlCaptureContext segments)" "TEST_WAVE_AG_NTDLL_SEH_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ag_ntdll_seh_1439.exe
run "test_wave_ad_u32_win_msg_1439 (Wave AD 1439: comctl32:button v5/v6, edit focus/mouse, dialog modal/CreateDialog, placement/nc_calc/SC_SIZE/RedrawWindow/xproc, SendMessageCallback/WM_QUIT/kbd WM_CHAR/VK_F1/VK_APPS)" "TEST_WAVE_AD_U32_WIN_MSG_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ad_u32_win_msg_1439.exe
run "wave_aj_dinput_1439 (Wave AJ: DirectInput headless SendInput scancode, wl_keyboard.enter held Acquire vs Unacquire reset parity, BuildActionMap/SetActionMap validation)" "TEST_WAVE_AJ_DINPUT_1439 OK" env -u XKB_DEFAULT_RULES -u XKB_DEFAULT_MODEL -u XKB_DEFAULT_VARIANT -u XKB_DEFAULT_OPTIONS WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server XKB_DEFAULT_LAYOUT=us TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wave_aj_dinput_1439.exe
run "test_wave_af_k32_ws2_1439 (Wave AF 1439: kernel32 heap 8B header, pipe xproc IOCP relay, debugapi exit/order, spawn parent_attr & xproc nested jobs, nls collation)" "TEST_WAVE_AF_K32_WS2_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_af_k32_ws2_1439.exe
run "wave_ak_shell_svc_wmi_gl_1439 (Wave AK: WMI __SystemSecurity::GetSD self-relative Admin SD & ROOT\\DEFAULT SystemRestore class/Enable)" "TEST_WAVE_AK_SHELL_SVC_WMI_GL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ak_shell_svc_wmi_gl_1439.exe
run "wave_ab_clis_dm_1439 (Wave AB: Phase 1.2 DirectMusic dmband/dmcompos/dmstyle/dmime/dmscript & msscript.ocx Win11 conformance + mlang/opcservices/gamebar/CLI)" "TEST_WAVE_AB_CLIS_DM_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ab_clis_dm_1439.exe
run "test_wave_ai_ntdll_exc64_1439 (Wave AI: ProcessExecuteFlags x64 0xD, ThreadZeroTlsCell HWBP-safe, NtQueueApcThreadEx2 CALLBACK_DATA_CONTEXT & KiUserApcDispatcher 0x530, x64 ThreadWow64Context & TEB64 CPU area)" "TEST_WAVE_AI_NTDLL_EXC64_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ai_ntdll_exc64_1439.exe
run "test_wave_ah_p1_tail_1439 (Wave AH Phase 1 tail: CWMADecMediaObject WMAv2 superframe trailing-frame parity, multi-pkt skip, flush, drain, unpadded guard)" "TEST_WAVE_AH_P1_TAIL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ah_p1_tail_1439.exe
run "test_wave_al_psapi_mon_seh32_1439 (Wave AL: PSAPI WoW64 module lists & casing/path parity, user32:monitor DPI phys_map, i386 seh32 Next monotonicity)" "TEST_WAVE_AL_PSAPI_MON_SEH32_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_al_psapi_mon_seh32_1439.exe
run "wave_ao_sec_xml_sync_1439 (Wave AO 1439: LogonUser NT AUTHORITY service accounts/tokens/GetUserName, xmllite IXmlWriter i386 vtable, MWMO_WAITALL msgqueue join)" "TEST_WAVE_AO_SEC_XML_SYNC_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ao_sec_xml_sync_1439.exe
run "wave_aq_loader_tray_1439 (Wave AQ: comctl32 v5 vs v6 distinct HMODULEs, WinSxS path, DllGetVersion 5.82/6.10, v6-only EAT/GetProcAddress filtering, #411 ordinal, ActCtx/FreeLibrary isolation)" "WAVE_AQ_LOADER_TRAY_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_aq_loader_tray_1439.exe
run "wave_am_comctl_combo_1439 (Wave AM: ComboBox dropped-popup teardown & bounded WM_PAINT drain, ListBox LB_DELETESTRING->EVENT_OBJECT_DESTROY->LB_RESETCONTENT->WM_DELETEITEM)" "TEST_WAVE_AM_COMCTL_COMBO_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_am_comctl_combo_1439.exe
run "test_wave_as_svc_prof_1439 (Wave AS: Wow64Get/SetThreadContext ControlWord zero-extend & TEB64 CPU area sync, ServiceProfiles skeleton dirs, SHGetFolderPath/KnownFolderPath Default User & service-token profiles, CreateEnvironmentBlock/GetUserProfileDirectory service profiles)" "TEST_WAVE_AS_SVC_PROF_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_as_svc_prof_1439.exe
run "test_wave_an_u32_win_msg_1439 (Wave AN 1439: SW_SHOWNA Z-order, skip-BeginPaint erase, GWL_STYLE NCPAINT, WM_CHAR/WM_CONTEXTMENU source, AttachThreadInput detach bg_focus, modal exit owner enable, capture/EnableWindow/HWND_MESSAGE/SYSKEY/desktop-fg, owned Z-order, RedrawWindow/SetWindowRgn/PrintWindow, SendMessageTimeout, cross-thread destroy)" "TEST_WAVE_AN_U32_WIN_MSG_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_an_u32_win_msg_1439.exe
run "wave_ap_wow64_dbg_1439 (Wave AP 1439: WoW64 PEB64/RUPP64/BeingDebugged, attach-time suspend & dead ProcessDebugFlags, 64->32 SetThreadContext narrowing & DRs)" "TEST_WAVE_AP_WOW64_DBG_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ap_wow64_dbg_1439.exe
run "wave_au_ui_tail_1439 (Wave AU: TreeView TVM_EDITLABEL focus order & WM_KILLFOCUS non-erase repaint, BS_OWNERDRAW v6 vs v5 WM_ERASEBKGND WM_CTLCOLORBTN, ComboBox Win11 dropped height & ComboLBox style)" "TEST_WAVE_AU_UI_TAIL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_au_ui_tail_1439.exe
run "wave_av_shell_trust_1439 (Wave AV: shell32 user32!WaitForInputIdle PE IAT & DDE hook dispatch, CryptCATOpen <13B vs >=13B Win11 parity, msinfo32 shell32.dll toolhelp parity)" "TEST_WAVE_AV_SHELL_TRUST_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_av_shell_trust_1439.exe
run "wave_az_ws2_1439 (Wave AZ: SOCK_RAW WSASocket(0,0,IPPROTO_RAW), SO_PROTOCOL_INFOW, IPv4/IPv6 raw sockopts + IPV6_V6ONLY, ICMP/ICMPv6 loopback echo filter, WSAConnectByNameA/W loopback & pointer safety)" "TEST_WAVE_AZ_WS2_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_az_ws2_1439.exe
run "wave_ax_com_skel_1439 (Wave AX 1439: tt::AggCom AppCall/outer-vtable/SEH/reentrancy, Com::try_addref, skeleton spool\\drivers\\color & sRGB ICM staging, services keep_env TITANIA_TEST_SKELETON_VERSION, unified service_profile helper)" "TEST_WAVE_AX_COM_SKEL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ax_com_skel_1439.exe
run "wave_ba_dbghelp_1439 (Wave BA: Win11 64->32 WoW64 host-layer modules in dbghelp, ReadProcessMemory PE64 headers, GetMappedFileNameW, and debugapi LOAD_DLL/STATUS_WX86_BREAKPOINT)" "TEST_WAVE_BA_DBGHELP_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ba_dbghelp_1439.exe
run "wave_ay_auth_proc_1439 (Wave AY: WinVerifyTrust pWintrustData/WTD_CHOICE_CERT non-dangling pointers, CREATE_SUSPENDED deferred EXE IAT snap, job exit IOCP ordering, iexplore.exe stubs)" "TEST_WAVE_AY_AUTH_PROC_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ay_auth_proc_1439.exe
run "wave_bc_com_outer_1439 (Wave BC 1439: guest-outer COM delegation probing+AppCall across 12 sibling files and NULL-REFIID QI/factory guards across 12 sibling files)" "TEST_WAVE_BC_COM_OUTER_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_BUNDLED=0 TITANIA_STRICT=1 ../titania test_wave_bc_com_outer_1439.exe
run "wave_bb_cmd_1439 (Wave BB 1439: cmd.exe in-process nested cmd/pipes/for-f speedup, cmd /c quoting & qualifiers, .bat/.cmd ERRORLEVEL & LastRetCode parity, call :label 2nd %-expansion, if-else chaining, copy /a /b & move, dir /O, for /f tokens=)" "TEST_WAVE_BB_CMD_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bb_cmd_1439.exe
run "wave_bd_rpm_vq_1439 (Wave BD: WPM/RPM wraparound & signedness, 47-bit read/write_mem64, dbgeng/dbghelp PAGE_GUARD & i386 >4GiB, 64->32 WoW64 NtQueryVirtualMemory/VirtualQueryEx parity)" "TEST_WAVE_BD_RPM_VQ_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bd_rpm_vq_1439.exe
run "test_wave_aw_u32_burn_1439 (Wave AW 1439: ImmDisableIME focus, DrawMenuBar child, TrackPopupMenu/MNS_NOTIFYBYPOS/SC_KEYMENU, TranslateAccelerator, HTSYSMENU/NCRBUTTONDOWN, TrackMouseEvent WM_SYSTIMER, ReleaseCapture/MoveWindow/coalesce/DragDetect, WinEvent OUTOFCONTEXT/TID, recursive hooks, AttachThreadInput/SS_ETCHEDHORZ)" "TEST_WAVE_AW_U32_BURN_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_aw_u32_burn_1439.exe
run "wave_be_iphlp_dns_1439 (Wave BE 1439: IcmpSendEcho timeout=0, GetBestInterfaceEx 0.x.y.z, GetBestRoute2 index-before-source & RTN_LOCAL owner & :: global source, DnsQuery vs Extract wDataLength, local hostname A/AAAA, DnsQueryConfig DNS_ADDR_ARRAY::Family==0)" "TEST_WAVE_BE_IPHLP_DNS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania test_wave_be_iphlp_dns_1439.exe
run "wave_bf_shell_vk_1439 (Wave BF 1439: Vulkan minimized-WSI VK_SUBOPTIMAL_KHR & cross-process named-NT / KMT Vulkan+D3DKMT sharing)" "TEST_WAVE_BF_SHELL_VK_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bf_shell_vk_1439.exe
run "wave_bi_p1_tail2_1439 (Wave BI Phase-1 tail-2: CreateStdDispatch separate inner IUnknown when outer==NULL, COM identity, NULL-REFIID/ppv guards, Invoke, outer delegation)" "TEST_WAVE_BI_P1_TAIL2_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_BUNDLED=0 TITANIA_STRICT=1 ../titania test_wave_bi_p1_tail2_1439.exe
run "wave_bg_p1_tail_1439 (Wave BG Phase 1 tail: Session 1 explorer.exe host & WMI Win32_Process LIKE parity, NLS small-kana/halfwidth-form/NKo/Kana-Hebrew/Romansh collation, dinput8 BuildActionMap dwCRC, wmvcore ASF max_bitrate fallback)" "TEST_WAVE_BG_P1_TAIL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bg_p1_tail_1439.exe
run "test_wave_bh_u32_sibs_1439 (Wave BH 1439: FindWindow(NULL,NULL), tooltip/MB_TOPMOST keep owner Z-order, promoted owner keeps owned popups above / unpromoted on destroy / new owned below, Session-0 service winstation + WinDisc monitor, WM_POINTER input source)" "TEST_WAVE_BH_U32_SIBS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_MSGBOX=dialog TITANIA_STRICT=1 ../titania test_wave_bh_u32_sibs_1439.exe
run "wave_bj_wow64_sxs_1439 (Wave BJ 1439: 64->32 WoW64 PBI PEB64/RUPP64 parity, remote i386 NtWow64QIP64 PEB64, NtCreateUserProcess WoW64 PEB/TEB, and SxS Win11 parity)" "TEST_WAVE_BJ_WOW64_SXS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bj_wow64_sxs_1439.exe
run "wave_bl_media_1439 (Wave BL media conformance: WMAsfReader ASF File Properties packet-overhead bitrate estimation, FilterMapper2 builtin filters & merit-sorted DMOs with DMOWrapperFilter binding)" "TEST_WAVE_BL_MEDIA_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bl_media_1439.exe
run "wave_bn_nt_k32_1439 (Wave BN 1439: WoW64 PEB64->Ldr PEB_LDR_DATA64 + main EXE entry & suspended hide/restore, and debug object kill_on_exit=0 early detach before process_start)" "TEST_WAVE_BN_NT_K32_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bn_nt_k32_1439.exe
run "wave_bk_net_http_1439 (Wave BK 1439: dhcpcsvc NULL+0, winhttp QueryHeaders MAX+1/NUMBER64/UNLOAD_NOTIFY_EVENT/redirect cbs, wininet LAN flags/NO_CACHE_WRITE/empty headers/unsent CRLF/NULL ReadFile/cb mutation/DNS cache/gzip CL/async partial+IRF_NO_WAIT, urlmon HTTP BindToStorage+BindToObject)" "TEST_WAVE_BK_NET_HTTP_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bk_net_http_1439.exe
run "wave_bo_wmvcore_tail_1439 (Wave BO 1439: shared src/util/asf_bitrate.h packet-overhead bitrate estimation in qasf + wmvcore and CLSID_WICDdsEncoder BC1/BC2/BC3 multi-mip round-trip)" "TEST_WAVE_BO_WMVCORE_TAIL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bo_wmvcore_tail_1439.exe
run "wave_bp_http_com_1439 (Wave BP 1439: IWinHttpRequest Invoke/methods Win11 parity, per-chunk WinHttpQueryDataAvailable buffering, and CLSID_HttpProtocol async Start/Read/Abort/Terminate)" "TEST_WAVE_BP_HTTP_COM_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bp_http_com_1439.exe
run "wave_bq_sec_ldap_1439 (Wave BQ 1439: comdlg IFileDialogCustomize control event filtering, wldap32 LDAP_OPT_SSL 0/1 & port 636 v3 auto-TLS, ldap_parse_result NULL res, ldap_get_next_page_s total_count zeroing)" "TEST_WAVE_BQ_SEC_LDAP_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bq_sec_ldap_1439.exe
run "test_wave_br_mdi_scroll_1439 (Wave BR 1439: ScrollBar SB_CTL/VALUECHANGE/ScrollDC/ScrollWindowEx, ListBox LB_SETCOUNT order, MDI SW_MINIMIZE/0x003F/WM_MDIREFRESHMENU/caption/SWP_FRAMECHANGED/WM_MDIDESTROY, ComboBox CB_SETCURSEL edit-notify suppression)" "TEST_WAVE_BR_MDI_SCROLL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_br_mdi_scroll_1439.exe
run "test_wave_bm_u32_burn2_1439 (Wave BM 1439: LoadKeyboardLayoutEx replace/unload, sticky alpha==0 layered click-through, xproc GetWindowPlacement/WindowFromPoint/PrintWindow, xthread child AttachThreadInput+GetWindowInfo, async xthread fg deactivation, WM_SYSTIMER, dialog focus/activation/radio, !fg_mine SetActiveWindow, WS_CLIPCHILDREN erase, SW_MINIMIZE order, SetParent visible popup)" "TEST_WAVE_BM_U32_BURN2_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bm_u32_burn2_1439.exe
if have_dll d3d11.dll && have_dll dxgi.dll; then
    run "wave_bu_dev_gfx_sys_1439 (Wave BU 1439: Direct2D cross-factory D2DERR_WRONG_FACTORY isolation on shared ID3D11Device across CopyFromBitmap/CopyFromRenderTarget/DrawBitmap/SetTarget/CommandList/DrawGeometryRealization/PushLayer)" "TEST_WAVE_BU_DEV_GFX_SYS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bu_dev_gfx_sys_1439.exe
else skip wave_bu_dev_gfx_sys_1439 "set TITANIA_DLL_PATH to a DXVK build"; fi
run "wave_bv_reg_stdctrls_1439 (Wave BV 1439: ComboBox/Edit WM_SETFOCUS/EN_SETFOCUS/EM_SETSEL/WM_CTLCOLOREDIT ordering, 0x0167 CBEC_KILLCOMBOFOCUS + WM_LBUTTONUP/CBN_SELENDCANCEL, WM_SETREDRAW forwarding & WM_SETTEXT EN_UPDATE/EN_CHANGE suppression)" "TEST_WAVE_BV_REG_STDCTRLS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bv_reg_stdctrls_1439.exe
run "wave_bs_threads_rwlock_1439 (Wave BS 1439: tt_threads_lock pthread_rwlock_t concurrent readers/writers/affinity/toolhelp/sysinfo/tls/user32/suspend stress)" "TEST_WAVE_BS_THREADS_RWLOCK_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bs_threads_rwlock_1439.exe
run "wave_bt_dplay_sapi_mf_1439 (Wave BT 1439: Win11 26100 Media Foundation conformance burn-down — Sequencer topology provider, SimpleTypeHandler, MFGetTopoNodeCurrentType, MFRequireProtectedEnvironment, MPEG4 sink, PresentationClock custom time source & sinks, EventQueue Shutdown, SampleGrabber, SAR, MediaSession)" "TEST_WAVE_BT_DPLAY_SAPI_MF_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bt_dplay_sapi_mf_1439.exe
run "wave_bw_shell_oa_re_1439 (Wave BW 1439: Get/SetSecurityInfo SE_REGISTRY_KEY SACL privilege parity + SE_WMIGUID_OBJECT pseudo-handles, Win11 well-known SIDs 72/73/77/82, CryptoAPI Defaults registry)" "TEST_WAVE_BW_SHELL_OA_RE_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bw_shell_oa_re_1439.exe
run "wave_bx_comctl_combase_ws2_1439 (Wave BX 1439: UpDown WM_LBUTTONUP EM_SETSEL/SB_ENDSCROLL order & UDM_GET*32 probing, ws2_32 SO_REUSEADDR/SO_EXCLUSIVEADDRUSE UDP/TCP matrix & teardown order)" "TEST_WAVE_BX_COMCTL_COMBASE_WS2_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bx_comctl_combase_ws2_1439.exe
run "wave_bz_sec_dup_kf_1439 (Wave BZ 1439: FOLDERID_Public* known folders + ProgramData skeleton, CreateProcess proc/thread SD propagation, ObDuplicateObject dual-token widening + DUPLICATE_CLOSE_SOURCE)" "TEST_WAVE_BZ_SEC_DUP_KF_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_bz_sec_dup_kf_1439.exe
run "wave_cb_p1_tail_1439 (Wave CB 1439: qmgr BITS 2.5/3.0/5.0 IBackgroundCopyJob4/5 & GetTimes, msxml_http/msxml/activeds QI/AppCall/pointer probing, windows.storage CompletedOpenReadOp AppCall & winrt_net out-ptr probes)" "TEST_WAVE_CB_P1_TAIL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_cb_p1_tail_1439.exe
run "wave_by_u32_burn3_1439 (Wave BY 1439: WM_NCMOUSELEAVE on capture, xproc fg/rawinput RIM_INPUT+EXINPUTSINK+topmost occlusion, MDI pre-HCBT restore/3x focus bounce/SW_RESTORE/REORDER, active minimized restore, xthread WM_ACTIVATEAPP, WS_EX_COMPOSITED+CS_HREDRAW update rgns, SetFocus local fg takeover)" "TEST_WAVE_BY_U32_BURN3_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_by_u32_burn3_1439.exe
run "wave_cc_u32_aux_marshal_1439 (Wave CC 1439: COM same-apt TABLESTRONG disconnect CO_E_OBJNOTCONNECTED vs xapt TABLEWEAK CO_E_OBJNOTREG, Edit unfocused EM_SETSEL WM_CTLCOLOREDIT gating, recursive WM_DRAWCLIPBOARD suppression, UnregisterDeviceNotification faulting-ptr ERROR_SERVICE_SPECIFIC_ERROR, Keyboard Layouts registry seeding)" "TEST_WAVE_CC_U32_AUX_MARSHAL_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_cc_u32_aux_marshal_1439.exe
run "wave_ca_mf_dinput_1439 (Wave CA 1439: MF EndGetEvent E_FAIL, SampleGrabber StreamSink refcount detach, TopoLoader TYPE_NOT_SET no-enum, MediaSession pre-start SetRate/PLAY no-op/Shutdown, sync MFT 5-step + seek stop/trim + MEEndOfStream-vs-seek race + source shutdown + topology reuse)" "TEST_WAVE_CA_MF_DINPUT_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ca_mf_dinput_1439.exe
run "wave_cd_dwp_kbdus_1439 (Wave CD 1439: kbdus.dll builtin KbdLayerDescriptor 64-bit KBDTABLES ABI, 2-pass EndDeferWindowPos WM_WINDOWPOSCHANGING-first + single REORDER, ShowWindow SW_NORMALNA 0xCC + MDI maximized switch & SC_CLOSE)" "TEST_WAVE_CD_DWP_KBDUS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_cd_dwp_kbdus_1439.exe
run "wave_ch_ns_blocked_sibs_1439 (Wave CH 1439: nested tt_nosuspend around tt_ns_blocked blocking waits in audio_pw/pipe/shobj/iocp under heavy SuspendThread/ResumeThread churn)" "TEST_WAVE_CH_NS_BLOCKED_SIBS_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ch_ns_blocked_sibs_1439.exe
run "wave_cg_mfplat_1439 (Wave CG 1439: IMFVideoSampleAllocator(Ex) D3D12 resource allocation, Win11 heap flags 0x44/0x84, cold allocation/recycling, D3D12 DxgiBuffer safety & zero-leak teardown)" "TEST_WAVE_CG_MFPLAT_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_cg_mfplat_1439.exe
run "wave_ce_ddraw_reg_1439 (Wave CE 1439: ddraw NULL/pending cross-thread foreground loss DDERR_NOEXCLUSIVEMODE & DDERR_WRONGMODE, non-fg no WS_EX_TOPMOST, WM_ACTIVATEAPP show & clear DDSCL_NOWINDOWCHANGES promotion)" "TEST_WAVE_CE_DDRAW_REG_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_ce_ddraw_reg_1439.exe
run "wave_cf_dbg_d3dkmt_1439 (Wave CF 1439: pthread_rwlock_t nested tt_nosuspend suspend-safety under SuspendThread + frozen debuggee CreateRemoteThread contention)" "TEST_WAVE_CF_DBG_D3DKMT_1439 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wave_cf_dbg_d3dkmt_1439.exe
run "p2_p4_doc_stubs_1440 (Phase 2 Wave 1A: msdrm 89 exports, rasdlg 36 exports, dsuiext 4 exports, regapi RegIsMachinePolicyAllowHelp, query & nddeapi Win11 parity)" "TEST_P2_P4_DOC_STUBS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_p4_doc_stubs_1440.exe
run "p2_i386_ws2_ctrl_ddraw_1440 (Phase 2 Wave 1E: i386/x64 ws2_32 SIO_ADDRESS_LIST_QUERY 4 vs 8, comctl32 v6 vs user32 v5 LBS_NODATA LB_GETTEXTLEN/LB_GETTEXT, ddraw shell/QI probes)" "TEST_P2_I386_WS2_CTRL_DDRAW_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_BUNDLED=0 TITANIA_STRICT=1 ../titania test_p2_i386_ws2_ctrl_ddraw_1440.exe
run "p2_com_mf_wmv_1440 (Phase 2 Wave 1D 1440: MF H264Enc/EVR VideoProcessor/SampleCopier/FileMediaSink/DMO latency/IPropertyStore + WMVCore Profile3/HeaderInfo3/LangList/RefClock/StreamClock/NetConfig2/Writer/Indexer/Sinks E_NOTIMPL burn-down)" "TEST_P2_COM_MF_WMV_1440 OK" env -u TITANIA_BUNDLED WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_mf_wmv_1440.exe
run "wave_1440_media_lock_faults directshow (Wave 1440: DirectShow: bad pointers and raising objects of the program under Titania's locks, waits that answer sent messages)" "wave_1440_media_lock_faults OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1440_media_lock_faults.exe directshow
run "wave_1440_media_lock_faults run (Pause and Stop against a cueing Run)" "wave_1440_media_lock_faults OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1440_media_lock_faults.exe run
run "wave_1440_media_lock_faults state (GetState while a filter's Run sends that thread a message)" "wave_1440_media_lock_faults OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1440_media_lock_faults.exe state
run "wave_1440_media_lock_faults mediafoundation (Media Foundation: bad pointers and raising objects of the program)" "wave_1440_media_lock_faults OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1440_media_lock_faults.exe mediafoundation
run "wave_1440_media_lock_faults mfplay (MFPlay's callback on the thread that made the player, also in a message loop inside it)" "wave_1440_media_lock_faults OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1440_media_lock_faults.exe mfplay
run "wave_1440_media_lock_faults clock (the audio renderer's clock read by three threads, and in a pause)" "wave_1440_media_lock_faults OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1440_media_lock_faults.exe clock
run "wave_1440_media_lock_faults rate (the clock with late audio and at another rate)" "wave_1440_media_lock_faults OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania wave_1440_media_lock_faults.exe rate
run "p2_com_dshow_1440 (Phase 2 Wave 1C: DirectShow COM E_NOTIMPL burn-down — IGraphConfig, AddSourceFilterForMoniker, MediaControl collections, IOverlay, IDirectDrawVideo, IQualProp, IPinConnection, VMR ProcAmp/Deint/Bitmap/MonitorConfig, AudioClock/IAMDirectSound/DS3DBuffer, IMpegAudioDecoder, IAMStreamControl, AviMux PropBag, FileWriter/DMO IPersistStream, CopyCaptureFile, DVDState, AMTimeline, MediaDet, AMMS OpenMoniker, WMP)" "TEST_P2_COM_DSHOW_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_dshow_1440.exe
run "p2_com_winrt_1440 (Phase 2 Wave 1B: COM/WinRT E_NOTIMPL burn-down across coremessaging, windows.storage, and winrt_classes_ext)" "TEST_P2_COM_WINRT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_winrt_1440.exe
run "test_p2_i386_loader_aslr_1440 (Phase 2 Wave 1G: LdrShutdownProcess vs ExitThread, i386 WoW64 unredirected system32 datafile/image resource, SetProcessLaunchForegroundPolicy, inetmib1 MIB-II GETNEXT)" "TEST_P2_I386_LOADER_ASLR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_loader_aslr_1440.exe
run "p2_com_shell_script_1440 (Phase 2 Wave 1F: COM E_NOTIMPL burn-down across launcher_ui/web_script/explorer/comdlg/shell_ext/richedit/ole32_ext/urlmon)" "TEST_P2_COM_SHELL_SCRIPT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_shell_script_1440.exe
run "p2_i386_media_p0_1440 (Phase 2 Wave 2C: MFCreateVideoMediaTypeFromVideoInfoHeader*/BitMapInfoHeaderEx MF_MT_DRM_FLAGS/PAD/CONTENT_HINT/PAN_SCAN flags parity & probing)" "TEST_P2_I386_MEDIA_P0_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_media_p0_1440.exe
run "p2_mshtml_w1_1440 (Phase 2 Wave 2A: mshtml protocol/misc/htmllocation/xmlhttprequest Win11 parity)" "TEST_P2_MSHTML_W1_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_mshtml_w1_1440.exe
run "p2_mshtml_w2_dom_1440 (Phase 2 Wave 2J: mshtml WM_MSHTML_DOC_READY weak-token lifetime + Trident core DOM)" "TEST_P2_MSHTML_W2_DOM_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_mshtml_w2_dom_1440.exe
run "p2_mshtml_w3_1440 (Phase 2 Wave 3: mshtml CSS/style cascade, DOM events/listeners/dispatch, frames/doc/location/XHR edge cases & probing)" "TEST_P2_MSHTML_W3_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_mshtml_w3_1440.exe
run "p2_mshtml_w4_1440 (Phase 2 Wave 4: mshtml ActiveScript <script>/execScript/setTimeout/on*/javascript: & ActiveX <object>/IPropertyBag hosting)" "TEST_P2_MSHTML_W4_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_mshtml_w4_1440.exe
run "test_p2_i386_net_sec_1440 (Phase 2 Wave 2E: i386 WinHTTP pack(4) CONNECTION_INFO/PROXY_SETTINGS_EX ABI, msxml_http worker unlock-after-free & re-entrant Release SelfPin UAFs, msxml3 DOM/XSLT)" "TEST_P2_I386_NET_SEC_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_net_sec_1440.exe
run "test_p2_i386_winmm_msi_1440 (Phase 2 Wave 2G: i386 msacm32 cbDstLength=-4 probe+clamp, i386-only prefix system32 PE32+ stubs, WoW64 version.dll loaded-module precedence)" "TEST_P2_I386_WINMM_MSI_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_winmm_msi_1440.exe
run "p2_p4_tail_w1_1440 (Phase 2 Wave 2I: P4 tail burn-down wave 1 — 99 exports across 16 satellite DLLs: rtutils, winbrand, cryptdll, mscat32, pidgen, winnls32, odbc32, winsqlite3, mmcndmgr, ctl3d32, gameux, joy.cpl, mprapi, msctfmonitor, odbccu32, wnaspi32)" "TEST_P2_P4_TAIL_W1_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_p4_tail_w1_1440.exe
run "p2_ieframe_w1_1440 (Phase 2 Wave 2D: ieframe conformance burn-down — InternetShortcut IPropertySetStorage/UrlApplyScheme/IShellLink/IQueryInfo, InternetExplorer, WebBrowser/V1 OLE ActiveX container)" "TEST_P2_IEFRAME_W1_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_ieframe_w1_1440.exe
run "test_ieframe_paint_1440 (WebBrowser control: white background after a 0x0 window grew, page shown as text, charsets, scrolling, hostile HTML)" "TEST_IEFRAME_PAINT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ieframe_paint_1440.exe
run "test_p2_i386_pack_sibs_1440 (Phase 2 i386/x64 struct-packing siblings: MPR_IPINIP_INTERFACE_0 532B, USER_ALL_INFORMATION pack(4) 196/316B, setupapi/advpack pack(1) FILE_IN_CABINET_INFO_W/A & SP_INF_INFORMATION, WAVEFORMATEX 18B)" "TEST_P2_I386_PACK_SIBS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_pack_sibs_1440.exe
run "test_p2_i386_gfx_d3dkmt_1440 (Phase 2 Wave 2F: WOW64 PEB64 GdiSharedHandleTable, i386 Vulkan HOST_VISIBLE heap cap & map/destroy lifecycle, D2D1 shared internal D3D11 device & concurrent OwnCtxLock isolation)" "TEST_P2_I386_GFX_D3DKMT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_gfx_d3dkmt_1440.exe
run "test_p2_i386_gfx_d3dkmt_1440 (auto-inherited LP_NUM_THREADS=2 cleared on x64/LAA, kept on i386 non-LAA)" "TEST_P2_I386_GFX_D3DKMT_1440 LP_ENV OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server LP_NUM_THREADS=2 TITANIA_AUTO_LP_THREADS=2 ../titania test_p2_i386_gfx_d3dkmt_1440.exe --check-lp-env auto-inherit
run "test_p2_i386_gfx_d3dkmt_1440 (user LP_NUM_THREADS=7 preserved over TITANIA_AUTO_LP_THREADS=2)" "TEST_P2_I386_GFX_D3DKMT_1440 LP_ENV OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server LP_NUM_THREADS=7 TITANIA_AUTO_LP_THREADS=2 ../titania test_p2_i386_gfx_d3dkmt_1440.exe --check-lp-env user-override
run "p2_p4_tail_w2_1440 (Phase 2 Wave 2J: P4 tail burn-down wave 2 — 139 exports across 6 DLLs: wpcap 48, ntprint 32, cryptext 22, inetcpl.cpl 19, connect 12, acledit 6)" "TEST_P2_P4_TAIL_W2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_p4_tail_w2_1440.exe
run "test_p2_i386_core_burn_1440 (Phase 2 Wave 2H: i386 Heaven's Gate + CONTEXT_EXCEPTION_REQUEST + self NtGetContextThread + RtlGetUnloadEventTrace + WoW64 om/port64/apc/file2038/info/virtual + VirtualLock guard + system32 path + user32 parity)" "TEST_P2_I386_CORE_BURN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_core_burn_1440.exe
run "p2_p4_tail_w3_1440 (Phase 2 Wave 2K: P4 tail burn-down wave 3 — 328 exports across mapi32, mapistub, dx8vb)" "TEST_P2_P4_TAIL_W3_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_p4_tail_w3_1440.exe
run "test_p2_i386_misc_burn_1440 (Phase 2 Wave 2M: i386 DispCallFunc stdcall arity, scrrun HashVal NaN, vbscript div/0, riched32 EM_GETLINE cap=1, riched20 detached GetText, dmloader segment validation, dwrite NFC composition, usp10 Arabic visual-LTR, AeDebug Wow6432Node, SEC_IMAGE debug events, dbghelp WoW64 system32)" "TEST_P2_I386_MISC_BURN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_misc_burn_1440.exe
run "p2_p4_tail_w4_1440 (Phase 2 Wave 2L: P4 tail burn-down wave 4 — 255 exports across wminet_utils, wiaservc, atmlib, inetcomm + mprapi RasAdminGetErrorString Win11-absent fix)" "TEST_P2_P4_TAIL_W4_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_p4_tail_w4_1440.exe
run "test_p2_i386_urlmon_shell_1440 (Phase 2 Wave 2N: prntvpt i386 cross-thread PTCloseProvider/UnbindPTProviderThunk E_HANDLE parity & owner close)" "TEST_P2_I386_URLMON_SHELL_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_urlmon_shell_1440.exe
run "test_p2_i386_urlmon_shell_1440 (Phase 2 Wave 2N: prntvpt i386 cross-thread PTCloseProvider/UnbindPTProviderThunk E_HANDLE parity & EnumDisplaySettings vs Ex dmSize clamping)" "TEST_P2_I386_URLMON_SHELL_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_urlmon_shell_1440.exe
run "test_p2_i386_peb64_sibs_1440 (Phase 2 WOW64 PEB64/RUPP64/PEB_LDR_DATA64/TEB64 shadow-mirror parity & non-clobber invariants)" "TEST_P2_I386_PEB64_SIBS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_i386_peb64_sibs_1440.exe
run "test_p2_i386_peb64_sibs_1440 (PROTON_CPU_TOPOLOGY=2:0,1 + TITANIA_ACP=65001 PEB64 resync)" "TEST_P2_I386_PEB64_SIBS_1440 ENV OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server PROTON_CPU_TOPOLOGY=2:0,1 TITANIA_ACP=65001 TITANIA_STRICT=1 ../titania test_p2_i386_peb64_sibs_1440.exe --check-env
run "p2_com_notimpl_w2_1440 (Phase 2 Wave 2O: deep COM E_NOTIMPL burn-down across p123_com_classes, msxml, wbemdisp, msctf, dbgeng)" "TEST_P2_COM_NOTIMPL_W2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_notimpl_w2_1440.exe
run "test_p2_com_notimpl_w3_1440 (Phase 2 Wave 2P: deep COM E_NOTIMPL burn-down across vssapi, inetcomm, d3drm, wuapi/msado15/oledb32/dhtmled/rtscom/msident/sapi/dx8vb + WIC parity)" "TEST_P2_COM_NOTIMPL_W3_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_notimpl_w3_1440.exe
run "p2_com_notimpl_w4_1440 (Phase 2 Wave 2Q: COM E_NOTIMPL burn-down across ddraw, p2_web_ifaces, shell32_pidl, shell32_ui, shell_ext + dmusic Win11 parity)" "TEST_P2_COM_NOTIMPL_W4_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_notimpl_w4_1440.exe
run "p2_com_notimpl_w4_1440 (Phase 2 Wave 2Q: COM E_NOTIMPL burn-down across ddraw, p2_web_ifaces, shell32_pidl, shell32_ui, shell_ext + dmusic Win11 parity)" "TEST_P2_COM_NOTIMPL_W4_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_BUNDLED=0 TITANIA_STRICT=1 ../titania test_p2_com_notimpl_w4_1440.exe
run "p2_com_notimpl_w5_1440 (Phase 2 Wave 2R: COM E_NOTIMPL burn-down across mf_ext, mf_video_classes, winrt_classes_ext, p2_launcher_ui_classes, p2_web_script_classes)" "TEST_P2_COM_NOTIMPL_W5_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_notimpl_w5_1440.exe
run "test_p2_conf_reg_1440 (Phase 2 conformance regressions: gdi32 DIB VirtualQuery, IShellFolder2 defaults, WoW64 dbghelp/LOAD_DLL paths)" "TEST_P2_CONF_REG_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_conf_reg_1440.exe
run "test_p2_unit_triage_1440 (Phase 2 Wave 2T: Win11 26100 parity across mscms xRGB/xBGR padding, ADSystemInfo/secur32, inetmib1 1.3.6.1.2.1.1 + loopback MIB-II, shfileop i386 layout & ALLOWUNDO)" "TEST_P2_UNIT_TRIAGE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 XDG_DATA_HOME=$PWD/$B/titania-test-trash-triage1440 ../titania test_p2_unit_triage_1440.exe
run "test_p2_com_notimpl_w6_1440 (Phase 2 Wave 2S: PEB64.NtGlobalFlag, ProcessInstrumentationCallback i386/x64, shdocvw/dshow_render/dshow_classes/richedit/urlmon E_NOTIMPL burn-down)" "TEST_P2_COM_NOTIMPL_W6_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_com_notimpl_w6_1440.exe
run "test_p2_winrt_uwp_edge_1440 (Phase 2 Wave 2U: WinRT/CoreMessaging/Net/GameBar/Storage/AppModel edge cases + probing + ANSI AppModel)" "TEST_P2_WINRT_UWP_EDGE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_winrt_uwp_edge_1440.exe
run "test_p2_ole32_moniker_1440 (Phase 2 Wave 2X: ole32:moniker crash fix & Win11 26100 parity — ClassMoniker::BindToStorage, CompositeMoniker marshal size, MkParseDisplayName @ProgID, ROT Reduce/IROTData protocol)" "TEST_P2_OLE32_MONIKER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_ole32_moniker_1440.exe
run "test_p2_conhost_tty_heap_1440 (Phase 2 Wave 2V: ConPTY VT100 output/input + i386 8-byte heap header & alignment parity)" "TEST_P2_CONHOST_TTY_HEAP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_conhost_tty_heap_1440.exe
run "test_p3_ring0_boundary_1440 (Phase 3.1: Ring-0 boundary spec, SCM/NtLoadDriver/NtUnloadDriver .sys diagnostics, virtual device & DeviceIoControl probing)" "TEST_P3_RING0_BOUNDARY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p3_ring0_boundary_1440.exe
run "test_p3_eac_battleye_1440 (Phase 3.3: EAC & BattlEye official Linux .so bridges, ms_abi<->sysv_abi + AppCall callbacks, probing, env/pipe/Job inheritance)" "TEST_P3_EAC_BATTLEYE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p3_eac_battleye_1440.exe
run "test_p3_drm_integrity_1440 (Phase 3.2 Wave 3B: User-Mode DRM, Packer & Integrity Hardening — VM/SysInfo/WinVerifyTrust, debug/mitigation/PEB parity, VEH/PAGE_GUARD/TF/DR0-DR7/NtContinue/monotonic timing)" "TEST_P3_DRM_INTEGRITY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p3_drm_integrity_1440.exe
run "test_p5d_pipewire_audio_1440 (Phase 5D: PipeWire audio hot-plug, ISpatialAudioClient/2, IAudioClient3 low-latency & virtual MIDI)" "TEST_P5D_PIPEWIRE_AUDIO_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania test_p5d_pipewire_audio_1440.exe
run "test_p5b1_wayland_desktop_1440 (Phase 5B1: Wayland CJK IME text-input-v3, DnD/rich clipboard pipe & MIME, WM_POINTER touch/tablet & probing, GlobalHotKey portal, SetThreadExecutionState idle/sleep inhibit)" "TEST_P5B1_WAYLAND_DESKTOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p5b1_wayland_desktop_1440.exe
run "p2_mf_evr_edge_1440 (Phase 2 Wave 2W: EVR/lavapipe NV12+vkDestroyPipeline crash fixes, EVR/MF Win11 edge parity, MPEG4 dynamic streams, HTTP source resolver)" "TEST_P2_MF_EVR_EDGE_1440 OK" env -u TITANIA_BUNDLED WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p2_mf_evr_edge_1440.exe
run "test_p4_peripherals_1440 (Phase 4: Steam Input coexistence filter, HID/SetupAPI/WinUSB/COM passthrough & dual-arch ABI/probing)" "TEST_P4_PERIPHERALS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p4_peripherals_1440.exe
run "test_p4_peripherals_1440 evdev (Phase 4: XInput/DirectInput/winmm_joy Steam Input coexistence with DualSense, Steam Virtual Gamepad & HOTAS)" "TEST_P4_PERIPHERALS_1440 EVDEV ALL OK" sh -c '
  D=$(mktemp -d); VDF="$D/vg.vdf"
  printf "\"controller_map\"\n{\n  \"0\" { \"VID\" \"0x054c\" \"PID\" \"0x0ce6\" }\n}\n" >"$VDF"
  python3 -I ../../tests/fake_steam_pads.py "$D" 30 >"$D/srv.log" 2>&1 &
  SP=$!; trap "kill $SP 2>/dev/null; wait $SP 2>/dev/null || true; rm -rf \"$D\"" EXIT
  i=0; while ! grep -q "FAKE STEAM PADS READY" "$D/srv.log" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_INPUT_DIR="$D" ../titania test_p4_peripherals_1440.exe --evdev-check baseline &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_INPUT_DIR="$D" SDL_GAMECONTROLLER_IGNORE_DEVICES=0x054C/0x0CE6 ../titania test_p4_peripherals_1440.exe --evdev-check ignore &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_INPUT_DIR="$D" SDL_GAMECONTROLLER_IGNORE_DEVICES=0x28DE/0x11FF SDL_GAMECONTROLLER_IGNORE_DEVICES_EXCEPT=0x28DE/0x11FF ../titania test_p4_peripherals_1440.exe --evdev-check except &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_INPUT_DIR="$D" SteamVirtualGamepadInfo="$VDF" ../titania test_p4_peripherals_1440.exe --evdev-check vdf &&
  echo "TEST_P4_PERIPHERALS_1440 EVDEV ALL OK"
'
run "test_p5b2_cups_devchange_1440 (Phase 5 Wave 5B2: CUPS printing bridge & winspool probing, RegisterDeviceNotificationA/W & WM_DEVICECHANGE removable volume hot-plug)" "TEST_P5B2_CUPS_DEVCHANGE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_p5b2_cups_devchange_1440.exe
run "test_p6c_dstorage_1440 (Phase 6C: DirectStorage 1.2+ dstorage/dstoragecore, batched io_uring + pread fallback, GDeflate, custom decomp & D3D12 upload)" "TEST_P6C_DSTORAGE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p6c_dstorage_1440.exe
run "test_p6c_dstorage_1440_pread (Phase 6C: DirectStorage pread fallback with TITANIA_IO_URING=0)" "TEST_P6C_DSTORAGE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_IO_URING=0 TITANIA_STRICT=1 ../titania test_p6c_dstorage_1440.exe
run "test_p6c_dstorage_1440 ended (a decompression thread is terminated or suspended while it reports its result: Close comes back; TitaniaRegionTest hook)" "TEST_P6C_DSTORAGE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_STRICT=1 ../titania test_p6c_dstorage_1440.exe ended
run "test_p6b_pfr_rm_fs_1440 (Phase 6 Wave 6B: PendingFileRenameOperations cold boot, RestartManager, 2000-file CI cache, NTFS junctions/reparse/ELOOP, cross-process share modes)" "TEST_P6B_PFR_RM_FS_1440 OK" sh -c '
  D=$(mktemp -d /tmp/tt-p6b-XXXXXX)
  trap "rm -rf \"$D\"" EXIT
  TITANIA_STRICT=1 TITANIA_VCREDIST=0 TITANIA_PREFIX="$D/pfx" ../titania test_p6b_pfr_rm_fs_1440.exe --pfr-stage &&
  i=0; while [ ! -f "$D/pfx/drive_c/p6b_pfr_dir/handover_ok.txt" ] && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done &&
  HPID=$(cat "$D/pfx/drive_c/p6b_pfr_dir/handover_pid.txt" 2>/dev/null) &&
  i=0; while [ -n "$HPID" ] && kill -0 "$HPID" 2>/dev/null && [ $i -lt 200 ]; do sleep 0.05; i=$((i+1)); done &&
  TITANIA_STRICT=1 TITANIA_VCREDIST=0 TITANIA_PREFIX="$D/pfx" ../titania test_p6b_pfr_rm_fs_1440.exe --pfr-verify &&
  (trap "" TERM; TITANIA_STRICT=1 ../titania test_p6b_pfr_rm_fs_1440.exe --rm-sigterm-ign) &&
  TITANIA_STRICT=1 ../titania test_p6b_pfr_rm_fs_1440.exe
'
run "test_p6a_oauth_cred_webauthn_1440 (Phase 6 Wave 6A: OAuth custom URI scheme bridging & routing, persistent Credential Manager/DPAPI & cold restart, webauthn.dll FIDO2/ES256)" "TEST_P6A_OAUTH_CRED_WEBAUTHN_1440 ALL OK" sh -c '
  D=$(mktemp -d); trap "rm -rf \"$D\"" EXIT
  PFX="$D/my pfx"; XDATA="$D/xdg_data"; XCFG="$D/xdg_cfg"
  mkdir -p "$PFX" "$XDATA" "$XCFG"
  printf "[Default Applications]\nx-scheme-handler/unrelated=keep.desktop;\nx-scheme-handler/testoauth1440=fallback.desktop;\n" >"$XCFG/mimeapps.list"
  DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$PFX" XDG_DATA_HOME="$XDATA" XDG_CONFIG_HOME="$XCFG" ../titania test_p6a_oauth_cred_webauthn_1440.exe &&
  DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$PFX" XDG_DATA_HOME="$XDATA" XDG_CONFIG_HOME="$XCFG" ../titania test_p6a_oauth_cred_webauthn_1440.exe --setup-cold &&
  DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_PREFIX="$PFX" XDG_DATA_HOME="$XDATA" XDG_CONFIG_HOME="$XCFG" ../titania --sync-uri-handlers "$PFX" &&
  DESKTOP=$(ls "$XDATA/applications"/titania-uri-*.desktop 2>/dev/null | head -n 1) && [ -f "$DESKTOP" ] &&
  grep -q "^Exec=env \"TITANIA_PREFIX=" "$DESKTOP" &&
  grep -q "MimeType=.*x-scheme-handler/testoauth1440;" "$DESKTOP" &&
  ! grep -q "x-scheme-handler/https;" "$DESKTOP" &&
  grep -q "x-scheme-handler/testoauth1440=$(basename "$DESKTOP");fallback.desktop" "$XCFG/mimeapps.list" &&
  grep -q "x-scheme-handler/unrelated=keep.desktop;" "$XCFG/mimeapps.list" &&
  DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_PREFIX="$PFX" XDG_DATA_HOME="$XDATA" XDG_CONFIG_HOME="$XCFG" ../titania --open-uri "testoauth1440://cb?code=oauth_xyz&state=s99" &&
  ! DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_PREFIX="$PFX" XDG_DATA_HOME="$XDATA" XDG_CONFIG_HOME="$XCFG" ../titania --open-uri "http://example.com" 2>/dev/null &&
  DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$PFX" XDG_DATA_HOME="$XDATA" XDG_CONFIG_HOME="$XCFG" ../titania test_p6a_oauth_cred_webauthn_1440.exe --verify-cold &&
  DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$PFX" ../titania test_p6a_oauth_cred_webauthn_1440.exe --helper-parent &&
  DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$PFX" ../titania test_p6a_oauth_cred_webauthn_1440.exe --handover-parent &&
  i=0; while [ ! -f "$PFX/drive_c/users/$(id -un)/AppData/Local/Temp/p6a_handover.txt" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done &&
  grep -q "^HANDOVER_OK$" "$PFX/drive_c/users/$(id -un)/AppData/Local/Temp/p6a_handover.txt" &&
  printf "[Default Applications]\nx-scheme-handler/unrelated=keep.desktop;\nx-scheme-handler/testoauth1440=%s;\n" "$(basename "$DESKTOP")" >"$XCFG/mimeapps.list" &&
  XDG_DATA_HOME="$XDATA" XDG_CONFIG_HOME="$XCFG" ../titania --remove-uri-handlers "$PFX" &&
  [ ! -e "$DESKTOP" ] && ! grep -q "testoauth1440" "$XCFG/mimeapps.list" && grep -q "x-scheme-handler/unrelated=keep.desktop;" "$XCFG/mimeapps.list" &&
  echo "TEST_P6A_OAUTH_CRED_WEBAUTHN_1440 ALL OK"
'
run "test_p5a_wayland_hdr_vrr_dpi_1440 (Phase 5 Wave 5A: Pure-Wayland HDR/color-mgmt, EDID CTA-861, DisplayConfig HDR/VRR, DXGI tearing/HDR, mixed-DPI fractional scaling & WM_DPICHANGED)" "TEST_P5A_WAYLAND_HDR_VRR_DPI_1440 ALL OK" sh -c '
  D=$(mktemp -d); trap "rm -rf \"$D\"" EXIT
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p5a_wayland_hdr_vrr_dpi_1440.exe --setup-drm "Z:$D" dummy &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D" TITANIA_TEST_MONITORS="1920x1080@144:100,1920x1080@60:100,1280x720@60:100" ../titania test_p5a_wayland_hdr_vrr_dpi_1440.exe --mode hdr-edid &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D" TITANIA_HDR=1 ../titania test_p5a_wayland_hdr_vrr_dpi_1440.exe --mode hdr-env &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_MONITORS="1920x1080@60:100,2560x1440@144:125,3840x2160@120:150,2560x1440@60:175,3840x2160@60:200" ../titania test_p5a_wayland_hdr_vrr_dpi_1440.exe --mode mixed-dpi &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p5a_wayland_hdr_vrr_dpi_1440.exe &&
  echo "TEST_P5A_WAYLAND_HDR_VRR_DPI_1440 ALL OK"
'
run "test_p6e_bt_upnp_mdns_1440 (Phase 6E: Bluetooth BlueZ/WinRT BLE, mDNS wire/.local, UPnP/SSDP IGD SOAP & upnp.dll)" "TEST_P6E_BT_UPNP_MDNS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_p6e_bt_upnp_mdns_1440.exe
run "test_p5c_hwvideo_capture_1440 headless (Phase 5 Wave 5C: VA-API/Vulkan Video MFTs, H264 encode/decode round-trip, DXVA2, V4L2/MF/DShow webcam & WGC headless)" "TEST_P5C_HWVIDEO_CAPTURE_1440 HEADLESS OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p5c_hwvideo_capture_1440.exe
run "test_p5c_hwvideo_capture_1440 synth (Phase 5 Wave 5C: synthetic V4L2 webcam MF/DirectShow capture & WGC off-lock FrameArrived)" "TEST_P5C_HWVIDEO_CAPTURE_1440 SYNTH OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_WEBCAM=1 TITANIA_TEST_WGC=1 ../titania test_p5c_hwvideo_capture_1440.exe --synth
run "test_p6d_mods_locale_1440 (Phase 6 Wave 6D: native-before-builtin DLL proxy overrides & WINEDLLOVERRIDES, MinHook/Detours hot-patching, Locale-Emulator TITANIA_LOCALE/TITANIA_CODEPAGE, CJK/RTL/Emoji GDI+DirectWrite fallback)" "TEST_P6D_MODS_LOCALE_1440 OK" sh -c '
  D=$(mktemp -d /tmp/tt-p6d-XXXXXX)
  trap "rm -rf \"$D\"" EXIT
  mkdir -p "$D/with" "$D/without"
  cp test_p6d_mods_locale_1440.exe "$D/with/app.exe"
  cp p6d_proxy/version.dll "$D/with/version.dll"
  cp test_p6d_mods_locale_1440.exe "$D/without/app.exe"
  E="WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1"
  env $E ../titania test_p6d_mods_locale_1440.exe | grep -q "TEST_P6D_MODS_LOCALE_1440 OK" &&
  env $E WINEDLLOVERRIDES="version=n,b" ../titania "$D/with/app.exe" --proxy-chain &&
  env $E WINEDLLOVERRIDES="*version=n,b" ../titania "$D/with/app.exe" --proxy-chain &&
  env $E WINEDLLOVERRIDES="*version=b" ../titania "$D/with/app.exe" --proxy-builtin &&
  env $E WINEDLLOVERRIDES="version=n,b;*=b" ../titania "$D/with/app.exe" --proxy-chain &&
  env $E WINEDLLOVERRIDES="version=n,b;version=bogus" ../titania "$D/with/app.exe" --proxy-chain &&
  env $E WINEDLLOVERRIDES="version=b" ../titania "$D/with/app.exe" --proxy-builtin &&
  env $E WINEDLLOVERRIDES="version=b,n" ../titania "$D/with/app.exe" --proxy-builtin &&
  env $E WINEDLLOVERRIDES="version=d" ../titania "$D/with/app.exe" --proxy-fail &&
  env $E WINEDLLOVERRIDES="version=n" ../titania "$D/without/app.exe" --proxy-fail &&
  env $E WINEDLLOVERRIDES="version=n,b" ../titania "$D/without/app.exe" --proxy-builtin &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP -u TITANIA_CODEPAGE $E TITANIA_LOCALE=ja-JP ../titania test_p6d_mods_locale_1440.exe --locale ja &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP -u TITANIA_CODEPAGE $E TITANIA_LOCALE=zh-CN ../titania test_p6d_mods_locale_1440.exe --locale zh-cn &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP -u TITANIA_CODEPAGE $E TITANIA_LOCALE=zh-TW ../titania test_p6d_mods_locale_1440.exe --locale zh-tw &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP -u TITANIA_CODEPAGE $E TITANIA_LOCALE=ko-KR ../titania test_p6d_mods_locale_1440.exe --locale ko &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP -u TITANIA_CODEPAGE $E TITANIA_LOCALE=ru-RU ../titania test_p6d_mods_locale_1440.exe --locale ru &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP $E TITANIA_LOCALE=ja-JP TITANIA_CODEPAGE=65001 ../titania test_p6d_mods_locale_1440.exe --locale cp65001 &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP $E TITANIA_LOCALE=en-US TITANIA_CODEPAGE=932 ../titania test_p6d_mods_locale_1440.exe --locale cp932 &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP $E TITANIA_LOCALE=en-US TITANIA_CODEPAGE=4294968228 ../titania test_p6d_mods_locale_1440.exe --locale cpbad 2>/dev/null &&
  env -u TITANIA_UI_LANGUAGE -u TITANIA_ACP $E TITANIA_LOCALE=en-US TITANIA_CODEPAGE=-4294966364 ../titania test_p6d_mods_locale_1440.exe --locale cpbad 2>/dev/null &&
  echo "TEST_P6D_MODS_LOCALE_1440 OK"
'
run "test_p7a_gpu_compute_1440 (Phase 7.1A: OpenCL.dll callback/ABI, nvcuda.dll CUDA passthrough, DirectML.dll COM & CPU compute)" "TEST_P7A_GPU_COMPUTE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7a_gpu_compute_1440.exe
run "test_p7f1_seq_fuzz_core_1440 (Phase 7.2 Part 1: Core Runtime Differential Multi-Stage Stateful Sequence Fuzzer — io/vm_sync/ws2/user32/com)" "TEST_P7F1_SEQ_FUZZ_CORE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7f1_seq_fuzz_core_1440.exe
run "test_p7f2_seq_fuzz_sec_1440 (Phase 7.2 Part 2: stateful sequence fuzzer — winhttp/wininet, advapi/crypto, gdi/d2d1/dwrite/comctl32/shell32, mf/dshow/wasapi/input)" "TEST_P7F2_SEQ_FUZZ_SEC_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7f2_seq_fuzz_sec_1440.exe
run "test_p7m_realworld_matrix_1440 (Phase 7 Wave 7.5: Real-World Launcher, Engine & Installer Validation Matrix)" "TEST_P7M_REALWORLD_MATRIX_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7m_realworld_matrix_1440.exe
run "test_p7b_hybrid_nvapi_gamescope_1440 (Phase 7.1B: Hybrid GPU PRIME/DXCore/D3DKMT/DXGI preference, NVAPI Reflex/HDR/card9, AMD AGS probing, gamescope native Wayland interop)" "TEST_P7B_HYBRID_NVAPI_GAMESCOPE_1440 ALL OK" sh -c '
  D=$(mktemp -d) || exit 1
  trap "rm -rf \"$D\"" EXIT
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --setup-drm "Z:$D" &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-default &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" TITANIA_GPU_PREFERENCE="high_performance " ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-highperf &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" DRI_PRIME=1 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-highperf &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" MESA_VK_DEVICE_SELECT="1002:744c! " ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-highperf &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" TITANIA_GPU_PREFERENCE=pci-0000_03_00_0 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-highperf &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" TITANIA_GPU_PREFERENCE=pci-0000_03_00_0junk ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-default &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" TITANIA_GPU_PREFERENCE=0000:ff:20.0 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-default &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" MESA_VK_DEVICE_SELECT=100000000:744c ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-default &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" MESA_VK_DEVICE_SELECT=1002:744c!junk ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-default &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" MESA_VK_DEVICE_SELECT=1 DRI_PRIME=1 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-highperf &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" TITANIA_GPU_PREFERENCE=minimum_power DRI_PRIME=1 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-minpower &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/sw" ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode hybrid-software &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode nvapi-absent &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/nv9" PROTON_ENABLE_NVAPI=0 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode nvapi-absent &&
  WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$D/hyb" PROTON_HIDE_AMD_GPU=1 ../titania test_p7b_hybrid_nvapi_gamescope_1440.exe --mode ags-probe &&
  python3 -I -c "import os,socket,subprocess,sys; d=sys.argv[1]; s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); s.bind(d+\"/gamescope-test-7b\"); s.listen(2); s.settimeout(5); env={k:v for k,v in os.environ.items() if k != \"WAYLAND_SOCKET\"}; env.update({\"WAYLAND_DISPLAY\":\"\",\"XDG_RUNTIME_DIR\":d,\"GAMESCOPE_WAYLAND_DISPLAY\":\"gamescope-test-7b\",\"TITANIA_TEST_ENV\":\"1\",\"PIPEWIRE_REMOTE\":\"titania-no-such-server\",\"TITANIA_STRICT\":\"1\"}); p=subprocess.Popen([\"../titania\",\"test_p7b_hybrid_nvapi_gamescope_1440.exe\",\"--mode\",\"gamescope-env\"],env=env); c,_=s.accept(); c.close(); s.close(); sys.exit(p.wait())" "$D" &&
  echo "TEST_P7B_HYBRID_NVAPI_GAMESCOPE_1440 ALL OK"
'
run "test_p7f3_seq_fuzz_tail_1440 (Phase 7.2 Part 3: differential multi-stage stateful sequence fuzzer — tail subsystems)" "TEST_P7F3_SEQ_FUZZ_TAIL_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7f3_seq_fuzz_tail_1440.exe
run "test_p7_win11_fuzz_parity_1440 (Win11 10.0.26100.34034 CI parity regressions: winhttp, wininet, comctl32 GLE, bcrypt)" "TEST_P7_WIN11_FUZZ_PARITY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7_win11_fuzz_parity_1440.exe
run "test_p7f6_seq_fuzz_kern_data_1440 (Phase 7.2 Part 6: differential multi-stage stateful sequence fuzzer — kernel/runtime & data/net/telemetry/crypto-tail)" "TEST_P7F6_SEQ_FUZZ_KERN_DATA_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7f6_seq_fuzz_kern_data_1440.exe
run "test_p7f5_seq_fuzz_ui_img_1440 (Phase 7.2 Part 5: stateful sequence fuzzer — img2d, desk, vidleg)" "TEST_P7F5_SEQ_FUZZ_UI_IMG_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7f5_seq_fuzz_ui_img_1440.exe
run "test_p7f4_seq_fuzz_gaps_1440 (Phase 7.2 Part 4: differential multi-stage stateful sequence fuzzer — remaining subsystems)" "TEST_P7F4_SEQ_FUZZ_GAPS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7f4_seq_fuzz_gaps_1440.exe
run "test_p7p_packaging_prefix_1440 (Phase 7.4: --clone-prefix CoW/fallback, --kill-prefix isolation, --reset-prefix safety, --no-z-drive & Landlock containment)" "TEST_P7P_PACKAGING_PREFIX_1440 OK" sh -c '
  set -e
  D=$(mktemp -d /tmp/tt-p7p-XXXXXX)
  trap "../titania --kill-prefix \"$D/src\" 2>/dev/null || true; ../titania --kill-prefix \"$D/pfx_a\" 2>/dev/null || true; ../titania --kill-prefix \"$D/pfx_b\" 2>/dev/null || true; ../titania --kill-prefix \"$D/cloned\" 2>/dev/null || true; rm -rf \"$D\" /tmp/tt_p7p_noz_escape.txt" EXIT
  E="WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0"

  refuses() { r=0; "$@" >/dev/null 2>&1 || r=$?; [ $r = 1 ] || { echo "FAIL: exit code $r, expected a refusal (1): $*"; exit 1; }; }

  # 1. Seed source prefix + test files, symlinks, modes, guest drive_c/*.lock, and ephemeral locks/FIFOs
  mkdir -p "$D/src" "$D/outside" "$D/exedir"
  printf "OUTSIDE_SECRET\n" >"$D/outside/secret.txt"
  cp test_p7p_packaging_prefix_1440.exe "$D/exedir/app.exe"
  printf "SIBLING_DATA\n" >"$D/exedir/p7p_exe_sibling.txt"
  ln -s "$D/exedir" "$D/sym_exedir"
  env $E TITANIA_PREFIX="$D/src" ../titania "$D/exedir/app.exe" >/dev/null
  ../titania --kill-prefix "$D/src"
  printf "ORIG_PAYLOAD\n" >"$D/src/drive_c/clone_test.txt"
  chmod 0644 "$D/src/drive_c/clone_test.txt"
  printf "GUEST_LOCK\n" >"$D/src/drive_c/app.lock"
  printf "#!/bin/sh\necho hi\n" >"$D/src/drive_c/exec_mode.sh"
  chmod 0755 "$D/src/drive_c/exec_mode.sh"
  printf "READONLY\n" >"$D/src/drive_c/ro_mode.txt"
  chmod 0444 "$D/src/drive_c/ro_mode.txt"
  ln -s "$D/outside/secret.txt" "$D/src/drive_c/ext_link"
  printf "LOCK\n" >"$D/src/.titania-steam.lock"
  mkfifo "$D/src/ephemeral.fifo"
  mkdir -p "$D/src/run_dir"
  printf "EPHEMERAL\n" >"$D/src/run_dir/stale.tmp"

  # 2. --clone-prefix SRC DST: CoW/copy isolation, symlink preservation, mode preservation, drive_c/*.lock preserved, ephemeral skip
  ../titania --clone-prefix "$D/src" "$D/cloned"
  [ "$(cat "$D/cloned/drive_c/clone_test.txt")" = "ORIG_PAYLOAD" ]
  [ "$(cat "$D/cloned/drive_c/app.lock")" = "GUEST_LOCK" ]
  printf "MODIFIED_IN_CLONE\n" >"$D/cloned/drive_c/clone_test.txt"
  [ "$(cat "$D/src/drive_c/clone_test.txt")" = "ORIG_PAYLOAD" ]
  [ -L "$D/cloned/drive_c/ext_link" ]
  [ "$(readlink "$D/cloned/drive_c/ext_link")" = "$D/outside/secret.txt" ]
  [ "$(stat -c %a "$D/cloned/drive_c/exec_mode.sh")" = "755" ]
  [ "$(stat -c %a "$D/cloned/drive_c/ro_mode.txt")" = "444" ]
  [ ! -e "$D/cloned/.titania-steam.lock" ]
  [ ! -e "$D/cloned/ephemeral.fifo" ]
  [ ! -e "$D/cloned/run_dir" ]
  refuses ../titania --clone-prefix "$D/src" "$D/cloned"
  refuses ../titania --clone-prefix "$D/src" "$D/src/nested"

  # 3. --kill-prefix isolation: kills ONLY PFX_A child, leaves sibling PFX_B child alive
  mkdir -p "$D/pfx_a" "$D/pfx_b"
  env $E TITANIA_PREFIX="$D/pfx_a" ../titania "$D/exedir/app.exe" --hold >/dev/null 2>&1 &
  PID_A=$!
  env $E TITANIA_PREFIX="$D/pfx_b" ../titania "$D/exedir/app.exe" --hold >/dev/null 2>&1 &
  PID_B=$!
  i=0
  while { [ ! -f "$D/pfx_a/drive_c/p7p_ready.txt" ] || [ ! -f "$D/pfx_b/drive_c/p7p_ready.txt" ]; } && [ $i -lt 100 ]; do
    sleep 0.05; i=$((i+1))
  done
  [ -f "$D/pfx_a/drive_c/p7p_ready.txt" ]
  [ -f "$D/pfx_b/drive_c/p7p_ready.txt" ]
  ../titania --kill-prefix "$D/pfx_a"
  wait "$PID_A" 2>/dev/null || true
  if kill -0 "$PID_A" 2>/dev/null; then echo "FAIL: --kill-prefix left the program of pfx_a running"; exit 1; fi
  kill -0 "$PID_B" 2>/dev/null
  ../titania --kill-prefix "$D/pfx_b"
  wait "$PID_B" 2>/dev/null || true
  if kill -0 "$PID_B" 2>/dev/null; then echo "FAIL: --kill-prefix left the program of pfx_b running"; exit 1; fi

  # 4. --reset-prefix safety: refuses non-prefix, symlink with trailing slash, Wine system.reg & user.reg-only
  mkdir -p "$D/not_a_prefix" "$D/wine_pfx/drive_c/windows/system32" "$D/wine_user_only/drive_c/windows/system32" "$D/wine_user_only/dosdevices"
  printf "KEEP_ME\n" >"$D/not_a_prefix/precious.txt"
  refuses ../titania --reset-prefix "$D/not_a_prefix"
  [ "$(cat "$D/not_a_prefix/precious.txt")" = "KEEP_ME" ]
  printf "WINE REGISTRY Version 2\n" >"$D/wine_pfx/system.reg"
  refuses ../titania --reset-prefix "$D/wine_pfx"
  [ -f "$D/wine_pfx/system.reg" ]
  printf "WINE REGISTRY Version 2\n" >"$D/wine_user_only/user.reg"
  refuses ../titania --reset-prefix "$D/wine_user_only"
  [ -f "$D/wine_user_only/user.reg" ]
  ln -s "$D/cloned" "$D/sym_pfx"
  refuses ../titania --reset-prefix "$D/sym_pfx/"
  [ -f "$D/cloned/drive_c/clone_test.txt" ]

  U=$(id -un)
  mkdir -p "$D/cloned/drive_c/users/$U/Saved Games"
  printf "USER_SAVE\n" >"$D/cloned/drive_c/users/$U/Saved Games/keep.sav"
  printf "DIRTY\n" >"$D/cloned/drive_c/dirty.txt"
  ../titania --reset-prefix --keep-users "$D/cloned"
  [ ! -e "$D/cloned/drive_c/dirty.txt" ]
  [ "$(cat "$D/cloned/drive_c/users/$U/Saved Games/keep.sav")" = "USER_SAVE" ]
  [ -d "$D/cloned/drive_c/windows/system32" ]
  [ -f "$D/cloned/.titania-prefix" ]

  ../titania --reset-prefix "$D/cloned"
  [ ! -e "$D/cloned/drive_c/users/$U/Saved Games/keep.sav" ]
  [ -d "$D/cloned/drive_c/windows/system32" ]
  [ -f "$D/cloned/.titania-prefix" ]

  # 5. TITANIA_NO_Z_DRIVE=1 and --no-z-drive (including outside Linux CWD, symlinked exe dir, forward-slash & traversal escape checks)
  RT_ABS=$(realpath ../titania)
  rm -f /tmp/tt_p7p_noz_escape.txt
  (cd "$D/outside" && env $E TITANIA_NO_Z_DRIVE=1 TITANIA_PREFIX="$D/pfx_a" "$RT_ABS" "$D/exedir/app.exe" --no-z) | tr -d "\r" | grep -qx "NO_Z_OK"
  [ ! -e /tmp/tt_p7p_noz_escape.txt ]
  (cd "$D/outside" && env $E TITANIA_PREFIX="$D/pfx_a" "$RT_ABS" --no-z-drive "$D/sym_exedir/app.exe" --no-z) | tr -d "\r" | grep -qx "NO_Z_OK"
  [ ! -e /tmp/tt_p7p_noz_escape.txt ]
  refuses env $E TITANIA_PREFIX="$D/pfx_a" ../titania --no-z-drive --native-path "Z:\\etc\\passwd"

  # 6. TITANIA_LANDLOCK=1 and --sandbox (verify C: works, outside read/write blocked, and CreateRemoteThread via hbroker stays confined)
  LL_REQ=0
  if grep -qw landlock /sys/kernel/security/lsm 2>/dev/null; then LL_REQ=1; fi
  SEC_WIN="Z:$(printf "%s" "$D/outside/secret.txt" | sed "s|/|\\\\|g")"
  WR_WIN="Z:$(printf "%s" "$D/outside/blocked_write.txt" | sed "s|/|\\\\|g")"
  env $E TITANIA_LANDLOCK=1 TITANIA_PREFIX="$D/pfx_a" ../titania "$D/exedir/app.exe" --landlock "$SEC_WIN" "$WR_WIN" "$LL_REQ" | tr -d "\r" | grep -qx "LANDLOCK_OK"
  env $E TITANIA_PREFIX="$D/pfx_a" ../titania --sandbox "$D/exedir/app.exe" --landlock "$SEC_WIN" "$WR_WIN" "$LL_REQ" | tr -d "\r" | grep -qx "LANDLOCK_OK"
  env $E TITANIA_PREFIX="$D/pfx_a" ../titania --sandbox "$D/exedir/app.exe" --landlock-remote "$SEC_WIN" "$WR_WIN" "$LL_REQ" | tr -d "\r" | grep -qx "LANDLOCK_REMOTE_OK"
  [ ! -e "$D/outside/blocked_write.txt" ]
  env $E TITANIA_PREFIX="$D/pfx_a" ../titania --no-z-drive --sandbox "$D/sym_exedir/app.exe" --combined | tr -d "\r" | grep -qx "NO_Z_OK"

  echo "TEST_P7P_PACKAGING_PREFIX_1440 OK"
'
run "test_p7f_san_fixes_1440 (Phase 7.2 Sanitizer Sweep: SWAR strlen/strnlen ASan/TSan & cross-thread user32 paint-flag TSan race regression)" "TEST_P7F_SAN_FIXES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_p7f_san_fixes_1440.exe
run "test_apiset_local_ucrt_1440 (FragPunk API-set/KnownDLL system32 resolution vs app-local ucrtbase/psapi & dual-loaded GetModuleHandle)" "TEST_APISET_LOCAL_UCRT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_apiset_local_ucrt_1440.exe
run "test_arc_ulw_paint_1440 (Arc Raiders splash ULW/unredirected WS_EX_LAYERED paint suppression & Win11 explicit-invalidation parity)" "TEST_ARC_ULW_PAINT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_arc_ulw_paint_1440.exe
run "test_veh_fastpath_1440 (Wave 1440: Aion 2 SEH/VEH lock-free RCU snapshot, FSGSBASE, modtab cache, NtContinue & debug-log fastpath)" "TEST_VEH_FASTPATH_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_veh_fastpath_1440.exe
run "test_wwm_layered_clickthrough_1440 (WWM DuiShadowWnd WS_EX_LAYERED|WS_EX_TRANSPARENT & LWA_ALPHA==0 click-through parity)" "TEST_WWM_LAYERED_CLICKTHROUGH_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wwm_layered_clickthrough_1440.exe
run "test_ww_dup_access_1440 (Wuthering Waves / Chromium WebView2 ObDuplicateObject ValidAccessMask masking, cross-process restricted-token dup & reserved-bit/widening parity)" "TEST_WW_DUP_ACCESS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_dup_access_1440.exe
run "test_perf_storm_seh_vm_1440 (Wave 1440: Performance Storm Benchmark Suite 1 — SEH/VEH & Virtual Memory 1T/8T)" "TEST_PERF_STORM_SEH_VM_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_seh_vm_1440.exe
run "test_perf_storm_sync_ipc_1440 (Perf Storm Suite 2: sync, wait, WFMO64, SRW/CS, IOCP, handle dup/close, NtQueryInfo & clocks 1T/8T)" "TEST_PERF_STORM_SYNC_IPC_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_sync_ipc_1440.exe
run "test_perf_storm_pipe_async_1440 (Perf Storm: pipe ping-pong, overlapped pipe & file reads with IOCP 1T/8T, blocked-read wake-ups, cancel/close edges)" "TEST_PERF_STORM_PIPE_ASYNC_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_pipe_async_1440.exe
run "test_perf_storm_pipe_async_1440 ring (every overlapped file read through io_uring, from 8 threads)" "TEST_PERF_STORM_PIPE_ASYNC_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_IO_URING=always ../titania test_perf_storm_pipe_async_1440.exe ring edges cached uncached
run "test_io_teardown_1440 (a completed LockFileEx or ReadDirectoryChangesW, then CloseHandle: the file is closed; 8 threads)" "TEST_IO_TEARDOWN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_io_teardown_1440.exe loops
run "test_io_teardown_1440 rings (reads from the page cache start one io_uring thread)" "TEST_IO_TEARDOWN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_io_teardown_1440.exe rings
run "test_io_teardown_1440 rings through the ring (TITANIA_IO_URING=always: several io_uring threads)" "TEST_IO_TEARDOWN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_IO_URING=always ../titania test_io_teardown_1440.exe rings ring
run "test_io_teardown_1440 paused (CancelIoEx, thread exit and CloseHandle while io_uring completes a request; TITANIA_TEST_IO_PAUSE hook)" "TEST_IO_TEARDOWN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=20,20 TITANIA_IO_URING=always ../titania test_io_teardown_1440.exe paused ring
run "test_io_teardown_1440 paused without io_uring (CancelIoEx and thread exit while a request's own thread completes it; TITANIA_TEST_IO_PAUSE hook)" "TEST_IO_TEARDOWN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=20,20 TITANIA_IO_URING=0 ../titania test_io_teardown_1440.exe paused
run "test_io_teardown_1440 held (CloseHandle and thread exit wait longer than 100 ms for a file request; TITANIA_TEST_IO_PAUSE hook)" "TEST_IO_TEARDOWN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=200,200 TITANIA_IO_URING=always ../titania test_io_teardown_1440.exe held ring
run "test_io_teardown_1440 late (LockFileEx under way and a thread suspended in WriteFile while the last handle closes; TITANIA_TEST_IO_PAUSE hook)" "TEST_IO_TEARDOWN_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,100 TITANIA_IO_URING=always ../titania test_io_teardown_1440.exe late ring
run "test_cancel_stop_1440 (a thread is suspended or terminated inside CancelIoEx, CancelIPChangeNotify, a database save: no other thread hangs afterwards; the IME's and the window list's locks)" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin ../titania test_cancel_stop_1440.exe dir slot pipe ip nsi esent imm
run "test_cancel_stop_1440 waits, devs, sta, proxy, wave, midi (the same inside RegisterWaitForSingleObject, a device scan, a call into another apartment, waveOut, midiOut; an entry of its own: each terminated thread keeps 2.5 MB of a 32-bit program's 2 GB)" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin ../titania test_cancel_stop_1440.exe waits devs sta proxy wave midi
run "test_cancel_stop_1440 start, share, waiter (the first caller of NotifyAddrChange is stopped; a pipe end with a pending read goes to a child process after its OVERLAPPED was freed; a thread that waits for a waiter thread is stopped)" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_cancel_stop_1440.exe start share waiter
run "test_cancel_stop_1440 share, no io_uring" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_IO_URING=0 ../titania test_cancel_stop_1440.exe share
run "test_cancel_stop_1440 waveIn, midiIn" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512 TITANIA_TEST_AUDIO_MOCK_MIC=1 TITANIA_VIRTUAL_MIDI=1 ../titania test_cancel_stop_1440.exe wavein midiin
run "test_cancel_stop_1440 hooks (the same with detours on ntdll functions: no hook runs where the thread cannot be stopped, and one on NtCreateThreadEx may raise and catch an exception; threads the runtime starts under its locks)" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin TITANIA_TEST_HOOKS=1 ../titania test_cancel_stop_1440.exe hooks starts dir slot pipe ip nsi esent waits devs sta proxy wave midi
run "test_cancel_stop_1440 ring (a thread is terminated while its request goes to io_uring and the file closes; TITANIA_TEST_IO_PAUSE hook)" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,100 TITANIA_IO_URING=always ../titania test_cancel_stop_1440.exe ring
run "test_cancel_stop_1440 accept (a thread is suspended or terminated while it starts a request's own thread; TITANIA_TEST_IO_PAUSE hook)" "TEST_CANCEL_STOP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,100 TITANIA_IO_URING=0 ../titania test_cancel_stop_1440.exe accept
run "test_cancel_stop_1440 comm, hid (a thread is suspended or terminated inside CancelIoEx on a serial port and a HID device)" "TEST_CANCEL_STOP_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_hid.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE HID READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.1; i=$((i+1)); done; : >"$D/ready"; for h in "" hooks; do env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT="$D" python3 -I ../../tests/serial_loop.py "$TITANIA_PREFIX/dosdevices/com7" ../titania test_cancel_stop_1440.exe $h comm hid || { R=1; break; }; R=0; done; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_cancel_stop_1440 xusb (a thread is suspended or terminated inside CancelIoEx on an XInput pad)" "TEST_CANCEL_STOP_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_xusb.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE XUSB READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.1; i=$((i+1)); done; : >"$D/ready"; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_INPUT_DIR="$D/input" TITANIA_HID_ROOT="$D/hid" ../titania test_cancel_stop_1440.exe xusb hooks xusb; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_devices_1440 disks (a fake host: the disks are listed again only when the kernel's event number changes; a size or serial that changes without one is seen)" "TEST_DEVICES_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkdir -p "$D/run/udev/data"; ln -s b8_48 "$D/run/udev/data/b8:48"; TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_FP_ROOT=$D ../titania test_devices_1440.exe disks "Z:$(printf %s "$D" | tr / "\134")"'
run "test_devices_1440 setup (a device's number in its class is counted once; SetupDiGetClassDevs, SetupDiInstallClass flags and ERROR_DI_POSTPROCESSING_REQUIRED as Microsoft's)" "TEST_DEVICES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_devices_1440.exe setup
run "test_nt_openif_race_1440 (NtCreateIoCompletion, NtCreateWaitCompletionPacket and NtOpenIoCompletion of one name from 8 threads)" "TEST_NT_OPENIF_RACE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_nt_openif_race_1440.exe
run "test_folders_1440 find (FindNextFile in the order of the names, masks)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" find
run "test_folders_1440 threads (FindNextFile on one handle in two threads)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" threads
run "test_folders_1440 attrs (attributes by handle go to the file of the handle)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" attrs
run "test_folders_1440 deletes, marks, nomarks (DeleteFile does not read the folder, and the streams go with the file: read-only, a link, a commit, a file system without attributes)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" deletes marks nomarks
run "test_folders_1440 copy (CopyFile takes the streams along, a stream gets none; the target stays the same file for other handles and hard links; what a watcher is told)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" copy
run "test_folders_1440 fails (a copy that fails leaves no target)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" fails
run "test_folders_1440 copy2 (the callbacks of CopyFile2, cancelled at each)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" copy2
run "test_folders_1440 replace (ReplaceFile: attributes, an open or read-only backup)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" replace
run "test_folders_1440 move, unsynced, stuck (MoveFile to another file system: streams, read-only; the disk refuses the copy; the source cannot be deleted)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" move unsynced stuck
run "test_folders_1440 keeps, unread, dropbox, hostlink (a move deletes the source only when every part has arrived; the files of a linked host folder are no streams)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" keeps unread dropbox hostlink
run "test_folders_1440 keepslink, drivelink (the same move through a link of the prefix; a prefix whose drive_c is a link)" "TEST_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/folders.sh "$PWD/$B/tests" keepslink drivelink
run "test_lists_1440 find, nt (a folder that cannot be read to its end gives its error from FindNextFile and NtQueryDirectoryFile, not the end of the list)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" find nt
run "test_lists_1440 shell (SHFileOperation and IFileOperation of a tree with a folder that cannot be listed: nothing is copied or deleted, IFileOperation leaves that folder out)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" shell
run "test_lists_1440 rows (q1440.op.* and q1440.ifo.* of Windows 11 26100: copy, delete, move, rename with a folder whose descriptor denies the listing)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" rows
run "test_lists_1440 progs (q1440.prog.*: xcopy and rmdir with such a folder, exit code, output and what was copied)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" progs
run "test_lists_1440 cmdrows (q1440.prog.copy.*, .del_s_q.*, .dir_s_b.*: copy, del /s and dir /s with such a folder)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" cmdrows
run "test_lists_1440 cmd (cmd.exe's copy, move, ren, type, dir, for, del and rd with a list that breaks off say so; several files are not moved to one name)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" cmd
run "test_lists_1440 cmdfull (cmd.exe on a full disk, with a read error, with a file in use: exit code, message, nothing lost)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" cmdfull
run "test_lists_1440 walks (a folder that cannot be read is not an empty one; descriptors, the bin and the drives with a signal while a folder is read)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" walks
run "test_lists_1440 script, xcopy, pbk (CopyFolder of the FileSystemObject and xcopy say so too; a phonebook keeps a long list of attributes)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" script xcopy pbk
run "test_lists_1440 msi, small (MoveFiles, link marks, extended attributes, recycle bin with a list that breaks off or grows)" "TEST_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/lists.sh "$PWD/$B/tests" msi small
run "test_file_close_1440 copy (the target's last data is refused at its close, as by NFS, SMB, FUSE and quotas: no copy, no move, the source stays, no cut file does)" "TEST_FILE_CLOSE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'LD_PRELOAD=$0/list_faults.so ../titania test_file_close_1440.exe copy' "$PWD/$T"
run "test_file_close_1440 save (the same for .ini files, whose old content stays, URLDownloadToFile, cabinet files and LZCopy)" "TEST_FILE_CLOSE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'LD_PRELOAD=$0/list_faults.so ../titania test_file_close_1440.exe save' "$PWD/$T"
run "test_bits_1440 full at the close (the same for a BITS job)" "TEST_BITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TT_QUOTA_IN=bits1440_ sh -c 'LD_PRELOAD=$0/list_faults.so ../titania test_bits_1440.exe full' "$PWD/$T"
run "test_wininet_1440 refused (the same for FtpGetFile)" "TEST_WININET_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'LD_PRELOAD=$0/list_faults.so ../titania test_wininet_1440.exe refused' "$PWD/$T"
run "test_rename_handle_1440 (SetFileInformationByHandle renames to the name up to its NUL whatever FileNameLength says, bare names into the current directory; NtSetInformationFile counts; a name before an unreadable page; recorded answers of Windows; a stream is no new name for a file, a name that begins with a colon is the new name of the stream of the handle; a program that deletes itself; a new name that differs in case only; the same for MoveFileTransacted, mmioRename, CreateSymbolicLink; streams stay with their file; a commit or ReplaceFile that cannot finish loses no file)" "TEST_RENAME_HANDLE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_rename_handle_1440.exe
run "test_rename_handle_1440 casefold (the same in a case-insensitive host folder)" "TEST_RENAME_HANDLE_1440 OK" skip="CASEFOLD SKIP" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/rename_casefold.sh "$PWD/$B"
run "test_rename_handle_1440 without renameat2's flags" "TEST_RENAME_HANDLE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=norename2 ../titania test_rename_handle_1440.exe
run "test_rename_handle_1440 casefold without renameat2's flags (as 9p, NFS, FUSE)" "TEST_RENAME_HANDLE_1440 OK" skip="CASEFOLD SKIP" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=norename2 bash ../../tests/rename_casefold.sh "$PWD/$B"
run "test_rename_handle_1440 noxattr (no room for the attributes of the empty file that stays: refused, nothing changes)" "TEST_RENAME_HANDLE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=noxattr ../titania test_rename_handle_1440.exe noxattr
run "test_rename_handle_1440 nocopy (the attributes cannot be copied to the empty file that stays: refused, nothing changes)" "TEST_RENAME_HANDLE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=nocopy ../titania test_rename_handle_1440.exe nocopy
run "test_rename_handle_1440 host files (Linux files with a colon in the name are listed; the empty stream that a killed rename left is no obstacle)" "TEST_RENAME_HANDLE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 bash ../../tests/rename_host_files.sh "$PWD/$B"
run "test_thread_profiling_1440 (Enable/Disable/Query/ReadThreadProfiling* and ntdll's: recorded answers of Windows, CycleTime against QueryThreadCycleTime, real switches, ended threads, races)" "TEST_THREAD_PROFILING_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_thread_profiling_1440.exe
run "test_rpc_security_1440 (who may reach an RPC server: the security descriptor of an endpoint for clients in other processes and with a restricted token, the flags and the largest call of an interface, calls after RpcMgmtStopServerListening)" "TEST_RPC_SECURITY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_rpc_security_1440.exe
run "test_ansi_paths_1440 (names outside ASCII through the A functions: SearchPath, OpenFile, LZOpenFile, toolhelp, pdh, rpcrt4 ... in the ANSI code page, no file named NUL; code pages 1252, 932, 936 and UTF-8)" "TEST_ANSI_PATHS_1440 OK" sh -c 'd="/tmp/tt_closed_1440_$$"; mkdir -p "$d/closed" && printf OLD >"$d/closed/old" && chmod 0555 "$d/closed"
    trap "chmod 0755 $d/closed; rm -rf $d" EXIT
    for t in "José de-DE" "表示 ja-JP" "誠 zh-CN" "José表 de-DE TITANIA_ACP=utf8"; do set -- $t
    out=$(env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TT_TEST_CLOSED="Z:$d" USER=$1 TITANIA_LOCALE=$2 $3 ../titania test_ansi_paths_1440.exe 2>&1) || { printf "%s\n" "$out" | grep -v OK; echo "failed for $t"; exit 1; }; done
    echo TEST_ANSI_PATHS_1440 OK'
run "test_perf_storm_loader_io_1440 (Performance Storm Suite 3: Loader, Heap, Filesystem, Registry, Winsock & TLS/FLS 1T/8T)" "TEST_PERF_STORM_LOADER_IO_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_loader_io_1440.exe
run "test_perf_storm_ui_com_1440 (Wave 1440 Performance Storm Suite 4: User32, GDI & COM 1T/8T latency & scaling)" "TEST_PERF_STORM_UI_COM_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_ui_com_1440.exe
run "test_perf_storm_runtime_1440 (Performance Storm Suite 5: Threadpool, threads, timers, clocks, input, Toolhelp, backtrace, BCrypt, NLS, env & anti-cheat scan interference 1T/8T)" "TEST_PERF_STORM_RUNTIME_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_runtime_1440.exe
run "test_trace_budget_1440 (TITANIA_DEBUG=2: 200 lines and a closing one of a failure in a loop, and still the first one with another error)" "TRACE BUDGET CHECKED" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 sh -c '
    for i in 1 2 3 4; do (:); done   # the program must not be PID 4 itself (a PID namespace of its own): it opens System
    out=$(TITANIA_DEBUG=2 ../titania test_trace_budget_1440.exe rare 2>&1); rc=$?; printf "%s\n" "$out" | grep -v " failed.*err=\(487\|87\) "; [ $rc = 0 ] || exit 1
    n() { printf "%s\n" "$out" | grep -c "$1"; }
    [ $(n "VirtualAlloc(.*failed: err=487 ") = 200 ] && [ $(n "VirtualAlloc failures: further lines are not logged") = 1 ] && [ $(n "VirtualAlloc(.*failed: err=8 ") = 1 ] || exit 1
    [ $(n "OpenProcess(.*failed err=87 ") = 200 ] && [ $(n "OpenProcess(pid=4 .*failed err=5 ") = 1 ] || exit 1
    out=$(TITANIA_DEBUG=1 ../titania test_trace_budget_1440.exe rare 2>&1); rc=$?; [ $rc = 0 ] || exit 1
    [ $(n "VirtualAlloc(.*failed: err=8 ") = 1 ] && [ $(n "VirtualAlloc(.*failed: err=487 ") = 0 ] && echo "TRACE BUDGET CHECKED"'
run "test_trace_budget_1440 memory (VirtualAlloc that fails for want of memory in a loop: 200 lines too)" "TRACE BUDGET CHECKED" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DEBUG=1 sh -c '
    out=$(../titania test_trace_budget_1440.exe memory 2>&1); rc=$?; [ $rc = 0 ] || { printf "%s\n" "$out"; exit 1; }
    k=$(printf "%s\n" "$out" | grep -c "VirtualAlloc(.*failed: err=8 "); echo "$k lines"; [ $k = 200 ] && echo "TRACE BUDGET CHECKED"'
run "test_trace_budget_1440 thread (the first failure of another thread is logged although the budget is used up)" "TRACE BUDGET CHECKED" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DEBUG=1 sh -c '
    out=$(../titania test_trace_budget_1440.exe thread 2>&1); rc=$?; [ $rc = 0 ] || { printf "%s\n" "$out"; exit 1; }
    k=$(printf "%s\n" "$out" | grep -c "VirtualAlloc(.*failed: err=8 "); echo "$k lines"; [ $k = 201 ] && echo "TRACE BUDGET CHECKED"'
run "test_trace_budget_1440 late (the same failure 10 s later is logged again, 20 lines)" "TRACE BUDGET CHECKED" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_DEBUG=2 sh -c '
    out=$(../titania test_trace_budget_1440.exe late 2>&1); rc=$?; [ $rc = 0 ] || { printf "%s\n" "$out"; exit 1; }
    k=$(printf "%s\n" "$out" | grep -c "VirtualAlloc(.*failed: err=487 "); echo "$k lines"; [ $k = 220 ] && echo "TRACE BUDGET CHECKED"'
run "test_perf_storm_assets_text_1440 (Wave 1440 Performance Storm Suite 7a: mapped views, large directory walk, DirectStorage & GDeflate, GDI/DirectWrite text, GDI+ font enumeration 1T/8T)" "TEST_PERF_STORM_ASSETS_TEXT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_assets_text_1440.exe
run "test_perf_storm_ui_media_ole_1440 (Wave 1440 Performance Storm Suite 8b: window create/destroy, SetWindowPos & UpdateLayeredWindow, WIC PNG decode, GdiAlphaBlend & StretchBlt, BSTR/VARIANT/SAFEARRAY, STA/MTA marshalling, H.264 decoder MFT 1T/4T/8T)" "TEST_PERF_STORM_UI_MEDIA_OLE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_ui_media_ole_1440.exe
# software Vulkan (lavapipe) when it is installed: comparable numbers and no load on the GPU; else the host's drivers, or SKIPPED
lvp=$(ls /usr/share/vulkan/icd.d/lvp_icd*.json 2>/dev/null | paste -sd: -)
run "test_perf_storm_present_1440 (Wave 1440 Performance Storm Suite 6: WASAPI render, Vulkan dispatch & headless present 1T/8T)" "TEST_PERF_STORM_PRESENT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_AUDIO=null ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 ../titania test_perf_storm_present_1440.exe
run "test_perf_storm_present_1440 present (TITANIA_FRAME_TRACE=1: what the frame lines cost a present, 1T/8T)" "TEST_PERF_STORM_PRESENT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_AUDIO=null ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 ../titania test_perf_storm_present_1440.exe present
run "test_frame_trace_1440 sleep (TITANIA_FRAME_TRACE=1: one long sleep between two presents is one hitch line, without pipelines, and counted in the summary)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh sleep
run "test_frame_trace_1440 pipeline (the hitch line names the time in vkCreateComputePipelines)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh pipeline
run "test_frame_trace_1440 thread (pipelines created on another thread are named as such)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh thread
run "test_frame_trace_1440 calls (the summary counts allocations, opens, threads and exceptions)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh calls
run "test_frame_trace_1440 uneven (frames of 4 ms and 9 ms in turn: no hitch, but counted as changes in the summary)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh uneven
run "test_frame_trace_1440 vblank (DwmFlush is one of the other waits, not the rest)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh vblank
run "test_frame_trace_1440 io (GetOverlappedResult without an event, too, and alertable)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh io
run "test_frame_trace_1440 driver (what a present that takes long waits in: the driver)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh driver
run "test_frame_trace_1440 driver, busy (the present computes for 10 ms before it waits)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 TITANIA_FRAME_TEST=busy sh ../../tests/frame_trace_check.sh driver
run "test_frame_trace_1440 neighbour (short presents of another thread do not hide the long one)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh neighbour
run "test_frame_trace_1440 killed (a thread that was terminated in its present does not hide all later ones)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh killed
run "test_frame_trace_1440 idle (a thread that was idle for long before the frame is named with its wait in the frame)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh idle
run "test_frame_trace_1440 log (a slow reader of the log: the time is not counted as the rest of the next frame)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh log
run "test_frame_trace_1440 feed (the thread that holds the frame up is named, with its CPU time or what it waited for, a busy bystander is not blamed)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh feed
run "test_frame_trace_1440 where (in whose code the thread was that computed: the program, a function in Titania, the kernel for SleepEx(0), and what was read)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh where
run "test_frame_trace_1440 where, slow (while the line of one long frame is written, the next ones are looked at too)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 TITANIA_FRAME_TEST=slow sh ../../tests/frame_trace_check.sh where
run "test_frame_trace_1440 where, refused (without perf_event_open one line says so, and what to do)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 TITANIA_FRAME_TEST=refuse sh ../../tests/frame_trace_check.sh where
run "test_frame_trace_1440 where, full (no descriptor for the samples: the line says why there are none)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 TITANIA_FRAME_TEST=full sh ../../tests/frame_trace_check.sh where
run "test_frame_trace_1440 touch (the page faults of the thread that computed, not of the process, and only while it was looked at)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh touch
run "test_frame_trace_1440 many (behind the 512th thread: not measured; a long name is cut between characters; a wait that ran into its time limit; the trace's threads have names of their own)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh many
run "test_frame_trace_1440 port (a wait that another thread ended was for a wake, not for time)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh port
run "test_frame_trace_1440 own (a library that waits in a system call of its own)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh own
# (the host's driver: lavapipe has no VK_KHR_present_wait)
run "test_frame_trace_1440 shown (the time in vkWaitForPresentKHR)" "FRAME TRACE CHECKED" skip="FRAME_TRACE SKIP" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh shown
run "test_frame_trace_1440 two (two swapchains in one present: writing the lines counts once)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh two
if [ -f deps/dxvk/$([ "$B" = build ] && echo x64 || echo x32)/d3d11.dll ]; then   # DXVK presents on a thread of its own: only the figures of all threads tell these apart
    run "test_frame_trace_1440 d3dbusy (Direct3D 11, the game's thread computes for 150 ms: CPU time)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env -u TITANIA_DLL_PATH -u TITANIA_BUNDLED DXVK_LOG_LEVEL=none WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh d3dbusy
    run "test_frame_trace_1440 d3dsleep (Direct3D 11, the game's thread sleeps for 100 ms: no CPU time)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env -u TITANIA_DLL_PATH -u TITANIA_BUNDLED DXVK_LOG_LEVEL=none WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh d3dsleep
    run "test_frame_trace_1440 d3dfaults (Direct3D 11, the game's thread touches new memory: page faults)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env -u TITANIA_DLL_PATH -u TITANIA_BUNDLED DXVK_LOG_LEVEL=none WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 sh ../../tests/frame_trace_check.sh d3dfaults
else skip "test_frame_trace_1440 d3d" "make deps"; fi
run "test_frame_trace_1440 debug (TITANIA_DEBUG=1 has the lines too)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_DEBUG=1 sh ../../tests/frame_trace_check.sh sleep
run "test_frame_trace_1440 off (no line without tracing)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 FRAME_TRACE_WANT=none sh ../../tests/frame_trace_check.sh pipeline
run "test_frame_trace_1440 debug off (TITANIA_FRAME_TRACE=0 leaves the lines out of TITANIA_DEBUG=1)" "FRAME TRACE CHECKED" ${NO_VK:+skip="FRAME_TRACE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 TITANIA_DEBUG=1 TITANIA_FRAME_TRACE=0 FRAME_TRACE_WANT=none sh ../../tests/frame_trace_check.sh sleep
run "test_perf_storm_proc_net_wmi_1440 (Performance Storm Suite 7b: process spawn/open, tokens & AccessCheck, WinHTTP & SChannel loopback, display/SetupDi enumeration & WMI 1T/8T)" "TEST_PERF_STORM_PROC_NET_WMI_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_proc_net_wmi_1440.exe
run "test_perf_storm_net_fs_ldr_1440 (Wave 1440 Performance Storm Suite 8a: UDP & IOCP, WSAPoll & getaddrinfo, shader-cache replace, LockFileEx, ReadDirectoryChangesW, LoadLibrary & activation contexts, DPAPI, certificate stores & WinVerifyTrust 1T/8T)" "TEST_PERF_STORM_NET_FS_LDR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_perf_storm_net_fs_ldr_1440.exe
run "test_heap_4k_tcache_1440 (Wave 1440: 4..16 KiB LFH per-thread cache, batch refill/flush, cross-thread free, HeapReAlloc/HeapWalk/HeapValidate/HeapCompact/HeapDestroy)" "TEST_HEAP_4K_TCACHE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_heap_4k_tcache_1440.exe
run "test_heap_threads_1440 (the heap with many threads: no lock for the usual call, counted by TitaniaHeapTest; private heaps, their end, blocks freed elsewhere)" "TEST_HEAP_THREADS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_heap_threads_1440.exe
run "test_heap_threads_1440 frames (blocks allocated and freed every frame: no page faults for a megabyte, no call that gives back much, next to nothing kept)" "TEST_HEAP_THREADS_1440 FRAMES OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_heap_threads_1440.exe frames
run "test_heap_threads_1440 reserve (what is kept of empty slabs: for each heap, up to four; gone when its heap is, when the address space is full and after HeapCompact)" "TEST_HEAP_THREADS_1440 RESERVE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_heap_threads_1440.exe reserve
run "test_heap_threads_1440 free (a heap that gives back a large block holds no lock while the pages are freed)" "TEST_HEAP_THREADS_1440 FREE OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_VM_TEST=pause ../titania test_heap_threads_1440.exe free
run "test_heap_big_1440 (blocks with pages of their own: growing in small steps moves them a few times, new zero pages are not touched, nothing else lies behind one, a program may write-protect a page of its heap)" "TEST_HEAP_BIG_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_heap_big_1440.exe
run "test_heap_big_1440 kept (what is kept of freed blocks: no page faults and no lock for the same large blocks in turn, zero where it has to be; idle threads keep little)" "TEST_HEAP_BIG_1440 KEPT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_heap_big_1440.exe kept
run "test_heap_search_1440 (WM5-1: HeapAlloc and HeapFree of a larger block cost the same with 500 segments and 1000 free chunks, instructions counted; the order of HeapWalk, no growth while something fits, damaged links)" "TEST_HEAP_SEARCH_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server python3 -I ../../tests/step_count.py ../titania test_heap_search_1440.exe
run "test_heap_answers_1440 (a heap of small blocks gives its memory back, one that needs it every frame keeps it; in place only to the last page of a big block; address space of a block made smaller; GlobalLock while GlobalReAlloc is in the program's handler)" "TEST_HEAP_ANSWERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_heap_answers_1440.exe
run "test_heap_answers_1440 map (no other call of a heap waits while memory is mapped for it)" "TEST_HEAP_ANSWERS_1440 map OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_heap_answers_1440.exe map
run "test_heap_answers_1440 rounds (100 MB of small blocks freed and allocated in turn stay in a heap, more than that freed goes back)" "TEST_HEAP_ANSWERS_1440 rounds OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_heap_answers_1440.exe rounds
run "test_heap_answers_1440 steps (what a private heap needs to grow does not depend on its big blocks, instructions counted)" "TEST_HEAP_ANSWERS_1440 steps OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_heap_answers_1440.exe steps
run "test_heap_cost_1440 steps (what HeapAlloc and HeapFree of a small block and a thread that gives its cache back cost, instructions counted; double frees, forged words, zeros, HeapLock)" "TEST_HEAP_COST_1440 steps OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_heap_cost_1440.exe steps
run "test_heap_cost_1440 room (i386: freed small blocks of a private heap are merged before HeapAlloc or VirtualAlloc fails for lack of address space)" "TEST_HEAP_COST_1440 room OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_heap_cost_1440.exe room
run "test_opt_reg_rwlock_1440 (Wave 1440: Registry striped rwlock, single-pass locate symlinks, concurrent RW/delete/notify stress & 8T RO scaling)" "TEST_OPT_REG_RWLOCK_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_opt_reg_rwlock_1440.exe
run "test_opt_sync_dup_ntq_1440 (Wave 1440 opt: 64-stripe handle table, TLS object cache, SRW_WBARRIER, IOCP Dekker/depth & TOD TZ cache)" "TEST_OPT_SYNC_DUP_NTQ_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_opt_sync_dup_ntq_1440.exe
run "test_pool_1440 timers (a periodic pool timer drops missed periods and stops at once; WT_EXECUTEINTIMERTHREAD: one thread, one after another)" "TEST_POOL_1440 timers OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pool_1440.exe timers
run "test_pool_1440 group (CloseThreadpoolCleanupGroupMembers: the cancel callback for every member, a queued timer callback is dropped; SKIPPED: cancel TRUE with I/O started and not completed, POOL-8)" "TEST_POOL_1440 group OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pool_1440.exe group
run "test_pool_1440 waits (a cancelled thread pool wait takes no signal of its object any more; cancelled while the process ends or the wait thread is suspended)" "TEST_POOL_1440 waits OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pool_1440.exe waits
run "test_pool_1440 ends (TerminateThread of a thread of the pool raises C000071C; without a handle error 6)" "TEST_POOL_1440 ends OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pool_1440.exe ends
run "test_pool_1440 left (a token, UI languages, a transaction, background mode, the loader lock left by a callback)" "TEST_POOL_1440 left OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pool_1440.exe left
run "test_pool_1440 limit (timers and watches started at the limit of threads fail or work later: RLIMIT_NPROC 400)" "TEST_POOL_1440 limit OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 unshare -Uc prlimit --nproc=400 ../titania test_pool_1440.exe limit
run "test_pool_1440 starved (a periodic timer whose callback finds no worker at the limit of threads is called later: RLIMIT_NPROC 400)" "TEST_POOL_1440 starved OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 unshare -Uc prlimit --nproc=400 ../titania test_pool_1440.exe starved
run "test_pool_close_1440 order (a callback closes its own work, timer, wait or I/O object while a thread is on its way to wait for it; the last object of a closed pool; CancelThreadpoolIo against the close)" "TEST_POOL_CLOSE_1440 order OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_TP_REAP=1 TITANIA_STRICT=1 ../titania test_pool_close_1440.exe order
run "test_pool_close_1440 storm (threads that submit, wait and close at once, 1.5 s)" "TEST_POOL_CLOSE_1440 storm OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pool_close_1440.exe storm
run "test_clocks_1440 (no clock goes back or past another on any thread, no file is older than the system time read before or newer than the one read after, memory counters)" "CLOCKS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_clocks_1440.exe order files memory
run "test_clocks_1440 times (no absolute timer or wait ends before that time or looks for it more than 3 times, the CRTs' time() is the system time's clock and not the exact one, the calendar from 1601 to 9999)" "CLOCKS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_clocks_1440.exe timers crt calendar
run "test_clocks_1440 exact (after an absolute wait neither the page nor the system time nor a new file is before the due time, with timeBeginPeriod(1) and after a pause; prints how late it ends)" "CLOCKS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_clocks_1440.exe exact
run "test_clocks_1440 on the time stamp counter (TITANIA_TEST_TSC_CLOCK=1: the clock without the kernel's help, also in 32-bit programs)" "CLOCKS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_TSC_CLOCK=1 ../titania test_clocks_1440.exe order
run "test_clocks_1440 on a time stamp counter that goes wrong (1 % too fast: back to the kernel's clock, never backwards)" "CLOCKS 1440 TSC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_TSC_CLOCK=2 TITANIA_TEST_HOOKS=1 ../titania test_clocks_1440.exe tsc 10 ends
run "test_clocks_1440 while a time service corrects the clock (the time stamp counter seems 1 % too fast: its rate is measured again and it stays in use, never backwards)" "CLOCKS 1440 TSC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_TSC_CLOCK=1 TITANIA_TEST_HOOKS=1 ../titania test_clocks_1440.exe tsc 10 stays
run "test_clocks_1440 on a time stamp counter that goes wrong (1 % too slow: back to the kernel's clock, never backwards)" "CLOCKS 1440 TSC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_TSC_CLOCK=2 TITANIA_TEST_HOOKS=1 ../titania test_clocks_1440.exe tsc -10 ends
run "test_clocks_1440 while a time service corrects the clock (the time stamp counter seems 1 % too slow: its rate is measured again and it stays in use, never backwards)" "CLOCKS 1440 TSC OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_TSC_CLOCK=1 TITANIA_TEST_HOOKS=1 ../titania test_clocks_1440.exe tsc -10 stays
run "test_clocks_1440 zones (TimeZoneId: the page, NtQuerySystemInformation and GetTimeZoneInformation agree, 0 without daylight saving time)" "CLOCKS 1440 ZONES OK" sh -c 'while read -r tz want bias; do env TZ="$tz" WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_clocks_1440.exe zone $want $bias </dev/null || exit 1; done <<Z
Asia/Tokyo none -540
UTC none 0
Europe/Vienna dst -60
Europe/Dublin dst 0
America/New_York dst 300
Australia/Sydney dst -600
Z
echo CLOCKS 1440 ZONES OK'
run "test_gdi_blt_lock_stress_1440 (Wave 1440: parallel GDI BitBlt/SelectObject/DC churn lifetime, exclusivity & invalidation stress)" "TEST_GDI_BLT_LOCK_STRESS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_gdi_blt_lock_stress_1440.exe
run "test_fs_ci_cache_1440 (Wave 1440: CI directory cache invalidation, share-mode solo->xproc handoff, stale delete-pending crash recovery, 0444 dir EACCES & concurrent replace)" "TEST_FS_CI_CACHE_1440 OK" sh -c 'd="/tmp/tt_noexec_1440_$$"; mkdir -p "$d" && : >"$d/inside.txt" && chmod 0444 "$d"; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TT_TEST_NOEXEC_DIR="Z:$d" ../titania test_fs_ci_cache_1440.exe; rc=$?; chmod 0755 "$d" 2>/dev/null; rm -rf "$d"; exit $rc'
run "test_short_names_1440 names (started in a folder that ends in a dot or a space; error codes; environment blocks)" "TEST_SHORT_NAMES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/short_names.sh "$PWD/$B/tests" cwd errors env
run "test_short_names_1440 folder (new names in a large folder; changes of other programs; a file made while the folder is opened)" "TEST_SHORT_NAMES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/short_names.sh "$PWD/$B/tests" reads late
run "test_short_names_1440 overflow (more changes than the kernel keeps; short names)" "TEST_SHORT_NAMES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/short_names.sh "$PWD/$B/tests" overflow short
run "test_short_names_1440 restart (renames at the next start: killed, streams)" "TEST_SHORT_NAMES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/short_names.sh "$PWD/$B/tests" killed
run "test_short_names_1440 restart big (a list of more than 16 MB is carried out)" "TEST_SHORT_NAMES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/short_names.sh "$PWD/$B/tests" big
run "test_short_names_1440 restart big add (MoveFileEx adds to a list of more than 16 MB)" "TEST_SHORT_NAMES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/short_names.sh "$PWD/$B/tests" big_add
run "test_big_folders_1440 count (new and temporary names in a large folder do not read it each time)" "TEST_BIG_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/big_folders.sh "$PWD/$B/tests" count
run "test_big_folders_1440 during (names that change while the folder is read; another folder under its name)" "TEST_BIG_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/big_folders.sh "$PWD/$B/tests" during
run "test_big_folders_1440 flood (more changes than the kernel keeps)" "TEST_BIG_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/big_folders.sh "$PWD/$B/tests" flood
run "test_big_folders_1440 broken (a reading that breaks off; a change that leaves the time stamp as it was)" "TEST_BIG_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/big_folders.sh "$PWD/$B/tests" broken stamps
run "test_big_folders_1440 twins (host names that differ only in case, one of them goes)" "TEST_BIG_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/big_folders.sh "$PWD/$B/tests" twins
run "test_big_folders_1440 others (another process makes, links, renames, exchanges and deletes files at the same time)" "TEST_BIG_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/big_folders.sh "$PWD/$B/tests" others
run "test_big_folders_1440 restart (renames at the next start: to another file system, on the disk in their order)" "TEST_BIG_FOLDERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/big_folders.sh "$PWD/$B/tests" restart
run "test_opt_vm_alloc_prot_1440 (Wave 1440 opt: multi-page VEH ws_evict, raw longjmp VEH frame_left, VirtualLock release zeroing & lazy export dir under PAGE_GUARD)" "TEST_OPT_VM_ALLOC_PROT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_opt_vm_alloc_prot_1440.exe
run "test_aion2_hotplug_clamp_1440 (Aion 2 VRR->Normal: output removed and re-added, cursor/metrics/monitor info before its mode event, SetCursorPos vs hotplug race, descending Type 1 MM axis)" "TEST_AION2_HOTPLUG_CLAMP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_aion2_hotplug_clamp_1440.exe
run "test_opt_u32_com_ldr_1440 (Wave 1440 opt: cross-thread SendMessage spin, lazy CreateStreamOnHGlobal HGLOBAL, direct builtin CoCreateInstance, GetModuleHandleEx by address in one read section & GetProcAddress miss)" "TEST_OPT_U32_COM_LDR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_LOADER_POISON=1 ../titania test_opt_u32_com_ldr_1440.exe
run "test_opt_ws2_select_1440 (Wave 1440 opt: select()/WSAPoll with 0..100 sockets give every reference back, timeouts, APC/closesocket wake-ups, suspend/resume/context of threads in select, recv, ReadFile & condition variable waits, TCP round trips, file offsets above 4 GiB)" "TEST_OPT_WS2_SELECT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_opt_ws2_select_1440.exe
run "test_sockets_1440 waits (Wave 1440: recv, send and TransmitFile behind queued overlapped calls sleep until those are done; what ends such a wait)" "TEST_SOCKETS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sockets_1440.exe waits
run "test_sockets_1440 order (Wave 1440: overlapped calls of several sockets: order of one socket, cancelling, a thread that ends)" "TEST_SOCKETS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sockets_1440.exe order
run "test_sockets_1440 answers (Wave 1440: times of select, buffer arrays, a refused connect and its SO_ERROR, short name buffers, IP_MTU_DISCOVER as recorded)" "TEST_SOCKETS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sockets_1440.exe answers
run "test_net_state_1440 (Wave 1440: a receive timeout is no error of the connection, the codes of ReadFile and WriteFile on a socket that cannot, FIONREAD of an empty datagram, connect to AF_UNSPEC and mapped addresses, sendto the any address, threads ended while they wait, write watch of received pages, transfers from and to pages that cannot be used or were not touched yet, time limits)" "TEST_NET_STATE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_net_state_1440.exe
if command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null; then
    run "net_state_wakes (Wave 1440: a thread ended in a Winsock wait leaves no wake-up behind that every later completion makes; FIONREAD is one system call)" "NET STATE WAKES OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/net_state_wakes.sh ../titania test_net_state_1440.exe
else skip "net_state_wakes" "no strace"; fi
run "test_pipes_1440_close (UAF-2, W11-25, LF-1, FL-2: CloseHandle and DisconnectNamedPipe during a synchronous read, write, connect or lock on the same handle wait for it, as recorded on Windows; the other end closed: 109 and nothing transferred; cancelled: 995)" "PIPES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pipes_1440.exe close
run "test_pipes_1440_race (UAF-2, PI-1: a blocking message write closes its eventfd only when nobody writes to it any more; ConnectNamedPipe after DisconnectNamedPipe with a client that has come and gone)" "PIPES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,0,20,60,60 ../titania test_pipes_1440.exe race
run "test_pipes_1440_others (two processes on one pipe end: a write cancelled behind the other process write, a reader that goes away under a pending write, CloseHandle of a pipe another process has too)" "PIPES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pipes_1440.exe others
run "test_ports_1440_order (NT-1: whoever has seen the event or the status of a request finds its packet in the completion port, also with a look that does not wait: sockets, pipes, directories, locks; TITANIA_TEST_IO_PAUSE hook)" "PORTS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,0,0,0,0,0,0,0,0,20 ../titania test_ports_1440.exe order
run "test_ports_1440_closed (PIP-1: an overlapped WriteFile whose own handle is closed waits on, the other end reads the data; it ends when that end closes or its thread ends)" "PORTS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ports_1440.exe closed
run "test_pipes_1440_idle (T-F, WK-2: pipe writes that wait for the reader sleep)" "PIPES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pipes_1440.exe idle
run "test_pipes_1440_ended (WS-25, IW-6: a thread ended in a pipe call gives back descriptors, its place in the queue and the busy mark of the handle)" "PIPES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_pipes_1440.exe ended
run "test_pipes_1440_order (CancelIoEx does not sleep on when one thread has completed a request and the next one begins; a thread ended when its cancelled write has just left the queue)" "PIPES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,0,0,0,0,400,200,300 ../titania test_pipes_1440.exe order
if command -v strace >/dev/null 2>&1; then
    run "pipes_wakes (WS-26: a thread ended in LockFileEx leaves no wake-up behind that every later UnlockFile makes; CloseHandle of a file while another thread waits in a pipe call does not ask for its kind)" "PIPES WAKES OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/pipes_wakes.sh ../titania test_pipes_1440.exe
else skip "pipes_wakes" "no strace"; fi
run "test_media_overread_1440 (Wave 1440: SIMD FFmpeg vs program memory: video sources before a PAGE_NOACCESS page in VideoProcessorMFT and the sink writer, 8-bit plane writes outside apertures and narrow rows, TransferVideoFrame rectangles, media buffers and MPEG samples not readable)" "TEST_MEDIA_OVERREAD_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_AUDIO=null ${lvp:+VK_DRIVER_FILES=$lvp} TITANIA_STRICT=1 ../titania test_media_overread_1440.exe
run "test_secureboot_once_1440 (Wave 1440: the SecureBoot EFI variable is read once per boot for all processes of the user; another boot's value, a cut file, a read-only or missing runtime directory)" "SECUREBOOT ONCE OK" sh ../../tests/secureboot_once.sh ../titania test_secureboot_once_1440.exe
run "test_audio_lock_faults_1440 (audio APIs given bad or concurrently freed memory: no fault under a runtime lock; freed queued wave/MIDI buffers)" "TEST_AUDIO_LOCK_FAULTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512 TITANIA_TEST_AUDIO_MOCK_MIC=1 TITANIA_MIDI_SYNTH=builtin ../titania test_audio_lock_faults_1440.exe
run "test_opt_env_bcrypt_tp_1440 (Wave 1440 opt: in-place PEB environment lookup, BCryptGenRandom uniqueness 8T, thread pool wake chain, suspended workers, cancel/close & cleanup groups)" "TEST_OPT_ENV_BCRYPT_TP_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_opt_env_bcrypt_tp_1440.exe
run "test_ww_layered_noredir_1440 windows (headless: window state of the Wuthering Waves launcher; unredirected layered window transparent until its content, no GDI frames of WS_EX_NOREDIRECTIONBITMAP toplevels, letterbox bars stay black, CreateProcess errors)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe windows
run "test_ww_layered_noredir_1440 toplevels (headless: window state of the Wuthering Waves launcher; what toplevels with WS_EX_LAYERED and WS_EX_NOREDIRECTIONBITMAP show)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe toplevels
run "test_ww_layered_noredir_1440 pictures (headless: window state of the Wuthering Waves launcher; the picture of UpdateLayeredWindow through minimize and hide, and while other threads draw or resize)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe pictures
run "test_ww_layered_noredir_1440 children (headless: window state of the Wuthering Waves launcher; what children with these styles show)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe children
run "test_ww_layered_noredir_1440 embedded1 (headless: window state of the Wuthering Waves launcher; what children of another process show, first quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe embedded1
run "test_ww_layered_noredir_1440 embedded2 (headless: window state of the Wuthering Waves launcher; what children of another process show, second quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe embedded2
run "test_ww_layered_noredir_1440 embedded3 (headless: window state of the Wuthering Waves launcher; what children of another process show, third quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe embedded3
run "test_ww_layered_noredir_1440 embedded4 (headless: window state of the Wuthering Waves launcher; what children of another process show, last quarter)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe embedded4
run "test_ww_layered_noredir_1440 embedded-again (headless: window state of the Wuthering Waves launcher; children of another process when the window is hidden and shown again)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe embedded-again
run "test_ww_layered_noredir_1440 embedded-paint (headless: window state of the Wuthering Waves launcher; children of another process that draw in WM_PAINT, after SetLayeredWindowAttributes on the window)" "TEST_WW_LAYERED_NOREDIR_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_ww_layered_noredir_1440.exe embedded-paint
run "test_embedded_paint_1440 (a child in another process's window gets the messages, update regions and WM_PAINT of a child in this process's: create, SetParent, show, hide, move, parent hidden, WM_SETREDRAW, WM_PARENTNOTIFY; a sleeping child thread paints)" "TEST_EMBEDDED_PAINT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_embedded_paint_1440.exe
if [ -e "$_other/tests/test_embedded_paint_1440.exe" ]; then
    run "test_embedded_paint_1440: the child in a process of the other architecture (32-bit launcher, 64-bit browser)" "TEST_EMBEDDED_PAINT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_embedded_paint_1440.exe "Z:$PWD/$_other/tests/test_embedded_paint_1440.exe"
else skip "test_embedded_paint_1440: the child in a process of the other architecture" "build the other architecture's test-bins"; fi
run "test_embedded_windows_1440 place (a child in another process's window: two threads place it at once)" "TEST_EMBEDDED_WINDOWS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_embedded_windows_1440.exe place
run "test_embedded_windows_1440 ask (a child in another process's window: the parent is asked for the cursor and the activation)" "TEST_EMBEDDED_WINDOWS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_embedded_windows_1440.exe ask
run "test_embedded_windows_1440 focus (a child in another process's window: WM_KILLFOCUS names the window that gets the focus)" "TEST_EMBEDDED_WINDOWS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_embedded_windows_1440.exe focus
# children killed from here by the signals the test asks for (SIGNALME pid signal); the log names each signal and each CreateProcess failure, once
run "test_ww_layered_noredir_1440 diag (exit codes of children ended by a signal; TITANIA_DEBUG names the signal and why CreateProcess failed)" "WW1440 LOG OK" sh -c 'o=ww1440-diag.$$; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DEBUG=1 ../titania test_ww_layered_noredir_1440.exe diag 2>&1 | while IFS= read -r l; do
        printf "%s\n" "$l"; case "$l" in "SIGNALME "*) set -- $l; kill -$3 $2 ;; esac; done >$o
    ok=1; grep -q "WW1440 DIAG OK" $o || ok=0
    for w in "0x1 (signal 9," "0x3 (signal 6," "0xc0000005 (signal 11," "0xc0000005 (signal 7," "0xc000001d (signal 4," "0xc0000094 (signal 8,"; do
        [ "$(grep -c "ended: exit code $w core dumped [01])" $o)" = 1 ] || { echo "not logged once: $w"; ok=0; }; done
    grep -q "ended: exit code 0x2a\$" $o || { echo "exit code 42 not logged"; ok=0; }
    [ "$(grep -c "CreateProcess failed: error" $o)" = 3 ] || { echo "not 3 CreateProcess failures"; ok=0; }
    for w in "2 (.*ww1440_missing.exe" "3 (.*ww1440_nodir" "193 (.*ww1440_empty.bin"; do grep -q "CreateProcess failed: error $w" $o || { echo "not logged: $w"; ok=0; }; done
    [ $ok = 1 ] && echo WW1440 LOG OK || grep "FAIL\|SIGNALME\|ended:\|CreateProcess failed" $o; rm -f $o'
run "test_opt_gdiplus_font_text_1440 (Wave 1440 opt: GDI+ installed font list vs EnumFontFamiliesEx, private collections, 8T enumeration; GDI text extents and pixels on the shared lock vs the exclusive path, protected DIBs and bad pointers, font deletion and AddFontResource under concurrent drawing)" "TEST_OPT_GDIPLUS_FONT_TEXT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_opt_gdiplus_font_text_1440.exe
run "test_opt_startup_exports_1440 (Wave 1440: a program finds the exports Windows has and no others: Nt/Zw pairs, table order, forwarders, unnamed ordinals, misses, wine_* names, system call numbers past the end, first lookup from 4 threads)" "TEST_OPT_STARTUP_EXPORTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_opt_startup_exports_1440.exe
run "test_fix_kernel_exports_1440 (Wave 1440: the names, forwarders and directory names of kernel32 and kernelbase are the ones Windows 26100 has)" "TEST_FIX_KERNEL_EXPORTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_fix_kernel_exports_1440.exe
run "test_fix_exports_1440 (Wave 1440: every forwarder of the other DLLs is the recorded one of Windows 26100 and leads to the same function, combase ordinals 110 to 112, the compositor clock of dcomp, version data of the kernel files, argument order of ThreadHideFromDebugger)" "TEST_FIX_EXPORTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_fix_exports_1440.exe
run "test_file_saves_1440 (Wave 1440: saves over a file held without sharing, no short file during a save, .ini files and documents written by two processes at once, AVI files, installer databases closed without a commit, StdFont stream and property bag, the WinINet cache index of several processes)" "TEST_FILE_SAVES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TT_TEST_HANDLE_BLOCKS=1 TITANIA_STRICT=1 ../titania test_file_saves_1440.exe
run "test_file_saves_1440 full (the same savers, colour profiles, AVI files, image certificates and event log backups on a full disk: an error, and the old file stays; bwrap)" "TEST_FILE_SAVES_1440 OK" skip="no usable bwrap" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_saves.sh ../titania test_file_saves_1440.exe
run "test_file_saves_1440 native (another program holds an flock on an .ini file and a document: reads go on, writes fail soon with a sharing violation; a write-only file is saved)" "TEST_FILE_SAVES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_saves.sh ../titania test_file_saves_1440.exe native
run "test_held_files_1440 (Wave 1440: files that stay as they are or are locked as on Windows: colour profiles that are none, WritePrivateProfileString waits for a locked range, open installer databases and what a close without a commit leaves, a program killed during a commit, an installation, repair and uninstallation with its package free afterwards, other functions that write a file by its name)" "TEST_HELD_FILES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_held_files_1440.exe
run "test_held_files_1440 pending (an installer that meets files in use keeps the renames and deletions other programs left for the next start of Windows, its own come after them, a rolled back one leaves no trace, what waits goes with an uninstallation and does not replace a newer file; four starts of one prefix)" "TEST_HELD_FILES_1440 PENDING 4 OK" sh -c '
  D=$(mktemp -d /tmp/tt-held-XXXXXX); trap "rm -rf \"$D\"" EXIT
  for i in 1 2 3 4; do
    WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_VCREDIST=0 TITANIA_PREFIX="$D/pfx" ../titania test_held_files_1440.exe pending $i || exit 1
  done
'
run "test_held_files_1440 stages (the commit of a transaction: every new content is synced before the first name changes, a disk that fails or a staged file that is gone fails it and the old files stay, a file deleted on close does not)" "HELD STAGES IN ORDER" sh -c '
  o=$(WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LD_PRELOAD="$PWD/held_sync.so" ../titania test_held_files_1440.exe stages 2>&1); r=$?
  printf "%s\n" "$o"; [ $r = 0 ] || exit 1
  printf "%s\n" "$o" | awk "/STAGE synced .*\\/order\\// { s++; if (n) late = 1 } /STAGE renamed .*\\/order\\// { n++ } END { if (s != 3 || n != 3 || late) exit 1; print \"HELD STAGES IN ORDER\" }"
'
run "test_ini_version_1440 (Wave 1440: what a write changes in an .ini file in every encoding, a change by another program stays, a write does not take the whole file apart, hidden registry names, VerInstallFile over files in use or read-only, VerLanguageName)" "TEST_INI_VERSION_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ini_version_1440.exe
run "test_ini_version_1440 monitor (the monitor is not read from sysfs for every query, a changed EDID is seen)" "TEST_INI_VERSION_1440 OK" sh -c 'd=$(mktemp -d); python3 -I ../../tests/fake_drm.py "$d" >/dev/null
  env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DRM_ROOT="$d" ../titania test_ini_version_1440.exe monitor; r=$?; rm -rf "$d"; exit $r'
run "test_tls_1440 lock (Wave 1440: no lock of the context is held while the list of a certificate is downloaded)" "TEST_TLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tls_1440.exe lock
run "test_tls_1440 pointers (Wave 1440: EncryptMessage, DecryptMessage and InitializeSecurityContext raise for bad memory where Windows 11 does, the connection stays in step)" "TEST_TLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tls_1440.exe pointers
run "test_tls_1440 ntlm (Wave 1440: NTLM and Negotiate flags, attributes, sizes and message numbers as recorded)" "TEST_TLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tls_1440.exe ntlm
run "test_tls_1440 ciphers (Wave 1440: cipher strengths and ciphers a program forbids are not used; a server never reports MUTUAL_AUTH)" "TEST_TLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tls_1440.exe ciphers
run "test_schannel_fault_1440 (Wave 1440: message and handshake buffers that go away during a TLS or NTLM call: an error, not the end of the process)" "test_schannel_fault_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_schannel_fault_1440.exe
run "test_log_silent_1440 (LOGC-19, 31, 33: a broken DLL, a TLS record or a sound format tried again and again writes nothing without logging, the format once; with TITANIA_DEBUG=1 every try as before)" "LOG SILENT OK" sh -c 'c() { grep -c "$1" log_silent.err; }; t() { env -u TITANIA_DEBUG -u TITANIA_TRACE_SYSCALLS -u TITANIA_LOG WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null "$@" ../titania test_log_silent_1440.exe 2>log_silent.err || { cat log_silent.err; exit 1; }; r="$(c "a foreign image (machine 0xaa64) cannot be loaded into") $(c "a section overwrites the headers") $(c "Schannel: DecryptMessage: ssl_err=") $(c "xaudio2: FFmpeg cannot decode this format 0x161")"; echo "lines: $r"; }; t; case $r in "0 0 0 "[01]) ;; *) exit 1 ;; esac; once=${r##* }; t TITANIA_DEBUG=1; [ "$r" = "3 3 3 $((once * 3))" ] && echo "LOG SILENT OK"' 
run "test_cryptdll_finish_1440 (Wave 1440: a cryptdll checksum context finished while another thread sums, a buffer that goes away)" "test_cryptdll_finish_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_cryptdll_finish_1440.exe
run "test_ws_security_1440 (Wave 1440: webservices security descriptions: what was asked for and cannot be done fails, on channels, proxies, templates, listeners and hosts; nothing goes out in clear text)" "TEST_WS_SECURITY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_security_1440.exe
run "test_ws_channel_end_1440 (Wave 1440: webservices receive timeout, abort during an accept, threads ended inside an I/O, UDP channels of one listener, two senders and two receivers that take turns on one channel, a frame given up half read)" "test_ws_channel_end_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_channel_end_1440.exe
run "test_ldap_shared_1440 (Wave 1440: threads that share an LDAP session do not wait for each other, nor for a timeout, a large request or StartTLS of another)" "test_ldap_shared_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ldap_shared_1440.exe
run "test_ldap_rows_1440 (Wave 1440: recorded Windows 11 answers of an LDAP session whose server stops, refuses StartTLS or goes away; no password in clear text once StartTLS was asked for, no new connection without the bind or the TLS)" "test_ldap_rows_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ldap_rows_1440.exe
run "test_ldap_rows_1440 limit (Wave 1440: after a StartTLS without an answer, with half of one or a late yes no LDAP password goes out in clear text)" "test_ldap_rows_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_LDAP_STARTTLS_MS=300 ../titania test_ldap_rows_1440.exe limit
run "test_ws_rows_1440 rows (Wave 1440: recorded Windows 11 answers of webservices channels: one message at a time)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe rows
run "test_ws_rows_1440 limits (Wave 1440: the time limits of webservices channels are for the opening, and for a whole message)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe limits
run "test_ws_rows_1440 threads (Wave 1440: threads that use the same webservices channel or message at the same time)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe threads
run "test_ws_rows_1440 calls (Wave 1440: WsCall in two threads, and a callback that raises parameterCount)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe calls
run "test_ws_rows_1440 http (Wave 1440: WsCall at an HTTP server: calls at once, calls from callbacks, the end of a proxy during calls)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe http
run "test_ws_rows_1440 changes (Wave 1440: messages and descriptions that another thread changes during a webservices call)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe changes
run "test_ws_rows_1440 descriptions (Wave 1440: a read callback changes the description of the union it is read for)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe descriptions
run "test_ws_rows_1440 callbacks (Wave 1440: the end of a webservices channel during callbacks; callbacks left by longjmp or with their thread; an answer that comes late)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ws_rows_1440.exe callbacks
run "test_ws_rows_1440 shutdown (Wave 1440: WsShutdownSessionChannel while another thread begins to send: the end record goes out, as the last byte)" "test_ws_rows_1440: all OK" env GLIBC_TUNABLES=glibc.malloc.perturb=165:glibc.malloc.tcache_count=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_WS_SHUTDOWN_MS=20 ../titania test_ws_rows_1440.exe shutdown
run "test_const_core_1440 (Wave 1440: numbers, structures and parameter lists of Microsoft's headers: kernel, ntdll, security, tracing, sign-in)" "TEST_CONST_CORE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_const_core_1440.exe
run "test_const_media_1440 (Wave 1440: numbers, ids and layouts of Microsoft's headers in the media, rich edit and network DLLs, as literals)" "test_const_media_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_AUDIO=null TITANIA_MIDI_SYNTH=builtin TITANIA_STRICT=1 ../titania test_const_media_1440.exe
run "test_acm_streams_1440 (Wave 1440: ACM codec streams convert side by side, a buffer that goes away, a thread ended inside a conversion)" "test_acm_streams_1440: all OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_acm_streams_1440.exe
run "test_small_batch1_1440 (Wave 1440: inherited DACL right after SetNamedSecurityInfo, in a new directory and after FOF_NOCOPYSECURITYATTRIBS, LR_SHARED images after FreeLibrary and 200 reloads, HitTestPoint at CR LF, SetCurrentDirectory with unwritable process parameters and against readers, AllocConsole while they change, CancelIoEx of one mailslot read by several threads, WNF table takeover)" "TEST_SMALL_BATCH1_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_small_batch1_1440.exe
run "test_small_batch1_1440 addr (in a network namespace: an address added right after the first NotifyAddrChange is reported)" "TEST_SMALL_BATCH1_1440 OK" skip="ADDRFIRST SKIP" sh ../../tests/addr_first_change.sh "$PWD/$B"
run "test_registry_save_1440 (Wave 1440: registry changes on a full disk fail and are taken back)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe full
run "test_registry_save_1440 read-only (a prefix on a read-only mount, with its lock files; writable again while a process runs)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe ro-with
run "test_registry_save_1440 read-only without (the same without lock files; a log that is writable all the same)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe ro-without
run "test_registry_save_1440 full hive (a loaded hive whose file is on a full disk, the prefix is not)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe full-hive
run "test_registry_save_1440 records (writers killed in a record, a log that cannot be read)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe records
run "test_registry_save_1440 access (a prefix this user may not write to, a registry.gen it may not open)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe access
run "test_registry_save_1440 faults (files that cannot be opened or read are neither empty nor old)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe faults
run "test_registry_save_1440 hives (loaded and application hives shared by processes, RegReplaceKey, RegLoadKey beside a save, queries without the log)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe hives
run "test_registry_save_1440 locks (a tree change without the lock is taken back; no free descriptor; a file system without flock)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe locks
run "test_registry_save_1440 flock (flock fails while another process has the lock; nothing is written without it)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe flock
run "test_registry_save_1440 compaction (a process killed in a compaction or before it told the others; a registry.gen that comes late)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe compaction
run "test_registry_save_1440 held u (two processes write and one starts while a compaction of user.reg stands still)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe held-u
run "test_registry_save_1440 held m (the same with system.reg)" "REGISTRY SAVE OK" sh ../../tests/registry_save.sh ../titania test_registry_save_1440.exe held-m
run "test_registry_speed_1440 deletes (a tree with keys that refuse, by RegDeleteTree, reg.exe and an import)" "REGISTRY SPEED OK" sh ../../tests/registry_speed.sh ../titania . deletes
run "test_registry_speed_1440 roots (the root keys of loaded hives and of the classes, deleted by every call; values deleted one by one; the machine's classes go while a class of the user is watched)" "REGISTRY SPEED OK" sh ../../tests/registry_speed.sh ../titania . roots
run "test_registry_speed_1440 log (what another process wrote is read without the whole hive, also while it writes a new snapshot; 20 values of 1 MB)" "REGISTRY SPEED OK" sh ../../tests/registry_speed.sh ../titania . log
run "test_registry_speed_1440 lock (RegFlushKey on a disk that refuses, a lock that was stuck long ago, a turn beside a program that writes without a pause)" "REGISTRY SPEED OK" sh ../../tests/registry_speed.sh ../titania . lock
run "test_cert_store_save_1440 (Wave 1440: certificate stores on a full disk, with a deleted key or directory or a read-only file fail and change nothing; links, modes; two threads that add the same; catalogs, SSO credentials, OID and key identifier registrations)" "CERT STORE SAVE OK" sh ../../tests/cert_store_save.sh ../titania test_cert_store_save_1440.exe
run "test_cryptmsg_threads_1440 (Wave 1440: CryptMsgUpdate/GetParam/Control/Duplicate of one message from five threads, calls that wait for pfnStreamOutput, an exception out of it, CryptMsgUpdate and CryptMsgClose inside it)" "TEST_CRYPTMSG_THREADS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_cryptmsg_threads_1440.exe
run "test_distrust_unreadable_1440 (Wave 1440: a Disallowed or Root store that cannot be read is not an empty one: CertGetCertificateChain, schannel, WinHTTP, wldap32, webservices, WinVerifyTrust; a passing read error; CertControlStore(RESYNC) keeps what programs hold; lists that another process changes while they are read; tokens given and taken meanwhile)" "TEST_DISTRUST_UNREADABLE_1440 OK" sh -c 'd=$(mktemp -d) || exit 1; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d" ../titania test_distrust_unreadable_1440.exe; rc=$?; rm -rf "$d"; exit $rc'
run "test_session_start_1440 depend (Wave 1440: StartService starts what a service depends on first, services and groups, with its errors)" "SESSION START SH OK" sh ../../tests/session_start_1440.sh depend
run "test_session_start_1440 answers (Wave 1440: recorded answers of ChangeServiceConfig2, QueryServiceConfig2 and ControlService; a thread ended in a service notification)" "SESSION START SH OK" sh ../../tests/session_start_1440.sh answers
if bwrap --dev-bind / / true 2>/dev/null; then
    run "test_session_start_1440 loading (Wave 1440: a program that loads keeps the session, a service's program does not, without /proc/locks)" "SESSION START SH OK" sh ../../tests/session_start_1440.sh loading
else skip "test_session_start_1440 loading" "bwrap is missing or cannot make a namespace here"; fi
run "test_session_start_1440 boot (Wave 1440: a service host that was held up starts no boot service after the session)" "SESSION START SH OK" sh ../../tests/session_start_1440.sh boot
run "test_fix_services_1440 (Wave 1440: services: one name, two callers; failure actions with delays, reset period and command; triggers; display names, exit codes)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts config config2 race actions
run "test_fix_services_1440 waits (waiting without wake-ups, killed services; stopped lock holders)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts wait held-control held-db held-sched
run "test_fix_services_1440 stuck (a service process that does not answer, its queue full: one time limit for the whole request)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts held-stuck
run "test_fix_services_1440 lists (EnumServicesStatus(Ex) in pieces, EnumServiceGroup; net start, sc query and tasklist /svc while services come and go)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts list
run "test_fix_services_1440 wmi (Win32_Service while services come and go)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts wmi
run "test_fix_services_1440 whose program (session, token, job and named objects of a child of PROC_THREAD_ATTRIBUTE_PARENT_PROCESS and of CreateProcessAsUser)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts parent
run "test_fix_services_1440 stays (a program that a user's task started keeps the session and the user's DLLs)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts stays
run "test_fix_services_1440 tasks (session, token, job and named objects of the program of every kind of task, its children, and one in a job of its own)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts tasks
run "test_fix_services_1440 quiet (no CPU time after a start, a stop and a crash)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts quiet
run "test_fix_services_1440 quiet gone (no CPU time after a delete and a closed watch)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts quiet-gone
run "test_fix_services_1440 quiet session (no CPU time after a session change)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts quiet-session
run "test_fix_services_1440 old (failures of the last session)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts old
run "test_fix_services_1440 early (services and explorer caught at a session's first moments; explorer.exe's parent)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts early
run "test_fix_services_1440 last (actions and commands at a session's end; what they and what tasks started runs on)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts last
run "test_fix_services_1440 look (a service that stops while services.exe looks at it is not started again)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts look
run "test_fix_services_1440 look ended (a service that stops while a program looks at it: no error 1067, no other start)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts look2
run "test_fix_services_1440 up (a program that still loads keeps the session's hosts)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts up
run_serial "test_fix_services_1440 end hosts (a session's hosts end at the third look without a program)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts end-hosts
run_serial "test_fix_services_1440 end schedule (the Schedule service ends at the third look without a program)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh parts end-sched
if bwrap --dev-bind / / true 2>/dev/null; then
    run "test_fix_services_1440 on a full disk (CreateService, ChangeServiceConfig, SetServiceObjectSecurity: ERROR_DISK_FULL and nothing changed; services still start and stop)" "FIX SERVICES 1440 OK" sh ../../tests/fix_services_1440.sh disk
else skip "test_fix_services_1440 on a full disk" "bwrap is missing or cannot make a namespace here"; fi
run "test_disk_full_1440 lock (an ESE database belongs to one process, also after saves, until it detaches it or is killed; read-only copies)" "DISK FULL 1440 OK" sh ../../tests/disk_full.sh lock
run "test_disk_full_1440 excl (JetCreateDatabase without RENAME_NOREPLACE and without links, two threads that attach at once, a database on an SMB share)" "DISK FULL 1440 OK" sh ../../tests/disk_full.sh excl
run "test_disk_full_1440 sets (property sets in a stream without room, IPropertyStore::SetValue, PropStgNameToFmtId)" "DISK FULL 1440 OK" sh ../../tests/disk_full.sh sets
if bwrap --dev-bind / / true 2>/dev/null; then
    run "test_disk_full_1440 full (every Jet call that saves, IPropertySetStorage::Create and a stream that grows on a full disk: an error, the old file stays, the next save has everything)" "DISK FULL 1440 OK" sh ../../tests/disk_full.sh full
    run "test_disk_full_1440 drivers (SetupCopyOEMInf and DriverStoreAddDriverPackage without room for the catalog, the package or its driver: ERROR_DISK_FULL and nothing left)" "DISK FULL 1440 OK" sh ../../tests/disk_full.sh drivers
else skip "test_disk_full_1440 full, drivers" "bwrap is missing or cannot make a namespace here"; fi
run "test_thread_times_1440 (creation, exit and processor times and exit codes of ended threads, more than 4096 of them, of processes, their primary threads and threads opened by id)" "TEST_THREAD_TIMES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_thread_times_1440.exe
run "test_thread_times_1440 kept (a primary thread stopped by TerminateThread or ExitProcess on its way out keeps its exit code; TITANIA_TEST_IO_PAUSE hook)" "TEST_THREAD_TIMES_1440 KEPT OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,2000 ../titania test_thread_times_1440.exe kept
# lists read while another process or thread changes them; what is there all the time must be in every list exactly once
run "test_start_files_1440 (PERF-6: a program start reads its system32 files whole once only, not at every start; one that was changed in place, replaced, shortened, lengthened, deleted or linked elsewhere, with its time set back, is still not mapped)" "START FILES 1440 OK" sh ../../tests/start_files_1440.sh ../titania
run "test_start_files_1440 second (STF-1: a system32 file changed on a full second, 1 in 1000 by chance, is remembered as compared too, but not before 2 seconds)" "START FILES 1440 OK" skip="^SKIP: " sh ../../tests/start_files_1440.sh ../titania second
run "test_start_files_1440 images (PERF-22: the image file of a small DLL is built in less than 300,000 instructions, not from two walks through all export tables and ordinals)" "START FILES 1440 OK" skip="^SKIP: " sh ../../tests/start_files_1440.sh ../titania images
run "test_start_files_1440 warm (STF-4: a warm start takes less than 155 million instructions, i386 215 million, the names of ntdll, kernel32, kernelbase, win32u and user32 are collected once)" "START FILES 1440 OK" skip="^SKIP: " sh ../../tests/start_files_1440.sh ../titania warm
run "test_live_lists_1440 tables (TCP/UDP tables while another process opens and closes sockets, owners of new sockets)" "TEST_LIVE_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/live_lists.sh tables ../titania test_live_lists_1440.exe
run "test_live_lists_1440 tables without sock_diag (refused by a seccomp filter: read from /proc)" "TEST_LIVE_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/live_lists.sh nodiag ../titania test_live_lists_1440.exe
run "test_live_lists_1440 modules (Toolhelp, psapi, dbghelp on a process whose module list changes, is broken or relinked)" "TEST_LIVE_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_live_lists_1440.exe modules
run "test_live_lists_1440 values (registry values that grow between the size call and the data call)" "TEST_LIVE_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_live_lists_1440.exe values
run "test_live_lists_1440 routes (routes and neighbours while ip changes them, in a network namespace)" "TEST_LIVE_LISTS_1440 OK" skip="^SKIP: " env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/live_lists.sh routes ../titania test_live_lists_1440.exe
run "test_live_lists_1440 processes (dbgeng lists more than 256 processes)" "TEST_LIVE_LISTS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/live_lists.sh processes ../titania test_live_lists_1440.exe
# values of the program that change while a call works on them: the result belongs to one of the states, nothing is damaged
run "test_read_twice_1440 safearray (SAFEARRAY and VARIANT: a method of a record or object changes the array it is called for, tries to free it, or does not come back)" "TEST_READ_TWICE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_read_twice_1440.exe safearray cells variant byref raise jump threadend release full lookup owner
run "test_read_twice_1440 arrays (SafeArrayCopyData, PutElement and Redim: what a Release sees and what it puts into the cell; DispInvoke with a result that is an argument)" "TEST_READ_TWICE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_read_twice_1440.exe order replaced invoke
run "test_read_twice_1440 env (environment blocks, string conversion and ExpandEnvironmentStringsA while another thread changes the strings)" "TEST_READ_TWICE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_read_twice_1440.exe env rtlenv convert expand conversion
run "test_read_twice_1440 script (DISPPARAMS, INFCONTEXT, patch ignore ranges, MAPI properties, WinTrust counts and DIB headers that change during the call, results that are the argument)" "TEST_READ_TWICE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_read_twice_1440.exe script setup patch mapi trust stretch decode key image
#@ rtcodec
rt_sk=; ! want rtcodec || have_av || rt_sk=skip=no.codec.for.CRAM
run "test_read_twice_1440 codec (video decoder: formats and pictures that change or go away during the call)" "TEST_READ_TWICE_1440 OK" $rt_sk env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_read_twice_1440.exe codec codecrace
#@ rtcodec
#@ vidcodec
vc_sk=; ! want vidcodec || have_av || vc_sk=skip=no.codec:
run "test_video_codecs_1440 colours (8-bit Microsoft Video 1 and Cinepak: the colours behind the header, with VfW, the codec DLLs, DrawDib, AVIFile and DirectShow)" "TEST_VIDEO_CODECS_1440 OK" $vc_sk env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania test_video_codecs_1440.exe vfw drawdib8 drivers avifile dshow
run "test_video_codecs_1440 lifetime (a DirectShow pin that is let go while it is counted, pictures and headers whose pages go away while msvidc32.dll or DrawDib works, a codec that fails under DrawDib)" "TEST_VIDEO_CODECS_1440 OK" $vc_sk env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania test_video_codecs_1440.exe pin gone gonedraw held
#@ vidcodec
run "pe_checksum (src/util/pe_view.h adds a PE checksum up 4 bytes at a time: the same as 16 bits at a time for every length, start, split and carry)" "PE_CHECKSUM OK" ./pe_checksum
run "dump_union (two dumps of the sockets, whole or cut in parts, give each socket once)" "DUMP_UNION OK" ./dump_union
run "proc_table (a table of /proc read in parts has every socket that stays open once, while others close after the first part of each reading)" "PROC_TABLE OK" ./proc_table
run "nl_dump (routes that stay are in a netlink dump although others in front of the cuts go in every reading)" "NL_DUMP OK" skip="^SKIP: " ./nl_dump
run "task_children (the launcher's list of threads and children while threads end)" "TASK_CHILDREN OK" ./task_children
run "test_gdi_locks_1440 (Wave 1440: threads that draw next to 60 that measure text; DeleteObject, DeleteDC, SelectObject and Get/SetBitmapBits with 32 MB do not hold up other threads; GetDIBits, SetDIBitsToDevice and StretchDIBits with the bits of the own section; RestoreDC while recording)" "TEST_GDI_LOCKS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_gdi_locks_1440.exe
run "test_gdi_guest_memory_1440 (Wave 1440: program memory in GDI calls: unreadable, protected or freed strings, arrays, pictures and outputs give Windows' answers and never fault under the GDI lock; DIB sections on reserved mappings, D3DKMT bitmaps, SetPixel mix modes, VirtualProtect refusals in another process)" "TEST_GDI_GUEST_MEMORY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_gdi_guest_memory_1440.exe
run "test_suspend_after_unwind_1440 (what an API raises reaches __except on 64 new threads; the thread and one it starts can be suspended after the walk, also after one that faulted; SetThreadContext out of a walk)" "SUSPEND AFTER UNWIND OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_suspend_after_unwind_1440.exe
run "test_suspend_1440 raise (a context set in the search for a handler, in the unwind and in a loop of raises is applied at once)" "SUSPEND raise OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_suspend_1440.exe raise
run "test_suspend_1440 overflow (threads whose call used up the stack show the program's code that made the call)" "SUSPEND overflow OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_suspend_1440.exe overflow
run "test_suspend_1440 many (48 threads stopped, looked at and resumed; none runs after SuspendThread returned)" "SUSPEND many OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_suspend_1440.exe many
run "test_suspend_1440 rights (GetProcessId without a query right: access denied)" "SUSPEND rights OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_suspend_1440.exe rights
run "test_suspend_1440 gap (a thread moved from the end of its wait: the clock runs for it)" "SUSPEND gap OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_suspend_1440.exe gap
run "test_data_loss_1440 storage (IStorage::CopyTo and MoveElementTo into a parent never destroy the source, IStream::CopyTo onto itself or a clone, a nested commit on a full disk)" "TEST_DATA_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_data_loss_1440.exe storage; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_data_loss_1440 atl (ATL registrar scripts with an empty name, CLSID or a backslash delete no class that is not theirs)" "TEST_DATA_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_data_loss_1440.exe atl; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_data_loss_1440 cert (deleting a certificate store with an empty name or a backslash leaves the other stores)" "TEST_DATA_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_data_loss_1440.exe cert; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_data_loss_1440 siblings (streams of shcore, MAPI, MIME and Media Foundation copied onto themselves; Active Setup and npptools keys named by a backslash)" "TEST_DATA_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_data_loss_1440.exe siblings; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_data_loss_1440 copies (IStream::CopyTo to a clone, a second stream on the same data or a full target, and released in the middle: shcore, mfplat, MAPI, MIME, WIC, SAPI, urlmon)" "TEST_DATA_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_data_loss_1440.exe copies; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_crypto_threads_1440 (Wave 1440: CryptoAPI & CNG hash, HMAC, MAC and key objects shared by 2..4 threads: results of some order of the calls, duplicate/finish/destroy during use, a buffer unmapped under a call is the program's access violation & leaves the object usable)" "TEST_CRYPTO_THREADS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_crypto_threads_1440.exe
run "test_term_locks_1440 (Wave 1440: a thread ended by TerminateThread, ExitProcess or ExitThread in a handler inside a crypto, GDI+, DirectWrite, storage or MSXML call leaves the object usable (a CRT stream locked, as Windows 11), runs no program code & writes nothing afterwards; a waiting thread ends at once, no half-changed object after many rounds, also with other threads at work)" "TEST_TERM_LOCKS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_AUDIO=null ../titania test_term_locks_1440.exe
run "test_sound_mix_1440 (XAudio2: voices destroyed in DLL_PROCESS_DETACH; a jump out of SetParameters, a thread ended in it or in DestroyVoice; decoded and resampled samples bit for bit)" "TEST_SOUND_MIX_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania test_sound_mix_1440.exe
run "test_dwrite_reads_1440 (Wave 1440: DirectWrite reads each count, index, name and pointer of the program once: font faces, inline objects, trimming signs, drawing effects, formats, collections and threads that change a glyph run, cluster map, WOFF directory, font properties or the layout during the call)" "TEST_DWRITE_READS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 MALLOC_PERTURB_=165 ../titania test_dwrite_reads_1440.exe
run "test_dwrite_reads_1440 length (a format of the program with a name of two billion characters: a layout or an error, not the end of the process)" "^length: ok" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_dwrite_reads_1440.exe length
# a file that is not in the page cache (GNU dd's nocache flag evicts it, as above for iocp partial). Its name is no other test's: all
# share the folder (bug: files.exe made and deleted a stream.bin of its own)
if ! picked "test_stream_reads_1440 disk (a large uncached overlapped read returns before the disk is asked; nothing is written after cancel, close, thread end)" "test_stream_reads_1440 nothreads (a large uncached overlapped read when the kernel may start no more threads)" "stream reads from a disk"; then :
elif [ "$(stat -f -c %T "$T")" != tmpfs ] && dd if=/dev/urandom of="$T/stream_reads.bin" bs=1M count=52 iflag=fullblock conv=fdatasync 2>/dev/null && dd if="$T/stream_reads.bin" iflag=nocache count=0 2>/dev/null; then
    run "test_stream_reads_1440 disk (a large uncached overlapped read returns before the disk is asked; nothing is written after cancel, close, thread end)" "TEST_STREAM_READS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_stream_reads_1440.exe disk stream_reads.bin
    run "test_stream_reads_1440 nothreads (a large uncached overlapped read when the kernel may start no more threads)" "TEST_STREAM_READS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_stream_reads_1440.exe nothreads stream_reads.bin "Z:$D" & P=$!; i=0; until [ -e "$D/ready" ] || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; prlimit --pid $P --nproc=1 && : >"$D/go"; wait $P'
    par_defer "rm -f '$T/stream_reads.bin'"
else skip "stream reads from a disk" "the build is on tmpfs, or dd without iflag=nocache"; fi
run "test_stream_reads_1440 tmpfs (an overlapped read there is one read system call)" "TEST_STREAM_READS_1440 OK" sh -c 'D=$(mktemp -d /dev/shm/titania-stream.XXXXXX) || exit 1; trap "rm -rf \"\$D\"" EXIT; cd "$D" && env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 "$1/../titania" "$1/test_stream_reads_1440.exe" tmpfs' sh "$PWD/$T"
run "test_stream_reads_1440 cancel (CancelIoEx of a file among 2000 requests of others)" "TEST_STREAM_READS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkfifo "$D/a" "$D/b" && env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_stream_reads_1440.exe cancel "Z:$D/a" "Z:$D/b"'
run "test_stream_reads_1440 refused (a thread terminated while io_uring refuses its request; TITANIA_IO_URING=refuse hook)" "TEST_STREAM_READS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_IO_URING=refuse TITANIA_TEST_IO_PAUSE=0,0,100 ../titania test_stream_reads_1440.exe refused
run "test_stream_reads_1440 full (a write past the file size limit is ERROR_DISK_FULL through io_uring too)" "TEST_STREAM_READS_1440 OK" sh -c 'ulimit -f 2147483648 && exec "$@"' sh env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_IO_URING=always ../titania test_stream_reads_1440.exe full
run "test_sec_read_twice_1440 (SID, ACL and descriptor lengths that change while a security function runs)" "TEST_SEC_READ_TWICE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_sec_read_twice_1440.exe
run "test_locked_reads_1440 (program memory read once and not under a lock: a data breakpoint changes a value after each access in AuthzAccessCheck, EventAccessControl, SAM, boundary descriptors, ACL walks, CryptMsgControl, NSI and firewall calls; bad pointers in WSALookupServiceNext, SymFromAddr/Index, EnableTrace, RpcEpResolveBinding, NdrDllGetClassObject, shell links, EnumPrinterDataEx)" "TEST_LOCKED_READS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_PRINT_CUPS=0 TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_locked_reads_1440.exe
run "test_locked_reads_2_1440 locked (a buffer goes away between the check and its use in 36 calls of advapi32, event tracing and iphlpapi: an error or an access violation of the program, no lock left behind)" "TEST_LOCKED_READS_2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_locked_reads_2_1440.exe locked
run "test_locked_reads_2_1440 ended (a callback of EventRegister, rtworkq's queues, WNF or iphlpapi ends its thread: nothing waits for it, the other callbacks come)" "TEST_LOCKED_READS_2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_locked_reads_2_1440.exe ended
run "test_locked_reads_2_1440 exit (ExitProcess while another thread is in such a callback)" "TEST_LOCKED_READS_2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_locked_reads_2_1440.exe exit
run "test_locked_reads_2_1440 successor (the thread that goes on for one that a callback ended can be suspended and terminated, and ExitProcess does not wait for it)" "TEST_LOCKED_READS_2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_locked_reads_2_1440.exe successor
run "test_locked_reads_2_1440 answers (null pointers of rtworkq and NtTraceControl's queries as recorded on Windows 11, the loopback's origins, GetFlVirtualInterfaceTable's arguments)" "TEST_LOCKED_READS_2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_locked_reads_2_1440.exe answers
run "test_locked_reads_2_1440 net (in a network namespace: the address monitor after a callback ended its thread, the connectivity hint of the network that is there, also through a bridge)" "TEST_LOCKED_READS_2_1440 OK" skip="NETCHANGES SKIP" sh ../../tests/net_changes.sh "$PWD/$B"
run "test_sd_refused_1440 (security descriptors that cannot be set, are invalid or cannot be read)" "TEST_SD_REFUSED_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_sd_refused_1440.exe
run "test_reg_lists_1440 (registry lists while another process adds and deletes keys and values, I: urlmon's zone map, TreeSetNamedSecurityInfo, certificate stores and key identifiers, SIPs, DMOs, MFTs, DirectShow filters, component categories, type libraries, StdRegProv, event logs, account rights, firewall rules, packages: no entry skipped, none twice, nothing deleted because a list could not be read)" "TEST_REG_LISTS_1440 OK" sh -c 'd=$(mktemp -d) || exit 1; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d" ../titania test_reg_lists_1440.exe zonemap treeset crypt media com wmi eventlog rights firewall packages; rc=$?; ../titania --kill-prefix "$d" >/dev/null; rm -rf "$d"; exit $rc'
run "test_reg_lists_1440 (II: reg.exe and regedit export (also all of a new prefix), copy, query, delete; trees with links, keys that refuse and HKEY_CLASSES_ROOT deleted by every call; the Windows Installer's rollback and FindRelatedProducts; order, types, data over 64 KB, WOW64 views)" "TEST_REG_LISTS_1440 OK" sh -c 'd=$(mktemp -d) || exit 1; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d" ../titania test_reg_lists_1440.exe regexe msi; rc=$?; ../titania --kill-prefix "$d" >/dev/null; rm -rf "$d"; exit $rc'
run "test_reg_lists_1440 (VI: SHCopyKey, reg.exe and regedit walk through a tree with NULs in key names)" "TEST_REG_LISTS_1440 OK" sh -c 'd=$(mktemp -d) || exit 1; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d" ../titania test_reg_lists_1440.exe counted; rc=$?; ../titania --kill-prefix "$d" >/dev/null; rm -rf "$d"; exit $rc'
run "test_reg_lists_1440 (VII: reg.exe and regedit with links that lead back into the tree; SHCopyKey and SHEnumValue with a value that changes its size)" "TEST_REG_LISTS_1440 OK" sh -c 'd=$(mktemp -d) || exit 1; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d" ../titania test_reg_lists_1440.exe cycles resize; rc=$?; ../titania --kill-prefix "$d" >/dev/null; rm -rf "$d"; exit $rc'
run "test_reg_lists_1440 (VIII: the rest of VI: names that begin or end with a NUL; SHDeleteKey)" "TEST_REG_LISTS_1440 OK" sh -c 'd=$(mktemp -d) || exit 1; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d" ../titania test_reg_lists_1440.exe counted_rest; rc=$?; ../titania --kill-prefix "$d" >/dev/null; rm -rf "$d"; exit $rc'
run "test_reg_lists_1440 (IV: in a prefix that cannot be written, a tree or value deleted in HKEY_CLASSES_ROOT is an error and stays; with an unreadable system.reg a list is an error, not empty)" "UNREAD TEST OK" sh -c 'd=$(mktemp -d); export WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d/pfx"
  T="../titania test_reg_lists_1440.exe"; P="$d/pfx"; rc=0; $T unsaved-make || rc=1
  chmod a-w "$P" "$P"/*.reg "$P"/*.reg.log; $T unsaved || rc=1; chmod u+w "$P" "$P"/*.reg "$P"/*.reg.log; $T unsaved-check || rc=1
  chmod 000 "$P/system.reg"; $T unread || rc=1; chmod 600 "$P/system.reg"; $T unsaved-check || rc=1
  ../titania --kill-prefix "$d/pfx" >/dev/null; rm -rf "$d"; [ $rc = 0 ] && echo "UNREAD TEST OK"; exit $rc'
run "test_reg_lists_1440 (V: after a change that failed because another program had the lock HKLM is read as before, with the newest changes also when somebody has the lock for a moment; with an unreadable user.reg hosts keep their zones; a link that cannot be brought back whole is told in the installer's log)" "LOCK, ZONE, LINK TEST OK" sh -c 'd=$(mktemp -d); export WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_NO_AUTOSTART_SERVICES=1 TITANIA_STRICT=1 TITANIA_PREFIX="$d/pfx"
  T="../titania test_reg_lists_1440.exe"; P="$d/pfx"; rc=0; w() { i=0; until [ -e "$d/$1" ] || [ $((i += 1)) -gt 1000 ]; do sleep .01; done; }; $T unsaved-make || rc=1
  (w ask; exec 9>>"$P/system.reg.lock"; flock 9; : >"$d/held"; w free; flock -u 9; : >"$d/freed") &
  TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_WAIT=300 $T heldlock "Z:$d" || rc=1; wait
  mkdir "$d/2"; (w 2/ask; exec 9>>"$P/system.reg.lock"; flock 9; : >"$d/2/held"; w 2/free; flock -u 9; $T newvalue 9>&-; flock 9; : >"$d/2/freed"; w 2/go; flock -u 9) &
  TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_WAIT=1000 $T heldlock "Z:$d/2" new || rc=1; wait
  K="\"Software\\\\W1440\\\\msi\\\\odd\""; (flock 9; printf "%s\n" "C 0 1 $K" "L 1 $K" "S 1 $K \"SymbolicLinkValue\"=hex(6):5c,00" "S 1 $K \"x\"=\"y\"" >>"$P/user.reg.log") 9>>"$P/user.reg.lock"; $T oddlink || rc=1
  chmod 000 "$P/user.reg"; $T unread-user || rc=1; chmod 600 "$P/user.reg"
  ../titania --kill-prefix "$d/pfx" >/dev/null; rm -rf "$d"; [ $rc = 0 ] && echo "LOCK, ZONE, LINK TEST OK"; exit $rc'
run "test_reg_lists_1440 (III: the user's environment, read at the start of a program while another one changes it)" "ENVIRONMENT TEST OK" sh -c 'd=$(mktemp -d); export WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d/pfx"
  ../titania test_reg_lists_1440.exe envstorm "Z:$d" & p=$!
  for i in $(seq 500); do [ -e "$d/ready" ] && break; sleep 0.01; done
  rc=0; for i in 1 2 3; do ../titania test_reg_lists_1440.exe envcheck || rc=1; done
  touch "$d/stop"; wait $p || rc=1; ../titania --kill-prefix "$d/pfx" >/dev/null; rm -rf "$d"; [ $rc = 0 ] && echo "ENVIRONMENT TEST OK"; exit $rc'
run "test_small_batch2_1440 (an array an IMallocSpy moved in a remote call; task run times after 2038, far ahead, long ago and invalid; Last-Modified after 2038; copies of power schemes; D3DKMT records of two processes)" "TEST_SMALL_BATCH2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TZ=Europe/Berlin ../titania test_small_batch2_1440.exe part=part_orpc,part_sched,part_http,part_power,part_kmt
run "test_small_batch2_1440 pictures (the DirectShow position while pausing; OpenGL into memory that goes away)" "TEST_SMALL_BATCH2_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TZ=Europe/Berlin ../titania test_small_batch2_1440.exe part=part_quartz,part_gl
run "test_small_batch2_1440 boot services (the first program of a prefix ends at once: the boot's services are decided; every svchost.exe ends before services.exe)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania boot
run "test_small_batch2_1440 boot host held (services.exe stays until a svchost.exe that is held up has ended)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania held
run "test_small_batch2_1440 boot auto-start (a program that ends before the host's first look starts the auto-start services)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania auto
run "test_small_batch2_1440 boot died (the host died before it started the services: the next program does, once a boot; new hosts change nothing in the prefix)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania died
run "test_small_batch2_1440 boot query (a service's status query alone starts no auto-start service)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania query
run "test_small_batch2_1440 boot late end (a service that starts the hosts again, a Schedule service that takes a while to end, a lock that is looked at when it starts)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania late
run "test_small_batch2_1440 boot hang (a Schedule host that hangs holds the session's end up for its limit, no longer)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania hang
run "test_readers_1440 (GetSystemMetrics, GetMonitorInfo, GetLocaleInfo, date formats, CNG handles: no lock that threads share, instructions counted; VirtualQuery and VirtualProtect cost the same with more DLLs; one list of monitors per answer during changes)" "TEST_READERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 python3 -I ../../tests/step_count.py ../titania test_readers_1440.exe
run_serial "test_small_batch2_1440 held lock (D3DKMT records while another process holds the lock of their directory, which all the user's prefixes share)" "SMALL BATCH2 SH OK" env TITANIA_STRICT=1 sh ../../tests/small_batch2.sh ../titania kmt
run "test_file_saves_1440 names (AVI, Media Foundation and capture files written anew in folders whose names end in a dot or hold a question mark: the neighbour keeps its file; with one free descriptor; a link into a folder without rights)" "TEST_FILE_SAVES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_saves.sh ../titania test_file_saves_1440.exe names
run "test_file_saves_1440 console (standard output is a file, the console a terminal: a capture written to CON does not close standard output)" "TEST_FILE_SAVES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_saves.sh ../titania test_file_saves_1440.exe console
run "test_timer_waits_1440 cost (a waitable timer is waited for with one wake-up, by the waiting thread itself, and set and cancelled with none)" "TEST_TIMER_WAITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_timer_waits_1440.exe cost
run "test_timer_waits_1440 orders (a timer set again, cancelled, shared by two threads, with suspended and ended waiters, periodic, with a routine, among other objects)" "TEST_TIMER_WAITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_timer_waits_1440.exe orders
run "test_timer_waits_1440 others (a pool, a wait completion packet and a child process wait for a timer)" "TEST_TIMER_WAITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_timer_waits_1440.exe others
run "test_timer_waits_1440 query (NtQueryTimer, NtSetTimer, NtCancelTimer of timers that run, expired, are cancelled or have high resolution: as recorded)" "TEST_TIMER_WAITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_timer_waits_1440.exe query
run "test_timer_waits_1440 alert (NtAlertThreadByThreadId: every alert reaches its thread, none one that has ended)" "TEST_TIMER_WAITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_timer_waits_1440.exe alert
run "test_timer_waits_1440 alert-steps (an alert among 500 threads takes no walk through all of them)" "TIMER WAITS ALERT STEPS OK" skip="TIMER WAITS ALERT STEPS SKIP" sh -c 'n() { o=$(TITANIA_STRICT=1 WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server python3 -I ../../tests/count_instructions.py ../titania test_timer_waits_1440.exe "$@"); r=$?; printf "%s\n" "$o" >&2; [ $r = 0 ] && printf "%s\n" "$o" | sed -n "s/^INSTRUCTIONS //p"; }; n alert 1 0 >/dev/null 2>&1; a=$(n alert 500 0) && b=$(n alert 500 100000) || { echo "FAIL: the measured program ended with an error"; exit 1; }; [ -n "$a" ] && [ -n "$b" ] || { echo "TIMER WAITS ALERT STEPS SKIP: no instruction counter"; exit 0; }; x=$(((b - a) / 100000)); echo "$x instructions for an alert among 500 threads"; [ $x -gt 0 ] && [ $x -lt 1000 ] && echo "TIMER WAITS ALERT STEPS OK"'
run "test_timer_waits_1440 tls-steps (TlsAlloc with 1000 indexes in use takes no walk through all of them)" "TIMER WAITS TLS STEPS OK" skip="TIMER WAITS TLS STEPS SKIP" sh -c 'n() { o=$(TITANIA_STRICT=1 WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server python3 -I ../../tests/count_instructions.py ../titania test_timer_waits_1440.exe "$@"); r=$?; printf "%s\n" "$o" >&2; [ $r = 0 ] && printf "%s\n" "$o" | sed -n "s/^INSTRUCTIONS //p"; }; n refill 0 >/dev/null 2>&1; a=$(n refill 0) && b=$(n refill 500) || { echo "FAIL: the measured program ended with an error"; exit 1; }; [ -n "$a" ] && [ -n "$b" ] || { echo "TIMER WAITS TLS STEPS SKIP: no instruction counter"; exit 0; }; x=$(((b - a) / 500)); echo "$x instructions for TlsFree and TlsAlloc"; [ $x -gt 0 ] && [ $x -lt 10000 ] && echo "TIMER WAITS TLS STEPS OK"'
run "test_timer_waits_1440 worker (a worker that was ended does not wait any more)" "TEST_TIMER_WAITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_timer_waits_1440.exe worker
run "test_timer_waits_1440 tls (TlsAlloc: the lowest free index)" "TEST_TIMER_WAITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_timer_waits_1440.exe tls
run "test_kernel_loader_1440 (Wave 1440: FLS indexes never allocated, a freed DLL on no loader list, one pending routine per waitable timer, thread pool waits without SYNCHRONIZE, lock sleepers after TerminateThread, open flags of directories and links, trailing backslashes, loaded DLLs before overrides)" "TEST_KERNEL_LOADER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_kernel_loader_1440.exe
run "test_message_queue_1440 (10000 posted messages, then ERROR_NOT_ENOUGH_QUOTA; input beside them; order, a full input part, hot keys, characters and timers at a full queue, a window that goes, message numbers, the period of SetTimer)" "TEST_MESSAGE_QUEUE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_message_queue_1440.exe
run_serial "test_message_queue_1440 sleep (the time the PC slept counts for no SetTimer, SendMessageTimeout, IsHungAppWindow, MsgWaitForMultipleObjects or low-level hook)" "TEST_MESSAGE_QUEUE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_message_queue_1440.exe sleep
run "test_window_messages_1440 timers (the order of WM_TIMERs that are due together)" "TEST_WINDOW_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_window_messages_1440.exe timers
run "test_window_messages_1440 state (a jump out of a message loop, threads ended while they post, no queue; a painted picture is shown at EndPaint, once)" "TEST_WINDOW_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_window_messages_1440.exe state
run "test_window_messages_1440 mm (timeKillEvent after the program ended the timer thread in a callback)" "TEST_WINDOW_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_window_messages_1440.exe mm
run "callback_exceptions_1440 rows1 (the first half of: an exception leaves a callback: the 172 rows recorded on Windows 11: the program's handler, exit code C000041D, or swallowed by the API; the API works afterwards)" "CALLBACK_EXCEPTIONS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania callback_exceptions_1440.exe rows1
run "callback_exceptions_1440 rows2 (the second half of them)" "CALLBACK_EXCEPTIONS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania callback_exceptions_1440.exe rows2
run "callback_exceptions_1440 rows_thread1 (the first half of: the 172 rows on a new thread with a small stack)" "CALLBACK_EXCEPTIONS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania callback_exceptions_1440.exe rows_thread1
run "callback_exceptions_1440 rows_thread2 (the second half of them)" "CALLBACK_EXCEPTIONS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania callback_exceptions_1440.exe rows_thread2
run "callback_exceptions_1440 more1 (the first third of: nested callbacks, longjmp, exceptions during an unwind, stack overflow, fibers, state kept across a callback, jumps nobody reports and closing handles after them, exceptions near the end of the stack and out of an API)" "CALLBACK_EXCEPTIONS_1440 OK" env TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania callback_exceptions_1440.exe more1
run "callback_exceptions_1440 more2 (the second third of them)" "CALLBACK_EXCEPTIONS_1440 OK" env TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania callback_exceptions_1440.exe more2
run "callback_exceptions_1440 more3 (the last third of them)" "CALLBACK_EXCEPTIONS_1440 OK" env TITANIA_TEST_HOOKS=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania callback_exceptions_1440.exe more3
run "test_font_lists_1440 (Wave 1440: installed fonts are read without the GDI lock and kept for the next process: replaced, new and removed fonts, damaged cache file, AddFontResourceEx; East Asian fonts by their own names in GDI and DirectWrite; DrawText breaks between Chinese and Japanese characters; bad pointers in DrawText, GetTextMetrics, GetCharacterPlacement, ExtTextOut; a font in a folder named R.E.M.)" "TEST_FONT_LISTS_1440 OK" sh -c 'd=$(mktemp -d); export WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_PREFIX="$d/pfx" FONTCONFIG_FILE="$d/fonts.conf"
  mkdir "$d/fonts"; echo "<fontconfig><dir>$d/fonts</dir><cachedir>$d/seen</cachedir></fontconfig>" >"$FONTCONFIG_FILE"
  ../titania test_font_lists_1440.exe; rc=$?; ../titania --kill-prefix "$d/pfx" >/dev/null; rm -rf "$d"; exit $rc'
# MALLOC_PERTURB_: the runtime's freed memory is filled, so that a read of it cannot find the old values
run "wave_1440_control_callbacks (Wave 1440: list, combo box, toolbar, list view, tree view, tab, status bar, pager, ComboBoxEx and image list code that calls the program in the middle: other text lengths than announced, deleted items and buttons, texts without an end)" "wave_1440_control_callbacks OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'MALLOC_PERTURB_=164 ../titania wave_1440_control_callbacks.exe -huge && ../titania wave_1440_control_callbacks.exe huge'
run "test_list_bars_1440 (PERF-10: the scroll bar of a list box, list view and tree view is drawn when its thumb, arrows or place changed, not for every item, and always shows what a repaint shows)" "test_list_bars_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_list_bars_1440.exe
run "test_gl_picture_1440 current (what a failing wglMakeCurrent leaves current, as recorded on Windows)" "GL PICTURE OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_gl_picture_1440.exe current
run "test_clipboard_1440 (who has the clipboard open with threads and processes in a forced order; the sequence number without the file lock; a longjmp out of WM_DRAWCLIPBOARD, a drag source, a data object or a drop target; a window thread that ends with a drop or a paste in its queue; pasted files named foo. or in R.E.M.; cfFormat changes during GetData)" "TEST_CLIPBOARD_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_clipboard_1440.exe
run "test_start_steam_1440 (the import scan resolves a manifest once and again after a change; Steam's launcher and RmShutdown sleep while they wait)" "TEST_START_STEAM_1440 OK" sh -c '
    P=$(mktemp -d) || exit 1   # (not in the export, which hides a failure: an empty TITANIA_PREFIX is the default prefix)
    export WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P"
    ok=1
    timeout 15 ../titania --builtin steam -- "$PWD/test_start_steam_1440.exe" boot; r=$?
    cat "$P/drive_c/ss1440.txt"
    [ $r = 7 ] && grep -q "^game: OK" "$P/drive_c/ss1440.txt" || { echo "FAIL steam: exit code $r"; ok=0; }
    TITANIA_VCREDIST=1 ../titania test_start_steam_1440.exe scan || ok=0   # 1: the scan runs; this prefix has no runtime to install
    ../titania test_start_steam_1440.exe rm || ok=0
    ../titania --kill-prefix "$P" >/dev/null
    rm -rf "$P"
    [ $ok = 1 ] && echo "TEST_START_STEAM_1440 OK"
'
run "test_win_ids_1440 out (WT-1: process and thread ids are multiples of 4, the same from every function, Linux' id is id / 4 - 1)" "TEST_WIN_IDS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_win_ids_1440.exe out
run "test_win_ids_1440 in (WW7B-5: id + 1 to id + 3 name the same process and thread, 1 to 3 none, 5 is System)" "TEST_WIN_IDS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_win_ids_1440.exe in
run "test_win_ids_1440 across (the ids of a child: pipe, window, job, parent, debugger)" "TEST_WIN_IDS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_win_ids_1440.exe across
run "test_win_ids_1440 list (WW7B-6: the list of processes is Idle, System, then the oldest first, in all three functions)" "TEST_WIN_IDS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_win_ids_1440.exe list
# (process_start_1440.sh: each group in a prefix of its own)
run "test_process_start_1440 steps (PERF-8: the first thread's heap does not grow 4 KB at a time: less than 200 mprotect calls in a start)" "PROCESS START 1440 OK" skip="^SKIP: " sh ../../tests/process_start_1440.sh ../titania steps
run "test_process_start_1440 late (TIME-1: a program, a DLL, an ini file and a mapping dated after January 2038, i386)" "PROCESS START 1440 OK" sh ../../tests/process_start_1440.sh ../titania late
run "test_process_start_1440 syspid (PID-1: a program that is Linux process 4 is not System: another id, its exit code goes through)" "PROCESS START 1440 OK" skip="^SKIP: " sh ../../tests/process_start_1440.sh ../titania syspid
run "test_process_start_1440 half (DUP-15: half a surrogate pair in file names, environment names and values comes back from every function)" "PROCESS START 1440 OK" sh ../../tests/process_start_1440.sh ../titania half
run "test_process_start_1440 stack (SGW-3: pthread_create and isatty on a stack in the program's .bss, 64 positions)" "PROCESS START 1440 OK" sh ../../tests/process_start_1440.sh ../titania stack
run "test_process_start_1440 calls (SGW-1, SGW-2: sigaction(SIGABRT) and the number of processors without /sys and /proc/stat, from every position of a stack)" "PROCESS START 1440 OK" skip="^SKIP: " sh ../../tests/process_start_1440.sh ../titania calls
run "test_name_server_1440 limits (the receive time limit of WinHTTP and WinINet starts again with every piece of the answer, and does not run while the request still goes out)" "TEST_NAME_SERVER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_name_server_1440.exe limits
run "test_name_server_1440 stuck (a server that stops taking the request ends at the time limit)" "TEST_NAME_SERVER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_name_server_1440.exe stuck
run "test_name_server_1440 dead (a name server that does not answer: WinHTTP, WinINet, MSXML and certificate lists keep their time limits, closing the handle ends the call)" "TEST_NAME_SERVER_1440 OK" skip="NAME SERVER SKIP" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/name_server.sh ../titania test_name_server_1440.exe dead
run "test_name_server_1440 gone (the network goes away under a kept connection: the receive time limit counts once; the lookup that a request left behind ends without harm)" "TEST_NAME_SERVER_1440 OK" skip="NAME SERVER SKIP" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 MALLOC_PERTURB_=165 sh ../../tests/name_server.sh ../titania test_name_server_1440.exe gone
run "test_fiber_switch_1440 (FSW-1: instructions of a SwitchToFiber, also inside a handler; handlers in progress belong to their fiber, on another thread too, and go with it)" "TEST_FIBER_SWITCH_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_fiber_switch_1440.exe
run "test_fiber_switch_1440 exit (RRH-7: ExitThread of a thread that is a fiber, on a stack switched to by hand)" "TEST_FIBER_SWITCH_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_fiber_switch_1440.exe exit
run "test_com_proxies_1440 (CoDisconnectObject by another apartment changes nothing, the end of an apartment, aggregated AVIFile and WAVFile)" "TEST_COM_PROXIES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_com_proxies_1440.exe
run "test_com_proxies_1440 scale_mta (a COM proxy in the MTA costs as many instructions with 5000 alive as with 100)" "TEST_COM_PROXIES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_com_proxies_1440.exe scale_mta
run "test_com_proxies_1440 scale_sta (the same for proxies in an STA)" "TEST_COM_PROXIES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_com_proxies_1440.exe scale_sta
run "test_controllers_1440 devices (joyGetPosEx, GetRawInputDeviceList and the names of mouse and keyboard without a look at the environment or the list of all devices, until a device comes or goes or a variable changes; HIDP_BUTTON_CAPS::ReportCount)" "TEST_CONTROLLERS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkdir -p "$D/none" "$D/hid/dev" "$D/hid/sys/class/hidraw"; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_INPUT_DIR="$D/none" TITANIA_HID_ROOT="$D/hid" ../titania test_controllers_1440.exe devices "$D/hid"'
run "test_controllers_1440 pads (controllers that come and go while the program polls, and that Steam hides: decided again only for a new pad, variable or file; no thread wakes up for pads that do nothing)" "TEST_CONTROLLERS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_xusb.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE XUSB READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_INPUT_DIR="$D/input" TITANIA_HID_ROOT="$D/hid" ../titania test_controllers_1440.exe pads "$D"; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_controllers_1440 pads late (a wait on a controller that comes while its handle closes is refused; TITANIA_TEST_IO_PAUSE hook)" "TEST_CONTROLLERS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_xusb.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE XUSB READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,0,0,0,0,0,0,0,5000 TITANIA_INPUT_DIR="$D/input" TITANIA_HID_ROOT="$D/hid" ../titania test_controllers_1440.exe pads "$D" late; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_controllers_1440 ports (no thread runs for a serial port whose device is gone)" "TEST_CONTROLLERS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_hid.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE HID READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT="$D" python3 -I ../../tests/serial_loop.py "$TITANIA_PREFIX/dosdevices/com7" ../titania test_controllers_1440.exe ports; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_controllers_1440 ports late (a read or WaitCommEvent on a serial port or a HID device that comes while its handle closes is refused; TITANIA_TEST_IO_PAUSE hook)" "TEST_CONTROLLERS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; python3 -I ../../tests/fake_hid.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE HID READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,0,0,0,0,0,0,0,5000 TITANIA_JOYSTICK=0 TITANIA_HID_ROOT="$D" python3 -I ../../tests/serial_loop.py "$TITANIA_PREFIX/dosdevices/com7" ../titania test_controllers_1440.exe ports late; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_pads_1440 (XInput: right stick and triggers of pads in Android's layout and with trigger buttons, no user for flight sticks and wheels, a free user for a pad that waits, only controllers are opened, the state after SYN_DROPPED)" "TEST_PADS_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkdir "$D/input"; FAKE_PAD_32=$1 python3 -I ../../tests/fake_controllers.py "$D" & P=$!; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_INPUT_DIR="$D/input" TITANIA_SYSFS="$D" ../titania test_pads_1440.exe "$D"; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R' sh "$PAD32"
run "test_dinput_replug_1440 pads (DirectInput: a controller plugged in again works on the same device object, two equal ones are not mixed up; DIPROP_JOYSTICKID; a gamepad with pedal axes is no wheel)" "TEST_DINPUT_REPLUG_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; FAKE_PAD_32='$PAD32' python3 -I ../../tests/fake_dinput.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE DINPUT READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_INPUT_DIR="$D/input" TITANIA_HID_ROOT="$D/hid" ../titania test_dinput_replug_1440.exe pads "$D"; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_dinput_replug_1440 force (force feedback ends at Unacquire and when the focus goes, starts again after a replug, lasts as long as asked; joySetCapture after the window with the joystick is gone)" "TEST_DINPUT_REPLUG_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; FAKE_PAD_32='$PAD32' python3 -I ../../tests/fake_dinput.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE DINPUT READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_INPUT_DIR="$D/input" TITANIA_HID_ROOT="$D/hid" ../titania test_dinput_replug_1440.exe force "$D"; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_dinput_replug_1440 write (an overlapped WriteFile to a USB HID device comes back at once: order, CancelIoEx, WriteFileEx, the end of the thread, unplug, CloseHandle)" "TEST_DINPUT_REPLUG_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; FAKE_PAD_32='$PAD32' python3 -I ../../tests/fake_dinput.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE DINPUT READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_INPUT_DIR="$D/input" TITANIA_HID_ROOT="$D/hid" ../titania test_dinput_replug_1440.exe write "$D"; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_dinput_replug_1440 close (CloseHandle of a USB HID device with more reports waiting than it takes: ends after a limited time, the rest is cancelled)" "TEST_DINPUT_REPLUG_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "kill \$P 2>/dev/null; rm -rf \"\$D\"" EXIT; : >"$D/log"; FAKE_PAD_32='$PAD32' python3 -I ../../tests/fake_dinput.py "$D" 30 >"$D/log" 2>&1 & P=$!; i=0; until grep -q "FAKE DINPUT READY" "$D/log" || [ $i -ge 200 ]; do sleep 0.05; i=$((i+1)); done; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HID_CLOSE_MS=100 TITANIA_INPUT_DIR="$D/input" TITANIA_HID_ROOT="$D/hid" ../titania test_dinput_replug_1440.exe close "$D"; R=$?; kill $P 2>/dev/null; wait $P 2>/dev/null; exit $R'
run "test_path_strings_1440 932 (shlwapi's ANSI paths in code page 932: a character that ends in 5C, 5B, 5D or a letter is no separator, bracket or letter: PathAppend, PathCombine, UrlCreateFromPath, roots of shares, common prefix, masks)" "TEST_PATH_STRINGS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_LOCALE=ja-JP ../titania test_path_strings_1440.exe 932
run "test_path_strings_1440 1252 (shlwapi's ANSI paths ignore the case of all letters of the code page, StrCmpIC only of a-z)" "TEST_PATH_STRINGS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_LOCALE=en-US ../titania test_path_strings_1440.exe 1252
run "test_path_strings_1440 format (wsprintf and wnsprintf: %lls, %C and %hc between other conversions, more pieces than fit on the stack, 1024 characters)" "TEST_PATH_STRINGS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_path_strings_1440.exe format
run "test_media_clock_1440 (Wave 1440: the DirectShow clock sleeps while nobody waits for it; an amstream sample in a program without a filter; the messages of acmDriverAdd, own drivers in acmDriverEnum, acmDriverRemove at the process end; MP3 in pieces through the ACM)" "TEST_MEDIA_CLOCK_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_media_clock_1440.exe
run "test_players_1440 (Media Foundation and Windows Media players: MFPlay waits for no callback, the media engine for its own, without answering messages, and lives on after a Release without Shutdown; the end and the stop position of a presentation; a last Release in WMT_CLOSED; players released in DLL_PROCESS_DETACH)" "TEST_PLAYERS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_AUDIO=null TITANIA_STRICT=1 MALLOC_PERTURB_=164 ../titania test_players_1440.exe
run "test_named_objects_1440 calls (PERF-13: OpenEvent of a name that does not exist asks the host 4 times, a new event and its end 19 times: the directory of the names is checked once per call)" "NAMED OBJECTS 1440 OK" skip="^SKIP: " sh ../../tests/named_objects_1440.sh ../titania calls
run "test_named_objects_1440 race (PERF-13-1: a name that two processes with eight threads each make and close all the time is one object, no wait misses a release, and the name is gone at the end)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania race
run "test_named_objects_1440 gap (HTB-6: a name that is found, opened and closed by others before its maker or opener has the handle stays the name of that object; a call that ends without a handle leaves no name behind)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania gap
run "test_named_objects_1440 lost (NSO-1: CreateMutex of a name that others make and remove meanwhile goes on until it has it, and ends with an error when nobody can)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania lost
run "test_named_objects_1440 dirs (the directory of the names is made again when it is gone, and not used when it is a link, open to others or below a directory others may change)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania dirs
run "test_named_objects_1440 errors (E-G: named objects of a host without free descriptors fail with ERROR_TOO_MANY_OPEN_FILES, not with access denied)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania errors
run "test_named_objects_1440 services (<prefix>/services is made again when it was deleted while a program runs)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania services
run "test_named_objects_1440 start (PERF-7: a start does not look for the likely script of the user's locale, and makes no directory that is there again and again)" "NAMED OBJECTS 1440 OK" skip="^SKIP: " sh ../../tests/named_objects_1440.sh ../titania start
run "test_named_objects_1440 sort (PERF-20: sort keys and comparisons with the stored rules are those of the rules built from text; a damaged file is not used)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania sort
run "test_named_objects_1440 first (PERF-20: the first CompareString of a process takes less than 15 million instructions, it reads the rules another one built)" "NAMED OBJECTS 1440 OK" skip="^SKIP: " sh ../../tests/named_objects_1440.sh ../titania first
run "test_named_objects_1440 locales (PERF-20: further EnumSystemLocales calls take less than 12 million instructions for six lists, all with the same names in the same order)" "NAMED OBJECTS 1440 OK" skip="^SKIP: " sh ../../tests/named_objects_1440.sh ../titania locales
run "test_named_objects_1440 launch (SV-16: CoCreateInstance gives up when another client holds the launch lock of the class longer than the limit)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania launch
run "test_named_objects_1440 export (LOCK-7: CoUninitialize returns although a thread was terminated in the AddRef of an exported object)" "NAMED OBJECTS 1440 OK" sh ../../tests/named_objects_1440.sh ../titania export
run "test_picture_1440 gone (wglMakeCurrent with the DC of a destroyed window, as recorded on Windows)" "^PICTURE OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_picture_1440.exe gone
run "test_picture_1440 handle (vkGetMemoryWin32HandleKHR writes the program's memory without a lock)" "^PICTURE OK" ${NO_VK:+skip="PICTURE SKIP"} env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_picture_1440.exe handle
run "test_dll_headers_1440 ldr (the loader's entry of a system DLL: OriginalBase is its address, LoadCount 6 or -1, LoadReason 0 for what another module imports)" "DLL HEADERS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_dll_headers_1440.exe ldr
run "test_dll_headers_1440 views (image views of a loaded system DLL, of its file and its KnownDlls section: STATUS_IMAGE_NOT_AT_BASE, the module's header and code, AllocationProtect)" "DLL HEADERS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_dll_headers_1440.exe views
run "test_dll_headers_1440 headers (a system DLL's headers, the same in memory and on disk: a valid relocation directory, stack and heap sizes, the checksum)" "DLL HEADERS 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_dll_headers_1440.exe headers
par_group image_bytes
run "test_image_bytes_1440 bytes (IMG-1: a file's bytes between VirtualSize and SizeOfRawData are in memory: LoadLibrary, image views, image resources)" "IMAGE BYTES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_image_bytes_1440.exe bytes
run "test_image_bytes_1440 cached (IMG-1: the same from the image cache, laid out and found again)" "IMAGE BYTES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 XDG_CACHE_HOME=$PWD/$B/test-cache TITANIA_IMAGE_CACHE_MIN=1 ../titania test_image_bytes_1440.exe bytes
par_group ""
run "test_image_bytes_1440 moved (IMG-2, 3, 5: image views of the program and its relocated DLL have the module's address, NtQuerySection and class 37 agree, a bound import table is private)" "IMAGE BYTES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_image_bytes_1440.exe moved
run "test_wake_order_1440 order (YZ-2: a single wake-up goes to the thread that has waited longest: addresses, condition variables, locks, objects)" "TEST_WAKE_ORDER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wake_order_1440.exe order
run "test_wake_order_1440 turns (YZ-2: the oldest waiter is woken in the end, also while another one comes back again and again)" "TEST_WAKE_ORDER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wake_order_1440.exe turns
run "test_wake_order_1440 locks (YZ-1: a released SRW lock or critical section whose waiter is suspended can be taken by others)" "TEST_WAKE_ORDER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wake_order_1440.exe locks
run "test_wake_order_1440 ended (YZ-1: a released SRW lock whose waiting writer was ended can be taken by readers)" "TEST_WAKE_ORDER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wake_order_1440.exe ended
run "test_wake_order_1440 writer (readers let a running writer go first, also while another thread is suspended or was ended)" "TEST_WAKE_ORDER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wake_order_1440.exe writer
run "test_wake_order_1440 mutex (a released mutex whose waiter is suspended can be taken by others)" "TEST_WAKE_ORDER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wake_order_1440.exe mutex
run "test_wake_order_1440 resumed (a suspended waiter gets the mutex that became free meanwhile, whatever way it waits)" "TEST_WAKE_ORDER_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_wake_order_1440.exe resumed
run "test_ww_answers_1440 dr (debug registers as GetThreadContext and NtGetContextThread show them: all 0 with nothing armed, bit 10 of Dr7 once the thread has run; exceptions, a thread and a process that never ran)" "WW ANSWERS dr OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_answers_1440.exe dr
run "test_ww_answers_1440 modules (classes 11 and 77: Flags and LoadCount of every module as recorded, DefaultBase and TimeDateStamp 0 with SeDebugPrivilege too)" "WW ANSWERS modules OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_answers_1440.exe modules
run "test_ww_answers_1440 harderr (NtRaiseHardError 50000018h: odd and long Length, bad buffers, the time in the 4th parameter, status codes, SEM_FAILCRITICALERRORS; what the box shows)" "WW ANSWERS harderr OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_MSGBOX=dialog ../titania test_ww_answers_1440.exe harderr
run "test_ww_answers_1440 idle (class 5: 8192 bytes of the Idle process)" "WW ANSWERS idle OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_answers_1440.exe idle
run "test_ww_answers_1440 log (TITANIA_DEBUG=2 says the debug registers that are set, the count of the second call of classes 77 and 64 too, names GetProcAddress found, how far a file was read, the lengths of the texts of NtRaiseHardError; nothing of it without TITANIA_DEBUG)" "WW LOG CHECKED" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    count() { printf "%s\n" "$out" | grep -cE "$1"; }
    all="NtSetContextThread: Dr0-3 |cls=(77|64)\) -> 0 count=|GetProcAddress\(.*, NtRaiseHardError\) -> 0x|file closed: .*ww_answers_log|s0=.*Length 9"
    out=$(TITANIA_DEBUG=2 ../titania test_ww_answers_1440.exe log 2>&1) || { printf "%s\n" "$out" | tail -20; exit 1; }
    printf "%s\n" "$out" | grep -E "$all"
    [ "$(count "cls=77\) -> 0 count=[1-9]")" = 2 ] && [ "$(count "cls=64\) -> 0 count=[1-9]")" = 2 ] && [ "$(count "NtSetContextThread: Dr0-3 0 0x12345678 0 0 Dr6 0 Dr7 0")" = 1 ] &&
    [ "$(count "GetProcAddress\(ntdll.dll, NtRaiseHardError\) -> 0x")" = 1 ] && [ "$(count "file closed: ww_answers_log.tmp size 5000 position 123$")" = 1 ] &&
    [ "$(count "s0=\"text\" \(Length 9, MaximumLength 2\)")" = 1 ] || exit 1
    out=$(env -u TITANIA_DEBUG ../titania test_ww_answers_1440.exe log 2>&1) && [ "$(count "$all")" = 0 ] && echo "WW LOG CHECKED"'
run "test_ww_answers_1440 break (DebugBreak of kernel32 and kernelbase, DbgBreakPoint, DbgUserBreakPoint, the program's int3, RaiseException(80000003): a vectored handler, a frame's handler, none: the process ends with 80000003)" "WW ANSWERS break OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_answers_1440.exe break"
run "test_ww_answers_1440 debugger (hardware breakpoints a debugger sets at CREATE_PROCESS, the first DLL, a string, a new thread and DebugBreak hit; set at a later DLL or the first breakpoint they are gone)" "WW ANSWERS debugger OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_answers_1440.exe debugger"
run "test_sound_callbacks_1440 (midiInReset has given every header back when it returns, and does not wait for a callback; PlaySound(NULL) in DLL_PROCESS_DETACH and after its thread was ended; waveOutSetVolume on a device number; a thread ended while it stops the MIDI synthesizer)" "TEST_SOUND_CALLBACKS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512 TITANIA_TEST_AUDIO_MOCK_MIC=1 TITANIA_MIDI_SYNTH=builtin ../titania test_sound_callbacks_1440.exe
run_serial "test_sound_lost_1440 dsound (DirectSound without its device: the cursor goes on in real time, notifications come, the sound is back with the device)" "TEST_SOUND_LOST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512 TITANIA_TEST_AUDIO_MOCK_MIC=1 ../titania test_sound_lost_1440.exe dsound
run_serial "test_sound_lost_1440 waveout (waveOut without its device: headers come back in real time, position, pause and reset; the sound is back with the device)" "TEST_SOUND_LOST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512 TITANIA_TEST_AUDIO_MOCK_MIC=1 ../titania test_sound_lost_1440.exe waveout
run_serial "test_sound_lost_1440 record (waveIn and DirectSoundCapture without their device: silence in real time, then the device again)" "TEST_SOUND_LOST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512 TITANIA_TEST_AUDIO_MOCK_MIC=1 ../titania test_sound_lost_1440.exe record
run_serial "test_sound_lost_1440 mf (the Media Foundation audio renderer without its device: MEAudioSessionDeviceRemoved for a chosen one, the sound is back on the default one)" "TEST_SOUND_LOST_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=512 TITANIA_TEST_AUDIO_MOCK_MIC=1 ../titania test_sound_lost_1440.exe mf
run "test_wheel_paint_1440 (the mouse wheel goes to the window under the pointer; a child invalidated during WM_SETREDRAW FALSE paints; WM_NCACTIVATE of FlashWindow)" "TEST_WHEEL_PAINT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wheel_paint_1440.exe
run "test_wheel_paint_1440 embed (the wheel over a window of another process inside ours)" "TEST_WHEEL_PAINT_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wheel_paint_1440.exe embed
run "test_com_classes_1440 (where Windows makes its own COM classes: INPROC_SERVER, INPROC_HANDLER, LOCAL_SERVER; ShellExecuteEx with a path without its extension, a bare name in lpDirectory, a DDE conversation nobody answers; SHChangeNotifyRegister with several folders; oleacc and a window that reports a huge title length)" "TEST_COM_CLASSES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_com_classes_1440.exe
run "test_zones_1440 rules (London, Dublin and a month of winter time as in Morocco: daylight time is the larger offset of the year, in the CRT, the registry and every other answer)" "ZONES RULES OK" sh -c 'for z in Europe/London:1797336000 Europe/Dublin:1797336000 XST-1XDT0,M2.3.0/2,M3.4.0/2:1772366400; do env TZ=${z%:*} WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_zones_1440.exe rules ${z#*:} </dev/null || exit 1; done; echo ZONES RULES OK'
run "test_zones_1440 years (the rules of years after 2037)" "TEST_ZONES_1440 OK" env TZ=Europe/Vienna WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_zones_1440.exe years
run "test_zones_1440 set (a zone that a program sets counts at once for every call, in processes that run and in new ones)" "TEST_ZONES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/zones_1440.sh ../titania set
if bwrap --dev-bind / / true 2>/dev/null; then
    run "test_zones_1440 follow (the PC's zone changes while a program runs: every call follows, all together)" "TEST_ZONES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/zones_1440.sh ../titania follow
else skip "test_zones_1440 follow" "bwrap is missing or cannot make a namespace here"; fi
run "test_setup_wmi_1440 (Wave 1440: INF files do what they say: Ini2Reg, BitReg, CopyINF, shortcuts of ProfileItems; SetupVerifyInfFile; the 32- and 64-bit registry in INF files and StdRegProv; Win32_Bus; CPAcquireContext of dssenh.dll)" "TEST_SETUP_WMI_1440 OK" sh -c 'd=$(mktemp -d) || exit 1; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d" ../titania test_setup_wmi_1440.exe; rc=$?; ../titania --kill-prefix "$d" >/dev/null; rm -rf "$d"; exit $rc'
run "test_bits_1440 download (BITS: jobs with web files: temporary file until Complete, nothing left after Cancel, 404, 500, lost connections, going on in the middle, callbacks)" "TEST_BITS_1440 OK" sh -c 'd=$(mktemp -d); export WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d/pfx"   # (ends with a job under way, which stays in the prefix)
  ../titania test_bits_1440.exe download; rc=$?; ../titania --kill-prefix "$d/pfx" >/dev/null; rm -rf "$d"; exit $rc'
run "test_bits_1440 full (BITS: on a full disk the job says so and leaves nothing)" "TEST_BITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_IO_URING=wfail ../titania test_bits_1440.exe full
run "test_bits_1440 ranges (BITS: AddFileWithRanges: only the ranges, one after the other, and what cannot be done)" "TEST_BITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_bits_1440.exe ranges
run "test_bits_1440 cmdline (BITS: the program of SetNotifyCmdLine is started once, and when)" "TEST_BITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_bits_1440.exe cmdline
run "test_bits_1440 limits (BITS: proxy, retry delay and time limits of a job)" "TEST_BITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_BITS_SECOND_MS=20 ../titania test_bits_1440.exe limits
run "test_bits_1440 credentials (BITS: SetCredentials: used when the server or proxy asks, never for another server)" "TEST_BITS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_bits_1440.exe credentials
run "test_script_speed_1440 dates (JScript: local times within a day of a clock change in Vienna, New York and Sydney are the hour that was given: TIME-5)" "SCRIPT DATES CHECKED" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    for z in Europe/Vienna America/New_York Australia/Sydney; do TZ=$z ../titania test_script_speed_1440.exe dates ${z#*/} || exit 1; done; echo "SCRIPT DATES CHECKED"'
run "test_script_speed_1440 text (PERF-9: eval, Execute, ExecuteGlobal and new Function read each text as what it is, errors keep line and column, the splits kept have a limit; Array.shift and ReDim Preserve with holes, objects, smaller and fixed arrays)" "SCRIPT SPEED text OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_speed_1440.exe text
run "test_script_speed_1440 values (CONST-122, CONST-123, RT2-5: MK_E_NEEDGENERIC, fdexPropCanCall, the script control raises C0000005 for a NULL extent)" "SCRIPT SPEED values OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_speed_1440.exe values
run "test_script_speed_1440 speed (PERF-9: instructions for one turn of a JScript and a VBScript loop, for 200 Array.shift and ReDim Preserve per element)" "SCRIPT SPEED COUNTED" skip="^SKIP: " env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    count() { python3 -I ../../tests/count_instructions.py ../titania test_script_speed_1440.exe turns $1 $2 2>&1 | tr -d "\r"; }
    each() {   # WHAT FROM TO LIMIT
        a=$(count $1 $2) b=$(count $1 $3)
        case $a in *SKIP:*) echo "$a" | grep SKIP:; exit 0 ;; *"turns OK"*) ;; *) echo "$a"; exit 1 ;; esac
        n=$(( (${b##*INSTRUCTIONS } - ${a##*INSTRUCTIONS }) / ($3 - $2) )) || exit 1
        echo "$1: $n instructions, limit $4"; [ $n -gt 0 ] && [ $n -lt $4 ] || exit 1
    }
    count js 0 >/dev/null   # (the first start makes the prefix)
    each js 0 1000 60000; each vbs 0 1000 60000; each shift 1000 4000 100000; each redim 1000 4000 2000   # were 81000, 142000, 585000 and 56000, on i386 more
    echo "SCRIPT SPEED COUNTED"'
run "test_nt_calls_1440 (VirtualUnlock without reading a list of all memory, instructions counted; new objects in a directory with an empty DACL, a link over a directory, NtCreateEventPair and EnableThreadProfiling with a bad pointer, as recorded on Windows)" "TEST_NT_CALLS_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_nt_calls_1440.exe
run "test_graphs_1440 ended (a thread ended in SetSyncSource, Run, Pause or Stop leaves no lock behind and the position runs on)" "GRAPHS ended OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_graphs_1440.exe ended
run "test_graphs_1440 wait (Stop waits once, a second at most, for a Pause that waits for its thread)" "GRAPHS wait OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_graphs_1440.exe wait
run "test_graphs_1440 seek (Stop during another thread's seek keeps the new position)" "GRAPHS seek OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_graphs_1440.exe seek
run "test_graphs_1440 run (Run and Pause during another thread's Stop come after it; Run on a thread that Stop waits for ends within two seconds, the graph stopped)" "GRAPHS run OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_graphs_1440.exe run
run "test_graphs_1440 sound (the audio renderers open the device of their property bag; the sound devices have a name each and come back out of a stream)" "GRAPHS sound OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania test_graphs_1440.exe sound
run "test_graphs_1440 overlay (IOverlay of an unconnected video renderer as recorded on Windows)" "GRAPHS overlay OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_graphs_1440.exe overlay
run "test_loader_speed_1440 counts (GetModuleHandleEx, FreeLibrary and LoadLibrary of a loaded DLL, also one that imports another, while another thread holds the loader lock; no change of eight threads is lost; pinned stays pinned)" "LOADER SPEED counts OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_speed_1440.exe counts
run "test_loader_speed_1440 refused (a DLL whose load is refused at the last check, 600 times, another thread asks for it all the time: never a handle)" "LOADER SPEED refused OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_speed_1440.exe refused
run "test_loader_speed_1440 cycle (two DLLs that import each other, held by five threads that free them at the same moment, 100 rounds: both unloaded, each DllMain once)" "LOADER SPEED cycle OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_speed_1440.exe cycle
run "test_loader_speed_1440 last (FreeLibrary that ends a DLL during a thread start, and while another thread asks for it)" "LOADER SPEED last OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_speed_1440.exe last
run "test_loader_speed_1440 log (a DLL that needs a missing one, five times: five lines with TITANIA_DEBUG=1, none without)" "LOADER LOG CHECKED" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    for d in 1 ""; do
        out=$(env ${d:+TITANIA_DEBUG=1} ../titania test_loader_speed_1440.exe log 2>&1) && printf "%s\n" "$out" | grep -q "LOADER SPEED log OK" || { printf "%s\n" "$out" | tail -20; exit 1; }
        n=$(printf "%s\n" "$out" | grep -c "cannot load dependency unload_zzz.dll")
        echo "TITANIA_DEBUG=$d: $n lines"
        [ "$n" = "$([ -n "$d" ] && echo 5 || echo 0)" ] || exit 1
    done
    echo "LOADER LOG CHECKED"'
run "test_tokens_1440 write (35 rows of sweep168: what restricted and write-restricted tokens may do with keys and files; a child process, NtFilterToken; pipes, mailslots, folders)" "TOKENS write OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tokens_1440.exe write
run "test_tokens_1440 delete (DELETE of files and folders whose own DACL refuses it: through links, with a DENY entry, with integrity levels, C:)" "TOKENS delete OK" sh -c 'd=$(mktemp -d); export WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$d/pfx"
  ../titania test_tokens_1440.exe delete; rc=$?; ../titania --kill-prefix "$d/pfx" >/dev/null; rm -rf "$d"; exit $rc'
run "test_tokens_1440 create (NtCreateToken and NtCreateTokenEx without SeCreateTokenPrivilege; in a service)" "TOKENS create OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tokens_1440.exe create
run "test_tokens_1440 ace (AddAccessAllowedAce with damaged lists, as recorded)" "TOKENS ace OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tokens_1440.exe ace
run "test_tokens_1440 sd (descriptors with damaged and unreadable parts, as recorded)" "TOKENS sd OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tokens_1440.exe sd
run "test_tokens_1440 catalog (a missing catalog and a missing folder are both error 2)" "TOKENS catalog OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_tokens_1440.exe catalog
run "test_ww_answers_1440 changes (the trap flag and the instruction pointer a debugger sets at CREATE_PROCESS, the first DLL, the first breakpoint, a new thread and a string count; not at the end of a thread, and nothing at a first-chance exception that it does not handle)" "WW ANSWERS changes OK" sh -c "ulimit -c 0; exec env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_answers_1440.exe changes"
WSP=$PWD/$B/ww-sched-prefix; rm -rf "$WSP"; mkdir -p "$WSP/tasksched"   # the scheduler ends with this prefix's processes
run "test_ww_answers_1440 scheduler (a program whose debugger set the trap flag at CREATE_PROCESS still starts the Task Scheduler)" "WW ANSWERS scheduler OK" env TITANIA_PREFIX="$WSP" WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_ww_answers_1440.exe scheduler "$WSP/tasksched"
run "test_script_objects_1440 xml (DOMDocument by name: properties, optional arguments, the default member, For Each, errors)" "SCRIPT OBJECTS xml OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_objects_1440.exe xml
run "test_script_objects_1440 http (XMLHTTP by name; setProxyCredentials: the login goes to the proxy, only after its 407)" "SCRIPT OBJECTS http OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_objects_1440.exe http
run "test_script_objects_1440 stream (ADODB.Stream by name, an error is DISP_E_EXCEPTION)" "SCRIPT OBJECTS stream OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_objects_1440.exe stream
run "test_script_objects_1440 fw (FwPolicy2, its rules and a rule by name)" "SCRIPT OBJECTS fw OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_objects_1440.exe fw
run "test_script_objects_1440 shell (Shell.Application: Open and the verbs start the program, Save writes the shortcut, delete goes to the recycle bin)" "SCRIPT OBJECTS shell OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'XDG_DATA_HOME="$TITANIA_PREFIX/so1440" exec ../titania test_script_objects_1440.exe shell'
run "test_script_objects_1440 ie (the web browser by name)" "SCRIPT OBJECTS ie OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_objects_1440.exe ie
run "test_script_objects_1440 folders (SHSetFolderPath, SHSetKnownFolderPath and Redirect move Music, Downloads, Pictures; NetHood and PrintHood; Windows stays)" "SCRIPT OBJECTS folders OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_objects_1440.exe folders
run "test_script_objects_1440 const (DBDATACONVERT_LENGTHFROMNTS is 2, SPVES_ABORT is 1)" "SCRIPT OBJECTS const OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_objects_1440.exe const
run "test_script_objects_1440 script (the same objects from a VBScript in cscript)" "SCRIPT OBJECTS script OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'XDG_DATA_HOME="$TITANIA_PREFIX/so1440" exec ../titania test_script_objects_1440.exe script'
run "test_http_upload_1440 winhttp (OOM-1: WinHttpWriteData waits for a server that does not read, asynchronously in its job; the send limit and a close end the wait)" "TEST_HTTP_UPLOAD_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_upload_1440.exe winhttp
run "test_http_upload_1440 wininet (OOM-1: InternetWriteFile, the same)" "TEST_HTTP_UPLOAD_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_upload_1440.exe wininet
run "test_http_upload_1440 answers (a server that answers 413 or 401 before it has read the body does not leave the writer waiting)" "TEST_HTTP_UPLOAD_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_upload_1440.exe answers
run "test_http_upload_1440 limit (the limit for sending counts from the last byte that the server took)" "TEST_HTTP_UPLOAD_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_upload_1440.exe limit
run "test_http_upload_1440 cost (OOM-2: 96 MB in pieces of 64 KB cost less than a second)" "TEST_HTTP_UPLOAD_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_upload_1440.exe cost
run "test_http_upload_1440 room (OOM-3: a body of 96 MB without room for it is error 8, not the end of the program)" "TEST_HTTP_UPLOAD_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_upload_1440.exe room
run "test_http_upload_1440 monikers (OOM-14: URL monikers with more than 64 MB)" "TEST_HTTP_UPLOAD_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_http_upload_1440.exe monikers
run "test_wininet_1440 options (name, password and proxy set with InternetSetOption are used, the numbers of the per-connection options, no line break in a verb, WINHTTP_OPTION_ENABLE_FEATURE)" "TEST_WININET_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wininet_1440.exe credentials verbs proxies numbers features
run "test_wininet_1440 ended (a thread ended inside an FTP, HTTP or WebSocket transfer: the close and the next call do not wait for it)" "TEST_WININET_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wininet_1440.exe ended
run "test_wininet_1440 cache (deleting an entry of the URL cache costs the same however many there are)" "TEST_WININET_1440 OK" env -u http_proxy -u HTTP_PROXY -u all_proxy -u ALL_PROXY WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_wininet_1440.exe cache
run "test_sent_messages_1440 (SendMessage to another thread sleeps once until it is answered, not every 5 ms; ReplyMessage, a message back, timeouts, an APC, a suspended receiver, a jump out of the procedure, the end of the window or the thread end the wait)" "TEST_SENT_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sent_messages_1440.exe
run "test_sent_messages_1440 xproc (the same to another process's window: no wake-up every 20 ms, a sender that gives up, a process that is killed)" "TEST_SENT_MESSAGES_1440 xproc OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_sent_messages_1440.exe xproc
run "test_sent_messages_1440 late (PostMessage to another process's window whose thread is just ending: error 1400, not 1816)" "TEST_SENT_MESSAGES_1440 late OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 ../titania test_sent_messages_1440.exe late
run "test_sent_messages_1440 ended (a message sent to a thread between an ExitThread in its FLS callback and its end: error 1400 when it counts as ended; TITANIA_TEST_IO_PAUSE hook)" "TEST_SENT_MESSAGES_1440 ended OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_IO_PAUSE=0,0,0,600 ../titania test_sent_messages_1440.exe ended
run "test_file_sharing_1440 calls (opening and closing a file nobody else has open takes at most 10 host calls while other processes run, also with 600 files open or one after another; one that is open here already 5)" "FILE SHARING calls OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'd=$(mktemp -d); TT_FILE_CALLS="$d/calls" LD_PRELOAD="$PWD/file_calls.so" ../titania test_file_sharing_1440.exe calls; rc=$?; rm -rf "$d"; exit $rc'
run "test_file_sharing_1440 rules (every access and share mode in one process against every one in another; a killed process leaves nothing locked)" "FILE SHARING rules OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_file_sharing_1440.exe rules
run "test_file_sharing_1440 errors (a move the host refuses tells why: a full disk, no rights, a broken disk)" "FILE SHARING errors OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'LD_PRELOAD="$PWD/file_calls.so" exec ../titania test_file_sharing_1440.exe errors'
run "test_file_sharing_1440 inherit (an inherited handle and the program file count from CreateProcess on, also when the parent ends at once, and no longer than the child has them)" "FILE SHARING inherit OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_file_sharing_1440.exe inherit
run "test_file_sharing_1440 undo (a second handle takes a deletion back, a POSIX one too and in another process: the file stays; DELETE_ON_CLOSE cannot be taken back; as recorded)" "FILE SHARING undo OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_file_sharing_1440.exe undo
run "test_file_sharing_1440 stage (a transacted file that an open handle is to delete: MoveFileTransacted, commit and rollback before and after the close, as recorded)" "FILE SHARING stage OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_file_sharing_1440.exe stage
run "test_nt_files_1440 names (a name below a folder handle or beside a renamed file stays in that folder: System32 of a 32-bit program, a folder that ends in a dot or blank)" "NT FILES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_nt_files_1440.exe names
run "test_nt_files_1440 lengths (a rename or link with a name length that is no name's: STATUS_INVALID_PARAMETER, the IO_STATUS_BLOCK stays, as recorded)" "NT FILES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_nt_files_1440.exe lengths
run "test_nt_files_1440 global (a file through the link Global of the DOS names)" "NT FILES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_nt_files_1440.exe global
run "test_nt_files_1440 mapped (FileEndOfFileInformation and FileAllocationInformation do not cut a file with a view or a section)" "NT FILES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_nt_files_1440.exe mapped
run "test_nt_files_1440 rights (a handle closed while a call looks at it has no more rights than before)" "NT FILES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_nt_files_1440.exe rights
run "test_nt_files_1440 iosb (NtFlushBuffersFile and NtNotifyChangeKey write Status and Information, not the bytes beside Status)" "NT FILES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_nt_files_1440.exe iosb
if bwrap --dev-bind / / true 2>/dev/null; then
    run "test_nt_files_1440 full (FileAllocationInformation on a full disk: STATUS_DISK_FULL)" "NT FILES 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c 'd=$(mktemp -d) || exit 1; bwrap --dev-bind / / --size 1048576 --tmpfs "$d" ../titania test_nt_files_1440.exe full "Z:$d"; r=$?; rmdir "$d"; exit $r'
else skip "test_nt_files_1440 full" "bwrap is missing or cannot make a namespace here"; fi
run "test_crt_answers_1440 (both C runtimes as recorded on Windows 11: fflush(NULL) on a full disk, Ctrl+C as SIGINT, strcoll in the code page of the locale, _fcvt, _gcvt, printf with fesetround, _atodbl, the digits strtod and scanf read, every pair of rounding modes, scanf %ls, fclose after an error, collation of bytes that are no text, forbidden arguments)" "TEST_CRT_ANSWERS_1440 OK" env TITANIA_STRICT=1 ../titania test_crt_answers_1440.exe
run "test_thread_memory_1440 (what threads leave of the address space: ended, never ran, ended by TerminateThread asleep, in a wait, in the program's code; the stack is free right after TerminateThread)" "TEST_THREAD_MEMORY_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_thread_memory_1440.exe
run "test_file_dates_1440 race (CreateFile while another program makes or deletes the file: who made it, whose attributes and descriptor)" "TEST_FILE_DATES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_dates.sh "$PWD/$B/tests" race
run "test_file_dates_1440 attrs (CREATE_ALWAYS, TRUNCATE_EXISTING and OPEN_ALWAYS on files with attributes; FlushFileBuffers of the standard input)" "TEST_FILE_DATES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_dates.sh "$PWD/$B/tests" attrs flush
run "test_file_dates_1440 dates (file times after January 2038 through every function, and on the disk)" "TEST_FILE_DATES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_dates.sh "$PWD/$B/tests" dates
run "test_loaded_modules_1440 (what LoadLibrary of a system DLL brings along, and the first socket: names, order and all module lists as recorded on Windows; the address index when win32u comes later)" "LOADED MODULES OK all" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loaded_modules_1440.exe
run "test_loaded_modules_1440 trace (a line for NtOpenProcess and each version query of the program with TITANIA_DEBUG=1, none without)" "LOADED MODULES TRACE CHECKED" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    for d in 1 ""; do
        out=$(env ${d:+TITANIA_DEBUG=1} ../titania test_loaded_modules_1440.exe trace 2>&1) && printf "%s\n" "$out" | grep -q "LOADED MODULES OK trace" || { printf "%s\n" "$out" | tail -20; exit 1; }
        for l in "NtOpenProcess(pid=2147483632, .* -> 0xc000000b from test_loaded_modules_1440.exe" "GetFileVersionInfoSize(C:.windows.system32.kernel32.dll) -> [1-9][0-9]*, error 0" \
                 "GetFileVersionInfo(C:.windows.system32.user32.dll) -> 1, error 0" "GetFileVersionInfoSize(C:.no.such.file.dll) -> 0, error [1-9]"; do
            n=$(printf "%s\n" "$out" | grep -c "$l")
            [ "$n" = "${d:-0}" ] || { echo "TITANIA_DEBUG=$d: $n lines of $l"; printf "%s\n" "$out" | grep "NtOpenProcess\|GetFileVersion" | head; exit 1; }
        done
    done
    echo "LOADED MODULES TRACE CHECKED"'
run "test_wwm_log_1440 table (3000 open files: the kernel's table of descriptors has its size from the start; a builtin program, a child, a low hard limit)" "WWM LOG SH OK" sh ../../tests/wwm_log_1440.sh "$PWD/$B" table
run "test_wwm_log_1440 ends (one line about the end of a game that Steam started: its exit code)" "WWM LOG SH OK" sh ../../tests/wwm_log_1440.sh "$PWD/$B" ends
run "test_wwm_log_1440 killed (the same for a game that a signal ended, and for one whose launcher ends first)" "WWM LOG SH OK" sh ../../tests/wwm_log_1440.sh "$PWD/$B" killed
run "test_storage_loss_1440 flush (streams a program makes inside its ILockBytes while a storage is written, with and without a Commit there, are in the file)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe flush; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 endless (a program that changes the storage in every WriteAt, streams, a log, a Commit there: Commit returns, what was there before is in the file, the rest after the next one)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe endless; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 raise (an exception out of the program ILockBytes during a Commit: the old version whole, the next Commit has everything)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe raise; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 readers (looking whether a compound file can be opened keeps no other reader or writer away)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe readers; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 nested (25000 storages inside each other, the outermost released first, with 512 KB of stack)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe nested; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 memory (64 MB in pieces of 512 bytes into a docfile in memory)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe memory; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 flags (FILE_FLAG_NO_BUFFERING for STGFMT_DOCFILE)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe flags; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 targets (ADODB.Stream, shortcuts, InternetShortcut, hlink and msdelta saved to NUL, a pipe, a file with a second name and one held without write sharing)" "TEST_STORAGE_LOSS_1440 OK" sh -c 'P=$(mktemp -d) || exit 1; WAYLAND_DISPLAY=titania-none PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_PREFIX="$P" ../titania test_storage_loss_1440.exe targets; r=$?; rm -rf "$P" 2>/dev/null || { sleep 1; rm -rf "$P"; }; exit $r'
run "test_storage_loss_1440 full (ADODB.Stream, shortcuts, InternetShortcut, hlink and msdelta saved over a file on a full disk: an error, and the old file stays; bwrap)" "TEST_STORAGE_LOSS_1440 OK" skip="no usable bwrap" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh ../../tests/file_saves.sh ../titania test_storage_loss_1440.exe
run "test_jobs_1440 codes (the exit code of a process for one that did not create it: ExitProcess, a crash, TerminateProcess of itself, by its creator, by a third process; the creator reads the same)" "JOBS codes OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_jobs_1440.exe codes
run "test_jobs_1440 codes-other (the same between processes of both architectures)" "JOBS codes-other OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_jobs_1440.exe codes-other
run "test_jobs_1440 top (the exit code of a process nobody created, for a child that opened it)" "JOBS top OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    f=$(mktemp -u ../jobs-top.XXXXXX); trap "rm -f \"$f\"" EXIT
    ../titania test_jobs_1440.exe top "$f"; c=$?
    i=0; while ! grep -q code "$f" 2>/dev/null && [ $i -lt 40 ]; do sleep 0.05; i=$((i+1)); done
    cat "$f"; [ $c = 43 ] && grep -qx "code 2b" "$f" && echo "JOBS top OK"'
run "test_jobs_1440 update (the runtime file is replaced while a program runs: it starts programs as before, and the link handler it leaves names the new file)" "JOBS update CHECKED" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    rt=$(cd .. && pwd)/titania-upd-$$; d=$(mktemp -d); trap "rm -rf \"$rt\" \"$d\"" EXIT
    ln ../titania "$rt" && TITANIA_REGISTER_URI_HANDLERS=1 TITANIA_PREFIX="$d/pfx" XDG_DATA_HOME="$d/data" XDG_CONFIG_HOME="$d/cfg" "$rt" test_jobs_1440.exe update "$rt" &&
    e=$(grep -h "^Exec=" "$d"/data/applications/titania-uri-*.desktop) && printf "%s\n" "$e" || exit 1
    case $e in *deleted*) exit 1;; *titania-upd-*) echo "JOBS update CHECKED";; esac'
run "test_script_limits_1440 turns (SSPD-1: while, do and for of JScript run 100,002 turns; an empty body)" "SCRIPT LIMITS turns OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe turns
run "test_script_limits_1440 arrays (SSPD-6 to SSPD-8: every Array function, String.match and replace with more elements than they stopped at, sort with a function that is no order, long arrays with few elements, 34 groups, apply with 300 arguments, a text without an end is error 7)" "SCRIPT LIMITS arrays OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe arrays
run "test_script_limits_1440 json (JSON with 8,193 elements, 60 levels, an object in itself (5034), too many levels (28); a list of 20,000 objects goes at once)" "SCRIPT LIMITS json OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe json
run "test_script_limits_1440 expr (SSPD-2, SSPD-3: 2,048 parts with + - * || and &&, 100 parentheses, 60 else if, 8,000 levels are error 28; a++ + b, a---b)" "SCRIPT LIMITS expr OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe expr
run "test_script_limits_1440 vbs (2,048 parts, texts, For Each, Dim and ReDim above their old limits, 10 dimensions, RSSP-1: [mod], RSSP-2: ReDim Preserve without memory is error 7 and the array stays)" "SCRIPT LIMITS vbs OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe vbs
run "test_script_limits_1440 cells (SSPD-5: a(i) = x in the array itself; a copy, For Each, ByVal, nested arrays and objects stay as they were)" "SCRIPT LIMITS cells OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe cells
run "test_script_limits_1440 stop (a loop without an end stops with InterruptScriptThread and Close, try does not catch that, the next script runs)" "SCRIPT LIMITS stop OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe stop
run "test_script_limits_1440 place (SSPD-4: line and column of an error in the blocks of loops, if, try, switch and functions)" "SCRIPT LIMITS place OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe place
run "test_script_limits_1440 levels (RSLM-1: 126 levels of a function that calls itself, 80 of a VBScript Function on x64, in a thread of 1 MB, without an end error 28)" "SCRIPT LIMITS levels OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe levels
run "test_script_limits_1440 memory (RSLM-3: a + b, a += b and join without memory for the text are error 7; prlimit: the test takes all of the address space it may have)" "SCRIPT LIMITS memory OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 prlimit --as=$([ $B = build32 ] && echo 4000000000 || echo 68719476736) ../titania test_script_limits_1440.exe memory
run "test_script_limits_1440 recursion (RSLM-4: a VBScript Function and Property Get calls itself, the bare name is its result)" "SCRIPT LIMITS recursion OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe recursion
run "test_script_limits_1440 timeout js (RSLM-5: cscript //T:1 and WScript.Timeout end a script, 0 is no limit)" "SCRIPT LIMITS timeout OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe timeout js
run "test_script_limits_1440 timeout vbs (RSLM-5: the same in VBScript with On Error Resume Next and in WScript.Sleep)" "SCRIPT LIMITS timeout OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_script_limits_1440.exe timeout vbs
run "test_script_limits_1440 timeout one cpu (RSL2-1: WScript.Sleep on one processor, the script does not go on for some statements)" "SCRIPT LIMITS timeout OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_SCRIPT_GAP=1 taskset -c 0 ../titania test_script_limits_1440.exe timeout t4
run "test_script_limits_1440 cost (SSPD-5: a(i) = x and x = a(i) cost the same in an array of 1,000 and of 21,000 elements)" "SCRIPT LIMITS COUNTED" skip="^SKIP: " env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    count() { python3 -I ../../tests/count_instructions.py ../titania test_script_limits_1440.exe cost $1 $2 2>&1 | tr -d "\r"; }
    count put 1000 >/dev/null   # (the first start makes the prefix)
    for w in put get; do
        a=$(count $w 1000) b=$(count $w 21000)
        case $a in *SKIP:*) echo "$a" | grep SKIP:; exit 0 ;; *"cost OK"*) ;; *) echo "$a"; exit 1 ;; esac
        n=$(( (${b##*INSTRUCTIONS } - ${a##*INSTRUCTIONS }) / 20000 )) || exit 1
        echo "$w: $n instructions for each element that is not used, limit 1000"; [ $n -lt 1000 ] || exit 1   # were 55542 and 27917, on i386 more
    done
    echo "SCRIPT LIMITS COUNTED"'
run "test_env_start_1440 staged (ENV-2: a prefix that was copied, cloned or restored from an archive gets new DXVK DLLs; DLLs the user put there stay)" "ENV START 1440 OK" sh ../../tests/env_start_1440.sh ../titania staged
run "test_env_start_1440 killed (ENV-2, ENV-13: a start killed while the DLLs were copied: they are Titania's and get newer ones, no half copy is left)" "ENV START 1440 OK" sh ../../tests/env_start_1440.sh ../titania killed
run "test_env_start_1440 leftovers (ENV-13, ENV-14: files of killed starts are removed, others stay; win.ini and system.ini after a full disk)" "ENV START 1440 OK" sh ../../tests/env_start_1440.sh ../titania leftovers
run "test_env_start_1440 signals (ENV-16: a starter that has signals blocked: the program starts, SuspendThread comes back)" "ENV START 1440 OK" sh ../../tests/env_start_1440.sh ../titania signals
run "test_env_start_1440 noprefix (ENV-9: a prefix that cannot be made: a message and exit code 2; a read-only one still works)" "ENV START 1440 OK" sh ../../tests/env_start_1440.sh ../titania noprefix
run "test_env_start_1440 names (ENV-15: a Linux user name that ends in dots or blanks)" "ENV START 1440 OK" sh ../../tests/env_start_1440.sh ../titania names
if bwrap --dev-bind / / true 2>/dev/null; then
    run "test_env_start_1440 home (ENV-8: without HOME the prefix is in the home folder of the user database, never in /tmp; without that a message and exit code 2)" "ENV START 1440 OK" sh ../../tests/env_start_1440.sh ../titania home
else skip "test_env_start_1440 home" "bwrap is missing or cannot make a namespace here"; fi
run "utf16 (src/util/utf16.h: UTF-16 and UTF-8 eight ASCII characters at a time, the same as one at a time for every length, start, room and place of another character, nothing read behind the end)" "UTF16 OK" ./utf16
run "test_name_calls_1440 cost (GetFileAttributesW, GetModuleHandleW and LoadLibraryW: instructions for each character of a name counted)" "NAME CALLS cost OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_name_calls_1440.exe cost
run "test_name_calls_1440 names (files and modules with other letters than ASCII at each place of the name, any case)" "NAME CALLS names OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_name_calls_1440.exe names
run "test_name_calls_1440 threads (DEAR-7: the start of a thread does not ask for its processors, sched_getaffinity counted)" "NAME THREADS COUNTED" skip="^SKIP: " env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    command -v strace >/dev/null && strace -qq -o /dev/null true 2>/dev/null || { echo "SKIP: no strace"; exit 0; }
    t=$(mktemp) || exit 1; trap "rm -f $t" EXIT
    count() { strace -f --seccomp-bpf -qq -e trace=sched_getaffinity -e signal=none -o "$t" ../titania test_name_calls_1440.exe threads $1 2>&1 | grep -q "NAME CALLS threads OK" && grep -c "sched_getaffinity(" "$t"; }
    ../titania test_name_calls_1440.exe threads 0 >/dev/null 2>&1   # makes the prefix and starts the services, which strace would wait for
    a=$(count 0) b=$(count 50); echo "sched_getaffinity: $a calls without threads, $b with 50"
    [ -n "$a" ] && [ -n "$b" ] && [ $((b - a)) -lt 10 ] && echo "NAME THREADS COUNTED"'
run "test_name_calls_1440 find (FindFirstFile of one full name does not open its folder each time; right after each change of the folder and its rights)" "NAME CALLS FIND OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    d=$(mktemp -d /tmp/ttnames.XXXXXX) && mkdir "$d/dir" "$d/shut" && printf abc >"$d/dir/Some File.dat" && : >"$d/shut/in it" && : >"$d/file" || exit 1
    (i=0; while [ ! -e "$d/go" ] && [ $i -lt 1500 ]; do sleep 0.01; i=$((i + 1)); done; chmod 300 "$d/shut"; : >"$d/went") &
    out=$(python3 -I ../../tests/dir_opens.py "$d/dir" ../titania test_name_calls_1440.exe find "Z:$d" | tr -d "\r"); : >"$d/go"; wait; chmod 700 "$d/shut"; rm -rf "$d"
    echo "$out"; n=${out#OPENS }; n=${n%%[!0-9]*}; case $out in *"NAME CALLS find OK"*"RC 0"*) [ "$n" -lt 20 ] && echo NAME CALLS FIND OK ;; esac'   # (8; was 67)
run "test_told_version_1440 (a program without a manifest is told Windows 6.2.9200 and 6.2 file versions of the files of Windows however their path is written, not of copies and other files in System32; ntdll and the PEB say 10.0, as recorded on Windows)" "TOLD VERSION OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_told_version_1440.exe
run "test_told_version_1440 manifest (the same program with a manifest for Windows 10: 10.0.26100)" "TOLD VERSION OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_told_version10_1440.exe 10
run "test_told_version_1440 cases (copies with other manifests and OS versions in the PE header, as recorded on Windows: 6.2.9200, 6.3.9600 or 10.0.26100; copies of system files and an active context change nothing)" "TOLD VERSION OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_told_version_1440.exe cases
run "test_told_version_1440 forms (35 forms of a manifest that names Windows 10, inside and beside the program: namespaces, comments, encodings, blank lines, other resources, as recorded on Windows; a manifest that is not well-formed: 10.0.26100)" "TOLD VERSION OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_told_version_1440.exe forms
run "test_conf_b_1440 stack (a stack with one page left below its committed part has a guard page there)" "CONF B 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_b_1440.exe stack
run "test_hot_calls_1440 clock (HOT-7: QueryPerformanceCounter, GetTickCount, timeGetTime and the precise system time without the time stamp counter: Titania's own instructions counted, not the vDSO's)" "HOT CALLS clock OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 STEP_NO_VDSO=1 TITANIA_TEST_SUSPEND_OFFSET_MS=1 python3 -I ../../tests/step_count.py ../titania test_hot_calls_1440.exe clock
run "test_hot_calls_1440 walk (SPD-3: RtlCaptureStackBackTrace looks for a module once, instructions of each frame counted)" "HOT CALLS walk OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_hot_calls_1440.exe walk
run "test_hot_calls_1440 memory (HOT-12: GlobalMemoryStatusEx and GetProcessMemoryInfo, instructions counted; 32 MB more and less are seen at once)" "HOT CALLS memory OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 STEP_NO_VDSO=1 python3 -I ../../tests/step_count.py ../titania test_hot_calls_1440.exe memory
run "test_hot_calls_1440 frames (each frame of a walk through the program and code outside of any module, also while a DLL is loaded and freed in the middle of the walk)" "HOT CALLS frames OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_hot_calls_1440.exe frames
run "muldiv64 (src/util/muldiv64.h: the products and divisions of the clock on the time stamp counter, in parts on i386: the same to the last bit)" "MULDIV64 OK" ./muldiv64
run "test_messages_1440 quit (CM-3: the WM_QUIT of PostQuitMessage comes whatever window and range PeekMessage and GetMessage ask for, once no posted message waits; the 528 cases recorded on Windows 11; what MsgWaitForMultipleObjects answers after 72 of them waits for MSGR4-2)" "TEST_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_messages_1440.exe quit
run "test_messages_1440 own (CM-3, CM-4: DdeClientTransaction, also left by longjmp, a tree view, a toolbar and DragDetect leave the program its WM_QUIT, MSG14-6: also a message box inside them; MSG14-5: a timer or a paint does not keep WaitMessage, DragDetect and CoWaitForMultipleHandles running; MSGR2-1 to 4: it is still new after WaitMessage, DragDetect ends at a WM_QUIT behind a posted message, two fibers inside such loops; MSGR4-1: a loop that paints at once sleeps)" "TEST_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_MSGBOX=dialog ../titania test_messages_1440.exe own
run "test_messages_1440 timers (MSGQ-3: GetMessage with a window among 3000 timers of another one; which timers are new for MsgWaitForMultipleObjects)" "TEST_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_messages_1440.exe timers
run "test_messages_1440 inside (CM-12: a window procedure that looks at the queue inside MsgWaitForMultipleObjects does not make it sleep on)" "TEST_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_messages_1440.exe inside
run "test_messages_1440 hook (SM-1: SendInput answers messages at once while a low-level hook runs, and gives a hung hook 300 ms)" "TEST_MESSAGES_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_messages_1440.exe hook
run "test_crt_files_1440 (the file functions of both C runtimes as recorded on Windows 11: a file that grows, text written in one piece, reading from a stream for writing, fscanf in two threads, a _fmode each, _O_OBTAIN_DIR, setvbuf)" "TEST_CRT_FILES_1440 OK" env TITANIA_STRICT=1 ../titania test_crt_files_1440.exe
run "test_conf_b_1440 stub (the first bytes of the system call functions in memory and in the file as recorded; a copy of NtQueryInformationProcess out of the file works)" "CONF B 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_b_1440.exe stub
run "test_conf_b_1440 names (native names and folder handles of a 32-bit program lead to System32 or SysWOW64 as on Windows 11)" "CONF B 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_b_1440.exe names
run "test_conf_b_1440 roots (16 operations by 16 kinds of names in System32, WOW64 redirection on and off: each ends in the folder recorded on Windows 11)" "CONF B 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_b_1440.exe roots
run "test_conf_b_1440 handles (GetHandleInformation of the pseudo handles, a folder's classes on a file, as recorded)" "CONF B 1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_conf_b_1440.exe handles
run "test_loader_2_1440 tls (LOAD-1: the thread-local block of every thread is aligned as the TLS directory says, 16 to 16384, for DLLs loaded while threads run and for a program; LDR2-1: a block the program put into the slot itself is left alone)" "LOADER 2 tls OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_2_1440.exe tls
run "test_loader_2_1440 names (LOAD-2: DLLs whose names differ only after 63 characters are different DLLs, GetModuleHandle finds them)" "LOADER 2 names OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_2_1440.exe names
run "test_loader_2_1440 missing (LOAD-3: a function missing in one of the programs own DLLs: LoadLibrary fails with 127, by ordinal 182, a program does not start; a forwarder to what kernel32 lacks still loads)" "LOADER 2 missing OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_2_1440.exe missing
run "test_loader_2_1440 folders (LOAD-6: 60 folders of AddDllDirectory, the newest first, each cookie removes its own)" "LOADER 2 folders OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_2_1440.exe folders
run "test_loader_2_1440 order (LOAD-5: thread calls in the order of the start, each once, also with a changed loader list)" "LOADER 2 order OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_loader_2_1440.exe order
run "test_loader_2_1440 cost (LOAD-5: start and end of a thread cost the same for each DLL more, with 50 and with 200 DLLs)" "LOADER 2 COUNTED" skip="^SKIP: " env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    count() { python3 -I ../../tests/count_instructions.py ../titania test_loader_2_1440.exe cost "$@" 2>&1 | tr -d "\r"; }
    count 0 0 >/dev/null   # (the first start makes the prefix)
    for w in "" quiet; do
        s=
        for n in 50 200; do
            a=$(count $n 0 $w) b=$(count $n 60 $w)
            case $a in *SKIP:*) echo "$a" | grep SKIP:; exit 0 ;; *"cost OK"*) ;; *) echo "$a"; exit 1 ;; esac
            s="$s $(( (${b##*INSTRUCTIONS } - ${a##*INSTRUCTIONS }) / 60 ))" || exit 1
        done
        set -- $s; n=$(( ($2 - $1) / 150 ))
        echo "${w:-with calls}: a thread costs $1 with 50 DLLs, $2 with 200: $n for each more"   # were 2419 and 1861, on i386 2470 and 1994
        [ $n -lt $([ -n "$w" ] && echo 900 || echo 1800) ] || exit 1
    done
    echo "LOADER 2 COUNTED"'
run "test_sound_back_1440 late (streams opened before there is a sink go on, heard, on the sink that comes, also by the ID of the stand-in endpoint, which goes)" "SOUND BACK late OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 TITANIA_TEST_AUDIO_MOCK_LATE=1 TITANIA_STRICT=1 ../titania test_sound_back_1440.exe late
run "test_sound_back_1440 refused (a server that refuses the stream is asked again after 1 s, 2 s, 4 s, or when the sinks change: the stream goes on without it)" "SOUND BACK refused OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 TITANIA_TEST_AUDIO_MOCK_LATE=1 TITANIA_STRICT=1 ../titania test_sound_back_1440.exe refused
run "test_sound_back_1440 mic (the only microphone goes: back within 3 s the stream goes on, after that the event and AUDCLNT_E_DEVICE_INVALIDATED)" "SOUND BACK mic OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 TITANIA_TEST_AUDIO_MOCK_MIC=1 TITANIA_STRICT=1 ../titania test_sound_back_1440.exe mic
run "test_sound_back_1440 sink (the only sink goes: back within 3 s the stream goes on, after that it is lost)" "SOUND BACK sink OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 TITANIA_STRICT=1 ../titania test_sound_back_1440.exe sink
run "test_sound_back_1440 default (the default sink goes: one OnDefaultDeviceChanged, with the endpoint the server names)" "SOUND BACK default OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 TITANIA_STRICT=1 ../titania test_sound_back_1440.exe default
run "test_sound_back_1440 thread (no thread for a stream or for the callbacks: E_OUTOFMEMORY)" "SOUND BACK thread OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=1024 TITANIA_STRICT=1 ../titania test_sound_back_1440.exe thread
if command -v pipewire >/dev/null && command -v pw-cli >/dev/null; then
    run "test_sound_back_1440 server (a PipeWire server that starts after the program, ends and starts again: devices, events and streams come without a call of the program)" "SOUND BACK server OK" sh ../../tests/test_sound_back_1440.sh ../titania
else skip "test_sound_back_1440 server" "pipewire or pw-cli missing"; fi
if [ "$B" != build32 ]; then
    run "test_split_unwind_1440 steps (EXC2-1, EXC2-2: the caller at every instruction of functions split into chained parts: a call directly before a jmp into another part, tail calls, also to the own start)" "SPLIT UNWIND steps OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_split_unwind_1440.exe steps
    run "test_split_unwind_1440 raise (an exception, a longjmp and a C++ throw out of each call of these functions)" "SPLIT UNWIND raise OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_split_unwind_1440.exe raise
    run "test_split_unwind_1440 broken (chains that are a circle or lead out of the image)" "SPLIT UNWIND broken OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_split_unwind_1440.exe broken
    run "test_split_unwind_1440 cost (EXC2-5: instructions of an exception for each frame it passes)" "SPLIT UNWIND cost OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_split_unwind_1440.exe cost
fi
run "test_split_unwind_1440 denormal (EXC2-3: the code of an unmasked denormal operand and of an underflow, SSE and x87)" "SPLIT UNWIND denormal OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_split_unwind_1440.exe denormal
run "test_jobs_1440 ends (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: the holder of the last handle ends by ExitProcess, TerminateProcess, a crash, ended by another: its helper and the child of that end too)" "JOBS ends OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_jobs_1440.exe ends
run "test_jobs_1440 stays (... and nobody else: no flag, a child that broke away, a duplicated handle or the opened name elsewhere, whose CloseHandle then ends them)" "JOBS stays OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_jobs_1440.exe stays
run "test_jobs_1440 back (... nor when the flag was taken back: by the creator, a duplicated handle, the opened name, after the creator has ended)" "JOBS back OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_jobs_1440.exe back
run "test_jobs_1440 killed (a member killed with kill -9 while its creator holds the job: exit code 1, no clean end)" "JOBS killed OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 sh -c '
    f=$(mktemp -u ../jobs-killed.XXXXXX); trap "rm -f \"$f\"" EXIT
    ../titania test_jobs_1440.exe killed "$f" & t=$!
    i=0; until p=$(cat "$f" 2>/dev/null) && [ -n "$p" ]; do [ $i -gt 80 ] && exit 1; sleep 0.05; i=$((i+1)); done
    kill -9 "$p"; wait $t'
run "test_jobs_1440 late (KILL_ON_JOB_CLOSE set just before the end of the one that set it, members that hear of it late)" "JOBS late OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_HB_ACCEPT_DELAY=40 ../titania test_jobs_1440.exe late
run "test_jobs_1440 others (... nor what a system process starts on Windows: the service, COM server, WMI program and MSI custom action a member asked for are in no job of it and live on; the programs of runas and CreateProcessWithLogonW of an elevated member are in it)" "JOBS others OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TT_TEST_COM_LAUNCH_MS=300 ../titania test_jobs_1440.exe others
run "test_jobs_1440 runas (... the programs of runas and CreateProcessWithLogonW of a member that is not elevated live on)" "JOBS runas OK" env TITANIA_UAC=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_jobs_1440.exe runas
run "cpu_topo (src/util/cpu_topo.h on made-up /sys trees: P, E and low power E cores, two CCDs, SMT off, holes, NUMA nodes, virtual machines, ARM)" "CPU_TOPO OK" ./cpu_topo
run "test_cpu_topology_1440 real (records, CPU sets, NUMA calls, WMI and the number of the current processor agree on two of the processors)" "CPU TOPOLOGY OK" sh ../../tests/cpu_topology.sh ../titania real
run "test_cpu_topology_1440 one (the same where the test may use one processor only)" "CPU TOPOLOGY OK" taskset -c 0 sh ../../tests/cpu_topology.sh ../titania real
run "test_cpu_topology_1440 tree (the same on a made-up hybrid processor with three NUMA nodes, two batteries and a USB supply)" "CPU TOPOLOGY OK" sh ../../tests/cpu_topology.sh ../titania tree
run "test_page_race_1440 open (a page that VirtualProtect closed and opened again, touched by 2 and 4 threads at once: no exception for any of them, 100 times at the same address)" "TEST_PAGE_RACE_1440 open OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_page_race_1440.exe open
run "test_page_race_1440 closed (a page that stays closed: exactly one access violation for each thread, with the right address and kind, also next to a busy VirtualAlloc)" "TEST_PAGE_RACE_1440 closed OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_page_race_1440.exe closed
run "test_page_race_1440 guard (a guard page of memory and heap: one STATUS_GUARD_PAGE_VIOLATION for all threads together; copy-on-write pages and SEC_RESERVE views: none)" "TEST_PAGE_RACE_1440 guard OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_page_race_1440.exe guard
run "test_page_race_1440 calls (ReadProcessMemory, WriteProcessMemory, NtWriteVirtualMemory and send of 2 and 4 threads with a page just opened again)" "TEST_PAGE_RACE_1440 calls OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_page_race_1440.exe calls
run "test_affinity_1440 threads (CPU2-4, CPU2-5: timers, thread pool, sound, sockets, file watchers and new threads that a thread pinned to one processor needs first run on all processors)" "AFFINITY threads OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_AUDIO=null ../titania test_affinity_1440.exe threads
run "test_affinity_1440 programs (CPU2-3: a program started by a pinned thread or process sees all processors and gets only the process mask, of the process it is started for)" "AFFINITY programs OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_affinity_1440.exe programs
run "test_affinity_1440 creator (AFR-1, AFR-2: CreateThread by a pinned thread leaves that one's processors alone; a thread whose creator another thread pins meanwhile runs on all)" "AFFINITY CREATOR OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 AFFINITY_CALLS=1 sh -c '
    out=$(LD_PRELOAD=./affinity_faults.so ../titania test_affinity_1440.exe creator 2>&1 | tr -d "\r"); printf "%s\n" "$out" | grep -a "FAIL\|AFFINITY"
    n() { printf "%s\n" "$out" | sed -n "/^$1/,/^$2/p" | grep -ac "OWN PROCESSORS"; }
    a=$(n "TEN THREADS" "TEN DONE") b=$(n "TEN DONE" "TIMER DONE"); echo "a pinned thread set its own processors $a times in 10 CreateThread, $b times for a timer"
    case $out in *"one processor"*) b=1 ;; esac
    case $out in *"AFFINITY creator OK"*) [ "$a" = 0 ] && [ "$b" -ge 1 ] && echo AFFINITY CREATOR OK ;; esac'
run "test_affinity_1440 refused (CPU2-18: Linux refuses a mask: threads start all the same, the log says so)" "AFFINITY REFUSED OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_DEBUG=1 sh -c '
    out=$(LD_PRELOAD=./affinity_faults.so ../titania test_affinity_1440.exe refused 2>&1); printf "%s\n" "$out" | grep -a "FAIL\|AFFINITY\|refuses"
    case $out in *"Linux refuses"*"AFFINITY refused OK"*) echo AFFINITY REFUSED OK ;; esac'
run "test_affinity_1440 spin (CPU2-19: a wait of a process on one processor does not spin; instructions counted)" "AFFINITY spin OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 python3 -I ../../tests/step_count.py ../titania test_affinity_1440.exe spin
run "test_xaudio_engine_1440 (XAudio2 pass by pass: an operation set committed in the middle of a pass, ADPCM in memory used again, XAPO_BUFFER_SILENT, XAUDIO2_PLAY_TAILS, the cycles of GetPerformanceData, filters opened, closed and never set)" "TEST_XAUDIO_ENGINE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=480 ../titania test_xaudio_engine_1440.exe
if have_av; then
    run "test_xaudio_engine_1440 broken (xWMA and XMA2 buffers that cannot be decoded, looped for ever or submitted again and again: the engine goes on)" "TEST_XAUDIO_ENGINE_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_AUDIO_MOCK=480 ../titania test_xaudio_engine_1440.exe broken
else skip "test_xaudio_engine_1440 broken" "no FFmpeg for this runtime"; fi
run "test_thread_end_1440 fls (LIFE-2: FlsFree waits for the callback that still runs in an ending thread, also in a DLL that is unloaded; not for one that was left, and not at the process's end)" "THREAD END fls OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_thread_end_1440.exe fls
run "test_thread_end_1440 notify (NEW-1: NtNotifyChangeKey and the end of its thread, as recorded: 10Bh and the event, a thread agnostic one leaves the IO_STATUS_BLOCK alone; nothing is written where the stack was)" "THREAD END notify OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_thread_end_1440.exe notify
run "test_thread_end_1440 fault (UNL-3: at the process's end an FLS callback handles a fault inside an API call it makes, and the DLLs get DLL_PROCESS_DETACH)" "THREAD END fault OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_thread_end_1440.exe fault
run "test_thread_end_1440 attach (NEW-2: TerminateThread on a thread in DLL_THREAD_ATTACH: its read is cancelled, the data stays in the pipe)" "THREAD END attach OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_thread_end_1440.exe attach
run "test_uring_1440 share (ASY-1: a pipe read is pending, another thread gives the pipe to a child process and ends: the read gets the data, by event and port; CancelIoEx and CloseHandle still end it)" "TEST_URING_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_uring_1440.exe share
run "test_uring_1440 order (two reads of a pipe that a child process has, too, or of a FIFO are pending: the first gets the first data)" "TEST_URING_1440 OK" sh -c 'D=$(mktemp -d) || exit 1; trap "rm -rf \"\$D\"" EXIT; mkfifo "$D/f" && env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_uring_1440.exe order "Z:$D/f"'
run "test_uring_1440 errors (ASY-6: a read that fails after its first part fails and leaves the file pointer)" "TEST_URING_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_uring_1440.exe errors
run "test_uring_1440 half (ASY-6: the same for reads at an offset, overlapped ones and ReadFileScatter; TITANIA_TEST_SHORT_READ=fail test hook)" "TEST_URING_1440 OK" sh -c 'D=$(mktemp -d /dev/shm/titania-half.XXXXXX) || exit 1; trap "rm -rf \"\$D\"" EXIT; env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 TITANIA_TEST_HOOKS=1 TITANIA_TEST_SHORT_READ=fail ../titania test_uring_1440.exe half "Z:$D"'
run "test_uring_1440 watch (ASY-8: a folder watch for names or attributes is not woken by writes; several watches of a folder, a new subfolder)" "TEST_URING_1440 OK" env WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 ../titania test_uring_1440.exe watch
run "test_ui_language_1440 rows (NLS2-1, W19-155, W19-156: which language of a resource a program gets, the UI languages of thread and process: 3900 lookups as recorded on Windows 11)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LC_ALL=en_US.UTF-8 ../titania test_ui_language_1440.exe rows
run "test_ui_language_1440 user de-DE (the user locale is another one than the display language, as recorded; ntdll names the display language too)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LANG=en_US.UTF-8 LC_TIME=de_DE.UTF-8 ../titania test_ui_language_1440.exe user de-DE
run "test_ui_language_1440 user fr-FR (the user locale is another one than the display language, as recorded; ntdll names the display language too)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LANG=en_US.UTF-8 LC_TIME=fr_FR.UTF-8 ../titania test_ui_language_1440.exe user fr-FR
run "test_ui_language_1440 pc en (LC_ALL=C: strings, menus, dialogs, messages and versions in the language of the PC; NLS2-5: the texts of the system too)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LC_ALL=C ../titania test_ui_language_1440.exe pc en
run "test_ui_language_1440 pc de (LC_ALL=de_DE.UTF-8: strings, menus, dialogs, messages and versions in the language of the PC; NLS2-5: the texts of the system too)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LC_ALL=de_DE.UTF-8 ../titania test_ui_language_1440.exe pc de
run "test_ui_language_1440 pc at (LC_ALL=de_AT.UTF-8: strings, menus, dialogs, messages and versions in the language of the PC; NLS2-5: the texts of the system too)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LC_ALL=de_AT.UTF-8 ../titania test_ui_language_1440.exe pc at
run "test_ui_language_1440 pc ja (LC_ALL=ja_JP.UTF-8: strings, menus, dialogs, messages and versions in the language of the PC; NLS2-5: the texts of the system too)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LC_ALL=ja_JP.UTF-8 ../titania test_ui_language_1440.exe pc ja
run "test_ui_language_1440 pc hk (LC_ALL=zh_HK.UTF-8: strings, menus, dialogs, messages and versions in the language of the PC; NLS2-5: the texts of the system too)" "UI LANGUAGE OK" env -u TITANIA_LOCALE -u TITANIA_UI_LANGUAGE -u LC_ALL -u LC_MESSAGES WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server TITANIA_STRICT=1 LC_ALL=zh_HK.UTF-8 ../titania test_ui_language_1440.exe pc hk
run "test_many_handles_1440 (H-1: a quarter of a million events; the handles at the edges of the table's blocks, closing and opening again, a child that inherits, lists and duplicates them, WSACleanup)" "MANY HANDLES many OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_many_handles_1440.exe
run "test_many_handles_1440 threads (H-1: eight threads open and close at the edge of the first 65536 handles, a ninth looks at all of them meanwhile)" "MANY HANDLES threads OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_many_handles_1440.exe threads
run "test_many_handles_1440 full (H-1: the end of a table of two blocks, what is closed can be had again)" "MANY HANDLES full OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_TEST_HOOKS=1 TT_TEST_HANDLE_BLOCKS=2 TITANIA_STRICT=1 ../titania test_many_handles_1440.exe full 131072
run "test_many_handles_1440 inherit (4300 inheritable handles reach a child, also one of PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)" "MANY HANDLES inherit OK" env WAYLAND_DISPLAY=titania-none-$$ TITANIA_STRICT=1 ../titania test_many_handles_1440.exe inherit
par_flush
par_flush_serial
[ -z "$ran_wayland" ] && skip "Wayland tests" "no WAYLAND_DISPLAY (or set TITANIA_TEST_WESTON=1 / TITANIA_TEST_KWIN=1)"
par_unflushed
[ -n "$skipped" ] && printf '== skipped, not passed:\n%s' "$skipped"
now=$(built); [ "$now" = "$BUILT" ] || cannot_run "$B is as it was before the tests" "a test wrote into it, build again: $(
    printf '%s\n' "$BUILT" "$BUILT" "$now" | sort | uniq -u | sed -n '1,3p' | tr '\n' ' ')"
echo "== $pass passed, $fail failed, $skip skipped"
# a filter that matches nothing is a mistake, not a pass
if [ -n "$TITANIA_TEST_ONLY" ] && [ -z "$TITANIA_TEST_MAYBE_NONE" ] && [ $((pass + fail + skip)) -eq 0 ]; then echo "TITANIA_TEST_ONLY selected no test"; exit 2; fi
[ $fail -eq 0 ]

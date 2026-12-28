#!/bin/sh
# Self-test for the parallel test runner (tests/par_run.py, Makefile TEST_JOBS, tests/affected.py).
# Uses no Titania binaries; verifies parallelism, isolation (PID namespace, private dirs), grouping, BRE markers,
# failure logs/counts, timeout process-group kill, and Makefile job-count derivation.
set -u
unset TT_RUN_LOCKED TITANIA_TEST_QUIET TITANIA_TEST_BUILD   # of the runner that starts this
cd "$(dirname "$0")/.." || exit 1
CASES="pool groups limit limit1 limit_early verdicts end filter sandbox start refuse corpus_sh sockets makefile affected_map affected_cli maps script_cases"
_ns=${TITANIA_TEST_NO_SANDBOX-}; TITANIA_TEST_NO_SANDBOX=1; . tests/in_sandbox.sh; [ -n "$_ns" ] || unset TITANIA_TEST_NO_SANDBOX   # (it starts no Titania)
T=$(mktemp -d) || exit 1
fails=0
trap 'rm -rf "$T"' EXIT; trap 'exit 130' INT TERM

ck() {
    if eval "$2"; then return 0; else echo "FAIL: $1"; fails=$((fails+1)); return 1; fi
}

pool() {
D=$T
# 1. Shell syntax check of tests/run_tests.sh
ck "tests/run_tests.sh syntax valid" 'sh -n tests/run_tests.sh'

# 2. Parallel speedup + per-test env isolation + /dev/shm cleanup
Q=$D/q1; W=$D/w1; L=$D/logs1; C=$D/counts1
mkdir -p "$Q" "$W" "$L"
for i in 1 2 3 4; do
    printf '%s\0' "" "par job $i (isolation)" "JOB $i OK" sh -c '
        true & first=$!
        : >"$1/up$2"; i=0; until [ -e "$1/up1" ] && [ -e "$1/up2" ] && [ -e "$1/up3" ] && [ -e "$1/up4" ]; do [ $i -lt 400 ] || { echo "the others do not run"; exit 1; }; sleep 0.05; i=$((i+1)); done
        [ -d "$TITANIA_PREFIX" ] && [ -d "$TMPDIR" ] && [ -d "$XDG_RUNTIME_DIR" ] || exit 1
        [ "$(stat -c %a "$XDG_RUNTIME_DIR")" = 700 ] || exit 1
        printf "%s|%s|%s|%s|%s\n" "$TITANIA_PREFIX" "$TMPDIR" "$XDG_RUNTIME_DIR" "$(readlink /proc/self/ns/pid)" "$first" > "$1/env-$2"
        echo "JOB $2 OK"
    ' sh "$D" "$i" >"$Q/$(printf '%05d' $i)"
done

# How long do the runner and all its jobs sleep at the same time: 0 to 30 ms, at any load; a runner that waits 1 s: 1 s. And their processor
# time: 200 ms, more in one that is busy instead. (A limit for the whole time was red under load without a fault, one that grew with the
# load hid a fault, jobs counted beside it did both)
cat >"$D/asleep.py" <<'EOF'
import os, resource, subprocess, sys, time
def states(pid):   # of the threads of pid and of all it started
    try:
        for t in os.listdir(f'/proc/{pid}/task'):
            s = open(f'/proc/{pid}/task/{t}/stat').read().rsplit(')', 1)[1].split()[0]   # D is a wait for a child it made, or for the disk
            yield s if s != 'D' or open(f'/proc/{pid}/task/{t}/wchan').read() in ('kernel_clone', 'wait_for_vfork_done') else 'disk'
            for c in open(f'/proc/{pid}/task/{t}/children').read().split(): yield from states(c)
    except OSError: yield 'ended just now'
p = subprocess.Popen(sys.argv[2:]); asleep = 0; since = None
while p.poll() is None:
    now = time.monotonic(); all_sleep = all(s in tuple('SZDTt') for s in states(p.pid))
    if all_sleep and since: asleep += now - since
    since = now if all_sleep else None; time.sleep(0.005)
u = resource.getrusage(resource.RUSAGE_CHILDREN)
open(sys.argv[1], 'w').write(f'{1000 * asleep:.0f} {1000 * (u.ru_utime + u.ru_stime):.0f}'); sys.exit(p.returncode)
EOF
out=$(python3 -I "$D/asleep.py" "$D/asleep" python3 -I tests/par_run.py --jobs 4 --queue "$Q" --cwd "$D" --work "$W" --nlog 0 --logs "$L" --counts "$C")
rc=$?; read -r n busy <"$D/asleep"
python3 -I "$D/asleep.py" "$D/asleep-1s" sh -c 'sleep 1 & wait' & python3 -I "$D/asleep.py" "$D/busy-1s" sh -c 'python3 -I -c "import time
while time.process_time() < 1.1: pass" & wait' &
python3 -I "$D/asleep.py" "$D/stopped-1s" sh -c '(sleep 1; kill -CONT $$) & kill -STOP $$; wait' & mkfifo "$D/fifo"   # posix_spawn waits in the kernel (D) for its child
python3 -I "$D/asleep.py" "$D/kernel-1s" sh -c '(sleep 1; : >"$1") & python3 -I -c "import os, sys; os.posix_spawn(\"/bin/sh\", [\"sh\", \"-c\", \":\"], {}, file_actions=[(os.POSIX_SPAWN_OPEN, 0, sys.argv[1], os.O_RDONLY, 0)]); os.wait()" "$1"' sh "$D/fifo"; wait

ck "par_run --jobs 4 exited 0" '[ "$rc" = 0 ]'
ck "par_run --jobs 4 ran the 4 at the same time (each waits for the other three)" '[ "$(cat "$C")" = "4 0 4" ]' || printf '%s\n' "$out"
ck "par_run --jobs 4 waits for nothing (all asleep for $n ms, under 200)" '[ "$n" -lt 200 ]'
ck "par_run --jobs 4 computes for $busy ms, under 1000" '[ "$busy" -lt 1000 ]'
ck "a wait of 1 s would be seen ($(cat "$D/asleep-1s") ms asleep, busy)" '[ "$(cut -d" " -f1 "$D/asleep-1s")" -gt 800 ]'
ck "a stop of 1 s would be seen ($(cat "$D/stopped-1s") ms asleep, busy)" '[ "$(cut -d" " -f1 "$D/stopped-1s")" -gt 800 ]'
ck "a wait of 1 s in the kernel would be seen ($(cat "$D/kernel-1s") ms asleep, busy)" '[ "$(cut -d" " -f1 "$D/kernel-1s")" -gt 800 ]'
ck "a busy second would be seen ($(cat "$D/busy-1s") ms asleep, busy)" '[ "$(cut -d" " -f2 "$D/busy-1s")" -ge 1000 ]'
ck "all 4 tests got distinct TITANIA_PREFIX" '[ "$(cut -d"|" -f1 "$D"/env-* | sort -u | wc -l)" = 4 ]'
ck "all 4 tests got distinct TMPDIR" '[ "$(cut -d"|" -f2 "$D"/env-* | sort -u | wc -l)" = 4 ]'
ck "all 4 tests got distinct XDG_RUNTIME_DIR" '[ "$(cut -d"|" -f3 "$D"/env-* | sort -u | wc -l)" = 4 ]'
ck "all 4 tests ran in PID namespaces of their own" '[ "$(cut -d"|" -f4 "$D"/env-* | grep -vx "$(readlink /proc/self/ns/pid)" | sort -u | wc -l)" = 4 ]'
ck "no program of a test gets the process id 4" '[ "$(cut -d"|" -f5 "$D"/env-* | awk "\$1 > 4" | wc -l)" = 4 ]' || cut -d"|" -f5 "$D"/env-*
ck "all 4 per-test logs written" '[ "$(ls "$L"/*.log 2>/dev/null | wc -l)" = 4 ]'
ck "per-test scratch dirs cleaned up" '[ -z "$(ls -A "$W" 2>/dev/null)" ]'

# Deleting what a test left: folders without permissions too, but nothing behind a link (bug: chmod -R follows the one it is given)
mkdir -p "$D/rf/closed/sub/x" "$D/rf/stuck" "$D/rf/theirs/sub"; ln -s ../theirs "$D/rf/stuck/link"; ln -s "$D/rf/theirs" "$D/rf/closed/link"
chmod 500 "$D/rf/theirs/sub" "$D/rf/theirs" "$D/rf/stuck"; chmod 0 "$D/rf/closed/sub"
python3 -I -c 'import sys; sys.path.insert(0, "tests"); import par_run; [par_run.rmtree_force(p) for p in sys.argv[1:]]' "$D/rf/closed" "$D/rf/stuck/link"
ck "rmtree_force deletes a folder without permissions" '[ ! -e "$D/rf/closed" ]'
ck "rmtree_force changes nothing behind a link" '[ "$(stat -c %a "$D/rf/theirs" "$D/rf/theirs/sub" | tr "\n" " ")" = "500 500 " ]' || stat -c '%a %n' "$D/rf/theirs" "$D/rf/theirs/sub"
chmod -R u+rwX "$D/rf"

# 3b. A runner error (the template prefix is not there: it cannot be copied) and a job without a command are FAILs,
# never dropped from the counts; a .NAME.env beside a job is its environment
Q3=$D/q3; W3=$D/w3; C3=$D/counts3; T3=$D/tpl
mkdir -p "$Q3" "$W3"
printf '%s\0' "" "runner error" "OK" sh -c 'echo OK' >"$Q3/00001"
printf '%s\0' "" "no command" "OK" >"$Q3/00002"
out3=$(python3 -I tests/par_run.py --jobs 2 --queue "$Q3" --cwd "$D" --work "$W3" --counts "$C3" --template "$T3" 2>&1)
ck "runner error and job without command counted 0 2" '[ "$(cat "$C3" 2>/dev/null)" = "0 2 0" ]' || { cat "$C3"; printf '%s\n' "$out3"; }
mkdir -p "$T3/sub" "$D/q3b" && echo reg >"$T3/system.reg" && ln -s /nonexistent "$T3/sub/z:" && chmod 0750 "$T3/sub" && touch -d 2020-01-02 "$T3/system.reg"
printf '%s\0' "" "its own copy" "COPY OK" sh -c 'cd "$TITANIA_PREFIX" && [ "$(cat system.reg; readlink sub/z:; stat -c %a sub; date -r system.reg +%F)" = "reg
/nonexistent
750
2020-01-02" ] && echo more >>system.reg && mkdir gone && ln -s "$1" gone/x && chmod 0 gone && echo COPY OK' sh "$D/theirs" >"$D/q3b/00001"; echo theirs >"$D/theirs"; chmod 0400 "$D/theirs"
out3b=$(python3 -I tests/par_run.py --jobs 2 --queue "$D/q3b" --cwd "$D" --work "$W3" --counts "$C3.b" --template "$T3" 2>&1)
ck "a test has a copy of the template prefix, and nothing of it stays" '[ "$(cat "$C3.b") $(cat "$T3/system.reg") $(ls -A "$W3")$(stat -c %a "$D/theirs")" = "1 0 0 reg 400" ]' || { printf '%s\n' "$out3b"; ls -A "$W3"; }
ck "runner error reported as FAIL" 'printf "%s\n" "$out3" | grep -q "FAIL  runner error (rc=par_run.py)"'
Q4=$D/q4; C4=$D/counts4; mkdir -p "$Q4" "$D/w4"
printf '%s\0' "" "queued env" "ENV OK" sh -c '[ "$QUEUED_VAR" = 1 ] && [ -z "${LATER_VAR-}" ] && echo ENV OK' >"$Q4/00001"
env -0 QUEUED_VAR=1 >"$Q4/.00001.env"
out4=$(LATER_VAR=1 python3 -I tests/par_run.py --jobs 1 --queue "$Q4" --cwd "$D" --work "$D/w4" --counts "$C4")
ck "a queued test runs with the environment of its queueing" '[ "$(cat "$C4")" = "1 0 0" ]' || printf '%s\n' "$out4"
}

groups() {
D=$T
# 3. Grouping (sequential order) + pfx: shared prefix group + BRE markers + failure reporting + timeout kill
Q2=$D/q2; W2=$D/w2; L2=$D/logs2; C2=$D/counts2
mkdir -p "$Q2" "$W2" "$L2"
# Group order: step 1 writes, step 2 reads from shared prefix
printf '%s\0' "pfx:reg" "group step 1 (write)" "STEP1 OK" sh -c 'echo secret > "$TITANIA_PREFIX/persist.txt"; sleep 0.15; echo STEP1 OK' >"$Q2/00001"
printf '%s\0' "pfx:reg" "group step 2 (read)" "STEP2 OK" sh -c '[ "$(cat "$TITANIA_PREFIX/persist.txt" 2>/dev/null)" = secret ] && echo STEP2 OK' >"$Q2/00002"
# Non-pfx group: sequential order, fresh prefix per step
printf '%s\0' "seqgrp" "seq 1" "SEQ1 OK" sh -c 'echo 1 >> "$1/seq.log"; echo a > "$TITANIA_PREFIX/only1"; sleep 0.1; echo SEQ1 OK' sh "$D" >"$Q2/00003"
printf '%s\0' "seqgrp" "seq 2" "SEQ2 OK" sh -c 'echo 2 >> "$1/seq.log"; [ ! -e "$TITANIA_PREFIX/only1" ] && echo SEQ2 OK' sh "$D" >"$Q2/00004"
# BRE regex markers (exact run_tests.sh syntax)
printf '%s\0' "" "bre alternation" 'HOSTLIBS \(OK\|SKIP\)' sh -c 'echo "HOSTLIBS SKIP"' >"$Q2/00005"
printf '%s\0' "" "bre brackets" 'MessageBox \[CapA\]: ansi' sh -c 'echo "MessageBox [CapA]: ansi"' >"$Q2/00006"
# Failing test
printf '%s\0' "" "expected failure" "NEVER MATCHED" sh -c 'echo "diagnostic line"; exit 42' >"$Q2/00007"
# Timeout kills grandchild in process group
printf '%s\0' "" "timeout kills group" "NEVER" sh -c 'sleep "$2" & echo started > "$1/gc"; wait' sh "$D" "30.00$$" >"$Q2/00008"
sleeps() { grep -lazx "30[.]00$$" /proc/[0-9]*/cmdline 2>/dev/null; }   # (its pid is one of another PID namespace; no other sleep has this time)

out2=$(python3 -I tests/par_run.py --jobs 4 --queue "$Q2" --cwd "$D" --work "$W2" --nlog 4 --logs "$L2" --counts "$C2" --timeout 1)
rc2=$?
ck "par_run mixed batch exited 0" '[ "$rc2" = 0 ]'
ck "mixed batch counts 6 pass, 2 fail, nlog 12" '[ "$(cat "$C2")" = "6 2 12" ]' || { cat "$C2"; printf '%s\n' "$out2"; }
ck "non-pfx group ran in order 1 then 2" '[ "$(tr "\n" " " < "$D/seq.log")" = "1 2 " ]'
ck "failure output includes rc=42 and log path" 'printf "%s\n" "$out2" | grep -q "FAIL  expected failure (rc=42)" && printf "%s\n" "$out2" | grep -q "log: $L2/"'
ck "timeout reported rc=124" 'printf "%s\n" "$out2" | grep -q "FAIL  timeout kills group (rc=124)"'
sleep 0.1
ck "timed-out grandchild killed with process group" '[ -s "$D/gc" ] && [ -z "$(sleeps)" ]' || sleeps
sleep "30.00$$" & p=$!; for i in $(seq 100); do [ -z "$(sleeps)" ] || break; sleep 0.02; done
ck "a grandchild that is left would be seen" '[ -n "$(sleeps)" ]'; kill $p; wait $p 2>/dev/null
}

# 3a. An entry ends within par_run.LONG (here 0.5 s): one that does not is listed, and fails unless long_entries.txt has it; the waiting
# for a processor does not count (three that share one processor)
limit_setup() {
D=$T C=$T/counts
Q=$D/ql; mkdir "$Q"; busy='import time
while time.process_time() < 0.3: pass'
long='import sys; sys.path.insert(0, "tests"); import par_run; par_run.LONG = 0.5; par_run.long_entries = lambda: {"known one"}; par_run.main()'
}
limits() { limit_setup
printf '%s\0' "" "known one (it sleeps)" "OK" sh -c 'sleep 0.7; echo OK' >"$Q/1"
printf '%s\0' "" "new one (it sleeps)" "OK" sh -c 'sleep 0.7; echo OK' >"$Q/2"
printf '%s\0' "" "three on one (processor)" "OK" taskset -c "$(taskset -cp $$ | sed 's/.*: //; s/[-,].*//')" sh -c 'for i in 1 2 3; do python3 -I -c "$1" & done; wait; echo OK' sh "$busy" >"$Q/3"
j=$1
rm -f "$D/times"
out=$(python3 -I -c "$long" --jobs $j --queue "$Q" --cwd "$D" --work "$D/wl" --counts "$C.l" --times "$D/times")
ck "--jobs $j: a new long entry fails, a known one and one that waits for a processor do not" \
    '[ "$(cat "$C.l")" = "3 1 0" ] && [ "$(printf "%s\n" "$out" | grep -c "^  FAIL  new one (it sleeps): an entry ends within")" = 1 ]' || { cat "$C.l"; printf '%s\n' "$out"; }
ck "--jobs $j: the long entries are listed" '[ "$(printf "%s\n" "$out" | sed -n "s/^ *[0-9.]* s (.*)  //p" | sort | tr "\n" ,)" = "known one,new one," ]'
ck "--jobs $j: a line of times for each entry, with the processor time" '[ "$(cut -f4 "$D/times" | sort | uniq -c | awk "{ printf \$1 }")" = 111 ] && awk -F"\t" "/three/ { ok = \$3 >= 0.9 && \$2 >= 0.9 && \$1 < 0.5 } END { exit !ok }" "$D/times"' || cat "$D/times"
}

limit() { limits 3; }
limit_early() { limit_setup
# bug: the first look was after 5 s, so an entry that had computed on a busy processor before and waited then was too long
printf '%s\0' "" "sleeps" "OK" sh -c 'sleep 1.2; echo OK' >"$Q/1"
out=$(python3 -I -c 'import sys; sys.path.insert(0, "tests"); import par_run; look = par_run.queued
par_run.queued = lambda pid: print("looked") or look(pid); par_run.main()' --jobs 1 --queue "$Q" --cwd "$D" --work "$D/wl" --counts "$C.l")
ck "the waiting for a processor is looked at from the start, not from the limit on" '[ "$(printf "%s\n" "$out" | grep -c "^looked")" -ge 2 ]' || printf '%s\n' "$out"
}
limit1() {
limits 1
ck "the limit is 5 s; sleeping counts, waiting for a processor does not" 'python3 -I -c "import sys; sys.path.insert(0, \"tests\"); from par_run import *
assert LONG == 5 and unloaded(10, 1, {}) == 10 and unloaded(6, 1, {1: (1, 2), 2: (1, 4)}) == 3 and unloaded(6, 12, {1: (1, 2)}) == 2"'
ck "the waiting of Titania's clock threads does not count" 'python3 -I -c "import sys; sys.path.insert(0, \"tests\"); from par_run import queued
import os, threading; pid, name = os.getpid(), \"/proc/thread-self/comm\"; go, end = threading.Event(), threading.Event()
def clock(): open(name, \"w\").write(\"tt-kuser\"); go.set(); end.wait()
t = threading.Thread(target=clock); t.start(); go.wait(); seen = queued(pid); end.set(); assert list(seen) == [str(pid)], seen"'
ck "a thread name cut inside a character is no error of the runner (TTIME-8)" 'python3 -I -c "import sys; sys.path.insert(0, \"tests\"); from par_run import queued
import os; open(\"/proc/self/comm\", \"wb\").write(b\"fourteen bytes\\xc3\"); assert open(\"/proc/self/comm\", \"rb\").read()[-2:] == b\"\\xc3\\n\"
seen = queued(os.getpid()); assert list(seen) == [str(os.getpid())], seen"'
grep -v '^#' tests/long_entries.txt >"$D/long"
ck "tests/long_entries.txt names entries of run_tests.sh" \
    '! grep -vxF "$(grep -oE "(run|run_serial|run_dxvk) \"[^\"]*" tests/run_tests.sh | sed "s/^[^\"]*\"//; s/ (.*//")" "$D/long"'
# the entries that took 4 s or more when the limit came: never add a name here, split the entry
cat >"$D/first" <<'EOF'
Directory change notifications
Directory change notifications, changes by a native process
IP helper
Winsock follow-ups
Winsock robustness
anticheat
audit_vm_seh
comlocal
comlocal across architectures
crtext
crypt_bigfile
d7vk
dinput
dsound
fingerprint
kernelext
kernelext from a shell with LANG/LC_TIME=de_AT
kernelext tick-wrap
kernelext tp-waits
lutris tool
mci
mfengine playback
mfplat
mfplat source reader
mfsession playback
mfsession resume
midi
midi on FluidSynth
msgqueue send stress
msi
msxml
nvapi
prefix case
printing
process
process: Nt thread and job calls, thread memory and lifetime
process: SuspendThread in locks, regions and libc, initial contexts
propsys
redist dotnet48
redist gameinput
redist netcore
redist ui
redist webview2
regexe
regexe views
registry
remote_state_1440: a process that answers after 6 s is waited for
sec_crash_620
self_contained
services: SERVICE_AUTO_START services start once per boot, at the first session's, without StartService
shared
shared across architectures
shelldefaults
skeleton
steam tool
steambridge
sxs
test_audio_lock_faults_1440
test_distrust_unreadable_1440
test_fix_services_1440
test_fix_services_1440 early
test_fix_services_1440 last
test_fix_services_1440 look
test_fix_services_1440 old
test_fix_services_1440 on a full disk
test_fix_services_1440 quiet
test_fix_services_1440 up
test_ieframe_paint_1440
test_ldap_shared_1440
test_ldap_shared_1440 tls
test_opt_gdiplus_font_text_1440
test_opt_ws2_select_1440
test_p7f1_seq_fuzz_core_1440
test_p7f3_seq_fuzz_tail_1440
test_registry_save_1440
test_trace_budget_1440 late
test_user32_win_msg_1434
test_ws_channel_end_1440
test_ws_tls_duplex_1440
threads: another process's settings while its handle broker is busy
trayicon
trayicon slow bus
user32 resources, menus, accelerators, clipboard, SendNotifyMessage/SendMessageCallback across threads, RegisterHotKey/WM_HOTKEY
user32_docgaps
wave_1004_proc_oracle
wave_1208_conf_p0_timeouts
wave_1264_steam_svc_exit
wave_1379_conf_urlmon_net
wave_1392_h3e_core_scale
wic
winmm
wmvcore media
xaudio2
xaudio2 lifetime
xaudio2 xWMA and XMA2
xwindow
EOF
ck "tests/long_entries.txt has none but the names of its first day" '[ -s "$D/first" ] && ! grep -vxFf "$D/first" "$D/long"'
}

verdicts() {
D=$T
# 3c. The verdict: exit code, FAIL lines, crash, timeout, SKIP. Every case runs through run_tests.sh's own run() (serial)
# and par_run.py (parallel pool and serial tail), each must give the verdict in its name (old bug: only the marker counted)
mkdir -p "$D/q"
cat >"$D/cases" <<'EOF'
run "PASS plain" "T OK" sh -c 'echo T OK'
run "PASS expected code" "T OK" rc=7 sh -c 'echo T OK; exit 7'
run "PASS expected crash" "T OK" rc=139 prlimit --core=1 sh -c 'echo T OK; kill -SEGV $$'
run "PASS a line FAILED is no failed check" "FAILED 126" sh -c 'echo FAILED 126'
run "PASS E_FAIL is no failed check" "T OK" sh -c 'echo "hr: E_FAIL, x: FAILED(hr)"; echo T OK'
run "PASS skip marker allowed, not used" "T OK" skip="T SKIP" sh -c 'echo T OK'
run "FAIL no marker" "T OK" sh -c 'echo nothing'
run "FAIL code after OK" "T OK" sh -c 'echo T OK; exit 5'
run "FAIL crash after OK" "T OK" prlimit --core=1 sh -c 'echo T OK; kill -SEGV $$'
run "FAIL failed check and OK" "T OK" sh -c 'echo "FAIL line 12: x == y"; echo T OK'
run "FAIL [FAIL] and OK" "T OK" sh -c 'echo "[FAIL] x == y"; echo T OK'
run "FAIL name: FAIL and OK" "T OK" sh -c 'echo "unwind 0x12: FAIL"; echo T OK'
run "FAIL hang after OK" "T OK" sh -c 'echo T OK; exec sleep 4'
run "FAIL hang after OK, SIGTERM ignored" "T OK" sh -c 'trap "" TERM; echo T OK; exec sleep 4'
run "FAIL hang where 124 is expected" "T OK" rc=124 sh -c 'echo T OK; exec sleep 4'
run "FAIL success where a code is expected" "T OK" rc=7 sh -c 'echo T OK'
run "FAIL another code than the expected" "T OK" rc=7 sh -c 'echo T OK; exit 1'
run "FAIL skip not allowed" "T OK" sh -c 'echo "T SKIP (no device)"'
run "FAIL skip and code" "T OK" skip="T SKIP" sh -c 'echo "T SKIP (no device)"; exit 1'
run "FAIL skip and failed check" "T OK" skip="T SKIP" sh -c 'echo FAIL: x; echo "T SKIP (no device)"'
run "SKIP allowed" "T OK" skip="T SKIP" sh -c 'echo "T SKIP (no device)"'
EOF
nc=$(grep -c '^run ' "$D/cases")
(   # the runner's functions with this test's settings
    set +u; unset TITANIA_TEST_ONLY TITANIA_CI TT_QUIET_RUN
    eval "$(sed -n '/^par_serial_end() {/,/^# A private PipeWire server/p' tests/run_tests.sh | sed 's/timeout -k 10 /timeout -k 1 /')"
    PAR_ACTIVE=1 PAR_DIR=$D PAR_TAIL= PAR_QSEQ=0 PAR_GROUP= pass=0 fail=0 skip=0 skipped= T=$D RUN_TIMEOUT=1
    . "$D/cases"
    python3 -I tests/par_run.py --jobs 6 --queue "$D/q" --cwd "$D" --work "$D/w5" --counts "$D/n-pool" --timeout 1 >"$D/v-pool" &
    python3 -I tests/par_run.py --jobs 1 --queue "$D/q" --cwd "$D" --work "$D/w6" --counts "$D/n-tail" --timeout 1 >"$D/v-tail" &
    PAR_ACTIVE=0; . "$D/cases" >"$D/v-serial"
    echo "$pass $fail $skip" >"$D/n-serial"; printf '%s' "$skipped" >"$D/s-serial"
    wait
)
for m in serial pool tail; do
    ck "$m: $nc verdicts" '[ "$(grep -cE "^  (PASS|FAIL|SKIP)  " "$D/v-$m")" = "$nc" ]' || cat "$D/v-$m"
    ck "$m: every case has the verdict in its name" '! grep -E "^  (PASS|FAIL|SKIP)  " "$D/v-$m" | grep -qvE "^  (PASS|FAIL|SKIP)  \1 "' ||
        grep -E '^  (PASS|FAIL|SKIP)  ' "$D/v-$m" | grep -vE '^  (PASS|FAIL|SKIP)  \1 '
    ck "$m: a crash names its signal" 'grep -q "FAIL  FAIL crash after OK (rc=139): killed by SIGSEGV" "$D/v-$m"'
    ck "$m: a hang is called a timeout" 'grep -q "FAIL  FAIL hang after OK (rc=124): timeout" "$D/v-$m"'
    ck "$m: a skip has its reason" 'grep -q "SKIP  SKIP allowed (T SKIP (no device))" "$D/v-$m"'
done
ck "serial: 6 passed, 14 failed, 1 skipped" '[ "$(cat "$D/n-serial")" = "6 14 1" ]' || cat "$D/n-serial"
ck "serial: the skipped test is listed" 'grep -q "^ *SKIP allowed: T SKIP" "$D/s-serial"'
for m in pool tail; do
    ck "$m: 6 passed, 14 failed, then the skipped test" '[ "$(cat "$D/n-$m")" = "6 14 0
SKIP allowed: T SKIP (no device)" ]' || cat "$D/n-$m"
done
}

end() {
D=$T
# 3d. The end of the runner: the pool's results through _par_exec_queue, the summary with its list of skips, the exit code
mkdir -p "$D/e/q"
(
    set +u; unset TITANIA_TEST_ONLY TITANIA_CI TT_QUIET_RUN
    eval "$(sed -n '/^built() {/p; /^_par_exec_queue() {/,/^}/p; /^par_serial_end() {/,/^# A private PipeWire server/p' tests/run_tests.sh)"
    end=$(sed -n '/^\[ -n "$skipped" \] &&/,$p' tests/run_tests.sh)
    PAR_ACTIVE=1 PAR_TAIL= PAR_QSEQ=0 PAR_GROUP= PAR_DIR=$D/e PAR_RT= nlog=0 pass=0 fail=0 skip=0 skipped= T=$(realpath --relative-to=. "$D") B=$T
    run "ends well" "T OK" sh -c 'echo T OK'
    run "pool skip" "T OK" skip="T SKIP" sh -c 'echo T SKIP'
    _par_exec_queue "$D/e/q" 2 >/dev/null
    B=$D/b; mkdir "$B"; touch "$B/a.o" "$B/titania"; BUILT=$(built)
    (eval "$end") >"$D/v-end"; echo $? >"$D/rc-end"
    (echo x >"$B/a.o"; echo x >"$B/new.o"; eval "$end") >"$D/v-endbuilt"; echo $? >"$D/rc-endbuilt"; BUILT=$(built)
    (cannot_run "no server" "it did not start"; eval "$end") >"$D/v-endfail"; echo $? >"$D/rc-endfail"
)
# run lines below the last flush: the script's own end names them and fails (bug: queued, never run, nothing said)
mkdir -p "$D/u/q" "$D/u/s"
(
    set +u; unset TITANIA_TEST_ONLY TITANIA_CI TT_QUIET_RUN
    eval "$(sed -n '/^built() {/p; /^par_serial_end() {/,/^# A private PipeWire server/p' tests/run_tests.sh)"
    B=$D/u TT_JOBS=2 PAR_ACTIVE=1 PAR_TAIL= PAR_QSEQ=0 PAR_SSEQ=0 PAR_GROUP= PAR_DIR=$D/u nlog=0 pass=0 fail=0 skip=0 skipped=
    run "too late" "T OK" sh -c 'echo T OK'
    run_serial "too late too" "T OK" sh -c 'echo T OK'
    eval "$(sed -n '/^par_flush_serial$/,$p' tests/run_tests.sh | sed -n '/^\[ -z "$ran_wayland" \]/d; 2,$p')"
) >"$D/v-late"; echo $? >"$D/rc-late"
ck "end: tests queued after the last flush fail by name" 'grep -q "^  FAIL  too late: " "$D/v-late" && grep -q "^  FAIL  too late too: " "$D/v-late" && grep -qx "== 0 passed, 2 failed, 0 skipped" "$D/v-late" && [ "$(cat "$D/rc-late")" = 1 ]' || cat "$D/v-late"
ck "end: the pool's skip is counted" 'grep -qx "== 1 passed, 0 failed, 1 skipped" "$D/v-end"' || cat "$D/v-end"
ck "end: the pool's skip is listed" 'grep -q "^== skipped, not passed:" "$D/v-end" && grep -q "^ *pool skip: T SKIP" "$D/v-end"' || cat "$D/v-end"
ck "end: a skip is no failure (exit code 0)" '[ "$(cat "$D/rc-end")" = 0 ]'
ck "end: cannot_run counts as a failure" 'grep -qx "== 1 passed, 1 failed, 1 skipped" "$D/v-endfail"' || cat "$D/v-endfail"
ck "end: a test that writes objects into the build folder is a failure (STOOL-1)" '[ "$(cat "$D/rc-endbuilt")" = 1 ] && grep -qx "== 1 passed, 1 failed, 1 skipped" "$D/v-endbuilt" &&
    grep -q "^  FAIL  .*a test wrote into it, build again: a.o (.* new.o (.* 2 bytes) $" "$D/v-endbuilt"' || cat "$D/v-endbuilt"
ck "end: a failure ends the runner with 1" '[ "$(cat "$D/rc-endfail")" = 1 ]'
}

filter() {
D=$T
# 3e. TITANIA_TEST_ONLY: selected gives grep -E's answer for names written out, names with a variable and filters only grep
# understands (lines, "{"); want finds a tag by a name between its marks
cat >"$D/names" <<'EOF'
hello (CRT, printf, env, modules, exit code)
xaudio2 xWMA and XMA2 (FFmpeg: packet tables, play and loop regions, format checks)
cxxeh64 fh3 noexcept (a throw leaving a noexcept function terminates before unwinding)
no such test
EOF
for f in '^hello ' 'fh3 noexcept|XMA2' 'exit code\)$|loop{' 'fh3|loop{' '^cxx.*\bthrow\b|(no) such' "$(printf 'hello\nsuch')" 'nothing' 'zz_in_no_name'; do
    TITANIA_TEST_ONLY=$f sh -c 'eval "$(sed -n "/^# selected NAME/,/^# run name expected/p; /^picked() {/,/^have_dbus() {/{/^have_dbus/d;p}" tests/run_tests.sh)"
        while IFS= read -r n; do selected "$n" && printf "%s\n" "$n"; done <"$1/names" >"$1/sel"
        want xwma && echo xwma >>"$1/sel"; want tls && echo tls >>"$1/sel"; :' sh "$D"
    grep -E -- "$f" "$D/names" >"$D/sel-want"
    # (a tag is wanted when grep finds one of the names between its marks; "nothing" stands in the name of a tls entry)
    for t in xwma tls; do sed -n "/^ *#@ $t\$/,/^ *#@ $t\$/p" tests/run_tests.sh | sed -n 's/^ *run[_a-z]* "\([^"]*\)".*/\1/p' | grep -qE -- "$f" && echo $t; done >>"$D/sel-want"
    ck "TITANIA_TEST_ONLY='$f' selects what grep -E does" 'cmp -s "$D/sel" "$D/sel-want"' || diff "$D/sel" "$D/sel-want"
done
# bug: their dbus-run-session stood on the next line, so have_dbus said yes without asking
for f in 'on KWin (Provide' 'on KWin fallback'; do
    ck "TITANIA_TEST_ONLY='tray_activation_517 $f' asks for D-Bus" 'TITANIA_TEST_ONLY=$(printf %s "$f" | sed "s/(/[(]/") sh -c "$(sed -n "/^# selected NAME/,/^# run name expected/p; /^picked() {/,/^have_dbus() {/{/^have_dbus/d;p}" tests/run_tests.sh)
        want dbus"'
done
# regression: run_tests.sh unexports TITANIA_TEST_ONLY after its lock re-exec so tests never inherit a huge filter
ck "run_tests.sh keeps TITANIA_TEST_ONLY shell-local (not exported to tests)" '
    TITANIA_TEST_ONLY="^hello |$(printf "%070000d" 0)" sh -c "
        $(sed -n "/^_tt_only=/p; /^# selected NAME/,/^# run name expected/p" tests/run_tests.sh)
        selected \"hello (CRT, printf, env, modules, exit code)\" && ! env | grep -q ^TITANIA_TEST_ONLY="'
}

sandbox() {
D=$T
# 3f. tests/sandbox.sh: only the -w directory of the host is writable, the private ones are empty, no network, no buses, no
# compositor, no core dumps, the exit code comes back, what is left behind ends (the sleep would hold this pipe
# for 60 s). The same where a user may not mount (bwrap's own tmpfs) and without /run/user/<uid> (a container)
b=/mnt/build
net=$(readlink /proc/self/ns/net)
tree() {   # COMMAND beside a source tree of its own (an empty tmpfs over /mnt); each path but build breaks one rule of -w
    timeout -k 2 20 bwrap --dev-bind / / --tmpfs /mnt --ro-bind tests/sandbox.sh /mnt/tests/sandbox.sh --dir $b/sub --dir "/mnt/build y" --dir /mnt/src --symlink / /mnt/build-z "$@"
}
mkdir -p "$D/nomount"; printf '#!/bin/sh\nexit 1\n' >"$D/nomount/unshare"; chmod +x "$D/nomount/unshare"
sandboxed() {   # sandboxed NAME COMMAND...: COMMAND is what runs sandbox.sh
    n=$1; shift
    out=$(export WAYLAND_DISPLAY=w WAYLAND_SOCKET=9; tree "$@" /mnt/tests/sandbox.sh -w "$b" sh -c 'touch tests/sandbox-was-here 2>/dev/null && echo "the host is writable"; ls -A $(ls -d /tmp /dev/shm "/run/user/$(id -u)" 2>/dev/null) | grep -v ":$" | grep .
        awk "\$6 ~ /^rw/ && \$5 !~ \"^/(dev|proc|tmp|run/user)(/|\$)\" {print \"rw\", \$5}" /proc/self/mountinfo; [ "$(readlink /proc/self/ns/net)" != "$1" ] || echo "the network of the host"
        # (the kernel puts its own tunnel devices into every new network)
        find /run /var/run/ -type s 2>/dev/null | head -3; [ -r /etc/resolv.conf ] || echo "no resolv.conf"; [ ! -d "/run/user/$(id -u)" ] || touch "/run/user/$(id -u)/x" || echo "no runtime directory"
        [ "$(stat -f -c %T /sys/firmware/efi/efivars 2>/dev/null)" != efivarfs ] || echo "the EFI variables of the host"
        sed "1,2d; s/:.*//; s/ //g" /proc/net/dev | grep -vxE "tunl0|sit0|ip6tnl0|gre0|gretap0|erspan0|ip_vti0|ip6_vti0|ip6gre0"
        sleep 60 & echo "$TITANIA_PREFIX ${WAYLAND_DISPLAY-none} ${WAYLAND_SOCKET-none} $DBUS_SESSION_BUS_ADDRESS $DBUS_SYSTEM_BUS_ADDRESS core=$(prlimit --pid $$ --core -o SOFT --noheadings | tr -d " ")"; exit 7' sh "$net"); rc=$?
    ck "sandbox.sh$n: exit code 7" '[ $rc = 7 ]'
    ck "sandbox.sh$n: private, empty, read-only but for -w, no network" '[ "$out" = "rw $b
lo
/tmp/pfx none none unix:path=/nonexistent unix:path=/nonexistent core=1" ]' || printf '%s\n' "$out"
}
sandboxed "" sh
sandboxed " (no mount)" env "PATH=$D/nomount:$PATH" sh
sandboxed " (no /run/user/<uid>)" bwrap --dev-bind / / --tmpfs /run/user sh
sandboxed " (no mount, no /run/user/<uid>)" bwrap --dev-bind / / --tmpfs /run/user --setenv PATH "$D/nomount:$PATH" sh
ln -s "$HOME" "$D/home"
for w in "" relative "/a b" /tmp/x / // "$HOME" /run /run/user /dev //tmp "$PWD" "${PWD%/*}" "$PWD/tests" "$PWD/src" "$PWD/build/../src" /mnt/../.. /no-such-directory "$D/home" /proc/self/cwd \
         /etc /usr "$PWD/build/../.." "$(git rev-parse --path-format=absolute --git-common-dir)"; do
    timeout -k 2 5 sh tests/sandbox.sh -w ${w:+"$w"} 2>"$D/w-err"; rc=$?
    ck "sandbox.sh -w '$w': refused with its message" '[ $rc = 125 ] && grep -qF "sandbox.sh: -w '"'$w'"':" "$D/w-err"' || cat "$D/w-err"
done
for w in /mnt "/mnt/build y" /mnt/src /mnt/build/sub /mnt/build/../src /mnt/build-z mnt/build; do
    tree --chdir / sh /mnt/tests/sandbox.sh -w "$w" true 2>"$D/w-err"; rc=$?
    ck "sandbox.sh -w '$w' (there, but not allowed): refused with its message" '[ $rc = 125 ] && grep -qF "sandbox.sh: -w '"'$w'"':" "$D/w-err"' || cat "$D/w-err"
done
for c in "" --version; do
    timeout -k 2 5 sh tests/sandbox.sh ${c:+"$c"} >/dev/null 2>"$D/w-err"; rc=$?
    ck "sandbox.sh with '$c' for COMMAND: refused" '[ $rc = 125 ] && grep -qF "sandbox.sh: no COMMAND: '"'$c'"'" "$D/w-err"' || cat "$D/w-err"
done
r=/run/media/u/tree
out=$(timeout -k 2 10 bwrap --dev-bind / / --tmpfs /run --ro-bind tests $r/tests --dir $r/build --ro-bind /usr/bin/env /run/current-system/env sh $r/tests/sandbox.sh -w $r/build sh -c "touch $r/build/x && ls $r $r/build && ! touch $r/x 2>/dev/null && /run/current-system/env echo program" 2>&1); rc=$?
ck "sandbox.sh in a source tree below /run/media, with a program of /run/current-system" '[ $rc = 0 ] && [ "$(printf "%s\n" "$out" | tr "\n" "|")" = "$r:|build|tests||$r/build:|x|program|" ]' || printf '%s\n' "$rc $out"
timeout -k 2 10 unshare -Ur sh -c 'echo 0 >/proc/sys/user/max_net_namespaces && ! unshare -Urn true 2>/dev/null && { sh tests/sandbox.sh true; [ $? = 125 ]; }' 2>/dev/null
ck "sandbox.sh where no network namespace can be made: 125" '[ $? = 0 ]'
icmp='import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)'
ck "sandbox.sh: a program may send ICMP echo requests, as on the host" '! unshare -Urmn mount -t tmpfs tmpfs /tmp 2>/dev/null || timeout -k 2 5 sh tests/sandbox.sh python3 -I -c "$icmp"'
cp "$D/nomount/unshare" "$D/nomount/bwrap"   # (without mounts of its own, which would hide this /tmp)
PATH=$D/nomount:$PATH timeout -k 2 5 sh tests/sandbox.sh true; rc=$?
ck "sandbox.sh: a sandbox that cannot be made is 125, not the command's exit code" '[ $rc = 125 ]'
# 3g. A test that ends by a signal leaves no core dump (bug: 5 s for each of them, 25 s in one test)
ck "run_tests.sh: tests start without core dumps" '[ "$(prlimit --core=unlimited: sh -c "$(grep "^prlimit --pid" tests/run_tests.sh)
    exec prlimit --core -o SOFT --noheadings" | tr -d " ")" = 1 ]'
}

# What the next ones share: a source tree for a stand-in of run_tests.sh, a bus, an account, the scripts that ask for a sandbox
standin() {
D=$T
S=$D/standin; mkdir -p "$S/tests" "$D/rt" "$D/rt-bus"
python3 -I -c 'import socket, sys; socket.socket(socket.AF_UNIX).bind(sys.argv[1])' "$D/rt-bus/bus"
home=$(getent passwd "$(id -u)" | cut -d: -f6)
account() { printf '%s:x:%s:%s::%s:/bin/sh\n' "$1" "$(id -u)" "$(id -g)" "$2" >"$D/passwd"; }   # NAME HOME: /etc/passwd with only this account
etc_passwd="--ro-bind $D/passwd $(realpath /etc/passwd)"
box="bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /run --bind $D $D --setenv XDG_RUNTIME_DIR $D/rt --unsetenv DBUS_SESSION_BUS_ADDRESS"   # what the runner asks for
# (what an emptied /run lacks beside those stand-ins: udev's data, and resolv.conf if it is there)
etc_run="--dir /run/udev/data"; resolv=$(realpath -m /etc/resolv.conf); echo "nameserver 127.0.0.1" >"$D/resolv"; case $resolv in /run/*) etc_run="$etc_run --ro-bind $D/resolv $resolv" ;; esac
asks=$(ls tests/*.sh tests/comlocal_fuzz.py tests/dirwatch_ext.py tests/sd_xattr.py | grep -vxE 'tests/(sandbox|in_sandbox|par_runner_test|run_tests|cxxeh64_build|crypt32_fixtures)\.sh')
}

start() {
standin
# 3h. run_tests.sh starts nothing for an argument (bug: `--help` started the suite) and nothing outside a sandbox: the real
# script up to its list, which is one line here that says so
{ sed '/^nlog=0$/,$d' tests/run_tests.sh; echo 'echo "THE LIST STARTS"'; } >"$S/tests/run_tests.sh"; command cp tests/in_sandbox.sh "$S/tests/"
starts() {   # starts WANT-RC WANT-TEXT NAME COMMAND...: the exit code, a line of the output; whether the list starts: only if WANT-TEXT says so
    want=$1 text=$2 n=$3; shift 3; command rm -rf "$S/build"
    out=$(env -u TITANIA_TEST_NO_SANDBOX "$@" 2>&1); rc=$?
    ck "run_tests.sh $n: exit code $want" '[ $rc = "$want" ]' || printf '%s\n' "$out" | head -5
    ck "run_tests.sh $n: says $text" 'printf "%s\n" "$out" | grep -qF -- "$text"' || printf '%s\n' "$out" | head -5
    [ "$text" = "THE LIST STARTS" ] || ck "run_tests.sh $n: starts nothing, makes nothing" '[ ! -e "$S/build" ] && ! printf "%s\n" "$out" | grep -q "THE LIST STARTS"'
}
for a in --help -h; do starts 0 "TITANIA_TEST_ONLY=regex" "$a" $box sh "$S/tests/run_tests.sh" $a; done
for a in --list sync ../../build32 ""; do starts 2 "TITANIA_TEST_ONLY=regex" "with '$a'" $box sh "$S/tests/run_tests.sh" "$a"; done
starts 0 "THE LIST STARTS" "in a sandbox" $box sh "$S/tests/run_tests.sh"
starts 0 "THE LIST STARTS" "in tests/sandbox.sh" sh tests/sandbox.sh sh -c 'mkdir -p /tmp/r/tests && command cp tests/in_sandbox.sh /tmp/r/tests/ && printf "%s\n" "$1" >/tmp/r/tests/run_tests.sh && sh /tmp/r/tests/run_tests.sh' sh "$(cat "$S/tests/run_tests.sh")"
starts 2 "tests/sandbox.sh -w" "where / is writable" bwrap --ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin --symlink usr/lib /lib \
    --symlink usr/lib64 /lib64 --dev /dev --proc /proc --bind "$D" "$D" --setenv XDG_RUNTIME_DIR "$D/rt" sh "$S/tests/run_tests.sh"
starts 2 "tests/sandbox.sh -w" "where the home directory is writable" $box --tmpfs "$home" --setenv HOME /nonexistent sh "$S/tests/run_tests.sh"
for n in 'r&d' 'John Doe' 'CORP\timon' "o'neil"; do
    account "$n" "$home"
    starts 2 "tests/sandbox.sh -w" "where the home directory of the account $n is writable" $box $etc_passwd --tmpfs "$home" --setenv HOME /nonexistent sh "$S/tests/run_tests.sh"
done
echo "x:x:1:1::/:/bin/sh" >"$D/passwd"; : >"$D/empty"; getent=$(realpath "$(command -v getent)")
starts 2 "tests/sandbox.sh -w" "where the user has no account" $box $etc_passwd --tmpfs "$home" sh "$S/tests/run_tests.sh"
starts 2 "tests/sandbox.sh -w" "where getent does not run" $box --ro-bind "$D/empty" "$getent" --tmpfs "$home" sh "$S/tests/run_tests.sh"
starts 2 "tests/sandbox.sh -w" "beside the user's session" $box --setenv XDG_RUNTIME_DIR "$D/rt-bus" sh "$S/tests/run_tests.sh"
starts 2 "tests/sandbox.sh -w" "beside the user's session bus, found by its address" $box --setenv DBUS_SESSION_BUS_ADDRESS "unix:path=$D/rt-bus/bus,guid=1" sh "$S/tests/run_tests.sh"
for a in "unix:abstract=/tmp/dbus-1" "unix:path=/nonexistent,guid=1;unix:path=$D/rt-bus/bus" "unix:guid=1,path=$D/rt-bus/bus" "unix:path=$D/rt%2dbus/bus"; do
    starts 2 "tests/sandbox.sh -w" "beside the bus $a" $box --setenv DBUS_SESSION_BUS_ADDRESS "$a" sh "$S/tests/run_tests.sh"
done
starts 2 "tests/sandbox.sh -w" "beside the session in /run/user, XDG_RUNTIME_DIR elsewhere" $box --tmpfs /run --bind "$D/rt-bus" "/run/user/$(id -u)" sh "$S/tests/run_tests.sh"
starts 0 "THE LIST STARTS" "with the address of a bus that is out of reach" $box --setenv DBUS_SESSION_BUS_ADDRESS "unix:path=/nonexistent/bus,guid=1" sh "$S/tests/run_tests.sh"
starts 0 "THE LIST STARTS" "where the home directory is writable, on purpose" $box --tmpfs "$home" --setenv TITANIA_TEST_NO_SANDBOX 1 sh "$S/tests/run_tests.sh"
# What scripts and runs that were killed left in the build directory goes at the next start: only their names, only when an hour
# old, not what KEEP=1 keeps, not a prefix in use
command rm -rf "$S/build"; mkdir -p "$S/build/left-test.aaaaaa/pfx" "$S/build/left-test.bbbbbb" "$S/build/backup.aaaaaa" "$S/build/left-test.keep"
mkdir -p "$S/build/left-test.closed/pfx/x" "$S/build/left-test.iskept" "$S/build/left-test.in-use/a b/services" "$S/build/left-test.unused/a b/services"; echo 'T=$(mktemp -d "$B/left-test.XXXXXX")' >"$S/tests/left.sh"
TITANIA_TEST_NO_SANDBOX=1 KEEP=1 sh -c '. tests/in_sandbox.sh; rm_prefixes /no/runtime "$@"' sh "$S/build/left-test.iskept" "$S/build/no-such-folder"
ck "KEEP=1 keeps a script's folders" '[ -d "$S/build/left-test.iskept" ] && [ ! -e "$S/build/no-such-folder" ]'
chmod 0 "$S/build/left-test.closed/pfx/x"; chmod 500 "$S/build/left-test.closed/pfx"; : >"$S/build/left-test.unused/a b/services/svchost.lock"
exec 5>"$S/build/left-test.in-use/a b/services/svchost.lock"; flock -s 5
for n in left-test.aaaaaa left-test.closed left-test.iskept left-test.in-use left-test.unused left-test.keep backup.aaaaaa; do touch -d "2 hours ago" "$S/build/$n"; done
out=$($box sh "$S/tests/run_tests.sh" 2>&1); exec 5>&-
ck "run_tests.sh deletes what a killed script left" '[ "$(ls "$S/build" | tr "\n" " ")" = "backup.aaaaaa left-test.bbbbbb left-test.in-use left-test.iskept left-test.keep test-logs " ] && [ -z "$(printf "%s\n" "$out" | grep -i "denied")" ]' || { printf '%s\n' "$out"; ls "$S/build"; }
# the prefix each entry of the pool gets a copy of (bug: hello.exe ends with 7, that removed it: each entry made a prefix, 0.5 s)
{ sed '/^selected()/,$d; /^# selected NAME/,$d' tests/run_tests.sh; echo 'ls "$PAR_DIR/template"'; } >"$S/tests/run_tests.sh"; mkdir -p "$S/build/tests"
printf '%s\n' '#!/bin/sh' '[ "$1" != hello.exe ] || { mkdir -p "$TITANIA_PREFIX"; echo hive >"$TITANIA_PREFIX/system.reg"; exit 7; }' >"$S/build/titania"; chmod +x "$S/build/titania"
ck "the pool has a prefix to copy" '[ "$($box --tmpfs /tmp --bind "$D" "$D" --setenv TITANIA_TEST_JOBS 2 sh "$S/tests/run_tests.sh" 2>&1)" = system.reg ]'
ck "the workflow starts run_tests.sh without a sandbox on purpose" 'grep -q "^u env TITANIA_CI=1 TITANIA_TEST_NO_SANDBOX=1 " .github/ci/run-check.sh'
}

refuse() {
standin
# 3i. Every other script that starts Titania asks the same question (tests/in_sandbox.sh) before it does anything (bugs NOSBX-1 to
# -9: they ran test programs, Microsoft's installers and real programs with the user's files writable). They are started here in a
# sandbox whose home directory is writable but empty, in a tree without a runtime. Not theirs: what builds or only makes the sandbox
mkdir -p "$D/tree"
out=$(env -u TITANIA_TEST_NO_SANDBOX timeout -k 2 100 $box --tmpfs "$home" --ro-bind tests "$D/tree/tests" --unshare-net --unshare-pid --die-with-parent --chdir "$D/tree" sh -c '
    for f; do case $f in *.py) r="python3 -I" ;; *) r=sh ;; esac
        o=$(timeout -k 1 2 $r $f build x y 2>&1 </dev/null); rc=$?; case $rc:$o in "2:${f##*/}: not in a sandbox ("*"nothing started"*"tests/sandbox.sh -w "*) echo "asks $f" ;; *) echo "$f: exit code $rc" ;; esac
    done; ls -A' sh $asks 2>&1)
ck "the scripts that start Titania ask for a sandbox first" '[ "$(printf "%s\n" "$out" | grep -v "^asks ")" = tests ] && [ "$(printf "%s\n" "$out" | grep -c "^asks ")" -ge 50 ]' || printf '%s\n' "$out" | grep -v '^asks '
ck "the CI smoke job starts its script without a sandbox on purpose" 'grep -q "^  TITANIA_TEST_NO_SANDBOX: 1 " .github/workflows/ci.yml'
bare=$(for f in $asks; do sed -n '/^#/!q; p' $f | grep -HnE --label=$f "(^# +|: |\. |, )tests/${f##*/}( |$)"; done)
ck "no script's head names a call without the sandbox" '[ -z "$bare" ]' || printf '%s\n' "$bare" | cut -c1-150
ck "no document starts a test program or real programs without a sandbox" '! grep -rnE "(^|&& |\`)build(32)?/titania build" README.md docs && ! grep -rn "TITANIA_TEST_NO_SANDBOX=1 [a-z]" README.md docs'
# diff_run.py runs a program below a runtime only in tests/sandbox.sh
printf '%s\n' '#!/bin/sh' 'awk "\$5 == \"/\" {print \"root\", substr(\$6, 1, 2)}" /proc/self/mountinfo | tail -1; echo "$PWD $TITANIA_PREFIX $TITANIA_STRICT"' >"$D/rt.sh"; chmod +x "$D/rt.sh"
timeout -k 2 20 bwrap --dev-bind / / --bind "$D" /mnt python3 -I tests/seq_fuzz/diff_run.py --runner /mnt/rt.sh --exe none.exe >"$D/dr" 2>&1   # (it prints what the stand-in says, which is no trace)
timeout -k 2 20 bwrap --dev-bind / / --bind "$D" /mnt python3 -I tests/seq_fuzz/diff_run.py --exe /mnt/rt.sh >"$D/dr2" 2>&1
ck "diff_run.py: a program without a runtime runs there too" '[ "$(grep -A1 "^stdout=" "$D/dr2" | tr "\n" "|")" = "stdout=root ro|/tmp /tmp/pfx 1|" ]' || cat "$D/dr2"
ck "diff_run.py: the runtime runs in the sandbox" '[ "$(grep -A1 "^stdout=" "$D/dr" | tr "\n" "|")" = "stdout=root ro|/tmp /tmp/pfx 1|" ]' || cat "$D/dr"
}

corpus_sh() {
standin
# gen/corpus.sh makes its own sandbox: only the prefix copy and the logs are writable
mkdir -p "$D/cx/pfx/drive_c/Program Files/Python314" "$D/cx/bin" "$D/cx/home/.local/share/titania/default/drive_c" "$D/cx/home/drive_c" "$D/cx/user/.local/share/titania/default/drive_c" "$D/cx/user/drive_c" "$D/cx/share/titania/default/drive_c" "$D/cx/bound" "$D/cx/drive_c" "$D/cx/other"
ln -s /mnt/user/.local/share/titania/default "$D/cx/link"
account user /mnt/user
printf '%s\n' '#!/bin/sh' 'touch here "$TITANIA_PREFIX/there" && echo "prefix writable"' \
    'awk "\$6 ~ /^rw/ && \$5 !~ \"^/(dev|proc|tmp|run/user)(/|\$)\" {print \"rw\", \$5}" /proc/self/mountinfo; sed "1,2d; s/:.*//; s/ //g" /proc/net/dev | grep -x "lo\|[ew].*"; find /run -type s; [ -r /etc/resolv.conf ] || echo "no resolv.conf"; [ -d /run/udev/data ] || echo "no udev data"' >"$D/cx/bin/rt"
printf '%s\n' '#!/bin/sh' 'exec python3 -I -c "import os, socket, time; socket.socket(socket.AF_UNIX).bind(os.environ[\"XDG_RUNTIME_DIR\"] + \"/tt-corpus\"); time.sleep(20)"' >"$D/cx/bin/weston"
chmod +x "$D/cx/bin/rt" "$D/cx/bin/weston"
# (the outer sandbox has $D on /mnt: /tmp is private in both)
corpus() {   # corpus PREFIX RUN-NAME [HOME]
    timeout -k 2 20 bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --bind "$D/rt-bus" "/run/user/$(id -u)" --bind "$D/rt-bus" /run/dbus --bind "$D/cx" /mnt \
        --bind "$D/cx/user/.local/share/titania/default" /mnt/bound $etc_passwd $etc_run --unshare-net --unshare-pid --die-with-parent --setenv PATH "/mnt/bin:$PATH" \
        ${3---setenv HOME /mnt/home} --setenv TITANIA /mnt/bin/rt --setenv CORPUS /mnt --setenv ONLY python --setenv XDG_DATA_HOME /mnt/share --setenv TITANIA_PREFIX "$1" sh gen/corpus.sh "$2" 2>&1
}
out=$(corpus /mnt/pfx a); rc=$?
ck "corpus.sh runs its programs with only the prefix and the logs writable, without network" '[ $rc = 0 ] && [ "$(grep -v "^$" "$D/cx/logs/a/python.log" | sort | tr "\n" "|")" = "exit=0|lo|prefix writable|rw /mnt/logs/a|rw /mnt/pfx|" ]' ||
    { printf '%s\n' "$out"; cat "$D/cx/logs/a/python.log"; }
u=/mnt/user/.local/share/titania
for a in "/mnt/home/.local/share/titania/default b" "/mnt/no b" "/mnt/pfx ../x" "/mnt/pfx --help" "/mnt/bound b" "/mnt/link b" "/mnt/user b" "/mnt b" "/mnt/home b" "$u/../titania/default/ b" \
         "$u/default b|--unsetenv HOME" "$u/default b|--setenv HOME /mnt/other" "/mnt/bound b|--unsetenv HOME" "/mnt/user b|--setenv HOME /mnt/other" "$u/default b|--setenv HOME relative"; do
    h=${a#*|}; [ "$h" != "$a" ] || h="--setenv HOME /mnt/home"; out=$(corpus ${a%|*} "$h"); rc=$?; ck "corpus.sh with '$a': refused, nothing started" '[ $rc = 2 ] && [ "$(ls "$D/cx/logs")" = a ]' || printf '%s\n' "$out" | tail -3
done
for n in 'r&d' 'John Doe' 'CORP\timon' "o'neil"; do
    account "$n" /mnt/user; out=$(corpus $u/default b "--unsetenv HOME"); rc=$?
    ck "corpus.sh with the prefix of the account $n, HOME unset: refused, nothing started" '[ $rc = 2 ] && [ "$(ls "$D/cx/logs")" = a ]' || printf '%s\n' "$out" | tail -3
done
echo "x:x:1:1::/:/bin/sh" >"$D/passwd"; out=$(corpus /mnt/pfx b); rc=$?
ck "corpus.sh for a user without an account: refused, nothing started" '[ $rc = 2 ] && [ "$(ls "$D/cx/logs")" = a ]' || printf '%s\n' "$out" | tail -3
ck "no script makes shell text of the account's name" '! grep -nE "eval.*(id -un|whoami|USER|LOGNAME)" $(find tests gen -name "*.sh" ! -name par_runner_test.sh)'
}

sockets() {
standin
net=$(readlink /proc/self/ns/net)
# 3j. The two tests that compare counts of all sockets have a network of their own (bug: with -jN other tests' sockets came between)
printf 'readlink /proc/self/ns/net; sed "1,2d; s/:.*//; s/ //g" /proc/net/dev | grep -x lo; cat /sys/class/net/lo/flags 2>/dev/null; echo "arguments $*"\n' >"$D/net.sh"
for m in tables nodiag; do
    out=$(TITANIA_TEST_NO_SANDBOX=1 timeout -k 2 10 sh tests/live_lists.sh $m /bin/sh "$D/net.sh" 2>&1)
    ck "live_lists.sh $m: in a network of its own" '[ "$(printf "%s\n" "$out" | tail -1)" = "arguments tables" ] && ! printf "%s\n" "$out" | grep -qF "$net"' || printf '%s\n' "$out"
    ck "run_tests.sh starts that test through live_lists.sh $m" 'grep -q "^run \"test_live_lists_1440 tables.*live_lists.sh $m " tests/run_tests.sh'
done

# run_san.sh and run_oracle.py have a bwrap of their own: no socket of the user's session (NOSBX-10) or of the host's services (NOSBX-12)
# is reachable there, nor the network
mkdir -p "$D/san/tests/san" "$D/san/build-ubsan" "$D/san/build" "$D/oh" "$D/gcc"; command cp tests/san/run_san.sh "$D/san/tests/san/"; command cp tests/sandbox.sh "$D/san/tests/"; command cp -r tests/win_oracle "$D/san/tests/"
printf '%s\n' '#!/bin/sh' 'find /run -type s; [ -r /etc/resolv.conf ] || echo "no resolv.conf"; [ -d /run/udev/data ] || echo "no udev data"; sed "1,2d; s/:.*//; s/ //g" /proc/net/dev | grep -x "lo\|[ew].*"; echo END' >"$D/san/tests/run_tests.sh"
command cp "$D/san/tests/run_tests.sh" "$D/san/build-ubsan/titania"; chmod +x "$D/san/tests/run_tests.sh" "$D/san/build-ubsan/titania"
beside() { timeout -k 2 30 bwrap --dev-bind / / --tmpfs /run --bind "$D/rt-bus" "/run/user/$(id -u)" --bind "$D/rt-bus" /run/dbus $etc_run --bind "$D" /mnt "$@" 2>&1; }   # COMMAND beside a stand-in for the user's session
out=$(beside sh /mnt/san/tests/san/run_san.sh ubsan)
ck "run_san.sh: no session, no network" '[ "$(tr "\n" "|" <"$D/san/build-ubsan/san-out/run.log")" = "lo|END|" ]' || { printf '%s\n' "$out"; cat "$D/san/build-ubsan/san-out/run.log"; }
printf '%s\n' '#!/bin/sh' 'while [ "$1" != -o ]; do shift; done; echo program >"$2"' >"$D/gcc/x86_64-w64-mingw32-gcc"
printf '%s\n' '#!/bin/sh' "[ \"\$(sh /mnt/san/tests/run_tests.sh | tr '\\n' '|')\" = 'lo|END|' ] && exit 44; exit 45" >"$D/san/build/titania"; chmod +x "$D/gcc/x86_64-w64-mingw32-gcc" "$D/san/build/titania"
out=$(beside --setenv HOME /mnt/oh --setenv PATH "/mnt/gcc:$PATH" python3 -I /mnt/san/tests/win_oracle/run_oracle.py --arch x64)
ck "run_oracle.py: no session, no network" 'printf "%s\n" "$out" | grep -q "oracle exited rc=44"' || printf '%s\n' "$out" | tail -5
# A build directory that does not exist (NOSBX-11: /vcredist-prefix and /redist-dx-prefix went to rm -rf). In a root of its own,
# where these folders exist, side by side
set -- $(grep -lE 'rm -rf' $asks); dirs=$(grep -ohE 'pwd\)/[A-Za-z0-9_-]+' "$@" | sed 's/.*)//' | grep -vx /titania | sort -u)
out=$(timeout -k 2 100 bwrap --ro-bind /usr /usr --ro-bind /etc /etc --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 --dev /dev --proc /proc --tmpfs /tmp \
    --ro-bind tests /t/tests --dir /t/no32 --symlink /usr/bin/true /t/no32/titania --symlink /usr/bin/true /titania --unshare-net --unshare-pid --die-with-parent --chdir /t --setenv HOME /nonexistent --setenv TITANIA_TEST_NO_SANDBOX 1 \
    --setenv TITANIA_TEST_DIRECTX_REDIST /etc/passwd sh -c 'dirs=$1; shift; for d in $dirs; do mkdir -p "$d/keep"; done
    for f; do timeout -k 1 2 sh "$f" no >/dev/null 2>&1 </dev/null & done; wait; for d in $dirs; do [ -d "$d/keep" ] || echo "$d deleted"; done; echo END' sh "$dirs" "$@" 2>&1)
ck "no script deletes a folder of / when its build directory is missing" '[ "$out" = END ]' || printf '%s\n' "$out" | head -8

# rm_prefixes: a prefix's svchost writes to it for some seconds after the last program. It is ended first (bug: rm failed at the end of a
# script and left the prefix, thousands of files, in build/)
printf '%s\n' '#!/bin/sh' '[ "$1" = --kill-prefix ] && echo "ends ${2##*/}" >>"${0%/*}/ended" && kill "$(cat "$2/pid")"' >"$D/kill-rt"; chmod +x "$D/kill-rt"
TITANIA_TEST_NO_SANDBOX=1 sh -c '. tests/in_sandbox.sh; mkdir -p "$1/a b/services" "$1/idle/services" "$1/shm"; : >"$1/idle/services/svchost.lock"
    exec 4>"$1/a b/services/svchost.lock"; flock -s 4; { while :; do mkdir -p "$1/a b/x" && : >"$1/a b/x/$((i=i+1))"; done; } 2>/dev/null & echo $! >"$1/a b/pid"; exec 4>&-
    until [ -e "$1/a b/x/1" ]; do sleep 0.02; done; rm_prefixes "$2" "$1" "$1/shm"; rc=$?; sleep 0.1; ls -A "$1" 2>/dev/null; kill $(jobs -p) 2>/dev/null; exit $rc' sh "$D/rmp" "$D/kill-rt" >"$D/rmp.out" 2>&1; rc=$?
ck "rm_prefixes ends the session of each prefix in use, then deletes" '[ $rc = 0 ] && [ ! -s "$D/rmp.out" ] && [ "$(cat "$D/ended")" = "ends a b" ]' || cat "$D/rmp.out" "$D/ended"
plain=$(grep -lE 'mktemp -d "(\$\(cd )?"?\$B' $asks | xargs grep -lE '(TITANIA_PREFIX|HOME)=' | xargs grep -L 'rm_prefixes "')
ck "every script with prefixes in the build directory deletes them with rm_prefixes" '[ -z "$plain" ]' || printf '%s\n' "$plain"
}

makefile() {
D=$T
# 4. Makefile TEST_JOBS: -jN (bare -j: JOBS), TEST_JOBS or TITANIA_TEST_JOBS win, else serial (JOBS alone: build only)
printf 'include Makefile\n_print:\n\t@echo "$(TEST_JOBS)"\n' >"$D/mk"
mj() { env -u TITANIA_TEST_JOBS -u TEST_JOBS -u MAKEFLAGS -u MAKELEVEL -u MFLAGS "$@" --no-print-directory -f "$D/mk" _print; }
ck "Makefile default: serial" '[ "$(mj make)" = 1 ]'
ck "Makefile -j1: 1" '[ "$(mj make -j1)" = 1 ]'
ck "Makefile -j4: 4" '[ "$(mj make -j4)" = 4 ]'
ck "Makefile -j JOBS=3: 3" '[ "$(mj make -j JOBS=3)" = 3 ]'
ck "Makefile JOBS=3: serial" '[ "$(mj make JOBS=3)" = 1 ]'
ck "Makefile -j4 TEST_JOBS=1: 1" '[ "$(mj make -j4 TEST_JOBS=1)" = 1 ]'
ck "Makefile TITANIA_TEST_JOBS=5 in the environment: 5" '[ "$(mj TITANIA_TEST_JOBS=5 make -j4)" = 5 ]'
}

affected_map() {
# 5a. tests/affected.py runner/map/source scans (run/run_serial, picked, affected.map, markers, unused tests)
py_chk=$(python3 -I - <<'EOF'
import glob, re, sys
sys.path.insert(0, 'tests')
import affected as a
txt = a.read('tests/run_tests.sh')
ents, _ = a.parse_runner(txt)
names = {e['name'] for e in ents}
assert any(n.startswith('sync (') for n in names), 'sync (run_serial) missing'
assert any(n.startswith('kernelext (') for n in names), 'kernelext (run_serial) missing'
assert any(n.startswith('parallel test runner pool (') for n in names), 'parallel test runner missing'
assert any(n.startswith('mfsession resume') for n in names), 'mfsession resume (run_serial) missing'
# bug: "clipboard across processes on a seat" ran without its server: its setup's picked had only the name's start
short = [n for n in re.findall(r'picked "([^"$]+)"', txt) if n not in names]
assert not short, f'picked with a name no run line has: {short}'
# bug NETST-5: 690 places of the map named tests that no run line has ("sockasync" for "async sockets"): each alternative selects one
def alternatives(p):
    if '(' not in p: return set(p.split('|')) if '|' in p else (p,)
    m = re.search(r'\(([^()]*)\)(\??)', p.replace('\\(', '\1').replace('\\)', '\2'))
    if not m: return set(p.split('|'))
    q = m.string
    return {x for w in m[1].split('|') + [''] * bool(m[2]) for x in alternatives((q[:m.start()] + w + q[m.end():]).replace('\1', '\\(').replace('\2', '\\)'))}
all_names = '\n'.join(sorted(names)); nothing = {}
for glob_, act, n in a.load_map():
    for p in alternatives(act.lstrip('+')) if act not in ('FULL', 'NONE') else (): nothing.setdefault(p, []).append(n)
words = {'^%s\\b' % re.match(r'\w*', n)[0] for n in names}   # (most patterns are one of these: no search through all names)
nothing = {p: ns[:3] for p, ns in nothing.items() if p not in words and not re.search(p, all_names, re.M)}
assert not nothing, f'tests/affected.map names tests that no run line has (pattern: lines): {nothing}'
# a marker that accepts SKIP makes a skip a pass
assert not (bad := re.findall(r'\n *run\w* "(?:[^"\\]|\\.)*" "[^"]*SKIP[^"]*"', txt)), f'marker accepts SKIP: {bad}'
# `! command` as a statement never fails under set -e
assert not (bad := re.findall(r'\n *! (?!.*(?:&&|\|\|)).*', txt)), f'"! command" never fails under set -e: {bad}'
# a program that prints its FAIL verdict and ends with 0 (bug: files, vkinfo)
for f in glob.glob('tests/*.c') + glob.glob('tests/*.cpp'):
    bad = re.findall(r'printf\([^\n]*\? "[^"\n]* OK[^"\n]*" : "[^"\n]*FAIL[^"\n]*"\);\s*return 0;', a.read(f))
    assert not bad, f'{f}: prints FAIL, returns 0: {bad}'
# every test program is started by the runner or a script it runs (bug: ntdll_file_hooks was built and never run)
NOT_RUN = {'bench': 'benchmark: numbers, no verdict', 'mtbench': 'benchmark', 'iobench': 'benchmark'}
code = '\n'.join(l for l in txt.split('\n') if not l.lstrip().startswith('#'))
used = {a.norm_ref(r) for r in a.REFS.findall(code)}
used |= {x for r in list(used) if r.startswith('tests/') for x in a.script_refs(r, set())}
used = {r.rsplit('/', 1)[-1] for r in used}
tests, _, _ = a.parse_make(a.read('Makefile'))
bad = [t for t in tests if t + '.exe' not in used and t not in NOT_RUN]
assert not bad, f'built but never run: {bad}'
bad = [t for t in NOT_RUN if t not in tests or t + '.exe' in used]
assert not bad, f'on the not-run list without need: {bad}'
print(f'AFFECTED_MAP_OK count={len(ents)}')
EOF
)
ck "affected.py parses run/run_serial entries and validates affected.map" 'printf "%s\n" "$py_chk" | grep -q "AFFECTED_MAP_OK"' || printf '%s\n' "$py_chk"
}

affected_cli() {
# 5b. tests/affected.py CLI selection, --smoke, and --diff-symbols
py_chk=$(python3 -I - <<'EOF'
import contextlib, io, os, re, subprocess, sys
# Overlap the two real CLI subprocesses with in-process Index() construction so wall time stays ~2 s.
p_smoke = subprocess.Popen([sys.executable, '-I', 'tests/affected.py', '--smoke'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
p_ds = subprocess.Popen([sys.executable, '-I', 'tests/affected.py', '--diff-symbols', '--base', 'HEAD', '--files', 'src/sync.cpp'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
sys.path.insert(0, 'tests')
import affected as a
idx = a.Index(); a.Index = lambda: idx
rules = a.load_map(); a.load_map = lambda: rules
names = {e['name'] for e in idx.entries}
# bug: a script that no run line uses, and the helper that the scripts source, selected only this self-test (names in two parts: a name
# spelled out here would select it)
def selects(f):
    assert os.path.exists(f), f; sys.argv = ['', '--files', f]; o = io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(io.StringIO()): a.main()
    return o.getvalue().strip()
for f in 'ci_smoke.sh', 'crypt32_fixtures.sh', 'san/run_san.sh', 'win_oracle/run_oracle.py':
    r = selects('tests/' + f); assert r == 'FULL', f'{f}, which no run line uses, selects {r}'
r = selects('tests/' + 'in_sandbox.sh'); assert all(n in r for n in ('prefix case', 'parallel test runner', 'comlocal: malformed messages')), f'in_sandbox.sh selects {r[:200]}'
# --smoke: every pattern matches at least one run() entry and covers core subsystems (real CLI subprocess)
def run_cli(*args):
    sys.argv = ['affected.py', *args]; o = io.StringIO()
    with contextlib.redirect_stdout(o), contextlib.redirect_stderr(io.StringIO()): a.main()
    return o.getvalue().strip()
def finish_sub(p):
    out, _ = p.communicate()
    assert p.returncode == 0, f'affected.py subprocess failed rc={p.returncode}'
    return out.strip()
for p in a.SMOKE_PATTERNS:
    assert any(re.search(p, n) for n in names), f'SMOKE_PATTERNS entry matches no run() line: {p}'
sm_re = finish_sub(p_smoke)
assert sm_re not in ('', 'FULL', 'NONE') and re.compile(sm_re), f'bad --smoke regex: {sm_re[:120]}'
sm_hits = [n for n in names if re.search(sm_re, n)]
for want in ('vm (', 'addrspace (', 'hello (', 'seh (', 'seh32 (', 'sync (', 'ac_probes_527 (', 'vkinfo (', 'test_sound_clock_1440 (', 'comrt ('):
    assert any(n.startswith(want) for n in sm_hits), f'--smoke missing {want}'
# --diff-symbols: 1-hop static callers, file-scope vars, exports/CLSIDs, comment exclusion
sample_cpp = '''
static int my_flag = 1;
static int leaf_helper(int x) {
    /* tt_CommentOnlyApi */
    return x + 1;
}
extern "C" {
WINAPI int tt_MyUniqueApi(int x) { return leaf_helper(x); }
WINAPI int tt_FlagUserApi(void) { return my_flag; }
WINAPI int tt_UnrelatedApi(void) { return 0; }
}
TT_EXPORTS("foo", foo_tbl,
    TT_X(MyUniqueApi),
    { "FlagUserApi", (void *)tt_FlagUserApi },
    { "UnrelatedApi", (void *)tt_UnrelatedApi }
)
TT_COM_CLASS(MyObj, CLSID_MyTestObj)
'''
s_leaf, _ = a.touched_in_text(sample_cpp, [5], {'MyUniqueApi', 'FlagUserApi', 'UnrelatedApi', 'CommentOnlyApi'})
assert s_leaf == {'MyUniqueApi'}, f'1-hop static caller failed: {s_leaf}'
s_flag, _ = a.touched_in_text(sample_cpp, [2], {'MyUniqueApi', 'FlagUserApi', 'UnrelatedApi'})
assert s_flag == {'FlagUserApi'}, f'file-scope 1-hop failed: {s_flag}'
s_cls, _ = a.touched_in_text(sample_cpp, [17], set())
assert 'CLSID_MyTestObj' in s_cls, f'TT_COM_CLASS extraction failed: {s_cls}'
s_ord, _ = a.touched_in_text('{ "dwmapi", 119, "DwmEnableBlurBehindWindow" },\n', [1], set())
assert s_ord == {'DwmEnableBlurBehindWindow'}, f'ordinals.inc extraction failed: {s_ord}'
# regression tests for rev-tier1-tooling findings (#1..#4, #6):
# 1) semicolon-less macro prefix, nested-paren __attribute__, struct MACRO(...) S
s_f1 = '''
TT_IMAGE_PROCS(foo)
__attribute__((visibility("hidden"), used)) static WINAPI int tt_AttrMacroApi(int x) { return x; }
struct MY_ALIGN(16) MyBox {
    WINAPI int tt_BoxMethod(void) { return 1; }
};
'''
syms1, int1 = a.touched_in_text(s_f1, [3], {'AttrMacroApi', 'BoxMethod'})
assert syms1 == {'AttrMacroApi'} and 'tt_AttrMacroApi' in int1, f'finding #1 attr/macro failed: {syms1} {int1}'
syms1b, int1b = a.touched_in_text(s_f1, [5], {'AttrMacroApi', 'BoxMethod'})
assert syms1b == {'BoxMethod'}, f'finding #1 struct macro method failed: {syms1b} {int1b}'
# 2) >8-line signature and edits on signature lines above '{'
s_f2 = 'static WINAPI int tt_LongSigApi(\n' + ''.join(f'    int p{k},\n' for k in range(12)) + '    int last)\n{\n    return last;\n}\n'
syms2a, _ = a.touched_in_text(s_f2, [3], {'LongSigApi'})
syms2b, _ = a.touched_in_text(s_f2, [16], {'LongSigApi'})
assert syms2a == {'LongSigApi'} and syms2b == {'LongSigApi'}, f'finding #2 long/header sig failed: {syms2a} {syms2b}'
# 3) #ifdef ... { #else ... { #endif does not blind subsequent functions
s_f3 = '''
static WINAPI int tt_SplitHeader(int a,
#ifdef _WIN64
    int b)
{
#else
    long b)
{
#endif
    return a + (int)b;
}
static WINAPI int tt_AfterIfdef(void) { return 42; }
'''
syms3a, _ = a.touched_in_text(s_f3, [10], {'SplitHeader', 'AfterIfdef'})
syms3b, _ = a.touched_in_text(s_f3, [12], {'SplitHeader', 'AfterIfdef'})
assert syms3a == {'SplitHeader'} and syms3b == {'AfterIfdef'}, f'finding #3 ifdef braces failed: {syms3a} {syms3b}'
# 4) file-scope RHS literals (false/true/nullptr) must not poison 1-hop matching
s_f4 = '''
static bool g_special_flag = false;
static void *g_special_ptr = nullptr;
static WINAPI int tt_UsesFlag(void) { return g_special_flag ? 1 : 0; }
static WINAPI int tt_UsesFalseOnly(void) { bool ok = false; void *p = nullptr; return ok || p != nullptr; }
'''
syms4a, _ = a.touched_in_text(s_f4, [2], {'UsesFlag', 'UsesFalseOnly'})
syms4b, _ = a.touched_in_text(s_f4, [3], {'UsesFlag', 'UsesFalseOnly'})
assert syms4a == {'UsesFlag'} and syms4b == set(), f'finding #4 RHS literal leak: {syms4a} {syms4b}'
# 6) .inc syscall tables (TT_SYSCALL / TT_SYSCALL_NOSTUB / TT_WIN32U)
s_inc = 'TT_SYSCALL(0x0006, NtReadFile, 9)\nTT_SYSCALL_NOSTUB(0x005A, NtQuerySystemTime, 1)\nTT_WIN32U(NtBindCompositionSurface, 6)\n'
syms6, _ = a.touched_in_text(s_inc, [1, 2, 3], set())
assert syms6 == {'NtReadFile', 'NtQuerySystemTime', 'NtBindCompositionSurface'}, f'finding #6 .inc syscalls failed: {syms6}'
# direct module test mapping (including suffix match kernel32_vm -> vm)
assert any(n.startswith('vm (') for n in a.direct_module_tests(idx, 'src/kernel32_vm.cpp'))
assert any(n.startswith('dcomp (') for n in a.direct_module_tests(idx, 'src/dcomp.cpp'))
assert any(n.startswith('mfsession') for n in a.direct_module_tests(idx, 'src/mfsession.cpp'))
# symbol_hits: targeted API hits <= SYMBOL_MAX_HITS, ubiquitous API excluded
shits = idx.symbol_hits({'DwmEnableBlurBehindWindow', 'VirtualAlloc'})
assert 'DwmEnableBlurBehindWindow' in shits and any(n.startswith('dwm (') for n in shits['DwmEnableBlurBehindWindow']), f'symbol_hits missing dwm: {shits}'
assert 'VirtualAlloc' not in shits, f'symbol_hits failed to filter ubiquitous VirtualAlloc'
# --diff-symbols never emits FULL even for core files (while default mode stays FULL; 1st core via real CLI subprocess)
for i, (core, mod) in enumerate((('src/sync.cpp', 'sync ('), ('src/seh.cpp', 'seh ('), ('src/kernel32_vm.cpp', 'vm ('), ('src/ntdll.cpp', 'ntdll ('), ('include/titania.h', 'vm ('))):
    assert selects(core) == 'FULL', f'default mode regressed for {core}'
    ds = finish_sub(p_ds) if i == 0 else run_cli('--diff-symbols', '--base', 'HEAD', '--files', core)
    assert ds not in ('', 'FULL', 'NONE'), f'--diff-symbols emitted {ds} for {core}'
    ds_hits = [n for n in names if re.search(ds, n)]
    assert any(n.startswith(mod) for n in ds_hits), f'--diff-symbols for {core} missing {mod}'
    assert all(n in ds_hits for n in sm_hits), f'--diff-symbols for {core} missing smoke entries'
assert run_cli('--diff-symbols', '--files', 'README.md') == 'NONE', '--diff-symbols for NONE file should be NONE'
print(f'AFFECTED_CLI_OK count={len(idx.entries)}')
EOF
)
ck "affected.py CLI selection, --smoke, and --diff-symbols" 'printf "%s\n" "$py_chk" | grep -q "AFFECTED_CLI_OK"' || printf '%s\n' "$py_chk"
}

maps() {
set -- tests/par_runner_test.sh tests/registry_[s]ave.sh   # (a name spelled out here would select this test by itself)
out=$(python3 -I -c 'import functools, sys; sys.path.insert(0, "tests"); import affected; affected.Index = functools.cache(affected.Index)   # (read once)
for f in sys.argv[1:]: sys.argv = ["affected.py", "--files", f]; print("@" + f); affected.main()' "$@" 2>/dev/null)
for f; do
    ck "affected.py maps $f to parallel test runner" 'printf "%s\n" "$out" | grep -xF -A1 "@$f" | grep -q "parallel test runner"'
done
}

script_cases() {
D=$T
# cases (tests/in_sandbox.sh): each in a directory of its own, one that fails or ends the shell is counted, one that is not in CASES too
out=$(TITANIA_TEST_NO_SANDBOX=1; . tests/in_sandbox.sh; T=$D/cases; mkdir "$T"; fails=0; X=none; CASES="good bad quit"
    good() { X=lost; [ -d "$T" ] && echo "good in ${T##*/}"; }; bad() { fails=2; }; quit() { exit 3; }
    cases good; cases good 2>/dev/null; cases nosuch; echo "fails=$fails X=$X"; rm -r "$T"/*; cases; echo "fails=$fails")
ck "the cases of a script: a failed one is counted, and one that does not exist" '[ "$out" = "good in good
FAIL: there is no case nosuch
fails=2 X=none
good in good
fails=4" ]' || printf '%s\n' "$out"
for f in $(grep -l '^CASES="' tests/*.sh); do   # a case without a run line would never run
    ck "each case of $f has an entry in run_tests.sh" '[ "$(sed -n "s/^CASES=\"\(.*\)\"$/\1/p" "$f" | tr " " "\n" | sort)" = "$(grep -oE "sh ../../$f .*" tests/run_tests.sh | sed "s/.*[.\/\"][^ ]* //" | tr " " "\n" | sort)" ]'   # (one entry can have several)
done
for f in $(grep -l '^#include "parts.h"' tests/*.c tests/*.cpp); do   # the same for the cases of a C program (tests/parts.h)
    x=${f##*/}; x=${x%.c*}.exe
    ck "each PART of $f has an entry in run_tests.sh" '[ "$({ grep -oE "PART\([a-z_A-Z0-9]*" "$f" | sed "s/.*(//"; ! grep -q "if (!parts(" "$f" || echo rest; } | sort)" = "$(grep -oE "$x .*part=[^ ]*" tests/run_tests.sh | sed "s/.*part=//" | tr , "\n" | sort)" ]'
done
TITANIA_TEST_NO_SANDBOX=1 sh -c '. tests/in_sandbox.sh; alone "$1/a b"; flock -n "$1/a b/services/explorer.lock" true && echo free; exit 0' sh "$D" >"$D/alone"
ck "alone: the start locks of a prefix's service hosts are taken until the shell ends" '[ ! -s "$D/alone" ] && flock -w 10 "$D/a b/services/explorer.lock" true'
}

cases "$@"
[ "$fails" -eq 0 ] && echo "PAR RUNNER OK"
exit "$fails"

#!/bin/sh
# Self-test for the parallel test runner (tests/par_run.py, Makefile TEST_JOBS, tests/affected.py).
# Uses no Titania binaries; verifies parallelism, isolation (PID namespace, private dirs), grouping, BRE markers,
# failure logs/counts, timeout process-group kill, and Makefile job-count derivation.
set -u
cd "$(dirname "$0")/.." || exit 1
D=$(mktemp -d) || exit 1
fails=0
trap 'rm -rf "$D"' EXIT INT TERM

ck() {
    if eval "$2"; then return 0; else echo "FAIL: $1"; fails=$((fails+1)); return 1; fi
}

# 1. Shell syntax check of tests/run_tests.sh
ck "tests/run_tests.sh syntax valid" 'sh -n tests/run_tests.sh'

# 2. Parallel speedup + per-test env isolation + /dev/shm cleanup
Q=$D/q1; W=$D/w1; L=$D/logs1; C=$D/counts1
mkdir -p "$Q" "$W" "$L"
for i in 1 2 3 4; do
    printf '%s\0' "" "par job $i (isolation)" "JOB $i OK" sh -c '
        sleep 1
        [ -d "$TITANIA_PREFIX" ] && [ -d "$TMPDIR" ] && [ -d "$XDG_RUNTIME_DIR" ] || exit 1
        [ "$(stat -c %a "$XDG_RUNTIME_DIR")" = 700 ] || exit 1
        printf "%s|%s|%s|%s\n" "$TITANIA_PREFIX" "$TMPDIR" "$XDG_RUNTIME_DIR" "$(readlink /proc/self/ns/pid)" > "$1/env-$2"
        echo "JOB $2 OK"
    ' sh "$D" "$i" >"$Q/$(printf '%05d' $i)"
done

t0=$(python3 -I -c 'import time; print(int(time.monotonic()*1000))')
out=$(python3 -I tests/par_run.py --jobs 4 --queue "$Q" --cwd "$D" --work "$W" --nlog 0 --logs "$L" --counts "$C")
rc=$?
t1=$(python3 -I -c 'import time; print(int(time.monotonic()*1000))')
dt=$((t1 - t0))

ck "par_run --jobs 4 exited 0" '[ "$rc" = 0 ]'
ck "par_run --jobs 4 counts 4 0 4" '[ "$(cat "$C")" = "4 0 4" ]' || cat "$C"
ck "par_run --jobs 4 ran concurrently (${dt}ms < 3000ms, serially 4000)" '[ "$dt" -lt 3000 ]'
ck "all 4 tests got distinct TITANIA_PREFIX" '[ "$(cut -d"|" -f1 "$D"/env-* | sort -u | wc -l)" = 4 ]'
ck "all 4 tests got distinct TMPDIR" '[ "$(cut -d"|" -f2 "$D"/env-* | sort -u | wc -l)" = 4 ]'
ck "all 4 tests got distinct XDG_RUNTIME_DIR" '[ "$(cut -d"|" -f3 "$D"/env-* | sort -u | wc -l)" = 4 ]'
ck "all 4 tests ran in PID namespaces of their own" '[ "$(cut -d"|" -f4 "$D"/env-* | grep -vx "$(readlink /proc/self/ns/pid)" | sort -u | wc -l)" = 4 ]'
ck "all 4 per-test logs written" '[ "$(ls "$L"/*.log 2>/dev/null | wc -l)" = 4 ]'
ck "per-test scratch dirs cleaned up" '[ -z "$(ls -A "$W" 2>/dev/null)" ]'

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
printf '%s\0' "" "timeout kills group" "NEVER" sh -c 'sleep 30 & echo $! > "$1/gc.pid"; wait' sh "$D" >"$Q2/00008"

out2=$(python3 -I tests/par_run.py --jobs 4 --queue "$Q2" --cwd "$D" --work "$W2" --nlog 4 --logs "$L2" --counts "$C2" --timeout 1)
rc2=$?
ck "par_run mixed batch exited 0" '[ "$rc2" = 0 ]'
ck "mixed batch counts 6 pass, 2 fail, nlog 12" '[ "$(cat "$C2")" = "6 2 12" ]' || { cat "$C2"; printf '%s\n' "$out2"; }
ck "non-pfx group ran in order 1 then 2" '[ "$(tr "\n" " " < "$D/seq.log")" = "1 2 " ]'
ck "failure output includes rc=42 and log path" 'printf "%s\n" "$out2" | grep -q "FAIL  expected failure (rc=42)" && printf "%s\n" "$out2" | grep -q "log: $L2/"'
ck "timeout reported rc=124" 'printf "%s\n" "$out2" | grep -q "FAIL  timeout kills group (rc=124)"'
if [ -s "$D/gc.pid" ]; then
    gcp=$(cat "$D/gc.pid")
    sleep 0.1
    ck "timed-out grandchild killed with process group" '! kill -0 "$gcp" 2>/dev/null || grep -q "^State:[[:space:]]*Z" "/proc/$gcp/status" 2>/dev/null'
fi

# 3b. A runner error (the template prefix holds a FIFO: copytree fails) and a job without a command are FAILs,
# never dropped from the counts; a .NAME.env beside a job is its environment
Q3=$D/q3; W3=$D/w3; C3=$D/counts3; T3=$D/tpl
mkdir -p "$Q3" "$W3" "$T3" && mkfifo "$T3/fifo"
printf '%s\0' "" "runner error" "OK" sh -c 'echo OK' >"$Q3/00001"
printf '%s\0' "" "no command" "OK" >"$Q3/00002"
out3=$(python3 -I tests/par_run.py --jobs 2 --queue "$Q3" --cwd "$D" --work "$W3" --counts "$C3" --template "$T3")
ck "runner error and job without command counted 0 2" '[ "$(cat "$C3" 2>/dev/null)" = "0 2 0" ]' || { cat "$C3"; printf '%s\n' "$out3"; }
ck "runner error reported as FAIL" 'printf "%s\n" "$out3" | grep -q "FAIL  runner error (rc=par_run.py)"'
Q4=$D/q4; C4=$D/counts4; mkdir -p "$Q4" "$D/w4"
printf '%s\0' "" "queued env" "ENV OK" sh -c '[ "$QUEUED_VAR" = 1 ] && [ -z "${LATER_VAR-}" ] && echo ENV OK' >"$Q4/00001"
env -0 QUEUED_VAR=1 >"$Q4/.00001.env"
out4=$(LATER_VAR=1 python3 -I tests/par_run.py --jobs 1 --queue "$Q4" --cwd "$D" --work "$D/w4" --counts "$C4")
ck "a queued test runs with the environment of its queueing" '[ "$(cat "$C4")" = "1 0 0" ]' || printf '%s\n' "$out4"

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

# 5. tests/affected.py parses both run and run_serial cleanly
py_chk=$(python3 -I - <<'EOF'
import re, sys
sys.path.insert(0, 'tests')
import affected as a
txt = a.read('tests/run_tests.sh')
ents, labels = a.parse_runner(txt)
names = {e['name'] for e in ents}
assert any(n.startswith('sync (') for n in names), 'sync (run_serial) missing'
assert any(n.startswith('kernelext (') for n in names), 'kernelext (run_serial) missing'
assert any(n.startswith('parallel test runner (') for n in names), 'parallel test runner missing'
assert any(n.startswith('mfsession resume') for n in names), 'mfsession resume (run_serial) missing'
# bug: "clipboard across processes on a seat" ran without its server: its setup's picked had only the name's start
short = [n for n in re.findall(r'picked "([^"$]+)"', txt) if n not in names]
assert not short, f'picked with a name no run line has: {short}'
print(f'AFFECTED_OK count={len(ents)}')
EOF
)
ck "affected.py parses run and run_serial entries" 'printf "%s\n" "$py_chk" | grep -q "AFFECTED_OK"' || printf '%s\n' "$py_chk"
ck "affected.py maps tests/par_runner_test.sh to parallel test runner" 'python3 -I tests/affected.py --files tests/par_runner_test.sh 2>/dev/null | grep -q "parallel test runner"'

[ "$fails" -eq 0 ] && echo "PAR RUNNER OK"
exit "$fails"

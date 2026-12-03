#!/bin/sh
# The parser harnesses (make fuzz builds them into build-fuzz/):
#   tests/fuzz/run_fuzz.sh [SECONDS] [NAME...]   fuzz each harness for SECONDS (default 60) in turn, niced on CPUs
#                                                0-3, from tests/fuzz/corpus/NAME; new inputs and crashes go to
#                                                $FUZZ_WORK/NAME (default build-fuzz/work)
#   tests/fuzz/run_fuzz.sh regress [NAME...]     run every committed input once (tests/fuzz/regress/NAME: crashes
#                                                that were fixed, tests/fuzz/corpus/NAME: the seeds); exit 1 on a failure
# -malloc_limit_mb=4096: decoders allocate the buffers a header asks for (calloc, touched as decoded); the RSS limit
# (2 GiB) still applies. Without NAMEs: every harness of tests/fuzz/fuzz.mk. A crash: rerun build-fuzz/NAME_fuzz on the file to see it,
# fix it, and add the file to tests/fuzz/regress/NAME/.
cd "$(dirname "$0")/../.." || exit 1
B=build-fuzz
all=$(sed -n 's/^FUZZERS *:= *//p' tests/fuzz/fuzz.mk)
if [ "$1" = regress ]; then
    shift
    fail=0; n=0
    for f in ${*:-$all}; do
        [ -x $B/${f}_fuzz ] || { echo "fuzz-regress: $B/${f}_fuzz is not built (make fuzz)"; fail=1; continue; }
        files=$(find tests/fuzz/regress/$f tests/fuzz/corpus/$f -type f 2>/dev/null | sort)
        [ -n "$files" ] || continue
        # shellcheck disable=SC2086
        if out=$(ASAN_OPTIONS=detect_leaks=1 $B/${f}_fuzz -timeout=20 $files 2>&1); then
            n=$((n + $(echo "$files" | wc -l)))
        else
            echo "fuzz-regress: FAIL $f"; echo "$out" | grep -E 'ERROR|runtime error|Running:|#[0-9]+ ' | head -20; fail=1
        fi
    done
    [ $fail = 0 ] && echo "fuzz-regress: $n inputs OK"
    exit $fail
fi
secs=60
case "$1" in [0-9]*) secs=$1; shift ;; esac
W=${FUZZ_WORK:-$B/work}
crashed=
for f in ${*:-$all}; do
    [ -x $B/${f}_fuzz ] || { echo "$B/${f}_fuzz is not built (make fuzz)"; exit 1; }
    mkdir -p "$W/$f/corpus"
    echo "== $f: $secs s"
    nice -n 10 taskset -c 0-3 $B/${f}_fuzz -max_total_time="$secs" -timeout=20 -malloc_limit_mb=4096 -print_final_stats=1 -artifact_prefix="$W/$f/" \
        "$W/$f/corpus" tests/fuzz/corpus/$f > "$W/$f/log" 2>&1
    grep -E '^stat::number_of_executed_units|^Done' "$W/$f/log" | tail -1
    if [ -n "$(find "$W/$f" -maxdepth 1 \( -name 'crash-*' -o -name 'leak-*' -o -name 'timeout-*' -o -name 'oom-*' \) -print -quit)" ]; then
        echo "   FINDINGS in $W/$f (log: $W/$f/log)"; crashed="$crashed $f"
    fi
done
[ -z "$crashed" ] || { echo "harnesses with findings:$crashed"; exit 1; }

#!/bin/sh
# short_names.sh FOLDER_OF_THE_TESTS PART...: test_short_names_1440.exe with the host folders, limits and starts it needs.
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=${TT_RUNTIME:-$B/../titania} X=$B/test_short_names_1440.exe
D=$(mktemp -d /tmp/ttsn-XXXXXX) O=$(mktemp -d /dev/shm/ttsn-XXXXXX) || exit 1
busy=
trap '{ [ -z "$busy" ] || kill "$busy"; rm -rf "$D" "$O"; } 2>/dev/null' EXIT
W="Z:$(echo "$D" | tr / '\\')"
fail=0
run() { "$T" "$X" "$@" || fail=1; }
for part; do case $part in
cwd)
    # the neighbour is what the name without its last dot or space means
    for f in "R.E.M." "Trail " "R.E.M./sub" "Two.. /in. "; do
        n=$(printf %s "$f" | sed 's/[. ]*$//; s/[. ]*\//\//')
        mkdir -p "$D/$f" "$D/$n"; printf right >"$D/$f/in.txt"; printf wrong >"$D/$n/in.txt"
        (cd "$D/$f" && "$T" "$X" cwd "$W") || fail=1
        for o in out1.txt out2.txt; do
            [ -f "$D/$f/$o" ] && [ ! -e "$D/$n/$o" ] || { echo "FAIL: $o was not saved in \"$f\""; fail=1; }
        done
    done;;
reads|short|overflow|late)
    : >"$D/count"
    for n in Save SAVE sAVE; do mkdir -p "$D/tt_reads_twins/$n"; printf %s $n >"$D/tt_reads_twins/$n/who"; done
    cat "$D/tt_reads_twins/$(ls -U "$D/tt_reads_twins" | head -n 1)/who" >"$D/first"   # the order of readdir
    # (the preloaded file is for the runtime's word size)
    TT_DIR_READS=$D/count LD_PRELOAD=$B/dir_reads.so "$T" "$X" $part "$W" || fail=1;;
errors)
    cp "$(command -v sleep)" "$D/busy" && { "$D/busy" 60 & busy=$!; }
    (ulimit -n 400; TT_OTHER_VOLUME="Z:$(echo "$O" | tr / '\\')" "$T" "$X" errors "$W") || fail=1;;
env) run env "$W";;
killed)
    export TITANIA_VCREDIST=0 TITANIA_PREFIX="$D/pfx"
    for w in "" _again; do
        if [ -z "$w" ]; then run stage "$W"; else run again "$W"; fi
        if TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=pfrkill "$T" "$X" verify "$W" >/dev/null 2>&1; then echo "FAIL: the start was not killed"; fail=1; fi
        [ -z "$w" ] || run again "$W"
        run verify$w "$W"
    done;;
big)
    export TITANIA_VCREDIST=0 TITANIA_PREFIX="$D/pfx"
    run stage_big "$W"; run verify_big "$W";;
big_add)
    export TITANIA_VCREDIST=0 TITANIA_PREFIX="$D/pfx"
    run add_big "$W";;
*) fail=1;;
esac; done
[ $fail = 0 ] && echo "TEST_SHORT_NAMES_1440 OK"
exit $fail

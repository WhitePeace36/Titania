#!/bin/sh
# big_folders.sh FOLDER_OF_THE_TESTS PART...: test_big_folders_1440.exe with the host folders and starts it needs.
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=${TT_RUNTIME:-$B/../titania} X=$B/test_big_folders_1440.exe
# D: on the disk of the build folder (btrfs gives new names a place behind the end of a reading that has begun), O: tmpfs
D=$(mktemp -d "$B/ttbf-XXXXXX") O=$(mktemp -d /dev/shm/ttbf-XXXXXX) || exit 1
trap 'rm_prefixes "$T" "$D" "$O"' EXIT
win() { printf 'Z:%s' "$(echo "$1" | tr / '\\')"; }
fail=0
bad() { echo "FAIL: $*"; fail=1; }
for part; do case $part in
flood_disk|flood_tmpfs)
    f="$D"; [ $part = flood_tmpfs ] && f="$O"
    : >"$f/count"
    TT_DIR_READS=$f/count LD_PRELOAD=$B/folder_during.so "$T" "$X" flood "$(win "$f")" || bad "$part in $f";;
count|during|others|stamps|flood|broken|twins)
    for f in "$D" "$O"; do   # (the preloaded file is for the runtime's word size)
        : >"$f/count"
        if [ $part = twins ]; then   # names that differ only in case, as Linux programs make them
            mkdir "$f/tt_big_twins"
            (cd "$f/tt_big_twins" && touch $(seq -f 'File_%03.0f.txt' 1 200) $(seq -f 'Save_%.0f.dat' 1 10) $(seq -f 'SAVE_%.0f.dat' 1 10)) || bad "the twins"
        fi
        TT_DIR_READS=$f/count LD_PRELOAD=$B/folder_during.so "$T" "$X" $part "$(win "$f")" || bad "$part in $f"
    done;;
restart)
    export TITANIA_VCREDIST=0 TITANIA_PREFIX="$D/pfx"
    mkdir "$O/tt_badsync" "$O/tt_full"
    "$T" "$X" stage "$(win "$O")" || fail=1
    : >"$D/log"
    TT_SYNC_LOG=$D/log LD_PRELOAD=$B/folder_during.so "$T" "$X" verify "$(win "$O")" || fail=1
    # line PATTERN: where the first line that matches is
    line() { l=$(grep -n -m 1 -- "$1" "$D/log" | cut -d: -f1); echo "${l:-0}"; }
    # another file system: the bytes, then the name, are on the disk before the source goes
    copied=$(line "^sync $O/\.tt-pfr") named=$(line "^sync $O\$") gone=$(line "^unlink .*/src\.txt\$")
    [ $copied -gt 0 ] && [ $copied -lt $named ] && [ $named -lt $gone ] || bad "copied $copied, named $named, source gone $gone"
    # each rename is on the disk before it is counted, and the count before the next rename
    grep -A 3 '^move .*/one\.new$' "$D/log" | sed 's/ .*\// /' | tr '\n' ' ' | grep -q '^move one\.new sync bf sync [^ ]*\(log\|reg\)[^ ]* move two\.new' || { bad "order of the renames"; tail -n 30 "$D/log"; }
    # 40 deletions in a row: their folder, and the count behind them, go to the disk once
    folder=$(grep -c '^sync .*/bfdel$' "$D/log") counts=$(sed -n '\|^unlink .*/bfdel/f_01$|,$p' "$D/log" | grep -c '^sync .*/system\.reg\.log$')
    [ $folder = 1 ] && [ $counts -le 3 ] || bad "40 deletions: the folder was synced $folder times, the registry $counts times"
    # streams of a file without the mark for them (made before there was one, or copied without it) go along as well
    rm -rf "$D/pfx/drive_c/bf" "$D/pfx/drive_c/bfdel" "$O"/*
    mkdir "$O/tt_badsync" "$O/tt_full"
    "$T" "$X" stage "$(win "$O")" || fail=1
    python3 -I -c 'import os, sys; f = sys.argv[1]; m = os.stat(f).st_mode; os.chmod(f, m | 0o200); os.removexattr(f, "user.titania.streams"); os.chmod(f, m)' "$D/pfx/drive_c/bf/src.txt" || bad "the mark"
    TT_SYNC_LOG=$D/log LD_PRELOAD=$B/folder_during.so "$T" "$X" verify "$(win "$O")" || { bad "streams without the mark"; ls -l "$D/pfx/drive_c/bf"; };;
*) bad "no part $part";;
esac; done
[ $fail = 0 ] && echo "TEST_BIG_FOLDERS_1440 OK"
exit $fail

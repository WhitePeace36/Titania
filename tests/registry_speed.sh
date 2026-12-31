#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/registry_speed.sh <runtime> <folder of the test programs> deletes|roots|log|lock: what one process
# does with the registry's files and what the others have to do for it (tests/test_registry_speed_1440.c; its answers are asked
# of tests/test_registry_save_1440.c, "serve"). Failing and held file operations: regfault.so (tests/regfault_unix.c).
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") SAVE=$(realpath "$2/test_registry_save_1440.exe") SPEED=$(realpath "$2/test_registry_speed_1440.exe") EXE=$SAVE
fail=0
. "$(dirname "$0")/registry_steps.sh"
new() { EXE=$SPEED; step "$@"; EXE=$SAVE; }
T=$(mktemp -d) || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
export TITANIA_PREFIX="$T/pfx"; mkdir "$T/pfx" "$T/f"
faults="LD_PRELOAD=$(realpath "$2/regfault.so") REGFAULT_ON=$T/on"
U=$TITANIA_PREFIX/user.reg S=$TITANIA_PREFIX/system.reg
rchar() { sed -n 's/^rchar: //p' /proc/$1/io; }
number() { od -An -tu8 -j$1 -N8 "$TITANIA_PREFIX/registry.gen" | tr -d ' '; }
if [ "$3" = deletes ] || [ "$3" = roots ]; then new "$3" "Z:$T/f/hive"; printf '%s\n' "$out" | grep cycles; fi
if [ "$3" = log ]; then
    # the services of the prefix would write defaults meanwhile
    step prep "Z:$T/f"; "$R" --kill-prefix "$TITANIA_PREFIX" >/dev/null 2>&1
    what="another process writes one value and ends"; serve 8; serve 9; ask 8 "gm Old" 1; ask 8 "gu Old" 1; ask 9 vm 0
    # REGSP-1 defers small HKLM exit compactions while peer user processes live; pad system.reg.log past 64 KB
    # and advance serve 8 past the pad so new write m Ended triggers real compaction and serve 8 proves follow().
    pad=$(printf '%0500d' 0); j=0; while [ $j -lt 135 ]; do ask 9 "sm P${j}_$pad" 0; j=$((j + 1)); done
    ask 8 "gm Old" 1
    was=$(rchar $pid8) ino=$(stat -c %i "$S")
    ask 9 "sm Tail" 0; new write m Ended; ask 9 "sm Behind" 0
    ask 8 "gm Ended" 1; now=$(rchar $pid8); size=$(stat -c %s "$S")
    [ "$ino" != "$(stat -c %i "$S")" ] || { fail=1; echo "$what: no compaction"; }
    echo "$what: the next read took $((now - was)) bytes from files, system.reg has $size"
    [ $((now - was)) -lt $((size / 2)) ] || fail=1
    ask 8 "gm Tail" 1; ask 8 "gm Behind" 1; ask 8 "gm Old" 1
    # not the next files after those it has: all of it
    new write m Twice1; step grow m; new write m Twice2; step grow m; ask 8 "gm Twice1" 1; ask 8 "gm Twice2" 1; ask 8 "sm Mine" 0; ask 9 "gm Mine" 1; ask 9 "gm Twice1" 1
    # a snapshot somebody else (Lutris) wrote is read
    what="a changed user.reg"; new write u First; ask 8 "gu First" 1
    sed 's/^"Old"=dword:.*/&\n"Edited"=dword:00000001/' "$U" >"$U.n" && mv "$U.n" "$U"; new write u Second; ask 8 "gu Second" 1; ask 8 "gu Edited" 1
    # also when it is as long as the one the compaction wrote
    new write u Third; sed 's/^"Edited"=dword:00000001/"Edited"=dword:00000002/' "$U" >"$U.n" && mv "$U.n" "$U"; ask 8 "gu Third" 1; ask 8 "gu Edited" 2
    # while another process is in a compaction a read has the newest changes and does not wait for it
    what="read beside a compaction"; quit 8; serve 8 TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_WAIT=300; ask 8 "gu Old" 1; ask 9 "su Newest" 0
    : >"$T/on"; env $faults REGFAULT=p:user.reg.log.new "$R" "$EXE" grow u >/dev/null 2>&1 8>&- 9>&- & grow=$!
    i=0; while [ ! -e "$T/on.hit" ] && [ $i -lt 200 ]; do sleep 0.02; i=$((i + 1)); done
    [ -e "$T/on.hit" ] || { fail=1; echo "$what: no compaction"; }
    ask 8 "gu Newest" 1; ask 8 "gu Grow" e00000ea   # (it is there, and larger than 4 bytes)
    kill -9 $grow; wait $grow 2>/dev/null; rm "$T/on"
    ask 9 "su Later" 0; ask 8 "gu Later" 1; ask 8 "gu Newest" 1
    [ $(($(number 48) % 2)) = 0 ] || { fail=1; echo "$what: the killed one still counts"; }
    # large values do not write the whole hive each time, and nothing of them is lost with the process
    what="values of 1 MB"; new blobs "Z:$U"; new blobs-check; ask 8 "gu Later" 1; quit 8; quit 9
fi
if [ "$3" = lock ]; then
    step prep "Z:$T/f"; "$R" --kill-prefix "$TITANIA_PREFIX" >/dev/null 2>&1
    what="a flush the disk refuses"; serve 8 $faults REGFAULT=s:/user.reg.log:5; ask 8 "su One" 0; ask 8 Fu 0; : >"$T/on"; ask 8 Fu 3f8; rm "$T/on"; ask 8 Fu 0; quit 8
    # a compaction has put new files there: their names have to be on the disk too, once
    what="the names of the files"; serve 8 $faults REGFAULT=s:/pfx:5; ask 8 "su Two" 0; : >"$T/on"; ask 8 Fu 3f8; rm "$T/on"; ask 8 Fu 0
    : >"$T/on"; ask 8 Fu 0; new write u Three; ask 8 Fu 3f8; rm "$T/on"; quit 8
    # also when the newer log has the inode number of the one whose name is there already
    what="an inode number used again"; serve 8 $faults REGFAULT=i:/pfx:5; ask 8 "su Five" 0; ask 8 Fu 0; ino=$(stat -c %i "$U"); ask 8 Gu 0
    i=0; while [ "$(stat -c %i "$U")" = "$ino" ] && [ $i -lt 250 ]; do sleep 0.02; i=$((i + 1)); done
    : >"$T/on"; ask 8 Fu 3f8; rm "$T/on"; ask 8 Fu 0
    : >"$T/on"; ask 8 Fu 0; rm "$T/on"; quit 8
    # each change of a loaded hive puts a new file into the hive's directory
    what="the name of a loaded hive's file"; serve 8 $faults REGFAULT=s:/f:5; ask 8 "Su Z:$T/f/flush.dat" 0; ask 8 "Load Z:$T/f/flush.dat" 0; ask 8 "sl One" 0; : >"$T/on"; ask 8 Fl 3f8; ask 8 Fu 0; rm "$T/on"; ask 8 Fl 0; ask 8 Unload 0; quit 8
    # the lock was stuck, its holder went without a change; long after that a healthy program has it for a moment
    what="stuck long ago"; L=$U.lock; serve 8 TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_WAIT=700; ask 8 "su Four" 0
    exec 7>>"$L"; flock 7; ask 8 "su Stuck" 3f8; exec 7>&-; sleep 0.8
    exec 7>>"$L"; flock 7; tell 8 "su Healthy"; sleep 0.3; exec 7>&-; expect 8 "su Healthy" 0; quit 8
    # one program writes without a pause: another one gets its turn
    what="turns"; env "$R" "$SPEED" spin >/dev/null 2>&1 & spin=$!
    new turns; printf '%s\n' "$out" | grep 'changes of'; wait $spin
fi
[ $fail = 0 ] && echo "REGISTRY SPEED OK"
exit $fail

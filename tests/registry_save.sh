#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/registry_save.sh <runtime> <test exe> [case...]: registry changes on a full disk and after a
# writer's death, hives several processes have loaded (tests/test_registry_save_1440.c). Cases: none is all.
# The first four need a small tmpfs of their own: unprivileged user namespaces. Failing file operations: regfault.so beside the test
# (tests/regfault_unix.c).
CASES="full ro-with ro-without full-hive records access faults hives equal locks flock compaction held-u held-m"
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") EXE=$(realpath "$2"); SELF=$(realpath "$0")
fail=0
. "$(dirname "$0")/registry_steps.sh"
if [ "$3" = on-full ]; then   # inside the namespace: $4 the mount point, $5 the case
    T=$(mktemp -d) || exit 1
    mount -t tmpfs -o size=128m tt "$4" || exit 1
    export TITANIA_PREFIX="$4/pfx"; mkdir -p "$TITANIA_PREFIX" "$4/f"; fast_looks
    W="Z:$4/f"
    fill() { dd if=/dev/zero bs=4k >>"$M/fill" 2>/dev/null; }
    # space somebody gave back would let the changes succeed that must fail
    still_full() { ! dd if=/dev/zero of="$M/probe" bs=4k count=1 2>/dev/null || { fail=1; echo "$1: the disk was not full"; }; rm -f "$M/probe"; }
    M=$4
    step prep "$W"; quiet
    case $5 in
    full)
    # one process stays, so that the services do, and none starts or ends and gives space back; until nothing changes any more
    what=full; serve 9; was=; now=x
    for i in $(seq 60); do [ "$was" != "$now" ] || break; was=$now; sleep 1; now=$(find "$4" -printf '%p %s %C@\n' | cksum); done
    app=$(cksum <"$4/f/app.dat")
    fill
    step full "$W"; still_full full
    step base; fill
    step small; still_full small; n=$(printf '%s\n' "$out" | sed -n 's/^saved //p')
    step small-check "${n:-x}"; fill
    step tiny; still_full tiny
    step kept
    [ "$app" = "$(cksum <"$4/f/app.dat")" ] || { fail=1; echo "a failed save changed the application hive"; }
    # NtSaveKey with room for a part of the hive: the code, and no part of it stays
    truncate -s -65536 "$4/fill"; ask 9 "Sb Z:$4/f/nt.dat" c000007f
    [ -e "$4/f/nt.dat" ] && [ ! -s "$4/f/nt.dat" ] || { fail=1; echo "NtSaveKey on a full disk left $(stat -c %s "$4/f/nt.dat") bytes"; }
    rm "$4/fill" "$4/f/new.dat" "$4/f/nt.dat"
    step free
    step small-check "${n:-x}"
    quit 9; quiet ;;
    # a prefix on a read-only mount: the same with its lock files and without (13: ERROR_WRITE_PROTECT), and nothing stays wrong
    ro-*)
        l=${5#ro-} what="read-only $l lock files"
        [ $l = with ] || rm "$TITANIA_PREFIX"/*.reg.lock
        mount --bind "$TITANIA_PREFIX" "$TITANIA_PREFIX" && mount -o remount,ro,bind "$TITANIA_PREFIX" || { fail=1; echo "$what: mount"; }
        serve 9; ask 9 "su New" 13; ask 9 "gu Old" 1; ask 9 "gu New" e0000002; ask 9 "sm New" 13; ask 9 "gm Old" 1
        ask 9 Fu 0; ask 9 "du Sub" 13; ask 9 "Su Z:$4/f/saved.dat" 0; ask 9 Wu 0
        step base; ! grep 'cannot \(lock\|read\)' "$T/err" || fail=1
        if [ $l = without ]; then   # no lock file can be made: a log that is writable all the same is not written without
            f="$TITANIA_PREFIX/user.reg.log"; mount --bind "$f" "$f" && mount -o remount,rw,bind "$f" || { fail=1; echo "$what: mount"; }
            serve 8; ask 8 "su Unlocked" 13; quit 8; umount -l "$f"
        fi
        # writable again while the process runs: its changes are saved, reach the others, and theirs reach its watch
        mount -o remount,rw,bind "$TITANIA_PREFIX"; ask 9 "su Later" 0; ask 9 "sm Later" 0; ask 9 "wu" 0; step get Later
        serve 8; ask 8 "gm Later" 1; ask 9 "su Newer" 0; ask 8 "gu Newer" 1
        ask 9 Wu 0; tell 9 wu; sleep 0.5; ask 8 "su Other" 0; expect 9 wu 0; quit 8; quit 9
        step base; ! grep 'cannot \(lock\|read\)' "$T/err" || fail=1
        quiet ;;
    # a loaded hive whose file is on the full disk, the prefix is not
    full-hive)
    export TITANIA_PREFIX="$T/pfx"; mkdir "$T/pfx"; fast_looks
    load=$(cksum <"$4/f/load.dat"); fill
    step mount-full "$W"; still_full mount-full
    [ "$load" = "$(cksum <"$4/f/load.dat")" ] || { fail=1; echo "a failed save changed the loaded hive"; }
    quiet ;;
    esac
    rm -rf "$T"
    [ $fail = 0 ]; exit
fi
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
shift 2; cases=$*
sel() { case " $cases " in "  "|*" $1 "*) ;; *) return 1;; esac; }
for c in $cases; do case " $CASES " in *" $c "*) ;; *) echo "FAIL: there is no case $c"; exit 1;; esac; done
for c in full ro-with ro-without full-hive; do
    sel $c || continue
    mkdir -p "$T/mnt"
    if unshare -rm sh -c "mount -t tmpfs tt '$T/mnt'" 2>/dev/null; then unshare -rm sh "$SELF" "$R" "$EXE" on-full "$T/mnt" $c || fail=1
    else echo "SKIPPED: $c (no unprivileged user namespaces)"; fi
    [ "$cases" != $c ] || { [ $fail = 0 ] && echo "REGISTRY SAVE OK"; exit; }
done
export TITANIA_PREFIX="$T/pfx"; mkdir "$T/pfx" "$T/f"; fast_looks
step prep "Z:$T/f"; quiet
faults="LD_PRELOAD=$(dirname "$EXE")/regfault.so REGFAULT_ON=$T/on"
# fresh: each case starts from the prepared prefix, whatever the ones before did to theirs
P="$T/pfx" n=0
# (Titania's own files, 470 MB, are shared by hard links: /tmp is memory)
fresh() {
    n=$((n + 1)); export TITANIA_PREFIX="$T/pfx$n"; L="$TITANIA_PREFIX/user.reg.log"
    mkdir "$TITANIA_PREFIX"; cp -al "$P/drive_c" "$TITANIA_PREFIX" || fail=1
    for p in "$P"/* "$P"/.[!.]*; do
        [ "$p" = "$P/drive_c" ] || [ ! -e "$p" ] || cp -a "$p" "$TITANIA_PREFIX" || fail=1
    done
}

rchar() { sed -n 's/^rchar: //p' /proc/$1/io; }
mark() { od -An -tu8 -j$1 -N8 "$TITANIA_PREFIX/registry.gen" | tr -d ' '; }   # 24 system.reg's, 32 user.reg's: a compaction is replacing the files
# compacting u|m: a process ($grow) in a compaction, held between its two renames for as long as $T/on exists. It has the lock:
# until it is killed no other one, a service that starts for instance, can finish the compaction and clear the mark
compacting() {
    h=user g=32; [ $1 = u ] || h=system g=24
    rm -f "$T/on.hit"; : >"$T/on"
    env $faults REGFAULT=p:$h.reg.log.new "$R" "$EXE" grow $1 >/dev/null 2>&1 8>&- 9>&- & grow=$!
    i=0; while [ ! -e "$T/on.hit" ] && [ $i -lt 400 ]; do sleep 0.05; i=$((i + 1)); done
    [ -e "$T/on.hit" ] || { fail=1; echo "$what: no compaction"; }
    [ "$(mark $g)" = 1 ] || { fail=1; echo "$what: a compaction that did not end has no mark"; }
}
if sel records; then
# a writer killed in the middle of a record: the next writer must not complete it
fresh
printf 'S 134000000000000000 "Software\\\\TTSave" "Keep"=hex(3):0102' >>"$L"
step set Torn1; step base; step get Torn1
fresh
printf 'D 134000000000000000 "Software\\\\TTSave' >>"$L"
step set Torn2; step base; step get Torn2
fresh
# such a line from an earlier version, already completed
printf 'D 134000000000000000 "Software\\\\TTSave\n' >>"$L"
step base

fi
# a prefix this user may not write to: 5, with its lock files and without
if sel access && [ "$(id -u)" != 0 ]; then for l in with without; do
    what="no write access, $l lock files"; fresh; step set Logged; [ $l = with ] || rm "$TITANIA_PREFIX"/*.reg.lock
    chmod a-w "$TITANIA_PREFIX" "$TITANIA_PREFIX"/*.reg*
    serve 8; ask 8 "su New" 5; ask 8 "gu Logged" 1; ask 8 "gu New" e0000002; ask 8 "sm New" 5
    ask 8 Fu 0; ask 8 "du Sub" 5; ask 8 "Su Z:$T/f/saved.dat" 0; step base
    ! grep 'cannot \(lock\|read\)' "$T/err" || fail=1
    : >"$T/on"; serve 9 $faults REGFAULT=n:.reg.lock; ask 9 "gu Logged" 1
    chmod u+w "$TITANIA_PREFIX" "$TITANIA_PREFIX"/*.reg*
    # writable again while the processes run (9: with NFS's locks)
    ask 8 "su Later" 0; ask 8 "sm Later" 0; ask 9 "su Nfs" 0; ask 9 "sm Nfs" 0; ask 8 "gm Nfs" 1; quit 8; quit 9; rm "$T/on"
    step get Later; step get Nfs; step base
done
# its log is of an earlier boot: a refused change does not try the compaction that is due (quiet: nor has a service done it)
what="no write access, old log"; fresh; step set Logged; quiet; S="$TITANIA_PREFIX/system.reg"
sed -i '1s/^\(TITANIA REGLOG 1 [0-9]*\) .*/\1 00000000-0000-0000-0000-000000000000/' "$S.log"
chmod a-w "$TITANIA_PREFIX" "$TITANIA_PREFIX"/*.reg*
serve 8; ask 8 "sm New" 5; was=$(rchar $pid8); for i in $(seq 20); do ask 8 "sm New$i" 5; done; now=$(rchar $pid8)
[ $((now - was)) -lt $((5 * $(stat -c %s "$S"))) ] || { fail=1; echo "$what: 20 refused changes read $((now - was)) bytes"; }
chmod u+w "$TITANIA_PREFIX"; ask 8 "sm Folder" 0   # (it is enough that a new log can be made)
chmod u+w "$TITANIA_PREFIX"/*.reg*; ask 8 "sm Later" 0; quit 8; serve 8; ask 8 "gm Folder" 1; ask 8 "gm Later" 1; ask 8 "gm Old" 1; quit 8
# a registry.gen this user may never open: a log of an earlier boot is compacted all the same, or no other process sees the
# volatile keys and loaded hives that only a log of this boot carries
for logs in 644 444; do
    what="no access to registry.gen, logs $logs"; fresh; step set Logged; quiet; cp "$T/f/load.dat" "$T/f/g$logs.dat"
    for h in system user; do
        sed -i '1s/^\(TITANIA REGLOG 1 [0-9]*\) .*/\1 00000000-0000-0000-0000-000000000000/' "$TITANIA_PREFIX/$h.reg.log"
    done
    chmod 444 "$TITANIA_PREFIX/registry.gen"; chmod $logs "$TITANIA_PREFIX"/*.reg "$TITANIA_PREFIX"/*.reg.log
    serve 8; ask 8 "su New" 0; ask 8 "sm New" 0
    ask 8 "Load Z:$T/f/g$logs.dat" 0; ask 8 vu 0; ask 8 vm 0; step volatile; step get New; step get Logged; step base; quit 8
done
fi

if sel compaction; then
# a compaction killed between the new snapshot and its log: a process that runs on must not write to the old log
# ("files": the state it leaves, made by hand; "kill": a process that is killed there)
for how in files kill; do
    what=$how; fresh; rm -f "$T/go"; mkfifo "$T/go"
    "$R" "$EXE" hold <"$T/go" >"$T/hold" 2>/dev/null & hold=$!
    exec 8>"$T/go"
    i=0; while ! grep -q ready "$T/hold" && [ $i -lt 200 ]; do sleep 0.05; i=$((i + 1)); done
    U="$TITANIA_PREFIX/user.reg" G="$TITANIA_PREFIX/registry.gen"
    e=$(sed -n 's/^TITANIA REGISTRY 1 //p' "$U")
    if [ $how = files ]; then
        sed "s/^TITANIA REGISTRY 1 $e\$/TITANIA REGISTRY 1 $((e + 1))/; s/^#titania-epoch=$e\$/#titania-epoch=$((e + 1))/" "$U" >"$U.n" && mv "$U.n" "$U"
        printf '\001' | dd of="$G" bs=1 seek=32 conv=notrunc 2>/dev/null
    else
        compacting u
        kill -9 $grow; wait $grow 2>/dev/null; rc=$?; rm "$T/on"
        [ $rc = 137 ] && [ "$(sed -n 's/^TITANIA REGISTRY 1 //p' "$U")" = $((e + 1)) ] || { fail=1; echo "not killed between the renames (exit code $rc)"; }
    fi
    echo >&8; exec 8>&-
    wait $hold || { fail=1; echo "hold: $(cat "$T/hold")"; }
    step get After; step base; [ $how = files ] || step get Before   # (the file made by hand lacks it)
    [ "$(mark 32)" = 0 ] || { fail=1; echo "$how: the mark of the dead compaction stays"; }
done

# a process that could not open registry.gen at first. Its changes until then reach the others' watches once it can; a compaction
# that died without a mark is found and finished; it compacts nothing itself, for it could leave no mark
what="registry.gen comes late"; fresh; U="$TITANIA_PREFIX/user.reg"; epoch() { sed -n 's/^TITANIA REGISTRY 1 //p' "$U"; }
: >"$T/on"; e=$(epoch); env $faults REGFAULT=o:registry.gen:24 "$R" "$EXE" grow u >/dev/null 2>&1
[ "$(epoch)" = "$e" ] || { fail=1; echo "$what: a compaction without a mark"; }
serve 8 $faults REGFAULT=o:registry.gen:24; serve 9
ask 9 Wu 0; ask 8 "su Early" 0; tell 9 wu; sleep 0.5; rm "$T/on"; ask 8 "gu Old" 1; expect 9 wu 0; ask 9 "gu Early" 1; quit 8; quit 9
fresh; U="$TITANIA_PREFIX/user.reg"; : >"$T/on"; serve 8 $faults REGFAULT=o:registry.gen:24; ask 8 "su Before" 0; e=$(epoch)
sed "1s/^TITANIA REGLOG 1 $e /TITANIA REGLOG 1 $((e + 1)) /" "$L" >"$L.new"
sed "s/^TITANIA REGISTRY 1 $e\$/TITANIA REGISTRY 1 $((e + 1))/; s/^#titania-epoch=$e\$/#titania-epoch=$((e + 1))/" "$U" >"$U.n" && mv "$U.n" "$U"
rm "$T/on"; ask 8 "su After" 0; step get After; step get Before; step base; quit 8

fi
# a log that cannot be read is not replaced by a new one (as root it can always be read)
if sel records && [ "$(id -u)" != 0 ]; then
    fresh; step set Logged; cp "$L" "$T/log"
    chmod 000 "$L"; step unread; chmod 644 "$L"
    cmp "$L" "$T/log" || fail=1
    step get Logged; step base
fi

if sel faults; then
# files that cannot be opened or read are neither empty nor old: a change fails (3f8: ERROR_REGISTRY_IO_FAILED), nothing is lost
while read -r f code status; do
    what="fault $f"; fresh; step set First
    serve 8 $faults REGFAULT=$f; serve 9
    ask 9 "su Logged" 0
    case $f in o:*)   # the snapshot this process has read already: it need not open it, and nothing is lost
        : >"$T/on"; ask 8 "su Known" 0; rm "$T/on"; step get Logged; step get Known
        step grow; step grow;;   # two compactions (2 epochs) so follow() cannot skip opening user.reg
    esac
    cp "$L" "$T/log"; : >"$T/on"
    ask 8 "su After" $code; ask 8 "nu N" $status
    ask 8 Cu $code; ask 8 "gu Big" e0000002   # (a tree change that cannot be saved is not in memory either)
    cmp "$L" "$T/log" || { fail=1; echo "$what: the log was changed"; }
    rm "$T/on"
    ask 8 "su Later" 0; ask 8 "gu Logged" 1
    step get Logged; step get Later; quit 8; quit 9; step base
done <<END
o:user.reg:24 3f8 c000014d
r:user.reg.log:5 3f8 c000014d
o:user.reg:30 13 c00000a2
END
# tt_errno_to_win: EDQUOT is a full disk, EIO ERROR_IO_DEVICE
for f in 122:70:c000007f 5:45d:c0000185; do
    s=${f##*:} f=${f%:*}
    what="hive file, errno ${f%:*}"; fresh; : >"$T/on"; serve 8 $faults REGFAULT=o:big.dat:${f%:*}
    ask 8 "Ru Z:$T/f/big.dat" ${f#*:}; ask 8 "Nt Z:$T/f/big.dat" $s; rm "$T/on"; quit 8; step base
done
fi
if sel hives; then
# an application hive that cannot be read again: what another process saved is not written over
what="app hive"; fresh; serve 8 $faults REGFAULT=o:apps.dat:5; serve 9
for i in 8 9; do ask $i "App Z:$T/f/apps.dat" 0; done
ask 8 "sa One" 0; ask 9 "sa Two" 0; : >"$T/on"
ask 8 "sa Three" 3f8; rm "$T/on"; ask 8 "sa Four" 0; ask 9 "ga Four" 1; ask 9 "ga Two" 1; ask 9 "ga Three" e0000002; quit 8; quit 9
# a hive two processes have loaded below HKEY_USERS: each one's changes reach the other, and neither is written over
what="HKEY_USERS hive"; fresh; cp "$T/f/load.dat" "$T/f/x.dat"; serve 8; serve 9
for i in 8 9; do ask $i "X Z:$T/f/x.dat" 0; done
ask 8 "sx One" 0; ask 9 "sx Two" 0; ask 8 "sx Three" 0; ask 9 "dx Sub" 0; ask 8 "dx KeyWithALongNameThatStays" 0; ask 9 "sx Four" 0
quit 8; quit 9; serve 8; ask 8 "X Z:$T/f/x.dat" 0
for v in One Two Three Four Old; do ask 8 "gx $v" 1; done
ask 8 "dx Sub" 2; ask 8 "dx KeyWithALongNameThatStays" 2; quit 8
# a log that cannot be read while the snapshot can: no query parses the snapshot
what="queries without the log"; fresh; serve 9; ask 9 "sm First" 0; : >"$T/on"; serve 8 $faults REGFAULT=o:system.reg.log:5
was=$(rchar $pid8); ask 8 "qm Old" 0; now=$(rchar $pid8); size=$(stat -c %s "$TITANIA_PREFIX/system.reg")
[ $((now - was)) -lt $((50 * size)) ] || { fail=1; echo "$what: 500 queries read $((now - was)) bytes, the snapshot has $size"; }
rm "$T/on"; ask 8 "gm Old" 1; ask 8 "gm First" 1; quit 8; quit 9
fi
if sel equal; then
# a value set to what this process still has in memory, while the files hold another one, or cannot be read: it is saved, or the call fails (RGT-1)
what="equal, another tool wrote"; fresh; U="$TITANIA_PREFIX/user.reg"; step set P; serve 8; ask 8 "gu P" 1
sed 's/^"P"=dword:00000001/"P"=dword:00000002/' "$U" >"$U.n" && ! cmp -s "$U" "$U.n" && mv "$U.n" "$U" || { fail=1; echo "$what: no P in the file"; }
ask 8 "su P" 0; serve 9; ask 9 "gu P" 1; quit 8; quit 9
if [ "$(id -u)" != 0 ]; then   # (as root they can always be read)
    what="equal, unreadable"; fresh; U="$TITANIA_PREFIX/user.reg"; serve 8; serve 9; ask 8 "su Q" 0; ask 9 "tu Q" 0; ino=$(stat -c %i "$U"); ask 9 Gu 0   # (new files, which the other one has to read)
    i=0; while [ "$(stat -c %i "$U")" = "$ino" ] && [ $i -lt 250 ]; do sleep 0.02; i=$((i + 1)); done
    chmod 000 "$U" "$L"; ask 8 "su Q" 5; chmod 644 "$U" "$L"; ask 9 "gu Q" 2; quit 8; quit 9; serve 9; ask 9 "gu Q" 2; quit 9
fi
what="equal, the lock is held"; fresh; serve 8 TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_WAIT=300; serve 9; ask 8 "su Q" 0; ask 9 "tu Q" 0
exec 7>>"${L%.log}.lock"; flock 7; ask 8 "su Q" 3f8; exec 7>&-; ask 9 "gu Q" 2; quit 8; quit 9
what="equal, the file is gone"; fresh; serve 8; ask 8 "App Z:$T/f/apps.dat" 0; ask 8 "sa One" 0; rm "$T/f/apps.dat"; ask 8 "sa One" 0
[ -s "$T/f/apps.dat" ] || { fail=1; echo "$what: no file"; }; quit 8
fi
if sel locks; then
# a tree change that fails because another process holds the lock is taken back from files that may be half written: they are
# read again when the lock is free
for next in "" 0.3; do   # (0.3: yet another process has the lock right after, for so long)
    what="undone without the lock${next:+, held again}"; fresh; serve 8 TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_WAIT=300; ask 8 "su First" 0
    exec 7>>"${L%.log}.lock"; flock 7; mv "$L" "$L.away"
    ask 8 Cu 3f8; mv "$L.away" "$L"; [ -z "$next" ] || { flock "${L%.log}.lock" sleep $next 7>&- 8>&- & sleep 0.1; }
    exec 7>&-; ask 8 "gu First" 1; ask 8 "gu Old" 1; ask 8 "gu Big" e0000002; quit 8
done
# no free descriptor when another process has compacted
what="no descriptors"; fresh; serve 8 $faults REGFAULT=x:user.reg.lock; ask 8 "su First" 0; step grow
: >"$T/on"; ask 8 "su After" 0; step get After; step get First; quit 8; rm "$T/on"
# a file system without flock (ENOLCK, EOPNOTSUPP, ENOSYS, EINVAL): nobody can hold a lock, the hive is saved without; EIO is no such answer
what="no flock"; fresh; : >"$T/on"
for e in 37 95 38 22; do serve 8 $faults REGFAULT=f:.reg.lock:$e; ask 8 "su E$e" 0; ask 8 "sm E$e" 0; quit 8; step get E$e; done
serve 8 $faults REGFAULT=f:.reg.lock:5; ask 8 "su E5" 3f8; quit 8; rm "$T/on"; step base
fi
if sel flock; then
# nor is one of these four while another process holds the lock, or after this one had it
for e in 37 22; do
    what="flock fails while held, errno $e"; fresh; serve 9; serve 8 $faults REGFAULT=f:user.reg.lock:$e TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_WAIT=5000
    exec 7>>"${L%.log}.lock"; flock 7; cp "$L" "$T/log"
    tell 8 "su Held"; sleep 0.5; : >"$T/on"; expect 8 "su Held" 3f8; ask 8 "su After" 3f8
    cmp "$L" "$T/log" || { fail=1; echo "$what: the log was changed"; }
    exec 7>&-; rm "$T/on"; ask 8 "su Free" 0; ask 9 "gu Free" 1; ask 9 "gu Held" e0000002; quit 8; quit 9
done
# without the lock nothing is written
what="no lock"; fresh; : >"$T/on"; serve 8 $faults REGFAULT=o:user.reg.lock:24
ask 8 "su Unlocked" 3f8; rm "$T/on"; ask 8 "su Locked" 0; ask 8 "gu Unlocked" e0000002; step get Locked; quit 8

fi
if sel compaction; then
# a writer killed after its record, before it could tell the others: the next change of another process keeps it, and is the
# later one of the two (both in the log and in that process)
for next in "su Next" "tu Dead"; do
    what="killed before the counter"; fresh; serve 9; ask 9 "su Mine" 0; serve 8 $faults REGFAULT=k:user.reg.log
    : >"$T/on"; tell 8 "su Dead"; eval "wait $pid8"; rc=$?; exec 8>&-; rm "$T/on"
    [ $rc = 137 ] || { fail=1; echo "$what: not killed ($rc)"; }
    v=1; [ "$next" = "su Next" ] || v=2
    ask 9 "$next" 0; ask 9 "gu Dead" $v; serve 8; ask 8 "gu Dead" $v; quit 8; quit 9
done

fi
# a compaction that stops between its renames, while two processes write and one starts. Killed: nothing is lost, volatile keys and
# loaded hives (only in the new log) neither
for c in u m; do
    sel held-$c || continue
    what="compaction $c"; fresh; cp "$T/f/load.dat" "$T/f/l$c.dat"
    serve 8; ask 8 "Load Z:$T/f/l$c.dat" 0; ask 8 vu 0; ask 8 vm 0; serve 9; ask 9 "s$c Mine" 0
    compacting $c
    # it holds the lock: others give up after a while, and read what is there
    export TITANIA_TEST_REG_WAIT=300
    step volatile; step base; [ $c = m ] || step set Blocked 1016
    unset TITANIA_TEST_REG_WAIT
    tell 8 "s$c W1"; tell 9 "s$c W2"
    "$R" "$EXE" volatile >"$T/start" 2>&1 8>&- 9>&- & start=$!
    sleep 0.3; kill -9 $grow; wait $grow 2>/dev/null
    expect 8 "s$c W1" 0; expect 9 "s$c W2" 0
    wait $start || { fail=1; echo "$what: a process started meanwhile:"; cat "$T/start"; }
    rm "$T/on"
    ask 8 "gl Old" 1; ask 9 "gl Old" 1; ask 9 "s$c Then" 0
    ask 8 "g$c W2" 1; ask 8 "g$c Then" 1; ask 9 "g$c W1" 1; step volatile; step base
    [ "$(mark 24)$(mark 32)" = 00 ] || { fail=1; echo "$what: the mark stays"; }
    quit 8; quit 9
done

if sel hives; then
# RegLoadKey while another process saves the file: what it saved is not written over
what="load"; fresh; cp "$T/f/load.dat" "$T/f/lk.dat"
serve 8; ask 8 "Load Z:$T/f/lk.dat" 0; ask 8 "sl Saved" 0; ask 8 Unload 0; quit 8
mv "$T/f/lk.dat" "$T/f/saved.dat"; cp "$T/f/load.dat" "$T/f/lk.dat"
serve 8; exec 7>>"$TITANIA_PREFIX/system.reg.lock"; flock 7
tell 8 "Load Z:$T/f/lk.dat"; sleep 0.5; mv "$T/f/saved.dat" "$T/f/lk.dat"; exec 7>&-
expect 8 "Load Z:$T/f/lk.dat" 0; ask 8 "gl Saved" 1; ask 8 "sl More" 0; ask 8 Unload 0
ask 8 "Load Z:$T/f/lk.dat" 0; ask 8 "gl Saved" 1; quit 8

fresh; step load "Z:$T/f"; step write "Z:$T/f"; step unload "Z:$T/f"; step reload "Z:$T/f"
fresh; step app-share "Z:$T/f"
fi

quiet
[ $fail = 0 ] && echo "REGISTRY SAVE OK"

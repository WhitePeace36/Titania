#!/bin/sh
# tests/registry_save.sh <runtime> <test exe>: registry changes on a full disk and after a writer's death, hives several
# processes have loaded (tests/test_registry_save_1440.c).
# "full" needs a small tmpfs of its own: unprivileged user namespaces.
R=$(realpath "$1") EXE=$(realpath "$2"); SELF=$(realpath "$0")
fail=0
# step NAME [ARG...]: one process, which must say "NAME OK" and end with 0
step() {
    out=$("$R" "$EXE" "$@" 2>"$T/err"); rc=$?
    if [ $rc != 0 ] || ! printf '%s\n' "$out" | grep -q "^$1 OK"; then
        fail=1; echo "step $* (exit code $rc):"; printf '%s\n' "$out"; tail -3 "$T/err"
    fi
}
if [ "$3" = full ]; then   # inside the namespace: $4 the mount point
    T=$(mktemp -d) || exit 1
    mount -t tmpfs -o size=128m tt "$4" || exit 1
    export TITANIA_PREFIX="$4/pfx"; mkdir -p "$TITANIA_PREFIX" "$4/f"
    W="Z:$4/f"
    step prep "$W"
    app=$(cksum <"$4/f/app.dat") load=$(cksum <"$4/f/load.dat")
    dd if=/dev/zero of="$4/fill" bs=4k 2>/dev/null
    step full "$W"
    step base
    step small; n=$(printf '%s\n' "$out" | sed -n 's/^saved //p')
    step small-check "${n:-x}"
    step tiny
    step kept
    [ "$app" = "$(cksum <"$4/f/app.dat")" ] || { fail=1; echo "a failed save changed the application hive"; }
    rm "$4/fill" "$4/f/new.dat"
    step free
    step small-check "${n:-x}"
    # a loaded hive whose file is on the full disk, the prefix is not
    export TITANIA_PREFIX="$T/pfx"; mkdir "$T/pfx"
    dd if=/dev/zero of="$4/fill" bs=4k 2>/dev/null
    step mount-full "$W"
    [ "$load" = "$(cksum <"$4/f/load.dat")" ] || { fail=1; echo "a failed save changed the loaded hive"; }
    rm -rf "$T"
    [ $fail = 0 ]; exit
fi
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
export TITANIA_PREFIX="$T/pfx"; mkdir "$T/pfx" "$T/f" "$T/mnt"
step prep "Z:$T/f"
# fresh: each case starts from the prepared prefix, whatever the ones before did to theirs
P="$T/pfx" n=0
fresh() {
    n=$((n + 1)); export TITANIA_PREFIX="$T/pfx$n"; L="$TITANIA_PREFIX/user.reg.log"
    flock "$P/system.reg.lock" flock "$P/user.reg.lock" cp -a "$P" "$TITANIA_PREFIX" || fail=1
}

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

# a compaction killed between the new snapshot and its log: a process that runs on must not write to the old log
# ("files": the state it leaves, made by hand; "kill": a process that is killed there, TITANIA_TEST_REG_KILL)
for how in files kill; do
    fresh; rm -f "$T/go"; mkfifo "$T/go"
    "$R" "$EXE" hold <"$T/go" >"$T/hold" 2>/dev/null & hold=$!
    exec 8>"$T/go"
    i=0; while ! grep -q ready "$T/hold" && [ $i -lt 200 ]; do sleep 0.05; i=$((i + 1)); done
    U="$TITANIA_PREFIX/user.reg" G="$TITANIA_PREFIX/registry.gen"
    e=$(sed -n 's/^TITANIA REGISTRY 1 //p' "$U")
    if [ $how = files ]; then
        sed "s/^TITANIA REGISTRY 1 $e\$/TITANIA REGISTRY 1 $((e + 1))/; s/^#titania-epoch=$e\$/#titania-epoch=$((e + 1))/" "$U" >"$U.n" && mv "$U.n" "$U"
        printf '\001' | dd of="$G" bs=1 seek=32 conv=notrunc 2>/dev/null
    else
        TITANIA_TEST_HOOKS=1 TITANIA_TEST_REG_KILL=1 "$R" "$EXE" grow >/dev/null 2>&1 8>&-; rc=$?
        [ $rc = 137 ] && [ "$(sed -n 's/^TITANIA REGISTRY 1 //p' "$U")" = $((e + 1)) ] || { fail=1; echo "not killed between the renames (exit code $rc)"; }
        [ "$(od -An -tu8 -j32 -N8 "$G" | tr -d ' ')" = 1 ] || { fail=1; echo "a compaction that did not end has no mark"; }
    fi
    echo >&8; exec 8>&-
    wait $hold || { fail=1; echo "hold: $(cat "$T/hold")"; }
    step get After; step base; [ $how = files ] || step get Before   # (the file made by hand lacks it)
    [ "$(od -An -tu8 -j32 -N8 "$G" | tr -d ' ')" = 0 ] || { fail=1; echo "$how: the mark of the dead compaction stays"; }
done

# a log that cannot be read is not replaced by a new one (as root it can always be read)
if [ "$(id -u)" != 0 ]; then
    fresh; step set Logged; cp "$L" "$T/log"
    chmod 000 "$L"; step unread; chmod 644 "$L"
    cmp "$L" "$T/log" || fail=1
    step get Logged; step base
fi

fresh; step load "Z:$T/f"; step write "Z:$T/f"; step unload "Z:$T/f"; step reload "Z:$T/f"
fresh; step app-share "Z:$T/f"

if unshare -rm sh -c "mount -t tmpfs tt '$T/mnt'" 2>/dev/null; then unshare -rm sh "$SELF" "$R" "$EXE" full "$T/mnt" || fail=1
else echo "SKIPPED: the full disk (no unprivileged user namespaces)"; fi
[ $fail = 0 ] && echo "REGISTRY SAVE OK"

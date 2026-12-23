#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/file_saves.sh <runtime> <test exe>: test_file_saves_1440 full, with its folder on a 256 KiB file system
# sh tests/sandbox.sh -w "$PWD/build" sh tests/file_saves.sh <runtime> <test exe> native: with files another program of this system holds an flock on
# sh tests/sandbox.sh -w "$PWD/build" sh tests/file_saves.sh <runtime> <test exe> names: in folders whose names Windows would change, with 400 descriptors
# sh tests/sandbox.sh -w "$PWD/build" sh tests/file_saves.sh <runtime> <test exe> console: on a terminal of its own, with standard output in a file
. "$(dirname "$0")/in_sandbox.sh"
R=$(realpath "$1") EXE=$(realpath "$2")
T=$(mktemp -d) || exit 1
W="Z:$(printf %s "$T" | tr / '\\')"
if [ "$3" = native ]; then
    command -v flock >/dev/null || { rmdir "$T"; echo 'flock(1) of util-linux is missing'; exit 1; }
    trap 'touch "$T/release"; wait; rm -rf "$T"' EXIT
    for f in ini xml; do
        printf '[old]\r\nkeep=1\r\n' >"$T/held.$f"
        flock -x "$T/held.$f" sh -c 'touch "$1"; i=0; while [ ! -e "$2" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done' x "$T/up.$f" "$T/release" &
    done
    printf old >"$T/writeonly.xml"; chmod 200 "$T/writeonly.xml"
    i=0
    until [ -e "$T/up.ini" ] && [ -e "$T/up.xml" ]; do
        [ $i -lt 1500 ] || { echo 'the flock holders did not start'; exit 1; }
        sleep 0.02; i=$((i + 1))
    done
    "$R" "$EXE" native "$W"; rc=$?
    [ "$(stat -c %s "$T/writeonly.xml")" -gt 40000 ] || { echo "the write-only file was not saved"; rc=1; }
    exit $rc
fi
if [ "$3" = console ]; then
    command -v script >/dev/null || { rmdir "$T"; echo 'script(1) of util-linux is missing'; exit 1; }
    trap 'rm -rf "$T"' EXIT
    R=$R EXE=$EXE OUT=$T/out script -qec '"$R" "$EXE" console >"$OUT"' /dev/null </dev/null; rc=$?
    cat "$T/out"
    exit $rc
fi
if [ "$3" = names ]; then
    trap 'chmod 700 "$T/closed"; rm -rf "$T"' EXIT
    mkdir "$T/R.E.M." "$T/R.E.M" "$T/Who is it?" "$T/closed"; chmod 0 "$T/closed"; rc=0
    for d in "R.E.M." "Who is it?"; do
        (cd "$T/$d" && prlimit --nofile=400:400 "$R" "$EXE" names "$W") || { echo "in the folder $d"; rc=1; }
    done
    exit $rc
fi
bwrap --dev-bind / / true 2>/dev/null || { rmdir "$T"; echo 'no usable bwrap'; exit 0; }
trap 'rm -rf "$T"' EXIT
bwrap --dev-bind / / --size 262144 --tmpfs "$T" "$R" "$EXE" full "$W"

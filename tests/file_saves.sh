#!/bin/sh
# tests/file_saves.sh <runtime> <test exe>: test_file_saves_1440 full, with its folder on a 256 KiB file system
# tests/file_saves.sh <runtime> <test exe> native: with files another program of this system holds an flock on
R=$(realpath "$1") EXE=$(realpath "$2")
T=$(mktemp -d) || exit 1
W="Z:$(printf %s "$T" | tr / '\\')"
if [ "$3" = native ]; then
    trap 'touch "$T/release"; wait; rm -rf "$T"' EXIT
    for f in ini xml; do
        printf '[old]\r\nkeep=1\r\n' >"$T/held.$f"
        flock -x "$T/held.$f" sh -c 'touch "$1"; i=0; while [ ! -e "$2" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done' x "$T/up.$f" "$T/release" &
    done
    printf old >"$T/writeonly.xml"; chmod 200 "$T/writeonly.xml"
    until [ -e "$T/up.ini" ] && [ -e "$T/up.xml" ]; do sleep 0.02; done
    "$R" "$EXE" native "$W"; rc=$?
    [ "$(stat -c %s "$T/writeonly.xml")" -gt 40000 ] || { echo "the write-only file was not saved"; rc=1; }
    exit $rc
fi
bwrap --dev-bind / / true 2>/dev/null || { rmdir "$T"; echo 'no usable bwrap'; exit 0; }
trap 'rm -rf "$T"' EXIT
bwrap --dev-bind / / --size 262144 --tmpfs "$T" "$R" "$EXE" full "$W"

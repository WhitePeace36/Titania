#!/bin/sh
# tests/test_disk_full_1440.c in a fresh prefix. Run in build*/tests: disk_full.sh PART...   (RUNTIME: the titania to test)
# The full disks are small file systems of a namespace of their own, never the host's
. "$(dirname "$0")/in_sandbox.sh"
T=${RUNTIME:-../titania}; ok=1
export TITANIA_STRICT=1 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server
P=$(mktemp -d) || exit 1
trap 'rm_prefixes "$T" "$P"' EXIT
export TITANIA_PREFIX="$P/pfx"; mkdir "$P/pfx"
run() { "$@" test_disk_full_1440.exe "$part" "Z:$P/$part" > "$P/out" 2> "$P/err"; r=$?
    [ $r = 0 ] && tr -d '\r' < "$P/out" | grep -q "^$part OK" || { echo "FAIL: $part $mode: exit code $r"; cat "$P/out"; tail -3 "$P/err"; ok=0; }; }
for part; do
    mode=
    mkdir "$P/$part"
    case $part in
    excl) for mode in TT_SLOW TT_NOLINK TT_SMB; do run env LD_PRELOAD="$PWD/norename.so" $mode=1 "$T"; done ;;
    full) run bwrap --dev-bind / / --size 1048576 --tmpfs "$P/full" "$T" ;;
    drivers)
        s=$P/pfx/drive_c/windows/system32
        "$T" hello.exe > /dev/null 2>&1   # (makes the prefix)
        mkdir -p "$s/catroot" "$s/DriverStore/FileRepository"
        run bwrap --dev-bind / / --size 262144 --tmpfs "$s/catroot" --size 262144 --tmpfs "$s/DriverStore/FileRepository" "$T" ;;
    *) run "$T" ;;
    esac
done
[ $ok = 1 ] && echo "DISK FULL 1440 OK"
[ $ok = 1 ]

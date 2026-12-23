#!/bin/sh
# The deletes that must not reach the user's files (tests/delguard_590.c), in a folder of this test's own:
# BUILD/titania-test-delguard, which is also drive T: and holds a fake $HOME (var/home/u). A regression loses that
# folder only. Usage: sh tests/sandbox.sh -w "$PWD/build" sh tests/delguard_590.sh BUILD-DIR (absolute), TITANIA_PREFIX set. Prints DELGUARD OK.
. "$(dirname "$0")/in_sandbox.sh"
B=$1
P=$TITANIA_PREFIX
D=$B/titania-test-delguard
case $B in /*/*) ;; *) echo "FAIL: no build directory"; exit 1 ;; esac
case $P in /*/*) ;; *) echo "FAIL: no private prefix"; exit 1 ;; esac
[ -d "$P/drive_c" ] || "$B/titania" "$B/tests/hello.exe" >/dev/null 2>&1
T="$P/dosdevices/t:" L="$P/drive_c/users/ttguard"
[ ! -e "$T" ] || [ -L "$T" ] || { echo "FAIL: $T is not ours"; exit 1; }
rm -rf "${D:?}"
mkdir -p "$D/var/home/u" "$D/up/a/over" "$D/keep" "$D/docs" "$P/dosdevices" "$L" || exit 1
trap 'rm -f "$T" "$L/Documents"; rmdir "$L" 2>/dev/null' EXIT
ln -sfn "$D" "$T" && ln -sfn "$D/docs" "$L/Documents" || exit 1
for d in . var/home/u up keep docs; do echo canary >"$D/$d/canary.txt" || exit 1; done
# host names that lead two folders up when they are decoded or used as Windows paths: ..<overlong />.., ..\..
mkdir "$D/up/a/over/$(printf '..\300\257..')" "$D/up/a/over/..\\.."
HOME="$D/var/home/u" XDG_DATA_HOME="$D/trash" TITANIA_STRICT=1 \
    "$B/titania" "$B/tests/delguard_590.exe" "$(printf 'Z:%s' "$D" | tr / '\\')"
R=$?
for d in . var/home/u up keep docs; do [ -f "$D/$d/canary.txt" ] || { echo "FAIL: lost $d/canary.txt"; R=1; }; done
[ $R = 0 ] && echo DELGUARD OK
exit $R

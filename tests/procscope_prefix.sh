#!/bin/sh
# A prefix is a machine of its own (topic 581): a program finds the windows of its prefix's other processes, and none of
# another prefix's. Run from the repository root: tests/procscope_prefix.sh [build-dir]. Prints PROCSCOPE PREFIX OK.
cd "$(dirname "$0")/.." || exit 1
B=$(cd "${1:-build}" && pwd) || exit 1
T=$(mktemp -d "$B/procscope-test.XXXXXX") || exit 1
P=
trap '[ -n "$P" ] && kill $P 2>/dev/null; wait; rm -rf "$T"' EXIT
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 WAYLAND_DISPLAY=titania-none-$$
mkdir "$T/a" "$T/b"
cd "$B/tests" || exit 1
TITANIA_PREFIX="$T/a" ../titania xwindow.exe sleeper XwPrefixTest >/dev/null 2>&1 & P=$!
a=$(TITANIA_PREFIX="$T/a" ../titania procscope_581.exe window XwPrefixTest 1 2>&1)
b=$(TITANIA_PREFIX="$T/b" ../titania procscope_581.exe window XwPrefixTest 0 2>&1)
case "$a/$b" in
*"WINDOW OK"*/*"WINDOW OK"*) echo "PROCSCOPE PREFIX OK" ;;
*) echo "FAIL: the window's own prefix: $a; another one: $b"; exit 1 ;;
esac

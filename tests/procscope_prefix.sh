#!/bin/sh
# A prefix is a machine of its own (topic 581): a program finds the windows of its prefix's other processes, and none of
# another prefix's. Then the processes of one prefix where the runtime directory or the descriptors are missing.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/procscope_prefix.sh [build-dir]. Prints PROCSCOPE PREFIX OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=$(cd "${1:-build}" && pwd) || exit 1
T=$(mktemp -d "$B/procscope-test.XXXXXX") || exit 1
P=
trap '[ -n "$P" ] && { kill $P 2>/dev/null; wait $P 2>/dev/null; }; rm_prefixes "$B/titania" "$T"' EXIT
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_BUNDLED=0 WAYLAND_DISPLAY=titania-none-$$
old_prefix "$T/a"
old_prefix "$T/b"
cd "$B/tests" || exit 1
TITANIA_PREFIX="$T/a" ../titania xwindow.exe sleeper XwPrefixTest >/dev/null 2>&1 & P=$!
a=$(TITANIA_PREFIX="$T/a" ../titania procscope_581.exe window XwPrefixTest 1 2>&1)
b=$(TITANIA_PREFIX="$T/b" ../titania procscope_581.exe window XwPrefixTest 0 2>&1)
c=$(TITANIA_PREFIX="$T/a" XDG_RUNTIME_DIR="$T/none" ../titania procscope_581.exe parent 2>&1)   # no runtime directory: no process list
d=$(ulimit -n 256; TITANIA_PREFIX="$T/a" ../titania procscope_581.exe short 2>&1)
case "$a/$b/$c/$d" in
*"WINDOW OK"*/*"WINDOW OK"*/*"PARENT OK"*/*"SHORT OK"*) echo "PROCSCOPE PREFIX OK" ;;
*) echo "FAIL: the window's own prefix: $a; another one: $b; no runtime directory: $c; few descriptors: $d"; exit 1 ;;
esac

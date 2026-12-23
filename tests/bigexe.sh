#!/bin/sh
# A program with a large payload appended after its sections (an Inno Setup installer with its data: 4Classic's is
# 1.6 GiB) loads: the loader maps the headers and sections only. Bug: the whole file was mapped and a 32-bit
# process had no room for it (the load failed with ERROR_MOD_NOT_FOUND, "failed to load"). The payload here is a
# sparse 3.5 GiB hole (no disk space). Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/bigexe.sh [build-dir]. Prints BIGEXE OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/bigexe.XXXXXX") || exit 1
trap 'rm -rf "$T"' EXIT
[ -f "$B/tests/hello.exe" ] || { echo "FAIL: $B/tests/hello.exe is not built"; exit 1; }
cp "$B/tests/hello.exe" "$T/big.exe" && truncate -s 3758096384 "$T/big.exe" || { echo "SKIP: no sparse file"; exit 0; }
out=$(TITANIA_VCREDIST=0 "$R" "$T/big.exe" a 2>&1)
if printf '%s' "$out" | grep -q "kernel32=yes"; then echo "BIGEXE OK"; else printf '%s\n' "$out" | tail -5; echo "FAIL: a program with 3.5 GiB appended does not load"; exit 1; fi

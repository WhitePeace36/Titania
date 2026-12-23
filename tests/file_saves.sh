#!/bin/sh
# tests/file_saves.sh <runtime> <test exe>: test_file_saves_1440 full, with its folder on a 256 KiB file system
R=$(realpath "$1") EXE=$(realpath "$2")
T=$(mktemp -d) || exit 1
bwrap --dev-bind / / true 2>/dev/null || { rmdir "$T"; echo 'no usable bwrap'; exit 0; }
trap 'rm -rf "$T"' EXIT
bwrap --dev-bind / / --size 262144 --tmpfs "$T" "$R" "$EXE" full "Z:$(printf %s "$T" | tr / '\\')"

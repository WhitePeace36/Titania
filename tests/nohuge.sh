#!/bin/sh
# nohuge.sh COMMAND...: runs it with "dir Z:<directory>\" added, a small tmpfs without huge pages: on /tmp or /dev/shm mounted
# with huge=always a file's first byte takes up to 2 MiB, which hides what a test wants to see in AllocationSize
. "$(dirname "$0")/in_sandbox.sh"
d=$(mktemp -d) || exit 1
trap 'rmdir "$d" 2>/dev/null' EXIT
unshare -rm sh -c 'd=$1; shift; mount -t tmpfs -o huge=never,size=600m titania-test "$d" 2>/dev/null || mount -t tmpfs -o size=600m titania-test "$d" || exit 1
    exec "$@" dir "Z:$d\\"' sh "$d" "$@"

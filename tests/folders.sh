#!/bin/sh
# folders.sh FOLDER_OF_THE_TESTS PART...: test_folders_1440.exe with an empty folder on each of two file systems and a readdir as strict as POSIX allows.
. "$(dirname "$0")/in_sandbox.sh"
B=$1; shift
T=$B/../titania X=$B/test_folders_1440.exe
D=$(mktemp -d /tmp/ttfo-XXXXXX) O=$(mktemp -d /dev/shm/ttfo-XXXXXX) || exit 1
trap 'rm -rf "$D" "$O"' EXIT
win() { printf 'Z:%s' "$1" | tr / '\\'; }
fail=0
for part; do
    d=$D/tt_reads_$part; mkdir "$d"
    case $part in
    threads)
        (cd "$d" && seq -f f%g 0 2999 | xargs touch)   # (a program that makes them reads the whole folder for each: B-1)
        LD_PRELOAD=$B/one_dirent.so "$T" "$X" threads "$(win "$d")" || fail=1;;
    *)  "$T" "$X" "$part" "$(win "$d")" "$(win "$O")" || fail=1;;
    esac
done
[ $fail = 0 ] && echo "TEST_FOLDERS_1440 OK"
exit $fail

#!/bin/sh
# sh tests/sandbox.sh -w "$PWD/build" sh tests/tools_data.sh <runtime> <test exe>: test_tools_data_1440 bin, the home trash on another
# file system (/dev/shm) than the prefix (/tmp), whose own trash is /tmp/.Trash-<uid>
. "$(dirname "$0")/in_sandbox.sh"
T=$(mktemp -d /tmp/ttd-XXXXXX) || exit 1
H=$(mktemp -d /dev/shm/ttd-XXXXXX) || exit 1
trash=/tmp/.Trash-$(id -u)
[ ! -e "$trash" ] && [ ! -e /tmp/.Trash ] || { echo "$trash is there"; exit 1; }   # (never one of the user's)
run=$1
trap 'rm_prefixes "$run" "$T"; rm -rf "$H" "$trash"' EXIT
mkdir -p "$T/pfx" "$H/Trash/info" "$H/Trash/files"
# a file of the user's own in the home trash: it stays, as the one of drive Z: in the other trash
printf '[Trash Info]\nPath=/home/user/own.txt\nDeletionDate=2026-01-02T03:04:05\n' >"$H/Trash/info/own.txt.trashinfo"; : >"$H/Trash/files/own.txt"
TITANIA_PREFIX=$T/pfx XDG_DATA_HOME=$H "$1" "$2" bin "Z:$(printf %s "$T" | tr / '\\')" || exit 1
for f in "$H/Trash/files/own.txt" "$H/Trash/info/own.txt.trashinfo" "$trash/files/other.txt" "$trash/info/other.txt.trashinfo"; do
    [ -e "$f" ] || { echo "FAIL: $f of the user was deleted"; exit 1; }
done
# a home trash that is a link to the other one: every item counts once (bin asks for 2 items of 8 bytes)
mkdir "$H/link"; ln -s "$trash" "$H/link/Trash"
TITANIA_PREFIX=$T/pfx XDG_DATA_HOME=$H/link "$1" "$2" bin "Z:$(printf %s "$T" | tr / '\\')" || exit 1
left=$(find "$trash" "$H/Trash" -name 'one.txt*' -o -name 'd' -o -name 'd.trashinfo'); [ -z "$left" ] || { echo "FAIL: left in the bin: $left"; exit 1; }
# who only counts makes nothing in the trash and leaves its mode
rm -rf "$trash"/files "$trash"/info; chmod 775 "$trash"
TITANIA_PREFIX=$T/pfx XDG_DATA_HOME=$H "$1" "$2" look || exit 1
[ "$(stat -c %a "$trash")" = 775 ] && [ -z "$(ls -A "$trash")" ] || { echo "FAIL: SHQueryRecycleBin changed $trash: $(stat -c %a "$trash") $(ls -A "$trash")"; exit 1; }

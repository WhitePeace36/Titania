#!/usr/bin/env bash
# test_rename_handle_1440 with files that Linux programs made outside of the prefix: names with a colon, and the empty stream
# that a program killed while it renamed its file to ":x" left behind. Usage: rename_host_files.sh <build directory>
B=$(cd "${1:-build}" && pwd) || exit 1
T=$(mktemp -d "${TMPDIR:-/tmp}/titania-hostfiles.XXXXXX"); trap 'rm -rf "$T"' EXIT
cd "$T" || exit 1
echo m > Movie; echo 2 > "Movie: Part 2.mkv"; echo n > notes; echo y > notes:2024; printf 'old text' > old; : > old:x
python3 -I -c 'import os; os.setxattr("old:x", "user.titania.streams", b"1")' || exit 1
cd "$B/tests" && ../titania test_rename_handle_1440.exe host "Z:$(printf '%s' "$T" | tr / '\\')"

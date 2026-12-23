#!/usr/bin/env bash
# test_rename_handle_1440 in a folder of a case-insensitive host file system (tmpfs with casefold), where rename(2) of "old" to
# "OLD" does nothing: the rename goes through another name. Bug: a replacing rename by handle of a non-ASCII name to its other
# case unlinked the file. Usage: rename_casefold.sh <build directory>
. "$(dirname "$0")/in_sandbox.sh"
B=$(cd "${1:-build}" && pwd) || exit 1
T=$(mktemp -d "${TMPDIR:-/tmp}/titania-casefold.XXXXXX"); trap 'rm -rf "$T"' EXIT
mkdir "$T/m"
cat > "$T/run.sh" <<'EOF'
mount -t tmpfs -o casefold titania "$1/m" 2>/dev/null && mkdir "$1/m/d" && chattr +F "$1/m/d" 2>/dev/null || exit 77
: > "$1/m/d/probe"; [ -e "$1/m/d/PROBE" ] || exit 77
rm "$1/m/d/probe"; cd "$2/tests" && exec ../titania test_rename_handle_1440.exe "$3"
EOF
unshare -rm sh "$T/run.sh" "$T" "$B" "Z:$(printf '%s' "$T/m/d/" | tr / '\\')"; r=$?
[ $r = 77 ] && { echo "CASEFOLD SKIP: needs unshare -rm, chattr and a kernel whose tmpfs knows casefold"; exit 0; }
exit $r

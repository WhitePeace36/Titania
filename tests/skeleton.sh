#!/bin/sh
# The Windows skeleton (gen/skeleton.txt, src/skeleton.cpp, src/registry.cpp seed_skeleton) and titania --check-prefix.
#  1. A fresh prefix has every entry Titania provides: --check-prefix reports nothing missing, tests/skeleton.c sees
#     the folders, drivers\etc files and registry entries through the APIs.
#  2. A second start changes nothing (no file, no registry write); --check-prefix writes nothing.
#  3. An existing prefix of an older list (the test hook TITANIA_TEST_SKELETON_VERSION) that lacks entries gets them at
#     the first start of this list, once; the user's files and values stay as they are.
# Run from the repository root: tests/skeleton.sh [build-dir]. Prints SKELETON SH OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
EXE=$(cd "$B/tests" && pwd)/skeleton.exe
T=$(mktemp -d "$(cd "$B" && pwd)/skeleton-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap '[ -n "$KEEP" ] || rm -rf "$T"' EXIT
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
export TITANIA_VCREDIST=0 TITANIA_STRICT=1
unset TITANIA_TEST_HOOKS TITANIA_TEST_SKELETON_VERSION
# the prefix as a list of (path, type, size, mtime) and the registry files' contents: what a start may not change
snap() { (cd "$1" && find . -path './drive_c/users/*/AppData/Local/Temp' -prune -o -path ./drive_c/windows/temp -prune -o \
          -name '*.lock' -prune -o -printf '%p %y %s %T@\n' | sort; cat ./*.reg ./*.log 2>/dev/null | cksum); }

# ---- 1: a fresh prefix
P=$T/fresh
"$R" --check-prefix "$P" >"$T/c0.txt" 2>&1; rc=$?
[ $rc = 2 ] && grep -q 'is not a prefix' "$T/c0.txt" || { cat "$T/c0.txt"; fail "--check-prefix of a directory that is no prefix: exit 2 (got $rc)"; }
"$R" --check-prefix "$T/a" "$T/b" >"$T/c0.txt" 2>&1; rc=$?
[ $rc = 2 ] && grep -q usage "$T/c0.txt" || { cat "$T/c0.txt"; fail "--check-prefix with two prefixes: usage, exit 2 (got $rc)"; }
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/fresh.txt" 2>&1 || { cat "$T/fresh.txt"; fail "fresh prefix (skeleton.exe)"; }
"$R" --check-prefix "$P" >"$T/c1.txt" 2>&1; rc=$?
if [ $rc != 0 ] || grep -q '^MISSING\|^differs' "$T/c1.txt" || ! grep -q '^files: up to date; registry: up to date' "$T/c1.txt"; then
    cat "$T/c1.txt"; fail "--check-prefix of a fresh prefix: nothing missing or different, both stamps current (exit $rc)"
fi
# only other work's entries are absent, each with its owner
grep '^absent' "$T/c1.txt" | grep -qv '(pending: topic \|(not provided by Titania yet)\|(installed by a redistributable' && { grep '^absent' "$T/c1.txt"; fail "absent entries without an owner"; }
# TITANIA_PREFIX names the prefix when no argument does
TITANIA_PREFIX=$P "$R" --check-prefix >"$T/c1b.txt" 2>&1 && grep -q "^prefix $P," "$T/c1b.txt" || { cat "$T/c1b.txt"; fail "--check-prefix without an argument: TITANIA_PREFIX"; }

# ---- 2: the second start and the check change nothing
snap "$P" >"$T/s1.txt"
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/fresh2.txt" 2>&1 || { cat "$T/fresh2.txt"; fail "second start"; }
snap "$P" >"$T/s2.txt"
"$R" --check-prefix "$P" >/dev/null 2>&1
snap "$P" >"$T/s3.txt"
cmp -s "$T/s1.txt" "$T/s2.txt" || { diff "$T/s1.txt" "$T/s2.txt" | head -20; fail "the second start changed the prefix"; }
cmp -s "$T/s2.txt" "$T/s3.txt" || { diff "$T/s2.txt" "$T/s3.txt" | head -20; fail "--check-prefix changed the prefix"; }

# ---- a folder linked out of the prefix (Steam's, a user's own): nothing is created through the link (bug: Program
# Files (x86)\Common Files appeared in the link's target)
P=$T/link
mkdir -p "$T/outside" "$P/drive_c" && ln -s "$T/outside" "$P/drive_c/Program Files (x86)"
TITANIA_PREFIX=$P "$R" "$(dirname "$EXE")/hello.exe" >"$T/link.txt" 2>&1
[ -z "$(ls -A "$T/outside")" ] || { ls -A "$T/outside"; fail "created through a link out of the prefix"; }
[ -d "$P/drive_c/Program Files/Common Files" ] || fail "with a linked folder: the others are created"

# ---- 3: an existing prefix of an older list
P=$T/old
OLD="env TITANIA_TEST_HOOKS=1 TITANIA_TEST_SKELETON_VERSION=0123456789abcdef TITANIA_PREFIX=$P"
$OLD "$R" "$EXE" userdata >"$T/o1.txt" 2>&1 || { cat "$T/o1.txt"; fail "older list: user data"; }
$OLD "$R" "$EXE" remove >"$T/o2.txt" 2>&1 || { cat "$T/o2.txt"; fail "older list: entries removed"; }
rm -rf "$P/drive_c/users/Public/Music" "$P/drive_c/windows/system32/drivers/etc/networks" "$P/drive_c/windows/system32/spool"
command cp -f "$P/drive_c/windows/system32/drivers/etc/hosts" "$T/hosts.user"
# the older list's starts do not bring them back (its stamp is current)
$OLD "$R" "$EXE" kept >"$T/o3.txt" 2>&1 || { cat "$T/o3.txt"; fail "older list: user data kept"; }
[ -e "$P/drive_c/users/Public/Music" ] && fail "older list: a start redid the skeleton although its stamp is current"
"$R" --check-prefix "$P" >"$T/c3.txt" 2>&1; rc=$?
for e in 'dir   C:\\users\\Public\\Music$' 'file  C:\\Windows\\System32\\drivers\\etc\\networks$' 'dir   C:\\Windows\\System32\\spool\\drivers\\color$' \
         'key   HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall$' 'value HKLM\\SYSTEM\\Setup | SystemSetupInProgress$'; do
    grep -q "^MISSING  $e" "$T/c3.txt" || fail "--check-prefix does not list the missing $e"
done
# (a 32-bit program changed the 32-bit view's)
grep -Eq '^differs  value HKLM\\SOFTWARE\\(Wow6432Node\\)?Microsoft\\Windows NT\\CurrentVersion \| BuildBranch: "mine"' "$T/c3.txt" || fail "--check-prefix does not list a changed value"
grep -q 'files: not yet brought up to date.*registry: not yet brought up to date' "$T/c3.txt" || fail "--check-prefix: the stamps of the older list"
[ $rc = 1 ] || { cat "$T/c3.txt"; fail "--check-prefix with entries missing: exit 1 (got $rc)"; }
# this list's first start: back, the user's data unchanged
TITANIA_PREFIX=$P "$R" "$EXE" restored >"$T/o4.txt" 2>&1 || { cat "$T/o4.txt"; fail "the upgrade restored the entries and kept the user's data"; }
[ -d "$P/drive_c/users/Public/Music" ] && [ -f "$P/drive_c/windows/system32/drivers/etc/networks" ] && [ -d "$P/drive_c/windows/system32/spool/drivers/color" ] ||
    fail "the upgrade did not recreate the folders and files"
cmp -s "$T/hosts.user" "$P/drive_c/windows/system32/drivers/etc/hosts" || fail "the upgrade changed the user's hosts file"
[ "$(ls -d "$P"/drive_c/windows/system32/spool* "$P"/drive_c/windows/System32 2>/dev/null | wc -l)" = 1 ] || fail "a second folder in another case"
"$R" --check-prefix "$P" >"$T/c4.txt" 2>&1; rc=$?
[ $rc = 0 ] && ! grep -q '^MISSING' "$T/c4.txt" || { cat "$T/c4.txt"; fail "--check-prefix after the upgrade (exit $rc)"; }
[ "$(grep -c '^differs' "$T/c4.txt")" = 2 ] || { grep '^differs' "$T/c4.txt"; fail "after the upgrade only the user's two changed values differ"; }
# the next start of this list does nothing again
snap "$P" >"$T/s4.txt"
TITANIA_PREFIX=$P "$R" "$EXE" kept >"$T/o5.txt" 2>&1 || { cat "$T/o5.txt"; fail "after the upgrade: kept"; }
snap "$P" >"$T/s5.txt"
cmp -s "$T/s4.txt" "$T/s5.txt" || { diff "$T/s4.txt" "$T/s5.txt" | head -20; fail "the start after the upgrade changed the prefix"; }

[ $fails = 0 ] && echo "SKELETON SH OK"
exit $fails

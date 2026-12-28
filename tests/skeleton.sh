#!/bin/sh
# The Windows skeleton (gen/skeleton.txt, src/skeleton.cpp, src/registry.cpp seed_skeleton) and titania --check-prefix.
#  1. A fresh prefix has every entry Titania provides: --check-prefix reports nothing missing, tests/skeleton.c sees
#     the folders, drivers\etc files and registry entries through the APIs.
#  2. A second start changes nothing (no file, no registry write); --check-prefix writes nothing.
#  Edge cases: --check-prefix creates nothing and reads a read-only prefix's log; links (a user folder linked out, a
#     dangling one, a linked file), a file where a folder is listed, a folder without write permission, two starts at
#     once, a prefix path with spaces, a 20-character user name.
#  3. An existing prefix of an older list (the test hook TITANIA_TEST_SKELETON_VERSION) that lacks entries gets them at
#     the first start of this list, once; the user's files and values stay as they are.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/skeleton.sh [build-dir]. Prints SKELETON SH OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
EXE=$(cd "$B/tests" && pwd)/skeleton.exe
T=$(mktemp -d "$(cd "$B" && pwd)/skeleton-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
export TITANIA_VCREDIST=0 TITANIA_STRICT=1
unset TITANIA_TEST_HOOKS TITANIA_TEST_SKELETON_VERSION
# the prefix as a list of (path, type, size, mtime) and the registry files' contents: what a start may not change. registry.gen by its
# contents: the service hosts of the first start still load the registry beside the second one, and who has to wait for a hive's lock
# notes its turn there (words 7 and 8), as those who watch keys are counted there (word 2, upper half): no registry write. Every such
# write counts up words 0 and 1. That a start leaves its time alone too: "quiet" below, without other programs
snap() { (cd "$1" && find . -path './drive_c/users/*/AppData/Local/Temp' -prune -o -path ./drive_c/windows/temp -prune -o \
          -name '*.lock' -prune -o -path ./registry.gen -printf '%p %y %s\n' -o -printf '%p %y %s %T@\n' | sort; cat ./*.reg ./*.log 2>/dev/null | cksum
          od -An -v -tx4 -w8 registry.gen | awk 'NR == 3 { print "registry.gen 2", $1; next } NR != 8 && NR != 9 { print "registry.gen", NR - 1, $0 }'); }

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

# .titania-images-same (x64) gets a line for each DLL that was compared, once its file is 100 ms old: for some at the first start, for
# the others at the second one (WW7S-12). The second start may only add lines there; the third one ("quiet") changes nothing at all
proofs() { { tr -d '\0' <"$1/.titania-images-same" | sort; } 2>/dev/null; }
no_proofs() { grep -v '^\./\.titania-images-same ' "$1"; }
# same_start BEFORE AFTER NAME: the snapshots BEFORE and AFTER the second start, with the lines of the DLLs before it in BEFORE.p
same_start() {
    # Creating .titania-images-same for the first time on the second start also updates "." (dir size and mtime).
    if ! grep -q '^\./\.titania-images-same ' "$1" && grep -q '^\./\.titania-images-same ' "$2"; then
        grep -Ev '^(\./\.titania-images-same|\. d) ' "$1" >"$1.n"
        grep -Ev '^(\./\.titania-images-same|\. d) ' "$2" >"$2.n"
    else
        no_proofs "$1" >"$1.n"; no_proofs "$2" >"$2.n"
    fi
    cmp -s "$1.n" "$2.n" || { diff "$1.n" "$2.n" | head -20; fail "$3 changed the prefix"; }
    proofs "$P" | comm -23 "$1.p" - >"$1.gone"; [ ! -s "$1.gone" ] || { cat "$1.gone"; fail "$3 took back what was known of a DLL"; }
}

# ---- 2: the second start and the check change nothing
snap "$P" >"$T/s1.txt"; proofs "$P" >"$T/s1.txt.p"
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/fresh2.txt" 2>&1 || { cat "$T/fresh2.txt"; fail "second start"; }
snap "$P" >"$T/s2.txt"
"$R" --check-prefix "$P" >/dev/null 2>&1
snap "$P" >"$T/s3.txt"
same_start "$T/s1.txt" "$T/s2.txt" "the second start"
cmp -s "$T/s2.txt" "$T/s3.txt" || { diff "$T/s2.txt" "$T/s3.txt" | head -20; fail "--check-prefix changed the prefix"; }

# the time of registry.gen too, in a prefix without service hosts: nobody else is there, so nothing at all is stored in it
P=$T/quiet
alone "$P"
snapq() { snap "$P"; stat -c '%n %y' "$P/registry.gen"; }
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/quiet1.txt" 2>&1 || { cat "$T/quiet1.txt"; fail "quiet: first start"; }
snapq >"$T/q1.txt"; proofs "$P" >"$T/q1.txt.p"
sleep 0.1
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/quiet2.txt" 2>&1 || { cat "$T/quiet2.txt"; fail "quiet: second start"; }
snapq >"$T/q2.txt"
"$R" --check-prefix "$P" >/dev/null 2>&1
same_start "$T/q1.txt" "$T/q2.txt" "quiet: the second start"
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/quiet3.txt" 2>&1 || { cat "$T/quiet3.txt"; fail "quiet: third start"; }
snapq >"$T/q3.txt"
cmp -s "$T/q2.txt" "$T/q3.txt" || { diff "$T/q2.txt" "$T/q3.txt" | head -20; fail "quiet: --check-prefix or the third start changed the prefix"; }
P=$T/fresh

# ---- the host's locale, code pages and zone change: Nls, Control Panel\International, TimeZoneInformation and the zone's
# Time Zones key follow at the next start, once (a zone without daylight time; UTC keeps the list's entry; the UTF-8 code page)
for c in "TITANIA_LOCALE=de-DE TZ=Europe/Berlin|de-DE 1252 850 10000|W. Europe Standard Time" \
         "TITANIA_LOCALE=ja-JP TZ=Asia/Tokyo|ja-JP 932 932 10001|Tokyo Standard Time" \
         "TITANIA_LOCALE=en-US TITANIA_ACP=utf8 TZ=UTC|en-US 65001 65001 65001|UTC"; do
    e=${c%%|*}; r=${c#*|}; z=${r#*|}; r=${r%%|*}
    # shellcheck disable=SC2086
    env $e TITANIA_PREFIX=$P "$R" "$EXE" locale $r "$z" >"$T/loc.txt" 2>&1 || { cat "$T/loc.txt"; fail "locale $e"; }
    snap "$P" >"$T/lc1.txt"
    # shellcheck disable=SC2086
    env $e TITANIA_PREFIX=$P "$R" "$EXE" locale $r "$z" >"$T/loc.txt" 2>&1 || { cat "$T/loc.txt"; fail "locale $e, second start"; }
    snap "$P" >"$T/lc2.txt"
    cmp -s "$T/lc1.txt" "$T/lc2.txt" || { diff "$T/lc1.txt" "$T/lc2.txt" | head; fail "locale $e: the second start wrote again"; }
done
# International follows only the format locale (review 260 M2): a program's sShortDate survives a new zone and UI
# language (the zone follows); a new format locale resets it, as Windows does
for c in "set|TITANIA_LOCALE=de-DE TZ=Europe/Berlin|W. Europe Standard Time" \
         "kept|TITANIA_LOCALE=de-DE TZ=Asia/Tokyo TITANIA_UI_LANGUAGE=ja-JP|Tokyo Standard Time" \
         "reset|TITANIA_LOCALE=fr-FR TZ=Asia/Tokyo|Tokyo Standard Time"; do
    s=${c%%|*}; e=${c#*|}; z=${e#*|}; e=${e%%|*}
    # shellcheck disable=SC2086
    env $e TITANIA_PREFIX=$P "$R" "$EXE" fmt $s "$z" >"$T/fmt.txt" 2>&1 || { cat "$T/fmt.txt"; fail "International $s ($e)"; }
done
# a fresh prefix on a UTC host (review 260 M1): Time Zones\UTC has Windows' names (the list's), not the host zone's
env TITANIA_LOCALE=en-US TZ=UTC TITANIA_PREFIX=$T/utc "$R" "$EXE" locale en-US 1252 437 10000 UTC >"$T/utc.txt" 2>&1 || { cat "$T/utc.txt"; fail "a fresh prefix with TZ=UTC"; }
# a value removed by hand comes back at the next start
TITANIA_PREFIX=$P "$R" 'C:\windows\system32\reg.exe' delete 'HKLM\System\CurrentControlSet\Control\Nls\CodePage' /v ACP /f >/dev/null 2>&1
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/fresh3.txt" 2>&1 || { cat "$T/fresh3.txt"; fail "back to the host's locale and zone (or ACP not restored)"; }

# ---- a folder linked out of the prefix (Steam's, a user's own): nothing is created through the link (bug: Program
# Files (x86)\Common Files appeared in the link's target)
P=$T/link
mkdir -p "$T/outside" "$P/drive_c" && ln -s "$T/outside" "$P/drive_c/Program Files (x86)"
TITANIA_PREFIX=$P "$R" "$(dirname "$EXE")/hello.exe" >"$T/link.txt" 2>&1
[ -z "$(ls -A "$T/outside")" ] || { ls -A "$T/outside"; fail "created through a link out of the prefix"; }
[ -d "$P/drive_c/Program Files/Common Files" ] || fail "with a linked folder: the others are created"

# ---- --check-prefix is read-only (M1): a prefix without a registry gets no lock, gen or log file; a read-only prefix
# whose log has records not yet folded into the snapshot is checked as the writable one (the log is read)
P=$T/bare
mkdir -p "$P/drive_c"
snapall() { (cd "$1" && find . -printf '%p %y %s %T@ %m\n' | sort); }
snapall "$P" >"$T/b1.txt"
"$R" --check-prefix "$P" >"$T/cb.txt" 2>&1; rc=$?
snapall "$P" >"$T/b2.txt"
cmp -s "$T/b1.txt" "$T/b2.txt" || { diff "$T/b1.txt" "$T/b2.txt" | head; fail "--check-prefix of a prefix without a registry created files"; }
[ $rc = 1 ] && grep -q '^MISSING  value HKLM\\SYSTEM\\Setup | SystemSetupInProgress$' "$T/cb.txt" || { tail -5 "$T/cb.txt"; fail "--check-prefix of a bare prefix: exit 1 with the registry missing (got $rc)"; }
P=$T/rolog
TITANIA_PREFIX=$P "$R" "$EXE" >"$T/r1.txt" 2>&1 || { cat "$T/r1.txt"; fail "rolog: fresh start"; }
# a record not yet folded into the snapshot (a process still running, or one that crashed): the value deleted
printf 'V 1 "System\\\\Setup" "SystemSetupInProgress"\n' >>"$P/system.reg.log"
"$R" --check-prefix "$P" | grep -v '^prefix ' >"$T/rw.txt" 2>&1
chmod -R a-w "$P"
snapall "$P" >"$T/r3.txt"
"$R" --check-prefix "$P" | grep -v '^prefix ' >"$T/ro.txt" 2>&1
snapall "$P" >"$T/r4.txt"
grep -q '^MISSING  value HKLM\\SYSTEM\\Setup | SystemSetupInProgress$' "$T/rw.txt" || fail "rolog: the writable check does not list the removed value"
cmp -s "$T/rw.txt" "$T/ro.txt" || { diff "$T/rw.txt" "$T/ro.txt" | head; fail "--check-prefix of a read-only prefix differs from the writable one (log not applied?)"; }
cmp -s "$T/r3.txt" "$T/r4.txt" || fail "--check-prefix changed a read-only prefix"
# a start on the read-only prefix: works (hello.exe exits 7) (the skeleton walk is skipped: no stamp can be written)
TITANIA_PREFIX=$P "$R" "$(dirname "$EXE")/hello.exe" >"$T/r5.txt" 2>&1; [ $? = 7 ] || { tail -5 "$T/r5.txt"; fail "a start on a read-only prefix"; }
chmod -R u+w "$P"

# ---- the user's folders linked out of the prefix (Wine-, Steam-made prefixes), a dangling link, a file in a file's place
# linked, a file where a folder is listed; a prefix path with spaces and a 20-character user name with . and -
U=skel.test-user-20chr
P="$T/with space/pfx"
H="$T/home dir"
mkdir -p "$P/drive_c/users/$U" "$H/Desktop" "$H/Public" "$P/drive_c/windows/system32/drivers/etc" "$P/drive_c/windows/system32"
echo 'host file' >"$H/hosts"
ln -s "$H/Desktop" "$P/drive_c/users/$U/Desktop"
ln -s "$H/no-such-music" "$P/drive_c/users/$U/Music"
ln -s "$H/Public" "$P/drive_c/users/Public"
ln -s "$H/hosts" "$P/drive_c/windows/system32/drivers/etc/hosts"
echo 'not a folder' >"$P/drive_c/windows/system32/spool"
export TITANIA_USERNAME=$U
TITANIA_PREFIX=$P "$R" "$(dirname "$EXE")/hello.exe" >"$T/l1.txt" 2>&1; [ $? = 7 ] || { tail -5 "$T/l1.txt"; fail "links: start"; }
[ -z "$(find "$H/Desktop" "$H/Public" -mindepth 1)" ] || { ls -AR "$H"; fail "links: created through a link"; }
[ "$(cat "$H/hosts")" = 'host file' ] && [ ! -e "$H/no-such-music" ] || fail "links: a link's target changed or created"
[ -f "$P/drive_c/windows/system32/spool" ] && [ "$(cat "$P/drive_c/windows/system32/spool")" = 'not a folder' ] || fail "links: the file in a folder's place changed"
[ -f "$P/.titania-skeleton" ] || fail "links: no stamp (the walk would repeat at every start)"
[ -d "$P/drive_c/users/$U/Documents" ] || fail "links: the other folders of the user are created"
"$R" --check-prefix "$P" >"$T/l2.txt" 2>&1; rc=$?
[ $rc = 0 ] && ! grep -q '^MISSING' "$T/l2.txt" || { grep -v '^absent' "$T/l2.txt"; fail "links: --check-prefix exit 0, nothing missing (got $rc)"; }
for e in "dir   C:\\\\users\\\\$U\\\\Music " 'dir   C:\\users\\Public\\Music ' 'dir   C:\\users\\Public\\Documents '; do
    grep -q "^linked   $e(behind a symbolic link, left alone)" "$T/l2.txt" || fail "links: no linked line for $e"
done
grep -q "linked   dir   C:\\\\users\\\\$U\\\\Desktop" "$T/l2.txt" && fail "links: a link to an existing folder is the folder (not 'linked')"
grep -q '^differs  dir   C:\\Windows\\System32\\spool: a file (left alone)' "$T/l2.txt" &&
    grep -q '^differs  dir   C:\\Windows\\System32\\spool\\drivers: below the file spool (left alone)' "$T/l2.txt" || { grep spool "$T/l2.txt"; fail "links: the file in a folder's place"; }
unset TITANIA_USERNAME

# ---- a folder the user cannot write (EACCES): not retried at every start; the stamp is written
P=$T/noperm
mkdir -p "$P/drive_c/users/Public"
chmod a-w "$P/drive_c/users/Public"
TITANIA_PREFIX=$P "$R" "$(dirname "$EXE")/hello.exe" >"$T/n1.txt" 2>&1; [ $? = 7 ] || { tail -5 "$T/n1.txt"; fail "noperm: start"; }
[ -f "$P/.titania-skeleton" ] || fail "noperm: no stamp: every start would walk again"
"$R" --check-prefix "$P" >"$T/n2.txt" 2>&1; rc=$?
[ $rc = 1 ] && grep -q '^MISSING  dir   C:\\users\\Public\\Music$' "$T/n2.txt" || fail "noperm: --check-prefix lists the folder it could not create (exit $rc)"
chmod u+w "$P/drive_c/users/Public"

# ---- two starts on a fresh prefix at once
P=$T/race
TITANIA_PREFIX=$P "$R" "$(dirname "$EXE")/hello.exe" >"$T/x1.txt" 2>&1 & p1=$!
TITANIA_PREFIX=$P "$R" "$(dirname "$EXE")/hello.exe" >"$T/x2.txt" 2>&1 & p2=$!
wait $p1; r1=$?; wait $p2; r2=$?
[ $r1 = 7 ] && [ $r2 = 7 ] || { cat "$T/x1.txt" "$T/x2.txt" | tail -6; fail "race: both starts exit 7 as hello.exe does (got $r1 $r2)"; }
[ -f "$P/.titania-skeleton" ] || fail "race: no stamp"
[ -z "$(find "$P" -name '.tt-skel-*' -o -name '.titania-skeleton.tt-*')" ] || { find "$P" -name '.tt-*'; fail "race: temporary files left"; }
"$R" --check-prefix "$P" >"$T/x3.txt" 2>&1 || { grep '^MISSING' "$T/x3.txt"; fail "race: --check-prefix"; }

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
[ "$(find "$P/drive_c/windows" -maxdepth 1 -iname system32 | wc -l) $(find "$P/drive_c/windows/system32" -maxdepth 1 -iname spool | wc -l)" = "1 1" ] ||
    fail "a second folder in another case"
"$R" --check-prefix "$P" >"$T/c4.txt" 2>&1; rc=$?
[ $rc = 0 ] && ! grep -q '^MISSING' "$T/c4.txt" || { cat "$T/c4.txt"; fail "--check-prefix after the upgrade (exit $rc)"; }
[ "$(grep -c '^differs' "$T/c4.txt")" = 2 ] || { grep '^differs' "$T/c4.txt"; fail "after the upgrade only the user's two changed values differ"; }
# the next start of this list does nothing again
snap "$P" >"$T/s4.txt"
TITANIA_PREFIX=$P "$R" "$EXE" kept >"$T/o5.txt" 2>&1 || { cat "$T/o5.txt"; fail "after the upgrade: kept"; }
snap "$P" >"$T/s5.txt"
cmp -s "$T/s4.txt" "$T/s5.txt" || { diff "$T/s4.txt" "$T/s5.txt" | head -20; fail "the start after the upgrade changed the prefix"; }
# without service hosts, an upgrade and another locale in one start: the next one leaves even the time of registry.gen alone
P=$T/quiet
env TITANIA_TEST_HOOKS=1 TITANIA_TEST_SKELETON_VERSION=0123456789abcdef TITANIA_PREFIX=$P "$R" "$EXE" >"$T/o6.txt" 2>&1 || { cat "$T/o6.txt"; fail "quiet: older list"; }
"$R" --check-prefix "$P" | grep -q 'files: not yet brought up to date.*registry: not yet brought up to date' || fail "quiet: the stamps of the older list"
for i in 6 7; do
    env TITANIA_LOCALE=de-DE TZ=Europe/Berlin TITANIA_PREFIX=$P "$R" "$EXE" locale de-DE 1252 850 10000 "W. Europe Standard Time" >"$T/o$i.txt" 2>&1 || { cat "$T/o$i.txt"; fail "quiet: upgrade and locale, start $i"; }
    snapq >"$T/s$i.txt"
done
"$R" --check-prefix "$P" | grep -q '^files: up to date; registry: up to date' || fail "quiet: the stamps after the upgrade"
cmp -s "$T/s6.txt" "$T/s7.txt" || { diff "$T/s6.txt" "$T/s7.txt" | head -20; fail "quiet: the start after the upgrade and the new locale changed the prefix"; }

[ $fails = 0 ] && echo "SKELETON SH OK"
exit $fails

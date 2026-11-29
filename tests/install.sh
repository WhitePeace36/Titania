#!/bin/sh
# make install / make uninstall (packaging/install.sh) into a temporary DESTDIR, and
# `titania --clean-cache`. Run from the repository root: tests/install.sh [build-dir]. Prints INSTALL OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
D=$T/dest
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
inst() { DESTDIR=$D PREFIX=/usr BUILD=$B BUILD32=${B}32 sh packaging/install.sh "$@"; }
export XDG_CACHE_HOME=$T/cache XDG_DATA_HOME=$T/data HOME=$T/home

# a file of somebody else in the same tree must survive uninstall
mkdir -p "$D/usr/bin" && echo other >"$D/usr/bin/other-tool"

inst install >"$T/out1" 2>&1; ck "install succeeds" '[ $? -eq 0 ]'
M=$D/usr/lib/titania/install-manifest
ck "manifest written" '[ -f "$M" ]'
ck "binary symlink" '[ -L "$D/usr/bin/titania" ] && [ "$(readlink "$D/usr/bin/titania")" = /usr/lib/titania/x86_64/titania ]'
ck "runtime and ntdll.so installed" '[ -x "$D/usr/lib/titania/x86_64/titania" ] && [ -f "$D/usr/lib/titania/x86_64/ntdll.so" ]'
# every installed file and link is in the manifest, every manifest entry exists
(cd "$D" && find . \( -type f -o -type l \) | sed 's|^\.||' | grep -v '^/usr/bin/other-tool$' | LC_ALL=C sort) >"$T/files"
grep -v '/$' "$M" | LC_ALL=C sort >"$T/listed"
ck "manifest lists exactly the installed files" 'cmp -s "$T/files" "$T/listed" || { diff "$T/files" "$T/listed"; false; }'
ck "manifest entries are absolute, no DESTDIR" '! grep -v "^/usr/" "$M" | grep -q . && ! grep -q "$D" "$M"'
ck "the 32-bit runtime is installed when built" '[ ! -x "${B}32/titania" ] || grep -qx /usr/lib/titania/i386/titania "$M"'

# the installed runtime runs a program (32-bit too, through ../i386/titania)
out=$(cd "$B/tests" && "$D/usr/lib/titania/x86_64/titania" hello.exe 2>&1)
ck "installed runtime runs hello.exe" 'printf "%s" "$out" | grep -q kernel32=yes'
if [ -x "${B}32/titania" ] && [ -f "${B}32/tests/hello.exe" ]; then
    out=$(cd "${B}32/tests" && TITANIA32= "$D/usr/lib/titania/x86_64/titania" hello.exe 2>&1)
    ck "installed 64-bit runtime hands a PE32 program to lib/titania/i386" 'printf "%s" "$out" | grep -q kernel32=yes'
fi

# installing again replaces the earlier install (same manifest, no duplicates)
n1=$(wc -l <"$M")
inst install >/dev/null 2>&1; ck "reinstall succeeds" '[ $? -eq 0 ]'
ck "reinstall keeps the manifest size" '[ "$(wc -l <"$M")" -eq "$n1" ] && [ "$(sort "$M" | uniq -d | wc -l)" -eq 0 ]'

# --clean-cache removes the cache entries and leaves other files alone (bin/titania points at
# /usr/lib outside DESTDIR, so the runtime is called directly)
C=$XDG_CACHE_HOME/titania/images
mkdir -p "$C" && head -c 8192 /dev/zero >"$C/0123456789abcdef.img" && : >"$C/.tmp-abc123"
out=$("$D/usr/lib/titania/x86_64/titania" --clean-cache 2>&1); rc=$?
ck "--clean-cache succeeds" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "removed 2 image cache entries"'
ck "--clean-cache removes the directory" '[ ! -e "$C" ] && [ ! -e "$XDG_CACHE_HOME/titania" ]'
out=$("$D/usr/lib/titania/x86_64/titania" --clean-cache 2>&1); rc=$?
ck "--clean-cache without a cache" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "no image cache"'
mkdir -p "$C" && : >"$C/aaaaaaaaaaaaaaaa.img" && echo keep >"$C/notes.txt"
"$D/usr/lib/titania/x86_64/titania" --clean-cache >/dev/null 2>&1
ck "--clean-cache keeps files it did not write" '[ -f "$C/notes.txt" ] && [ ! -e "$C/aaaaaaaaaaaaaaaa.img" ]'
rm -f "$C/notes.txt"

# uninstall: exactly the manifest; the image cache stays, with a hint
: >"$C/1111111111111111.img"
inst uninstall >"$T/out2" 2>&1; ck "uninstall succeeds" '[ $? -eq 0 ]'
ck "uninstall keeps the image cache" '[ -f "$C/1111111111111111.img" ]'
ck "uninstall prints the cache hint" 'grep -q "kept the image cache" "$T/out2" && grep -q -- "--clean-cache" "$T/out2"'
ck "foreign file survives" '[ -f "$D/usr/bin/other-tool" ]'
left=$(cd "$D" && find . -mindepth 1 | grep -v -e '^\./usr$' -e '^\./usr/bin$' -e '^\./usr/bin/other-tool$' -e '^\./usr/lib$')
ck "nothing of Titania is left" '[ -z "$left" ] || { echo "$left"; false; }'
inst uninstall >/dev/null 2>&1; ck "uninstall without a manifest fails" '[ $? -ne 0 ]'

# a manifest line that leaves the tree is refused before anything is removed
inst install >/dev/null 2>&1
echo "/usr/lib/../../etc/passwd" >>"$M"
inst uninstall >"$T/out3" 2>&1; ck "uninstall refuses .. in the manifest" '[ $? -ne 0 ] && grep -q refused "$T/out3"'
ck "a refused manifest removes nothing" '[ -x "$D/usr/lib/titania/x86_64/titania" ]'

[ $fails -eq 0 ] && echo "INSTALL OK"

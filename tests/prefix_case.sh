#!/bin/sh
# Prefixes made by Wine, Proton or Lutris name the 32-bit system directory windows/syswow64; Windows has one
# case-insensitive directory there (audit 6.6, 11.1). Titania uses the directory the prefix has: no SysWOW64 beside
# Wine's, native x86 DLLs load from it, Wine's own builtin files there are no native DLLs (a last resort only), a
# SysWOW64 twin an older Titania made is merged into Wine's directory without losing a file, a too long prefix path
# builds no path from the host's root, a Titania-made prefix keeps SysWOW64 with its syswow64 alias.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/prefix_case.sh [build-dir]. Prints PREFIX CASE OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
D=$(cd "$B" && pwd)/tests
T=$(mktemp -d "$(cd "$B" && pwd)/prefixcase-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
unset TITANIA_DLL_PATH
case "$B" in *32) ARCHDIR=syswow64 ;; *) ARCHDIR=system32 ;; esac   # the architecture's system directory in a Wine-made prefix
# a Wine-made prefix (as Lutris makes it: dosdevices links, #arch=win64), its path with a space
wine_prefix() {
    mkdir -p "$1/drive_c/windows/system32" "$1/drive_c/windows/syswow64" "$1/drive_c/users/Public" "$1/dosdevices"
    ln -s ../drive_c "$1/dosdevices/c:" && ln -s / "$1/dosdevices/z:"
    printf 'WINE REGISTRY Version 2\n;; All keys relative to \\\\Machine\n\n#arch=win64\n' >"$1/system.reg"
}
# fakedll.dll with Wine's builtin signature at 0x40 (what Wine copies into a prefix for its builtins); $3: another
# signature ("Wine placeholder DLL"), or a cut one ("Wine builtin", the file ending there)
winemark() { python3 -I -c "import sys; d=bytearray(open(sys.argv[1],'rb').read()); m=sys.argv[3].encode()+b'\0'
if sys.argv[3]=='Wine builtin': d=d[:0x40]+b'Wine builtin'
else: d[0x40:0x40+len(m)]=m
open(sys.argv[2],'wb').write(d)" "$1" "$2" "${3:-Wine builtin DLL}"; }
marked() { python3 -I -c "import sys; d=open(sys.argv[1],'rb').read(0x60); sys.exit(0 if d[0x40:0x51]==b'Wine builtin DLL\0' else 1)" "$1"; }
VERDLL=$(cd "$B" && pwd)/tests/redist_fix/redist_fix_dx.dll   # a DLL with a FileVersion (9.29.1962.0); fakedll.dll has none
run() { (cd "$T" && "$R" "$D/dllpath.exe" "$@" 2>/dev/null | tr -d '\r'); }

P="$T/wine pfx"; wine_prefix "$P"; W=$P/drive_c/windows
cp "$D/fakedll.dll" "$W/$ARCHDIR/ttwine.dll"
[ $ARCHDIR = syswow64 ] && echo 'not a PE file' >"$W/system32/ttwine.dll"
winemark "$D/fakedll.dll" "$W/$ARCHDIR/ttwinebi.dll"
export TITANIA_PREFIX=$P
out=$(run ttwine.dll)
ck "a native DLL in the prefix's $ARCHDIR loads by name ($out)" 'printf "%s" "$out" | grep -qix "LOADED C:.windows.$ARCHDIR.ttwine.dll"'
ck "no SysWOW64 beside Wine's syswow64" '[ ! -e "$W/SysWOW64" ] && [ "$(ls "$W" | grep -ci "^syswow64$")" = 1 ] && [ -d "$W/syswow64" ] && [ ! -L "$W/syswow64" ]'
out=$(run 'C:\windows\system32\ttwine.dll')
# (32-bit: the file in system32 is no PE file, so what loaded is syswow64's; its name keeps System32, as on Windows 11 26100
# x86, q1440.load.*)
ck "a system32 path loads from $ARCHDIR ($out)" 'printf "%s" "$out" | grep -qix "LOADED C:.windows.system32.ttwine.dll"'
# Wine's own builtin files are no native DLLs: a native one found later in the search wins, Wine's file loads when
# nothing else has that name (Wine's PE builds of DLLs Titania has no builtin for), never what is wined3d's
for v in ttwinebi2 ttwineph ttwinecut; do cp "$D/fakedll.dll" "$T/$v.dll"; done   # the current directory (after the system's)
winemark "$D/fakedll.dll" "$W/$ARCHDIR/ttwinebi2.dll"
winemark "$D/fakedll.dll" "$W/$ARCHDIR/ttwineph.dll" "Wine placeholder DLL"
winemark "$D/fakedll.dll" "$W/$ARCHDIR/ttwinecut.dll" "Wine builtin"
winemark "$D/fakedll.dll" "$W/$ARCHDIR/wined3d.dll"
out=$(run ttwinebi.dll)
ck "Wine's builtin file loads when nothing else has it ($out)" 'printf "%s" "$out" | grep -qix "LOADED C:.windows.$ARCHDIR.ttwinebi.dll"'
out=$(run ttwinebi2.dll)
ck "a native DLL later in the search wins over Wine's builtin file ($out)" 'printf "%s" "$out" | grep -qi "^LOADED Z:.*ttwinebi2.dll"'
out=$(run ttwineph.dll)
ck "Wine's placeholder DLL as well ($out)" 'printf "%s" "$out" | grep -qi "^LOADED Z:.*ttwineph.dll"'
out=$(run ttwinecut.dll)
ck "a file ending inside the signature is no Wine file ($out)" '! printf "%s" "$out" | grep -qi "^LOADED Z:"'
out=$(run wined3d.dll)
ck "never Wine's wined3d ($out)" '[ "$out" = "FAILED 126" ]'
out=$(run 'C:\windows\system32\ttwinebi.dll')
ck "by its system path as by its name: Wine's file when nothing else has it ($out)" 'printf "%s" "$out" | grep -qi "^LOADED C:.windows.$ARCHDIR.ttwinebi.dll"'
out=$(run 'C:\windows\system32\wined3d.dll')
ck "by its system path as by its name: never wined3d ($out)" '[ "$out" = "FAILED 126" ]'
# a name Titania has a builtin for: never Wine's file of it (review 261 M1: Wine's gdiplus.dll won over the builtin);
# only TITANIA_GDIPLUS=proton or a native-only override takes it
winemark "$D/fakedll.dll" "$W/$ARCHDIR/gdiplus.dll"
out=$(run -p GdipAlloc gdiplus.dll 'C:\windows\system32\gdiplus.dll' | tr '\n' ' ')
ck "the builtin gdiplus, not Wine's file, by name and by path ($out)" 'printf "%s" "$out" | grep -qx "LOADED [^ ]* PROC 1 LOADED [^ ]* PROC 1 "'
out=$(TITANIA_GDIPLUS=proton run -p GdipAlloc gdiplus.dll)
ck "TITANIA_GDIPLUS=proton: Wine's gdiplus.dll ($out)" 'printf "%s" "$out" | grep -qx "PROC 0"'
out=$(TITANIA_DLLOVERRIDES=gdiplus=n run -p GdipAlloc gdiplus.dll)
ck "gdiplus=n: Wine's file as the last resort ($out)" 'printf "%s" "$out" | grep -qx "PROC 0"'
rm -f "$W/$ARCHDIR/gdiplus.dll"
cp "$W/$ARCHDIR/ttwinebi2.dll" "$T/elsewhere.dll"
out=$(run "Z:$(printf %s "$T/elsewhere.dll" | tr / '\\')")
ck "a Wine file outside the system directories loads by its path, as the program says ($out)" 'printf "%s" "$out" | grep -qi "^LOADED Z:.*elsewhere.dll"'
ck "the builtin stubs went to Wine's syswow64" '[ -f "$W/syswow64/netsh.exe" ] && [ -f "$W/system32/netsh.exe" ] && [ ! -e "$W/SysWOW64" ]'
out=$(cd "$T" && "$R" "$W/system32/cmd.exe" /c 'dir /b C:\windows' 2>/dev/null | tr -d '\r')
ck "C:\\windows lists one syswow64" '[ "$(printf "%s\n" "$out" | grep -ci "^syswow64$")" = 1 ] && printf "%s\n" "$out" | grep -qi "^system32$"'
out=$(cd "$T" && "$R" "$W/system32/cmd.exe" /c 'if exist C:\windows\SysWOW64\ttwine.dll echo HAVE' 2>/dev/null | tr -d '\r')
ck "C:\\windows\\SysWOW64 names Wine's directory" '[ "$out" = HAVE ] || [ $ARCHDIR = system32 ]'
# the prefix through a symbolic link: the same directories
ln -s "$P" "$T/link"
out=$(TITANIA_PREFIX="$T/link" run ttwine.dll)
ck "through a link to the prefix ($out)" 'printf "%s" "$out" | grep -qix "LOADED C:.windows.$ARCHDIR.ttwine.dll" && [ ! -e "$W/SysWOW64" ]'

# a Wine-made prefix an older Titania started: its SysWOW64 twin is merged into Wine's syswow64; nothing is deleted
# or overwritten (Wine's files a twin file replaces, and whatever Wine's directory has as well, end in the backup)
STUB="$T/wine pfx/drive_c/windows/syswow64/netsh.exe"   # Titania's stub, written above
twin_prefix() {   # $1: the prefix; W: its windows directory
    P=$1; wine_prefix "$P"; W=$P/drive_c/windows; mkdir -p "$W/SysWOW64/sub/deep" "$W/syswow64/sub/deep" "$W/SysWOW64/sub/new"
    cp "$D/fakedll.dll" "$W/SysWOW64/ttonly.dll"
    echo twin >"$W/SysWOW64/dup.dll"; echo native >"$W/syswow64/dup.dll"
    echo runtime >"$W/SysWOW64/wbi.dll"; winemark "$D/fakedll.dll" "$W/syswow64/wbi.dll"
    cp "$STUB" "$W/SysWOW64/netsh.exe"; winemark "$D/fakedll.dll" "$W/syswow64/netsh.exe"
    cp "$VERDLL" "$W/SysWOW64/ver.dll"; cp "$D/fakedll.dll" "$W/syswow64/ver.dll"            # the twin's is newer
    cp "$D/fakedll.dll" "$W/SysWOW64/sub/old.dll"; cp "$VERDLL" "$W/syswow64/sub/old.dll"    # Wine's directory's is newer
    echo x >"$W/SysWOW64/sub/a"; echo y >"$W/SysWOW64/sub/deep/b"; echo z >"$W/SysWOW64/sub/new/c"
    echo twin >"$W/SysWOW64/sub/deep/same"; echo wine >"$W/syswow64/sub/deep/same"
}
# $1: the suffix of Wine's exchanged files in the backup K ("" or .wine); $3: the case's name
twin_checks() {   # eval in ck: its own $1, so the suffix in SFX
    SFX=$1
    ck "twin$3: merged, one directory left" '[ ! -e "$W/SysWOW64" ] && [ -d "$W/syswow64" ] && [ "$(ls "$W" | grep -ci "^syswow64$")" = 1 ] && [ -d "$K" ]'
    ck "twin$3: what Wine's directory lacked moved there, in subdirectories too" '[ -f "$W/syswow64/ttonly.dll" ] && [ "$(cat "$W/syswow64/sub/a")" = x ] && [ "$(cat "$W/syswow64/sub/deep/b")" = y ] && [ "$(cat "$W/syswow64/sub/new/c")" = z ]'
    ck "twin$3: a file replaces Wine's builtin file, which is kept in the backup" '[ "$(cat "$W/syswow64/wbi.dll")" = runtime ] && marked "$K/wbi.dll$SFX"'
    ck "twin$3: Titania's stub never replaces Wine's file" 'marked "$W/syswow64/netsh.exe" && cmp -s "$STUB" "$K/netsh.exe"'
    ck "twin$3: the newer of two DLLs is used, the older kept" 'cmp -s "$VERDLL" "$W/syswow64/ver.dll" && cmp -s "$D/fakedll.dll" "$K/ver.dll$SFX" && cmp -s "$VERDLL" "$W/syswow64/sub/old.dll" && cmp -s "$D/fakedll.dll" "$K/sub/old.dll"'
    ck "twin$3: Wine's other files kept, the twin's in the backup" '[ "$(cat "$W/syswow64/dup.dll")" = native ] && [ "$(cat "$K/dup.dll")" = twin ] && [ "$(cat "$W/syswow64/sub/deep/same")" = wine ] && [ "$(cat "$K/sub/deep/same")" = twin ]'
    ck "twin$3: the backup has nothing else ($(cd "$K" && find . -type f | sort | tr "\n" " "))" '[ "$(cd "$K" && find . -type f | sort | tr "\n" " ")" = "./dup.dll ./netsh.exe ./sub/deep/same ./sub/old.dll ./ver.dll$SFX ./wbi.dll$SFX " ]'
    ck "twin$3: each entry left is logged by name" 'for e in dup.dll wbi.dll$SFX ver.dll$SFX sub/old.dll sub/deep/same; do printf "%s\n" "$log" | grep -q "kept in .*/${K##*/}: $e" || exit 1; done'
}
twin_prefix "$T/twin"
mkdir "$P/SysWOW64.titania-twin"; echo old >"$P/SysWOW64.titania-twin/keep"   # from before: stays, the twin goes beside it
export TITANIA_PREFIX=$P
log=$("$R" "$D/dllpath.exe" ttonly.dll 2>&1 >/dev/null)
out=$(run ttonly.dll)
K=$P/SysWOW64.titania-twin.1
twin_checks "" ""
ck "twin: not into the backup there before" '[ "$(cat "$P/SysWOW64.titania-twin/keep")" = old ] && [ "$(ls "$P/SysWOW64.titania-twin")" = keep ]'
[ $ARCHDIR = syswow64 ] && ck "twin: its DLL loads from syswow64 ($out)" 'printf "%s" "$out" | grep -qix "LOADED C:.windows.syswow64.ttonly.dll"'
run ttonly.dll >/dev/null
ck "twin: a second start leaves it" '[ ! -e "$W/SysWOW64" ] && [ -f "$W/syswow64/ttonly.dll" ] && [ ! -e "$K/ttonly.dll" ] && [ ! -e "$P/SysWOW64.titania-twin.2" ]'
# file systems without renameat2's flags (ntfs-3g and other FUSE servers; kernel ntfs3 has no RENAME_EXCHANGE): hard
# links and an exchange in two moves (Wine's file as <name>.wine), or plain renames after a check; drive_c on another
# file system than the prefix: the backup in windows/
twin_prefix "$T/twin-norename2"
log=$(TITANIA_PREFIX=$P TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=norename2 "$R" "$D/dllpath.exe" ttonly.dll 2>&1 >/dev/null)
K=$P/SysWOW64.titania-twin; twin_checks .wine "" " (no renameat2 flags)"
twin_prefix "$T/twin-nolink"
log=$(TITANIA_PREFIX=$P TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=norename2,nolink,exdev "$R" "$D/dllpath.exe" ttonly.dll 2>&1 >/dev/null)
K=$W/SysWOW64.titania-twin; twin_checks .wine "" " (no renameat2 flags, no hard links, drive_c on another file system)"
ck "twin (another file system): nothing in the prefix's root" '[ ! -e "$P/SysWOW64.titania-twin" ]'
twin_prefix "$T/twin-noexchange"
log=$(TITANIA_PREFIX=$P TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=noexchange "$R" "$D/dllpath.exe" ttonly.dll 2>&1 >/dev/null)
K=$P/SysWOW64.titania-twin; twin_checks .wine "" " (no RENAME_EXCHANGE)"
# a merge that cannot finish (the twin cannot move): logged once, not walked again until the twin changes
twin_prefix "$T/twin-stuck"
mg() { TITANIA_PREFIX=$P TITANIA_TEST_HOOKS=1 TITANIA_TEST_RENAME_FAULTS=$1 "$R" "$D/dllpath.exe" ttonly.dll 2>&1 >/dev/null; }
log=$(mg noout)
ck "twin (stuck): logged, the twin stays, nothing lost" 'printf "%s\n" "$log" | grep -q "are both there.*not tried again" && [ -d "$W/SysWOW64" ] && [ "$(cat "$W/SysWOW64/dup.dll")" = twin ] && marked "$W/SysWOW64/wbi.dll" && [ "$(cat "$W/syswow64/wbi.dll")" = runtime ]'
log=$(mg noout)
ck "twin (stuck): the next start neither merges nor logs it ($log)" '! printf "%s\n" "$log" | grep -qi "syswow64"'
echo new >"$W/SysWOW64/later.dll"
log=$(mg "")
ck "twin (stuck): not even when it could ($log)" '[ -d "$W/SysWOW64" ] && ! printf "%s\n" "$log" | grep -qi "syswow64"'
rm "$P/.titania-twin-merge"
log=$(mg "")
ck "twin (stuck): merged once its stamp is removed" '[ ! -e "$W/SysWOW64" ] && [ "$(cat "$W/syswow64/later.dll")" = new ] && marked "$P/SysWOW64.titania-twin/wbi.dll" && [ "$(cat "$P/SysWOW64.titania-twin/dup.dll")" = twin ]'

# a prefix path too long for the paths into it: those operations do nothing (never a path from the host's root)
L=$T; while [ ${#L} -lt 3880 ]; do L=$L/$(printf '%0200d' 0); done
L=$L/$(printf "%0$((4084 - ${#L}))d" 0)   # 4085 bytes: the prefix fits in PATH_MAX, its drive_c/windows does not
mkdir -p "$L" && out=$(TITANIA_PREFIX=$L run hello)
ck "a prefix too long for its system directories: the program runs (${#L} bytes: $out)" '[ "$out" = "FAILED 126" ] || printf "%s" "$out" | grep -q "^LOADED"'
ck "a prefix too long for its system directories: nothing made in it ($(ls -A "$L" | tr "\n" " "))" '[ -z "$(ls -A "$L" | grep -v "^\(system.reg\|user.reg\|userdef.reg\|registry.gen\|wow64-migrated\|vcredist.state\|dosdevices\)$")" ]'

# a prefix with Windows' own case (copied from a Windows installation): no lower-case twins
P=$T/wincase; mkdir -p "$P/drive_c/Windows/System32/Tasks" "$P/drive_c/Windows/SysWOW64" "$P/drive_c/Windows/Temp" "$P/drive_c/Windows/Fonts"
printf 'WINE REGISTRY Version 2\n\n#arch=win64\n' >"$P/system.reg"
cp "$D/fakedll.dll" "$P/drive_c/Windows/$( [ $ARCHDIR = syswow64 ] && echo SysWOW64 || echo System32)/ttwin.dll"
export TITANIA_PREFIX=$P
out=$(run ttwin.dll)
ck "Windows' case: loads from it ($out)" 'printf "%s" "$out" | grep -qi "^LOADED C:.windows.\(syswow64\|system32\).ttwin.dll"'
ck "Windows' case: one entry each (one SysWOW64 directory; its syswow64 alias as in a Titania-made prefix)" '[ "$(ls "$P/drive_c" | grep -ci "^windows$")" = 1 ] && [ "$(ls "$P/drive_c/Windows" | grep -ci "^system32$")" = 1 ] &&
    [ "$(find "$P/drive_c/Windows" -maxdepth 1 -type d -iname syswow64 | wc -l)" = 1 ] && [ "$(ls "$P/drive_c/Windows" | grep -ci "^temp$")" = 1 ] && [ "$(ls "$P/drive_c/Windows" | grep -ci "^fonts$")" = 1 ]'

# a prefix Titania makes keeps its layout: a real SysWOW64 and the syswow64 alias for winetricks
P=$T/new; export TITANIA_PREFIX=$P
run hello >/dev/null
W=$P/drive_c/windows
ck "Titania-made: SysWOW64 and the alias" '[ -d "$W/SysWOW64" ] && [ ! -L "$W/SysWOW64" ] && [ "$(readlink "$W/syswow64")" = SysWOW64 ] && [ -f "$W/SysWOW64/netsh.exe" ]'
out=$(cd "$T" && "$R" "$W/system32/cmd.exe" /c 'dir /b C:\windows' 2>/dev/null | tr -d '\r')
ck "Titania-made: C:\\windows lists SysWOW64 once" '[ "$(printf "%s\n" "$out" | grep -ci "^syswow64$")" = 1 ]'
[ $fails = 0 ] && echo "PREFIX CASE OK"

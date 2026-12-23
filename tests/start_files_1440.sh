#!/bin/sh
# A program's start and the system32 files Titania wrote (src/loader.cpp tt_builtin_file_back_base_dlls: six DLLs are mapped
# from them on x86-64, when they are the same as the modules in memory). PERF-6: each start read and compared all of them,
# 6.9 MB. Now only until they were found the same once; every change of a file afterwards must still be noticed: then the
# module stays in anonymous memory and the program runs. Run in build*/tests: start_files_1440.sh [RUNTIME]
. "$(dirname "$0")/in_sandbox.sh"
R=${1:-../titania}
T=$(mktemp -d "$PWD/start-files.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
export TITANIA_PREFIX="$T/p" XDG_RUNTIME_DIR="$T" TITANIA_BUNDLED=0 TITANIA_VCREDIST=0
unset TITANIA_DEBUG TITANIA_TEST_HOOKS EAC_LAUNCHERDIR
S=$T/p/drive_c/windows/system32; P=$T/p/.titania-images-same
fails=0
case $("$R" --version) in *i386*) all=0 ;; *) all=1 ;; esac   # 32-bit programs keep their DLLs in memory
# start NAME: a program starts; $out: its line. files N: which DLLs are mapped (in the order ntdll ... gdi32, 0 for all on i386)
start() { name=$1; out=$("$R" test_start_files_1440.exe 2>"$T/err" | tr -d '\r'); n=${out##*read=}; }
bad() { echo "FAIL: $name: $1: $out"; tail -3 "$T/err"; fails=$((fails+1)); }
files() {
    [ $all = 1 ] && want=$1 || want=000000
    got=$(echo "$out" | sed 's/^START //; s/ read=.*//; s/[a-z0-9]*=//g; s/ //g')
    [ "$got" = $want ] || bad "mapped from files: '$got', not $want"
}
few() { [ "${n:-9999999}" -lt 1000000 ] 2>/dev/null || bad "read $n bytes, not less than 1000000"; }
much() { [ $all = 0 ] || [ "${n:-0}" -gt 5000000 ] 2>/dev/null || bad "read $n bytes: the files were not compared"; }
settle() { sleep 0.12; }   # a file changed less than 100 ms ago is compared once more
# patch FILE: one byte of its code page changed in place, the size and the time of the last write as before
patch() { touch -r "$1" "$T/ref"; printf '\220' | dd of="$1" bs=1 seek=4100 conv=notrunc 2>/dev/null; touch -r "$T/ref" "$1"; }

start "a new prefix"; files 111111
settle
start "the second start"; files 111111
start "a warm start"; files 111111; few

mkdir "$T/ours"; cp -p "$S/ntdll.dll" "$S/kernelbase.dll" "$S/kernel32.dll" "$S/win32u.dll" "$S/user32.dll" "$S/gdi32.dll" "$T/ours"
patch "$S/ntdll.dll"                                                          # a byte changed in place, its times set back
cp -p "$S/kernelbase.dll" "$T/k"; patch "$T/k"; mv "$T/k" "$S/kernelbase.dll"   # another file of the same size and time renamed over it
truncate -s -1 "$S/kernel32.dll"; touch -r "$T/ours/kernel32.dll" "$S/kernel32.dll"   # shorter
printf x >>"$S/win32u.dll"; touch -r "$T/ours/win32u.dll" "$S/win32u.dll"     # longer
rm "$S/user32.dll"                                                            # deleted
cp -p "$T/ours/gdi32.dll" "$T/g"; patch "$T/g"; ln -sf "$T/g" "$S/gdi32.dll"  # a link to a changed one
start "every file changed"; files 000000
settle
start "every file changed, the next start"; files 000000

for f in "$T/ours"/*; do rm -f "$S/${f##*/}"; cp -p "$f" "$S"; done
settle
start "the files as they were"; files 111111; much
start "the start after it"; files 111111; few

# the proof itself: of another boot, of another runtime, damaged, not to be written
if [ $all = 1 ]; then
    [ "$(grep -ac "$(cat /proc/sys/kernel/random/boot_id)" "$P")" = 6 ] || { echo "FAIL: no proof for each of the six files"; fails=$((fails+1)); }
    LC_ALL=C sed -i "s/$(cat /proc/sys/kernel/random/boot_id)/00000000-0000-4000-8000-000000000000/" "$P"
    start "a proof of another boot"; files 111111; much
    start "the start after it"; few
    LC_ALL=C sed -i 's/:n0 /:n1 /' "$P"
    start "a proof of another runtime"; files 111111; much
    truncate -s 700 "$P"
    start "a proof cut short"; files 111111; much
    rm "$P"; mkdir "$P"
    start "a proof that cannot be written"; files 111111; much
fi
[ $fails = 0 ] && echo "START FILES 1440 OK"
[ $fails = 0 ]

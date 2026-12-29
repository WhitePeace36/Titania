#!/bin/sh
# A program's start and the system32 files Titania wrote (src/loader.cpp tt_builtin_file_back_base_dlls: six DLLs are mapped
# from them on x86-64, when they are the same as the modules in memory). PERF-6: each start read and compared all of them,
# 6.9 MB. Now only until they were found the same once; every change of a file afterwards must still be noticed: then the
# module stays in anonymous memory and the program runs. Run in build*/tests: start_files_1440.sh RUNTIME [images|second|warm]
# warm: a start with everything in place (STF-4: the names of each base DLL were collected twice, 326 and 383 million instructions).
# images: what the image file of a small DLL costs (PERF-22: 285 of them in a new prefix; each was built from two walks through
# the names of all export tables and ordinals of every DLL, 931,168 instructions for this one).
. "$(dirname "$0")/in_sandbox.sh"
R=${1:-../titania}
T=$(mktemp -d "$PWD/start-files.XXXXXX") || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
export TITANIA_PREFIX="$T/p" XDG_RUNTIME_DIR="$T" TITANIA_BUNDLED=0 TITANIA_VCREDIST=0
unset TITANIA_DEBUG TITANIA_TEST_HOOKS EAC_LAUNCHERDIR
S=$T/p/drive_c/windows/system32; P=$T/p/.titania-images-same
W=$S
fails=0
case $("$R" --version) in *i386*) all=0 ;; *) all=1 ;; esac   # 32-bit programs keep their DLLs in memory
# For non-benchmark modes on x86_64, run from a private copy of the runtime's x86_64-windows/ so tamper/ctime tests never mutate build/
if [ $all = 1 ] && [ "$2" != images ] && [ "$2" != warm ] && [ -d "$(dirname "$R")/x86_64-windows" ]; then
    RT=$T/rt; RDIR=$(dirname "$R")
    mkdir -p "$RT/x86_64-unix" "$RT/x86_64-windows"
    ln -f "$R" "$RT/titania" 2>/dev/null || cp -p "$R" "$RT/titania"
    [ -f "$RDIR/ntdll.so" ] && { ln -f "$RDIR/ntdll.so" "$RT/ntdll.so" 2>/dev/null || cp -p "$RDIR/ntdll.so" "$RT/ntdll.so"; ln -f "$RT/ntdll.so" "$RT/x86_64-unix/ntdll.so"; }
    for f in ntdll.dll kernelbase.dll kernel32.dll; do cp -p "$RDIR/x86_64-windows/$f" "$RT/x86_64-windows/$f"; done
    R=$RT/titania
    W=$RT/x86_64-windows
fi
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
# a file changed less than 100 ms ago is compared once more; one changed on a full second for 2 s (STF-1): not left to chance
settle() {
    for f in ntdll kernelbase kernel32; do
        case $(stat -Lc %z "$W/$f.dll" 2>/dev/null) in *.000000000*) touch -a "$W/$f.dll" ;; esac
    done
    for f in win32u user32 gdi32; do
        case $(stat -Lc %z "$S/$f.dll" 2>/dev/null) in *.000000000*) touch -a "$S/$f.dll" ;; esac
    done
    sleep 0.12
}
# patch FILE: one byte of its code page changed in place, the size and the time of the last write as before
patch() { touch -r "$1" "$T/ref"; printf '\220' | dd of="$1" bs=1 seek=4100 conv=notrunc 2>/dev/null; touch -r "$T/ref" "$1"; }

if [ "$2" = images ]; then
    count() { TITANIA_TEST_HOOKS=1 python3 -I ../../tests/count_instructions.py "$R" test_start_files_1440.exe images $1 2>&1 | tr -d '\r'; }
    count 0 >/dev/null; a=$(count 0) b=$(count 1000)   # (the first start makes the prefix; two starts differ by up to 1.4 million, so many images)
    case $a in *SKIP:*) echo "$a" | grep SKIP:; exit 0 ;; esac
    each=$(( (${b##*INSTRUCTIONS } - ${a##*INSTRUCTIONS }) / 1000 )) || exit 1
    echo "an image of a small DLL: $each instructions"
    [ -f "$T/p/drive_c/small.dll" ] && [ $each -gt 1000 ] && [ $each -lt 300000 ] && echo "START FILES 1440 OK" && exit 0
    echo "FAIL: not less than 300000: $a / $b"; exit 1
fi
if [ "$2" = warm ]; then
    # with the names collected once: 147 and 195 million; collected twice, i386: 235 million
    max=215000000; [ "$all" = 1 ] && max=155000000
    start "a new prefix"; settle; start "the second start"
    a=$(python3 -I ../../tests/count_instructions.py "$R" test_start_files_1440.exe 2>&1 | tr -d '\r')
    case $a in *SKIP:*) echo "$a" | grep SKIP:; exit 0 ;; esac
    n=${a##*INSTRUCTIONS }; echo "a warm start: $n instructions"
    case $a in *"START ntdll="*) ;; *) n= ;; esac
    [ "${n:-0}" -gt 1000000 ] && [ "$n" -lt $max ] && echo "START FILES 1440 OK" && exit 0
    echo "FAIL: not less than $max: $a"; exit 1
fi
if [ "$2" = second ]; then
    # STF-1: ntdll.dll changed when the kernel's clock (5: CLOCK_REALTIME_COARSE) reaches a full second, 1 file in 1000 by
    # chance (each one on a file system without fractions): it was never remembered, every start read it again
    start "a new prefix"; settle; start "the second start"
    python3 -I -c '
import os, sys, time
s = os.stat(sys.argv[1])
for _ in range(3):
    n = int(time.time()) + 1; time.sleep(max(0, n - time.time() - .01))
    while time.clock_gettime(5) < n: pass
    os.utime(sys.argv[1], ns=(s.st_atime_ns, s.st_mtime_ns))
    if os.stat(sys.argv[1]).st_ctime_ns % 10**9 == 0: sys.exit()
sys.exit(1)' "$W/ntdll.dll" || { echo "SKIP: this kernel gives no change time on a full second"; exit 0; }
    start "ntdll changed on a full second"; more=$n
    start "changed less than 2 seconds ago"; [ $all = 0 ] || [ "$n" -gt $((more - 100000)) ] || bad "remembered too early: read $n bytes, before $more"
    sleep 2.05
    start "compared once more"; m=$n
    start "remembered"; files 111111; few; [ $all = 0 ] || [ "$n" -lt $((m - 1000000)) ] || bad "read $n bytes, and $m with the comparison"
    [ $fails = 0 ] && echo "START FILES 1440 OK"
    exit $fails
fi
start "a new prefix"; files 111111
settle
start "the second start"; files 111111
# STF-2: the files and the proof belong to this runtime only: its change time too, not only what a package sets (size, mtime)
rt=:$(LC_ALL=C stat -Lc %.9Z "$R"):n   # (C: with a point)
for f in "$T"/p/.titania-images-[36]* $([ $all = 0 ] || echo "$P"); do
    grep -aqF -e "$rt" "$f" || { echo "FAIL: ${f##*/} does not have the runtime's change time $rt: $(head -c 150 "$f" | tr -d '\0')"; fails=$((fails+1)); }
done
start "a warm start"; files 111111; few

mkdir "$T/ours"
cp -p "$W/ntdll.dll" "$W/kernelbase.dll" "$W/kernel32.dll" "$S/win32u.dll" "$S/user32.dll" "$S/gdi32.dll" "$T/ours"
patch "$W/ntdll.dll"                                                          # a byte changed in place, its times set back
cp -p "$W/kernelbase.dll" "$T/k"; patch "$T/k"; mv "$T/k" "$W/kernelbase.dll"   # another file of the same size and time renamed over it
truncate -s -1 "$W/kernel32.dll"; touch -r "$T/ours/kernel32.dll" "$W/kernel32.dll"   # shorter
printf x >>"$S/win32u.dll"; touch -r "$T/ours/win32u.dll" "$S/win32u.dll"     # longer
rm "$S/user32.dll"                                                            # deleted
cp -p "$T/ours/gdi32.dll" "$T/g"; patch "$T/g"; ln -sf "$T/g" "$S/gdi32.dll"  # a link to a changed one
start "every file changed"; files 000000
settle
start "every file changed, the next start"; files 000000

for f in ntdll.dll kernelbase.dll kernel32.dll; do rm -f "$W/$f"; cp -p "$T/ours/$f" "$W/$f"; done
for f in win32u.dll user32.dll gdi32.dll; do rm -f "$S/$f"; cp -p "$T/ours/$f" "$S/$f"; done
settle
start "the files as they were"; files 111111; much
start "the start after it"; files 111111; few

# fallback when sibling x86_64-windows/ is absent: falls back cleanly to system32
if [ $all = 1 ] && [ "$W" != "$S" ]; then
    rm -rf "$W" "$T/p/x86_64-windows"
    settle
    start "system32 fallback without x86_64-windows"; files 111111
    mkdir -p "$W"
    for f in ntdll.dll kernelbase.dll kernel32.dll; do cp -p "$T/ours/$f" "$W/$f"; done
    settle
    start "restored x86_64-windows"; files 111111
    start "restored x86_64-windows warm"; files 111111; few
fi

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

#!/bin/sh
# The stub files of builtin programs and DLLs (src/builtin_programs.cpp) carry no marker: they are recognised by their
# bytes. Stubs with the marker of an older runtime (the tag in e_res2, the text at 0x40) are recognised and rewritten
# at the next start of a new runtime; a program's own file of that name is left alone. Review 170 L1.
# Topic 578: so are the stubs and the builtin DLL images of a prefix made before the NT headers moved behind a
# Windows-like DOS stub (stubs: e_lfanew 0x80; images: 0x40 after a DOS header of zeros); a DLL link wrote stays.
# Run from the repository root: tests/builtin_stubs.sh [build-dir]. Prints BUILTIN STUBS OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/stubs-test.XXXXXX") || exit 1   # scratch prefix under the build directory
trap '[ -n "$KEEP" ] || rm -rf "$T"' EXIT
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
export TITANIA_VCREDIST=0 TITANIA_PREFIX=$T/p
S=$TITANIA_PREFIX/drive_c/windows/system32
"$R" "$B/tests/registry.exe" child-nop x >"$T/o.txt" 2>&1 || { cat "$T/o.txt"; fail "first start"; }
for f in schtasks.exe msiexec.exe mscoree.dll regsvr32.exe; do
    [ -f "$S/$f" ] || fail "no stub $f"
    cp "$S/$f" "$T/$f.new"
done
# the images: in system32, the 32-bit runtime's in SysWOW64
I=$S; [ -f "$I/ntdll.dll" ] || I=$TITANIA_PREFIX/drive_c/windows/SysWOW64
for f in ntdll.dll kernel32.dll user32.dll avrt.dll; do
    [ -f "$I/$f" ] || fail "no image $f"
    cp "$I/$f" "$T/$f.new"
done
for f in schtasks.exe msiexec.exe mscoree.dll; do
    [ "$(od -An -v -tx1 -j28 -N32 "$S/$f" | tr -d ' \n')" = "$(printf '%064d' 0)" ] || fail "$f: e_res words not zero"
    grep -q Titania "$S/$f" && fail "$f: Titania in the file"
done
# the older stubs (both markers) and a program's own file
python3 -I - "$S" "$I" <<'EOF'
import sys
s, im = sys.argv[1], sys.argv[2]
def lfanew(b): return int.from_bytes(b[0x3C:0x40], 'little')
b = bytearray(open(s + '/schtasks.exe', 'rb').read()[:0x400]); b[lfanew(b) + 6:lfanew(b) + 8] = b'\0\0'
t = bytearray(b); t[0x28:0x3C] = b'\xC7\x5B\x1E\xA0schtasks'.ljust(20, b'\0'); open(s + '/schtasks.exe', 'wb').write(t)
o = bytearray(b); m = b'Titania builtin program: msiexec\0'; o[0x40:0x40 + len(m)] = m; open(s + '/msiexec.exe', 'wb').write(o)
d = bytearray(open(s + '/mscoree.dll', 'rb').read()[:0x400]); d[0x28:0x3C] = b'\xC7\x5B\x1E\xA1mscoree'.ljust(20, b'\0'); open(s + '/mscoree.dll', 'wb').write(d)
open(s + '/netsh.exe', 'wb').write(b'MZ' + bytes(range(256)) * 8)
# Topic 578, a stub of before: the same headers at 0x80, right after the DOS stub
r = bytearray(open(s + '/regsvr32.exe', 'rb').read()); lf = lfanew(r); assert lf > 0x80, hex(lf)
r[0x80:0x400] = r[lf:0x400] + bytes(lf - 0x80); r[0x3C:0x40] = (0x80).to_bytes(4, 'little'); open(s + '/regsvr32.exe', 'wb').write(r)
# images of before: "MZ", e_lfanew 0x40, the NT headers there, nothing else in the DOS header
for f in ('ntdll.dll', 'kernel32.dll', 'user32.dll'):
    i = bytearray(open(im + '/' + f, 'rb').read()); lf = lfanew(i); assert lf > 0x80, hex(lf)
    i[0:0x1000] = (b'MZ' + bytes(0x3A) + (0x40).to_bytes(4, 'little') + i[lf:0x1000]).ljust(0x1000, b'\0'); open(im + '/' + f, 'wb').write(i)
# a DLL link wrote, put where a builtin's image was: the Rich header after the DOS stub
a = bytearray(open(im + '/avrt.dll', 'rb').read()); a[0x80:0x88] = bytes.fromhex('71fd5c0d359c325e'); a[0xE0:0xE4] = b'Rich'; open(im + '/avrt.dll', 'wb').write(a)
EOF
cp "$S/netsh.exe" "$T/netsh.own"
cp "$I/avrt.dll" "$T/avrt.own"
# review 578 F5: a symbolic link under a stub's name is not ours: neither the link nor its target is written
echo keep >"$T/link-target"; ln -sf "$T/link-target" "$S/svchost.exe"
rm -f "$TITANIA_PREFIX"/.titania-stubs-* "$TITANIA_PREFIX"/.titania-images-*
"$R" "$B/tests/registry.exe" child-nop x >"$T/o.txt" 2>&1 || { cat "$T/o.txt"; fail "start with old stubs"; }
for f in schtasks.exe msiexec.exe mscoree.dll regsvr32.exe; do cmp -s "$S/$f" "$T/$f.new" || fail "$f: the old stub was not rewritten"; done
for f in ntdll.dll kernel32.dll user32.dll; do cmp -s "$I/$f" "$T/$f.new" || fail "$f: the old image was not rewritten"; done
cmp -s "$S/netsh.exe" "$T/netsh.own" || fail "a program's own netsh.exe was overwritten"
cmp -s "$I/avrt.dll" "$T/avrt.own" || fail "a linked avrt.dll under a builtin's name was overwritten"
{ [ -L "$S/svchost.exe" ] && [ "$(cat "$T/link-target")" = keep ]; } || fail "a symbolic link under a stub's name was written through or replaced"
ls "$S" | grep -q '\.tt-' && fail "a temporary file was left in system32"
# review 578 F6: an image of before that no start has rewritten yet (the stamp is current: say a SysWOW64 an older
# 32-bit runtime wrote) is still ours to the loader: the builtin loads, the file is no native DLL
python3 -I - "$I" <<'EOF' || fail "images of before not made"
import sys
im = sys.argv[1]
for f in ('ucrtbase.dll', 'advapi32.dll', 'user32.dll'):
    i = bytearray(open(im + '/' + f, 'rb').read()); lf = int.from_bytes(i[0x3C:0x40], 'little'); assert lf == 0xF8, hex(lf)
    i[0:0x1000] = (b'MZ' + bytes(0x3A) + (0x40).to_bytes(4, 'little') + i[lf:0x1000]).ljust(0x1000, b'\0'); open(im + '/' + f, 'wb').write(i)
EOF
for f in ucrtbase.dll advapi32.dll user32.dll; do cp "$I/$f" "$T/$f.old"; done
TITANIA_DEBUG=1 "$R" "$B/tests/registry.exe" child-nop x >"$T/o.txt" 2>&1 || { tail -5 "$T/o.txt"; fail "start with images of before and a current stamp"; }
grep -q 'loading native \(ucrtbase\|advapi32\|user32\)' "$T/o.txt" && fail "an image of before was mapped as a native DLL"
for f in ucrtbase.dll advapi32.dll user32.dll; do cmp -s "$I/$f" "$T/$f.old" || fail "$f: rewritten although the stamp is current (the loader was not tested)"; done
# a stub still runs its builtin
"$R" "$S/schtasks.exe" bogus >"$T/s.txt" 2>&1
tr -d '\r' <"$T/s.txt" | grep -q "Invalid argument/option - 'bogus'" || { cat "$T/s.txt"; fail "schtasks.exe stub did not run the builtin"; }
[ $fails = 0 ] && echo "BUILTIN STUBS OK"

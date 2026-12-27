#!/bin/sh
# The stub files of builtin programs and DLLs (src/builtin_programs.cpp) carry no marker: they are recognised by their
# bytes. Stubs with the marker of an older runtime (the tag in e_res2, the text at 0x40) are recognised and rewritten
# at the next start of a new runtime; a program's own file of that name is left alone. Review 170 L1.
# Topic 578: so are the stubs and the builtin DLL images of a prefix made before the NT headers moved behind a
# Windows-like DOS stub (stubs: e_lfanew 0x80; images: 0x40 after a DOS header of zeros); a DLL link wrote stays.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/builtin_stubs.sh [build-dir]. Prints BUILTIN STUBS OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/stubs-test.XXXXXX") || exit 1   # scratch prefix under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
fail() { echo "FAIL: $1"; fails=$((fails+1)); }
export TITANIA_VCREDIST=0 TITANIA_PREFIX=$T/p
alone "$TITANIA_PREFIX"
S=$TITANIA_PREFIX/drive_c/windows/system32
"$R" "$B/tests/registry.exe" child-nop x >"$T/o.txt" 2>&1 || { cat "$T/o.txt"; fail "first start"; }
# the images: in system32 (64-bit), in SysWOW64 (32-bit); alone prevents background services.exe races on system32
if [ -f "$TITANIA_PREFIX/.titania-images-32" ]; then
    I=$TITANIA_PREFIX/drive_c/windows/SysWOW64
else
    I=$S
fi
for f in schtasks.exe msiexec.exe regsvr32.exe explorer.exe rundll32.exe; do
    src="$S/$f"; [ "$f" = explorer.exe ] && src="$TITANIA_PREFIX/drive_c/windows/$f"
    [ -f "$src" ] || fail "no stub $f"
    cp "$src" "$T/$f.new"
done
cp "$TITANIA_PREFIX/drive_c/windows/SysWOW64/rundll32.exe" "$T/rundll32.wow64.new" || fail "no SysWOW64 rundll32.exe"
for f in mscoree.dll ntdll.dll kernel32.dll user32.dll avrt.dll; do
    [ -f "$I/$f" ] || fail "no image $f"
    cp "$I/$f" "$T/$f.new"
done
for f in "$S/schtasks.exe" "$S/msiexec.exe" "$I/mscoree.dll"; do
    [ "$(od -An -v -tx1 -j28 -N32 "$f" | tr -d ' \n')" = "$(printf '%064d' 0)" ] || fail "$(basename "$f"): e_res words not zero"
    grep -q Titania "$f" && fail "$(basename "$f"): Titania in the file"
done
# the older stubs (both markers) and a program's own file
python3 -I - "$S" "$I" <<'EOF'
import sys
s, im = sys.argv[1], sys.argv[2]
def lfanew(b): return int.from_bytes(b[0x3C:0x40], 'little')
b = bytearray(open(s + '/schtasks.exe', 'rb').read()[:0x400]); b[lfanew(b) + 6:lfanew(b) + 8] = b'\0\0'
t = bytearray(b); t[0x28:0x3C] = b'\xC7\x5B\x1E\xA0schtasks'.ljust(20, b'\0'); open(s + '/schtasks.exe', 'wb').write(t)
o = bytearray(b); m = b'Titania builtin program: msiexec\0'; o[0x40:0x40 + len(m)] = m; open(s + '/msiexec.exe', 'wb').write(o)
d = bytearray(open(im + '/mscoree.dll', 'rb').read()[:0x400]); d[0x28:0x3C] = b'\xC7\x5B\x1E\xA1mscoree'.ljust(20, b'\0'); open(im + '/mscoree.dll', 'wb').write(d)
open(s + '/netsh.exe', 'wb').write(b'MZ' + bytes(range(256)) * 8)
# Topic 578, a stub of before: the same headers at 0x80, right after the DOS stub
r = bytearray(open(s + '/regsvr32.exe', 'rb').read()); lf = lfanew(r); assert lf > 0x80, hex(lf)
r[0x80:0x400] = r[lf:0x400] + bytes(lf - 0x80); r[0x3C:0x40] = (0x80).to_bytes(4, 'little'); open(s + '/regsvr32.exe', 'wb').write(r)
# Wave 1281, a pre-.text 1-section .rsrc-only stub (explorer.exe in C:\windows): must be recognised and upgraded
ex_path = s + '/../explorer.exe'
ex = bytearray(open(ex_path, 'rb').read()); lf = lfanew(ex); oh = lf + 24; sh0 = oh + 0xF0; sh1 = sh0 + 40; dd = oh + 112
assert int.from_bytes(ex[lf+6:lf+8], 'little') == 2
rsrc_raw = ex[0x600:]
# Shift .rsrc data entry RVA from 0x2000 -> 0x1000 (single RT_VERSION entry at offset 0x48 in rsrc tree)
for off in range(0, min(len(rsrc_raw), 0x80) - 4, 4):
    val = int.from_bytes(rsrc_raw[off:off+4], 'little')
    if 0x2000 <= val < 0x3000:
        rsrc_raw[off:off+4] = (val - 0x1000).to_bytes(4, 'little')
old_ex = bytearray(ex[:0x400]) + rsrc_raw
old_ex[lf+6:lf+8] = (1).to_bytes(2, 'little')                      # NumberOfSections = 1
old_ex[oh+2:oh+4] = b'\0\0'                                        # LinkerVersion = 0.0
old_ex[oh+4:oh+8] = (0).to_bytes(4, 'little')                      # SizeOfCode = 0
old_ex[oh+16:oh+20] = (0).to_bytes(4, 'little')                    # AddressOfEntryPoint = 0
old_ex[oh+20:oh+24] = (0).to_bytes(4, 'little')                    # BaseOfCode = 0
old_ex[oh+56:oh+60] = (0x1000 + ((len(rsrc_raw) + 0xFFF) & ~0xFFF)).to_bytes(4, 'little')
old_ex[dd+16:dd+20] = (0x1000).to_bytes(4, 'little')               # DataDirectory[RESOURCE].VA = 0x1000
sec_rsrc = bytearray(ex[sh1:sh1+40])
sec_rsrc[12:16] = (0x1000).to_bytes(4, 'little')                   # VirtualAddress = 0x1000
sec_rsrc[20:24] = (0x400).to_bytes(4, 'little')                    # PointerToRawData = 0x400
old_ex[sh0:sh0+40] = sec_rsrc
old_ex[sh1:sh1+40] = bytes(40)
open(ex_path, 'wb').write(old_ex)
# Wave 1440, pre-fix 2-section stubs with all-zero stack/heap reserve/commit (both PE32+ and PE32) must upgrade cleanly
for p, sh_len in ((s + '/rundll32.exe', 32), (s + '/../SysWOW64/rundll32.exe', 16)):
    z = bytearray(open(p, 'rb').read()); lf = lfanew(z); oh = lf + 24
    z[oh + 72:oh + 72 + sh_len] = bytes(sh_len)
    z[oh + 64:oh + 68] = b'\0\0\0\0'
    open(p, 'wb').write(z)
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
rm -f "$TITANIA_PREFIX"/.titania-stubs-*
if [ "$I" = "$S" ]; then rm -f "$TITANIA_PREFIX"/.titania-images-64; else rm -f "$TITANIA_PREFIX"/.titania-images-32; fi
"$R" "$B/tests/registry.exe" child-nop x >"$T/o.txt" 2>&1 || { cat "$T/o.txt"; fail "start with old stubs"; }
for f in schtasks.exe msiexec.exe regsvr32.exe rundll32.exe; do cmp -s "$S/$f" "$T/$f.new" || fail "$f: the old stub was not rewritten"; done
cmp -s "$TITANIA_PREFIX/drive_c/windows/SysWOW64/rundll32.exe" "$T/rundll32.wow64.new" || fail "SysWOW64/rundll32.exe: pre-fix zero-stack PE32 stub was not upgraded"
cmp -s "$TITANIA_PREFIX/drive_c/windows/explorer.exe" "$T/explorer.exe.new" || fail "explorer.exe: the old 1-section stub was not upgraded"
for f in mscoree.dll ntdll.dll kernel32.dll user32.dll; do cmp -s "$I/$f" "$T/$f.new" || fail "$f: the old image was not rewritten"; done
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

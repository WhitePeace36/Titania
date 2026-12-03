#!/bin/sh
# The stub files of builtin programs and DLLs (src/builtin_programs.cpp) carry no marker: they are recognised by their
# bytes. Stubs with the marker of an older runtime (the tag in e_res2, the text at 0x40) are recognised and rewritten
# at the next start of a new runtime; a program's own file of that name is left alone. Review 170 L1.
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
for f in schtasks.exe msiexec.exe mscoree.dll; do
    [ -f "$S/$f" ] || fail "no stub $f"
    cp "$S/$f" "$T/$f.new"
    [ "$(od -An -v -tx1 -j28 -N32 "$S/$f" | tr -d ' \n')" = "$(printf '%064d' 0)" ] || fail "$f: e_res words not zero"
    grep -q Titania "$S/$f" && fail "$f: Titania in the file"
done
# the older stubs (both markers) and a program's own file
python3 -I - "$S" <<'EOF'
import sys
s = sys.argv[1]
b = bytearray(open(s + '/schtasks.exe', 'rb').read()[:0x400]); b[0x86:0x88] = b'\0\0'
t = bytearray(b); t[0x28:0x3C] = b'\xC7\x5B\x1E\xA0schtasks'.ljust(20, b'\0'); open(s + '/schtasks.exe', 'wb').write(t)
o = bytearray(b); m = b'Titania builtin program: msiexec\0'; o[0x40:0x40 + len(m)] = m; open(s + '/msiexec.exe', 'wb').write(o)
d = bytearray(open(s + '/mscoree.dll', 'rb').read()[:0x400]); d[0x28:0x3C] = b'\xC7\x5B\x1E\xA1mscoree'.ljust(20, b'\0'); open(s + '/mscoree.dll', 'wb').write(d)
open(s + '/netsh.exe', 'wb').write(b'MZ' + bytes(range(256)) * 8)
EOF
cp "$S/netsh.exe" "$T/netsh.own"
rm -f "$TITANIA_PREFIX"/.titania-stubs-*
"$R" "$B/tests/registry.exe" child-nop x >"$T/o.txt" 2>&1 || { cat "$T/o.txt"; fail "start with old stubs"; }
for f in schtasks.exe msiexec.exe mscoree.dll; do cmp -s "$S/$f" "$T/$f.new" || fail "$f: the old stub was not rewritten"; done
cmp -s "$S/netsh.exe" "$T/netsh.own" || fail "a program's own netsh.exe was overwritten"
# a stub still runs its builtin
"$R" "$S/schtasks.exe" bogus >"$T/s.txt" 2>&1
tr -d '\r' <"$T/s.txt" | grep -q "Invalid argument/option - 'bogus'" || { cat "$T/s.txt"; fail "schtasks.exe stub did not run the builtin"; }
[ $fails = 0 ] && echo "BUILTIN STUBS OK"

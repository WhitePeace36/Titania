#!/bin/sh
# The webview2 entry of src/redist.cpp without network: a signed stand-in for Microsoft's standalone WebView2 installer
# (tests/vcredist_fake.c with EdgeUpdate's version resource, tests/webview2_fake.rc, as webview2-standalone.x64.exe)
# behind a file:// link; the download is checked (test root, signer, EdgeUpdate 1.3.300 to below 1.4, ProductName,
# OriginalFilename, size limit), cached with where the link led, run with /silent /install, and the keys
# WebView2Loader reads decide success; the registry-key trigger (WebView2Loader opening ClientState\{...}) starts a
# background install, also from a 32-bit program. Run from the repository root:
# sh tests/sandbox.sh -w "$PWD/build" sh tests/redist_webview2.sh [build-dir [build32-dir [CASE...]]]
# (no case: all). Prints REDIST WEBVIEW2 OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="install refused refused_id limit failing trigger notrigger own_trigger own exitafter trig32"
B=${1:-build}
B32=${2:-}; [ $# -lt 2 ] && set -- || shift 2
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/redist-webview2.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
sign() { python3 -I tests/authenticode_sign.py "$@"; }
F=$B/tests/webview2_fake.exe
# a copy of $1 with file version $3.$4.$5.$6 (and the string $7 replaced by $8, same length), signed as $S/$2
patch() {
    python3 -I -c "
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
o = d.find(bytes.fromhex('bd04effe'))
a, b, c, e = map(int, sys.argv[3:7])
struct.pack_into('<IIII', d, o + 8, a << 16 | b, c << 16 | e, a << 16 | b, c << 16 | e)
if sys.argv[7]:
    f, t = sys.argv[7].encode('utf-16le'), sys.argv[8].encode('utf-16le')
    assert len(f) == len(t) and f in d
    d = d.replace(f, t)
open(sys.argv[2], 'wb').write(d)" "$1" "$S/$2.unsigned" "$3" "$4" "$5" "$6" "$7" "$8" && sign "$S/$2.unsigned" "$S/$2" --ca "$S/ca"
}
make_fixtures() {
    sign "$F" "$S/good.exe" --ca "$S/ca" &&
    sign "$F" "$S/evil.exe" --ca "$S/ca" --subject "/O=Evil Corp/CN=Evil Corp" &&
    cp "$F" "$S/unsigned.exe" && cp "$F" "$S/MicrosoftEdgeWebview2Setup.exe" &&
    patch "$F" old.exe 1 3 299 9 &&                 # an EdgeUpdate older than the floor
    # review 79 F2: Microsoft-signed, but not EdgeUpdate's metainstaller of the 1.3 generation
    patch "$F" next.exe 1 4 0 0 &&                  # another major.minor
    patch "$B/tests/vcredist_fake.exe" other.exe 1 3 319 41 &&   # another product (the VC++ stand-in's resource)
    patch "$F" orig.exe 1 3 319 41 MicrosoftEdgeUpdateSetup.exe MicrosoftEdgeUpdateSetuX.exe &&
    python3 -I -c "
import sys
d = open(sys.argv[1], 'rb').read()
open(sys.argv[2], 'wb').write(d + bytes(400 * 1024 - len(d)))" "$F" "$S/big_unsigned.exe" && sign "$S/big_unsigned.exe" "$S/big.exe" --ca "$S/ca"
}
fixtures "$F" "$B/tests/vcredist_fake.exe" tests/authenticode_sign.py
export TITANIA_VCREDIST_TEST_ROOT=$S/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
unset TITANIA_VCREDIST TITANIA_PREFIX WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
V=150.0.1234.56
url() { export TITANIA_REDIST_URL_WEBVIEW2_X64="file://$S/$1"; }
inst() { "$R" --install-redist webview2 "$1" >"$T/out" 2>&1; }
state() { grep -q "^state=$2\$" "$1/redist-webview2.state"; }
keys() { grep -qi '^\[Software\\\\Wow6432Node\\\\Microsoft\\\\EdgeUpdate\\\\Clients\\\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}\]' "$1/system.reg" &&
         grep -q "^\"pv\"=\"$V\"" "$1/system.reg"; }
ran() { [ -f "$1/drive_c/webview2fake.txt" ]; }
# a prefix from before: a new one would also get the VC++ runtime from the network. The cases install and trigger run beside the service hosts, as
# for the user (old PREFIX hosts)
old() { old_prefix "$@"; }
# each case has prefixes and a cache of its own
cache() { export XDG_CACHE_HOME=$T/cache; C=$XDG_CACHE_HOME/titania/redist; }

install() { cache
url good.exe; P=$T/p1
inst "$P"; rc=$?
ck "install succeeds" '[ $rc -eq 0 ] && grep -q "Edge WebView2 Runtime is installed (x64 150.0.1234)" "$T/out" || { cat "$T/out"; false; }'
ck "silent command line" 'grep -q "^webview2-standalone.x64.exe: /silent /install " "$P/drive_c/webview2fake.txt"'
ck "EdgeUpdate keys in the 32-bit view count" 'keys "$P"'
ck "state and version" 'state "$P" installed && grep -q "^version=x64 150.0.1234$" "$P/redist-webview2.state"'
ck "cached with where the link led" '[ -f "$C/webview2-standalone.x64.exe" ] && grep -q "^final=file://$S/good.exe$" "$C/webview2-standalone.x64.exe.meta"'
inst "$P"; rc=$?
ck "reinstall: already installed" '[ $rc -eq 0 ] && grep -q "x64: 150.0.1234 is already installed" "$T/out" && [ "$(wc -l <"$P/drive_c/webview2fake.txt")" -eq 1 ]'
out=$("$R" --list-redist "$P" 2>&1)
ck "--list-redist" 'printf "%s" "$out" | grep -q "^webview2 Microsoft Edge WebView2 Runtime (Evergreen): installed x64 150.0.1234$"'
# an unpinned link: a cached installer older than a week is kept when the link still leads to the same file
sed -i 's/^checked=.*/checked=1000/' "$C/webview2-standalone.x64.exe.meta"
P=$T/p2; inst "$P"; rc=$?
ck "re-check: the same target" '[ $rc -eq 0 ] && grep -q "still the current one" "$T/out" && ! grep -q "downloading" "$T/out"'
# review 79 F2: the identity holds for a cached installer too (one cached before the bounds existed)
command cp -f "$S/orig.exe" "$C/webview2-standalone.x64.exe"
sed -i "s/^sha256=.*/sha256=$(sha256sum "$S/orig.exe" | cut -d" " -f1)/; s/^checked=.*/checked=$(date +%s)/" "$C/webview2-standalone.x64.exe.meta"
P=$T/p3; inst "$P"; rc=$?
ck "a cached installer of another identity is dropped" '[ $rc -eq 0 ] && grep -q "the cached installer is not MicrosoftEdgeUpdateSetup.exe (OriginalFilename .MicrosoftEdgeUpdateSetuX.exe.); removing it" "$T/out" && grep -q "downloading" "$T/out" && state "$P" installed || { tail -5 "$T/out"; false; }'
}

refused_check() {
    for c; do
        f=${c%%:*}; msg=${c#*:}
        rm -rf "$C"; url "$f"; P=$T/bad-$f; old "$P"
        inst "$P"; rc=$?
        ck "$f refused" '[ $rc -ne 0 ] && grep -q "$msg" "$T/out" && ! ran "$P" && state "$P" failed && [ ! -e "$C/webview2-standalone.x64.exe" ] || { tail -3 "$T/out"; false; }'
    done
}
refused() { cache
# what is refused: nothing runs (signer, unsigned, version floor)
refused_check "evil.exe:the signer is not Microsoft Corporation" "unsigned.exe:it is not signed" "old.exe:version 1.3.299.9, older than 1.3.300.0"
}
refused_id() { cache
# what is refused: nothing runs (upper version bound, product name, original filename)
refused_check "next.exe:version 1.4.0.0, not below 1.4" "other.exe:not Microsoft Edge Update (ProductName \"\")" \
              "orig.exe:not MicrosoftEdgeUpdateSetup.exe (OriginalFilename \"MicrosoftEdgeUpdateSetuX.exe\")"
}
limit() { cache
# review 79 F1: the download limit is the entry's (1 GiB for WebView2, whose installer grows with every Edge release),
# not the 300 MiB of the others. TITANIA_REDIST_TEST_MIB=1024 makes the limits KiB: a 400 KiB installer passes for
# webview2 and is refused for vc2015, with the limit named.
rm -rf "$C"; url big.exe; P=$T/big; old "$P"
TITANIA_REDIST_TEST_MIB=1024 inst "$P"; rc=$?
ck "a 400 KiB installer is within webview2's limit" '[ $rc -eq 0 ] && state "$P" installed && ran "$P" || { tail -3 "$T/out"; false; }'
P=$T/big-vc; old "$P"
TITANIA_REDIST_TEST_MIB=1024 TITANIA_REDIST_URL_VC2015_X64="file://$S/big.exe" TITANIA_REDIST_URL_VC2015_X86="file://$S/big.exe" \
    "$R" --install-redist vc2015 "$P" >"$T/out" 2>&1; rc=$?
ck "the same file is over vc2015's default limit" '[ $rc -ne 0 ] && grep -q "larger than Titania.s limit for it (300 MiB, curl exit code 63)" "$T/out" && [ ! -e "$P/drive_c/vcfake_x64.txt" ] || { tail -3 "$T/out"; false; }'
}
failing() { cache
rm -rf "$C"; url good.exe; P=$T/nokeys; old "$P"
WV2FAKE_NOKEYS=1 inst "$P"; rc=$?
ck "exit 0 without the keys is no success" '[ $rc -ne 0 ] && grep -q "not registered in the prefix" "$T/out" && ran "$P"'
P=$T/exit; old "$P"; VCFAKE_EXIT=7 inst "$P"; rc=$?
ck "a failing installer" '[ $rc -ne 0 ] && grep -q "x64 installer failed with exit code 7" "$T/out"'
}

trigger() { cache; url good.exe
# the registry-key trigger: the loader's ClientState key missing starts a background install, once; other keys do not.
P=$T/trig; old "$P" hosts
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/webview2.exe" key 2>&1)
ck "open fails as on Windows" 'printf "%s" "$out" | grep -q "^KEY 2"'
ck "trigger notice" 'printf "%s" "$out" | grep -q "installing Microsoft.s Edge WebView2 Runtime into this prefix in the background: the registry key SOFTWARE.*ClientState.{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5} is wanted and not there; the program sees no runtime"'
i=0; while [ $i -lt 300 ] && ! state "$P" installed 2>/dev/null; do sleep 0.2; i=$((i+1)); done
ck "background install done" 'state "$P" installed && keys "$P"'
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/webview2.exe" key 2>&1)
ck "the key is there now" 'printf "%s" "$out" | grep -q "^KEY 0" && ! printf "%s" "$out" | grep -q "background"'
}
notrigger() { cache; url good.exe
P=$T/trig-sub; old "$P"
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/webview2.exe" key sub 2>&1)
ck "a key below it is no trigger" 'printf "%s" "$out" | grep -q "^KEY 2" && [ ! -e "$P/redist-webview2.state" ]'
P=$T/trig-eu; old "$P"; cp "$B/tests/webview2.exe" "$T/MicrosoftEdgeUpdate.exe"   # EdgeUpdate installing it itself
out=$(TITANIA_PREFIX=$P "$R" "$T/MicrosoftEdgeUpdate.exe" key 2>&1)
ck "Microsoft's own installer is no trigger" 'printf "%s" "$out" | grep -q "^KEY 2" && [ ! -e "$P/redist-webview2.state" ]'
P=$T/trig-off; old "$P"
out=$(TITANIA_VCREDIST=0 TITANIA_PREFIX=$P "$R" "$B/tests/webview2.exe" key 2>&1)
ck "TITANIA_VCREDIST=0: no trigger" 'printf "%s" "$out" | grep -q "^KEY 2" && [ ! -e "$P/redist-webview2.state" ]'
}
# review 79 F4: the program's own WebView2 bootstrapper (MicrosoftEdgeWebview2Setup.exe) running in the prefix: the
# trigger starts nothing and an install waits for it, then counts what it installed; nothing runs a second installer
boot() { WV2FAKE_SLEEP=60000 VCFAKE_UNTIL='C:\go.txt' TITANIA_VCREDIST=0 TITANIA_PREFIX=$1 "$R" "$S/MicrosoftEdgeWebview2Setup.exe" /silent /install >/dev/null 2>&1 & BP=$!
    await '[ -e "$P/drive_c/webview2boot.txt" ]'; }
ends() { kill -0 $BP && runs=1 || runs=0; : >"$P/drive_c/go.txt"; }   # it ran until now
own_trigger() { cache; url good.exe
P=$T/own-trig; old "$P"; boot "$P"
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/webview2.exe" key 2>&1); ends; wait $BP
ck "the bootstrapper is running: no trigger" '[ $runs = 1 ] && printf "%s" "$out" | grep -q "^KEY 2" && ! printf "%s" "$out" | grep -q "background" && [ ! -e "$P/redist-webview2.state" ]'
}
own() { cache
P=$T/own; old "$P"; boot "$P"
rm -rf "$C"; url good.exe
(await 'grep -q "waiting for MicrosoftEdgeWebview2Setup.exe" "$T/out" 2>/dev/null'; ends) & _w=$!; inst "$P"; rc=$?; wait $_w $BP
ck "an install waits for the bootstrapper" '[ $rc -eq 0 ] && grep -q "waiting for MicrosoftEdgeWebview2Setup.exe" "$T/out" && grep -q "is already installed" "$T/out" && state "$P" installed || { tail -5 "$T/out"; false; }'
ck "no second installer ran" 'grep -q "^MicrosoftEdgeWebview2Setup.exe: /silent /install" "$P/drive_c/webview2fake.txt" && ! grep -q "^webview2-standalone" "$P/drive_c/webview2fake.txt"'
}
exitafter() { cache; url good.exe
P=$T/exitafter; old "$P"; WV2FAKE_EXIT_AFTER=1 inst "$P"; rc=$?
ck "an error exit with the runtime registered counts" '[ $rc -eq 0 ] && grep -q "exited with 1, but the runtime is registered" "$T/out" && state "$P" installed || { tail -3 "$T/out"; false; }'
}
trig32() { cache; url good.exe
# a 32-bit program: the x64 runtime serves it, so it triggers the same install
if [ -n "$B32" ] && [ -x "$B32/titania" ] && [ -f "$B32/tests/webview2.exe" ]; then
    P=$T/trig32; old "$P"
    out=$(TITANIA_PREFIX=$P "$(cd "$B32" && pwd)/titania" "$B32/tests/webview2.exe" key 2>&1)
    ck "32-bit program triggers the x64 runtime" 'printf "%s" "$out" | grep -q "Edge WebView2 Runtime into this prefix in the background"'
    i=0; while [ $i -lt 300 ] && ! state "$P" installed 2>/dev/null; do sleep 0.2; i=$((i+1)); done
    ck "32-bit: installed" 'state "$P" installed && keys "$P"'
fi
}
cases "$@"
if [ $fails -eq 0 ]; then echo "REDIST WEBVIEW2 OK"; else echo "$fails failures"; exit 1; fi

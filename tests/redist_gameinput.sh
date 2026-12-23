#!/bin/sh
# The GameInput entry of src/redist.cpp without network: a stand-in NuGet package (a ZIP archive with
# redist/GameInputRedist.msi, built by msitools' wixl from tests/redist_gameinput.wxs and signed by a test root),
# pinned by SHA-256 like the real one. The installer comes out of the package (stored or deflated, CRC-checked), its
# own pin and signature are checked, and Titania's msiexec installs it with its service; gameinput.dll then forwards
# to the installed GameInputRedist.dll.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/redist_gameinput.sh [build-dir]. Prints REDIST GAMEINPUT OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
command -v wixl >/dev/null || { echo "SKIP: msitools (wixl) not installed"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/redist-gameinput-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap '[ -n "$KEEP" ] || rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
sha() { sha256sum "$1" | cut -d" " -f1; }
mkdir -p "$T/w" "$T/srv"
cp "$B/tests/gameinput_fake.dll" "$T/w/fake64.dll"; cp "$B/tests/gameinput_fake.dll" "$T/w/fake32.dll"; cp "$B/tests/hello.exe" "$T/w/svc.exe"
(cd "$T/w" && wixl -a x64 -o unsigned.msi "$OLDPWD/tests/redist_gameinput.wxs") || { echo "FAIL: wixl"; exit 1; }
python3 -I tests/authenticode_pkg.py --sign-msi "$T/w/unsigned.msi" "$T/w/GameInputRedist.msi" --ca "$T/ca" \
    --subject "/O=Microsoft Corporation/CN=Microsoft Corporation" || { echo "FAIL: signing"; exit 1; }
python3 -I tests/authenticode_pkg.py --sign-msi "$T/w/unsigned.msi" "$T/w/other.msi" --ca "$T/ca" \
    --subject "/O=Someone Else/CN=Someone Else" || { echo "FAIL: signing"; exit 1; }
# pkg NAME [MEMBER-FILE [METHOD]]: a package in $T/srv/NAME.nupkg
pkg() {
    python3 -I - "$T/srv/$1.nupkg" "${2-$T/w/GameInputRedist.msi}" "${3-deflate}" <<'PY'
import sys, zipfile
out, member, method = sys.argv[1:4]
m = zipfile.ZIP_STORED if method == "stored" else zipfile.ZIP_DEFLATED
with zipfile.ZipFile(out, "w", m) as z:
    z.writestr("_rels/.rels", "<Relationships/>")
    if member != "-": z.write(member, "redist/GameInputRedist.msi")
    z.writestr("[Content_Types].xml", "<Types/>")
PY
}
pkg good; pkg stored "$T/w/GameInputRedist.msi" stored; pkg nomember -; pkg unsigned "$T/w/unsigned.msi"; pkg other "$T/w/other.msi"
# a stored member whose bytes changed: its CRC
python3 -I - "$T/srv/stored.nupkg" "$T/srv/crc.nupkg" <<'PY'
import sys
d = bytearray(open(sys.argv[1], "rb").read()); i = d.find(b"redist/GameInputRedist.msi") + 26 + 600
d[i] ^= 0xFF; open(sys.argv[2], "wb").write(d)
PY
printf 'not a zip archive' >"$T/srv/notzip.nupkg"
MSI=$(sha "$T/w/GameInputRedist.msi")
export TITANIA_VCREDIST_TEST_ROOT=$T/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 TITANIA_REDIST_MEMBER_SHA256_GAMEINPUT_X64=$MSI
unset TITANIA_VCREDIST TITANIA_PREFIX WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
# inst PREFIX PACKAGE [CACHE]: install from $T/srv/PACKAGE.nupkg, pinned (cache: one per prefix unless given)
inst() {
    XDG_CACHE_HOME=${3:-$T/cache-${1##*/}} TITANIA_REDIST_URL_GAMEINPUT_X64="file://$T/srv/$2.nupkg" TITANIA_REDIST_SHA256_GAMEINPUT_X64=$(sha "$T/srv/$2.nupkg") \
        "$R" --install-redist gameinput "$1" >"$T/out" 2>&1
}
GI=drive_c/Program\ Files/Microsoft\ GameInput
lstate() { grep -q "^state=$2\$" "$1/redist-gameinput.state" 2>/dev/null; }

P=$T/p1
inst "$P" good; rc=$?
ck "install succeeds" '[ $rc -eq 0 ] && grep -q "package OK, unpacked redist/GameInputRedist.msi" "$T/out" && grep -q "GameInput runtime is installed" "$T/out" || { cat "$T/out"; false; }'
ck "both architectures' GameInputRedist.dll" '[ -f "$P/$GI/x64/GameInputRedist.dll" ] && [ -f "$P/$GI/x86/GameInputRedist.dll" ]'
ck "the RedistDir key" 'grep -qi "Microsoft.\\\\GameInput\]" "$P/system.reg"'
ck "the package's service (ServiceInstall), stopped (ServiceControl)" 'grep -q "^binary=.*TitaniaTestGiService.exe.* -test" "$P/services/titaniatestgiservice.conf" && grep -q "^start=3$" "$P/services/titaniatestgiservice.conf"'
ck "state installed" 'lstate "$P" installed && grep -q "^version=x64 4.1.315$" "$P/redist-gameinput.state"'
ck "the cache holds the installer, not the package" '[ -f "$T/cache-p1/titania/redist/gameinput.x64.msi" ] && [ "$(sha "$T/cache-p1/titania/redist/gameinput.x64.msi")" = "$MSI" ] && ! ls "$T/cache-p1/titania/redist" | grep -q "part\|pkg"'
ck "gameinput.dll forwards to the installed GameInputRedist.dll" '(cd "$B/tests" && TITANIA_PREFIX=$P TITANIA_VCREDIST=0 "$R" gameinput_os.exe child fake >"$T/child" 2>&1) || { cat "$T/child"; false; }'
inst "$P" good; rc=$?
ck "reinstall skips what is there" '[ $rc -eq 0 ] && grep -q "already installed" "$T/out" || { cat "$T/out"; false; }'
P=$T/p2
inst "$P" good "$T/cache-p1"; rc=$?
ck "a second prefix uses the cached installer (checked by its pin)" '[ $rc -eq 0 ] && grep -q "using the cached installer" "$T/out" && [ -f "$P/$GI/x64/GameInputRedist.dll" ] || { cat "$T/out"; false; }'
P=$T/p3
inst "$P" stored; rc=$?
ck "a stored (uncompressed) member" '[ $rc -eq 0 ] && [ -f "$P/$GI/x64/GameInputRedist.dll" ] || { cat "$T/out"; false; }'

# what is refused (nothing installed, state failed)
no() { ! [ -f "$1/$GI/x64/GameInputRedist.dll" ] && lstate "$1" failed; }
P=$T/r1
XDG_CACHE_HOME=$T/cache-r1 TITANIA_REDIST_URL_GAMEINPUT_X64="file://$T/srv/good.nupkg" TITANIA_REDIST_SHA256_GAMEINPUT_X64=$(sha "$T/srv/stored.nupkg") \
    "$R" --install-redist gameinput "$P" >"$T/out" 2>&1; rc=$?
ck "a package without its pin" '[ $rc -ne 0 ] && grep -q "the downloaded package does not have the expected SHA-256" "$T/out" && no "$P" || { cat "$T/out"; false; }'
P=$T/r2
TITANIA_REDIST_MEMBER_SHA256_GAMEINPUT_X64=$(sha "$T/w/unsigned.msi") inst "$P" good; rc=$?
ck "an installer without its pin" '[ $rc -ne 0 ] && grep -q "redist/GameInputRedist.msi does not have the expected SHA-256" "$T/out" && no "$P" || { cat "$T/out"; false; }'
P=$T/r3
TITANIA_REDIST_MEMBER_SHA256_GAMEINPUT_X64=$(sha "$T/w/unsigned.msi") inst "$P" unsigned; rc=$?
ck "an unsigned installer (with its pin)" '[ $rc -ne 0 ] && grep -q "signature" "$T/out" && no "$P" || { cat "$T/out"; false; }'
P=$T/r4
TITANIA_REDIST_MEMBER_SHA256_GAMEINPUT_X64=$(sha "$T/w/other.msi") inst "$P" other; rc=$?
ck "an installer signed by someone else (with its pin)" '[ $rc -ne 0 ] && grep -qi "microsoft" "$T/out" && no "$P" || { cat "$T/out"; false; }'
P=$T/r5
inst "$P" nomember; rc=$?
ck "a package without the installer" '[ $rc -ne 0 ] && grep -q "the package has no redist/GameInputRedist.msi" "$T/out" && no "$P" || { cat "$T/out"; false; }'
P=$T/r6
inst "$P" crc; rc=$?
ck "a changed member (CRC)" '[ $rc -ne 0 ] && grep -q "redist/GameInputRedist.msi fails its CRC check" "$T/out" && no "$P" || { cat "$T/out"; false; }'
P=$T/r7
inst "$P" notzip; rc=$?
ck "a download that is no ZIP archive" '[ $rc -ne 0 ] && grep -q "the package is not a ZIP archive" "$T/out" && no "$P" || { cat "$T/out"; false; }'
P=$T/r8
TITANIA_REDIST_MEMBER_SHA256_GAMEINPUT_X64=- inst "$P" good; rc=$?
ck "no pin for the installer is no installer" '[ $rc -ne 0 ] && grep -q "does not have the expected SHA-256" "$T/out" && no "$P" || { cat "$T/out"; false; }'
# a cached installer that changed: removed and fetched again
P=$T/p4; C=$T/cache-p1; printf 'x' >>"$C/titania/redist/gameinput.x64.msi"
inst "$P" good "$C"; rc=$?
ck "a changed cached installer is fetched again" '[ $rc -eq 0 ] && grep -q "the cached installer is damaged" "$T/out" && grep -q "package OK" "$T/out" || { cat "$T/out"; false; }'
[ $fails -eq 0 ] && echo "REDIST GAMEINPUT OK" || echo "REDIST GAMEINPUT FAILED ($fails)"

#!/bin/sh
# The redistributable framework of src/redist.cpp (with its VC++ 2015-2022 entry) without network: download (file:// URLs),
# Authenticode check against a test root (TITANIA_VCREDIST_TEST_ROOT), cache, install, state,
# the automatic background install of a new prefix, retries and --clean-cache. The installers are
# tests/vcredist_fake.c signed by tests/authenticode_sign.py. Run from the repository root:
# sh tests/sandbox.sh -w "$PWD/build" sh tests/vcredist.sh [build-dir [CASE...]]. Prints VCREDIST OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}; [ $# = 0 ] || shift
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/vcredist-test.XXXXXX") || exit 1   # scratch prefixes under the build directory, never the test prefix
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
sign() { python3 -I tests/authenticode_sign.py "$@"; }
F=$B/tests/vcredist_fake.exe
make_fixtures() { C=$S/ca
    sign "$F" "$S/good.exe" --ca "$C" &&
    python3 -I -c "import sys; d=bytearray(open(sys.argv[1],'rb').read()); d[0x400]^=1; open(sys.argv[2],'wb').write(d)" "$S/good.exe" "$S/tampered.exe" &&
    sign "$F" "$S/otherroot.exe" &&                                  # self-signed: not under the trusted root
    sign "$F" "$S/evil.exe" --ca "$C" --subject "/O=Evil Corp/CN=Evil Corp" &&
    sign "$F" "$S/tls.exe" --ca "$C" --eku serverAuth &&         # no code signing
    cp "$F" "$S/unsigned.exe" &&
    # the fake with FileVersion 9.0.30729.0, signed like good.exe
    python3 -I -c "
import struct, sys
d = bytearray(open(sys.argv[1], 'rb').read())
o = d.find(bytes.fromhex('bd04effe'))
struct.pack_into('<IIII', d, o + 8, 9 << 16, 30729 << 16, 9 << 16, 30729 << 16)
open(sys.argv[2], 'wb').write(d)" "$F" "$S/old_unsigned.exe" && sign "$S/old_unsigned.exe" "$S/old.exe" --ca "$C" || return 1
    # a stand-in package built by wixl (tests/redist_physx.wxs) and signed under the test root as NVIDIA Corporation, and as Microsoft
    command -v wixl >/dev/null 2>&1 || return 0
    mkdir -p "$S/wixl" && command cp -f "$B/tests/redist_fix/redist_fix.dll" "$S/wixl/physx_fake.dll" && _w=$PWD/tests/redist_physx.wxs && (cd "$S/wixl" && wixl -o physx.msi "$_w") &&
    python3 -I tests/authenticode_pkg.py --sign-msi "$S/wixl/physx.msi" "$S/physx.msi" --ca "$C" --subject "/O=NVIDIA Corporation/CN=NVIDIA Corporation" &&
    python3 -I tests/authenticode_pkg.py --sign-msi "$S/wixl/physx.msi" "$S/physx_ms.msi" --ca "$C" --subject "/O=Microsoft Corporation/CN=Microsoft Corporation"
}
fixtures "$F" "$B/tests/redist_fix/redist_fix.dll" tests/redist_physx.wxs tests/authenticode_sign.py tests/authenticode_pkg.py
export TITANIA_VCREDIST_TEST_ROOT=$S/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
unset TITANIA_VCREDIST TITANIA_PREFIX WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
urls() { export TITANIA_VCREDIST_URL_X64="file://$S/$1" TITANIA_VCREDIST_URL_X86="file://$S/${2:-$1}"; }
inst() { "$R" --install-vcredist "$1" >"$T/out" 2>&1; }
# in either registry view: a 32-bit installer writes the 32-bit one (WOW6432Node), as on Windows
reg() { grep -qiE "^\[Software\\\\\\\\(Wow6432Node\\\\\\\\)?Microsoft\\\\\\\\VisualStudio\\\\\\\\14.0\\\\\\\\VC\\\\\\\\Runtimes\\\\\\\\$2\]" "$1/system.reg" 2>/dev/null; }
state() { grep -q "^state=$2\$" "$1/vcredist.state"; }
cache() { export XDG_CACHE_HOME=$T/cache; C=$XDG_CACHE_HOME/titania/redist; }
# The cases base, newpfx, imports and physx run beside the service hosts, as programs and installers do for the user; the others ask what
# Titania does before and after an installer that no service has a part in: their prefixes are alone (tests/in_sandbox.sh)
# --clean-cache removes the installers of every entry (N of them are cached)
cleaned() { _n=$1; out=$("$R" --clean-cache 2>&1); rc=$?
    ck "--clean-cache" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "removed $_n cached redistributable installer" && [ ! -e "$C" ]'; }

CASES="base wine cached table refused failing newpfx states older sxsless pins imports loads syspath slow limit locked ctrlc failed vc90 directx dxtrig dxwine wow none env1 physx all"

base() { cache
# download, verify, cache, install both architectures
urls good.exe; P=$T/p1
inst "$P"; rc=$?
ck "install succeeds" '[ $rc -eq 0 ] && grep -q "runtime is installed (x64 14.99.12345, x86 14.99.12345)" "$T/out"'
ck "progress names both downloads" 'grep -q "x64: downloading file://" "$T/out" && grep -q "x86: signature OK" "$T/out"'
ck "the overrides are said (review 73a F5)" 'grep -q "x64: the download URL is overridden by the environment: file://" "$T/out" && grep -q "x86: test hook: signatures chain to TITANIA_VCREDIST_TEST_ROOT" "$T/out"'
ck "Runtimes keys" 'reg "$P" X64 && reg "$P" X86'
ck "DLLs in system32 and SysWOW64" '[ -f "$P/drive_c/windows/system32/msvcp140.dll" ] && [ -f "$P/drive_c/windows/SysWOW64/vcruntime140.dll" ]'
ck "quiet command line" 'grep -q "^/install /quiet /norestart /log C:.windows.temp.vcredist_x64.log" "$P/drive_c/vcfake_x64.txt"'
ck "state installed" 'state "$P" installed && grep -q "^version=x64 14.99.12345, x86 14.99.12345$" "$P/vcredist.state"'
ck "cached with meta" '[ -f "$C/vc_redist.x64.exe" ] && [ -f "$C/vc_redist.x86.exe" ] && grep -q "^version=14.99.12345.0$" "$C/vc_redist.x64.exe.meta" &&
    grep -q "^sha256=$(sha256sum "$S/good.exe" | cut -c1-64)$" "$C/vc_redist.x86.exe.meta"'
inst "$P"; rc=$?
ck "reinstall skips what is there" '[ $rc -eq 0 ] && grep -q "x64: 14.99.12345 is already installed" "$T/out" && [ "$(wc -l <"$P/drive_c/vcfake_x64.txt")" -eq 1 ]'
cleaned 2
}

wine() { cache; urls good.exe
# a Wine-made prefix (Wine, Proton, Lutris, winetricks: windows/syswow64): the x86 runtime goes into that directory, no
# SysWOW64 beside it, and it counts as installed there (audit 6.6: the check looked in an empty SysWOW64 twin and
# installed again); Wine's own builtin msvcp140.dll there is no runtime
P="$T/wine pfx"; alone "$P"; mkdir -p "$P/drive_c/windows/system32" "$P/drive_c/windows/syswow64"
printf 'WINE REGISTRY Version 2\n\n#arch=win64\n' >"$P/system.reg"
inst "$P"; rc=$?
ck "Wine-made prefix: installed into syswow64, no SysWOW64 twin" '[ $rc -eq 0 ] && [ -f "$P/drive_c/windows/syswow64/vcruntime140.dll" ] && [ ! -e "$P/drive_c/windows/SysWOW64" ]'
inst "$P"; rc=$?
ck "Wine-made prefix: the x86 runtime is found in syswow64" '[ $rc -eq 0 ] && grep -q "x86: 14.99.12345 is already installed" "$T/out" && [ ! -e "$P/drive_c/windows/SysWOW64" ]'
python3 -I -c "import sys; d=bytearray(open(sys.argv[1],'rb').read()); m=b'Wine builtin DLL\0'; d[0x40:0x40+len(m)]=m; open(sys.argv[1],'wb').write(d)" "$P/drive_c/windows/syswow64/msvcp140.dll"
inst "$P"; rc=$?
ck "Wine's builtin msvcp140.dll is no runtime: installed over it" '[ $rc -eq 0 ] && ! grep -q "x86: 14.99.12345 is already installed" "$T/out" && grep -q "x64: 14.99.12345 is already installed" "$T/out" && ! grep -q "Wine builtin DLL" "$P/drive_c/windows/syswow64/msvcp140.dll"'
}

cached() { cache
urls good.exe; P=$T/p1; old_prefix "$P"; inst "$P"
# a second prefix takes the recent cache, without the network
urls missing.exe; P=$T/p2; old_prefix "$P"
inst "$P"; rc=$?
ck "cache reused" '[ $rc -eq 0 ] && grep -q "using the cached installer" "$T/out" && ! grep -q downloading "$T/out" && reg "$P" X86'
# an old cache entry is re-checked; offline it is still used
sed -i 's/^checked=.*/checked=1000/' "$C/vc_redist.x64.exe.meta" "$C/vc_redist.x86.exe.meta"
P=$T/p3; old_prefix "$P"; inst "$P"; rc=$?
ck "stale cache used when offline" '[ $rc -eq 0 ] && grep -q "not re-checked" "$T/out" && reg "$P" X64'
# a damaged cache entry is thrown away, not run
printf 'x' >>"$C/vc_redist.x64.exe"
P=$T/p4; inst "$P"; rc=$?
ck "damaged cache refused" '[ $rc -ne 0 ] && grep -q "cached installer is damaged" "$T/out" && [ ! -e "$C/vc_redist.x64.exe" ] && ! reg "$P" X64'
ck "failure line" 'grep -q "was not installed: the download failed" "$T/out" && grep -q "do not start without it" "$T/out" && state "$P" failed'
}

refused() { cache
# what the signature check refuses: nothing is cached, nothing runs
for c in "tampered.exe:does not match its contents" "otherroot.exe:not signed by Microsoft" "evil.exe:signer is not Microsoft Corporation" \
         "tls.exe:not for code signing" "unsigned.exe:it is not signed"; do
    f=${c%%:*}; msg=${c#*:}
    rm -rf "$C"; urls "$f"; P=$T/bad-$f
    inst "$P"; rc=$?
    ck "$f refused" '[ $rc -ne 0 ] && grep -q "signature check failed: .*$msg" "$T/out" && [ ! -e "$C/vc_redist.x64.exe" ] && [ ! -e "$P/drive_c/vcfake_x64.txt" ]'
    ck "$f leaves state failed" 'state "$P" failed && grep -q "^reason=the signature check failed" "$P/vcredist.state"'
done
# review 73a F5: the test root is a test hook: without TITANIA_TEST_HOOKS=1 the compiled-in Microsoft roots stay in force
rm -rf "$C"; urls good.exe; P=$T/nohooks
TITANIA_TEST_HOOKS=0 "$R" --install-vcredist "$P" >"$T/out" 2>&1; rc=$?
ck "TITANIA_VCREDIST_TEST_ROOT without TITANIA_TEST_HOOKS=1 is ignored" '[ $rc -ne 0 ] && grep -q "signature check failed: .*not signed by Microsoft" "$T/out" && [ ! -e "$P/drive_c/vcfake_x64.txt" ]'
rm -rf "$C"; urls missing.exe; P=$T/offline
inst "$P"; rc=$?
ck "offline without cache" '[ $rc -ne 0 ] && grep -q "the download failed (offline?" "$T/out" && state "$P" failed'

# review 73a F7: vc2015 (an unpinned "latest" link) takes no installer older than 14.0, downloaded or cached
rm -rf "$C"; urls old.exe; P=$T/floor1
inst "$P"; rc=$?
ck "a downloaded installer older than the floor is refused" '[ $rc -ne 0 ] && grep -q "the downloaded installer is version 9.0.30729.0, older than 14.0" "$T/out" && [ ! -e "$C/vc_redist.x64.exe" ] && [ ! -e "$P/drive_c/vcfake_x64.txt" ]'
# the floor-bypass bug: a cached installer was taken on its signature and .meta checksum alone
mkdir -p "$C"; for a in x64 x86; do cp "$S/old.exe" "$C/vc_redist.$a.exe"
    printf 'sha256=%s\nversion=14.99.12345.0\nchecked=%s\nurl=x\n' "$(sha256sum "$S/old.exe" | cut -c1-64)" "$(date +%s)" >"$C/vc_redist.$a.exe.meta"; done
urls missing.exe; P=$T/floor2
inst "$P"; rc=$?
ck "a cached installer older than the floor is refused and removed" '[ $rc -ne 0 ] && grep -q "x64: the cached installer is version 9.0.30729.0, older than 14.0; removing it" "$T/out" &&
    [ ! -e "$C/vc_redist.x64.exe" ] && [ ! -e "$P/drive_c/vcfake_x64.txt" ] && ! grep -q "using the cached installer" "$T/out"'
rm -rf "$C"
}

failing() { cache
# an installer that fails: its exit code is the reason
urls good.exe; P=$T/fail; old_prefix "$P"
VCFAKE_EXIT=1603 "$R" --install-vcredist "$P" >"$T/out" 2>&1; rc=$?
ck "installer failure" '[ $rc -ne 0 ] && grep -q "x64 installer failed with exit code 1603; see $P/drive_c/windows/temp/vcredist_x64.log" "$T/out" && grep -q "^reason=x64 installer failed with exit code 1603" "$P/vcredist.state"'
VCFAKE_EXIT=6 VCFAKE_NOLOG=1 "$R" --install-vcredist "$P" >"$T/out" 2>&1; rc=$?
ck "a failure before the installer's log names no log (bug 269)" '[ $rc -ne 0 ] && grep -q "x64 installer failed with exit code 6 (low 8 bits); the installer wrote no log (see $P/vcredist.log)" "$T/out"'
VCFAKE_EXIT=0 "$R" --install-vcredist "$P" >"$T/out" 2>&1; rc=$?
ck "exit 0 without the runtime is no success" '[ $rc -ne 0 ] && grep -q "not registered in the prefix" "$T/out"'
VCFAKE_EXIT=1638 "$R" --install-vcredist "$P" >"$T/out" 2>&1
ck "1638 (newer version present) counts, if registered" 'grep -q "x64 installer exited with 1638 but the runtime is not registered" "$T/out"'
}

newpfx() { cache; urls good.exe
# a new prefix: one notice, the program runs at once, the install finishes in the background
P=$T/auto
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" a 2>&1)
ck "notice on a new prefix" 'printf "%s" "$out" | grep -q "installing Microsoft.s Visual C++ runtime into this new prefix in the background" && printf "%s" "$out" | grep -q "kernel32=yes"'
await 'state "$P" installed 2>/dev/null'
ck "background install done" 'state "$P" installed && reg "$P" X64 && reg "$P" X86 && grep -q "background install" "$P/vcredist.log"'
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" a 2>&1)
ck "no second notice" '! printf "%s" "$out" | grep -q "Visual C++"'
# a new prefix whose first program is one of Steam's helpers (legacycompat/iscriptevaluator.exe): no job from it, the
# next program starts it
SR=$T/steamroot; mkdir -p "$SR/legacycompat"; cp "$B/tests/hello.exe" "$SR/legacycompat/helper.exe"
P=$T/steamhelper
out=$(STEAM_COMPAT_CLIENT_INSTALL_PATH=$SR TITANIA_PREFIX=$P "$R" "$SR/legacycompat/helper.exe" a 2>&1)
ck "Steam helper on a new prefix: no job" '! printf "%s" "$out" | grep -q "Visual C++" && state "$P" pending && grep -qx "time=0" "$P/vcredist.state"'
out=$(STEAM_COMPAT_CLIENT_INSTALL_PATH=$SR TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" a 2>&1)
ck "the next program starts it" 'printf "%s" "$out" | grep -q "installing Microsoft.s Visual C++ runtime into this new prefix in the background"'
await 'state "$P" installed 2>/dev/null'
ck "Steam helper prefix: installed by the next program" 'state "$P" installed'
}

states() { cache; urls good.exe
# opt-out, and prefixes from before (a registry hive, no state) are left alone
P=$T/optout; alone "$P"; out=$(TITANIA_VCREDIST=0 TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" 2>&1)
ck "TITANIA_VCREDIST=0" '! printf "%s" "$out" | grep -q "Visual C++" && [ ! -e "$P/vcredist.state" ]'
[ -s "$P/system.reg" ] || { echo "FAIL: no registry hive in the prefix"; fails=$((fails+1)); }
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" 2>&1)
ck "existing prefix without state: no automatic install" '! printf "%s" "$out" | grep -q "Visual C++" && [ ! -e "$P/vcredist.state" ]'
# retries: a recent failure waits, an old one is retried, five attempts at most
now=$(date +%s)
printf 'state=failed\ntime=%s\nattempts=1\nreason=x\n' "$now" >"$P/vcredist.state"
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" 2>&1)
ck "recent failure: no retry" '! printf "%s" "$out" | grep -q "retrying" && state "$P" failed'
printf 'state=failed\ntime=%s\nattempts=5\nreason=x\n' "$((now - 90000))" >"$P/vcredist.state"
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" 2>&1)
ck "five attempts at most" '! printf "%s" "$out" | grep -q "retrying"'
printf 'state=failed\ntime=%s\nattempts=1\nreason=x\n' "$((now - 90000))" >"$P/vcredist.state"
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" 2>&1)
ck "old failure: retried" 'printf "%s" "$out" | grep -q "retrying the install"'
await 'state "$P" installed 2>/dev/null'
ck "retry installs" 'state "$P" installed && grep -q "^attempts=2$" "$P/vcredist.state"'
}

table() { cache
out=$("$R" --list-redist "$T/nosuchprefix" 2>&1)
ck "--list-redist of a prefix without it (and it creates nothing)" 'printf "%s" "$out" | grep -q "^vc2015 .*: not installed$" && [ ! -e "$T/nosuchprefix" ]'
out=$("$R" --install-redist nosuch "$T/pn" 2>&1); rc=$?
ck "--install-redist with an unknown id: usage error, nothing touched" '[ $rc -eq 2 ] && printf "%s" "$out" | grep -q "no redistributable is called \"nosuch\"" && [ ! -e "$T/pn" ]'
out=$("$R" --install-redist vc2015,nosuch "$T/pn" 2>&1); rc=$?
ck "one unknown id in a list: nothing is installed" '[ $rc -eq 2 ] && [ ! -e "$T/pn" ]'
out=$("$R" --install-redist 2>&1); rc=$?
ck "--install-redist without an id" '[ $rc -eq 2 ] && printf "%s" "$out" | grep -q "usage: titania --install-redist"'
export TITANIA_REDIST_URL_VC2015_X64="file://$S/good.exe" TITANIA_REDIST_URL_VC2015_X86="file://$S/good.exe"
sum=$(sha256sum "$S/good.exe" | cut -c1-64)
P=$T/g1; old_prefix "$P"; "$R" --install-redist vc2015 "$P" >"$T/out" 2>&1; rc=$?
ck "--install-redist vc2015 with TITANIA_REDIST_URL_VC2015_*" '[ $rc -eq 0 ] && grep -q "runtime is installed (x64 14.99.12345, x86 14.99.12345)" "$T/out" && state "$P" installed && reg "$P" X86'
# the table behind it (src/redist.cpp): entries by id, the generic URL and SHA-256 variables
out=$("$R" --list-redist "$P" 2>&1); rc=$?
ck "--list-redist names the entries and their state" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "^vc2015 *Microsoft Visual C++ 2015-2022 runtime: installed x64 14.99.12345, x86 14.99.12345$"'
# a pinned SHA-256: the wrong file is refused before the signature is even looked at, the right one passes
rm -rf "$C"; P=$T/g2; old_prefix "$P"
TITANIA_REDIST_SHA256_VC2015_X64=$(printf %064d 0) "$R" --install-redist vc2015 "$P" >"$T/out" 2>&1; rc=$?
ck "a file that does not have the pinned SHA-256 is refused" '[ $rc -ne 0 ] && grep -q "does not have the expected SHA-256" "$T/out" && [ ! -e "$C/vc_redist.x64.exe" ] && [ ! -e "$P/drive_c/vcfake_x64.txt" ] && state "$P" failed'
TITANIA_REDIST_SHA256_VC2015_X64=$sum TITANIA_REDIST_SHA256_VC2015_X86=$sum "$R" --install-redist vc2015 "$P" >"$T/out" 2>&1; rc=$?
ck "the pinned file installs (foreground installs leave the background retry count alone)" '[ $rc -eq 0 ] && state "$P" installed && grep -q "^attempts=0$" "$P/vcredist.state"'
# a pinned cache entry is never re-checked against the link (its file cannot change), however old it is
sed -i 's/^checked=.*/checked=1000/' "$C/vc_redist.x64.exe.meta" "$C/vc_redist.x86.exe.meta"
P=$T/g3; old_prefix "$P"; TITANIA_REDIST_URL_VC2015_X64="file://$S/missing.exe" TITANIA_REDIST_SHA256_VC2015_X64=$sum TITANIA_REDIST_SHA256_VC2015_X86=$sum \
    "$R" --install-redist vc2015 "$P" >"$T/out" 2>&1; rc=$?
ck "pinned cache: used without a re-check" '[ $rc -eq 0 ] && grep -q "x64: using the cached installer .*(version 14.99.12345.0)$" "$T/out" && ! grep -q "not re-checked" "$T/out"'
# a cached file that no longer matches a (new) pin is thrown away and fetched again
P=$T/g4; TITANIA_REDIST_SHA256_VC2015_X64=$(printf %064d 1) "$R" --install-redist vc2015 "$P" >"$T/out" 2>&1; rc=$?
ck "cache against the pin" '[ $rc -ne 0 ] && grep -q "x64: the cached installer is damaged (the file does not have the expected SHA-256" "$T/out" && [ ! -e "$P/drive_c/vcfake_x64.txt" ]'
unset TITANIA_REDIST_URL_VC2015_X64 TITANIA_REDIST_URL_VC2015_X86
# review 73a F5: SHA256=- drops the pin of an overridden URL only; for the official URL the pin stays (a cached file
# that is not the pinned one is refused)
mkdir -p "$T/pk/titania/redist"
for a in x64 x86; do cp "$S/good.exe" "$T/pk/titania/redist/vc2010.$a.exe"
    printf 'sha256=%s\nversion=10.0.40219.1\nchecked=%s\nurl=x\n' "$(sha256sum "$S/good.exe" | cut -c1-64)" "$(date +%s)" >"$T/pk/titania/redist/vc2010.$a.exe.meta"; done
out=$(env TITANIA_REDIST_SHA256_VC2010_X64=- TITANIA_REDIST_SHA256_VC2010_X86=- XDG_CACHE_HOME=$T/pk PATH=/nonexistent "$R" --install-redist vc2010 "$T/pinkeep" 2>&1)
ck "SHA256=- without a URL override keeps the pin" 'printf "%s" "$out" | grep -q "x64: the cached installer is damaged (the file does not have the expected SHA-256" && [ ! -e "$T/pinkeep/drive_c/vc2010fake_x64.txt" ]'
}

# the older VC++ runtimes (entries vc2005 ... vc2013): their own switches, checks, state and cache files
leg() { _id=$1; _p=$2; _pin=${3:--}; _ID=$(printf %s "$_id" | tr a-z A-Z); shift 3 2>/dev/null || shift 2
    env "TITANIA_REDIST_URL_${_ID}_X64=file://$S/good.exe" "TITANIA_REDIST_URL_${_ID}_X86=file://$S/good.exe" \
        "TITANIA_REDIST_SHA256_${_ID}_X64=$_pin" "TITANIA_REDIST_SHA256_${_ID}_X86=$_pin" "$@" "$R" --install-redist "$_id" "$_p" >"$T/out" 2>&1; }
lstate() { grep -q "^state=$3\$" "$1/redist-$2.state" 2>/dev/null; }
older() { cache
P=$T/leg; old_prefix "$P"
for c in "vc2010|10.0.40219|/q /norestart |msvcp100.dll" "vc2012|11.0.61030|/install /quiet /norestart /log C:.windows.temp.redist-vc2012_x64.log |mfc110.dll" \
         "vc2013|12.0.40664|/install /quiet /norestart /log C:.windows.temp.redist-vc2013_x64.log |msvcr120.dll"; do
    id=${c%%|*}; r=${c#*|}; v=${r%%|*}; r=${r#*|}; cl=${r%%|*}; dll=${r#*|}
    leg $id "$P"; rc=$?
    ck "$id installs" '[ $rc -eq 0 ] && grep -q "is installed (x64 $v, x86 $v)" "$T/out" && lstate "$P" $id installed'
    ck "$id: silent switches, DLLs in both system directories, cache file" 'grep -q "^$cl.\$" "$P/drive_c/${id}fake_x64.txt" &&
        [ -f "$P/drive_c/windows/system32/$dll" ] && [ -f "$P/drive_c/windows/SysWOW64/$dll" ] && [ -f "$C/$id.x86.exe" ]'
    leg $id "$P"; rc=$?
    ck "$id: a second run skips what is there" '[ $rc -eq 0 ] && grep -q "x86: $v is already installed" "$T/out" && [ "$(wc -l <"$P/drive_c/${id}fake_x86.txt")" -eq 1 ]'
done
ck "no private installer copy is left in C:\\windows\\temp after the installs (review 73a F8)" '! ls "$P/drive_c/windows/temp" | grep -q "^titania-redist\."'
# review 73a F8: a killed job left its private installer copy in C:\windows\temp; the next install removes it, and
# nothing else: not a file of that name, not what a link of that name points at
P2=$T/sweep; old_prefix "$P2"; mkdir -p "$P2/drive_c/windows/temp/titania-redist.AbC123" "$T/victim"
echo x >"$P2/drive_c/windows/temp/titania-redist.AbC123/vc2010.x64.exe"; echo keep >"$T/victim/f"
echo keep >"$P2/drive_c/windows/temp/titania-redist.keepme"; echo keep >"$P2/drive_c/windows/temp/other.txt"
ln -s "$T/victim" "$P2/drive_c/windows/temp/titania-redist.LnK999"
leg vc2010 "$P2"; rc=$?
ck "the next install removes a killed job's installer copy" '[ $rc -eq 0 ] && [ ! -e "$P2/drive_c/windows/temp/titania-redist.AbC123" ] && grep -q "removed the installer copy a stopped install left" "$P2/redist-vc2010.log"'
ck "...and nothing else (a file of that name, a link and its target, other files)" '[ -f "$P2/drive_c/windows/temp/titania-redist.keepme" ] && [ -L "$P2/drive_c/windows/temp/titania-redist.LnK999" ] &&
    [ -f "$T/victim/f" ] && [ -f "$P2/drive_c/windows/temp/other.txt" ]'
ck "the entries keep their state apart (vc2015 was never asked for here)" '[ ! -e "$P/vcredist.state" ] && [ -e "$P/redist-vc2010.log" ]'
cleaned 6
}

sxsless() { cache; P=$T/leg; old_prefix "$P"
# 2005 and 2008 are side-by-side assemblies: the check is the assembly in winsxs with its manifest
for c in "vc2005|8.0.50727|/q:a /c:msiexec /i vcredist.msi /qn |vc80" "vc2008|9.0.30729|/q |vc90"; do
    id=${c%%|*}; r=${c#*|}; v=${r%%|*}; r=${r#*|}; cl=${r%%|*}; a=${r#*|}
    leg $id "$P"; rc=$?
    ck "$id installs (side-by-side assemblies)" '[ $rc -eq 0 ] && grep -q "is installed (x64 $v, x86 $v)" "$T/out" && lstate "$P" $id installed &&
        ls "$P/drive_c/windows/winsxs/" | grep -q "^amd64_microsoft.$a.crt_1fc8b3b9a1e18e3b_" && ls "$P/drive_c/windows/winsxs/Manifests" | grep -q "^x86_microsoft.$a.mfc_.*manifest$"'
    ck "$id: its command line arrives as written (quotes kept together)" 'grep -q "^$cl.\$" "$P/drive_c/${id}fake_x86.txt"'
done
out=$("$R" --list-redist "$P" 2>&1)
ck "--list-redist: all thirty, with versions and state" '[ "$(printf "%s\n" "$out" | wc -l)" -eq 30 ] && printf "%s" "$out" | grep -q "^dotnet8x86 Microsoft .NET Desktop Runtime 8 (x86) 8.0.34: not installed$" && printf "%s" "$out" | grep -q "^physx .*9.14.0702: not installed$" && printf "%s" "$out" | grep -q "^vc2008 .*2008 SP1.* 9.0.30729.6161: installed x64 9.0.30729, x86 9.0.30729$" &&
    printf "%s" "$out" | grep -q "^vc2015 .*: not installed$" && printf "%s" "$out" | grep -q "^webview2 Microsoft Edge WebView2 Runtime (Evergreen): not installed$" && printf "%s" "$out" | grep -q "^gameinput Microsoft GameInput redistributable 4.1.315: not installed$"'
# an assembly without its manifest (or of an older build) is not an installed runtime
P2=$P
rm -f "$P2"/drive_c/windows/winsxs/Manifests/x86_microsoft.vc90.crt_*.manifest
leg vc2008 "$P2" - VCFAKE_EXIT=0; rc=$?
ck "vc2008: a winsxs directory without its manifest does not count" '[ $rc -ne 0 ] && grep -q "x64: 9.0.30729 is already installed" "$T/out" &&
    grep -q "x86 installer exited with 0 but the runtime is not registered" "$T/out" && lstate "$P2" vc2008 failed'
for d in "$P2"/drive_c/windows/winsxs/amd64_microsoft.vc90.*_9.0.30729.6161_none_0123456789abcdef; do mv "$d" "$(printf %s "$d" | sed s/9.0.30729.6161/9.0.21022.8/)"; done
for d in "$P2"/drive_c/windows/winsxs/Manifests/amd64_microsoft.vc90.*.manifest; do mv "$d" "$(printf %s "$d" | sed s/9.0.30729.6161/9.0.21022.8/)"; done
leg vc2008 "$P2" - VCFAKE_EXIT=0; rc=$?
ck "vc2008: an older build of the assembly does not count" '[ $rc -ne 0 ] && grep -q "x64 installer exited with 0 but the runtime is not registered" "$T/out"'
cleaned 4
}

pins() { cache
# the pins are in force: whatever else the official URL serves is refused, cached or run nowhere
P2=$T/leg4
for id in vc2005 vc2008 vc2010 vc2012 vc2013; do
    ID=$(printf %s $id | tr a-z A-Z)
    env "TITANIA_REDIST_URL_${ID}_X64=file://$S/good.exe" "TITANIA_REDIST_URL_${ID}_X86=file://$S/good.exe" "$R" --install-redist $id "$P2" >"$T/out" 2>&1; rc=$?
    ck "$id: another file than the pinned one is refused" '[ $rc -ne 0 ] && grep -q "does not have the expected SHA-256" "$T/out" && [ ! -e "$C/$id.x64.exe" ] && [ ! -e "$P2/drive_c/${id}fake_x64.txt" ]'
done
}

# the loader asks for a runtime (src/loader.cpp -> tt_redist_dll_missing): a program importing msvcp100.dll, which has
# no builtin, cannot start without the install, so it happens first and the program then runs on the installed DLLs
# (msvcr100 too, although a builtin exists under that name). The prefixes are "old" ones: no vc2015 job of a new prefix.
trig() { cache
for id in VC2010 VC2012 VC2013 VC2008; do for a in X64 X86; do export "TITANIA_REDIST_URL_${id}_$a=file://$S/good.exe" "TITANIA_REDIST_SHA256_${id}_$a=-"; done; done
export VCFAKE_DLL="Z:$(printf %s "$(cd "$B" && pwd)/tests/redist_fix/redist_fix.dll" | tr / '\\')"
}

runp() { _p=$1; shift; (cd "$B/tests" && TITANIA_PREFIX=$_p "$R" "$@" 2>"$T/err"); }
ARCHDIR=system32; [ "$("$R" --version | grep -c i386)" -eq 1 ] && ARCHDIR=SysWOW64
imports() { trig
P=$T/trig1; old_prefix "$P" hosts
out=$(TITANIA_VCREDIST=0 runp "$P" redist_import.exe); rc=$?
ck "TITANIA_VCREDIST=0: no install, the program cannot load its DLL (as before)" '[ $rc -ne 0 ] && ! printf "%s" "$out" | grep -q "r=" && grep -q "cannot load dependency msvcp100.dll" "$T/err" &&
    [ ! -e "$P/redist-vc2010.state" ]'
out=$(runp "$P" --imports redist_import.exe)
ck "--imports installs nothing" '[ ! -e "$P/redist-vc2010.state" ] && printf "%s" "$out" | grep -q "msvcp100.dll!redist_p.*missing-dll"'
out=$(runp "$P" redist_import.exe)
ck "a program importing msvcp100.dll: the runtime is installed first, then it runs on the installed DLLs" 'printf "%s" "$out" | grep -q "REDIST IMPORT OK" &&
    grep -q "msvcp100.dll is not in this prefix: installing Microsoft.s Visual C++ 2010 runtime now" "$T/err" && lstate "$P" vc2010 installed || { cat "$T/err"; printf "%s\n" "$out"; false; }'
ck "the install's progress went to stderr, none of it to the program's stdout" '[ "$(printf "%s\n" "$out" | wc -l)" -eq 2 ] && grep -q "x64: installing" "$T/err"'
out=$(runp "$P" redist_import.exe)
ck "the next start installs nothing and says nothing" 'printf "%s" "$out" | grep -q "REDIST IMPORT OK" && ! grep -q "Visual C++" "$T/err" && [ "$(wc -l <"$P/drive_c/vc2010fake_x64.txt")" -eq 1 ]'
}

loads() { trig
# LoadLibrary of a redistributable's DLL while the program runs: Titania has no builtin of it, so the load waits for the
# install (the window, or these lines without a compositor) and returns the installed file
P=$T/trig3; old_prefix "$P"
out=$(runp "$P" redist_load.exe mfc120.dll)
ck "run-time LoadLibrary(mfc120.dll): waits for the install, then the installed file" 'printf "%s" "$out" | grep -qi "^LOADED mfc120.dll native C:.windows.$ARCHDIR.mfc120.dll" &&
    grep -q "mfc120.dll is not in this prefix: installing Microsoft.s Visual C++ 2013 runtime now" "$T/err" && lstate "$P" vc2013 installed || { cat "$T/err"; false; }'
out=$(runp "$P" redist_load.exe mfc120.dll redist_p)
ck "LoadLibrary(mfc120.dll) after the install: the installed file" 'printf "%s" "$out" | grep -qi "^LOADED mfc120.dll native C:.windows.$ARCHDIR.mfc120.dll" && printf "%s" "$out" | grep -q "redist_p=101" &&
    [ "$(wc -l <"$P/drive_c/vc2013fake_x64.txt")" -eq 1 ]'
out=$(runp "$P" redist_load.exe mfc120u.dll)
ck "LoadLibrary(mfc120u.dll) fails when the runtime's installer does not bring it (and the install is not repeated for it)" 'printf "%s" "$out" | grep -q "^FAILED mfc120u.dll 126" &&
    [ "$(wc -l <"$P/drive_c/vc2013fake_x64.txt")" -eq 1 ] && ! grep -q "Visual C++" "$T/err"'
# review 73b L6: a full path that does not exist is a missing file, not a missing runtime
out=$(runp "$P" redist_load.exe 'C:\app\bin\mfc100.dll')
ck "LoadLibrary of a full path that does not exist starts no install" 'printf "%s" "$out" | grep -q "^FAILED .*mfc100.dll 126" && ! grep -q "Visual C++" "$T/err" && [ ! -e "$P/redist-vc2010.state" ]'
}

syspath() { trig
# Sibling S1: an explicit system-directory path for a native redist trigger installs the runtime and loads the installed file,
# while a non-system path still starts no install
P=$T/trig3s; old_prefix "$P"
out=$(runp "$P" redist_load.exe 'C:\app\bin\mfc120.dll')
ck "LoadLibrary of non-system full path C:\\app\\bin\\mfc120.dll starts no install" 'printf "%s" "$out" | grep -q "^FAILED .*mfc120.dll 126" && ! grep -q "Visual C++" "$T/err" && [ ! -e "$P/redist-vc2013.state" ]'
out=$(runp "$P" redist_load.exe 'C:\windows\system32\mfc120.dll' redist_p)
ck "LoadLibrary(C:\\windows\\system32\\mfc120.dll): waits for install, then loads installed native file" 'printf "%s" "$out" | grep -qi "^LOADED C:.windows.system32.mfc120.dll native C:.windows.$ARCHDIR.mfc120.dll" &&
    printf "%s" "$out" | grep -q "redist_p=101" && lstate "$P" vc2013 installed || { printf "%s\n" "$out"; cat "$T/err"; false; }'
}

# waits SECONDS FILE PROGRAM...: $out of a program whose installer (it runs when FILE is there) goes on after SECONDS; $w: the program was still waiting
waits() {
    _t=$1 _f=$P/drive_c/$2; shift 2; rm -f "$P/drive_c/go.txt"
    (VCFAKE_SLEEP=60000 VCFAKE_UNTIL='C:\go.txt' runp "$P" "$@" >"$T/load") & _l=$!
    await '[ -s "$_f" ]'; sleep $_t; kill -0 $_l && w=1 || w=0; : >"$P/drive_c/go.txt"; wait $_l; out=$(cat "$T/load")
}

slow() { trig
P=$T/trig4; old_prefix "$P"
waits 3 vc2012fake_x64.txt redist_load.exe MFC110.DLL redist_r
ck "LoadLibrary(MFC110.DLL) waits for a slow install (the name in any case)" '[ $w = 1 ] && printf "%s" "$out" | grep -qi "^LOADED MFC110.DLL native" && printf "%s" "$out" | grep -q "redist_r=100"'
}

limit() { trig
# review 73b M2: the foreground install at process start waits FG_WAIT seconds at most (2 under the test hook), then
# goes on in the background; the program does not start this time, the next start finds the runtime
P=$T/trig10; old_prefix "$P"
out=$(TITANIA_REDIST_FG_WAIT=2 VCFAKE_SLEEP=60000 VCFAKE_UNTIL='C:\go.txt' runp "$P" redist_import.exe); rc=$?; : >"$P/drive_c/go.txt"
ck "a slow foreground install: the program stops waiting after the limit" '[ $rc -ne 0 ] && grep -q "the install of the Microsoft Visual C++ 2010 runtime takes longer than 2 s: it goes on in the background" "$T/err" || { cat "$T/err"; false; }'
await 'lstate "$P" vc2010 installed'
out=$(runp "$P" redist_import.exe)
ck "...the install finished in the background, the next start runs" 'lstate "$P" vc2010 installed && printf "%s" "$out" | grep -q "REDIST IMPORT OK" && grep -q "x86: installed" "$P/redist-vc2010.log"'
}

locked() { trig
# review 73b N1: the limit hit while the install still waited for the prefix lock (another install holds it): SIGUSR1
# interrupted flock and the install went on without the lock, beside the other one. It must keep waiting.
if command -v flock >/dev/null; then
    P=$T/trig12; old_prefix "$P"; : >"$P/vcredist.lock"
    flock -x "$P/vcredist.lock" sh -c 'echo held >"$1"; i=0; while [ -e "$1" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done' sh "$P/held" & H=$!
    while [ ! -s "$P/held" ]; do sleep 0.05; done
    out=$(TITANIA_REDIST_FG_WAIT=1 runp "$P" redist_import.exe); rc=$?
    sleep 1.5
    ck "the limit during the lock wait: the install does not start while another holds the lock" '[ $rc -ne 0 ] && kill -0 $H 2>/dev/null &&
        grep -q "waits for the runtime install" "$T/err" && ! grep -q "foreground install" "$P/redist-vc2010.log" 2>/dev/null && [ ! -e "$P/drive_c/vc2010fake_x64.txt" ] || { cat "$T/err"; cat "$P/redist-vc2010.log"; false; }'
    rm "$P/held"; wait $H
    await 'lstate "$P" vc2010 installed'
    ck "...and installs once the lock is free" 'lstate "$P" vc2010 installed && [ "$(grep -c "foreground install" "$P/redist-vc2010.log")" -eq 1 ]'
fi
}

ctrlc() { trig
# review 73b L6: Ctrl-C (SIGINT to the terminal's process group) ends the foreground install with the program
P=$T/trig11; old_prefix "$P"
VCFAKE_SLEEP=5001 setsid sh -c 'cd "$1/tests" && TITANIA_PREFIX=$2 "$3" redist_import.exe >/dev/null 2>"$4" &
    i=0; while [ ! -s "$2/drive_c/vc2010fake_x64.txt" ] && [ $i -lt 600 ]; do sleep 0.05; i=$((i+1)); done; kill -INT -$$; wait' sh "$B" "$P" "$R" "$T/err"
await '! grep -qs VCFAKE_SLEEP=5001 /proc/[0-9]*/environ'   # an installer that lives on is through with x64 in 5 s
ck "Ctrl-C during the foreground install: the installer is ended too, nothing is installed" '! lstate "$P" vc2010 installed && [ ! -e "$P/drive_c/windows/system32/msvcp100.dll" ] && [ ! -e "$P/drive_c/windows/SysWOW64/msvcp100.dll" ]'
ck "Ctrl-C during the foreground install: its private installer copy is removed (review 73a F8)" '! ls "$P/drive_c/windows/temp" | grep -q "^titania-redist\."'
}

failed() { trig
# msvcr110 (the C runtime of VC++ 2012): no builtin any more (msvcrt.dll's shared code serves msvcrt.dll only)
P=$T/trig5; old_prefix "$P"
waits 0.2 vc2012fake_x64.txt redist_load.exe msvcr110.dll
ck "LoadLibrary(msvcr110.dll): no builtin, waits for the install" '[ $w = 1 ] && printf "%s" "$out" | grep -qi "^LOADED msvcr110.dll native C:.windows.$ARCHDIR.msvcr110.dll" &&
    grep -q "msvcr110.dll is not in this prefix: installing Microsoft.s Visual C++ 2012 runtime now" "$T/err" && lstate "$P" vc2012 installed || { cat "$T/err"; false; }'
out=$(runp "$P" redist_load.exe msvcr110.dll redist_r)
ck "after it: the installed msvcr110.dll, installed once" 'printf "%s" "$out" | grep -qi "^LOADED msvcr110.dll native C:.windows.$ARCHDIR.msvcr110.dll" &&
    [ "$(wc -l <"$P/drive_c/vc2012fake_x64.txt")" -eq 1 ] && ! grep -q "Visual C++" "$T/err"'
# a failing installer: the load fails with the Windows error, the reason is logged, and the next start does not try again at once
out=$(VCFAKE_EXIT=1603 runp "$P" redist_load.exe mfc120.dll)
ck "a failed install: LoadLibrary fails with ERROR_MOD_NOT_FOUND" 'printf "%s" "$out" | grep -q "^FAILED mfc120.dll 126"'
await 'lstate "$P" vc2013 failed'
ck "...the background job records the failure" 'lstate "$P" vc2013 failed && grep -q "failed: x64 installer failed with exit code 1603" "$P/redist-vc2013.log"'
# a failure less than a minute old: a load that needs it fails at once with the reason and the retry command, without
# running the installer again (review 267 M1: not again in every process of a launcher chain)
aged() { sed -i "s/^time=.*/time=$(( $(date +%s) - 120 ))/" "$1"; }
out=$(VCFAKE_EXIT=1603 runp "$P" redist_load.exe mfc120.dll)
ck "a fresh failure: the load fails at once; the message names the reason and the retry command" 'printf "%s" "$out" | grep -q "^FAILED mfc120.dll 126" &&
    [ "$(wc -l <"$P/drive_c/vc2013fake_x64.txt")" -eq 1 ] && ! grep -q "trying again now" "$T/err" &&
    grep -q "could not be installed into this prefix earlier: x64 installer failed with exit code 1603.*(retry: titania --install-redist vc2013 $P)" "$T/err" || { cat "$T/err"; false; }'
# a minute later a program that needs it now tries again (the day limit holds for background retries only); it fails again
aged "$P/redist-vc2013.state"
out=$(VCFAKE_EXIT=1603 runp "$P" redist_load.exe mfc120.dll)
ck "a failure a minute old is tried again when a load needs it; failing again, 126 with the reason and the retry command" 'printf "%s" "$out" | grep -q "^FAILED mfc120.dll 126" &&
    [ "$(wc -l <"$P/drive_c/vc2013fake_x64.txt")" -eq 2 ] && grep -q "could not be installed into this prefix earlier (x64 installer failed with exit code 1603.*trying again now" "$T/err" &&
    grep -q "was not installed: x64 installer failed with exit code 1603.*(retry: titania --install-redist vc2013 $P)" "$T/err" || { cat "$T/err"; false; }'
aged "$P/redist-vc2013.state"
out=$(runp "$P" redist_load.exe mfc120.dll)
ck "...the next load installs it (the installer works again); the loads' foreground attempts left the background count at 0" 'printf "%s" "$out" | grep -qi "^LOADED mfc120.dll native" && lstate "$P" vc2013 installed && grep -q "^attempts=0$" "$P/redist-vc2013.state" || { cat "$T/err" "$P/redist-vc2013.state"; false; }'
}

vc90() { trig
# side-by-side runtimes: a program whose manifest names Microsoft.VC90.CRT (tests/sxs.manifest: 9.0.21022.8) asks for
# msvcp90.dll; the VC++ 2008 runtime is installed at that point and the DLL then comes from its assembly in winsxs,
# through the publisher policy the installer brought. Without a manifest the name is not redirected (as on Windows).
P=$T/trig8; old_prefix "$P"
out=$(runp "$P" redist_sxs.exe msvcp90.dll redist_p)
ck "a VC90 manifest and no runtime: the first LoadLibrary waits for the install" 'printf "%s" "$out" | grep -qi "^LOADED msvcp90.dll native C:.windows.winsxs" &&
    grep -q "msvcp90.dll is not in this prefix: installing Microsoft.s Visual C++ 2008 runtime now" "$T/err" || { printf "%s\n" "$out"; cat "$T/err"; false; }'
out=$(runp "$P" redist_sxs.exe msvcp90.dll redist_p)
ck "...then the DLL is bound to the assembly in winsxs" 'printf "%s" "$out" | grep -qi "^LOADED msvcp90.dll native C:.windows.winsxs.[a-z0-9]*_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.6161_none_[0-9a-f]*.msvcp90.dll" &&
    printf "%s" "$out" | grep -q "redist_p=101" && lstate "$P" vc2008 installed || { printf "%s\n" "$out"; tail -3 "$T/err"; false; }'
out=$(runp "$P" redist_load.exe msvcp90.dll)
ck "the same DLL without a manifest is not found: assemblies bind through manifests only" 'printf "%s" "$out" | grep -q "^FAILED msvcp90.dll 126" && [ "$(wc -l <"$P/drive_c/vc2008fake_x64.txt")" -eq 1 ]'
out=$(runp "$P" redist_sxs.exe msvcr90.dll redist_r)
ck "msvcr90.dll through the manifest: the assembly's file, not the builtin" 'printf "%s" "$out" | grep -qi "^LOADED msvcr90.dll native C:.windows.winsxs" && printf "%s" "$out" | grep -q "redist_r=100"'
out=$(runp "$P" redist_load.exe msvcr90.dll)
ck "msvcr90.dll without a manifest: not found (no builtin; assemblies bind through manifests only)" 'printf "%s" "$out" | grep -q "^FAILED msvcr90.dll 126"'
}

# the DirectX End-User Runtime (entry directx): one 32-bit package for both architectures, an archive that unpacks
# (/Q /T:<dir> /C) and the DXSETUP.exe in it (/silent); checked by the file versions of its DLLs in both directories
dx() { _p=$1; shift; env "TITANIA_REDIST_URL_DIRECTX_X86=file://$S/good.exe" TITANIA_REDIST_SHA256_DIRECTX_X86=- "$@" "$R" --install-redist directx "$_p" >"$T/out" 2>&1; }
dxdlls() { for _d in system32 SysWOW64; do for _f in d3dx9_43.dll d3dx10_43.dll d3dx11_43.dll D3DCompiler_43.dll XAudio2_7.dll xactengine3_7.dll; do
    [ -f "$1/drive_c/windows/$_d/$_f" ] || return 1; done; done; }
dxenv() { cache
export VCFAKE_DLL="Z:$(printf %s "$(cd "$B" && pwd)/tests/redist_fix/redist_fix_dx.dll" | tr / '\\')"
mkdir -p "$T/nowine"; export TITANIA_WINE_DLLS=$T/nowine   # no system Wine's d3dx9 in the way
}

dxgone() { for _f in d3dx9_43 d3dx10_43 d3dx11_43 D3DCompiler_43 XAudio2_7 xactengine3_7; do rm "$P/drive_c/windows/system32/$_f.dll" "$P/drive_c/windows/SysWOW64/$_f.dll"; done; rm -f "$P"/redist-directx.* "$P/drive_c/directxfake.txt"; }
dxurl() { export TITANIA_REDIST_URL_DIRECTX_X86="file://$S/good.exe" TITANIA_REDIST_SHA256_DIRECTX_X86=-; }
directx() { dxenv
P=$T/dx1; old_prefix "$P"
env "TITANIA_REDIST_URL_DIRECTX_X86=file://$S/good.exe" "$R" --install-redist directx "$P" >"$T/out" 2>&1; rc=$?
ck "directx: the pin is in force (another file than Microsoft's June 2010 package is refused)" '[ $rc -ne 0 ] && grep -q "does not have the expected SHA-256" "$T/out" && [ ! -e "$C/directx_Jun2010_redist.x86.exe" ] && [ ! -e "$P/drive_c/directxfake.txt" ]'
dx "$P" DXFAKE_NOSETUP=1; rc=$?
ck "directx: an archive without DXSETUP.exe is a failure with its reason" '[ $rc -ne 0 ] && grep -q "x86 installer did not unpack DXSETUP.exe; see $P/redist-directx.log" "$T/out" && lstate "$P" directx failed && [ ! -e "$P/drive_c/windows/temp/redist-directx" ]'
dx "$P" VCFAKE_EXIT=247 DXFAKE_LOGS=1; rc=$?
ck "directx: DXSETUP failing (-9) is a failure with log paths" '[ $rc -ne 0 ] && grep -q "x86 installer failed with exit code 247" "$T/out" &&
    grep -q "; see $P/redist-directx.log, $P/drive_c/windows/DXError.log, $P/drive_c/windows/Logs/DirectX.log" "$T/out" && ! dxdlls "$P" || { cat "$T/out"; false; }'
rm -f "$P/drive_c/windows/DXError.log" "$P/drive_c/windows/Logs/DirectX.log"
dx "$P" VCFAKE_EXIT=1; rc=$?
ck "directx: archive exiting 1 before DXSETUP runs is still a failure" '[ $rc -ne 0 ] && grep -q "x86 installer failed with exit code 1 (low 8 bits); see $P/redist-directx.log" "$T/out" && ! dxdlls "$P" || { cat "$T/out"; false; }'
dx "$P" DXFAKE_RESTART=1; rc=$?
ck "directx: DXSETUP DSETUPERR_SUCCESS_RESTART (1) succeeds as restart-required" '[ $rc -eq 0 ] && grep -q "asked for a restart; not needed here" "$T/out" && lstate "$P" directx installed && dxdlls "$P" || { cat "$T/out"; false; }'
dxgone; rm -rf "$C"
dx "$P" "VCFAKE_DLL=Z:$(printf %s "$(cd "$B" && pwd)/tests/redist_fix/redist_fix.dll" | tr / '\\')"; rc=$?
ck "directx: DLLs without (or below) the June 2010 file versions do not count" '[ $rc -ne 0 ] && grep -q "installer exited with 0 but the runtime is not registered" "$T/out"'
dxgone; rm -rf "$C"
dx "$P"; rc=$?
ck "directx installs both architectures from one installer" '[ $rc -eq 0 ] && grep -q "DirectX End-User Runtime is installed (x64 9.29.1962, x86 9.29.1962)" "$T/out" && lstate "$P" directx installed && dxdlls "$P" || { cat "$T/out"; false; }'
ck "directx: the archive unpacks into C:\windows\temp, DXSETUP.exe /silent runs, the unpacked files go" 'grep -q "^directx_Jun2010_redist.x86.exe: /Q /T:C:.windows.temp.redist-directx /C .$" "$P/drive_c/directxfake.txt" &&
    grep -q "^DXSETUP.exe: /silent .$" "$P/drive_c/directxfake.txt" && [ ! -e "$P/drive_c/windows/temp/redist-directx" ] && [ -f "$C/directx_Jun2010_redist.x86.exe" ] && [ ! -e "$C/directx_Jun2010_redist.x64.exe" ]'
ck "directx: one download, one install (no x64 installer)" '[ "$(grep -c "downloading" "$T/out")" -eq 1 ] && [ "$(grep -c "^DXSETUP" "$P/drive_c/directxfake.txt")" -eq 1 ]'
# Plutonium (214c): WEXTRACT's "Command line option syntax error" box could not be traced: the install's log has the
# command line Titania passes and the one each program of the install parses, with its TMP/TEMP
ck "directx: the log has the expanded arguments and each program's own command line and TMP" 'grep -q "x86: running .*directx_Jun2010_redist.x86.exe /Q /T:C:.windows.temp.redist-directx /C\$" "$P/redist-directx.log" &&
    grep -q "directx_Jun2010_redist.x86.exe started: command line \[C:.windows.temp.titania-redist.[^ ]*.directx_Jun2010_redist.x86.exe /Q /T:C:.windows.temp.redist-directx /C\], TMP=C:.users.[^,]*.Temp, TEMP=" "$P/redist-directx.log" &&
    grep -q "DXSETUP.exe started: command line \[C:.windows.temp.redist-directx.DXSETUP.exe /silent\]" "$P/redist-directx.log" || { grep started "$P/redist-directx.log"; false; }'
dx "$P"; rc=$?
ck "directx: a second run finds both architectures and installs nothing" '[ $rc -eq 0 ] && grep -q "x64 and x86: 9.29.1962 is already installed" "$T/out" && [ "$(grep -c "^DXSETUP" "$P/drive_c/directxfake.txt")" -eq 1 ]'
rm -f "$P/drive_c/windows/SysWOW64/d3dx11_43.dll"
dx "$P"; rc=$?
ck "directx: one DLL of one architecture missing: installed again" '[ $rc -eq 0 ] && [ "$(grep -c "^DXSETUP" "$P/drive_c/directxfake.txt")" -eq 2 ] && dxdlls "$P"'
# Bug: a symbolic link (or a file) at the unpack directory survived the clean-up, and the archive unpacked through it
# into the link's target. It is removed, never followed, and a fresh private directory takes its place.
mkdir -p "$T/dxout" "$P/drive_c/windows/temp"; rm -f "$P/drive_c/windows/SysWOW64/d3dx11_43.dll"; ln -s "$T/dxout" "$P/drive_c/windows/temp/redist-directx"
dx "$P"; rc=$?
ck "directx: a link at the unpack directory is removed, not followed" '[ $rc -eq 0 ] && [ -d "$T/dxout" ] && [ -z "$(ls -A "$T/dxout")" ] &&
    [ ! -e "$P/drive_c/windows/temp/redist-directx" ] && [ ! -L "$P/drive_c/windows/temp/redist-directx" ] && dxdlls "$P" || { cat "$T/out"; false; }'
rm -f "$P/drive_c/windows/SysWOW64/d3dx11_43.dll"; printf x >"$P/drive_c/windows/temp/redist-directx"
dx "$P"; rc=$?
ck "directx: a file at the unpack directory is replaced" '[ $rc -eq 0 ] && [ ! -e "$P/drive_c/windows/temp/redist-directx" ] && dxdlls "$P" || { cat "$T/out"; false; }'
# C:\windows\temp itself a link out of the prefix: nothing is unpacked there, the install is refused
rm -f "$P/drive_c/windows/SysWOW64/d3dx11_43.dll"; mkdir -p "$T/dxout2"; mv "$P/drive_c/windows/temp" "$P/drive_c/windows/temp.real"; ln -s "$T/dxout2" "$P/drive_c/windows/temp"
dx "$P"; rc=$?
ck "directx: C:\\windows\\temp as a link out of the prefix: refused" '[ $rc -ne 0 ] && grep -q "could not be made" "$T/out" && [ ! -e "$T/dxout2/redist-directx" ] || { cat "$T/out"; false; }'
rm "$P/drive_c/windows/temp"; mv "$P/drive_c/windows/temp.real" "$P/drive_c/windows/temp"
cleaned 1
}

dxtrig() { dxenv; dxurl
# the loader: none of the runtime's DLLs has a builtin (d3dx9_43, d3dcompiler_43, xaudio2_7): a run-time LoadLibrary
# waits for the install and returns Microsoft's file
P=$T/dxt1; old_prefix "$P"
for d in xinput1_3.dll xinput9_1_0.dll xaudio2_8.dll xaudio2_9.dll d3dcompiler_47.dll d3dcompiler_46.dll x3daudio1_8.dll d3dx9.dll; do
    out=$(runp "$P" redist_load.exe $d)
    ck "$d (a Windows DLL or XInput: the builtin) starts no install" '! grep -q "DirectX" "$T/err" && [ ! -e "$P/redist-directx.state" ]'
done
out=$(runp "$P" redist_load.exe D3DX9_43.dll redist_r)
ck "run-time LoadLibrary(d3dx9_43.dll) without the runtime: waits for the install, then the installed file" 'printf "%s" "$out" | grep -qi "^LOADED D3DX9_43.dll native C:.windows.$ARCHDIR.d3dx9_43.dll" &&
    printf "%s" "$out" | grep -q "redist_r=100" && grep -qi "d3dx9_43.dll is not in this prefix: installing Microsoft.s DirectX End-User Runtime (June 2010) now" "$T/err" ||
    { printf "%s\n" "$out"; tail -3 "$T/err"; false; }'
dxgone; waits 0.2 directxfake.txt redist_load.exe d3dcompiler_43.dll redist_p
ck "LoadLibrary(d3dcompiler_43.dll): no builtin, Microsoft's after the install" '[ $w = 1 ] && lstate "$P" directx installed && printf "%s" "$out" | grep -qi "^LOADED d3dcompiler_43.dll native C:.windows.$ARCHDIR.d3dcompiler_43.dll" &&
    printf "%s" "$out" | grep -q "redist_p=101"'
out=$(runp "$P" redist_load.exe XAudio2_7.dll redist_p)
ck "xaudio2_7.dll: Microsoft's file in both architectures (no builtin; 64-bit too since the low address-space layout)" 'printf "%s" "$out" | grep -qi "^LOADED XAudio2_7.dll native C:.windows.$ARCHDIR.xaudio2_7.dll" && printf "%s" "$out" | grep -q "^redist_p=101"'
}

dxwine() { dxenv; dxurl
# Wine's PE d3dx9 is no fallback any more (the DirectX runtime's DLLs come from Microsoft's installer only)
mkdir -p "$T/winedlls"; cp "$(cd "$B" && pwd)/tests/redist_fix/redist_fix.dll" "$T/winedlls/d3dx9_43.dll"
# Bug: a load by path read the Wine-fallback flag an earlier search on the same thread left (libvkd3d-utils-1.dll is only
# in Wine's directory): the program's own d3dx9_43.dll started the install, and then failed to load
P=$T/dxt4; old_prefix "$P"; mkdir -p "$P/drive_c/game"
cp "$(cd "$B" && pwd)/tests/redist_fix/redist_fix.dll" "$P/drive_c/game/d3dx9_43.dll"
cp "$(cd "$B" && pwd)/tests/redist_fix/redist_fix.dll" "$T/winedlls/libvkd3d-utils-1.dll"
out=$(TITANIA_WINE_DLLS=$T/winedlls runp "$P" redist_load.exe 'libvkd3d-utils-1.dll|C:\game\d3dx9_43.dll')
ck "a by-path load of a DLL that is there starts no install" 'printf "%s" "$out" | grep -q "^LOADED libvkd3d-utils-1.dll" &&
    printf "%s" "$out" | grep -qi "^LOADED C:.game.d3dx9_43.dll native C:.game.d3dx9_43.dll" && ! grep -q "DirectX" "$T/err" && [ ! -e "$P/redist-directx.state" ] ||
    { printf "%s\n" "$out"; tail -3 "$T/err"; false; }'
out=$(TITANIA_WINE_DLLS=$T/winedlls VCFAKE_EXIT=247 runp "$P" redist_load.exe d3dx9_43.dll)
ck "Wine's d3dx9_43.dll is not taken when the install fails" 'printf "%s" "$out" | grep -q "^FAILED d3dx9_43.dll 126" && lstate "$P" directx failed || { printf "%s\n" "$out"; tail -3 "$T/err"; false; }'
rm "$P"/redist-directx.state
out=$(TITANIA_WINE_DLLS=$T/winedlls runp "$P" redist_load.exe d3dx9_43.dll)
ck "with Wine's d3dx9_43.dll there: Microsoft's DLL, installed now" 'printf "%s" "$out" | grep -qi "^LOADED d3dx9_43.dll native C:.windows.$ARCHDIR" && lstate "$P" directx installed || { printf "%s\n" "$out"; tail -3 "$T/err"; false; }'
}

wow() { cache
# WOW64 migration of a prefix from before WOW64 redirection: what 32-bit programs wrote into the real system32 is
# copied (never moved) to SysWOW64 once; 64-bit images, files SysWOW64 has, links, exempt directories stay as they are
P=$T/wowmig; alone "$P"; : >"$P/system.reg"; S32=$P/drive_c/windows/system32; W64=$P/drive_c/windows/SysWOW64
mkdir -p "$S32/sub" "$S32/spool" "$W64"
python3 -I -c "
import sys
def pe(m):
    d = bytearray(512); d[0:2] = b'MZ'; d[0x3c] = 0x40; d[0x40:0x44] = b'PE\\0\\0'; d[0x44:0x46] = m.to_bytes(2, 'little'); return bytes(d)
open(sys.argv[1] + '/old32.dll', 'wb').write(pe(0x14c)); open(sys.argv[1] + '/new64.dll', 'wb').write(pe(0x8664))" "$S32"
printf lic >"$S32/licence.dat"; printf sub >"$S32/sub/inner.ini"; printf sp >"$S32/spool/job.txt"
printf mine >"$S32/both.ini"; printf theirs >"$W64/BOTH.ini"; ln -s /etc/hostname "$S32/link.txt"
out=$(runp "$P" redist_load.exe kernel32.dll)
ck "WOW64 migration: 32-bit and non-PE files copied, the originals stay" 'cmp -s "$S32/old32.dll" "$W64/old32.dll" && [ "$(cat "$W64/licence.dat")" = lic ] &&
    [ "$(cat "$W64/sub/inner.ini")" = sub ] && [ -f "$S32/old32.dll" ] && [ -f "$S32/licence.dat" ] && [ -f "$S32/sub/inner.ini" ]'
ck "WOW64 migration: 64-bit images, existing files (any case), links and exempt directories are left alone" '[ ! -e "$W64/new64.dll" ] &&
    [ "$(cat "$W64/BOTH.ini")" = theirs ] && [ ! -e "$W64/both.ini" ] && [ ! -e "$W64/link.txt" ] && [ ! -L "$W64/link.txt" ] && [ ! -e "$W64/spool" ] &&
    grep -qx "copied=3" "$P/wow64-migrated"'
rm "$W64/licence.dat"
out=$(runp "$P" redist_load.exe kernel32.dll)
ck "WOW64 migration: once per prefix" '[ ! -e "$W64/licence.dat" ]'
P=$T/wowfresh; alone "$P"
out=$(TITANIA_VCREDIST=0 runp "$P" redist_load.exe kernel32.dll)
ck "WOW64 migration: a new prefix only gets the marker" 'grep -qx "copied=0" "$P/wow64-migrated"'
}

none() { trig
# a DLL no entry knows, and names that only look like a trigger: nothing starts
P=$T/trig7; old_prefix "$P"
for d in nosuchdll.dll msvcr1000.dll mfc.dll msvcp10.dll; do
    out=$(runp "$P" redist_load.exe $d)
    ck "$d starts no install" '! grep -q "Visual C++" "$T/err" && ! ls "$P" | grep -q "^redist-"'
done
}

env1() { cache
# the environment a process started from Linux takes from the registry (tests/regenv.c writes the values)
P=$T/env1; old_prefix "$P"
out=$(TITANIA_VCREDIST=0 runp "$P" regenv.exe set | tr -d '\r')
ck "regenv: the fixture values are written" 'printf "%s" "$out" | grep -q "SET OK" || { printf "%s\n" "$out"; false; }'
out=$(RE_HOST=host TITANIA_VCREDIST=0 runp "$P" regenv.exe get PATH RE_DIR RE_BOTH RE_USER RE_HOST RE_LONG | tr -d '\r')
ck "env: Path is the system's then the user's, after the defaults; an expandable Path names a plain value enumerated after it" \
    'printf "%s" "$out" | grep -qix "PATH=C:.windows.system32;C:.windows;C:.re.bin;C:.user.bin" || { printf "%s\n" "$out"; false; }'
ck "env: a variable of both keys has the user's value" 'printf "%s" "$out" | grep -qx "RE_BOTH=user"'
ck "env: a user REG_EXPAND_SZ value expands a machine variable" 'printf "%s" "$out" | grep -qix "RE_USER=C:.re.u" && printf "%s" "$out" | grep -qix "RE_DIR=C:.re"'
ck "env: what the host passes in wins over the registry" 'printf "%s" "$out" | grep -qx "RE_HOST=host"'
ck "env: a value longer than a variable can be is skipped, the values after it are not" 'printf "%s" "$out" | grep -qx "RE_LONG unset" && printf "%s" "$out" | grep -qx "RE_BOTH=user"'
out=$(TITANIA_VCREDIST=0 runp "$P" regenv.exe get RE | tr -d '\r')
ck "env: a value name with = is skipped" 'printf "%s" "$out" | grep -qx "RE unset"'
}

physx() { cache
# entries that are not Microsoft's and Windows Installer packages: NVIDIA's PhysX System Software (entry physx), a stand-in package
if command -v wixl >/dev/null 2>&1; then
    phx() { env "TITANIA_REDIST_URL_PHYSX_X86=file://$S/$2" TITANIA_REDIST_SHA256_PHYSX_X86=- "$R" --install-redist physx "$1" >"$T/out" 2>&1; }
    P=$T/phx1; phx "$P" physx_ms.msi; rc=$?
    ck "physx: a package signed by another vendor (Microsoft) is refused" '[ $rc -ne 0 ] && grep -q "signer is not NVIDIA Corporation" "$T/out" && [ ! -e "$C/physx.x86.msi" ] &&
        [ ! -d "$P/drive_c/Program Files (x86)/NVIDIA Corporation" ]'
    phx "$P" physx.msi; rc=$?
    ck "physx: the package is cached as .msi and installed through msiexec" '[ $rc -eq 0 ] && [ -f "$C/physx.x86.msi" ] && grep -q "x86: installed 9.14.0702" "$T/out" &&
        [ -f "$P/drive_c/Program Files (x86)/NVIDIA Corporation/PhysX/Common/PhysXLoader.dll" ] && lstate "$P" physx installed || { cat "$T/out"; false; }'
    ck "physx: msiexec wrote its log where the entry says" '[ -s "$P/drive_c/windows/temp/redist-physx_x86.log" ]'
    # an environment from before the install (a launcher started earlier): the Path is read again once, Path only
    TITANIA_VCREDIST=0 runp "$P" regenv.exe setuser >/dev/null
    out=$(TITANIA_VCREDIST=0 runp "$P" regenv.exe load PhysXLoader.dll | tr -d '\r')
    new=$(TITANIA_VCREDIST=0 runp "$P" regenv.exe get PATH | tr -d '\r')   # what a new process gets: the registry's
    ck "physx installed but not in this process's PATH: the loader reads the registry's Path again and finds it" \
        'printf "%s" "$out" | grep -q "^LOADED PhysXLoader.dll" && printf "%s" "$out" | grep -qxF "$new" && printf "%s" "$new" | grep -qixF "PATH=C:\\windows\\system32;C:\\windows;C:\\windows\\System32\\Wbem;C:\\windows\\System32\\WindowsPowerShell\\v1.0\\;C:\\windows\\System32\\OpenSSH\\;C:\\Program Files (x86)\\NVIDIA Corporation\\PhysX\\Common\\" || { printf "%s\n%s\n" "$out" "$new"; false; }'
    ck "...and a variable the program removed stays removed" 'printf "%s" "$out" | grep -qx "RE_DIR unset"'
    phx "$P" physx.msi; rc=$?
    ck "physx: a second run installs nothing" '[ $rc -eq 0 ] && grep -q "x86: 9.14.0702 is already installed" "$T/out"'
    # the bug: Titania gave every process the fixed PATH C:\windows\system32;C:\windows, so a DLL in a directory an
    # installer added to the system Path (the Environment table) was not found
    out=$(TITANIA_VCREDIST=0 runp "$P" redist_load.exe PhysXLoader.dll)
    ck "a DLL in a directory of the registry's system Path is found" 'printf "%s" "$out" | grep -qi "^LOADED PhysXLoader.dll native C:.Program Files (x86).NVIDIA Corporation.PhysX.Common.PhysXLoader.dll" || { printf "%s\n" "$out"; false; }'
    # a program importing PhysXLoader.dll: the foreground install, then the loader finds it through the Path it now has
    P=$T/phx2; old_prefix "$P" hosts
    out=$(TITANIA_REDIST_URL_PHYSX_X86="file://$S/physx.msi" TITANIA_REDIST_SHA256_PHYSX_X86=- runp "$P" redist_physx.exe)
    ck "physx: an import of PhysXLoader.dll installs it first, then the program runs on it" 'printf "%s" "$out" | grep -qi "^PHYSX IMPORT OK C:.Program Files (x86).NVIDIA Corporation.PhysX.Common.PhysXLoader.dll" &&
        grep -qi "physxloader.dll is not in this prefix: installing NVIDIA.s PhysX System Software now" "$T/err" || { cat "$T/err"; printf "%s\n" "$out"; false; }'
    cleaned 1
else echo "SKIP: physx package tests: msitools (wixl) not installed"; fi
}

all() { trig
# --install-redist all: what an entry needs goes first (dotnet48 before xna40); curl is missing here, so nothing is
# downloaded, the framework fails quickly and xna40 is refused for it
out=$(PATH=/nonexistent XDG_CACHE_HOME=$T/cache-all "$R" --install-redist all "$T/all" 2>&1)
ck "all: xna40 after dotnet48, refused while the framework is not installed" 'printf "%s" "$out" | grep -q "XNA Framework 4.0 was not installed: it needs the Microsoft .NET Framework 4.8 first" &&
    [ -e "$T/all/redist-dotnet48.state" ] && [ -e "$T/all/redist-physx.state" ] && ! printf "%s" "$out" | grep -q "is left out" || { printf "%s\n" "$out" | tail -5; false; }'
# the .NET (Core) runtimes are not part of "all" (coordinator decision, review 135): groups "dotnet" and "aspnet" instead
ck "all: not the .NET 6-10 runtimes" '! ls "$T/all"/redist-dotnet[16-9].state "$T/all"/redist-dotnet10*.state "$T/all"/redist-dotnet*x86.state "$T/all"/redist-aspnet*.state >/dev/null 2>&1 && ! printf "%s" "$out" | grep -q "Desktop Runtime\|ASP.NET"'
# xna40 alone needs the .NET Framework installed first: said, nothing downloaded
out=$(TITANIA_REDIST_URL_XNA40_X86="file://$S/missing.msi" "$R" --install-redist xna40 "$T/xna" 2>&1); rc=$?
ck "xna40: refused before any download while what it needs is not installed" '[ $rc -ne 0 ] && printf "%s" "$out" | grep -q "it needs the Microsoft .NET Framework 4.8 first (titania --install-redist dotnet48)" &&
    ! printf "%s" "$out" | grep -q downloading && grep -q "^state=failed" "$T/xna/redist-xna40.state"'
}

cases "$@"
[ $fails -eq 0 ] && echo "VCREDIST OK"

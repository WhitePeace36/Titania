#!/bin/sh
# The .NET Framework 4.8 entry of src/redist.cpp without network: the stand-in offline installer (tests/vcredist_fake.c
# as ndp48.x64.exe) unpacks a stand-in framework package (msitools' wixl, signed again under the test root by
# tests/redist_dotnet_pkg.py: a fake mscoree.dll for system32/SysWOW64, clr.dll, the NDP\v4\Full detection key), which
# Titania checks and installs with its msiexec. Then .NET programs (tests/make_clr.py) and a CLR host (redist_clr.exe)
# start through mscoree.dll!_CorExeMain, installing the framework first where it is missing.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/redist_dotnet.sh [build-dir [CASE...]] (no
# case: all). Prints REDIST DOTNET OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="programs install refused failed killed missing failed_start x86_start x86_handoff x86_host x86_syspath com_syspath sys_appdir com_syspath_x86 dxsetup_probe"
B=${1:-build}; [ $# = 0 ] || shift
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
command -v wixl >/dev/null || { echo "SKIP: msitools (wixl) not installed"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/redist-dotnet-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
wpath() { printf 'Z:%s' "$1" | tr / '\\'; }
# the stand-in mscoreei.dll (built as tests/redist_clr/fake/mscoree.dll) of both architectures (the 64-bit one stands in when the 32-bit tests are not built)
M64=build/tests/redist_clr/fake/mscoree.dll M32=build32/tests/redist_clr/fake/mscoree.dll
[ -f "$M64" ] || M64=$B/tests/redist_clr/fake/mscoree.dll
HAVE32=1; [ -f "$M32" ] || { M32=$M64; HAVE32=0; }
make_fixtures() {
    mkdir -p "$S/w" "$S/pay" "$S/bad" "$S/unsigned" && cp "$M64" "$S/w/mscoree64.dll" && cp "$M32" "$S/w/mscoree32.dll" &&
    python3 -I tests/authenticode_sign.py "$B/tests/vcredist_fake.exe" "$S/ndp48.exe" --ca "$S/ca" && _w=$PWD/tests/redist_dotnet.wxs &&
    (cd "$S/w" && wixl -a x64 -o netfx.msi "$_w") &&
    python3 -I tests/redist_dotnet_pkg.py "$S/w/netfx.msi" "$S/pay/netfx_Full_x64.msi" "$S/pay/netfx_Full.mzz" --ca "$S/ca" &&
    python3 -I tests/redist_dotnet_pkg.py "$S/w/netfx.msi" "$S/bad/netfx_Full_x64.msi" "$S/bad/netfx_Full.mzz" --ca "$S/ca" --tamper &&
    # the payload's other programs (the framework's Setup.exe, SetupResources.dll, ...): signed ones pass; a payload whose
    # Setup.exe is unsigned is refused (review 75 F3: only the package and its cabinet were checked)
    cp "$S/ndp48.exe" "$S/pay/Setup.exe" && printf 'not code\r\n' >"$S/pay/ParameterInfo.xml" &&
    cp "$S/pay/"* "$S/unsigned/" && cp "$B/tests/vcredist_fake.exe" "$S/unsigned/Setup.exe"
}
fixtures "$B/tests/vcredist_fake.exe" "$M64" "$M32" tests/redist_dotnet.wxs tests/redist_dotnet_pkg.py tests/authenticode_sign.py tests/authenticode_pkg.py
export TITANIA_VCREDIST_TEST_ROOT=$S/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
export TITANIA_REDIST_URL_DOTNET48_X64="file://$S/ndp48.exe" TITANIA_REDIST_SHA256_DOTNET48_X64=- VCFAKE_PAYLOAD="$(wpath "$S/pay")"
BAD=$(wpath "$S/bad") UNSIGNED=$(wpath "$S/unsigned")
unset TITANIA_VCREDIST TITANIA_PREFIX WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
inst() { "$R" --install-redist dotnet48 "$1" >"$T/out" 2>&1; }
lstate() { grep -q "^state=$2\$" "$1/redist-dotnet48.state" 2>/dev/null; }
FW=drive_c/windows/Microsoft.NET
sys() { [ -f "$1/$FW/Framework64/v4.0.30319/mscoreei.dll" ] && [ -f "$1/$FW/Framework/v4.0.30319/mscoreei.dll" ]; }
oldp() { old_prefix "$@"; }   # PREFIX [hosts]. The cases install and programs run beside the service hosts, as for the user
has() { printf "%s\n" "$out" | tr -d "\r" | grep -q "$1"; }
runp() { _p=$1; shift; (cd "$B/tests/redist_clr" && TITANIA_PREFIX=$_p "$R" "$@" 2>"$T/err"); }
R32=$PWD/build32/titania
runp32() { _p=$1; shift; (cd "$B/tests/redist_clr" && TITANIA_PREFIX=$_p "$R32" "$@" 2>"$T/err"); }
# a NULL out pointer is E_INVALIDARG on Windows 26100 (golden ole32.CoCreateInstance.null_ppv, both arches)
clr_com_checks() {
ck "$1: the CLR's COM classes (CorRuntimeHost, CLRRuntimeHost, CorMetaDataDispenser...) go to system32\\mscoree.dll, then mscoreei.dll; others are not registered" '
    all=1; for c in "cb2f6723 3e" "90f1a06e 02" "90f1a06e 01" "e5cb7a31 d8" "1ec2de53 0c"; do
        has "^fake DllGetClassObject $c$" && has "^CoCreateInstance $c 80040111 null$" || all=0; done
    [ $all = 1 ] && has "^CoCreateInstance cb2f6723 3f 80040154 null$" && has "^CoCreateInstance null out 80070057$" || { echo "rc=$rc $out"; cat "$T/err"; false; }'
}
# the shim's thunks pass arguments, stack and result untouched; the CLR's COM classes reach mscoreei.dll through mscoree.dll ($1: 64-bit/32-bit)
fwd_checks() {
ck "$1: forwarded exports get every argument and give back the result: CorBindToRuntimeHost (8 arguments), GetCORVersion; _CorImageUnloading returns" '
    has "^CorBindToRuntimeHost 00000001 5a5a 80070057 80004003$" && has "^GetCORVersion 00000000 v4.0.30319 11 8007007a 11 80004003$" &&
    has "^_CorImageUnloading returned$" || { echo "rc=$rc $out"; false; }'
clr_com_checks "$1"
}

# Titania's builtin image/stub DLL (src/builtin_programs.cpp): no marker (the DOS header's reserved words zero, no
# "Titania"), has .rsrc, and was not replaced by the installer's fake mscoree.dll
stub() { [ "$(od -An -v -tx1 -j28 -N32 "$1" | tr -d ' \n')" = "$(printf '%064d' 0)" ] && ! grep -qa Titania "$1" &&
    grep -qa '\.rsrc' "$1" && ! grep -qa 'fake _CorExeMain' "$1"; }
# each case has prefixes and a cache of its own
cache() { export XDG_CACHE_HOME=$T/cache; }

install() { cache
# the install: unpack (/x:<new directory> /q), check the unpacked package's signature, install it, remove the directory
P=$T/p1
inst "$P"; rc=$?
ck "install succeeds" '[ $rc -eq 0 ] && grep -q "Framework 4.8 is installed (x64 4.8.03761)" "$T/out" || { cat "$T/out"; false; }'
ck "unpacked with /x:<dir> /q" 'tr -d "\r" <"$P/drive_c/ndp48fake.txt" | grep -q "^/x:C:\\\\windows\\\\temp\\\\redist-dotnet48 /q $"'
ck "the package was installed: mscoreei.dll and clr.dll of both architectures, NDP key; system32's mscoree.dll is Titania's stub" 'sys "$P" && [ -f "$P/$FW/Framework64/v4.0.30319/clr.dll" ] &&
    [ -f "$P/$FW/Framework/v4.0.30319/clr.dll" ] && grep -qi "NDP.\\\\v4.\\\\Full\]" "$P/system.reg" && stub "$P/drive_c/windows/system32/mscoree.dll" &&
    stub "$P/drive_c/windows/SysWOW64/mscoree.dll"'
ck "the package log" 'grep -q "Installation finished: 0" "$P/drive_c/windows/temp/redist-dotnet48_x64.log"'
ck "the unpacked files are removed" '! ls "$P/drive_c/windows/temp" | grep -q "^titania-redist\|^redist-dotnet48$"'
ck "state installed" 'lstate "$P" installed && grep -q "^version=x64 4.8.03761$" "$P/redist-dotnet48.state"'
inst "$P"; rc=$?
ck "reinstall skips what is there" '[ $rc -eq 0 ] && grep -q "x64: 4.8.03761 is already installed" "$T/out" && [ "$(wc -l <"$P/drive_c/ndp48fake.txt")" -eq 1 ]'
ck "--list-redist names it" '"$R" --list-redist "$P" | grep -q "^dotnet48 Microsoft .NET Framework 4.8 4.8.03761: installed x64 4.8.03761"'
}
refused() { cache
# what is refused: a package whose signature does not match, an unpacking that fails, an unpacking that lacks the package
P=$T/p2; oldp "$P"
VCFAKE_PAYLOAD=$BAD inst "$P"; rc=$?
ck "a changed package is not installed" '[ $rc -ne 0 ] && grep -q "the unpacked netfx_Full_x64.msi is refused: the signature check failed: its signature does not match" "$T/out" &&
    ! sys "$P" && lstate "$P" failed && ! ls "$P/drive_c/windows/temp" | grep -q "^titania-redist\|^redist-dotnet48$" || { cat "$T/out"; false; }'
P=$T/p2b; oldp "$P"
VCFAKE_PAYLOAD=$UNSIGNED inst "$P"; rc=$?
ck "a payload with an unsigned program is not installed" '[ $rc -ne 0 ] && grep -q "the unpacked Setup.exe is refused: the signature check failed" "$T/out" &&
    ! sys "$P" && lstate "$P" failed || { cat "$T/out"; false; }'
}
failed() { cache
P=$T/p3; oldp "$P"
VCFAKE_EXIT=1603 inst "$P"; rc=$?
ck "a failed unpacking" '[ $rc -ne 0 ] && grep -q "x64 installer failed with exit code 67 (low 8 bits)" "$T/out" && lstate "$P" failed'
P=$T/p4; oldp "$P"; mkdir -p "$T/empty"
VCFAKE_PAYLOAD=$(wpath "$T/empty") inst "$P"; rc=$?
ck "an unpacking without the package" '[ $rc -ne 0 ] && grep -q "x64 installer did not unpack netfx_Full_x64.msi" "$T/out"'
}

killed() { cache
# a killed install's directory with what it unpacked (subdirectories, a link out of it): the next install removes it,
# without following the link
P=$T/p5; oldp "$P"; mkdir -p "$P/drive_c/windows/temp/redist-dotnet48/sub/deeper" "$T/victim"; echo keep >"$T/victim/f"
echo x >"$P/drive_c/windows/temp/redist-dotnet48/sub/deeper/netfx_Full_x64.msi"
ln -s "$T/victim" "$P/drive_c/windows/temp/redist-dotnet48/sub/link"
inst "$P"; rc=$?
ck "the next install removes a killed install's unpacked tree, not what a link in it points to" '[ $rc -eq 0 ] && [ ! -e "$P/drive_c/windows/temp/redist-dotnet48" ] &&
    [ -f "$T/victim/f" ] && sys "$P"'
}

programs() { cache
# .NET programs: the framework is installed at the first start, the program runs in mscoree.dll!_CorExeMain
P=$T/t1; oldp "$P" hosts
out=$(runp "$P" clr_any.exe); rc=$?
ck "an AnyCPU .NET program installs the framework, then runs as a 64-bit process in _CorExeMain" '[ $rc -eq 42 ] && has "^fake _CorExeMain: 64-bit, clr_any.exe$" &&
    grep -q "mscoree.dll is not in this prefix: installing Microsoft.s .NET Framework 4.8 now" "$T/err" && lstate "$P" installed || { echo "rc=$rc"; cat "$T/err"; printf "%s\n" "$out"; false; }'
out=$(runp "$P" clr_any.exe); rc=$?
ck "the next start installs nothing" '[ $rc -eq 42 ] && ! grep -q "Framework" "$T/err" && [ "$(wc -l <"$P/drive_c/ndp48fake.txt")" -eq 1 ]'
out=$(runp "$P" ../redist_clr.exe); rc=$?
ck "a native CLR host loads mscoree.dll (the builtin shim, forwarding to the installed mscoreei.dll)" '[ $rc -eq 42 ] && has "^mscoree loaded" && has "fake _CorExeMain" &&
    has "^_CorValidateImage 00000000 80070057 80070057$" || { echo "rc=$rc $out"; false; }'
fwd_checks 64-bit
ck "an export the installed mscoreei.dll lacks fails with CLR_E_SHIM_RUNTIMELOAD (64-bit)" 'file -L "$B/tests/redist_clr.exe" | grep -q "PE32 " || has "^CLRCreateInstance 80131700$"'
if [ $HAVE32 = 1 ] && [ -x build32/titania ]; then
    out=$(runp "$P" clr_x86.exe); rc=$?
    ck "a .NET program that requires 32 bits runs in the 32-bit runtime on Framework\v4.0.30319\mscoreei.dll" '[ $rc -eq 42 ] && has "^fake _CorExeMain: 32-bit, clr_x86.exe$" || { echo "rc=$rc $out"; cat "$T/err"; false; }'
    out=$(runp "$P" "$PWD/build32/tests/redist_clr.exe"); rc=$?
    ck "a 32-bit CLR host loads the 32-bit shim" '[ $rc -eq 42 ] && has "^fake _CorExeMain: 32-bit, redist_clr.exe$" || { echo "rc=$rc $out"; cat "$T/err"; false; }'
    fwd_checks 32-bit
fi
# (redist_clr.exe has no manifest: Windows tells it 6.2 as the file version of system files, RUN18 CE b6)
out=$(runp "$T/t1" ../redist_clr.exe file); rc=$?
ck "with the framework, loading system32\\mscoree.dll by its path gets the builtin shim" '[ $rc -eq 0 ] && has "^mscoree file 6.2$" && has "^mscoree path loaded$" || { echo "rc=$rc $out"; cat "$T/err"; false; }'
}
missing() { cache
P=$T/t2; oldp "$P"
out=$(TITANIA_VCREDIST=0 runp "$P" clr_v2.exe); rc=$?
ck "TITANIA_VCREDIST=0: no install, the program cannot run, the message says why" '[ $rc -eq 53 ] && grep -q "clr_v2.exe is a .NET Framework program (runtime v2.0.50727) and the .NET Framework is not installed in this prefix" "$T/err" &&
    [ ! -e "$P/redist-dotnet48.state" ] || { cat "$T/err"; false; }'
out=$(TITANIA_VCREDIST=0 runp "$P" clr_badmd.exe); rc=$?
# bug: the runtime version was read from the metadata directory without checking it lies inside the image
ck "a CLR header whose metadata lies outside the image: no version is read, the same message" '[ $rc -eq 53 ] && grep -q "clr_badmd.exe is a .NET Framework program (runtime ?)" "$T/err" || { cat "$T/err"; false; }'
out=$(TITANIA_VCREDIST=0 runp "$P" ../redist_clr.exe); rc=$?
ck "TITANIA_VCREDIST=0: LoadLibrary(mscoree.dll) fails with ERROR_MOD_NOT_FOUND" '[ $rc -eq 3 ] && has "^mscoree missing 126$" || { echo "rc=$rc $out"; cat "$T/err"; false; }'
# system32\mscoree.dll is a file with a version (an OS file on Windows; the NGEN step of the framework's package checks it),
# but never mapped as code: without the framework, loading it by its path fails as the bare name does
out=$(TITANIA_VCREDIST=0 runp "$P" ../redist_clr.exe file); rc=$?
ck "system32\\mscoree.dll has a version >= 4 and is not loaded as a native DLL without the framework" '[ $rc -eq 0 ] && has "^mscoree file 6.2$" && has "^mscoree path missing 126$" || { echo "rc=$rc $out"; cat "$T/err"; false; }'
}
failed_start() { cache
P=$T/t3; oldp "$P"
out=$(VCFAKE_EXIT=1603 runp "$P" clr_any.exe); rc=$?
ck "a failed install: the program does not run and the reason is said" '[ $rc -eq 53 ] && lstate "$P" failed && grep -q "was not installed: x64 installer failed" "$T/err" &&
    grep -q "the .NET Framework is not installed in this prefix" "$T/err"'
}
x86_start() { cache
# DayZ regression: a 32-bit .NET Framework executable starting directly in i386 titania on a fresh prefix lacking dotnet48
[ $HAVE32 = 1 ] && [ -x "$R32" ] || return 0
P=$T/tx1; oldp "$P"
out=$(runp32 "$P" clr_x86.exe); rc=$?
ck "fresh prefix direct i386 clr_x86.exe installs dotnet48 and runs in 32-bit _CorExeMain" '[ $rc -eq 42 ] && has "^fake _CorExeMain: 32-bit, clr_x86.exe$" &&
    grep -q "mscoree.dll is not in this prefix: installing Microsoft.s .NET Framework 4.8 now" "$T/err" && lstate "$P" installed || { echo "rc=$rc"; cat "$T/err"; printf "%s\n" "$out"; false; }'
}
x86_handoff() { cache
# DayZ Steam flow: x64 titania hands off 32-bit clr_x86.exe to i386 titania on a fresh prefix lacking dotnet48
[ $HAVE32 = 1 ] && [ -x "$R32" ] || return 0
P=$T/tx2; oldp "$P"
out=$(runp "$P" clr_x86.exe); rc=$?
ck "fresh prefix x64->i386 handoff clr_x86.exe installs dotnet48 and runs in 32-bit _CorExeMain" '[ $rc -eq 42 ] && has "^fake _CorExeMain: 32-bit, clr_x86.exe$" &&
    lstate "$P" installed || { echo "rc=$rc"; cat "$T/err"; printf "%s\n" "$out"; false; }'
}
x86_host() { cache
# Fresh-prefix 32-bit native CLR host: non-system path starts no install, bare LoadLibrary("mscoree.dll") installs dotnet48
[ $HAVE32 = 1 ] && [ -x "$R32" ] || return 0
P=$T/tx3; oldp "$P"
out=$(runp32 "$P" "$PWD/build32/tests/redist_clr.exe" non_sys); rc=$?
ck "32-bit non-system path C:\\app\\bin\\mscoree.dll starts no install" '[ $rc -eq 0 ] && has "^non_sys missing 126$" &&
    ! grep -q "Framework" "$T/err" && [ ! -e "$P/redist-dotnet48.state" ] || { echo "rc=$rc $out"; cat "$T/err"; false; }'
out=$(runp32 "$P" "$PWD/build32/tests/redist_clr.exe"); rc=$?
ck "fresh prefix 32-bit CLR host LoadLibrary(mscoree.dll) installs dotnet48 and loads 32-bit shim" '[ $rc -eq 42 ] && has "^mscoree loaded$" &&
    has "^fake _CorExeMain: 32-bit, redist_clr.exe$" && lstate "$P" installed || { echo "rc=$rc $out"; cat "$T/err"; false; }'
fwd_checks 32-bit
}
x86_syspath() { cache
# Sibling S1 (i386): explicit LoadLibrary("C:\\windows\\system32\\mscoree.dll") on a fresh prefix triggers dotnet48
[ $HAVE32 = 1 ] && [ -x "$R32" ] || return 0
P=$T/tx4; oldp "$P"
out=$(runp32 "$P" "$PWD/build32/tests/redist_clr.exe" file); rc=$?
ck "fresh prefix 32-bit LoadLibrary(C:\\windows\\system32\\mscoree.dll) installs dotnet48 and loads 32-bit shim" '[ $rc -eq 0 ] && has "^mscoree file 6.2$" &&
    has "^mscoree path loaded$" && lstate "$P" installed || { echo "rc=$rc $out"; cat "$T/err"; false; }'
}
com_syspath() { cache
# Sibling S1 (x64): non-system full path starts no install (review 73b L6); CoCreateInstance(CLSID_CorRuntimeHost) triggers dotnet48
P=$T/tc1; oldp "$P"
out=$(runp "$P" ../redist_clr.exe non_sys); rc=$?
ck "64-bit non-system path C:\\app\\bin\\mscoree.dll starts no install" '[ $rc -eq 0 ] && has "^non_sys missing 126$" &&
    ! grep -q "Framework" "$T/err" && [ ! -e "$P/redist-dotnet48.state" ] || { echo "rc=$rc $out"; cat "$T/err"; false; }'
out=$(runp "$P" ../redist_clr.exe com); rc=$?
ck "fresh prefix 64-bit CoCreateInstance(CLSID_CorRuntimeHost) installs dotnet48" '[ $rc -eq 0 ] && lstate "$P" installed || { echo "rc=$rc $out"; cat "$T/err"; false; }'
clr_com_checks 64-bit
}
sys_appdir() { cache
# Sibling S1: explicit system32 path with LOAD_LIBRARY_SEARCH_APPLICATION_DIR still triggers dotnet48
P=$T/tc2; oldp "$P"
out=$(runp "$P" ../redist_clr.exe sys_appdir); rc=$?
ck "fresh prefix 64-bit LoadLibraryEx(system32\\mscoree.dll, SEARCH_APPLICATION_DIR) installs dotnet48" '[ $rc -eq 0 ] && has "^mscoree sys_appdir loaded$" &&
    lstate "$P" installed || { echo "rc=$rc $out"; cat "$T/err"; false; }'
}
com_syspath_x86() { cache
# Sibling S1 (i386): CoCreateInstance(CLSID_CorRuntimeHost) on a fresh prefix triggers dotnet48
[ $HAVE32 = 1 ] && [ -x "$R32" ] || return 0
P=$T/tc3; oldp "$P"
out=$(runp32 "$P" "$PWD/build32/tests/redist_clr.exe" com); rc=$?
ck "fresh prefix 32-bit CoCreateInstance(CLSID_CorRuntimeHost) installs dotnet48" '[ $rc -eq 0 ] && lstate "$P" installed || { echo "rc=$rc $out"; cat "$T/err"; false; }'
clr_com_checks 32-bit
}
dxsetup_probe() { cache
# DXSETUP.exe / dsetup32.dll probing LoadLibrary("mscoree.dll") for legacy Managed DirectX must NOT trigger a 90s dotnet48 install
P=$T/tdx; oldp "$P"
mkdir -p "$T/dxp"
cp "$B/tests/redist_load.exe" "$T/dxp/DXSETUP.exe"
out=$(TITANIA_PREFIX=$P "$R" "$T/dxp/DXSETUP.exe" mscoree.dll 2>"$T/err"); rc=$?
ck "DXSETUP.exe LoadLibrary(mscoree.dll) does not trigger dotnet48" '[ $rc -eq 1 ] && has "^FAILED mscoree.dll 126$" &&
    ! grep -q "Framework" "$T/err" && [ ! -e "$P/redist-dotnet48.state" ] || { echo "rc=$rc $out"; cat "$T/err"; false; }'
cp "$B/tests/redist_fix/redist_fix.dll" "$T/dxp/dsetup32.dll"
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/redist_load.exe" "$(wpath "$T/dxp/dsetup32.dll")|mscoree.dll" 2>"$T/err"); rc=$?
ck "process with dsetup32.dll loaded probing LoadLibrary(mscoree.dll) does not trigger dotnet48" '[ $rc -eq 1 ] && has "^FAILED mscoree.dll 126$" &&
    ! grep -q "Framework" "$T/err" && [ ! -e "$P/redist-dotnet48.state" ] || { echo "rc=$rc $out"; cat "$T/err"; false; }'
}
cases "$@"

[ $fails -eq 0 ] && echo "REDIST DOTNET OK"

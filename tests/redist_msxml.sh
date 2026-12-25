#!/bin/sh
# The msxml4 entry of src/redist.cpp without network: Microsoft's MSXML 4.0 SP3 package is 32-bit only, so this runs on
# the 32-bit runtime (tests/redist_msxml.sh build32 [build]). The installer is tests/vcredist_fake.c in its msxml4 role,
# signed by tests/authenticode_sign.py; tests/redist_msxml.c asks for the classes. Checks: the install and its checks
# (files, winsxs, the Updates key and the DOMDocument40 class in either registry view), the COM triggers
# (CoCreateInstance of a class, CLSIDFromProgID of a ProgID, LoadLibrary of msxml4.dll wait for the install: Titania has
# no builtin MSXML 4), and that a 64-bit program does not start an install that cannot help it. Prints REDIST MSXML OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="install com triggers"
B=${1:-build32}; B64=${2:-build}; [ $# -lt 2 ] && set -- || shift 2
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/redist-msxml-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
make_fixtures() {
    python3 -I tests/authenticode_sign.py "$B/tests/vcredist_fake.exe" "$S/good.exe" --ca "$S/ca"
}
fixtures "$B/tests/vcredist_fake.exe" tests/authenticode_sign.py
export TITANIA_VCREDIST_TEST_ROOT=$S/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
export TITANIA_REDIST_URL_MSXML4_X86="file://$S/good.exe" TITANIA_REDIST_SHA256_MSXML4_X86=-
export TITANIA_VCREDIST_URL_X64="file://$S/none.exe" TITANIA_VCREDIST_URL_X86="file://$S/none.exe"   # a new prefix's VC++ job: no network
unset TITANIA_VCREDIST TITANIA_PREFIX WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
M=$(cd "$B/tests" && pwd)/redist_msxml.exe
SRV='C:\\windows\\SysWOW64\\msxml4.dll'
state() { grep -q "^state=$2\$" "$1/redist-msxml4.state" 2>/dev/null; }
waitst() { i=0; while [ $i -lt 150 ] && ! state "$1" "$2"; do sleep 0.2; i=$((i+1)); done; }
ti() { "$R" "$@" | tr -d '\r'; }   # the programs' lines end in CR LF
ti64() { "$B64/titania" "$@" | tr -d '\r'; }
srvdll() { mkdir -p "$1/drive_c/fix"; cp -f "$B/tests/redist_msxml_srv.dll" "$1/drive_c/fix/srv.dll"; }   # VCFAKE_DLL: the stand-in server
cache() { export XDG_CACHE_HOME=$T/cache; }

install() { cache
# the install, by hand: 32-bit only, its switches, its checks
P=$T/p1
"$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "install succeeds (x86 only)" '[ $rc -eq 0 ] && grep -q "MSXML 4.0 is installed (x86 4.30.2117)" "$T/out" && ! grep -q "x64:" "$T/out"'
ck "silent switches" 'grep -q "^/qn /norestart .\?$" "$P/drive_c/msxml4fake_x86.txt"'
ck "files, assembly, keys" '[ -f "$P/drive_c/windows/SysWOW64/msxml4.dll" ] && [ -f "$P/drive_c/windows/SysWOW64/msxml4r.dll" ] &&
    ls "$P/drive_c/windows/winsxs/Manifests" | grep -q "^x86_microsoft.msxml2_.*_4.30.2117.0_.*manifest$" && state "$P" installed'
out=$("$R" --list-redist "$P" 2>&1)
ck "--list-redist names it" 'printf "%s" "$out" | grep -q "^msxml4 *Microsoft XML Core Services 4.0 SP3 (KB2758694) 4.30.2117.0: installed x86 4.30.2117$"'
"$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "a second install skips it" '[ $rc -eq 0 ] && grep -q "x86: 4.30.2117 is already installed" "$T/out" && [ "$(wc -l <"$P/drive_c/msxml4fake_x86.txt")" -eq 1 ]'

# the keys where a registry with WOW64 views keeps a 32-bit installer's (topic 92): counted as well
P=$T/view32; alone "$P"
MSXML4FAKE_VIEW32=1 "$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "32-bit registry view counts" '[ $rc -eq 0 ] && grep -qi "^\[Software\\\\\\\\Classes\\\\\\\\Wow6432Node\\\\\\\\CLSID" "$P/system.reg" && state "$P" installed'
# what the checks refuse: no class (CHK_KEY), an installer that does nothing
P=$T/nocom; alone "$P"
MSXML4FAKE_NOCOM=1 "$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "no DOMDocument40 class: not installed" '[ $rc -ne 0 ] && grep -q "x86 installer exited with 0 but the runtime is not registered" "$T/out" && state "$P" failed'
P=$T/noop; alone "$P"
VCFAKE_EXIT=0 "$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "an installer that does nothing: not installed" '[ $rc -ne 0 ] && grep -q "not registered in the prefix" "$T/out"'
P=$T/fail; alone "$P"
VCFAKE_EXIT=1603 "$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "installer failure (low 8 bits of 1603)" '[ $rc -ne 0 ] && grep -q "x86 installer failed with exit code 67 (low 8 bits)" "$T/out"'
}

com() { cache
# COM: Titania has no builtin MSXML 4 (its classes and ProgIDs are the package's): an unregistered DOMDocument40 waits
# for the install (the window; these lines without a compositor), then the installed server answers
P=$T/com; srvdll "$P"
out=$(VCFAKE_DLL='C:\fix\srv.dll' TITANIA_PREFIX=$P ti "$M" create 2>"$T/err")
ck "CoCreateInstance before the install: waits for it, then the installed server" 'printf "%s" "$out" | grep -q "^CREATE 8004dead native$" && state "$P" installed &&
    grep -q "the COM class {88d969c0-f192-11d4-a65f-0040963251e5} is not in this prefix: installing Microsoft.s MSXML 4.0 now" "$T/err" || { printf "%s\n" "$out"; cat "$T/err"; false; }'
out=$(TITANIA_PREFIX=$P ti "$M" create 2>"$T/err")
ck "the next process: the server, no second install" 'printf "%s" "$out" | grep -q "^CREATE 8004dead native$" && ! grep -q "installing" "$T/err" && [ "$(wc -l <"$P/drive_c/msxml4fake_x86.txt")" -eq 1 ]'
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.DOMDocument.4.0 2>&1)
ck "its ProgID comes from the package's registration" 'printf "%s" "$out" | grep -q "^PROGID 00000000 {88D969C0-F192-11D4-A65F-0040963251E5}$"'
# a registered server that does not load (gone): the activation fails, nothing else serves it
P=$T/gone; alone "$P"
MSXML4FAKE_SERVER='C:\fix\nosuch.dll' "$R" --install-redist msxml4 "$P" >/dev/null 2>&1
out=$(TITANIA_PREFIX=$P ti "$M" create 2>"$T/err")
ck "a server that does not load: the activation fails, no second install" 'state "$P" installed && printf "%s" "$out" | grep -q "^CREATE 8[0-9a-f]* builtin$" && ! grep -q "installing" "$T/err"'

# a ProgID of MSXML 4 (msxml2.*.4.0): the install runs first, then the registry is asked again (the stand-in package
# registers DOMDocument's only: MXXMLWriter's still fails, as with a package that lacks it)
P=$T/progid
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.MXXMLWriter.4.0 2>"$T/err")
ck "CLSIDFromProgID(Msxml2.MXXMLWriter.4.0) installs first" 'state "$P" installed && grep -qi "the COM class msxml2.mxxmlwriter.4.0 is not in this prefix" "$T/err" &&
    printf "%s" "$out" | grep -q "^PROGID 800401f3 {00000000-0000-0000-0000-000000000000}$" || { printf "%s\n" "$out"; cat "$T/err"; false; }'
P=$T/progid2
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.DOMDocument.4.0 2>"$T/err")
ck "CLSIDFromProgID(Msxml2.DOMDocument.4.0) before the install: the installed package's class" 'state "$P" installed &&
    printf "%s" "$out" | grep -q "^PROGID 00000000 {88D969C0-F192-11D4-A65F-0040963251E5}$" || { printf "%s\n" "$out"; cat "$T/err"; false; }'
}

triggers() { cache
# other classes and ProgIDs are not MSXML 4's: no install (msxml 6.0 is an OS component, 5.0 an Office one)
P=$T/other; alone "$P"
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.XMLHTTP.6.0 2>"$T/err"; TITANIA_PREFIX=$P ti "$M" progid Msxml2.DOMDocument.5.0 2>>"$T/err"; \
      TITANIA_PREFIX=$P ti "$M" progid nosuch.class 2>>"$T/err"; TITANIA_PREFIX=$P ti "$M" create Msxml2.XMLHTTP.6.0 2>>"$T/err")
ck "other ProgIDs start nothing" '[ "$(printf "%s\n" "$out" | grep -c "^PROGID 800401f3")" -eq 2 ] && printf "%s" "$out" | grep -q "^PROGID 00000000 {88D96A0A-F192-11D4-A65F-0040963251E5}$" &&
    printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$" && ! grep -q "MSXML" "$T/err" && [ ! -e "$P/redist-msxml4.state" ] || { printf "%s\n" "$out"; cat "$T/err"; false; }'
out=$(TITANIA_VCREDIST=0 TITANIA_PREFIX=$P ti "$M" create 2>"$T/err")
ck "TITANIA_VCREDIST=0: REGDB_E_CLASSNOTREG, no install" 'printf "%s" "$out" | grep -q "^CREATE 80040154 builtin$" && ! grep -q "MSXML" "$T/err" && [ ! -e "$P/redist-msxml4.state" ]'
# LoadLibrary(msxml4.dll) of a running program: waits for the install, then the installed file
P=$T/load; srvdll "$P"
out=$(VCFAKE_DLL='C:\fix\srv.dll' TITANIA_PREFIX=$P ti "$B/tests/dllpath.exe" MSXML4.DLL 2>"$T/err")
ck "LoadLibrary(MSXML4.DLL) waits for the install and loads it" 'state "$P" installed && printf "%s" "$out" | grep -qi "^LOADED C:.windows.SysWOW64.msxml4.dll$" &&
    grep -qi "msxml4.dll is not in this prefix" "$T/err" || { printf "%s\n" "$out"; cat "$T/err"; false; }'

# a 64-bit program: MSXML 4 has no 64-bit build (Microsoft never shipped one), so nothing is installed for it and its
# classes are not there, as on 64-bit Windows
if [ -x "$B64/titania" ] && [ -f "$B64/tests/redist_msxml.exe" ]; then
    P=$T/x64; alone "$P"
    out=$(TITANIA_PREFIX=$P ti64 "$B64/tests/redist_msxml.exe" create 2>"$T/err")
    ck "64-bit: REGDB_E_CLASSNOTREG, no install" 'printf "%s" "$out" | grep -q "^CREATE 80040154 builtin$" && ! grep -q "MSXML" "$T/err" && [ ! -e "$P/redist-msxml4.state" ]'
    # the class registered in the 64-bit view too (a prefix from before the WOW64 views): the 32-bit server does not
    # load into the 64-bit process, the activation fails, no install
    P=$T/x64reg; alone "$P"
    MSXML4FAKE_VIEW64=1 "$R" --install-redist msxml4 "$P" >/dev/null 2>&1
    out=$(TITANIA_PREFIX=$P ti64 "$B64/tests/redist_msxml.exe" create 2>"$T/err")
    ck "64-bit with the class in its view: the activation fails" 'state "$P" installed &&
        grep -qi "^\[Software\\\\\\\\Classes\\\\\\\\CLSID\\\\\\\\{88D969C0" "$P/system.reg" && printf "%s" "$out" | grep -q "^CREATE 8[0-9a-f]* builtin$" &&
        [ "$(wc -l <"$P/drive_c/msxml4fake_x86.txt")" -eq 1 ] || { printf "%s\n" "$out"; cat "$T/err"; false; }'
fi
}

cases "$@"
[ $fails -eq 0 ] && echo "REDIST MSXML OK" || { echo "$fails failures"; exit 1; }

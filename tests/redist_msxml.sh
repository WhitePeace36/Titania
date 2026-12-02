#!/bin/sh
# The msxml4 entry of src/redist.cpp without network: Microsoft's MSXML 4.0 SP3 package is 32-bit only, so this runs on
# the 32-bit runtime (tests/redist_msxml.sh build32 [build]). The installer is tests/vcredist_fake.c in its msxml4 role,
# signed by tests/authenticode_sign.py; tests/redist_msxml.c asks for the classes. Checks: the install and its checks
# (files, winsxs, the Updates key and the DOMDocument40 class in either registry view), the COM triggers
# (CoCreateInstance of a class, CLSIDFromProgID of a ProgID, LoadLibrary of msxml4.dll start a background install),
# that an installed server comes before the builtin DOMDocument40 and that the builtin stays the fallback, and that a
# 64-bit program does not start an install that cannot help it. Prints REDIST MSXML OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build32}; B64=${2:-build}
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/redist-msxml-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap '[ -n "$KEEP" ] || rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
S=$T/srv; mkdir -p "$S"
python3 -I tests/authenticode_sign.py "$B/tests/vcredist_fake.exe" "$S/good.exe" --ca "$T/ca" || { echo "FAIL: signing"; exit 1; }
export XDG_CACHE_HOME=$T/cache TITANIA_VCREDIST_TEST_ROOT=$T/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
export TITANIA_REDIST_URL_MSXML4_X86="file://$S/good.exe" TITANIA_REDIST_SHA256_MSXML4_X86=-
export TITANIA_VCREDIST_URL_X64="file://$S/none.exe" TITANIA_VCREDIST_URL_X86="file://$S/none.exe"   # a new prefix's VC++ job: no network
unset TITANIA_VCREDIST WAYLAND_DISPLAY TITANIA_PREFIX
M=$(cd "$B/tests" && pwd)/redist_msxml.exe
SRV='C:\\windows\\SysWOW64\\msxml4.dll'
state() { grep -q "^state=$2\$" "$1/redist-msxml4.state" 2>/dev/null; }
waitst() { i=0; while [ $i -lt 150 ] && ! state "$1" "$2"; do sleep 0.2; i=$((i+1)); done; }
ti() { "$R" "$@" | tr -d '\r'; }   # the programs' lines end in CR LF
ti64() { "$B64/titania" "$@" | tr -d '\r'; }
srvdll() { mkdir -p "$1/drive_c/fix"; cp -f "$B/tests/redist_msxml_srv.dll" "$1/drive_c/fix/srv.dll"; }   # VCFAKE_DLL: the stand-in server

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
P=$T/view32
MSXML4FAKE_VIEW32=1 "$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "32-bit registry view counts" '[ $rc -eq 0 ] && grep -qi "^\[Software\\\\\\\\Classes\\\\\\\\Wow6432Node\\\\\\\\CLSID" "$P/system.reg" && state "$P" installed'
# what the checks refuse: no class (CHK_KEY), an installer that does nothing
P=$T/nocom
MSXML4FAKE_NOCOM=1 "$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "no DOMDocument40 class: not installed" '[ $rc -ne 0 ] && grep -q "x86 installer exited with 0 but the runtime is not registered" "$T/out" && state "$P" failed'
P=$T/noop
VCFAKE_EXIT=0 "$R" --install-redist msxml4 "$P" >"$T/out" 2>&1; rc=$?
ck "an installer that does nothing: not installed" '[ $rc -ne 0 ] && grep -q "not registered in the prefix" "$T/out"'
VCFAKE_EXIT=1603 "$R" --install-redist msxml4 "$T/fail" >"$T/out" 2>&1; rc=$?
ck "installer failure (low 8 bits of 1603)" '[ $rc -ne 0 ] && grep -q "x86 installer failed with exit code 67 (low 8 bits)" "$T/out"'

# COM: an unregistered DOMDocument40 gets the builtin now and starts the install; afterwards the installed server answers
P=$T/com; srvdll "$P"
out=$(VCFAKE_DLL='C:\fix\srv.dll' TITANIA_PREFIX=$P ti "$M" create 2>"$T/err")
ck "CoCreateInstance before the install: the builtin" 'printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$"'
ck "... and the install starts in the background" 'grep -q "installing Microsoft.s MSXML 4.0 into this prefix in the background: the COM class {88d969c0-f192-11d4-a65f-0040963251e5} is wanted" "$T/err"'
waitst "$P" installed
ck "background install done" 'state "$P" installed && grep -q "background install" "$P/redist-msxml4.log"'
out=$(TITANIA_PREFIX=$P ti "$M" create 2>"$T/err")
ck "after it: the registered server comes before the builtin" 'printf "%s" "$out" | grep -q "^CREATE 8004dead native$"'
ck "no second install" '! grep -q "installing" "$T/err" && [ "$(wc -l <"$P/drive_c/msxml4fake_x86.txt")" -eq 1 ]'
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.DOMDocument.4.0 2>&1)
ck "the builtin ProgID still names the class" 'printf "%s" "$out" | grep -q "^PROGID 00000000 {88D969C0-F192-11D4-A65F-0040963251E5}$"'
# review 76 F3: a process the builtin served keeps the builtin after the background install registered the server
P=$T/latch; srvdll "$P"
out=$(VCFAKE_DLL='C:\fix\srv.dll' TITANIA_PREFIX=$P ti "$M" create2 2>"$T/err")
ck "no switch to the installed server mid-process" 'printf "%s" "$out" | grep -q "^CREATE2 00000000 builtin 00000000 builtin$"'
out=$(TITANIA_PREFIX=$P ti "$M" create 2>&1)
ck "... the next process gets it" 'printf "%s" "$out" | grep -q "^CREATE 8004dead native$"'
# a registered server that does not load (gone; a 64-bit program and a 32-bit server in one registry view): the builtin
P=$T/gone
MSXML4FAKE_SERVER='C:\fix\nosuch.dll' "$R" --install-redist msxml4 "$P" >/dev/null 2>&1
out=$(TITANIA_PREFIX=$P ti "$M" create 2>&1)
ck "a server that does not load: the builtin serves" 'state "$P" installed && printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$"'

# a ProgID the builtin does not have: CO_E_CLASSSTRING now, the install in the background
P=$T/progid
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.MXXMLWriter.4.0 2>"$T/err")
ck "CLSIDFromProgID(Msxml2.MXXMLWriter.4.0) before the install fails" 'printf "%s" "$out" | grep -q "^PROGID 800401f3 {00000000-0000-0000-0000-000000000000}$"'
ck "... and starts the install" 'grep -q "background: the COM class Msxml2.MXXMLWriter.4.0 is wanted" "$T/err"'
waitst "$P" installed
ck "... which finishes" 'state "$P" installed'
# a 4.0 class the builtin has besides DOMDocument40 (XMLHTTP): its ProgID names it, activation goes through the
# entry like DOMDocument40's (the builtin now, the install in the background)
P=$T/xhr40
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.XMLHTTP.4.0 2>&1)
ck "CLSIDFromProgID(Msxml2.XMLHTTP.4.0): the builtin's class" 'printf "%s" "$out" | grep -q "^PROGID 00000000 {88D969C5-F192-11D4-A65F-0040963251E5}$"'
out=$(TITANIA_PREFIX=$P ti "$M" create Msxml2.XMLHTTP.4.0 2>"$T/err")
ck "CoCreateInstance(XMLHTTP 4.0) before the install: the builtin" 'printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$"'
ck "... and the install starts" 'grep -q "background: the COM class {88d969c5-f192-11d4-a65f-0040963251e5} is wanted" "$T/err"'
waitst "$P" installed
ck "... which finishes" 'state "$P" installed'
# other classes and ProgIDs are not MSXML 4's: no install (msxml 6.0 is an OS component, 5.0 an Office one)
P=$T/other
out=$(TITANIA_PREFIX=$P ti "$M" progid Msxml2.XMLHTTP.6.0 2>"$T/err"; TITANIA_PREFIX=$P ti "$M" progid Msxml2.DOMDocument.5.0 2>>"$T/err"; \
      TITANIA_PREFIX=$P ti "$M" progid nosuch.class 2>>"$T/err"; TITANIA_PREFIX=$P ti "$M" create Msxml2.XMLHTTP.6.0 2>>"$T/err")
ck "other ProgIDs start nothing" '[ "$(printf "%s\n" "$out" | grep -c "^PROGID 800401f3")" -eq 2 ] && printf "%s" "$out" | grep -q "^PROGID 00000000 {88D96A0A-F192-11D4-A65F-0040963251E5}$" &&
    printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$" && ! grep -q "MSXML" "$T/err" && [ ! -e "$P/redist-msxml4.state" ]'
out=$(TITANIA_VCREDIST=0 TITANIA_PREFIX=$P ti "$M" create 2>"$T/err")
ck "TITANIA_VCREDIST=0: the builtin, no install" 'printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$" && ! grep -q "MSXML" "$T/err" && [ ! -e "$P/redist-msxml4.state" ]'
# LoadLibrary(msxml4.dll) of a running program: fails now (ERROR_MOD_NOT_FOUND), installs in the background
P=$T/load
out=$(TITANIA_PREFIX=$P ti "$B/tests/dllpath.exe" MSXML4.DLL 2>"$T/err")
ck "LoadLibrary(MSXML4.DLL) fails and starts the install" 'printf "%s" "$out" | grep -q "^FAILED 126$" && grep -q "msxml4.dll is wanted" "$T/err"'
waitst "$P" installed
out=$(TITANIA_PREFIX=$P ti "$B/tests/dllpath.exe" msxml4.dll 2>&1)
# (the fake installer puts a copy of itself, an EXE, there: the loader ran its entry point, the program's start, which
#  ended the caller with the fake's exit code; Windows does not call an EXE's entry point from LoadLibrary)
ck "... and a later load finds it" 'state "$P" installed && printf "%s" "$out" | grep -qi "^LOADED C:.windows.SysWOW64.msxml4.dll$"'

# a 64-bit program: MSXML 4 has no 64-bit build, so nothing is installed for it; it keeps the builtin
if [ -x "$B64/titania" ] && [ -f "$B64/tests/redist_msxml.exe" ]; then
    P=$T/x64
    out=$(TITANIA_PREFIX=$P ti64 "$B64/tests/redist_msxml.exe" create 2>"$T/err")
    ck "64-bit: the builtin, no install" 'printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$" && ! grep -q "MSXML" "$T/err" && [ ! -e "$P/redist-msxml4.state" ]'
    # review 76 F5: the class registered in the 64-bit view too (a prefix from before the WOW64 views): a 64-bit
    # program does not try the 32-bit msxml4.dll at all
    P=$T/x64reg
    MSXML4FAKE_VIEW64=1 "$R" --install-redist msxml4 "$P" >/dev/null 2>&1
    out=$(TITANIA_PREFIX=$P ti64 "$B64/tests/redist_msxml.exe" create 2>"$T/err")
    ck "64-bit with the class in its view: the builtin, the 32-bit server never mapped" 'state "$P" installed &&
        grep -qi "^\[Software\\\\\\\\Classes\\\\\\\\CLSID\\\\\\\\{88D969C0" "$P/system.reg" && printf "%s" "$out" | grep -q "^CREATE 00000000 builtin$" &&
        ! grep -q "cannot be loaded" "$T/err"'
fi

[ $fails -eq 0 ] && echo "REDIST MSXML OK" || { echo "$fails failures"; exit 1; }

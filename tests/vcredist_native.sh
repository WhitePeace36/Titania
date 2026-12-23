#!/bin/sh
# Microsoft's real VC++ 2015-2022 redistributable: `titania --install-vcredist` into a fresh prefix
# (silent Burn/MSI install of x64 and x86), then what installers check (tests/vcredist_check.c, both
# architectures) and MSVC-ABI C++ on Microsoft's msvcp140/vcruntime140 instead of the builtins:
# tests/msvcp.cpp in its "native" mode (STL exceptions thrown in msvcp140 and caught in the program,
# exception_ptr, threads/mutexes/condition variables, locales and iostreams, experimental filesystem)
# tests/msvceh64.cpp (C++ EH and RTTI across vcruntime140) and tests/cxxeh64.cpp (FH3 and FH4 tables). The installers are downloaded once
# into ~/.cache/titania/redist (reruns reuse them); without network and cache this prints a SKIP line.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/vcredist_native.sh [build-dir]. Prints VCREDIST NATIVE OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
[ -d "$B" ] || { echo "VCREDIST NATIVE FAIL: no build directory $B"; exit 1; }   # (bug: rm -rf got a folder of /)
R=$(cd "$B" && pwd)/titania
P=$(cd "$B" && pwd)/vcredist-prefix
rm -rf "${P:?}"
unset TITANIA_VCREDIST_URL_X64 TITANIA_VCREDIST_URL_X86 TITANIA_VCREDIST_TEST_ROOT TITANIA_DLL_PATH WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
export TITANIA_VCREDIST=0 TITANIA_LOCALE=en-US
out=$("$R" --install-vcredist "$P" 2>&1); rc=$?
if [ $rc -ne 0 ]; then
    case "$out" in
    *"the download failed"*|*"curl is not installed"*|*"curl could not be started"*)
        echo "VCREDIST NATIVE SKIP: Microsoft's installers cannot be downloaded and are not cached"; exit 0 ;;
    *"is a 32-bit program and the 32-bit runtime was not found"*|*"32-bit runtime installed?"*)
        echo "VCREDIST NATIVE SKIP: the installers are 32-bit programs and the 32-bit runtime is not built (make all32)"; exit 0 ;;
    esac
    printf '%s\n' "$out" | tail -5; echo "FAIL: --install-vcredist (rc=$rc)"; exit 1
fi
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
ck "silent install of both" 'printf "%s" "$out" | grep -q "runtime is installed (x64 14\.[0-9.]*, x86 14\.[0-9.]*)" && grep -q "^state=installed$" "$P/vcredist.state"'
ck "Burn and MSI logs end in success" 'grep -q "i007: Exit code: 0x0" "$P/drive_c/windows/temp/vcredist_x64.log" && grep -q "i007: Exit code: 0x0" "$P/drive_c/windows/temp/vcredist_x86.log"'
run() { (cd "$1" && TITANIA_PREFIX=$P "$R" "$2" $3 2>&1); }
o=$(run "$B/tests" vcredist_check.exe); ck "64-bit: detection keys, uninstall entries, DLLs, native loads" 'printf "%s" "$o" | grep -q "VCREDIST CHECK OK" || { printf "%s\n" "$o"; false; }'
if [ -x "${B}32/titania" ] && [ -f "${B}32/tests/vcredist_check.exe" ]; then
    o=$(run "${B}32/tests" vcredist_check.exe); ck "32-bit: msvcp140/vcruntime140 from SysWOW64" 'printf "%s" "$o" | grep -q "VCREDIST CHECK OK" || { printf "%s\n" "$o"; false; }'
fi
if [ -f "$B/tests/msvcp.exe" ]; then
    o=$(run "$B/tests" msvcp.exe native); ck "MSVC-ABI C++ on Microsoft's msvcp140" 'printf "%s" "$o" | grep -q "MSVCP OK" || { printf "%s\n" "$o" | grep -v "^ok" | tail -20; false; }'
fi
if [ -f "$B/tests/msvceh64.exe" ]; then
    o=$(run "$B/tests" msvceh64.exe); ck "C++ EH and RTTI on Microsoft's vcruntime140" 'printf "%s" "$o" | grep -q "MSVCEH64 OK" || { printf "%s\n" "$o" | tail -10; false; }'
fi
# tests/cxxeh64.cpp as FH3 and FH4 tables on Microsoft's __CxxFrameHandler3/4: the reference for the builtin runs
for d in "$B"/tests/cxxeh64/n-* "${B}32"/tests/cxxeh64/n-*; do
    [ -f "$d/cxxeh64.exe" ] || continue; f=${d#"$B"}
    o=$(run "$d" cxxeh64.exe); ck "C++ EH ($f) on Microsoft's vcruntime140" 'printf "%s" "$o" | grep -q "CXXEH64 OK" || { printf "%s\n" "$o" | tail -10; false; }'
    o=$(run "$d" cxxeh64.exe noexcept); ck "noexcept ($f) on Microsoft's vcruntime140" 'printf "%s" "$o" | grep -q "CXXEH64 TERMINATE 0"'
    o=$(run "$d" cxxeh64.exe dtorthrow); ck "throwing destructor ($f) on Microsoft's vcruntime140" 'printf "%s" "$o" | grep -q "CXXEH64 TERMINATE 1"'
    o=$(run "$d" cxxeh64.exe sehdtorthrow); ck "throwing destructor, __except ($f) on Microsoft's vcruntime140" 'printf "%s" "$o" | grep -q "CXXEH64 TERMINATE 0"'
    o=$(run "$d" cxxeh64.exe nesteddtorthrow); ck "throwing destructor after a collision ($f) on Microsoft's vcruntime140" 'printf "%s" "$o" | grep -q "CXXEH64 TERMINATE 2"'
done
# Uninstall both bundles from the Package Cache as Programs and Features does: everything goes but what Windows
# keeps (empty Installer/Uninstall parent keys, folders). Bug (topic 122): the Minimum and Additional runtime packages
# shared one cached .msi (same name, the second overwrote the first); the Minimum runtime's removal failed with 1619
# and its DLLs, the bundle registration and the Package Cache stayed.
for a in x64 x86; do
    exe=$(ls "$P/drive_c/ProgramData/Package Cache"/*/VC_redist.$a.exe 2>/dev/null | head -1)
    ck "$a bundle cached in the Package Cache" '[ -n "$exe" ]'
    [ -n "$exe" ] || continue
    o=$(TITANIA_PREFIX=$P "$R" "$exe" /uninstall /quiet /norestart /log "C:\\windows\\temp\\vcredist_un_$a.log" 2>&1); rc=$?
    ck "$a: uninstall exits 0 (rc=$rc)" '[ $rc -eq 0 ] && grep -q "i007: Exit code: 0x0" "$P/drive_c/windows/temp/vcredist_un_$a.log"'
done
ck "runtime DLLs removed from system32 and SysWOW64" '! ls "$P/drive_c/windows/system32" "$P/drive_c/windows/SysWOW64" | grep -qiE "^(vcruntime140|msvcp140|concrt140|vcomp140|vccorlib140|vcamp140)"'
ck "Package Cache and cached packages removed" '[ -z "$(ls -A "$P/drive_c/ProgramData/Package Cache" 2>/dev/null)" ] && [ -z "$(ls -A "$P/drive_c/windows/Installer" 2>/dev/null)" ]'
ck "no products, dependency providers, uninstall entries or VC\\Runtimes keys left" '! grep -qiE "Microsoft\\\\\\\\VisualStudio\\\\\\\\14.0\\\\\\\\VC|Dependencies\\\\\\\\(VC,redist|Microsoft.VS.VC_Runtime)|Uninstall\\\\\\\\\\{|Installer\\\\\\\\(Products|UpgradeCodes)\\\\\\\\[0-9A-F]{32}" "$P/system.reg"'
[ $fails -eq 0 ] && echo "VCREDIST NATIVE OK"

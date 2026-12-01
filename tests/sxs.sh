#!/bin/sh
# Side-by-side assemblies without Microsoft's files: a scratch prefix whose winsxs holds a test assembly in two versions
# and a publisher policy, private assemblies next to manifests, a DLL with a manifest of its own; tests/sxs.c checks the
# loader's binding and the activation context API on them. Then what must not bind: no policy (the exact version is
# not installed), another architecture's assembly, a manifest that is another assembly's.
# Run from the repository root: tests/sxs.sh [build-dir]. Prints SXS OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
T=$(mktemp -d "$(cd "$B" && pwd)/sxs-test.XXXXXX") || exit 1
trap '[ -n "$KEEP" ] || rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
unset WAYLAND_DISPLAY TITANIA_DLL_PATH
ARCH=amd64; OTHER=x86; [ "$("$R" --version | grep -c i386)" -eq 1 ] && { ARCH=x86; OTHER=amd64; }
FIX=$B/tests/sxs_fix
TOK=0123456789abcdef
# asm PREFIX ARCH NAME VERSION [file...]: a shared assembly in PREFIX's winsxs
asm() { _p=$1/drive_c/windows/winsxs; _k=$(printf %s "$2_$3_${TOK}_$4_none_deadbeefdeadbeef" | tr A-Z a-z); _n=$3; _v=$4; _a=$2; shift 4
    mkdir -p "$_p/Manifests" "$_p/$_k"; _f=
    for _d in "$@"; do cp "$FIX/sxs_fix.dll" "$_p/$_k/$_d"; _f="$_f<file name=\"$_d\"/>"; done
    printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" name="%s" version="%s" processorArchitecture="%s" publicKeyToken="%s"/>%s</assembly>\n' \
        "$_n" "$_v" "$_a" "$TOK" "$_f" >"$_p/Manifests/$_k.manifest"; }
# policy PREFIX POLICYVERSION OLD NEW
policy() { _p=$1/drive_c/windows/winsxs/Manifests; mkdir -p "$_p"
    printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32-policy" name="policy.1.0.Titania.Test.Assembly" version="%s" processorArchitecture="%s" publicKeyToken="%s"/><dependency><dependentAssembly><assemblyIdentity type="win32" name="Titania.Test.Assembly" processorArchitecture="%s" publicKeyToken="%s"/><bindingRedirect oldVersion="%s" newVersion="%s"/></dependentAssembly></dependency></assembly>\n' \
        "$2" "$ARCH" "$TOK" "$ARCH" "$TOK" "$3" "$4" >"$_p/${ARCH}_policy.1.0.titania.test.assembly_${TOK}_$2_none_deadbeefdeadbeef.manifest"; }
dep() { printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly><assemblyIdentity type="win32" name="%s" version="%s" processorArchitecture="*"/></dependentAssembly></dependency></assembly>\n' "$1" "$2"; }
own() { printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" name="%s" version="%s" processorArchitecture="%s"/><file name="%s"/></assembly>\n' "$1" "$2" "$ARCH" "$3"; }
run() { _p=$1; shift; (cd "$B/tests" && TITANIA_PREFIX=$_p "$R" "$@" 2>"$T/err"); }

# the good prefix: 1.0.0.0 is asked for; 1.0.5.0 and 1.0.9.0 are installed; the newest policy sends 1.0.0.0-1.0.4.0 to
# 1.0.5.0 (an older policy would have sent it to 1.0.9.0: the newest policy decides, not the newest assembly)
P=$T/good; mkdir -p "$P"; : >"$P/system.reg"
asm "$P" $ARCH Titania.Test.Assembly 1.0.5.0 sxsfix.dll
asm "$P" $ARCH Titania.Test.Assembly 1.0.9.0 sxsfix.dll
policy "$P" 1.0.2.0 1.0.0.0-1.0.4.0 1.0.9.0
policy "$P" 1.0.5.0 1.0.0.0-1.0.4.0 1.0.5.0
# a private assembly beside a manifest file, one in a directory of its name; a DLL with its own manifest and assembly
mkdir -p "$T/priv/Titania.Test.Private" "$T/mod/Titania.Test.Module"
dep Titania.Test.Private 2.0.0.0 >"$T/priv/app.manifest"
dep Titania.Test.Gone 1.0.0.0 >"$T/priv/app2.manifest"
own Titania.Test.Private 2.0.0.0 sxspriv.dll >"$T/priv/Titania.Test.Private/Titania.Test.Private.manifest"
cp "$FIX/sxs_fix.dll" "$T/priv/Titania.Test.Private/sxspriv.dll"
own Titania.Test.Module 3.0.0.0 sxsmod.dll >"$T/mod/Titania.Test.Module/Titania.Test.Module.manifest"
cp "$FIX/sxs_fix.dll" "$T/mod/Titania.Test.Module/sxsmod.dll"
cp "$FIX/sxs_mod.dll" "$T/mod/sxs_mod.dll"
w() { printf 'Z:%s' "$1" | tr / '\\'; }
out=$(run "$P" sxs.exe "$(w "$T/priv/app.manifest")" "$(w "$T/mod/sxs_mod.dll")")
ck "shared assembly with policy, FindActCtxSectionString, private assemblies, a DLL's own manifest" 'printf "%s" "$out" | grep -q "^SXS OK" || { printf "%s\n" "$out" | tail -15; cat "$T/err" | tail -5; false; }'

# no policy: the exact version 1.0.0.0 is not installed, the program cannot start (as on Windows)
P=$T/nopolicy; mkdir -p "$P"; : >"$P/system.reg"
asm "$P" $ARCH Titania.Test.Assembly 1.0.5.0 sxsfix.dll
out=$(run "$P" sxs.exe); rc=$?
ck "without a policy a newer version does not satisfy the manifest" '[ $rc -ne 0 ] && grep -q "cannot load dependency sxsfix.dll" "$T/err" && ! printf "%s" "$out" | grep -q "SXS OK"'
# a policy whose range does not cover the wanted version changes nothing
policy "$P" 1.0.5.0 1.0.1.0-1.0.4.0 1.0.5.0
out=$(run "$P" sxs.exe); rc=$?
ck "a policy range that does not include the wanted version" '[ $rc -ne 0 ] && grep -q "cannot load dependency sxsfix.dll" "$T/err"'
# the exact version, no policy needed
P=$T/exact; mkdir -p "$P"; : >"$P/system.reg"
asm "$P" $ARCH Titania.Test.Assembly 1.0.0.0 sxsfix.dll
out=$(run "$P" sxs.exe 2>&1)
ck "the exact version binds without a policy (the checks that expect 1.0.5.0 say so)" 'printf "%s" "$out" | grep -q "FAIL line .*_1.0.5.0_" && [ "$(printf "%s\n" "$out" | grep -c "^FAIL")" -eq 1 ]'
# another architecture's assembly is not this process's
P=$T/otherarch; mkdir -p "$P"; : >"$P/system.reg"
asm "$P" $OTHER Titania.Test.Assembly 1.0.0.0 sxsfix.dll
out=$(run "$P" sxs.exe); rc=$?
ck "an assembly of the other architecture does not bind" '[ $rc -ne 0 ] && grep -q "cannot load dependency sxsfix.dll" "$T/err"'
# a manifest file under the right name that describes another assembly, and one that does not list the file
P=$T/wrong; mkdir -p "$P"; : >"$P/system.reg"
asm "$P" $ARCH Titania.Test.Assembly 1.0.0.0 sxsfix.dll
sed -i 's/name="Titania.Test.Assembly"/name="Titania.Test.Other"/' "$P"/drive_c/windows/winsxs/Manifests/*.manifest
out=$(run "$P" sxs.exe); rc=$?
ck "a manifest of another identity under the assembly's file name" '[ $rc -ne 0 ] && grep -q "cannot load dependency sxsfix.dll" "$T/err"'
P=$T/nofile; mkdir -p "$P"; : >"$P/system.reg"
asm "$P" $ARCH Titania.Test.Assembly 1.0.0.0 other.dll
for d in "$P"/drive_c/windows/winsxs/${ARCH}_titania.test.assembly_*/; do cp "$FIX/sxs_fix.dll" "$d/sxsfix.dll"; done
ck "(the fixture has the unlisted file)" 'ls "$P"/drive_c/windows/winsxs/${ARCH}_titania.test.assembly_*/sxsfix.dll >/dev/null 2>&1'
out=$(run "$P" sxs.exe); rc=$?
ck "a file in the assembly directory that its manifest does not list is not redirected" '[ $rc -ne 0 ] && grep -q "cannot load dependency sxsfix.dll" "$T/err"'
# damaged manifests do not take the loader down
P=$T/garbage; mkdir -p "$P"; : >"$P/system.reg"
asm "$P" $ARCH Titania.Test.Assembly 1.0.0.0 sxsfix.dll
for m in "$P"/drive_c/windows/winsxs/Manifests/*.manifest; do printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1"><assemblyIdentity name="Titania.Test.Assembly" version="1.0.0.0"' >"$m"; done
out=$(run "$P" sxs.exe); rc=$?
ck "a truncated assembly manifest" '[ $rc -ne 0 ] && grep -q "cannot load dependency sxsfix.dll" "$T/err"'

# review 73b L2: a private assembly whose name is a path ("../outside/evil") bound a DLL from outside the program's
# directory; Windows refuses such names. The program's manifest names it, the assembly and its DLL wait outside.
P=$T/good
# (the <name>\<name>.manifest form: app/../outside/evil/../outside/evil.manifest is outside/outside/evil.manifest)
mkdir -p "$T/l2/app" "$T/l2/outside/evil" "$T/l2/outside/outside"
cp "$B/tests/redist_load.exe" "$T/l2/app/app.exe"
dep ../outside/evil 1.0.0.0 >"$T/l2/app/app.exe.manifest"
own ../outside/evil 1.0.0.0 sxsevil.dll >"$T/l2/outside/outside/evil.manifest"
cp "$FIX/sxs_fix.dll" "$T/l2/outside/evil/sxsevil.dll"
out=$(cd "$T/l2/app" && TITANIA_PREFIX=$P "$R" app.exe sxsevil.dll 2>"$T/err")
ck "a private assembly named ../outside/evil does not bind (its DLL is not found)" 'printf "%s" "$out" | grep -q "^FAILED sxsevil.dll 126" || { printf "%s\n" "$out"; false; }'

[ $fails -eq 0 ] && echo "SXS OK"

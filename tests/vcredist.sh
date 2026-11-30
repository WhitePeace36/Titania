#!/bin/sh
# The VC++ redistributable logic of src/vcredist.cpp without network: download (file:// URLs),
# Authenticode check against a test root (TITANIA_VCREDIST_TEST_ROOT), cache, install, state,
# the automatic background install of a new prefix, retries and --clean-cache. The installers are
# tests/vcredist_fake.c signed by tests/authenticode_sign.py. Run from the repository root:
# tests/vcredist.sh [build-dir]. Prints VCREDIST OK.
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "SKIP: no openssl command"; exit 0; }
T=$(mktemp -d "$(cd "$B" && pwd)/vcredist-test.XXXXXX") || exit 1   # scratch prefixes under the build directory, never the test prefix
trap '[ -n "$KEEP" ] || rm -rf "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
sign() { python3 -I tests/authenticode_sign.py "$@"; }
S=$T/srv; mkdir -p "$S"
F=$B/tests/vcredist_fake.exe
sign "$F" "$S/good.exe" --ca "$T/ca" || { echo "FAIL: signing"; exit 1; }
python3 -I -c "import sys; d=bytearray(open(sys.argv[1],'rb').read()); d[0x400]^=1; open(sys.argv[2],'wb').write(d)" "$S/good.exe" "$S/tampered.exe"
sign "$F" "$S/otherroot.exe"                                  # self-signed: not under the trusted root
sign "$F" "$S/evil.exe" --ca "$T/ca" --subject "/O=Evil Corp/CN=Evil Corp"
sign "$F" "$S/tls.exe" --ca "$T/ca" --eku serverAuth          # no code signing
cp "$F" "$S/unsigned.exe"
export XDG_CACHE_HOME=$T/cache TITANIA_VCREDIST_TEST_ROOT=$T/ca/root.pem TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
unset TITANIA_VCREDIST WAYLAND_DISPLAY TITANIA_PREFIX
C=$XDG_CACHE_HOME/titania/redist
urls() { export TITANIA_VCREDIST_URL_X64="file://$S/$1" TITANIA_VCREDIST_URL_X86="file://$S/${2:-$1}"; }
inst() { "$R" --install-vcredist "$1" >"$T/out" 2>&1; }
reg() { grep -qi "^\[Software\\\\\\\\Microsoft\\\\\\\\VisualStudio\\\\\\\\14.0\\\\\\\\VC\\\\\\\\Runtimes\\\\\\\\$2\]" "$1/system.reg" 2>/dev/null; }
state() { grep -q "^state=$2\$" "$1/vcredist.state"; }

# download, verify, cache, install both architectures
urls good.exe; P=$T/p1
inst "$P"; rc=$?
ck "install succeeds" '[ $rc -eq 0 ] && grep -q "runtime is installed (x64 14.99.12345, x86 14.99.12345)" "$T/out"'
ck "progress names both downloads" 'grep -q "x64: downloading file://" "$T/out" && grep -q "x86: signature OK" "$T/out"'
ck "Runtimes keys" 'reg "$P" X64 && reg "$P" X86'
ck "DLLs in system32 and SysWOW64" '[ -f "$P/drive_c/windows/system32/msvcp140.dll" ] && [ -f "$P/drive_c/windows/SysWOW64/vcruntime140.dll" ]'
ck "quiet command line" 'grep -q "^/install /quiet /norestart /log C:.windows.temp.vcredist_x64.log" "$P/drive_c/vcfake_x64.txt"'
ck "state installed" 'state "$P" installed && grep -q "^version=x64 14.99.12345, x86 14.99.12345$" "$P/vcredist.state"'
ck "cached with meta" '[ -f "$C/vc_redist.x64.exe" ] && [ -f "$C/vc_redist.x86.exe" ] && grep -q "^version=14.99.12345.0$" "$C/vc_redist.x64.exe.meta" &&
    grep -q "^sha256=$(sha256sum "$S/good.exe" | cut -c1-64)$" "$C/vc_redist.x86.exe.meta"'
inst "$P"; rc=$?
ck "reinstall skips what is there" '[ $rc -eq 0 ] && grep -q "x64: 14.99.12345 is already installed" "$T/out" && [ "$(wc -l <"$P/drive_c/vcfake_x64.txt")" -eq 1 ]'

# a second prefix takes the recent cache, without the network
urls missing.exe; P=$T/p2
inst "$P"; rc=$?
ck "cache reused" '[ $rc -eq 0 ] && grep -q "using the cached installer" "$T/out" && ! grep -q downloading "$T/out" && reg "$P" X86'
# an old cache entry is re-checked; offline it is still used
sed -i 's/^checked=.*/checked=1000/' "$C/vc_redist.x64.exe.meta" "$C/vc_redist.x86.exe.meta"
P=$T/p3; inst "$P"; rc=$?
ck "stale cache used when offline" '[ $rc -eq 0 ] && grep -q "not re-checked" "$T/out" && reg "$P" X64'
# a damaged cache entry is thrown away, not run
printf 'x' >>"$C/vc_redist.x64.exe"
P=$T/p4; inst "$P"; rc=$?
ck "damaged cache refused" '[ $rc -ne 0 ] && grep -q "cached installer is damaged" "$T/out" && [ ! -e "$C/vc_redist.x64.exe" ] && ! reg "$P" X64'
ck "failure line" 'grep -q "was not installed: the download failed" "$T/out" && grep -q "builtin C++ runtime" "$T/out" && state "$P" failed'

# what the signature check refuses: nothing is cached, nothing runs
for c in "tampered.exe:does not match its contents" "otherroot.exe:not signed by Microsoft" "evil.exe:signer is not Microsoft Corporation" \
         "tls.exe:not for code signing" "unsigned.exe:it is not signed"; do
    f=${c%%:*}; msg=${c#*:}
    rm -rf "$C"; urls "$f"; P=$T/bad-$f
    inst "$P"; rc=$?
    ck "$f refused" '[ $rc -ne 0 ] && grep -q "signature check failed: .*$msg" "$T/out" && [ ! -e "$C/vc_redist.x64.exe" ] && [ ! -e "$P/drive_c/vcfake_x64.txt" ]'
    ck "$f leaves state failed" 'state "$P" failed && grep -q "^reason=the signature check failed" "$P/vcredist.state"'
done
rm -rf "$C"; urls missing.exe; P=$T/offline
inst "$P"; rc=$?
ck "offline without cache" '[ $rc -ne 0 ] && grep -q "the download failed (offline?" "$T/out" && state "$P" failed'

# an installer that fails: its exit code is the reason
urls good.exe; P=$T/fail
VCFAKE_EXIT=1603 "$R" --install-vcredist "$P" >"$T/out" 2>&1; rc=$?
ck "installer failure" '[ $rc -ne 0 ] && grep -q "x64 installer failed with exit code 1603" "$T/out" && grep -q "^reason=x64 installer failed with exit code 1603" "$P/vcredist.state"'
VCFAKE_EXIT=0 "$R" --install-vcredist "$P" >"$T/out" 2>&1; rc=$?
ck "exit 0 without the runtime is no success" '[ $rc -ne 0 ] && grep -q "not registered in the prefix" "$T/out"'
VCFAKE_EXIT=1638 "$R" --install-vcredist "$T/newer" >"$T/out" 2>&1
ck "1638 (newer version present) counts, if registered" 'grep -q "x64 installer exited with 1638 but the runtime is not registered" "$T/out"'

# a new prefix: one notice, the program runs at once, the install finishes in the background
P=$T/auto
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" a 2>&1)
ck "notice on a new prefix" 'printf "%s" "$out" | grep -q "installing Microsoft.s Visual C++ runtime into this new prefix in the background" && printf "%s" "$out" | grep -q "kernel32=yes"'
i=0; while [ $i -lt 150 ] && ! state "$P" installed 2>/dev/null; do sleep 0.2; i=$((i+1)); done
ck "background install done" 'state "$P" installed && reg "$P" X64 && reg "$P" X86 && grep -q "background install" "$P/vcredist.log"'
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" a 2>&1)
ck "no second notice" '! printf "%s" "$out" | grep -q "Visual C++"'
# opt-out, and prefixes from before (a registry hive, no state) are left alone
P=$T/optout; out=$(TITANIA_VCREDIST=0 TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" 2>&1)
ck "TITANIA_VCREDIST=0" '! printf "%s" "$out" | grep -q "Visual C++" && [ ! -e "$P/vcredist.state" ]'
P=$T/old; mkdir -p "$P"; : >"$P/system.reg"
out=$(TITANIA_PREFIX=$P "$R" "$B/tests/hello.exe" 2>&1)
ck "existing prefix without state: no automatic install" '! printf "%s" "$out" | grep -q "Visual C++" && [ ! -e "$P/vcredist.state" ]'
# retries: a recent failure waits, an old one is retried, five attempts at most
P=$T/retry; mkdir -p "$P"; : >"$P/system.reg"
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
i=0; while [ $i -lt 150 ] && ! state "$P" installed 2>/dev/null; do sleep 0.2; i=$((i+1)); done
ck "retry installs" 'state "$P" installed && grep -q "^attempts=2$" "$P/vcredist.state"'

# --clean-cache removes the installers too
[ -f "$C/vc_redist.x64.exe" ] || inst "$T/p5"
out=$("$R" --clean-cache 2>&1); rc=$?
ck "--clean-cache" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "removed 2 cached redistributable installers" && [ ! -e "$C" ]'

[ $fails -eq 0 ] && echo "VCREDIST OK"

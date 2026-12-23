#!/bin/sh
# Microsoft's WebView2 runtime with Chromium's sandbox on (no --no-sandbox): tests/webview2.c hosts a controller on a
# window, navigates to a data: URL and reads a script result back. The browser starts its GPU process and renderers
# as sandbox targets: restricted tokens at Low/Untrusted integrity (CreateProcessAsUser), the initial impersonation
# token on the suspended child's thread (SetThreadToken), ntdll patched in the child (VirtualAllocEx, VirtualProtectEx,
# WriteProcessMemory), the target's handle closer (ProcessHandleTable). The test checks that the renderers were
# started that way (TITANIA_DEBUG's CreateProcessAsUser trace). Without network (bwrap --unshare-net): nothing is
# downloaded, Edge's updater and telemetry reach nothing. Needs Microsoft's files, which are not redistributed:
#   - the runtime installed in TITANIA_TEST_WEBVIEW2_PREFIX (used as it is, never changed), or else the standalone
#     installer in Titania's download cache ($XDG_CACHE_HOME/titania/redist/webview2-standalone.x64.exe, whatever its
#     age), installed into a scratch prefix (about 90 s; the runner, tests/run_tests.sh, wants the prefix)
#   - the SDK's x64 WebView2Loader.dll in TITANIA_TEST_WEBVIEW2_LOADER
# and bwrap, a compositor (WAYLAND_DISPLAY) and DXVK in TITANIA_DLL_PATH. SKIP without them.
# sh tests/sandbox.sh -w "$PWD/build" sh tests/webview2_sandbox.sh <build-dir>; prints WEBVIEW2 SANDBOX OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=${1:-build}
R=$(cd "$B" && pwd)/titania
C=${XDG_CACHE_HOME:-$HOME/.cache}/titania/redist/webview2-standalone.x64.exe
L=${TITANIA_TEST_WEBVIEW2_LOADER:-}
[ -n "$L" ] && [ -f "$L" ] || { echo "SKIP: no WebView2Loader.dll (TITANIA_TEST_WEBVIEW2_LOADER)"; exit 0; }
[ -n "$WAYLAND_DISPLAY" ] || { echo "SKIP: no compositor"; exit 0; }
( IFS=:; for d in $TITANIA_DLL_PATH; do [ -f "$d/d3d11.dll" ] && exit 0; done; exit 1 ) || { echo "SKIP: no DXVK in TITANIA_DLL_PATH"; exit 0; }
command -v bwrap >/dev/null && bwrap --dev-bind / / --unshare-net true 2>/dev/null || { echo "SKIP: no bwrap --unshare-net (the test runs without network)"; exit 0; }
NONET="bwrap --dev-bind / / --unshare-net --die-with-parent"
T=$(mktemp -d "$(cd "$B" && pwd)/webview2-sandbox.XXXXXX") || exit 1
# (the browser's last children may still be closing their files when the host exits: a second try)
trap '[ -n "$KEEP" ] || rm_prefixes "$R" "$T" 2>/dev/null || { sleep 3; rm -rf "$T"; }' EXIT
installed() { [ -n "$(ls -d "$1/drive_c/Program Files (x86)/Microsoft/EdgeWebView/Application/"*/msedgewebview2.exe 2>/dev/null)" ]; }
P=${TITANIA_TEST_WEBVIEW2_PREFIX:-}
if [ -z "$P" ] || ! installed "$P"; then
    [ -f "$C" ] || { echo "SKIP: no runtime in TITANIA_TEST_WEBVIEW2_PREFIX and none cached ($C)"; exit 0; }
    P=$T/pfx   # (never into a prefix we were given)
    TITANIA_PREFIX=$P TITANIA_VCREDIST=0 timeout 300 $NONET "$R" --install-redist webview2 >"$T/install.log" 2>&1
    installed "$P" || { echo "FAIL: the runtime did not install from the cache"; tail -5 "$T/install.log"; exit 1; }
fi
mkdir -p "$T/bin" && cp "$B/tests/webview2.exe" "$T/bin/" && cp "$L" "$T/bin/WebView2Loader.dll" || exit 1
# the sandbox's processes are what is tested: nothing may turn it off
unset WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS WEBVIEW2_BROWSER_EXECUTABLE_FOLDER
# TITANIA_UAC=1: a non-elevated host (an elevated one takes Chromium's de-elevation path through Explorer); the user
# data folder in the scratch directory (a prefix we were given stays as it was)
n=0
run() {   # a user data folder of its own each time (the last try's browser children may still be closing theirs)
    n=$((n+1)); rm -f "$T/tt.log"
    (cd "$T/bin" && TITANIA_PREFIX=$P TITANIA_VCREDIST=0 TITANIA_UAC=1 TITANIA_DEBUG=1 TITANIA_LOG="$T/tt.log" \
        TT_WEBVIEW2_UDF="Z:$T/udf$n" timeout 60 $NONET "$R" webview2.exe) >"$T/out" 2>&1
}
run
# The GPU process sometimes stops at a CHECK in msedge.dll after creating its Vulkan device, with or without the sandbox
# (docs/COMPAT.md, WebView2; more often with the sandbox: 4 runs in 10 against 1): two more tries for that failure
# (ProcessFailed kind 6) only
for retry in 1 2; do
    if ! grep -q "^WEBVIEW2 OK" "$T/out" && grep -q "failed after .* (kind 6)" "$T/out"; then echo "(GPU process failure, retried)"; run; fi
done
grep -v "^\[" "$T/out" | head -20
# the sandbox was on: renderers started with a restricted token at Low or Untrusted integrity, none with --no-sandbox
sb=$(grep -a "CreateProcessAsUser: a restricted token, integrity 0x\(0\|1000\):.*--type=renderer" "$T/tt.log" | grep -vc -- "--no-sandbox")
echo "renderers started as sandbox targets: $sb"
if grep -aq -- "--no-sandbox" "$T/tt.log"; then echo "FAIL: a process was started with --no-sandbox"; exit 1; fi
[ "$sb" -ge 1 ] || { echo "FAIL: no renderer was started as a sandbox target"; exit 1; }
grep -q "^WEBVIEW2 OK" "$T/out" && echo "WEBVIEW2 SANDBOX OK"

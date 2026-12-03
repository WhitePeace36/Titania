#!/bin/sh
# .github/workflows/tests.yml: build (mode build) or run the full suite (mode check) of one architecture (x64 or
# i386) as the user "ci", the suite on a private headless Weston, PipeWire and lavapipe (tests/run_tests.sh starts
# them). TITANIA_CI=1 applies tests/ci_skip.list. The suite's whole output: build*/test-logs/run.log, which
# tests/ci_annotate.py turns into annotations; mode check always exits 0 (the annotate steps judge).
set -u
M=$1 A=$2; W=$PWD
if [ "$A" = i386 ]; then B=build32 AR=ARCH=i386 DLL=$W/deps/dxvk/x32:$W/deps/vkd3d-proton/x86
else B=build AR= DLL=$W/deps/dxvk/x64:$W/deps/vkd3d-proton/x64; fi
R=/tmp/ci-run H=/home/ci
mkdir -p "$R/run" "$R/tmp" "$H/.cache/titania/redist" "$H/.ccache"; chmod 700 "$R/run"
[ -d "$W/.redist" ] && cp -f "$W"/.redist/* "$H/.cache/titania/redist/" 2>/dev/null
[ -d "$W/.ccache" ] && [ ! -e "$H/.ccache/.restored" ] && cp -a "$W"/.ccache/. "$H/.ccache/" && touch "$H/.ccache/.restored"
chown -R ci:ci "$R" "$H" "$W"
u() { runuser -u ci -- env -i PATH=/usr/lib/ccache/bin:/usr/bin HOME="$H" USER=ci LANG=C.UTF-8 XDG_RUNTIME_DIR="$R/run" \
    TMPDIR="$R/tmp" CCACHE_DIR="$H/.ccache" CCACHE_MAXSIZE=2G "$@"; }
if [ "$M" = build ]; then
    # both architectures, as on a desktop: each suite starts the other's programs (SysWOW64 netsh, 32-bit custom actions,
    # 64-bit msiexec/explorer/schtasks) and test programs (build32/tests/process.exe)
    u sh -c "cd '$W' && make -j4 runtime test-bins && make -j4 ARCH=i386 runtime test-bins" >"$R/build-$A.log" 2>&1; rc=$?
    u ccache -s | grep -E 'Hits|Misses' | tr -s ' ' | tr '\n' ' '; echo
    rm -rf "$W/.ccache"; cp -a "$H/.ccache" "$W/.ccache"   # for the cache step
    if [ $rc -ne 0 ]; then
        e=$(LC_ALL=C grep -m1 -E 'error|Error [0-9]' "$R/build-$A.log" | cut -c1-300 | sed 's/%/%25/g')
        tail -60 "$R/build-$A.log"; echo "::error title=build $A::${e:-make failed (rc=$rc)}"; exit 1
    fi
    exit 0
fi
k() { cat "/proc/sys/kernel/$1" 2>/dev/null || echo -; }
echo "::notice title=$A runner::kernel $(uname -r), ptrace_scope $(k yama/ptrace_scope), perf_event_paranoid $(k perf_event_paranoid), apparmor userns $(k apparmor_restrict_unprivileged_userns), wmem_default $(cat /proc/sys/net/core/wmem_default)"
echo "::notice title=$A nofile::$(u sh -c 'echo $(ulimit -n):$(ulimit -Hn)')"   # TEMP
u sh -c "ulimit -n \$(ulimit -Hn); exec \"\$@\"" sh env TITANIA_CI=1 TITANIA_CI_REDISTS="${CI_REDISTS:-0}" TITANIA_TEST_WESTON=1 TITANIA_DLL_PATH="$DLL" \
    sh -c "cd '$W' && make $AR check QUIET=1" >"$R/console-$A.log" 2>&1
echo "make check $A rc=$?"; tail -3 "$R/console-$A.log"
[ -f "$W/$B/test-logs/run.log" ] || { echo "no $B/test-logs/run.log"; tail -40 "$R/console-$A.log"; }
mkdir -p "$W/.redist"; cp -f "$H"/.cache/titania/redist/* "$W/.redist/" 2>/dev/null   # for the cache step (CI_REDISTS=1)
exit 0

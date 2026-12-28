#!/bin/sh
# The install of Microsoft runtimes a program needs before it starts (src/redist.cpp, tt_redist_start) and its window
# (src/redist_ui.cpp), without network and without a compositor: the stand-in installers of tests/vcredist.sh
# (tests/vcredist_fake.c signed under a test root) behind file:// URLs. Covers the CLI preinstall, the stderr lines
# of a headless start, the window's states (TITANIA_REDIST_UI=1 shows it on headless windows; the test hooks
# trace what it shows and press its buttons), a cached installer offline, an offline failure with Retry and
# Cancel, a recent failure shown with Retry, the blocking trigger of vcruntime140 (no builtin any more), LoadLibrary of
# a DLL needing it (window, Cancel: 126, Retry, headless, two threads) and waiting for a running background install.
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/redist_ui.sh [build-dir [CASE...]] (no case: all).
# Prints REDIST UI OK.
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
CASES="cli start win offline offline2 offline3 cached fresh fresh2 load plug plugc plugh two two2 two3 attach1 attach2 attach3 stale lock die nowl sxsdll bad"
B=${1:-build}; [ $# = 0 ] || shift
R=$(cd "$B" && pwd)/titania
command -v openssl >/dev/null || { echo "REDIST UI SKIP: no openssl command"; exit 0; }
[ -f "$B/tests/redist_vc140/redist_vc140.exe" ] || { echo "FAIL: no redist_vc140.exe (make test-bins)"; exit 1; }
T=$(mktemp -d "$(cd "$B" && pwd)/redist-ui-test.XXXXXX") || exit 1   # scratch prefixes under the build directory
trap 'rm_prefixes "$R" "$T"' EXIT
fails=0
ck() { if eval "$2"; then :; else echo "FAIL: $1"; fails=$((fails+1)); fi; }
make_fixtures() { python3 -I tests/authenticode_sign.py "$B/tests/vcredist_fake.exe" "$S/good.exe" --ca "$S/ca"; }
fixtures "$B/tests/vcredist_fake.exe" tests/authenticode_sign.py
export TITANIA_VCREDIST_TEST_ROOT=$S/ca/root.pem TITANIA_TEST_HOOKS=1 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0
unset TITANIA_VCREDIST TITANIA_PREFIX TITANIA_REDIST_UI WAYLAND_SOCKET
# headless: a display name with no socket; unset would mean wayland-0 in the session runtime dir (libwayland)
WAYLAND_DISPLAY=titania-none-$$; export WAYLAND_DISPLAY
mkdir -p "$T/nowine"; export TITANIA_WINE_DLLS=$T/nowine   # no system Wine's d3dx9 in the way
export VCFAKE_DLL="Z:$(printf %s "$(cd "$B" && pwd)/tests/redist_fix/redist_fix_dx.dll" | tr / '\\')"
urls() {  # vc2015 and directx from $S/$1
    export TITANIA_REDIST_URL_VC2015_X64="file://$S/$1" TITANIA_REDIST_URL_VC2015_X86="file://$S/$1" \
           TITANIA_REDIST_URL_DIRECTX_X86="file://$S/$1" TITANIA_REDIST_SHA256_DIRECTX_X86=-
}
HOSTS=; oldp() { old_prefix "$1" $HOSTS; }   # a prefix from before: no new-prefix install. With HOSTS=1 beside the service hosts, as for the user
# go SECONDS [COND]: the stand-in installers of $P end SECONDS after the first of them has started and COND holds (redist_load.exe --two,
# --late and --lock let them end by themselves, with the file C:\go.txt)
until_go() { export VCFAKE_SLEEP=30000 VCFAKE_UNTIL='C:\go.txt'; }
go() { until_go; (await '[ -s "$P/drive_c/vcfake_x64.txt" ]'; [ -z "$2" ] || await "$2"; sleep $1; : >"$P/drive_c/go.txt") & }
lstate() { grep -q "^state=$3\$" "$1/$([ "$2" = vc2015 ] && echo vcredist || echo "redist-$2").state" 2>/dev/null; }
aged() { sed -i "s/^time=.*/time=$(( $(date +%s) - 120 ))/" "$1"; }   # a failure older than the headless retry's minute
VV="Z:$(printf %s "$(cd "$B" && pwd)/tests/redist_vc140/rvvc.dll" | tr / '\\')"
rl() { _p=$1; shift; out=$(cd "$B/tests" && TITANIA_PREFIX=$_p "$R" redist_load.exe "$@" 2>"$T/err" | tr -d "\r"); }   # the program writes CRLF
# each case has prefixes and a cache of its own
cache() { export XDG_CACHE_HOME=$T/cache; C=$XDG_CACHE_HOME/titania/redist; }
prog() { _p=$1; shift; (cd "$B/tests/redist_vc140" && TITANIA_PREFIX=$_p "$R" redist_vc140.exe >"$T/out" 2>"$T/err"); }

cli() { cache
# the CLI preinstall: TITANIA_PREFIX names the prefix, one stderr line per step
urls good.exe; P=$T/cli; oldp "$P"
TITANIA_PREFIX=$P "$R" --install-redist vc2015,directx >"$T/out" 2>"$T/err"; rc=$?
ck "--install-redist vc2015,directx installs into TITANIA_PREFIX" '[ $rc -eq 0 ] && lstate "$P" vc2015 installed && lstate "$P" directx installed || { cat "$T/err"; false; }'
ck "...one line per step: download, its size, the signature check, install, installed" 'grep -q "^x64: downloading file://" "$T/err" && grep -q "^x64: downloaded [0-9.]* of [0-9.]* MiB in" "$T/err" &&
    grep -q "^x86: checking the checksum and the signature" "$T/err" && grep -q "^x64: installing (" "$T/err" && grep -q "^x86: installed " "$T/err" &&
    ! grep -q "#" "$T/err" && ! grep -q "$(printf "\r")" "$T/err"'
ck "...nothing on stdout" '[ ! -s "$T/out" ]'
}

start() { cache; urls good.exe; HOSTS=1
# a headless start: the program waits for both runtimes (vcruntime140 itself, d3dx9_43 through its DLL), stderr mode
P=$T/start; oldp "$P"
prog "$P"
ck "a start without a compositor: vc2015 and directx install first (stderr), then the program runs on the installed DLLs" 'grep -q "REDIST VC140 OK" "$T/out" &&
    grep -q "vcruntime140.dll is not in this prefix: installing Microsoft.s Visual C++ runtime now" "$T/err" && grep -q "d3dx9_43.dll is not in this prefix: installing Microsoft.s DirectX End-User Runtime (June 2010) now" "$T/err" &&
    lstate "$P" vc2015 installed && lstate "$P" directx installed || { cat "$T/err" "$T/out"; false; }'
ck "...in one run (one --install-redist for both)" '[ "$(grep -c "for $P" "$T/err")" -eq 2 ] && ! grep -q "ui:" "$T/err"'
prog "$P"
ck "the next start installs nothing" 'grep -q "REDIST VC140 OK" "$T/out" && ! grep -q "installing" "$T/err"'
}

win() { cache; urls good.exe
# the window (headless windows, traced): both rows, the steps, done, the program starts
rm -rf "$C"; P=$T/win; oldp "$P"
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 prog "$P"
ck "the window: one window lists both, then the program starts" 'grep -q "REDIST VC140 OK" "$T/out" && grep -q "^ui: Microsoft Visual C++ 2015-2022 runtime (x64, x86)$" "$T/err" &&
    grep -q "^ui: Microsoft DirectX End-User Runtime (June 2010) (x64, x86)$" "$T/err" && grep -q "^ui: result 0$" "$T/err" || { cat "$T/err"; false; }'
ck "...it shows the download, the signature check, the install and the end" 'grep -q "^ui: Downloading (x64): " "$T/err" && grep -q "^ui: Checking the checksum and Microsoft.s signature (x86)$" "$T/err" &&
    grep -q "^ui: Installing (x64)" "$T/err" && grep -q "^ui: Installed (x64 14.99.12345, x86 14.99.12345)$" "$T/err" && grep -q "^ui: Overall: 100%$" "$T/err" &&
    grep -q "^ui: Done: starting redist_vc140.exe$" "$T/err" && grep -q "^ui: redist_vc140.exe needs these Microsoft components:$" "$T/err" || { cat "$T/err"; false; }'
ck "...and its header says what it is for" 'grep -q "a window shows the progress" "$T/err"'
}

offline() { cache
# offline, nothing cached: the window shows why; Retry tries again (and fails again), Cancel: the program does not start
# Use a deterministically long prefix name so row 0 wraps past 2 lines (> 30 px) even on short build paths.
rm -rf "$C"; urls missing.exe; P=$T/offline-prefix-long-enough-to-wrap-the-retry-command-beyond-two-lines; oldp "$P"
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 TITANIA_REDIST_UI_ANSWER=retry,cancel prog "$P"; rc=$?
ck "offline without a cached installer: the reason, Retry, then Cancel: the program does not start" '! grep -q "REDIST VC140" "$T/out" && [ $rc -ne 0 ] &&
    grep -q "^ui: Failed: the download failed (offline? curl exit code 37) and no installer of it is cached. Retry, or later: titania --install-vcredist $P$" "$T/err" &&
    [ "$(grep -c "^ui: asking: Retry or Cancel$" "$T/err")" -eq 2 ] && grep -q "^ui: retry$" "$T/err" && grep -q "^ui: result 1$" "$T/err" &&
    grep -q "the runtimes were not installed" "$T/err" && grep -q "cannot load dependency vcruntime140.dll" "$T/err" || { cat "$T/err"; false; }'
ck "...the long reason with the retry command gets a status row tall enough for all its lines (bug: clipped at 30 px)" '[ "$(grep "^ui: layout:" "$T/err" | tail -n 1 | cut -d" " -f3)" -gt 30 ] || { grep "^ui: layout:" "$T/err"; false; }'
LP=$T/single-word-prefix-wider-than-514px-without-spaces-012345678901234567890123456789012345678901234567890123456789
mkdir -p "$LP"
TITANIA_PREFIX=$LP TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 TITANIA_REDIST_UI_ANSWER=cancel \
    "$R" --redist-ui --for redist_vc140.exe --failed vc2015 "the download failed (offline? curl exit code 37) and no installer of it is cached" vc2015 "$LP" >"$T/out2" 2>"$T/err2"
ck "...a single-word prefix wider than the status row wraps mid-path (SS_EDITCONTROL -> DT_EDITCONTROL)" '[ "$(grep "^ui: layout:" "$T/err2" | tail -n 1 | cut -d" " -f3)" -gt 41 ] || { grep "^ui: layout:" "$T/err2"; false; }'
ck "...Retry ran the install again; foreground attempts leave the background retry budget alone (review 267 L3)" 'grep -q "^attempts=0$" "$P/vcredist.state" && lstate "$P" vc2015 failed'
# that failure is recent: the next start does not try on its own, the window shows the failure with Retry; now the
# installer is reachable again and Retry installs it
urls good.exe
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 TITANIA_REDIST_UI_ANSWER=retry prog "$P"
ck "a recent failure at the next start: shown with Retry, Retry installs, the program starts" 'grep -q "REDIST VC140 OK" "$T/out" &&
    grep -q "^ui: Failed: the download failed" "$T/err" && grep -q "^ui: retry$" "$T/err" && lstate "$P" vc2015 installed && grep -q "^attempts=0$" "$P/vcredist.state" || { cat "$T/err"; false; }'
}

offline2() { cache
# headless, the same recent failure: the reason and the retry command, the program does not start
rm -rf "$C"; P=$T/offline2; oldp "$P"; urls missing.exe
prog "$P"; rc=$?
ck "headless, offline: the failure on stderr, the program does not start" '! grep -q "REDIST VC140" "$T/out" && grep -q "was not installed: the download failed (offline?" "$T/err" &&
    grep -q "cannot load dependency vcruntime140.dll" "$T/err"'
ck "...its exit status is STATUS_DLL_NOT_FOUND (0xC0000135; the low byte here), as on Windows (review 120 L2)" '[ $rc -eq 53 ]'
urls good.exe; TITANIA_LOG=$T/tlog prog "$P"
# review 267 M1: not again in every process of a launcher chain or restart loop
ck "...the next start within a minute does not install again: the reason and the retry command, it does not start" '! grep -q "REDIST VC140" "$T/out" &&
    grep -q "could not be installed into this prefix earlier: the download failed .*(retry: titania --install-vcredist $P); the program does not start" "$T/err" &&
    ! grep -q "trying again now" "$T/err" && ! grep -q "for $P$" "$T/err" && lstate "$P" vc2015 failed || { cat "$T/err"; false; }'
ck "...and with TITANIA_LOG (PROTON_LOG under Steam) the log says so too" 'grep -q "redist: the Microsoft Visual C++ runtime could not be installed into this prefix earlier" "$T/tlog"'
aged "$P/vcredist.state"; aged "$P/redist-directx.state"; prog "$P"
ck "...a minute later the start needs it now: tried again whatever the day limit (that is for background retries), the program starts" 'grep -q "REDIST VC140 OK" "$T/out" &&
    grep -q "could not be installed into this prefix earlier (the download failed .*): trying again now" "$T/err" && grep -q "^attempts=0$" "$P/vcredist.state" &&
    lstate "$P" vc2015 installed || { cat "$T/err"; false; }'
}

offline3() { cache; urls good.exe
# a failure whose background attempts are used up: headless says it only
P=$T/offline3; oldp "$P"; printf 'state=failed\ntime=%s\nattempts=5\nreason=x\n' "$(( $(date +%s) - 120 ))" >"$P/vcredist.state"
prog "$P"
ck "...with the five background attempts used up, a headless start does not try again" '! grep -q "REDIST VC140" "$T/out" && grep -q "could not be installed into this prefix earlier: x (retry: " "$T/err" &&
    ! grep -q "trying again now" "$T/err" && lstate "$P" vc2015 failed || { cat "$T/err"; false; }'
}

cached() { cache
# offline with the installers cached: the cache serves
urls good.exe; oldp "$T/seed"; TITANIA_PREFIX=$T/seed "$R" --install-redist vc2015,directx >/dev/null 2>&1   # fills the cache
P=$T/cached; oldp "$P"; urls missing.exe
sed -i 's/^checked=.*/checked=1000/' "$C"/*.meta 2>/dev/null   # old: a re-check would ask the network (which fails)
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 prog "$P"
ck "offline with cached installers: installed from the cache, the program starts" 'grep -q "REDIST VC140 OK" "$T/out" && grep -q "^ui: Downloaded before (x64): checking it$" "$T/err" &&
    lstate "$P" vc2015 installed && lstate "$P" directx installed || { cat "$T/err"; false; }'
}

fresh() { cache
# a new prefix: vc2015 (installed into every new prefix) goes into the program's window when it needs it; a program that
# does not need it starts at once and the install runs in the background
urls good.exe; P=$T/fresh
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 prog "$P"
ck "a new prefix and a program that needs vc2015: one window, no background job" 'grep -q "REDIST VC140 OK" "$T/out" && ! grep -q "in the background" "$T/err" &&
    grep -q "^ui: Microsoft Visual C++ 2015-2022 runtime (x64, x86)$" "$T/err" && lstate "$P" vc2015 installed || { cat "$T/err"; false; }'
}

fresh2() { cache; urls good.exe; P=$T/fresh2
(cd "$B/tests" && TITANIA_PREFIX=$P TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 "$R" hello.exe >"$T/out" 2>"$T/err")
ck "a new prefix and a program that does not need it: it runs at once, vc2015 in the background" 'grep -q "kernel32=yes" "$T/out" &&
    grep -q "installing Microsoft.s Visual C++ runtime into this new prefix in the background" "$T/err" && ! grep -q "^ui:" "$T/err"'
i=0; while [ $i -lt 150 ] && ! lstate "$P" vc2015 installed; do sleep 0.2; i=$((i+1)); done
ck "...and the background install finishes" 'lstate "$P" vc2015 installed'
}

load() { cache; urls good.exe
# LoadLibrary of vcruntime140 by a running program: no builtin, it waits for the install (headless: stderr)
P=$T/load; oldp "$P"
out=$(cd "$B/tests" && TITANIA_PREFIX=$P "$R" redist_load.exe vcruntime140.dll redist_r 2>"$T/err")
ck "LoadLibrary(vcruntime140.dll) waits for the install and loads the installed file" 'printf "%s" "$out" | grep -qi "^LOADED vcruntime140.dll native C:.windows.system32.vcruntime140.dll" &&
    printf "%s" "$out" | grep -q "redist_r=100" && lstate "$P" vc2015 installed || { cat "$T/err"; printf "%s\n" "$out"; false; }'
P=$T/load2; oldp "$P"
out=$(cd "$B/tests" && TITANIA_PREFIX=$P TITANIA_VCREDIST=0 "$R" redist_load.exe vcruntime140.dll 2>"$T/err")
ck "TITANIA_VCREDIST=0: LoadLibrary(vcruntime140.dll) fails (no builtin any more)" 'printf "%s" "$out" | grep -q "^FAILED vcruntime140.dll 126" && [ ! -e "$P/vcredist.state" ]'
}

plug() { cache
# a running program's LoadLibrary of a DLL whose static imports need a runtime (bug: BattleBit's opus.dll, which imports
# vcruntime140.dll, failed with 126), in a prefix without state files: the window shows, the load waits, then succeeds
rm -rf "$C"; urls good.exe; P=$T/plug; oldp "$P"
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 rl "$P" "$VV" rvdep_x
ck "LoadLibrary of a DLL importing vcruntime140.dll: the window, then the load succeeds" 'printf "%s" "$out" | grep -q "^LOADED .*rvvc.dll native" && printf "%s" "$out" | grep -q "^rvdep_x=100$" &&
    grep -q "^ui: Microsoft Visual C++ 2015-2022 runtime (x64, x86)$" "$T/err" && grep -q "^ui: result 0$" "$T/err" && lstate "$P" vc2015 installed || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

plugc() { cache
# offline: the install fails, Cancel: the load fails with 126 (what the missing DLL gives); a second load of it in the
# process fails at once, without a second window
rm -rf "$C"; urls missing.exe; P=$T/plugc; oldp "$P"
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 TITANIA_REDIST_UI_ANSWER=cancel rl "$P" "$VV|$VV"
ck "LoadLibrary, the install fails, Cancel: ERROR_MOD_NOT_FOUND (126), once per process" 'printf "%s" "$out" | grep -q "^FAILED .*rvvc.dll$" && printf "%s" "$out" | grep -q "^FAILED .*rvvc.dll 126$" &&
    [ "$(grep -c "^ui: result" "$T/err")" -eq 1 ] && grep -q "^ui: result 1$" "$T/err" && grep -q "does not load (error 126" "$T/err" && lstate "$P" vc2015 failed || { cat "$T/err"; printf "%s\n" "$out"; false; }'
# that failure is recent: a later load shows it with Retry (the day limit holds for background retries only); Retry
# installs, the load succeeds
urls good.exe
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 TITANIA_REDIST_UI_ANSWER=retry rl "$P" "$VV" rvdep_x
ck "LoadLibrary after a recent failure: the window with Retry, Retry installs, the load succeeds" 'printf "%s" "$out" | grep -q "^rvdep_x=100$" && grep -q "^ui: Failed: the download failed" "$T/err" &&
    grep -q "^ui: retry$" "$T/err" && lstate "$P" vc2015 installed || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

plugh() { cache
# headless, the same: the load tries again now, on stderr
rm -rf "$C"; urls missing.exe; P=$T/plugh; oldp "$P"
rl "$P" "$VV" rvdep_x
ck "headless LoadLibrary offline: the failure on stderr, 126" 'printf "%s" "$out" | grep -q "^FAILED .*rvvc.dll 126$" && grep -q "was not installed: the download failed" "$T/err" || { cat "$T/err"; false; }'
urls good.exe; rl "$P" "$VV" rvdep_x
ck "...a headless load within a minute: 126 at once with the reason, no install" 'printf "%s" "$out" | grep -q "^FAILED .*rvvc.dll 126$" &&
    grep -q "could not be installed into this prefix earlier: the download failed .*does not load (error 126" "$T/err" && ! grep -q "trying again now" "$T/err" || { cat "$T/err"; false; }'
aged "$P/vcredist.state"; rl "$P" "$VV" rvdep_x
ck "...a minute later a headless load tries again now and succeeds" 'printf "%s" "$out" | grep -q "^rvdep_x=100$" && grep -q "trying again now" "$T/err" && grep -q "^attempts=0$" "$P/vcredist.state" || { cat "$T/err"; false; }'
}

two() { cache
# two threads load it at the same time: one window; the other thread waits for that install and loads too
rm -rf "$C"; urls good.exe; P=$T/two; oldp "$P"
go 1.5; TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 rl "$P" --two "$VV" rvdep_x
ck "two threads need the same runtime: one window, both loads succeed" 'printf "%s" "$out" | grep -q "^TWO 100 100$" && [ "$(grep -c "^ui: result 0$" "$T/err")" -eq 1 ] || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

two2() { cache
# review 267 L2: the other thread's wait for that install is bounded (its claimer may never end it: TerminateThread)
rm -rf "$C"; urls good.exe; P=$T/two2; oldp "$P"
until_go; TITANIA_REDIST_FG_RESULT_WAIT=1 rl "$P" --two "$VV" rvdep_x
ck "...the waiting thread gives up after its bound: 126, the other thread's load succeeds" 'printf "%s" "$out" | grep -Eq "^TWO (100 2126|2126 100)$" || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

two3() { cache
# review 276 M1: a claim whose thread still installs is not abandoned after that bound: a later load waits for it too
rm -rf "$C"; urls good.exe; P=$T/two3; oldp "$P"
until_go; TITANIA_REDIST_FG_RESULT_WAIT=1 rl "$P" --late "$VV" rvdep_x
ck "...a later load while the claiming thread still installs: it waits (its bound), not 126 at once" 'printf "%s" "$out" | grep -Eq "^LATE (100 2126|2126 100) 2126 slow$" || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}
# a new prefix's background install runs (its head start): a program that needs it waits for that job in its window,
# which shows the job's progress; no second install
attach() {  # $1 prefix: a new prefix whose background vc2015 job is running, held until go; $2: their exit code
    until_go; (cd "$B/tests" && env ${2:+VCFAKE_EXIT=$2} TITANIA_PREFIX=$1 "$R" hello.exe >/dev/null 2>&1)
    i=0; while [ $i -lt 100 ] && [ ! -e "$1/vcredist.progress" ]; do sleep 0.1; i=$((i+1)); done
}

attach1() { cache
rm -rf "$C"; urls good.exe; P=$T/attach; attach "$P"
go 0 'grep -q "^ui: Installing (x" "$T/err"'
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 rl "$P" "$VV" rvdep_x
ck "a background install is running: the load waits in the window, which shows the job's steps" 'printf "%s" "$out" | grep -q "^rvdep_x=100$" &&
    grep -q "^ui: Waiting for another install in this prefix$" "$T/err" && grep -q "^ui: Installing (x" "$T/err" && grep -q "^ui: result 0$" "$T/err" &&
    grep -q "is installed (.*by the install that was running)" "$T/err" || { cat "$T/err"; printf "%s\n" "$out"; false; }'
ck "...one install only (the job), its progress file removed" '[ "$(grep -c -- "---- background install" "$P/vcredist.log")" -eq 1 ] && ! grep -q -- "---- foreground install" "$P/vcredist.log" && [ ! -e "$P/vcredist.progress" ]'
}

attach2() { cache
rm -rf "$C"; urls good.exe; P=$T/attach2; alone "$P"; attach "$P"
go 0 'grep -q "(the background install)$" "$T/err"'
rl "$P" "$VV" rvdep_x
ck "...headless: the job's steps on stderr, then the load succeeds" 'printf "%s" "$out" | grep -q "^rvdep_x=100$" && grep -q "(the background install)$" "$T/err" &&
    ! grep -q -- "---- foreground install" "$P/vcredist.log" || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

attach3() { cache
# review 267 R1: the job a headless load waits for fails: the load takes that failure, no second install
rm -rf "$C"; urls good.exe; P=$T/attachfail; alone "$P"; attach "$P" 1603
go 0 'grep -q "waits for the runtime install that is running" "$T/err"'
rl "$P" "$VV" rvdep_x
ck "...headless: a job that fails while the load waits: that failure, 126, no foreground install" 'printf "%s" "$out" | grep -q "^FAILED .*rvvc.dll 126$" &&
    grep -q "was not installed (by the install that was running): x64 installer failed with exit code 1603" "$T/err" && ! grep -q -- "---- foreground install" "$P/vcredist.log" || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

stale() { cache
# review 267 L1: a killed job's progress file is left behind; another install holds the lock (no progress file of its
# own): the waiting load does not show the dead job's steps as that install's
rm -rf "$C"; urls good.exe; P=$T/stale; oldp "$P"
printf 'step\tvc2015\tx64\tinstall\tstale step of a killed job\n' >"$P/vcredist.progress"
flock "$P/vcredist.lock" sh -c 'echo held >"$1"; i=0; until grep -qs "waits for the runtime" "$2" || [ $i -ge 600 ]; do sleep 0.1; i=$((i+1)); done; sleep 1.5' sh "$T/held" "$T/err" & lpid=$!
while [ ! -s "$T/held" ]; do sleep 0.05; done; rl "$P" "$VV" rvdep_x; wait $lpid
ck "...a killed job's stale progress file is not forwarded" 'printf "%s" "$out" | grep -q "^rvdep_x=100$" && grep -q "waits for the runtime install that is running" "$T/err" &&
    ! grep -q "stale step of a killed job" "$T/err" || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

lock() { cache
# a running program's LoadLibrary waits for the install with the loader free: another thread starts (DLL_THREAD_ATTACH
# takes the loader lock) and loads a DLL meanwhile (review 120 H1: they waited for the whole install)
rm -rf "$C"; urls good.exe; P=$T/lock; oldp "$P"
until_go; out=$(cd "$B/tests" && TITANIA_PREFIX=$P "$R" redist_load.exe --lock vcruntime140.dll 2>"$T/err")
ck "LoadLibrary waiting for an install: other threads start and load meanwhile" 'printf "%s" "$out" | grep -q "^LOCK OK" && lstate "$P" vc2015 installed || { cat "$T/err"; printf "%s\n" "$out"; false; }'
}

die() { cache
# the window dies while an installer runs: the install goes on (its event pipe is gone: no SIGPIPE) and keeps the prefix
# lock until it is done; the program's process installs on stderr instead, waiting for that install (review 120 H2, M1)
rm -rf "$C"; urls good.exe; P=$T/die; oldp "$P"
go 0 'grep -q "waits for the runtime install that is running" "$T/err"'
TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_DIE=1 prog "$P"
ck "the window dies mid-install: the install finishes holding the prefix lock, the program starts" 'grep -q "REDIST VC140 OK" "$T/out" &&
    grep -q "the install window could not be shown (137): the install goes on here" "$T/err" && grep -q "waits for the runtime install that is running" "$T/err" &&
    lstate "$P" vc2015 installed && lstate "$P" directx installed || { cat "$T/err"; false; }'
}

nowl() { cache
# a compositor socket that refuses the connection: the window would be headless, nobody would see it; the program's
# process installs on stderr instead (review 120 M1)
rm -rf "$C"; urls good.exe; P=$T/nowl; oldp "$P"
run=$(mktemp -d) && python3 -I -c 'import socket, sys; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.close()' "$run/wayland-dead"   # (a socket's path has 107 characters at most: not in $T)
XDG_RUNTIME_DIR=$run WAYLAND_DISPLAY=wayland-dead prog "$P"; rm -rf "$run"
ck "no compositor behind the socket: the install on stderr, the program starts" 'grep -q "REDIST VC140 OK" "$T/out" && grep -q "no Wayland compositor for the install window" "$T/err" &&
    grep -q "the install window could not be shown (3)" "$T/err" && grep -q "vcruntime140.dll is not in this prefix: installing" "$T/err" || { cat "$T/err"; false; }'
}

sxsdll() { cache
# a DLL beside the program binds msvcr90 through its own manifest to a private Microsoft.VC90.CRT folder: nothing is
# missing, nothing installs (review 120 M2: the program's manifest was applied to it and the VC++ 2008 runtime installed)
if [ -f "$B/tests/redist_sxsdll/redist_sxsdll.exe" ]; then
    ARCH=amd64; [ "$("$R" --version | grep -c i386)" -eq 1 ] && ARCH=x86
    export TITANIA_REDIST_URL_VC2008_X64="file://$S/missing.exe" TITANIA_REDIST_URL_VC2008_X86="file://$S/missing.exe"
    P=$T/sxsdll; oldp "$P"; D=$T/sxsapp; mkdir -p "$D/Microsoft.VC90.CRT"
    cp "$B/tests/redist_sxsdll/redist_sxsdll.exe" "$B/tests/redist_sxsdll/rvsxs.dll" "$D/"
    cp "$B/tests/redist_fix/redist_fix.dll" "$D/Microsoft.VC90.CRT/msvcr90.dll"
    printf '<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" name="Microsoft.VC90.CRT" version="9.0.30729.6161" processorArchitecture="%s" publicKeyToken="1fc8b3b9a1e18e3b"/><file name="msvcr90.dll"/></assembly>\n' \
        "$ARCH" >"$D/Microsoft.VC90.CRT/Microsoft.VC90.CRT.manifest"
    (cd "$D" && TITANIA_PREFIX=$P "$R" redist_sxsdll.exe >"$T/out" 2>"$T/err")
    ck "a DLL's private VC90 assembly (its own manifest): no install, the program runs on it" 'grep -q "REDIST SXSDLL OK" "$T/out" && ! grep -q "installing" "$T/err" &&
        [ ! -e "$P/redist-vc2008.state" ] || { cat "$T/err" "$T/out"; false; }'
fi
}

bad() { cache
# the window's own errors: an unknown id (the install cannot start) is a failure the window shows
P=$T/bad; oldp "$P"
TITANIA_PREFIX=$P TITANIA_REDIST_UI=1 TITANIA_REDIST_UI_TRACE=1 TITANIA_REDIST_UI_ANSWER=cancel "$R" --redist-ui nosuch "$P" >"$T/out" 2>"$T/err"; rc=$?
ck "--redist-ui with an unknown id: shown as failed, Cancel, exit code 1" '[ $rc -eq 1 ] && grep -q "^ui: Failed: Titania cannot install .nosuch.$" "$T/err" && grep -q "^ui: result 1$" "$T/err" || { cat "$T/err"; false; }'
"$R" --redist-ui >"$T/out" 2>"$T/err"; rc=$?
ck "--redist-ui without arguments: usage" '[ $rc -eq 2 ] && grep -q "usage: titania --redist-ui" "$T/err"'
}

cases "$@"
[ $fails -eq 0 ] && echo "REDIST UI OK"

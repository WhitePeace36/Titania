#!/bin/sh
# Regression tests for static wine64-preloader / wine-preloader binary identity (BattleBit 671860 stamp storm):
#   stamps  - prefix stamps (.titania-stubs-*, .titania-images-*, .titania-stage-stamp-*, .titania-images-same)
#             stay untouched (0 rewrites, identical inode/mtime/content) when launching via static wine*-preloader
#             (including 32-bit dir's wine64-preloader on x64 and bundled_ls canonicalization).
#   kill_case - --kill-prefix /proc scan recognizes processes running under static wine*-preloader (prefix_tools.cpp).
#   symbols - frame_trace own_functions() resolves Titania symbols under static wine*-preloader (util/own_symbols.h).
# Run from the repository root: sh tests/sandbox.sh -w "$PWD/build" sh tests/test_bbit_preloader_1440.sh build [CASE...].
. "$(dirname "$0")/in_sandbox.sh"
cd "$(dirname "$0")/.." || exit 1
B=$(cd "${1:-build}" && pwd) || exit 1
[ $# = 0 ] || shift
R=$B/titania
case $B in *build32) X=i386; PRE=wine-preloader; LDR=wine; BITS=32; B32= ;;
                 *) X=x64;  PRE=wine64-preloader; LDR=wine64; BITS=64; B32=$(dirname "$B")/build32 ;; esac
export TITANIA_VCREDIST=0 TITANIA_SHORTCUTS=0 TITANIA_PROTON=0 WAYLAND_DISPLAY=titania-none-$$ PIPEWIRE_REMOTE=titania-no-such-server

ck() { eval "$2" || { echo "FAIL: $_c: $1"; fails=$((fails + 1)); }; }

snap_file() {
    [ -f "$1" ] || { printf 'MISSING\n'; return 1; }
    stat -c '%i:%s:%Y:%y' "$1"
    sha256sum "$1" | awk '{print $1}'
}

stamps() {
    EMPTY=$T/home; PFX=$T/pfx; PROT=$T/proton
    mkdir -p "$EMPTY" "$PFX" "$PROT/files/lib/wine/dxvk"
    EXE=$B/tests/anticheat.exe
    PT=$PWD/tests/prctl_trace.py
    # Seed prefix with normal titania (bundled DLLs + mock Proton dir enabled so bundled_ls and proton_root are both active)
    out=$(env -u TITANIA_BUNDLED HOME="$EMPTY" TITANIA_PREFIX="$PFX" TITANIA_PROTON="$PROT" "$R" "$EXE" comm 2>"$T/seed.err" | tr -d '\r')
    ck "seed titania run succeeded" 'printf "%s" "$out" | grep -q "^ANTICHEAT OK"'

    STAMPS="$PFX/.titania-stubs-$BITS $PFX/.titania-images-$BITS $PFX/.titania-stage-stamp-$BITS"
    [ "$X" = x64 ] && STAMPS="$STAMPS $PFX/.titania-images-same"
    for f in $STAMPS; do
        name=${f##*/}
        ck "$name exists and non-empty after seed" '[ -s "$f" ]'
        snap_file "$f" >"$T/before.$name"
    done
    ck ".titania-stage-stamp-$BITS watches mock proton_root" 'grep -q "^D	$PROT/files/" "$PFX/.titania-stage-stamp-$BITS"'
    if [ -d "$PWD/deps/lsteamclient" ]; then
        ck ".titania-stage-stamp-$BITS includes bundled lsteamclient" 'grep -q "lsteamclient" "$PFX/.titania-stage-stamp-$BITS"'
        ck ".titania-stage-stamp-$BITS has no uncanonicalized /../ lsteamclient D line" '! grep -q "^D	.*/\.\./.*lsteamclient" "$PFX/.titania-stage-stamp-$BITS"'
        ck ".titania-stage-stamp-$BITS has exactly 2 lsteamclient D lines (windows + unix, no duplicates)" '[ "$(grep -c "^D	.*lsteamclient" "$PFX/.titania-stage-stamp-$BITS")" -eq 2 ]'
    fi

    # Launch via static preloader in own dir under PTRACE_SYSCALL (prctl_trace.py)
    out=$(env -u TITANIA_BUNDLED HOME="$EMPTY" TITANIA_PREFIX="$PFX" TITANIA_PROTON="$PROT" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere \
        python3 -I "$PT" "$B/$PRE" "$B/$LDR" "$EXE" comm 2>"$T/pre1.err" | tr -d '\r')
    ck "static $PRE $LDR under prctl_trace: 3 prctls and COMM anticheat.exe" \
        'printf "%s" "$out" | grep -q "^PRCTLS 15 1499557217 15$" && printf "%s" "$out" | grep -q "^COMM anticheat.exe$"'
    for f in $STAMPS; do
        name=${f##*/}
        snap_file "$f" >"$T/after1.$name"
        ck "$name unchanged after $PRE $LDR (zero rewrites)" 'cmp -s "$T/before.$name" "$T/after1.$name"'
    done

    # On x64, also test BattleBit's exact 32-bit-dir launch: build32/wine64-preloader build32/wine64
    if [ "$X" = x64 ] && [ -x "$B32/wine64-preloader" ] && [ -x "$B32/wine64" ]; then
        out=$(env -u TITANIA_BUNDLED HOME="$EMPTY" TITANIA_PREFIX="$PFX" TITANIA_PROTON="$PROT" TITANIA_ANTICHEAT=1 EAC_LAUNCHERDIR=/nowhere \
            python3 -I "$PT" "$B32/wine64-preloader" "$B32/wine64" "$EXE" comm 2>"$T/pre2.err" | tr -d '\r')
        ck "32-bit dir static wine64-preloader wine64: 3 prctls and COMM anticheat.exe" \
            'printf "%s" "$out" | grep -q "^PRCTLS 15 1499557217 15$" && printf "%s" "$out" | grep -q "^COMM anticheat.exe$"'
        for f in $STAMPS; do
            name=${f##*/}
            snap_file "$f" >"$T/after2.$name"
            ck "$name unchanged after build32/wine64-preloader (zero rewrites + canonical bundled_ls)" 'cmp -s "$T/before.$name" "$T/after2.$name"'
        done
    fi
}

start_bg() {
    _n=$1; shift
    ("$@" >"$T/$_n.out" 2>&1 & echo $! >"$T/$_n"; wait $!; echo $? >"$T/$_n.gone") 2>/dev/null &
    await "[ -s '$T/$_n' ]"
}
ended() { _i=0; until [ -s "$T/$1.gone" ] || [ $_i -ge 200 ]; do sleep 0.05; _i=$((_i + 1)); done; [ -s "$T/$1.gone" ]; }

kill_case() {
    EMPTY=$T/home; PFX=$T/pfx; RT1=$T/rt1; RT2=$T/rt2
    mkdir -p "$EMPTY" "$PFX" "$RT1" "$RT2"; chmod 700 "$RT1" "$RT2"
    old_prefix "$PFX"
    PX=$B/tests/procscope_581.exe
    # Start child via static preloader with a DIFFERENT XDG_RUNTIME_DIR so --kill-prefix MUST find it via /proc scan
    start_bg pre1 env TITANIA_BUNDLED=0 HOME="$EMPTY" TITANIA_PREFIX="$PFX" XDG_RUNTIME_DIR="$RT2" \
        "$B/$PRE" "$B/$LDR" "$PX" child
    await "[ -n \"\$(ls '$RT2'/titania-*/procs 2>/dev/null | grep -v '\\.')\" ]"
    has_b32=0
    if [ "$X" = x64 ] && [ -x "$B32/wine64-preloader" ] && [ -x "$B32/wine64" ]; then
        RT3=$T/rt3; mkdir -p "$RT3"; chmod 700 "$RT3"
        start_bg pre2 env TITANIA_BUNDLED=0 HOME="$EMPTY" TITANIA_PREFIX="$PFX" XDG_RUNTIME_DIR="$RT3" \
            "$B32/wine64-preloader" "$B32/wine64" "$PX" child
        await "[ -n \"\$(ls '$RT3'/titania-*/procs 2>/dev/null | grep -v '\\.')\" ]"
        has_b32=1
    fi
    timeout -k 2 20 env HOME="$EMPTY" XDG_RUNTIME_DIR="$RT1" "$R" --kill-prefix "$PFX" >"$T/kill.out" 2>&1
    rc=$?
    ck "--kill-prefix exited 0 and terminated $PRE child (rc=$rc)" '[ "$rc" -eq 0 ] && ended pre1'
    if [ "$has_b32" = 1 ]; then
        ck "--kill-prefix terminated build32/wine64-preloader child" 'ended pre2'
    fi
    # Clean up any survivor if test failed so EXIT trap doesn't hang
    for k in pre1 pre2; do
        [ -s "$T/$k" ] && [ ! -s "$T/$k.gone" ] && kill -9 "$(cat "$T/$k")" 2>/dev/null || true
    done
}

symbols() {
    EMPTY=$T/home; PFX=$T/pfx; mkdir -p "$EMPTY" "$PFX"
    FT=$B/tests/test_frame_trace_1440.exe
    lvp=$(ls /usr/share/vulkan/icd.d/lvp_icd*.json 2>/dev/null | paste -sd: -)
    out=$(env TITANIA_BUNDLED=0 HOME="$EMPTY" TITANIA_PREFIX="$PFX" ${lvp:+VK_DRIVER_FILES=$lvp} \
        TITANIA_STRICT=1 TITANIA_FRAME_TRACE=1 "$B/$PRE" "$B/$LDR" "$FT" where 2>&1 | tr -d '\r')
    case $out in *"FRAME_TRACE SKIP"*) echo "  (skipped: no Vulkan device)"; return 0 ;; esac
    ck "test_frame_trace_1440 where succeeded under static $PRE" 'printf "%s\n" "$out" | grep -q "^FRAME_TRACE OK "'
    ck "kernel did not refuse perf_event_open under static $PRE" '! printf "%s\n" "$out" | grep -q "the kernel refuses perf_event_open ("'
    in='" from [0-9.]* to [0-9.]* ms into the frame of [0-9.]* ms ([0-9][0-9.]* ms on the CPU) was in: '
    ck "own_functions() resolved Titania symbol tt_CompareStringOrdinal under static $PRE" \
        'printf "%s\n" "$out" | grep -q "\"InTitania${in}Titania [1-9][0-9]* % (tt_CompareStringOrdinal [1-9][0-9]* %"'
}

fails=0
T=$(mktemp -d /tmp/tt-bbit-pre-XXXXXX) || exit 1
trap 'rm_prefixes "$R" "$T"' EXIT
CASES="stamps kill_case symbols"
cases "$@"
[ "$fails" -eq 0 ] && echo "BBIT PRELOADER OK"
exit $((fails > 0))

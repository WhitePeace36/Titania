#!/bin/sh
# Runs the compatibility corpus (real Windows programs, see docs/COMPAT.md) under Titania on a private
# headless Weston and classifies how far each got.
#
#   gen/corpus.sh [run-name]          logs to $CORPUS/logs/<run-name>, table to <run-name>/results.tsv
#   TITANIA=path/to/titania           the runtime (default: build/titania of this tree)
#   TITANIA32=path/to/titania         the 32-bit runtime (default: build32/titania), for 32-bit programs
#   CORPUS=dir                        corpus root (default ~/Projects/titania-games/corpus)
#   GAMES=dir                         other test programs (default ~/Projects/titania-games)
#   TITANIA_DLL_PATH=...              DXVK/VKD3D-Proton (default: the x64 builds in ~/Projects/titania-deps)
#   TITANIA_PREFIX=dir                needed: a copy of the prefix with the programs, never the default one
#   T=seconds                         time per program (default 30); ONLY="a b" runs a subset
#
# Status per program: "exits cleanly" (exit 0), "renders" (a frame was presented: Titania's
# milestones for GDI/OpenGL, DXVK/VKD3D-Proton's presenter for Direct3D), "window shown", "runs, no
# window" (killed at the time limit), "exit N" or "crash" (unhandled exception). The first
# unimplemented import that was called and the first error line are recorded as the first failure.
# The programs run in a sandbox: / is read-only but for that prefix and the logs; no network, session bus or sound server; the
# Weston socket is private (tt-corpus).
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TT=${TITANIA:-$ROOT/build/titania}
TT32=${TITANIA32:-$ROOT/build32/titania}
CORPUS=${CORPUS:-$HOME/Projects/titania-games/corpus}
GAMES=${GAMES:-$HOME/Projects/titania-games}
DEPS=$HOME/Projects/titania-deps
export TITANIA_DLL_PATH=${TITANIA_DLL_PATH-$DEPS/dxvk-3.2-x64/x64:$DEPS/vkd3d-dl/vkd3d-proton-3.1/x64}
L=$CORPUS/logs/${1:-run}
if [ -z "$TT_CORPUS_BOX" ]; then
    case ${1:-run} in -*|.*|*/*) echo "usage: TITANIA_PREFIX=dir gen/corpus.sh [run-name]   (see the head of this file)" >&2; exit 2 ;; esac
    P=$(realpath -e -- "${TITANIA_PREFIX:-/nonexistent}" 2>/dev/null)
    # never the user's own prefix, whatever HOME says and whatever path leads there, nor a folder it is in
    h=$(getent passwd "$(id -u)" | cut -d: -f6); [ -n "$h" ] || { echo "corpus.sh: getent passwd knows no home directory for uid $(id -u), so the default prefix is not known" >&2; exit 2; }
    for d in "$HOME" "$h"; do
        d=$(realpath -m -- "$d/.local/share/titania/default")
        while [ "$P" -ef "${d:-/}" ] && P=; [ -n "$d" ]; do d=${d%/*}; done
    done
    [ -n "$P" ] && [ -d "$P/drive_c" ] ||
        { echo "corpus.sh: TITANIA_PREFIX has to name a copy of the prefix with the programs, not the default prefix" >&2; exit 2; }
    mkdir -p "$L" && L=$(realpath -- "$L") || exit 1
    exec bwrap --ro-bind / / --dev-bind /dev /dev --tmpfs /dev/shm --proc /proc $(sh "$ROOT/tests/sandbox.sh" --run "$CORPUS" "$GAMES" "$DEPS" "$TT" "$TT32") --tmpfs /tmp --perms 0700 --tmpfs /tmp/run --bind "$P" "$P" --bind "$L" "$L" --remount-ro /run \
        --unshare-net --unshare-pid --die-with-parent --setenv TT_CORPUS_BOX 1 --setenv TITANIA_PREFIX "$P" --setenv XDG_RUNTIME_DIR /tmp/run \
        --setenv DBUS_SESSION_BUS_ADDRESS unix:path=/nonexistent --setenv DBUS_SYSTEM_BUS_ADDRESS unix:path=/nonexistent \
        --setenv PIPEWIRE_REMOTE titania-no-such-server sh "$0" "$@"
fi
. "$ROOT/tests/in_sandbox.sh"
PREFIX=$TITANIA_PREFIX
PF="$PREFIX/drive_c/Program Files"
export WAYLAND_DISPLAY=tt-corpus TITANIA_MILESTONES=1 DXVK_LOG_LEVEL=info VKD3D_DEBUG=warn
# credentials the programs save stay in the prefix instead of the desktop's Secret Service (KWallet, ...)
export TITANIA_CREDENTIALS=${TITANIA_CREDENTIALS:-file}
unset DISPLAY
RT=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
WPID=
if [ ! -S "$RT/tt-corpus" ]; then
    weston --backend=headless --renderer=gl --width=1280 --height=720 --socket=tt-corpus --idle-time=0 >"$L/weston.log" 2>&1 &
    WPID=$!
    for i in $(seq 50); do [ -S "$RT/tt-corpus" ] && break; sleep 0.1; done
fi
echo hello > /tmp/titania-corpus-input.txt
printf 'program\texit\tstatus\tstubs_called\tfirst_failure\n' > "$L/results.tsv"

classify() {  # name log
    n=$1; log=$2
    ex=$(tail -1 "$log" | sed -n 's/^exit=//p')
    stubs=$(grep -c 'unimplemented: .* called' "$log")
    first=$(grep -m1 -o 'unimplemented: [^ ]* called' "$log" | sed 's/unimplemented: //; s/ called//')
    err=$(grep -vE '^exit=|^\s*$' "$log" | grep -m1 -iE 'unhandled exception|fastfail|cannot load|failed to load|not found|panicked|abort|fatal|error' | sed 's/^\([0-9.]* \)\?\[titania:[0-9]*\] //' | cut -c1-140)
    if grep -qE 'milestone: frame|Presenter: Actual swapchain|vkd3d.*swapchain|^BENCH frames=' "$log" "$log".dxvk/* 2>/dev/null; then got=renders
    elif grep -q 'milestone: window' "$log"; then got="window shown"
    else got=; fi
    if grep -q 'unhandled exception' "$log"; then st="crash${got:+ after $got}"
    elif [ "$ex" = 0 ]; then st="${got:+$got, }exits cleanly"
    elif [ "$ex" = 137 ]; then st="${got:-runs, no window}${got:+ (running)}"
    else st="${got:+$got, }exit $ex"; fi
    f=${first:+"calls $first"}; [ -z "$f" ] && f=$err
    printf '%s\t%s\t%s\t%s\t%s\n' "$n" "$ex" "$st" "$stubs" "$f" >> "$L/results.tsv"
    printf '%-12s %-26s stubs=%-3s %s\n' "$n" "$st" "$stubs" "$f"
}
r() {  # name dir runtime exe args...
    n=$1; d=$2; rt=$3; shift 3
    case " ${ONLY:-$n} " in *" $n "*) ;; *) return;; esac
    [ -d "$d" ] || { printf '%s\t-\tnot installed\t0\t%s\n' "$n" "$d" >> "$L/results.tsv"; echo "$n: not installed"; return; }
    rm -rf "$L/$n.log.dxvk"; mkdir -p "$L/$n.log.dxvk"   # DXVK's logs (the presenter shows rendering)
    ( cd "$d" && DXVK_LOG_PATH="$L/$n.log.dxvk" timeout -s KILL ${T:-30} "$rt" "$@" > "$L/$n.log" 2>&1; rc=$?; printf '\nexit=%s\n' $rc >> "$L/$n.log" ) 2>/dev/null
    classify "$n" "$L/$n.log"
}
r python     "$PF/Python314"   "$TT" python.exe -c "import sys, os, json; print('PYTHON', sys.version.split()[0], os.getcwd(), json.dumps({'ok': 1}))"
r 7zip       "$PF/7-Zip"       "$TT" 7z.exe a 'Z:\tmp\titania-corpus.7z' 'Z:\tmp\titania-corpus-input.txt'
r 7zip-list  "$PF/7-Zip"       "$TT" 7z.exe l 'Z:\tmp\titania-corpus.7z'
r 7zfm       "$PF/7-Zip"       "$TT" 7zFM.exe
r notepadpp  "$PF/Notepad++"   "$TT" notepad++.exe
r sumatra    "$PF/SumatraPDF"  "$TT" SumatraPDF-3.6.1-64.exe
r paintnet   "$PF/paint.net"   "$TT" paintdotnet.exe
r vlc        "$PF/VideoLAN"    "$TT" vlc.exe -I dummy --play-and-exit vlc://quit
r vlc-gui    "$PF/VideoLAN"    "$TT" vlc.exe
r chromium   "$PF/Chromium"    "$TT" chrome.exe --no-sandbox --headless=new --dump-dom about:blank
r stk        "$PF/SuperTuxKart/stk-code/build-x86_64/bin" "$TT" supertuxkart.exe
r chopchop   "$PF/ChopChop"    "$TT" "Chop Chop.exe"
r unityhub   "$PF/Unity Hub"   "$TT" "Unity Hub.exe" --no-sandbox
r godot-ver  "$PF/Godot"       "$TT" Godot_v4.7.2-stable_win64_console.exe --version
r godot-vk   "$GAMES/godot"    "$TT" Godot_v4.7.2-stable_win64.exe --path ../benchproj --rendering-driver vulkan -- gpu
r godot-d3d12 "$GAMES/godot"   "$TT" Godot_v4.7.2-stable_win64.exe --path ../benchproj --rendering-driver d3d12 -- gpu
r dotnet     "$GAMES/dotnet-tests/rtprobe/out" "$TT" rtprobe.exe
r heaven     "$GAMES/heaven/app/bin" "$TT32" Heaven.exe -project_name Heaven -data_path ../ -engine_config ../data/heaven_4.0.cfg -system_script heaven/unigine.cpp -video_app opengl -video_mode 3 -video_fullscreen 0 -extern_define RELEASE,LANGUAGE_EN,QUALITY_LOW,TESSELLATION_DISABLED
r 4classic-launcher "$PREFIX/drive_c/Games/4Classic" "$TT" 4Classic.exe
r 4classic-client   "$PREFIX/drive_c/Games/4Classic" "$TT" TClient.exe
rm -f /tmp/titania-corpus.7z
[ -n "$WPID" ] && { kill $WPID 2>/dev/null; wait $WPID 2>/dev/null; }
exit 0

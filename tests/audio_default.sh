#!/bin/sh
# Changes the default source of the runner's private PipeWire server around one command: a virtual
# source is added and made the default once the command touches mmdev-ready, then removed.
# Refuses any other server: the desktop's default device is never changed.
# usage: PIPEWIRE_REMOTE=/abs/private/pipewire-0 audio_default.sh COMMAND...    (cwd: the test directory)
# PIPEWIRE_REMOTE must name the private server's socket by absolute path (no runtime-dir lookup and no
# fallback to another server); anything else, or a path under /run/user or /run/pipewire: SKIP, exit 0.
. "$(dirname "$0")/in_sandbox.sh"
skip() { echo "SKIP audio_default: $1 (needs PIPEWIRE_REMOTE = absolute path of a private PipeWire socket)"; exit 0; }
case "$PIPEWIRE_REMOTE" in /*) ;; "") skip "PIPEWIRE_REMOTE unset" ;; *) skip "PIPEWIRE_REMOTE not absolute" ;; esac
[ -S "$PIPEWIRE_REMOTE" ] || skip "no socket at $PIPEWIRE_REMOTE"
real=$(readlink -f -- "$PIPEWIRE_REMOTE") || skip "cannot resolve $PIPEWIRE_REMOTE"
for r in "$PIPEWIRE_REMOTE" "$real"; do
    case "$r" in /run/user/*|/run/pipewire/*|/var/run/*) skip "$r is not a private server" ;; esac
    [ -n "$XDG_RUNTIME_DIR" ] && case "$r" in "$XDG_RUNTIME_DIR"/*) skip "$r is in the session runtime dir" ;; esac
done
export PIPEWIRE_REMOTE="$real"; unset PIPEWIRE_RUNTIME_DIR
SRC=titania_default_src_$$
rm -f mmdev-ready
node_id() { pw-cli ls Node 2>/dev/null | awk -v n="node.name = \"$1\"" '/^[ \t]*id /{ id = $2 + 0 } index($0, n) { print id; exit }'; }
(
    i=0; while [ ! -e mmdev-ready ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done
    pw-cli create-node adapter "{ factory.name = support.null-audio-sink node.name = $SRC node.description = TitaniaDefaultSrc
        media.class = Audio/Source/Virtual audio.rate = 48000 audio.position = [ FL FR ] object.linger = true }" >/dev/null 2>&1
    i=0; while [ -z "$(node_id $SRC)" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
    wpctl set-default "$(node_id $SRC)" 2>/dev/null
) & ctl=$!
"$@"; rc=$?
wait $ctl
id=$(node_id $SRC); [ -n "$id" ] && pw-cli destroy "$id" >/dev/null 2>&1
rm -f mmdev-ready
exit $rc

#!/bin/sh
# Test devices on the running PipeWire server, around one command (run with TITANIA_TEST_DEVICES=1):
#   - "TitaniaTestMic", a capture source playing a 1 kHz tone (tests/tone_feed.py through pw-cat);
#   - "TitaniaHotplug", a second source plugged in and out once the test is listening
#     (it touches audio-ready-hotplug);
#   - an external volume change of the test source to 30 % once it touches audio-ready-volume;
#   - afterwards the source must have the volume the test set through IAudioEndpointVolume (50 %).
# With --mic-only just the test source (no hotplug, no volume steps).
# Prints AUDIO DEVICES OK when the command succeeded (and the volume arrived).
# Only sources are added: a new sink would become the desktop's default sink. The sources are virtual
# null-sink nodes (Audio/Source/Virtual) in the server, left there by pw-cli (object.linger) and
# destroyed by id; the feed is a pw-cat stream linked to the source by hand. Native PipeWire tools
# only (pw-cli, pw-cat, pw-link, wpctl).
# usage: audio_devices.sh [--mic-only] COMMAND...    (cwd: the test directory)
. "$(dirname "$0")/in_sandbox.sh"
here=$(cd "$(dirname "$0")" && pwd)
# one run at a time per sound server: test runs of parallel checkouts share the server, and the tests
# find their source by its description (TitaniaTestMic) and record the default sink's output. The
# lock is the server's socket directory, which every run reaches, also sandboxed ones with a private
# XDG_RUNTIME_DIR that links the socket (bug: the lock file lived in XDG_RUNTIME_DIR, so sandboxed runs
# never waited for each other and recorded each other's tones). flock works on a directory opened read-only.
lockdir=$(readlink -f "${PIPEWIRE_RUNTIME_DIR:-${XDG_RUNTIME_DIR:-/tmp}}/${PIPEWIRE_REMOTE:-pipewire-0}" 2>/dev/null)
lockdir=${lockdir%/*}
if command -v flock >/dev/null; then
    if [ -n "$lockdir" ] && [ -d "$lockdir" ]; then exec 9<"$lockdir"; else exec 9>"${XDG_RUNTIME_DIR:-/tmp}/titania-audio-devices.lock"; fi
    flock -w 600 9
fi
full=1; [ "$1" = --mic-only ] && { full=0; shift; }
MIC=titania_test_mic_$$ HP=titania_hotplug_$$ FEED=titania_test_feed_$$
rm -f audio-ready-hotplug audio-ready-volume
# node id of a node.name (wpctl and pw-cli destroy take ids)
node_id() { pw-cli ls Node 2>/dev/null | awk -v n="node.name = \"$1\"" '/^[ \t]*id /{ id = $2 + 0 } index($0, n) { print id; exit }'; }
# a virtual source node named $1 (description $2); prints its id once registered
source_add()
{
    pw-cli create-node adapter "{ factory.name = support.null-audio-sink node.name = $1 node.description = $2
        media.class = Audio/Source/Virtual audio.rate = 48000 audio.position = [ FL FR ] object.linger = true }" >/dev/null 2>&1
    i=0; while [ -z "$(node_id "$1")" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
    node_id "$1"
}
# Sources left by a run that died: with the lock held no other run of this script is active, so every
# test source still there is stale. Only this script's own kind (Audio/Source/Virtual) is removed, by
# name pattern, not by pid: the pid may come from another pid namespace (sandboxed runs).
pw-cli ls Node 2>/dev/null | awk '/^[ \t]*id /{ id = $2 + 0; n = ""; c = "" }
    /node.name = "titania_(test_mic|hotplug)_[0-9]+"/ { n = 1 } /media.class = "Audio\/Source\/Virtual"/ { c = 1 }
    n && c { print id; n = "" }' | while read -r id; do pw-cli destroy "$id" >/dev/null 2>&1; done
micid=$(source_add $MIC TitaniaTestMic)
[ -n "$micid" ] || { echo "cannot create the test source"; exit 1; }
# the session manager may restore an earlier volume/mute for the name (WirePlumber does): start neutral
wpctl set-mute "$micid" 0 2>/dev/null; wpctl set-volume "$micid" 1.0 2>/dev/null
python3 -I "$here/tone_feed.py" 1000 300 2>/dev/null | pw-cat --playback --raw --format s16 --rate 48000 --channels 2 \
    -P "{ node.name = $FEED node.autoconnect = false }" - >/dev/null 2>&1 & feed=$!
# port by port: linking the nodes as a whole succeeded before pw-cat had its ports, linking nothing
# (bug: the test source stayed silent in about one run of four)
fed() { pw-link -l 2>/dev/null | grep -A1 "^$FEED:output_$1\$" | grep -q "|-> $MIC:input_$1\$"; }
i=0; until { fed FL || pw-link $FEED:output_FL $MIC:input_FL; } >/dev/null 2>&1 && { fed FR || pw-link $FEED:output_FR $MIC:input_FR; } >/dev/null 2>&1 \
    || [ $i -ge 50 ]; do sleep 0.1; i=$((i+1)); done
fed FL && fed FR || echo "cannot feed the test source"
trap 'kill $feed 2>/dev/null; pw-cli destroy "$micid" >/dev/null 2>&1; exit 1' INT TERM
ctl=
if [ $full = 1 ]; then
    (
        i=0; while [ ! -e audio-ready-hotplug ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done
        hp=$(source_add $HP TitaniaHotplug)
        sleep 1
        [ -n "$hp" ] && pw-cli destroy "$hp" >/dev/null 2>&1
        i=0; while [ ! -e audio-ready-volume ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done
        wpctl set-volume "$micid" 0.30 2>/dev/null
    ) & ctl=$!
fi
TITANIA_TEST_DEVICES=1 "$@"; rc=$?
volok=1
if [ -n "$ctl" ]; then
    wait $ctl
    vol=$(wpctl get-volume "$micid" 2>/dev/null)   # the desktop's (cubic) scale, like the endpoint volume
    case "$vol" in "Volume: 0.50") ;; *) volok=0; echo "server volume of the test source: $vol (expected 0.50)" ;; esac
fi
kill $feed 2>/dev/null
wpctl set-mute "$micid" 0 2>/dev/null; wpctl set-volume "$micid" 1.0 2>/dev/null   # leave a neutral state to be restored
pw-cli destroy "$micid" >/dev/null 2>&1
wait $feed 2>/dev/null
rm -f audio-ready-hotplug audio-ready-volume
[ $rc = 0 ] && [ $volok = 1 ] && echo "AUDIO DEVICES OK"
exit $rc

#!/bin/sh
# Test devices on the running PulseAudio/PipeWire server, around one command (run with
# TITANIA_TEST_DEVICES=1):
#   - "TitaniaTestMic", a capture source fed with a 1 kHz tone (tests/tone_feed.py);
#   - "TitaniaHotplug", a second source plugged in and out once the test is listening
#     (it touches audio-ready-hotplug);
#   - an external volume change of the test source to 30 % once it touches audio-ready-volume;
#   - afterwards the source must have the volume the test set through IAudioEndpointVolume (50 %).
# With --mic-only just the test source (no hotplug, no volume steps).
# Prints AUDIO DEVICES OK when the command succeeded (and the volume arrived).
# Only sources are added: a new sink would become the desktop's default sink on PipeWire.
# usage: audio_devices.sh [--mic-only] COMMAND...    (cwd: the test directory)
here=$(cd "$(dirname "$0")" && pwd)
# one run at a time on this machine: test runs of parallel checkouts share the sound server, and the
# tests find their source by its description (TitaniaTestMic) and check the default sink's output
if command -v flock >/dev/null; then exec 9>"${XDG_RUNTIME_DIR:-/tmp}/titania-audio-devices.lock"; flock -w 600 9; fi
full=1; [ "$1" = --mic-only ] && { full=0; shift; }
# the sources are named per run (other test runs may share the server): remove only those whose run is gone
pactl list short modules 2>/dev/null | sed -n 's/^\([0-9]*\).*source_name=titania_\(test_mic\|hotplug\)_\([0-9]*\) .*/\1 \3/p' | while read -r m pid; do
    kill -0 "$pid" 2>/dev/null || pactl unload-module "$m"
done
MIC=titania_test_mic_$$ HP=titania_hotplug_$$
dir=$(mktemp -d)
mkfifo "$dir/mic.fifo" "$dir/hotplug.fifo"
rm -f audio-ready-hotplug audio-ready-volume
mic=$(pactl load-module module-pipe-source source_name=$MIC file="$dir/mic.fifo" format=s16le rate=48000 channels=2 \
      source_properties=device.description=TitaniaTestMic) || { echo "cannot create the test source"; exit 1; }
# the session manager may restore an earlier volume/mute for the name (WirePlumber does): start neutral
pactl set-source-mute $MIC 0; pactl set-source-volume $MIC 100%
python3 -I "$here/tone_feed.py" "$dir/mic.fifo" 1000 120 & feed=$!
trap 'kill $feed 2>/dev/null; pactl unload-module "$mic" 2>/dev/null; rm -rf "$dir"' INT TERM
ctl=
if [ $full = 1 ]; then
    (
        i=0; while [ ! -e audio-ready-hotplug ] && [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done
        hp=$(pactl load-module module-pipe-source source_name=$HP file="$dir/hotplug.fifo" format=s16le rate=48000 channels=2 \
             source_properties=device.description=TitaniaHotplug)
        sleep 1
        [ -n "$hp" ] && pactl unload-module "$hp"
        i=0; while [ ! -e audio-ready-volume ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done
        pactl set-source-volume $MIC 30%
    ) & ctl=$!
fi
TITANIA_TEST_DEVICES=1 "$@"; rc=$?
volok=1
if [ -n "$ctl" ]; then
    wait $ctl
    vol=$(pactl get-source-volume $MIC | head -1)
    case "$vol" in *" 50% "*) ;; *) volok=0; echo "server volume of the test source: $vol (expected 50 %)" ;; esac
fi
kill $feed 2>/dev/null
pactl set-source-mute $MIC 0; pactl set-source-volume $MIC 100%   # leave a neutral state to be restored
pactl unload-module "$mic"
wait $feed 2>/dev/null
rm -rf "$dir" audio-ready-hotplug audio-ready-volume
[ $rc = 0 ] && [ $volok = 1 ] && echo "AUDIO DEVICES OK"
exit $rc

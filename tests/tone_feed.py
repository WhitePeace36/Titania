"""Writes a sine tone (s16le stereo 48 kHz, amplitude 0.5) to stdout for SECONDS: the test capture
source of tests/audio_devices.sh, played into it by pw-cat. pw-cat takes it at the graph's clock, so
the feed needs no pacing of its own (bug: a FIFO feed paced by sleeps drifted against PipeWire's
pipe source, which resampled to keep its fill level: the 1 kHz tone arrived detuned, ratio < 0.5).
usage: tone_feed.py FREQ SECONDS"""
import math, struct, sys

freq, secs = float(sys.argv[1]), float(sys.argv[2])
rate = 48000
period = rate                  # one second: whole cycles for an integer FREQ
block = b''.join(struct.pack('<hh', s, s) for s in
                 (int(0.5 * 32767 * math.sin(2 * math.pi * freq * i / rate)) for i in range(period)))
out = sys.stdout.buffer
try:
    for _ in range(int(secs)):
        out.write(block)
    out.flush()
except (BrokenPipeError, OSError):
    pass

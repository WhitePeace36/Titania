"""Feeds a sine tone (s16le stereo 48 kHz) into a FIFO in real time: the test capture source of
tests/audio_devices.sh. usage: tone_feed.py FIFO FREQ SECONDS"""
import math, os, struct, sys, time

fifo, freq, secs = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
rate, chunk = 48000, 480                       # 10 ms per write
fd = os.open(fifo, os.O_WRONLY)
t0, n = time.monotonic(), 0
try:
    while n < secs * rate:
        frames = b''.join(struct.pack('<hh', s, s) for s in
                          (int(0.5 * 32767 * math.sin(2 * math.pi * freq * (n + i) / rate)) for i in range(chunk)))
        os.write(fd, frames)                     # blocks while the pipe is full: nobody records
        n += chunk
        ahead = t0 + n / rate - time.monotonic()
        if ahead > 0:
            time.sleep(ahead)
except (BrokenPipeError, OSError):
    pass

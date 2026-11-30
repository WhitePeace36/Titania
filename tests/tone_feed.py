"""Feeds a sine tone (s16le stereo 48 kHz) into a FIFO in real time: the test capture source of
tests/audio_devices.sh. usage: tone_feed.py FIFO FREQ SECONDS

Like a live microphone the feed never waits for a reader: while nobody records (the server
suspends the source and stops reading the FIFO) chunks that do not fit are dropped. A feed that
blocked on the full pipe fell behind its clock, and PipeWire's pipe source then delivered up to
0.7 s of silence after a recording started (tests/dsound.c "1 kHz amplitude 0.000" on i386)."""
import math, os, struct, sys, time

fifo, freq, secs = sys.argv[1], float(sys.argv[2]), float(sys.argv[3])
rate, chunk = 48000, 480                       # 10 ms per write
fd = os.open(fifo, os.O_WRONLY)                # blocks until the server opened it
os.set_blocking(fd, False)
t0, n = time.monotonic(), 0
try:
    while n < secs * rate:
        frames = b''.join(struct.pack('<hh', s, s) for s in
                          (int(0.5 * 32767 * math.sin(2 * math.pi * freq * (n + i) / rate)) for i in range(chunk)))
        try:
            os.write(fd, frames)
        except BlockingIOError:                  # the pipe is full: nobody records, drop it
            pass
        n += chunk
        ahead = t0 + n / rate - time.monotonic()
        if ahead > 0:
            time.sleep(ahead)
except (BrokenPipeError, OSError):
    pass

"""Checks a raw s16le stereo 48 kHz capture for the 440 Hz test tone written by audio.exe."""
import array, math, sys
data = array.array('h', open(sys.argv[1], 'rb').read())
left = data[0::2]
best = 0.0
win = 4800  # 100 ms
for start in range(0, max(0, len(left) - win), win):
    seg = left[start:start + win]
    rms = math.sqrt(sum(x * x for x in seg) / win)
    if rms < 1000:
        continue
    # Goertzel at 440 Hz vs total energy
    k = 2 * math.cos(2 * math.pi * 440 / 48000); s1 = s2 = 0.0
    for x in seg:
        s0 = x + k * s1 - s2; s2, s1 = s1, s0
    power = s1 * s1 + s2 * s2 - k * s1 * s2
    ratio = power / (sum(x * x for x in seg) * win / 2)
    best = max(best, ratio)
print(f"captured {len(left) / 48000:.2f}s, best 440 Hz energy ratio {best:.2f}")
print("TONE OK" if best > 0.8 else "TONE MISSING")

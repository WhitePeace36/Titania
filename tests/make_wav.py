"""Writes the WAVE file tests/winmm.c plays with PlaySound (from a file and as a resource):
0.25 s of a 440 Hz tone, 8 kHz 16-bit mono. usage: make_wav.py OUT.wav"""
import math, struct, sys

rate, n = 8000, 2000
pcm = b''.join(struct.pack('<h', int(12000 * math.sin(2 * math.pi * 440 * i / rate))) for i in range(n))
fmt = struct.pack('<HHIIHH', 1, 1, rate, rate * 2, 2, 16)          # a 16-byte PCMWAVEFORMAT chunk, as many files have
riff = b'WAVE' + b'fmt ' + struct.pack('<I', len(fmt)) + fmt + b'data' + struct.pack('<I', len(pcm)) + pcm
open(sys.argv[1], 'wb').write(b'RIFF' + struct.pack('<I', len(riff)) + riff)

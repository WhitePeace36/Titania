#!/usr/bin/env python3
"""A minimal General MIDI SoundFont 2 for tests/midi.c's FluidSynth run: one preset (bank 0,
program 0) whose instrument loops a sine sample with root key 69 at exactly 440 Hz over all keys."""
import math, struct, sys

def chunk(cid, data):
    if len(data) & 1:
        data += b'\0'
    return cid + struct.pack('<I', len(data)) + data

def lst(kind, data):
    return chunk(b'LIST', kind + data)

rate, period, cycles = 44000, 100, 20          # 440 Hz: 100 samples per cycle
n = period * cycles
smpl = b''.join(struct.pack('<h', int(20000 * math.sin(2 * math.pi * i / period))) for i in range(n)) + b'\0\0' * 46

info = chunk(b'ifil', struct.pack('<HH', 2, 1)) + chunk(b'isng', b'EMU8000\0') + chunk(b'INAM', b'Titania test\0')
sdta = chunk(b'smpl', smpl)
name = lambda s: s.encode().ljust(20, b'\0')
phdr = name('Sine') + struct.pack('<HHHIII', 0, 0, 0, 0, 0, 0) + name('EOP') + struct.pack('<HHHIII', 0, 0, 1, 0, 0, 0)
pbag = struct.pack('<HH', 0, 0) + struct.pack('<HH', 1, 0)
pmod = b'\0' * 10
pgen = struct.pack('<Hh', 41, 0) + struct.pack('<Hh', 0, 0)            # instrument 0; terminal
inst = name('Sine') + struct.pack('<H', 0) + name('EOI') + struct.pack('<H', 1)
ibag = struct.pack('<HH', 0, 0) + struct.pack('<HH', 2, 0)
imod = b'\0' * 10
igen = struct.pack('<Hh', 54, 1) + struct.pack('<Hh', 53, 0) + struct.pack('<Hh', 0, 0)   # loop; sample 0; terminal
shdr = name('Sine') + struct.pack('<IIIIIBbHH', 0, n, 0, n, rate, 69, 0, 0, 1) + name('EOS') + struct.pack('<IIIIIBbHH', 0, 0, 0, 0, 0, 0, 0, 0, 0)
pdta = b''.join(chunk(c, d) for c, d in [(b'phdr', phdr), (b'pbag', pbag), (b'pmod', pmod), (b'pgen', pgen), (b'inst', inst),
                                          (b'ibag', ibag), (b'imod', imod), (b'igen', igen), (b'shdr', shdr)])
body = b'sfbk' + lst(b'INFO', info) + lst(b'sdta', sdta) + lst(b'pdta', pdta)
open(sys.argv[1], 'wb').write(b'RIFF' + struct.pack('<I', len(body)) + body)

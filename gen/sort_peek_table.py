#!/usr/bin/env python3
"""sort_peek_table.py ELF: put the linked runtime's tt_peek_table in address order, in place.

The table is what tt_peek_resume (src/kernel32_heap.cpp) searches at every hardware fault: pairs of 32-bit offsets
(faulting instruction, where to resume), each relative to its own field. The linker leaves them in link order; sorted
here, at build time, the search is binary and a start of the runtime costs nothing. `titania --check-exports` checks it.
"""
import struct
import sys

NAME = b'tt_peek_table'


def section(f):
    """(address, file offset, size) of the table"""
    f.seek(0)
    e = f.read(64)
    assert e[:4] == b'\x7fELF' and e[5] == 1, 'not a little-endian ELF file'
    if e[4] == 2:
        shoff, (size, num, stri) = struct.unpack_from('<Q', e, 0x28)[0], struct.unpack_from('<3H', e, 0x3A)
        fields = '<II4Q'
    else:
        shoff, (size, num, stri) = struct.unpack_from('<I', e, 0x20)[0], struct.unpack_from('<3H', e, 0x2E)
        fields = '<6I'
    f.seek(shoff)
    raw = f.read(size * num)
    heads = [struct.unpack_from(fields, raw, i * size) for i in range(num)]   # name, type, flags, address, offset, size
    f.seek(heads[stri][4])
    names = f.read(heads[stri][5])
    return next(h[3:] for h in heads if names.startswith(NAME + b'\0', h[0]))


def main(path):
    with open(path, 'r+b') as f:
        addr, off, size = section(f)
        assert size and size % 8 == 0, f'{NAME}: {size} bytes'
        f.seek(off)
        v = struct.unpack(f'<{size // 4}i', f.read(size))
        pairs = sorted({(addr + 4 * i + v[i], addr + 4 * i + 4 + v[i + 1]) for i in range(0, len(v), 2)})
        for a, b in zip(pairs, pairs[1:]):
            assert a[0] != b[0], f'{NAME}: two places to resume from {a[0]:#x}'
        assert len(pairs) == len(v) // 2, f'{NAME}: an entry twice'
        out = [x for i, (pc, to) in enumerate(pairs) for x in (pc - (addr + 8 * i), to - (addr + 8 * i + 4))]
        f.seek(off)
        f.write(struct.pack(f'<{len(out)}i', *out))


if __name__ == '__main__':
    main(sys.argv[1])

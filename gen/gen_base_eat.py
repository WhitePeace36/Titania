#!/usr/bin/env python3
"""gen_base_eat.py ELF: populate the linked runtime's read-only tt_base_eat section in place.

Runs ELF --check-exports with TITANIA_GEN_BASE_EAT=<tmp> to collect the exact build-time
sorted/filtered export tables, ordinal slots, forwarders, RVAs, .pdata/.reloc sizes,
and PE checksums for ntdll, kernelbase, kernel32, win32u, user32, and gdi32, then
writes the PIE-safe binary blob into the read-only ELF section tt_base_eat.
"""
import os
import struct
import subprocess
import sys
import tempfile

NAME = b'tt_base_eat'
SHF_WRITE = 1


def find_section(f):
    """Return (flags, file_offset, size) of section tt_base_eat."""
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
    heads = [struct.unpack_from(fields, raw, i * size) for i in range(num)]
    f.seek(heads[stri][4])
    names = f.read(heads[stri][5])
    return next((h[2], h[4], h[5]) for h in heads if names.startswith(NAME + b'\0', h[0]))


def main(path):
    elf = os.path.abspath(path)
    fd, tmp = tempfile.mkstemp(prefix='titania-base-eat-', suffix='.bin')
    os.close(fd)
    try:
        env = dict(os.environ)
        env['TITANIA_GEN_BASE_EAT'] = tmp
        env.setdefault('ASAN_OPTIONS', 'detect_leaks=0')
        env.setdefault('LSAN_OPTIONS', 'detect_leaks=0')
        r = subprocess.run([elf, '--check-exports'], env=env, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(f'gen_base_eat.py: {path} --check-exports failed ({r.returncode})\n')
            if r.stdout:
                sys.stderr.write(r.stdout)
            if r.stderr:
                sys.stderr.write(r.stderr)
            sys.exit(1)
        with open(tmp, 'rb') as bf:
            blob = bf.read()
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

    assert len(blob) >= 16 and blob[:4] == b'BEAT', f'invalid tt_base_eat blob ({len(blob)} bytes)'
    with open(path, 'r+b') as f:
        flags, off, sec_size = find_section(f)
        assert (flags & SHF_WRITE) == 0, f'{NAME}: section must be read-only (flags={flags:#x})'
        assert len(blob) <= sec_size, f'{NAME}: blob ({len(blob)} B) exceeds section ({sec_size} B); raise BASE_EAT_CAP'
        f.seek(off)
        f.write(blob)
        if len(blob) < sec_size:
            f.write(b'\x00' * (sec_size - len(blob)))


if __name__ == '__main__':
    main(sys.argv[1])

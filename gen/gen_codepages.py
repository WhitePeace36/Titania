#!/usr/bin/env python3
"""Windows code page tables for kernel32's MultiByteToWideChar / WideCharToMultiByte.

Source data: Microsoft's best-fit tables, "Windows Supported Code Page Data Files.zip"
(https://download.microsoft.com/download/C/F/7/CF713A5E-9FBC-4FD6-9246-275F65C0E498/
 Windows%20Supported%20Code%20Page%20Data%20Files.zip, the files Wine's tools/make_unicode uses;
the ANSI ones are also at https://www.unicode.org/Public/MAPPINGS/VENDORS/MICSFT/WindowsBestFit/).
Each file has the multibyte -> Unicode table (MBTABLE, DBCSTABLE per lead byte), the OEM glyph
variant (GLYPHTABLE, MB_USEGLYPHCHARS) and the Unicode -> multibyte table including Windows'
best-fit mappings (WCTABLE).

gen/codepages/NNN.txt keeps that data losslessly in a compact form: runs of consecutive keys on
one line ("MB 80 20ac 81 201a ..." -> "MB <first key> <value> <value> ..."), and the WCTABLE
without the entries the multibyte table implies (a Unicode character that exactly one byte
sequence decodes to maps back to it); NOWC lists the implied ones the WCTABLE leaves out.

usage:
  gen_codepages.py --import DIR      convert DIR/NNN.txt (the official files) into gen/codepages/,
                                     checking that the compact form decodes to the same tables
  gen_codepages.py --import-locales WINE/tools/make_unicode
                                     write gen/codepages/locales.txt: every locale's OEM code page
                                     (LOCALE_IDEFAULTCODEPAGE) as Windows has it, from the locale list
                                     of Wine's generator (parents and aliases resolved; 65001 for the
                                     Unicode-only locales); the ANSI code page follows from it
  gen_codepages.py OUT.inc           write the runtime tables (build time, see the Makefile)

Runtime layout (src/codepage.cpp):
  mb[256]       single bytes -> UTF-16 (lead bytes: the Unicode default char)
  glyph         mb with GLYPHTABLE applied (OEM pages), or the same pointer
  dbcs_idx      DBCS only: [lead << 2 | trail >> 6] -> 64-entry block of pool16
  over          Unicode -> code page: the runtime inverts the tables above on first use (see
                invert()) and applies these runs {first char, first code, count} on top: Windows'
                best-fit mappings and the choice between several codes for one character
Blocks are shared between code pages (the all-default blocks, ...).
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, 'codepages')

# the code pages Titania provides: every Windows ANSI and OEM code page with an official table,
# the ISO 8859 set, US-ASCII, KOI8 and Mac Roman (CP_MACCP)
PAGES = [437, 720, 737, 775, 850, 852, 855, 857, 858, 860, 861, 862, 863, 864, 865, 866, 869, 874,
         932, 936, 949, 950, 1250, 1251, 1252, 1253, 1254, 1255, 1256, 1257, 1258,
         20127, 20866, 21866, 28591, 28592, 28593, 28594, 28595, 28596, 28597, 28598, 28599,
         28603, 28605, 10000]

# CPINFOEX.CodePageName as Windows reports it (the code page number padded to six columns)
NAMES = {
    437: 'OEM - United States', 720: 'Arabic - Transparent ASMO', 737: 'OEM - Greek 437G',
    775: 'OEM - Baltic', 850: 'OEM - Multilingual Latin I', 852: 'OEM - Latin II',
    855: 'OEM - Cyrillic', 857: 'OEM - Turkish', 858: 'OEM - Multilingual Latin I + Euro',
    860: 'OEM - Portuguese', 861: 'OEM - Icelandic', 862: 'OEM - Hebrew',
    863: 'OEM - Canadian French', 864: 'OEM - Arabic', 865: 'OEM - Nordic', 866: 'OEM - Russian',
    869: 'OEM - Modern Greek', 874: 'ANSI/OEM - Thai', 932: 'ANSI/OEM - Japanese Shift-JIS',
    936: 'ANSI/OEM - Simplified Chinese GBK', 949: 'ANSI/OEM - Korean',
    950: 'ANSI/OEM - Traditional Chinese Big5', 1250: 'ANSI - Central Europe',
    1251: 'ANSI - Cyrillic', 1252: 'ANSI - Latin I', 1253: 'ANSI - Greek', 1254: 'ANSI - Turkish',
    1255: 'ANSI - Hebrew', 1256: 'ANSI - Arabic', 1257: 'ANSI - Baltic',
    1258: 'ANSI/OEM - Viet Nam', 20127: 'US-ASCII', 20866: 'Russian - KOI8',
    21866: 'Ukrainian - KOI8-U', 28591: 'ISO 8859-1 Latin I', 28592: 'ISO 8859-2 Central Europe',
    28593: 'ISO 8859-3 Latin 3', 28594: 'ISO 8859-4 Baltic', 28595: 'ISO 8859-5 Cyrillic',
    28596: 'ISO 8859-6 Arabic', 28597: 'ISO 8859-7 Greek', 28598: 'ISO 8859-8 Hebrew: Visual Ordering',
    28599: 'ISO 8859-9 Latin 5', 28603: 'ISO 8859-13 Latin 7', 28605: 'ISO 8859-15 Latin 9',
    10000: 'MAC - Roman',
}


class CP:
    def __init__(self):
        self.cp = 0
        self.maxchar = 1
        self.defmb = 0x3f
        self.defwc = 0x3f
        self.mb = {}        # byte -> wc
        self.glyph = {}     # byte -> wc
        self.ranges = []    # [(lo, hi)]
        self.dbcs = {}      # (lead << 8 | trail) -> wc
        self.wc = {}        # wc -> mb code


def num(s):
    return int(s, 16) if s.lower().startswith('0x') else int(s)


def parse_official(path):
    """the official bestfitNNN.txt / NNN.txt format"""
    c = CP()
    sect = None
    lead = None
    left = ntab = 0
    for line in open(path, encoding='latin-1'):
        line = line.split(';')[0].strip()
        if not line:
            continue
        f = line.split()
        k = f[0].upper()
        if k == 'CODEPAGE':
            c.cp = int(f[1])
        elif k == 'CPINFO':
            c.maxchar, c.defmb, c.defwc = int(f[1]), num(f[2]), num(f[3])
        elif k in ('MBTABLE', 'GLYPHTABLE', 'WCTABLE', 'DBCSRANGE'):
            sect = k
        elif k == 'DBCSTABLE':
            # the tables follow the lead bytes of the ranges in order; a range line comes before
            # its first table, so a pair outside a table's count is the next range
            sect = k
            left = int(f[1])
            leads = [b for lo, hi in c.ranges for b in range(lo, hi + 1)]
            lead = leads[ntab]
            ntab += 1
        elif k == 'ENDCODEPAGE':
            break
        else:
            a, b = num(f[0]), num(f[1])
            if sect == 'MBTABLE':
                c.mb[a] = b
            elif sect == 'GLYPHTABLE':
                c.glyph[a] = b
            elif sect == 'DBCSRANGE' or (sect == 'DBCSTABLE' and not left):
                c.ranges.append((a, b))
            elif sect == 'DBCSTABLE':
                c.dbcs[lead << 8 | a] = b
                left -= 1
            elif sect == 'WCTABLE':
                c.wc[a] = b
            else:
                raise SystemExit('%s: data outside a table: %s' % (path, line))
    return c


def implied(c):
    """wc -> mb for every Unicode character exactly one byte sequence decodes to"""
    count = {}
    for m, w in list(c.mb.items()) + list(c.dbcs.items()):
        count.setdefault(w, []).append(m)
    return {w: ms[0] for w, ms in count.items() if len(ms) == 1}


def runs(d, keyfmt, valfmt, per=16):
    out = []
    keys = sorted(d)
    i = 0
    while i < len(keys):
        j = i
        while j + 1 < len(keys) and keys[j + 1] == keys[j] + 1 and j + 1 - i < per:
            j += 1
        out.append((keys[i], [d[k] for k in keys[i:j + 1]]))
        i = j + 1
    return [(keyfmt % k) + ' ' + ' '.join(valfmt % v for v in vs) for k, vs in out]


def write_compact(c, path, src):
    imp = implied(c)
    wc = {w: m for w, m in c.wc.items() if imp.get(w) != m}
    nowc = sorted(w for w in imp if w not in c.wc)
    with open(path, 'w') as f:
        f.write('# code page %d: %s from Microsoft\'s "Windows Supported Code Page Data Files"\n' % (c.cp, src))
        f.write('# compact form, see gen/gen_codepages.py\n')
        f.write('CODEPAGE %d\nCPINFO %d %x %x\n' % (c.cp, c.maxchar, c.defmb, c.defwc))
        for l in runs(c.mb, 'MB %x', '%x'):
            f.write(l + '\n')
        for l in runs(c.glyph, 'GLYPH %x', '%x'):
            f.write(l + '\n')
        if c.ranges:
            f.write('DBCSRANGE ' + ' '.join('%x %x' % r for r in c.ranges) + '\n')
        for l in runs(c.dbcs, 'DBCS %x', '%x'):
            f.write(l + '\n')
        for l in runs(wc, 'WC %x', '%x'):
            f.write(l + '\n')
        for i in range(0, len(nowc), 16):
            f.write('NOWC ' + ' '.join('%x' % w for w in nowc[i:i + 16]) + '\n')


def parse_compact(path):
    c = CP()
    nowc = []
    wc = {}
    for line in open(path):
        if line.startswith('#') or not line.strip():
            continue
        f = line.split()
        k = f[0]
        if k == 'CODEPAGE':
            c.cp = int(f[1])
        elif k == 'CPINFO':
            c.maxchar, c.defmb, c.defwc = int(f[1]), int(f[2], 16), int(f[3], 16)
        elif k == 'DBCSRANGE':
            v = [int(x, 16) for x in f[1:]]
            c.ranges = list(zip(v[0::2], v[1::2]))
        elif k == 'NOWC':
            nowc += [int(x, 16) for x in f[1:]]
        else:
            d = {'MB': c.mb, 'GLYPH': c.glyph, 'DBCS': c.dbcs, 'WC': wc}[k]
            start = int(f[1], 16)
            for i, v in enumerate(f[2:]):
                d[start + i] = int(v, 16)
    c.wc = implied(c)
    for w in nowc:
        del c.wc[w]
    c.wc.update(wc)
    return c


def same(a, b):
    return all(getattr(a, k) == getattr(b, k) for k in ('cp', 'maxchar', 'defmb', 'defwc', 'mb', 'glyph', 'ranges', 'dbcs', 'wc'))


def do_import(d):
    os.makedirs(DATA, exist_ok=True)
    for cp in PAGES:
        src = None
        for name in ('%d.txt' % cp, '%03d.txt' % cp, 'bestfit%d.txt' % cp):
            if os.path.exists(os.path.join(d, name)):
                src = name
                break
        if not src:
            raise SystemExit('no table for code page %d in %s' % (cp, d))
        c = parse_official(os.path.join(d, src))
        assert c.cp == cp, (c.cp, cp)
        out = os.path.join(DATA, '%d.txt' % cp)
        write_compact(c, out, src)
        if not same(c, parse_compact(out)):
            raise SystemExit('%s does not decode to %s' % (out, src))


def do_import_locales(path):
    src = open(path, encoding='utf-8').read()
    start = src.index('my @locales')
    body = src[start:src.index('\n);', start)]
    locs = {}
    for m in re.finditer(r'\{([^{}]*)\}', body):
        e = m.group(1)
        n = re.search(r'name\s*=>\s*"([^"]*)"', e)
        if not n or not n.group(1) or '_' in n.group(1) or '-u-' in n.group(1):
            continue   # the root locale, sort variants
        get = lambda k: (re.search(k + r'\s*=>\s*"?([^",]+)"?', e) or [None, None])[1]
        locs[n.group(1)] = {'oemcp': get('oemcp'), 'sparent': get('sparent'), 'alias': get('alias')}

    def oemcp(name):   # make_unicode's locale_entry(): aliases, then parents / shorter names, en-US for none
        loc = locs[name]
        if loc['oemcp']:
            return int(loc['oemcp'])
        while loc.get('alias'):
            loc = locs[loc['alias']]
            if loc['oemcp']:
                return int(loc['oemcp'])
        cur = name
        while cur:
            if cur in locs and locs[cur]['sparent']:
                cur = locs[cur]['sparent']
            elif '-' in cur:
                cur = cur.rsplit('-', 1)[0]
            else:
                break
            if cur in locs and locs[cur]['oemcp']:
                return int(locs[cur]['oemcp'])
        return 65001

    with open(os.path.join(DATA, 'locales.txt'), 'w') as f:
        f.write('# LOCALE_IDEFAULTCODEPAGE (the OEM code page) of every Windows locale, from the locale list of\n')
        f.write("# Wine's tools/make_unicode (see gen/gen_codepages.py); 65001: a Unicode-only locale\n")
        for name in sorted(locs, key=str.lower):
            f.write('%s %d\n' % (name, oemcp(name)))


# the ANSI code page of a locale from its OEM one (make_unicode's ansicpmap); the others are both
ANSI_OF_OEM = {437: 1252, 720: 1256, 737: 1253, 775: 1257, 850: 1252, 852: 1250, 855: 1251, 866: 1251,
               857: 1254, 862: 1255}


# ---------------------------------------------------------------- runtime tables

class Pool:
    def __init__(self, size):
        self.size = size
        self.blocks = []
        self.index = {}

    def add(self, blk):
        blk = tuple(blk)
        assert len(blk) == self.size
        if blk not in self.index:
            self.index[blk] = len(self.blocks)
            self.blocks.append(blk)
        return self.index[blk]


def invert(mb, dbcs, leads, defmb):
    """what src/codepage.cpp builds on first use: every code maps back from the character it decodes
    to, the lowest single byte first, then the lowest DBCS pair; everything else is the default char"""
    t = [defmb] * 0x10000
    for code in sorted(dbcs, reverse=True):
        t[dbcs[code]] = code
    for b in range(255, -1, -1):
        if b not in leads:
            t[mb[b]] = b
    return t


def generate(out):
    pool16 = Pool(64)      # DBCS trail blocks: [lead << 2 | trail >> 6]
    mbtabs = Pool(256)     # 256-entry mb / glyph tables
    pages = []
    over_all = []
    for cp in sorted(PAGES):   # sorted: the runtime looks them up by binary search
        c = parse_compact(os.path.join(DATA, '%d.txt' % cp))
        assert c.cp == cp
        dbcs = c.maxchar == 2
        leads = set(b for lo, hi in c.ranges for b in range(lo, hi + 1))
        mb = [c.mb.get(b, c.defwc) for b in range(256)]
        for b in leads:
            mb[b] = c.defwc
        for b in range(256):
            if b not in c.mb and b not in leads:
                raise SystemExit('code page %d: byte %#x has no mapping' % (cp, b))
        glyph = list(mb)
        for b, w in c.glyph.items():
            glyph[b] = w
        p = {'cp': cp, 'dbcs': dbcs, 'defmb': c.defmb, 'defwc': c.defwc,
             'mb': mbtabs.add(mb), 'glyph': mbtabs.add(glyph)}
        # a byte sequence that is not in the table decodes to the Unicode default char
        full = {}
        if dbcs:
            p['dbcs_idx'] = []
            for b in range(256):
                for q in range(4):
                    blk = [c.dbcs.get(b << 8 | t, c.defwc) if b in leads else c.defwc for t in range(q * 64, q * 64 + 64)]
                    p['dbcs_idx'].append(pool16.add(blk))
            full = {b << 8 | t: c.dbcs.get(b << 8 | t, c.defwc) for b in leads for t in range(256)}
        # the Unicode -> code page table: the inversion plus the differences (best fit, the
        # preferred one of several codes, one-way mappings), as runs of consecutive characters and codes
        wcmap = [c.wc.get(w, c.defmb) for w in range(0x10000)]
        for w, m in c.wc.items():
            assert m < 0x100 or (dbcs and (m >> 8) in leads), (cp, hex(w), hex(m))
        inv = invert(mb, full, leads, c.defmb)
        diff = [w for w in range(0x10000) if inv[w] != wcmap[w]]
        runs_ = []
        for w in diff:
            if runs_ and runs_[-1][0] + runs_[-1][2] == w and runs_[-1][1] + runs_[-1][2] == wcmap[w] and runs_[-1][2] < 0xffff:
                runs_[-1][2] += 1
            else:
                runs_.append([w, wcmap[w], 1])
        p['over'] = len(over_all)
        p['nover'] = len(runs_)
        over_all += runs_
        # check the runtime's way of applying them
        chk = list(inv)
        for w, m, n in runs_:
            for i in range(n):
                chk[w + i] = m + i
        assert chk == wcmap, cp
        # the code the Unicode default char maps to (TransUniDefaultChar): decoding it is no error
        p['trans_defwc'] = c.wc.get(c.defwc, c.defmb)
        lb = []
        for lo, hi in c.ranges:
            lb += [lo, hi]
        p['lead'] = (lb + [0] * 12)[:12]
        p['ascii'] = all(mb[b] == b for b in range(0x80)) and all(wcmap[w] == w for w in range(0x80))
        p['leadbits'] = [sum(1 << (b & 31) for b in leads if b >> 5 == i) for i in range(8)]
        p['name'] = '%-5d (%s)' % (cp, NAMES[cp])
        pages.append(p)
    assert len(pool16.blocks) < 0x10000

    o = []
    w = o.append
    w('/* generated by gen/gen_codepages.py from gen/codepages/NNN.txt: do not edit */')
    w('static const uint16_t cp_mbtabs[%d][256] = {' % len(mbtabs.blocks))
    for blk in mbtabs.blocks:
        w('{' + ','.join('0x%x' % v for v in blk) + '},')
    w('};')
    w('static const uint16_t cp_pool16[%d] = {' % (len(pool16.blocks) * 64))
    for blk in pool16.blocks:
        w(','.join('0x%x' % v for v in blk) + ',')
    w('};')
    w('static const cp_run cp_over[%d] = {' % len(over_all))
    for i in range(0, len(over_all), 8):
        w(','.join('{0x%x,0x%x,%d}' % tuple(r) for r in over_all[i:i + 8]) + ',')
    w('};')
    for p in pages:
        if p['dbcs']:
            w('static const uint16_t cp%d_dbcs_idx[1024] = {%s};' % (p['cp'], ','.join(str(v) for v in p['dbcs_idx'])))
    # locale -> OEM code page: only what the runtime's fallback (drop the last subtag, else 65001)
    # does not get right by itself
    allloc = {}
    for line in open(os.path.join(DATA, 'locales.txt')):
        if line.startswith('#') or not line.strip():
            continue
        n, c = line.split()
        allloc[n.lower()] = int(c)
    kept = {}
    def fallback(n):
        while '-' in n:
            n = n.rsplit('-', 1)[0]
            if n in kept:
                return kept[n]
        return 65001
    for n in sorted(allloc, key=lambda x: (x.count('-'), x)):
        if fallback(n) != allloc[n] or ('-' not in n and allloc[n] != 65001):
            kept[n] = allloc[n]
    for n, c in allloc.items():
        assert (kept[n] if n in kept else fallback(n)) == c, n
    names = sorted(kept)
    w('static const cp_locale cp_locales[%d] = {' % len(names))
    for i in range(0, len(names), 8):
        w(' '.join('{"%s",%d},' % (n, kept[n]) for n in names[i:i + 8]))
    w('};')
    w('static const cp_table cp_tables[%d] = {' % len(pages))
    for p in pages:
        w('    { %d, %d, %d, 0x%x, 0x%x, 0x%x, {%s}, {%s}, cp_mbtabs[%d], cp_mbtabs[%d], %s, cp_over + %d, %d, "%s" },' % (
            p['cp'], 2 if p['dbcs'] else 1, 1 if p['ascii'] else 0, p['defmb'], p['defwc'], p['trans_defwc'],
            ','.join('0x%x' % v for v in p['lead']), ','.join('0x%xu' % v for v in p['leadbits']),
            p['mb'], p['glyph'], ('cp%d_dbcs_idx' % p['cp']) if p['dbcs'] else 'nullptr', p['over'], p['nover'], p['name']))
    w('};')
    size = len(mbtabs.blocks) * 512 + len(pool16.blocks) * 128 + len(over_all) * 6 + \
        sum(2048 for p in pages if p['dbcs'])
    w('/* %d code pages, %d bytes of tables */' % (len(pages), size))
    with open(out + '.tmp', 'w') as f:
        f.write('\n'.join(o) + '\n')
    os.replace(out + '.tmp', out)
    print('%s: %d code pages, %d bytes of tables (%d mb tables, %d pool16 blocks, %d override runs)' % (
        out, len(pages), size, len(mbtabs.blocks), len(pool16.blocks), len(over_all)), file=sys.stderr)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--import':
        do_import(sys.argv[2])
    elif len(sys.argv) == 3 and sys.argv[1] == '--import-locales':
        do_import_locales(sys.argv[2])
    elif len(sys.argv) == 2:
        generate(sys.argv[1])
    else:
        raise SystemExit(__doc__)

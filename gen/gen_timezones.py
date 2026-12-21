#!/usr/bin/env python3
"""gen/windows_zones.txt + the build host's tzdata -> a C++ table of Windows' Time Zones keys (src/registry.cpp
seed_time_zones writes them into HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones).

usage: gen_timezones.py OUT.inc gen/windows_zones.txt

Per zone and year (FIRST..LAST) the rules as Windows' REG_TZI_FORMAT (44 bytes: Bias, StandardBias, DaylightBias,
StandardDate, DaylightDate), worked out as src/kernel32.cpp does for the host zone: the offset changes of the year
from the zone's tzdata; the lower offset is standard time, the higher one daylight time; each date is the
"n-th weekday of the month" (wDay 5 = last) in the local time before the change. A year that switches only once (a
zone that changes its standard offset) gets 1 January 00:00 as the other date, as Windows does; with more than two
changes the other offset's period runs from its first start to its last end; with more than two offsets the longest
run of the year with two stands for it (listed on stderr). TZI is the last year's rules; "Dynamic DST" holds
FirstEntry..LastEntry, the span outside which every year has the rules of its nearest end (none when the rules never
changed). Windows' own data (Wine's copy) differs only where it is hand-made: 24:00 changes as 23:59:59.999, years
before its FirstEntry, inexpressible years. Without DST, DaylightBias is -60 as in Windows' keys (UTC's: 0). Std/Dlt are the
key with "Standard" -> "Daylight" (UTC: Coordinated Universal Time). The table's hash
(FNV-1a 64 of the rows and the tzdata version, which the header names) is the version stamp: a prefix rewrites its keys once when it changes (a tzdata update on the build host, a new list)."""
import calendar
import datetime
import sys
import zoneinfo

FIRST, LAST = 2000, 2037
DAY = 86400
# zone: (year, Bias) of years without DST before a DST era
SPOT = {'Argentina Standard Time': [(2005, 180)], 'Venezuela Standard Time': [(2000, 240), (2006, 240)],
        'Pakistan Standard Time': [(2001, -300)], 'Morocco Standard Time': [(2005, 0)]}


def offset(zone, t):
    return int(datetime.datetime.fromtimestamp(t, zone).utcoffset().total_seconds())


def changes(zone, start, end):
    """(time, offset before, offset after) of every offset change in [start, end), as src/kernel32.cpp scans"""
    out, t, o = [], start, offset(zone, start)
    while t < end:
        n = t + DAY if t + DAY < end else end - 1
        if offset(zone, n) != o:
            a, b = t, n                         # the first second in (a, b] whose offset differs from o
            while b - a > 1:
                m = (a + b) // 2
                if offset(zone, m) == o:
                    a = m
                else:
                    b = m
            out.append((b, o, offset(zone, b)))
            o, t = offset(zone, b), b           # go on from the change: two changes may share a day
            continue
        t = end if n == end - 1 else n
    return out


def rule(utc, off_before):
    """SYSTEMTIME as a yearly rule: month, weekday, n-th week (5 = last) of the local time before the change"""
    tm = datetime.datetime.fromtimestamp(utc + off_before, datetime.timezone.utc)
    ms = 0
    if tm.hour == 0 and tm.minute == 0 and tm.second == 0 and (tm.month, tm.day) != (1, 1):
        # Windows encodes midnight (24:00) transitions as 23:59:59.999 of the preceding day (e.g. Egypt 2014).
        tm = datetime.datetime.fromtimestamp(utc + off_before - 1, datetime.timezone.utc)
        ms = 999
    dim = calendar.monthrange(tm.year, tm.month)[1]
    week = 5 if tm.day + 7 > dim else (tm.day - 1) // 7 + 1
    return [0, tm.month, (tm.weekday() + 1) % 7, week, tm.hour, tm.minute, tm.second, ms]


def year_tzi(zone, year, utc, partial=None):
    """the year's REG_TZI_FORMAT fields; src/kernel32.cpp zone_for_year_uncached does the same for the host zone"""
    start = calendar.timegm((year, 1, 1, 0, 0, 0))
    end = calendar.timegm((year + 1, 1, 1, 0, 0, 0))
    ch = changes(zone, start, end)
    first = offset(zone, start)
    # Windows holds two offsets a year: with more (Samoa 2011, Tomsk 2002) the longest run of the year that has at
    # most two stands for the whole year
    seg = [(start, first)] + [(t, a) for t, b, a in ch]
    ends = [s[0] for s in seg[1:]] + [end]
    best = (0, 0, 0)
    for i in range(len(seg)):
        offs = set()
        for j in range(i, len(seg)):
            offs.add(seg[j][1])
            if len(offs) > 2:
                break
            if ends[j] - seg[i][0] > best[0]:
                best = (ends[j] - seg[i][0], i, j)
    _, i, j = best
    if (i, j) != (0, len(seg) - 1) and partial is not None:
        partial.append(year)
    first, ch = seg[i][1], ch[i:j]
    zero = [0] * 8
    if not ch:       # Windows keeps a DaylightBias of -60 in the zones without DST (not in UTC's)
        return [-first // 60, 0, 0 if utc else -60], zero, zero
    jan1 = [0, 1, (datetime.date(year, 1, 1).weekday() + 1) % 7, 1, 0, 0, 0, 0]   # the year's start as a rule date
    if len(ch) == 1:
        # Single mid-year permanent offset shift (e.g. Altai 2016: UTC+6 -> UTC+7 on Mar 27):
        # Windows sets Bias to the new permanent offset, StandardDate to the shift date, and
        # DaylightDate=Jan 1 with DaylightBias = old - new (may be positive, e.g. +60).
        t, b, a = ch[0]
        return [-a // 60, 0, -(b - a) // 60], rule(t, b), jan1
    std = min(c[2] for c in ch + [(0, 0, first)])
    dst = max(c[2] for c in ch + [(0, 0, first)])
    to_std = [rule(t, b) for t, b, a in ch if a == std] or [jan1]   # one change (a new offset): Windows' 1 January form
    to_dst = [rule(t, b) for t, b, a in ch if a == dst] or [jan1]
    # more than two changes (Ramadan breaks): the other offset's period from its first start to its last end
    if first == std:
        std_date, dst_date = to_std[-1], to_dst[0]
    else:
        std_date, dst_date = to_std[0], to_dst[-1]
    return [-std // 60, 0, -(dst - std) // 60], std_date, dst_date


def pack(t):
    (bias, sbias, dbias), sd, dd = t
    b = b''.join(int(v).to_bytes(4, 'little', signed=True) for v in (bias, sbias, dbias))
    b += b''.join(int(v).to_bytes(2, 'little') for v in sd + dd)
    assert len(b) == 44
    return b


def u16(s):
    return 'u"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'


def main():
    out, src = sys.argv[1], sys.argv[2]
    zones = []
    for line in open(src, encoding='utf-8'):
        if not line.strip() or line.startswith('#'):
            continue
        key, display, iana = (f.strip() for f in line.split('|'))
        zones.append((key, display, iana))
    zones.sort(key=lambda z: z[0].upper())     # the registry's order: RegEnumKey and EnumDynamicTimeZoneInformation
    try:
        tzdata = open('/usr/share/zoneinfo/tzdata.zi', encoding='utf-8').readline().split()[-1]
    except OSError:
        tzdata = 'unknown'
    rows, dyns, approx = [], [], []
    for i, (key, display, iana) in enumerate(zones):
        zone = zoneinfo.ZoneInfo(iana)
        partial = []
        info = {y: pack(year_tzi(zone, y, key == 'UTC', partial)) for y in range(FIRST, LAST + 1)}
        approx += [f'{key} {y}' for y in partial]
        first, last = FIRST, LAST
        while last > FIRST and info[last] == info[last - 1]:
            last -= 1
        while first < last and info[first] == info[first + 1]:
            first += 1
        for y in range(FIRST, LAST + 1):   # what read_tzi (src/timezones.cpp) gives back for every year: clamped to the span
            assert info[min(max(y, first), last)] == info[y], (key, y)
        for y, bias in SPOT.get(key, ()):   # known history the span must keep (an A-B-A zone once lost its early years)
            row = info[min(max(y, first), last)]
            assert int.from_bytes(row[:4], 'little', signed=True) == bias and row[30:32] == b'\0\0', (key, y)
        std = 'Coordinated Universal Time' if key == 'UTC' else key
        dlt = std.replace('Standard Time', 'Daylight Time')
        dyn = 'nullptr'
        if last > first:
            dyn = f'tz_dyn{i}'
            dyns.append(f'const uint8_t tz_dyn{i}[][44] = {{\n' + ''.join(
                '    { ' + ', '.join(str(x) for x in info[y]) + ' },\n' for y in range(first, last + 1)) + '};')
        else:
            first = last = 0
        rows.append(f'    {{ {u16(key)}, {u16(display)}, {u16(std)}, {u16(dlt)}, {{ {", ".join(str(x) for x in info[LAST])} }}, '
                    f'{first}, {last}, {dyn} }},')
    if approx:   # Windows holds two offsets a year: these years lose the others (visible on a tzdata update)
        print(f'gen_timezones: more than two offsets, the longest part of the year kept: {", ".join(approx)}', file=sys.stderr)
    h = 0xcbf29ce484222325
    for b in '\n'.join(dyns + rows + [tzdata]).encode():
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    with open(out, 'w', encoding='utf-8') as f:
        f.write(f'/* generated by gen/gen_timezones.py from {src} and the host tzdata {tzdata}: do not edit */\n')
        f.write('\n'.join(dyns) + '\n')
        f.write('const tt_tz_zone tz_zones[] = {\n' + '\n'.join(rows) + '\n};\n')
        f.write(f'const uint64_t tz_zones_hash = 0x{h:016x}ull;\nconst char tz_zones_tzdata[] = "{tzdata}";\n')


if __name__ == '__main__':
    main()

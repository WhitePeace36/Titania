#!/usr/bin/env python3
"""gen/stub_scan.py [-v]: exported tt_* functions whose body ignores every argument (stubs, canned results).

Run from the tree root; -v lists them (file:line function return), else counts per file.
"""
import re, glob, sys, collections
fn_re = re.compile(r'(?:static\s+)?(?:WINAPI\s+)?[\w\s\*]+?\bWINAPI\s+(tt_\w+|\w+)\s*\(([^)]*)\)\s*\{', re.S)
fn_re2 = re.compile(r'(?:static\s+)?[\w\s\*]*?\b(tt_\w+)\s*\(([^)]*)\)\s*\{', re.S)
out = []
for f in sorted(glob.glob('src/*.cpp') + glob.glob('src/*.inc')):
    s = open(f, errors='replace').read()
    for m in fn_re2.finditer(s):
        name, params = m.group(1), m.group(2).strip()
        if params in ('', 'void'):
            continue
        # body
        i = m.end(); depth = 1; j = i
        while depth and j < len(s):
            if s[j] == '{': depth += 1
            elif s[j] == '}': depth -= 1
            j += 1
        body = s[i:j - 1]
        b = re.sub(r'/\*.*?\*/|//[^\n]*', '', body, flags=re.S).strip()
        stmts = [x.strip() for x in b.split(';') if x.strip()]
        if not stmts or len(stmts) > 6:
            continue
        ok = True
        for st in stmts:
            if re.fullmatch(r'\(void\)\s*\w+', st) or st.startswith('SetLastError') or st.startswith('return') \
               or re.fullmatch(r'if \(\w+\) \*\w+ = (NULL|0|nullptr)', st) or st.startswith('TT_FIXME') or st.startswith('tt_fixme'):
                continue
            ok = False
            break
        pnames = set(re.findall(r'(\w+)\s*(?:\[[^\]]*\])?\s*(?:,|$)', params))
        rets = ' '.join(st for st in stmts if st.startswith('return') or st.startswith('SetLastError'))
        uses = set(re.findall(r'\w+', rets)) & pnames
        if ok and any(st.startswith('(void)') for st in stmts) and not uses:
            line = s.count('\n', 0, m.start()) + 1
            ret = [st for st in stmts if st.startswith('return')]
            out.append((f, line, name, ret[-1] if ret else 'return'))
by = collections.Counter(o[0] for o in out)
if '-v' in sys.argv:
    for o in out:
        print('%s:%d %s  %s' % o)
print('total', len(out))
for f, n in by.most_common():
    print('%4d %s' % (n, f))

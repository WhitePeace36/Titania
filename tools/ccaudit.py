#!/usr/bin/env python3
"""i386 calling-convention audit: how many argument bytes each builtin export pops (ret vs ret $N, i.e. cdecl vs
stdcall and the argument count) compared with Wine's i386 PE DLLs. A wrong pop moves the caller's esp: a crash, or
(topic 257) a stack misaligned by 4 bytes for the rest of the thread.

usage: tools/ccaudit.py build32/titania WINE_I386_DIR [DLL...]
  WINE_I386_DIR: e.g. ".../Proton 11.0/files/lib/wine/i386-windows" or a Wine build's i386-windows directory.
  DLL...: base names (kernel32 ws2_32 ...); default: every DLL in WINE_I386_DIR that has a TT_EXPORTS table here.
Prints one line per mismatch, then compared/skipped counts per DLL; exit status 1 when anything mismatched, 3 when
nothing could be compared (Wine's DLLs without symbols, as distributions strip them: use a Wine or Proton build).

Export -> function: TT_X(name) and {"name", (void *)fn} entries of each TT_EXPORTS("dll", ...) table in src/, so
aliases (an export whose function has another name) are audited too. A function without ret (tail jumps) takes
the pops of the functions it jumps to.
Not seen (skipped and counted, or out of reach): Wine exports that are stubs or have no single ret form, forwarded
exports, Titania-only exports, COM methods (not exports), and struct returns in registers vs memory (<= 8-byte
structs: the pop count is the same either way)."""
import glob, os, re, struct, subprocess, sys
from collections import defaultdict

HDR = re.compile(r'^([0-9a-f]+) <(.*)>:$')
INS = re.compile(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$')
TAIL = re.compile(r'^([0-9a-f]+) <([^>+]*)>$')   # a jump to a symbol's start


def scan(path, demangle):
    """{symbol: [start, set of pops, set of tail-jump targets, first-insn jmp target]}"""
    args = ['objdump', '-d', '--no-show-raw-insn', path] + (['-C'] if demangle else [])
    funcs, cur, first = {}, None, False
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True, bufsize=1 << 20, env=dict(os.environ, LC_ALL='C')) as p:
        for line in p.stdout:
            m = HDR.match(line)
            if m:
                cur = [int(m.group(1), 16), set(), set(), None]
                funcs.setdefault(m.group(2), cur)
                first = True
                continue
            if cur is None:
                continue
            m = INS.match(line)
            if not m:
                continue
            op, arg = m.group(2), m.group(3).strip()
            if op in ('endbr32', 'endbr64', 'nop', 'nopl', 'nopw', 'data16'):
                continue
            if op in ('ret', 'retl', 'retw'):
                cur[1].add(int(arg[1:], 16) if arg.startswith('$') else 0)
            elif op == 'jmp':
                t = TAIL.match(arg)
                if t:
                    a = int(t.group(1), 16)
                    if first:
                        cur[3] = a
                    if a != cur[0]:
                        cur[2].add(a)
            first = False
    return funcs


def pops_of(f, byaddr, depth=0):
    """the pops of f, following tail jumps when f itself has no ret"""
    if f[1] or depth > 3:
        return set(f[1])
    r = set()
    for a in f[2]:
        if a in byaddr and byaddr[a] is not f:
            r |= pops_of(byaddr[a], byaddr, depth + 1)
    return r


def pe_exports(path):
    d = open(path, 'rb').read()
    pe = struct.unpack_from('<I', d, 0x3c)[0]
    opt = pe + 24
    if struct.unpack_from('<H', d, opt)[0] != 0x10b:
        raise ValueError('not a PE32 (i386) image')
    base = struct.unpack_from('<I', d, opt + 28)[0]
    nsec = struct.unpack_from('<H', d, pe + 6)[0]
    so = opt + struct.unpack_from('<H', d, pe + 20)[0]
    secs = [struct.unpack_from('<8sIIII', d, so + i * 40) for i in range(nsec)]

    def off(rva):
        for _, vs, va, rs, ro in secs:
            if va <= rva < va + max(vs, rs):
                return rva - va + ro
        raise ValueError(f'rva {rva:#x} outside the sections')
    erva, esz = struct.unpack_from('<II', d, opt + 96)
    if not erva:
        return {}, 0
    e = off(erva)
    _, nn, af, anp, ano = struct.unpack_from('<IIIII', d, e + 20)
    r, fwd = {}, 0
    for i in range(nn):
        nr = struct.unpack_from('<I', d, off(anp) + 4 * i)[0]
        o = struct.unpack_from('<H', d, off(ano) + 2 * i)[0]
        rva = struct.unpack_from('<I', d, off(af) + 4 * o)[0]
        if erva <= rva < erva + esz:
            fwd += 1   # a forwarder string, not code
            continue
        r[d[off(nr):d.index(b'\0', off(nr))].decode()] = base + rva
    return r, fwd


_C_COMMENT_OR_STR_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def _strip_comments(text):
    def _repl(m):
        s = m.group(0)
        if s[0] != '/':
            return s
        return ' ' * len(s) if s[1] == '/' or '\n' not in s else '\n'.join(' ' * len(p) for p in s.split('\n'))
    return _C_COMMENT_OR_STR_RE.sub(_repl, text)


def export_tables(src):
    """{dll base name: {export name: function name}} from the TT_EXPORTS tables"""
    tabs = defaultdict(dict)
    xre = re.compile(r'TT_X(?:NT)?\((\w+)\)|\{\s*"([^"]+)"\s*,\s*(?:\(\s*void\s*\*\s*\))?\s*&?\s*([A-Za-z_][\w:]*)\s*\}')
    for fn in sorted(glob.glob(os.path.join(src, '*.cpp'))):
        text = _strip_comments(open(fn, encoding='utf-8', errors='replace').read())
        macros = dict(re.findall(r'#define\s+(\w+)\s+"([^"]+)"', text))
        for m in re.finditer(r'TT_EXPORTS\(\s*("([^"]+)"|(\w+))\s*,', text):
            dll = m.group(2) or macros.get(m.group(3))
            if not dll:
                continue
            i, depth = m.end(), 1
            in_str, esc = '', False
            # the table ends at TT_EXPORTS's closing parenthesis (ignoring string/char literals)
            while i < len(text) and depth:
                ch = text[i]
                if in_str:
                    if esc:
                        esc = False
                    elif ch == '\\':
                        esc = True
                    elif ch == in_str:
                        in_str = ''
                else:
                    if ch in ('"', "'"):
                        in_str = ch
                    elif ch == '(':
                        depth += 1
                    elif ch == ')':
                        depth -= 1
                i += 1
            t = tabs[re.sub(r'\.dll$', '', dll.lower())]
            for x in xre.finditer(text, m.end(), i):
                if x.group(1):
                    t.setdefault(x.group(1), 'tt_' + x.group(1))
                else:
                    t.setdefault(x.group(2), x.group(3))
    return tabs


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tit, wdir, want = sys.argv[1], sys.argv[2], [d.lower() for d in sys.argv[3:]]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tabs = export_tables(os.path.join(root, 'src'))
    anyt = {}
    for t in tabs.values():
        for n, f in t.items():
            anyt.setdefault(n, f)
    T = scan(tit, True)
    tfun = {}
    for name, f in T.items():
        if '[clone' in name:
            continue
        cleaned = name.replace('(anonymous namespace)::', '')
        head = cleaned.split('(', 1)[0]
        if ')' in head:
            continue
        m = re.match(r'^((?:[A-Za-z_]\w*::)*([A-Za-z_]\w*))$', head)
        if m:
            qual, bare = m.group(1), m.group(2)
            tfun.setdefault(qual, f)
            tfun.setdefault(bare, f)
    tby = {f[0]: f for f in T.values()}
    dlls = want or sorted(n for n in (os.path.basename(p)[:-4].lower() for p in glob.glob(os.path.join(wdir, '*.dll')))
                          if n in tabs or n.startswith('api-ms-') or n == 'kernelbase')
    bad = total = 0
    print(f'{"dll":24} {"compared":>8} {"mismatch":>8} {"no-tt":>6} {"wine?":>6} {"tt?":>5} {"fwd":>5}')
    for dll in dlls:
        path = os.path.join(wdir, dll + '.dll')
        try:
            ex, fwd = pe_exports(path)
            W = scan(path, False)
            if len(W) < 2:
                raise ValueError('no symbols')
        except (OSError, ValueError, struct.error) as e:
            print(f'{dll}: skipped ({e})')
            continue
        wby = {f[0]: f for f in W.values()}
        c = dict(compared=0, mismatch=0, notit=0, wine=0, tit=0)
        tab = tabs.get(dll, {})
        for n, a in sorted(ex.items()):
            fname = tab.get(n) or anyt.get(n)   # a DLL of a group (kernel32/kernelbase, the CRTs) shares its tables
            tf = tfun.get(fname) if fname else None
            if tf is None:
                c['notit'] += 1
                continue
            wf = wby.get(a)
            if wf and not wf[1] and wf[3] in wby:
                wf = wby[wf[3]]
            if not wf or len(wf[1]) != 1:
                c['wine'] += 1   # a stub, a tail jump or several ret forms
                continue
            ts = pops_of(tf, tby)
            if not ts:
                c['tit'] += 1
                continue
            c['compared'] += 1
            w = next(iter(wf[1]))
            if ts != {w}:
                c['mismatch'] += 1
                print(f'MISMATCH {dll}!{n} ({fname}): wine pops {w}, titania {sorted(ts)}')
        bad += c['mismatch']
        total += c['compared']
        print(f'{dll:24} {c["compared"]:8} {c["mismatch"]:8} {c["notit"]:6} {c["wine"]:6} {c["tit"]:5} {fwd:5}')
    print('columns: no-tt = no Titania function in this DLL\'s table; wine? = Wine stub or no single ret form;'
          ' tt? = Titania function without ret; fwd = Wine forwarders')
    sys.exit(1 if bad else 0 if total else 3)


if __name__ == '__main__':
    main()

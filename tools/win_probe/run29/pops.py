# pops.py OUT DISASSEMBLER DLL...: bytes that every export of an x86 DLL takes off the stack, read from its own code with llvm-objdump.
# A line: dll, name (or #ordinal), kind, bytes, how. kind: stub (mov eax / mov edx / call edx / ret N), code, forward, import, data, unknown.
import struct, subprocess, sys, re, hashlib, os
INS = re.compile(r'^\s*([0-9a-f]+):\s+(\S+)\s*(.*?)\s*$')

class Pe:
    def __init__(s, path):
        s.d = d = open(path, 'rb').read(); o = struct.unpack_from('<I', d, 60)[0]
        s.machine, n = struct.unpack_from('<HH', d, o + 4); so = struct.unpack_from('<H', d, o + 20)[0]; opt = o + 24
        s.magic = struct.unpack_from('<H', d, opt)[0]; s.base = struct.unpack_from('<I', d, opt + 28)[0]; dirs = opt + 96
        s.sec = [struct.unpack_from('<8sIIIIIIHHI', d, opt + so + 40 * i) for i in range(n)]
        s.exp = struct.unpack_from('<II', d, dirs); s.imp = struct.unpack_from('<II', d, dirs + 8)
        s.delay = struct.unpack_from('<II', d, dirs + 13 * 8)
    def off(s, rva):
        for x in s.sec:
            if x[2] <= rva < x[2] + x[3]: return x[4] + rva - x[2]
        return None
    def code(s, rva): return any(x[2] <= rva < x[2] + max(x[1], x[3]) and x[9] & 0x20000000 for x in s.sec)
    def u32(s, rva): o = s.off(rva); return struct.unpack_from('<I', s.d, o)[0] if o is not None and o + 4 <= len(s.d) else 0
    def s(s, rva): o = s.off(rva); return s.d[o:s.d.index(b'\0', o)].decode('latin1') if o is not None else '?'
    def exports(s):
        e = s.exp[0]; o = s.off(e); ob, nf, nn, f, names, ords = struct.unpack_from('<IIIIII', s.d, o + 16); nm = {}
        for i in range(nn): nm.setdefault(struct.unpack_from('<H', s.d, s.off(ords) + 2 * i)[0], []).append(s.s(s.u32(names + 4 * i)))
        for i in range(nf):
            r = s.u32(f + 4 * i)
            if r:
                for x in nm.get(i, ['#%d' % (ob + i)]): yield x, r, s.s(r) if e <= r < e + s.exp[1] else None
    def imports(s):
        t = {}
        for d, step, delay in ((s.imp[0], 20, 0), (s.delay[0], 32, 1)):
            while d and s.off(d) is not None:
                f = [s.u32(d + 4 * i) for i in range(8)]
                name, int_, iat = (f[1], f[4], f[3]) if delay else (f[3], f[0] or f[4], f[4])
                if not name: break
                i = 0
                while s.u32(int_ + 4 * i): v = s.u32(int_ + 4 * i); t[iat + 4 * i] = s.s(name) + '.' + ('#%d' % (v & 0xFFFF) if v >> 31 else s.s(v + 2)); i += 1
                d += step
        return t

def num(a):
    m = re.search(r'0x([0-9a-f]+)', a) or re.match(r'([0-9a-f]+) <', a); return int(m.group(1), 16) if m else None

def walk(pe, ins, nxt, iat, start):
    todo, seen, pops, how = [start], set(), set(), set()
    while todo:
        a = todo.pop()
        while a not in seen:
            seen.add(a)
            if len(seen) > 60000: how.add('too_long'); break
            if a not in ins: how.add('lost'); break
            op, arg = ins[a]
            if op.startswith('ret'): pops.add(num(arg) or 0); break
            if op in ('int3', 'ud2', 'hlt', '<unknown>', '(bad)'): break
            if op == 'int' and '0x29' in arg: break
            if op.startswith('jmp'):
                if arg.startswith('*'):
                    m = re.match(r'\*(0x[0-9a-f]+)$', arg); j = re.match(r'\*(0x[0-9a-f]+)\(,%e..,4\)$', arg)
                    if m and int(m.group(1), 16) - pe.base in iat: how.add('import ' + iat[int(m.group(1), 16) - pe.base])
                    elif j:
                        r = int(j.group(1), 16) - pe.base; i = 0
                        while i < 1024 and pe.code(pe.u32(r + 4 * i) - pe.base): todo.append(pe.u32(r + 4 * i)); i += 1
                    else: how.add('jump_through_register')
                    break
                a = num(arg)
                if a is None: how.add('lost'); break
                continue
            if op[0] == 'j' and not arg.startswith('*'):
                t = num(arg)
                if t is not None: todo.append(t)
            elif op.startswith('loop') or op.startswith('jecxz'): todo.append(num(arg))
            a = nxt[a]
    return pops, how

def main():
    out, dis = open(sys.argv[1], 'w', newline='\n'), sys.argv[2]
    for path in sys.argv[3:]:
        dll = os.path.basename(path).lower()
        try: pe = Pe(path)
        except Exception as e: out.write('%s\t-\terror\t-\t%s\n' % (dll, e)); continue
        out.write('%s\t-\tfile\t%d\tmachine=%x sha256=%s\n' % (dll, len(pe.d), pe.machine, hashlib.sha256(pe.d).hexdigest()))
        ins, nxt, last = {}, {}, None
        p = subprocess.Popen([dis, '-d', '--no-show-raw-insn', path], stdout=subprocess.PIPE, encoding='latin1', bufsize=1 << 20)
        for l in p.stdout:
            m = INS.match(l)
            if m:
                a = int(m.group(1), 16); ins[a] = (m.group(2), m.group(3))
                if last is not None: nxt[last] = a
                last = a
        nxt[last] = -1; iat = pe.imports(); done = {}
        for name, r, fwd in sorted(pe.exports()):
            if fwd: row = ('forward', '-', fwd)
            elif not pe.code(r): row = ('data', '-', '-')
            elif r in done: row = done[r]
            else:
                a, k = r + pe.base, []
                for _ in range(5):
                    if a not in ins: break
                    k.append(ins[a]); a = nxt[a]
                if len(k) > 3 and k[0][0].startswith('mov') and '%eax' in k[0][1] and k[1][0].startswith('mov') and '%edx' in k[1][1] and k[2][0].startswith('call') and '*%edx' in k[2][1] and k[3][0].startswith('ret'):
                    row = ('stub', str(num(k[3][1]) or 0), 'number=%x' % num(k[0][1]))
                else:
                    pops, how = walk(pe, ins, nxt, iat, r + pe.base)
                    imp = sorted(x[7:] for x in how if x.startswith('import'))
                    if len(pops) == 1: row = ('code', str(*pops), ','.join(sorted(how)) or '-')
                    elif pops: row = ('mixed', '/'.join(map(str, sorted(pops))), ','.join(sorted(how)) or '-')
                    elif len(imp) == 1: row = ('import', '-', imp[0])
                    else: row = ('unknown', '-', ','.join(sorted(how)) or 'no_return')
                done[r] = row
            out.write('%s\t%s\t%s\n' % (dll, name, '\t'.join(row)))
        out.flush()
main()

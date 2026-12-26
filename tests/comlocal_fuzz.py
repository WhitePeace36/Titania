#!/usr/bin/env python3
"""Out-of-process COM (src/orpc.cpp) against malformed messages and unsafe runtime directories.

usage: comlocal_fuzz.py TITANIA            (run in build*/tests, as tests/run_tests.sh does)

1. fuzz: comlocal.exe fuzzhost starts the LocalServer32 and hands over object references; this script
   connects to the server's socket as a peer of the same user and sends hand-made and mutated calls
   (bounded: a fixed seed and count; ITestCustom in NDR, through comlocal_ps.dll's stubs). The server must
   answer every one (any status) and still work.
   Review 103 F4 (wire counts against size_is), F8 (nesting depth, SAFEARRAY element type).
2. dirs: without XDG_RUNTIME_DIR the COM directory lives under $TMPDIR/titania-<uid>; when that is not a
   private directory (another mode, a symlink) out-of-process COM is off, and nothing is created through
   it. Review 103 F6. The process list (src/proclist.cpp) uses the same directory.
"""
import glob, os, random, shutil, socket, stat, struct, subprocess, sys, tempfile, time
if subprocess.call(['sh', '-c', '. "$1"', __file__, os.path.dirname(os.path.abspath(__file__)) + '/in_sandbox.sh']): sys.exit(2)

TITANIA = os.path.abspath(sys.argv[1])
fails = 0
def check(cond, what):
    global fails
    if not cond:
        print("FAIL:", what); fails += 1

HDR = struct.Struct('<IIQ16sIIiI')   # len, type, oid, iid, method, aux, status, pad (orpc.cpp Hdr)
M_CALL = 1
OUT_OF_RANGE_BODY = -1
BAD_STUB = struct.unpack('<i', struct.pack('<I', 0x800706F7))[0]   # RPC_X_BAD_STUB_DATA
OUT_OF_MEMORY = struct.unpack('<i', struct.pack('<I', 0x8007000E))[0]
INVALID_DATA = struct.unpack('<i', struct.pack('<I', 0x8001000F))[0]   # RPC_E_INVALID_DATA

def guid(s):
    import uuid
    return uuid.UUID(s).bytes_le
IID_CUSTOM = guid('7a3c1e12-5b2d-4c8e-9f61-0d2b3a4c5e01')
IID_AUTO = guid('7a3c1e11-5b2d-4c8e-9f61-0d2b3a4c5e01')

def winpath(p): return 'Z:' + p.replace('/', '\\')

def objref(path):
    d = open(path, 'rb').read()
    i = d.find(b'TTSR')
    if i < 0: raise SystemExit("FAIL: no object reference in " + path)
    pid, oid = struct.unpack_from('<IQ', d, i + 4)
    return pid, oid

def find_socket(pid):
    roots = []
    if os.environ.get('XDG_RUNTIME_DIR'): roots.append(os.environ['XDG_RUNTIME_DIR'] + '/titania-*/com')
    roots.append((os.environ.get('TMPDIR') or '/tmp') + '/titania-%d/*/com' % os.getuid())
    for r in roots:
        for d in glob.glob(r):
            if os.path.exists(d + '/c%d' % pid): return d + '/c%d' % pid
    return None

class Peer:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.connect(path)
        self.s.settimeout(30)
    def call(self, oid, iid, method, payload, aux=0):
        self.s.sendall(HDR.pack(HDR.size + len(payload), M_CALL, oid, iid, method, aux, 0, 0) + payload)
        h = self.recv(HDR.size)
        ln, typ, _, _, _, _, st, _ = HDR.unpack(h)
        body = self.recv(ln - HDR.size)
        if aux == 1 and st == 0:   # NDR (a proxy/stub DLL's interface): { int32 fault; pad; the stub's reply }
            if len(body) < 8: return OUT_OF_RANGE_BODY, b''
            st, = struct.unpack_from('<i', body)
            body = body[8:]
        return st, body
    def ndr(self, oid, iid, method, payload): return self.call(oid, iid, method, payload, 1)
    def recv(self, n):
        b = bytearray()
        while len(b) < n:
            k = self.s.recv(min(n - len(b), 1 << 20))
            if not k: raise ConnectionError('the server closed the connection')
            b += k
        return bytes(b)

def i32(v): return struct.pack('<i', v)
def u32(v): return struct.pack('<I', v)
def carray(elems, count=None, fmt='<i'):
    count = len(elems) if count is None else count
    return b'\x01' + u32(count) + b''.join(struct.pack(fmt, e) for e in elems)
# NDR (ITestCustom goes through comlocal_ps.dll's stubs, src/ndr*.cpp): a conformant array, a unique pointer's id
def ndr_carray(elems, count=None):
    count = len(elems) if count is None else count
    return u32(count) + b''.join(struct.pack('<i', e) for e in elems)
UNIQUE = struct.pack('<I', 0x20000)

last = None
def fuzz():
    work = tempfile.mkdtemp(prefix='comlocal-fuzz-', dir=os.environ.get('TMPDIR'))
    log = open(work + '/host.log', 'wb')   # a file, not a pipe: the server it starts inherits it
    host = subprocess.Popen([TITANIA, 'comlocal.exe', 'fuzzhost', winpath(work)], stdout=log, stderr=subprocess.STDOUT)
    p = None
    try:
        for _ in range(600):
            if os.path.exists(work + '/ready') or host.poll() is not None: break
            time.sleep(0.1)
        check(os.path.exists(work + '/ready'), 'fuzzhost did not get ready')
        if not os.path.exists(work + '/ready'): return
        pid, custom = objref(work + '/custom.bin')
        pid2, auto = objref(work + '/auto.bin')
        check(pid == pid2, 'one server')
        path = find_socket(pid)
        check(path is not None, 'the server socket')
        if not path: return
        p = Peer(path)
        # a valid call: ITestCustom::Sum(3, {1,2,3}, &sum) (NDR: n, the max count, the elements; reply: sum, HRESULT)
        st, body = p.ndr(custom, IID_CUSTOM, 3, i32(3) + ndr_carray([1, 2, 3]))
        check(st == 0 and body[:8] == i32(6) + i32(0), 'Sum through the raw protocol: %d %r' % (st, body[:8]))
        # the interface marshals by NDR: orpc's own encoding for it is refused
        st, _ = p.call(custom, IID_CUSTOM, 3, i32(3) + carray([1, 2, 3]) + b'\x01')
        check(st == INVALID_DATA, 'Sum in orpc encoding: %#x' % (st & 0xffffffff))
        # F4: a count field that does not match the array
        st, _ = p.ndr(custom, IID_CUSTOM, 3, i32(1000) + ndr_carray([1]))
        check(st == BAD_STUB, 'Sum: n=1000 with one element: %#x' % (st & 0xffffffff))
        st, _ = p.ndr(custom, IID_CUSTOM, 3, i32(1) + ndr_carray([1, 2, 3, 4]))
        check(st == BAD_STUB, 'Sum: n=1 with four elements: %#x' % (st & 0xffffffff))
        st, _ = p.ndr(custom, IID_CUSTOM, 12, i32(6) + ndr_carray(list(range(10))))   # Half: n/2 = 3
        check(st == BAD_STUB, 'Half: 10 elements for n/2 = 3: %#x' % (st & 0xffffffff))
        st, body = p.ndr(custom, IID_CUSTOM, 12, i32(6) + ndr_carray([1, 2, 3]))
        check(st == 0 and body[:8] == i32(6) + i32(0), 'Half: 3 elements for n = 6')
        st, _ = p.ndr(custom, IID_CUSTOM, 11, i32(0x7fffffff))   # Deref: *pn huge (an [out] buffer of 2 GB)
        check(st in (BAD_STUB, OUT_OF_MEMORY), 'Deref: *pn = 2^31-1: %#x' % (st & 0xffffffff))
        # R1: an array behind a top-level pointer: PutArr(n, [in, size_is(, n)] LONG **pp, &sum)
        st, body = p.ndr(custom, IID_CUSTOM, 20, i32(3) + UNIQUE + ndr_carray([1, 2, 3]))
        check(st == 0 and body[:8] == i32(6) + i32(0), 'PutArr: 3 elements for n = 3: %#x' % (st & 0xffffffff))
        st, _ = p.ndr(custom, IID_CUSTOM, 20, i32(1000) + UNIQUE + ndr_carray([1]))
        check(st == BAD_STUB, 'PutArr: 1 element for n = 1000: %#x' % (st & 0xffffffff))
        # F8: a million nested by-reference variants (VT_BYREF | VT_VARIANT, present)
        deep = struct.pack('<HB', 0x400C, 1) * 1000000 + struct.pack('<Hi', 3, 7)
        st, _ = p.call(auto, IID_AUTO, 9, deep + b'\x01')                                  # Echo
        check(st == BAD_STUB, 'Echo: nested variants: %#x' % (st & 0xffffffff))
        # F8: SAFEARRAY(BSTR) for SAFEARRAY(LONG)
        sa = b'\x01' + struct.pack('<HH', 8, 1) + u32(1) + i32(0) + u32(2) + b'x\x00'
        st, _ = p.call(auto, IID_AUTO, 13, sa + b'\x01')                                   # Array
        check(st == BAD_STUB, 'Array: BSTR elements: %#x' % (st & 0xffffffff))
        # mutations of valid calls (no Sleep/Linger/Rot/Callback: they wait, end the apartment or call out)
        seeds = [(custom, IID_CUSTOM, 3, i32(3) + ndr_carray([1, 2, 3])),
                 (custom, IID_CUSTOM, 4, u32(3) + u32(0) + u32(3) + b'h\x00i\x00\x00\x00'),
                 (custom, IID_CUSTOM, 5, i32(4)),
                 (custom, IID_CUSTOM, 6, struct.pack('<4i', 1, 2, 3, 4)),
                 (custom, IID_CUSTOM, 12, i32(4) + ndr_carray([5, 6])),
                 (custom, IID_CUSTOM, 13, i32(1) + ndr_carray([5, 6])),
                 (custom, IID_CUSTOM, 14, i32(2)),
                 (custom, IID_CUSTOM, 20, i32(2) + UNIQUE + ndr_carray([4, 5])),
                 (custom, IID_CUSTOM, 19, b''),
                 (auto, IID_AUTO, 7, i32(1) + i32(2) + b'\x01'),
                 (auto, IID_AUTO, 8, u32(2) + b'a\x00' + u32(2) + b'b\x00' + b'\x01'),
                 (auto, IID_AUTO, 9, struct.pack('<Hi', 3, 5) + b'\x01'),
                 (auto, IID_AUTO, 9, struct.pack('<H', 0x200C) + b'\x01' + struct.pack('<HH', 12, 1) + u32(1) + i32(0) + struct.pack('<Hi', 3, 1) + b'\x01'),
                 (auto, IID_AUTO, 13, b'\x01' + struct.pack('<HH', 3, 1) + u32(2) + i32(0) + i32(1) + i32(2) + b'\x01')]
        rnd = random.Random(103)
        answered = 0
        global last
        for n in range(3000):
            oid, iid, method, pl = rnd.choice(seeds)
            b = bytearray(pl)
            for _ in range(rnd.randint(1, 4)):
                k = rnd.random()
                if k < 0.4 and b: b[rnd.randrange(len(b))] = rnd.randrange(256)
                elif k < 0.6 and b: del b[rnd.randrange(len(b)):]
                elif k < 0.8: b[rnd.randrange(len(b) + 1):0] = bytes(rnd.randrange(256) for _ in range(rnd.randint(1, 8)))
                else: b[rnd.randrange(len(b) + 1):0] = u32(rnd.choice([0, 1, 0x7fffffff, 0xffffffff, 0x100000]))
            if rnd.random() < 0.05: method = rnd.choice([0, 1, 2, 15, 16, 19, 40, 0xffffffff])
            if oid == custom and method in (5, 11, 14, 15, 16) and len(b) == 4:
                # Valid 4-byte [out, size_is(n)] calls (Fill/Deref/Plus/Minus/Expr) with n in (1 MiB, 2 GiB):
                # without an artificial 256 MiB NDR cap these validly allocate/fill/transfer ~12.5 GiB across
                # the 3000 iterations; remap valid >1 MiB counts to 0x7fffffff (wire-limit OOM path) while
                # keeping negative, truncated, trailing-garbage, and <=1 MiB cases intact.
                v, = struct.unpack('<i', b)
                if 0x100000 < v <= 0x7fffffec:
                    b[:] = i32(0x7fffffff)
            last = (n, 'custom' if oid == custom else 'auto', method, bytes(b).hex())
            p.call(oid, iid, method, bytes(b), 1 if oid == custom else 0)
            answered += 1
        check(answered == 3000, 'every malformed call was answered')
        st, body = p.ndr(custom, IID_CUSTOM, 3, i32(3) + ndr_carray([1, 2, 3]))
        check(st == 0 and body[:8] == i32(6) + i32(0), 'Sum after the fuzzing')
        # a plain VT_VARIANT is not a value (bug: read as a whole VARIANT into the outer one's value, a heap overflow)
        st, _ = p.call(auto, IID_AUTO, 9, struct.pack('<HHi', 12, 3, 1) + b'\x01')
        check(st == BAD_STUB, 'Echo: a plain VT_VARIANT: %#x' % (st & 0xffffffff))
    except (ConnectionError, socket.timeout, OSError) as e:
        check(False, 'the server: %s (last call: %r)' % (e, last))
    finally:
        if p: p.s.close()
        open(work + '/done', 'w').close()
        try: host.wait(timeout=60)
        except subprocess.TimeoutExpired: host.kill(); host.wait()
        log.close()
        out = open(work + '/host.log', 'rb').read().decode(errors='replace')
        check('FUZZHOST OK' in out, 'fuzzhost: ' + out.strip()[-300:])
        shutil.rmtree(work, ignore_errors=True)

def run_mode(mode, tmp):
    env = dict(os.environ)
    env.pop('XDG_RUNTIME_DIR', None)
    # Commits 07fcaf21f & 1a2b70ca5 (ENV-7): /tmp fallback ignores TMPDIR unless TITANIA_TEST_HOOKS=1 + TITANIA_TEST_TMP
    env['TMPDIR'] = tmp
    env['TITANIA_TEST_HOOKS'] = '1'
    env['TITANIA_TEST_TMP'] = tmp
    r = subprocess.run([TITANIA, 'comlocal.exe', mode], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    out = r.stdout.decode(errors='replace')
    check('COMMODE OK' in out, '%s with TITANIA_TEST_TMP=%s: %s' % (mode, tmp, out.strip()[-300:]))

def dirs():
    base = tempfile.mkdtemp(prefix='comlocal-dirs-', dir=os.environ.get('TMPDIR'))
    try:
        uid = os.getuid()
        # a directory with another mode at the predictable name: skipped (left empty), falls back to private .1 (07fcaf21f/1a2b70ca5)
        t1 = base + '/open'; os.makedirs(t1 + '/titania-%d' % uid); os.chmod(t1 + '/titania-%d' % uid, 0o755)
        run_mode('comok', t1)
        check(os.listdir(t1 + '/titania-%d' % uid) == [], 'nothing made in a 0755 directory')
        st1 = os.lstat(t1 + '/titania-%d.1' % uid)
        check(stat.S_ISDIR(st1.st_mode) and stat.S_IMODE(st1.st_mode) == 0o700 and st1.st_uid == uid, '0755 fallback .1 is private')
        # a symlink to somewhere else: skipped (victim left empty), falls back to private .1
        t2 = base + '/link'; victim = base + '/victim'; os.makedirs(t2); os.makedirs(victim, 0o700)
        os.symlink(victim, t2 + '/titania-%d' % uid)
        run_mode('comok', t2)
        check(os.listdir(victim) == [], 'nothing made through a symlink')
        st2 = os.lstat(t2 + '/titania-%d.1' % uid)
        check(stat.S_ISDIR(st2.st_mode) and stat.S_IMODE(st2.st_mode) == 0o700 and st2.st_uid == uid, 'symlink fallback .1 is private')
        # all 16 fallback slots (titania-<uid> and .1..15) pre-planted with 0755 -> COM refuses to start
        t4 = base + '/full'; os.makedirs(t4)
        slots = [t4 + '/titania-%d' % uid] + [t4 + '/titania-%d.%d' % (uid, i) for i in range(1, 16)]
        for s in slots:
            os.makedirs(s); os.chmod(s, 0o755)
        run_mode('nocom', t4)
        check(all(os.listdir(s) == [] for s in slots), 'nothing made when all 16 slots are 0755')
        # a parent others may write to without the sticky bit: our directory could be renamed away (review 103 R5)
        t5 = base + '/nonsticky'; os.makedirs(t5); os.chmod(t5, 0o777)
        run_mode('nocom', t5)
        check(os.listdir(t5) == [], 'nothing made under a non-sticky world-writable parent')
        # nothing there yet: made private, and COM works; the sockets' paths are longer than sun_path (bug: the
        # server could not listen, and the client waited two minutes for it)
        t3 = base + '/fresh-' + 'x' * 64; os.makedirs(t3)
        run_mode('comok', t3)
        top = t3 + '/titania-%d' % uid
        st = os.lstat(top)
        check(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == uid, 'the made directory is private')
        coms = glob.glob(top + '/*/com')
        check(len(coms) == 1 and all(stat.S_IMODE(os.lstat(d).st_mode) == 0o700 for d in coms + [os.path.dirname(coms[0])]), 'its subdirectories are private')
        # the process list shares that checked directory (bug: it used /tmp/titania-<prefix hash> unchecked: a directory
        # another user made first, or a symlink planted there, held every process's command line and PEB address)
        procs = glob.glob(top + '/*/procs')
        check(len(procs) == 1 and stat.S_IMODE(os.lstat(procs[0]).st_mode) == 0o700 and os.path.dirname(procs[0]) == os.path.dirname(coms[0]),
              'the process list lives in the private directory: %r' % procs)
    finally:
        shutil.rmtree(base, ignore_errors=True)

fuzz()
dirs()
print('COMLOCAL FUZZ OK' if not fails else 'COMLOCAL FUZZ FAILED (%d)' % fails)
sys.exit(1 if fails else 0)

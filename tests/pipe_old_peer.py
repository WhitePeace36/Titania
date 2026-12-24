#!/usr/bin/env python3
"""test_pipe_whole_1440 old: the other end of its pipes, as a program that a Titania from before the memory files of long messages runs.

usage: pipe_old_peer.py TITANIA            (run in build*/tests, as tests/run_tests.sh does)

It opens the pipe as that version did (page "TPN7" of the .ns file, src/pipe.cpp ns_page and ns_slot; it writes c_sqos anew and knows no bits
in it), reads and writes raw packets: 4 bytes with the length of the message, then its bytes, a long one in packets of 65536 bytes.
"""
import ctypes, fcntl, glob, mmap, os, select, shutil, socket, struct, subprocess, sys, tempfile, time
if subprocess.call(['sh', '-c', '. "$1"', __file__, os.path.dirname(os.path.abspath(__file__)) + '/in_sandbox.sh']): sys.exit(2)

fails = 0
def check(cond, what):
    global fails
    if not cond: print('FAIL: old peer:', what, flush=True); fails += 1
def until(what, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        r = what()
        if r: return r
        time.sleep(0.001)
    return None

LISTENING, CONNECTED, SLOT = 1, 2, 288
class Pipe:
    def __init__(self, name):
        self.m = None
        def find():
            for f in glob.glob(run + '/titania-pipes/*.ns'):
                try: fd = os.open(f, os.O_RDWR | os.O_CLOEXEC)
                except FileNotFoundError: continue   # that of the round before
                if os.fstat(fd).st_size >= 400:
                    m = mmap.mmap(fd, 400)
                    if m[32:288].split(b'\0')[0].lower().endswith(name.encode()) and struct.unpack_from('<I', m, 0)[0] == 0x54504E37:
                        self.f, self.fd, self.m = f, fd, m
                        return True
                    m.close()
                os.close(fd)
        if not until(find): sys.exit('FAIL: old peer: no pipe ' + name)
    def get(self, off): return struct.unpack_from('<I', self.m, SLOT + off)[0]
    def put(self, off, v, how='<I'): struct.pack_into(how, self.m, SLOT + off, v)
    def lock(self, how): fcntl.fcntl(self.fd, fcntl.F_OFD_SETLKW, struct.pack('hhqqi4x', how, 0, 0, 1, 0))
    def path(self): return '%s.0.%u' % (self.f[:-3], self.get(40))
    def open(self):
        """open_client of the old version"""
        check(until(lambda: self.get(0) == LISTENING), 'the server listens')
        s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.lock(fcntl.F_WRLCK)
        gen = struct.unpack_from('<Q', self.m, 24)[0] + 1
        self.put(80, 0x202); self.put(8, os.getpid()); self.put(16, gen, '<Q')
        self.m[SLOT + 48:SLOT + 80] = bytes(32); self.m[SLOT + 88:SLOT + 112] = bytes(24)
        self.put(0, CONNECTED)
        s.connect(self.path())
        struct.pack_into('<Q', self.m, 24, gen)
        self.lock(fcntl.F_UNLCK)
        s.settimeout(5)
        return s

run = tempfile.mkdtemp()
os.chmod(run, 0o700)
prog = subprocess.Popen([os.path.abspath(sys.argv[1]), 'test_pipe_whole_1440.exe', 'old', 'Z:' + run.replace('/', '\\')], env=dict(os.environ, XDG_RUNTIME_DIR=run))
try:
    # its read sleeps and watches the .ns file only
    p = Pipe('old_wake')
    libc = ctypes.CDLL(None)
    ino = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    check(until(lambda: p.get(0) == LISTENING) and libc.inotify_add_watch(ino, p.f.encode(), 4) >= 0, 'inotify')   # IN_ATTRIB
    s = p.open()
    check(until(lambda: p.get(100) & 2), 'the data is beside the socket')
    check(select.select([ino], [], [], 1)[0], 'nobody wakes the read of an older Titania')
    s.close(); os.close(ino)
    # long messages to it
    s = Pipe('old_read').open()
    got = s.recv(200000)
    check(got == struct.pack('<I', 5) + b'bbbbb', 'it reads %d bytes: %r' % (len(got), got[:16]))
    s.close()
    # long messages from it
    p = Pipe('old_write')
    for i in range(2):
        s = p.open()
        try: s.send(struct.pack('<I', 100000) + b'A' * 65536); s.send(b'B' * 34464)
        except OSError: pass
        try: check(s.recv(10) == b'', 'the connection has not ended')
        except ConnectionError: pass
        except OSError as e: check(False, 'the connection has not ended: %s' % e)
        s.close()
    # an old server: the plain process id is the name of its socket
    p = Pipe('old_server')
    check(until(lambda: p.get(0) == LISTENING), 'the server listens')
    p.lock(fcntl.F_WRLCK)
    was = p.path(); p.put(40, p.get(40) & 0x7FFFFFFF)
    if p.path() != was: os.rename(was, p.path())
    p.lock(fcntl.F_UNLCK)
    open(run + '/ready', 'w').close()
    code = prog.wait(15)
finally:
    if prog.poll() is None: prog.kill(); prog.wait()
    shutil.rmtree(run, ignore_errors=True)
sys.exit(1 if fails or code else 0)

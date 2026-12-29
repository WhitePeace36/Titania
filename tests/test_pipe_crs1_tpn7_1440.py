#!/usr/bin/env python3
"""Regression driver for Tier 3 Batch 3E review findings (#979):
  - ext_reset: pins ns_page_ext qw_bytes/ds zeroing across DisconnectNamedPipe -> ConnectNamedPipe
    (with a legacy TPN7 peer) and across S_FREE slot reuse when live > 0.
  - spill_enospc: pins CRS-1 4 KB tmpfs backing for .sp spill files and rollback of st_size on ENOSPC
    so a smaller subsequent write never hits a sparse hole and faults a 2 MB huge page.
"""
import fcntl, glob, mmap, os, shutil, socket, struct, subprocess, sys, tempfile, time

if subprocess.call(['sh', '-c', '. "$1"', __file__, os.path.dirname(os.path.abspath(__file__)) + '/in_sandbox.sh']):
    sys.exit(2)

RT = os.path.abspath(sys.argv[1])
EXE = 'test_pipe_crs1_tpn7_1440.exe'
NSLOTS = 256
SLOT_OFF, SLOT_SZ = 288, 112
NS_PAGE_SZ = SLOT_OFF + NSLOTS * SLOT_SZ          # 28960
DS_OFF = NS_PAGE_SZ + 32                           # 28992 (64B-aligned)
DS_SZ = 320                                        # sizeof(dir_stream)
QW_IN_DS = 296                                     # offsetof(dir_stream, qw_bytes)
NS_EXT_SZ = DS_OFF + NSLOTS * 2 * DS_SZ            # 192832
LISTENING, CONNECTED = 1, 2

fails = 0
def check(cond, what):
    global fails
    if not cond:
        print('FAIL:', what, flush=True)
        fails += 1

def until(fn, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        r = fn()
        if r: return r
        time.sleep(0.002)
    return None

def find_ns(run, name):
    want = name.lower().encode()
    def probe():
        for f in glob.glob(run + '/titania-pipes/*.ns'):
            try: fd = os.open(f, os.O_RDWR | os.O_CLOEXEC)
            except FileNotFoundError: continue
            st = os.fstat(fd)
            if st.st_size >= NS_EXT_SZ:
                m = mmap.mmap(fd, NS_EXT_SZ)
                if m[32:288].split(b'\0')[0].lower().endswith(want) and struct.unpack_from('<I', m, 0)[0] == 0x54504E38:
                    return (f, fd, m)
                m.close()
            os.close(fd)
        return None
    r = until(probe)
    if not r: sys.exit('FAIL: no .ns for ' + name)
    return r

def tpn7_connect(f, fd, m, slot=0):
    base = SLOT_OFF + slot * SLOT_SZ
    check(until(lambda: struct.unpack_from('<I', m, base)[0] == LISTENING), 'slot listening for TPN7 connect')
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    fcntl.fcntl(fd, fcntl.F_OFD_SETLKW, struct.pack('hhqqi4x', fcntl.F_WRLCK, 0, 0, 1, 0))
    gen = struct.unpack_from('<Q', m, 24)[0] + 1
    sock_id = struct.unpack_from('<I', m, base + 40)[0]
    struct.pack_into('<I', m, base + 80, 0x202)
    struct.pack_into('<I', m, base + 8, os.getpid())
    struct.pack_into('<Q', m, base + 16, gen)
    m[base + 48:base + 80] = bytes(32)
    m[base + 88:base + 112] = bytes(24)
    struct.pack_into('<I', m, base, CONNECTED)
    s.connect('%s.%d.%u' % (f[:-3], slot, sock_id))
    struct.pack_into('<Q', m, 24, gen)
    fcntl.fcntl(fd, fcntl.F_OFD_SETLKW, struct.pack('hhqqi4x', fcntl.F_UNLCK, 0, 0, 1, 0))
    return s

def plant_ext(m, slot):
    d = DS_OFF + slot * 2 * DS_SZ
    # Plant stale qw_bytes + wr_lock=0, void_n=1, voids[0]={0, 1024} in both directions
    for dir_i, qv in ((0, 4096), (1, 2048)):
        off = d + dir_i * DS_SZ
        struct.pack_into('<IIQQQIIQQ', m, off, 0, 0, 0, 0, 0, 1, 0, 0, 1024)
        struct.pack_into('<I', m, off + QW_IN_DS, qv)

def check_ext_zero(m, slot, what):
    d = DS_OFF + slot * 2 * DS_SZ
    qw = (struct.unpack_from('<I', m, d + QW_IN_DS)[0], struct.unpack_from('<I', m, d + DS_SZ + QW_IN_DS)[0])
    ds_bytes = m[d:d + 2 * DS_SZ]
    check(qw == (0, 0), '%s: stale qw_bytes=%r' % (what, qw))
    check(ds_bytes == bytes(2 * DS_SZ), '%s: stale dir_stream non-zero (first non-zero at +%d)' %
          (what, next((i for i, b in enumerate(ds_bytes) if b), -1)))

def test_ext_reset():
    run = tempfile.mkdtemp(prefix='tt-ext-')
    os.chmod(run, 0o700)
    prog = subprocess.Popen([RT, EXE, 'ext_reset'], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            text=True, env=dict(os.environ, XDG_RUNTIME_DIR=run))
    def wait_tag(tag):
        for line in prog.stdout:
            line = line.strip()
            if line == tag: return True
            if line.startswith('FAIL'): print(line, flush=True)
        return False
    try:
        check(wait_tag('READY_F1A'), 'READY_F1A')
        f1, fd1, m1 = find_ns(run, 'rev_f1a')
        s1 = tpn7_connect(f1, fd1, m1, 0)
        prog.stdin.write('go\n'); prog.stdin.flush()
        check(wait_tag('CONN_F1A'), 'CONN_F1A')
        plant_ext(m1, 0)
        s1.close()
        prog.stdin.write('disc\n'); prog.stdin.flush()
        check(wait_tag('REARMED_F1A'), 'REARMED_F1A')
        check_ext_zero(m1, 0, 'DisconnectNamedPipe + ConnectNamedPipe')
        s2 = tpn7_connect(f1, fd1, m1, 0)
        s2.sendall(b'hello')
        prog.stdin.write('read\n'); prog.stdin.flush()
        check(wait_tag('READY_F1B'), 'READY_F1B')
        s2.close(); m1.close(); os.close(fd1)

        f2, fd2, m2 = find_ns(run, 'rev_f1b')
        plant_ext(m2, 1)
        prog.stdin.write('reuse\n'); prog.stdin.flush()
        check(wait_tag('REUSED_F1B'), 'REUSED_F1B')
        check_ext_zero(m2, 1, 'S_FREE slot reuse with live > 0')
        m2.close(); os.close(fd2)
        prog.stdin.write('done\n'); prog.stdin.flush()
        out = prog.stdout.read()
        rc = prog.wait(10)
        check(rc == 0 and 'PIPE EXT RESET OK' in out, 'ext_reset rc=%s out=%r' % (rc, out.strip()))
    finally:
        if prog.poll() is None: prog.kill(); prog.wait()
        shutil.rmtree(run, ignore_errors=True)

def check_4k_pages(path, what):
    st = os.stat(path)
    want_bytes = ((max(st.st_size, 1) + 4095) // 4096) * 4096
    got_bytes = st.st_blocks * 512
    check(got_bytes <= want_bytes, '%s: %d KB for %d bytes (%s)' % (what, got_bytes // 1024, st.st_size, os.path.basename(path)))

def test_spill_enospc_inner(run):
    # Probe if tmpfs gives huge pages on plain write
    probe = os.path.join(run, 'probe')
    with open(probe, 'wb') as pf: pf.write(b'\0')
    huge_active = os.stat(probe).st_blocks > 8
    os.unlink(probe)
    env = dict(os.environ, XDG_RUNTIME_DIR=run, TITANIA_TEST_HOOKS='1', TITANIA_TEST_PIPE_WMEM_MAX='16384')
    prog = subprocess.Popen([RT, EXE, 'spill_enospc'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)
    def wait_tag(tag):
        for line in prog.stdout:
            line = line.strip()
            if line == tag: return True
            if line.startswith('FAIL'): print(line, flush=True)
        return False
    filler_path = os.path.join(run, 'filler')
    try:
        check(wait_tag('SPILLED'), 'SPILLED')
        sps = glob.glob(run + '/titania-pipes/*.sp.*')
        check(len(sps) == 1, 'expected 1 .sp file, got %r' % (sps,))
        if not sps: return
        sp = sps[0]
        sz_before = os.stat(sp).st_size
        check(sz_before > 16, '.sp has spilled bytes: %d' % sz_before)
        if huge_active:
            check_4k_pages(sp, 'initial .sp')
        # Fill tmpfs with 4 KB pages leaving ~48 KB free so 128 KB fails with ENOSPC while 4 KB succeeds.
        sv = os.statvfs(run)
        free_b = sv.f_bavail * sv.f_frsize
        fill_b = max(0, (free_b - 48 * 1024) & ~4095)
        ffd = os.open(filler_path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            if fill_b > 0:
                os.ftruncate(ffd, fill_b)
                fm = mmap.mmap(ffd, fill_b)
                fm.madvise(mmap.MADV_NOHUGEPAGE)
                for off in range(0, fill_b, 4096):
                    fm[off] = 1
                fm.close()
        finally:
            os.close(ffd)
        prog.stdin.write('enospc\n'); prog.stdin.flush()
        check(wait_tag('FAILED_GROW'), 'FAILED_GROW')
        sz_after_fail = os.stat(sp).st_size
        check(sz_after_fail == sz_before, 'spill_put rollback: st_size %d != pre-failure %d' % (sz_after_fail, sz_before))
        if huge_active:
            check_4k_pages(sp, '.sp after failed growth')
        prog.stdin.write('small\n'); prog.stdin.flush()
        check(wait_tag('SMALL_OK'), 'SMALL_OK')
        if huge_active:
            check_4k_pages(sp, '.sp after small write post-ENOSPC')
        os.unlink(filler_path)
        prog.stdin.write('drain\n'); prog.stdin.flush()
        out = prog.stdout.read()
        rc = prog.wait(15)
        check(rc == 0 and 'PIPE SPILL ENOSPC OK' in out, 'spill_enospc rc=%s out=%r' % (rc, out.strip()))
    finally:
        if os.path.exists(filler_path):
            try: os.unlink(filler_path)
            except OSError: pass
        if prog.poll() is None: prog.kill(); prog.wait()

def test_spill_enospc():
    if len(sys.argv) > 2 and sys.argv[2] == '--inner':
        test_spill_enospc_inner(sys.argv[3])
        return
    d = tempfile.mkdtemp(prefix='tt-sp-')
    try:
        run = os.path.join(d, 'run')
        os.mkdir(run, 0o700)
        u, g = str(os.getuid()), str(os.getgid())
        rc = subprocess.call([
            'unshare', '-Urm', 'sh', '-c',
            'mount -t tmpfs -o huge=always,size=4m,mode=0700 tmpfs "$1" && '
            'exec bwrap --dev-bind / / --unshare-user --uid "$2" --gid "$3" "$4" -I "$5" "$6" --inner "$1"',
            'sh', run, u, g, sys.executable, os.path.abspath(__file__), RT
        ])
        check(rc == 0, 'spill_enospc subshell rc=%d' % rc)
    finally:
        shutil.rmtree(d, ignore_errors=True)

if len(sys.argv) > 2 and sys.argv[2] == '--inner':
    test_spill_enospc_inner(sys.argv[3])
    sys.exit(1 if fails else 0)

test_ext_reset()
test_spill_enospc()
if not fails:
    print('TEST_PIPE_CRS1_TPN7_1440 OK', flush=True)
sys.exit(1 if fails else 0)

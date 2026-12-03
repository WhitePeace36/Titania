# CI diagnostic: can a sibling read a PR_SET_PTRACER_ANY process (process_vm_readv) and take its fds (pidfd_getfd)?
import ctypes, os, time
libc = ctypes.CDLL(None, use_errno=True)
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
libc.syscall.restype = ctypes.c_long
class iov(ctypes.Structure): _fields_ = [('b', ctypes.c_void_p), ('n', ctypes.c_size_t)]
def target(allow):
    r, w = os.pipe(); pid = os.fork()
    if pid == 0:
        if allow: libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0)
        buf = ctypes.create_string_buffer(b'secret'); os.write(w, b'%d\n' % ctypes.addressof(buf)); time.sleep(10); os._exit(0)
    return pid, int(os.read(r, 64))
for allow in (1, 0):
    a, addr = target(allow); rd, wr = os.pipe(); b = os.fork()
    if b == 0:
        out = ctypes.create_string_buffer(6); l = iov(ctypes.addressof(out), 6); rr = iov(addr, 6)
        n = libc.process_vm_readv(a, ctypes.byref(l), 1, ctypes.byref(rr), 1, 0); e = ctypes.get_errno()
        pfd = libc.syscall(434, a, 0); fd = libc.syscall(438, pfd, 0, 0); e2 = ctypes.get_errno()
        os.write(wr, b'ptracer_any=%d vm_readv=%d/%d getfd=%d/%d' % (allow, n, e, fd, e2)); os._exit(0)
    os.waitpid(b, 0); os.kill(a, 9); os.waitpid(a, 0); print(os.read(rd, 200).decode(), end='; ')
st = dict(l.split(':\t', 1) for l in open('/proc/self/status').read().splitlines() if ':\t' in l)
print('seccomp=%s nnp=%s capeff=%s' % (st.get('Seccomp', '?').strip(), st.get('NoNewPrivs', '?').strip(), st.get('CapEff', '?').strip()))

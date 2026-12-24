# no_thread_pidfd.py ERRNO COMMAND...: runs it with pidfd_open(id, PIDFD_THREAD) failing: 22 as before Linux 6.9, 24 as without a
# free descriptor, 3 as for a thread that has just ended (a seccomp filter for x86-64 and i386)
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
LD, JEQ, RET = 0x20, 0x15, 0x06
prog = [(LD, 0, 0, 4),                               # seccomp_data.arch
        (JEQ, 1, 0, 0xC000003E), (JEQ, 0, 4, 0x40000003),
        (LD, 0, 0, 0), (JEQ, 0, 2, 434),             # pidfd_open, on both
        (LD, 0, 0, 24), (JEQ, 1, 0, 0x80),           # its flags: PIDFD_THREAD
        (RET, 0, 0, 0x7fff0000),                     # SECCOMP_RET_ALLOW
        (RET, 0, 0, 0x00050000 | int(sys.argv[1]))]  # SECCOMP_RET_ERRNO
code = ctypes.create_string_buffer(b''.join(struct.pack('=HBBI', *i) for i in prog))
fprog = ctypes.create_string_buffer(struct.pack('@HP', len(prog), ctypes.addressof(code)))
if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, fprog, 0, 0):   # PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP
    sys.exit('no_thread_pidfd.py: ' + os.strerror(ctypes.get_errno()))
os.execvp(sys.argv[2], sys.argv[2:])

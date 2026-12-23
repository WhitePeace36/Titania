# no_lock_wait.py COMMAND...: runs it with fcntl(F_OFD_SETLKW) failing with ENOLCK, as on a file system without waiting locks
# (a seccomp filter for x86-64 and i386)
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
LD, JEQ, RET = 0x20, 0x15, 0x06
prog = [(LD, 0, 0, 4),                               # seccomp_data.arch
        (JEQ, 0, 2, 0xC000003E), (LD, 0, 0, 0), (JEQ, 4, 6, 72),     # x86-64: fcntl
        (JEQ, 0, 5, 0x40000003), (LD, 0, 0, 0), (JEQ, 1, 0, 55), (JEQ, 0, 2, 221),   # i386: fcntl, fcntl64
        (LD, 0, 0, 24), (JEQ, 1, 0, 38),             # args[1]: F_OFD_SETLKW
        (RET, 0, 0, 0x7fff0000),                     # SECCOMP_RET_ALLOW
        (RET, 0, 0, 0x00050000 | 37)]                # SECCOMP_RET_ERRNO, ENOLCK
code = ctypes.create_string_buffer(b''.join(struct.pack('=HBBI', *i) for i in prog))
fprog = ctypes.create_string_buffer(struct.pack('@HP', len(prog), ctypes.addressof(code)))
if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, fprog, 0, 0):   # PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP
    sys.exit('no_lock_wait.py: ' + os.strerror(ctypes.get_errno()))
os.execvp(sys.argv[1], sys.argv[1:])

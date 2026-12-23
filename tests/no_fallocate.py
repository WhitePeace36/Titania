# no_fallocate.py COMMAND...: runs it with fallocate(2) failing with EOPNOTSUPP, as on a file system without it (a seccomp
# filter for x86-64 and i386)
import ctypes, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
LD, JEQ, RET = 0x20, 0x15, 0x06
prog = [(LD, 0, 0, 4),                               # seccomp_data.arch
        (JEQ, 0, 3, 0xC000003E), (LD, 0, 0, 0), (JEQ, 3, 4, 285),    # x86-64: fallocate
        (JEQ, 0, 3, 0x40000003), (LD, 0, 0, 0), (JEQ, 0, 1, 324),    # i386: fallocate
        (RET, 0, 0, 0x00050000 | 95),                # SECCOMP_RET_ERRNO, EOPNOTSUPP
        (RET, 0, 0, 0x7fff0000)]                     # SECCOMP_RET_ALLOW
code = ctypes.create_string_buffer(b''.join(struct.pack('=HBBI', *i) for i in prog))
fprog = ctypes.create_string_buffer(struct.pack('@HP', len(prog), ctypes.addressof(code)))
if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, fprog, 0, 0):   # PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP
    sys.exit('no_fallocate.py: ' + os.strerror(ctypes.get_errno()))
os.execvp(sys.argv[1], sys.argv[1:])

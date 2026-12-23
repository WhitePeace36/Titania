#!/bin/sh
# IP Helper's lists while they change, where the test program alone cannot make the case:
#   tables: the program's own cases; it compares counts of all sockets, so in a network namespace of its own
#   nodiag: the same with NETLINK_SOCK_DIAG refused by a seccomp filter, as in some containers: the tables come from /proc
#   processes: 300 entries in the prefix's process list, each of a living process of ours (sleep)
#   routes: 600 routes and neighbours in a network namespace of our own, ip(8) adds and removes others
# usage: live_lists.sh tables|nodiag|processes|routes RUNTIME EXE   (in the test directory)
. "$(dirname "$0")/in_sandbox.sh"
what=$1 R=$2 EXE=$3
case $what in tables|nodiag)
    # (without namespaces in the runner's network: right as long as no other test runs)
    [ -n "$LL_NET" ] || ! unshare -rn ip link set lo up 2>/dev/null || LL_NET=1 exec unshare -rn sh -c 'ip link set lo up && exec sh "$@"' sh "$0" "$@"
esac
case $what in
tables) exec "$R" "$EXE" tables ;;
nodiag)
    exec python3 -I -c '
import ctypes, os, struct, sys   # below: AUDIT_ARCH_X86_64 socket = 41, AUDIT_ARCH_I386 socket = 359
def st(code, k, jt=0, jf=0): return struct.pack("HBBI", code, jt, jf, k)
LD, JEQ, RET, ALLOW, EPERM = 0x20, 0x15, 0x06, 0x7FFF0000, 0x00050001
p = [st(LD, 4), st(JEQ, 0xC000003E, 0, 2), st(LD, 0), st(JEQ, 41, 3, 6), st(JEQ, 0x40000003, 0, 5), st(LD, 0), st(JEQ, 359, 0, 3),
     st(LD, 16), st(JEQ, 16, 0, 1), st(0x05, 1), st(RET, ALLOW), st(LD, 32), st(JEQ, 4, 0, 1), st(RET, EPERM), st(RET, ALLOW)]
code = ctypes.create_string_buffer(b"".join(p))
class Prog(ctypes.Structure): _fields_ = [("n", ctypes.c_ushort), ("p", ctypes.c_void_p)]
prog = Prog(len(p), ctypes.addressof(code))
libc = ctypes.CDLL(None, use_errno=True)
if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(prog), 0, 0): sys.exit("no seccomp: " + os.strerror(ctypes.get_errno()))
import socket
try: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4); sys.exit("the filter does not work")
except PermissionError: pass
socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0).close()
os.execv(sys.argv[1], sys.argv[1:])' "$R" "$EXE" tables
    ;;
processes)
    exec python3 -I -c '
import os, subprocess, sys, tempfile
def start(pid):
    with open("/proc/%d/stat" % pid) as f: return int(f.read().rsplit(")", 1)[1].split()[19])
with tempfile.TemporaryDirectory() as rt:
    p = subprocess.Popen(sys.argv[1:], env=dict(os.environ, XDG_RUNTIME_DIR=rt), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    for line in p.stdout:
        print(line, end="", flush=True)
        if line.startswith("ready"): break
    procs = [subprocess.Popen(["sleep", "30"]) for i in range(300)]
    try:
        dirs = [d for d, _, _ in os.walk(rt) if d.endswith("/procs")]
        entry = [e for d in dirs for e in os.listdir(d) if e.startswith("%d-" % p.pid) and "." not in e]
        assert len(dirs) == 1 and len(entry) == 1, (p.pid, [os.listdir(d) for d in dirs])
        _, ns, own = entry[0].split("-")   # <pid>-<pid namespace>-<start time, plus a constant>
        with open(dirs[0] + "/" + entry[0], "rb") as f: text = f.read()
        for q in procs:
            fd = os.open(dirs[0] + "/" + "%d-%s-%x" % (q.pid, ns, int(own, 16) - start(p.pid) + start(q.pid)), os.O_WRONLY | os.O_CREAT, 0o600); os.write(fd, text); os.close(fd)
        print(p.communicate("go\n", timeout=30)[0], end="")
    finally:
        for q in procs: q.kill(); q.wait()
        p.kill()
sys.exit(p.wait())' "$R" "$EXE" processes 300
    ;;
routes)
    if ! command -v ip >/dev/null || ! unshare -rn true 2>/dev/null; then echo "SKIP: needs ip and unshare -rn"; exit 0; fi
    exec unshare -rn sh -c '
        t=$(mktemp -d) || exit 1
        awk -v d="$t" "BEGIN { for (i = 0; i < 600; i++) { a = int(i / 200) \".\" (i % 200 + 1)
            print \"route add 10.1.\" a \"/32 dev tl0\" >(d \"/add\"); printf \"route add fd01::%x/128 dev tl0\n\", i + 1 >(d \"/add\")
            printf \"neigh add 10.3.%s lladdr 02:00:00:00:%02x:%02x nud permanent dev tl0\n\", a, i / 256, i % 256 >(d \"/add\") }
          for (r = 0; r < 100; r++) for (o = 0; o < 2; o++) for (i = 1; i <= 8; i++) { v = o ? \"del\" : \"add\"
            print \"route \" v \" 10.0.7.\" i \"/32 dev tl0\" >(d \"/storm\"); print \"route \" v \" fd00::\" i \"/128 dev tl0\" >(d \"/storm\")
            print \"neigh \" v \" 10.2.0.\" i (o ? \"\" : \" lladdr 02:00:00:00:00:01 nud permanent\") \" dev tl0\" >(d \"/storm\") } }"
        ip link set lo up && ip link add tl0 type dummy && ip link set tl0 up || { rm -rf "$t"; echo "SKIP: no dummy interface"; exit 0; }
        ip -batch "$t/add" || { rm -rf "$t"; echo "FAIL: ip -batch"; exit 1; }
        (while :; do ip -force -batch "$t/storm"; done) >/dev/null 2>&1 & s=$!
        "$1" "$2" routes 600; r=$?
        kill $s; wait $s 2>/dev/null; rm -rf "$t"; exit $r' sh "$R" "$EXE"
    ;;
esac

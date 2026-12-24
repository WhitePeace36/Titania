#!/usr/bin/env python3
"""Runs a program as a job on a pseudo terminal, as a shell with job control does, and types what it asks for ("@name", and the
prompt of pause):
  console_pty_1440.py PROGRAM...                    test_console_input_1440.c tty. Exit code: the program's; 90 and up: what this script found
  console_pty_1440.py --jobs [CASE] TITANIA EXE     its "jobs": signals, stopped jobs, more than one process on the terminal"""
import ctypes, fcntl, os, pty, re, resource, select, signal, subprocess, sys, tempfile, termios, time

KEYS = "".join(chr(97 + i % 26) for i in range(300)).encode()
INPUT = {
    b"key": [b"k"],
    b"keys": [KEYS[i:i + 7] for i in range(0, 300, 7)],
    b"mix": [b"\xc3", b"\xa9\xf0\x9f", b"\x98\x80\xe4\xb8\xad", b"a\r"],   # cut inside the characters
    b"ctrl_z": [b"\x1aabc\r"],
    b"line": [b"abcd\r"],
    b"raw": [b"r", b"aw"],
    b"getch": [b"a", b"\x1b[A", b"\xc3\xa9"],
    b"secret": [b"secret\r"],
    b"any key": [b"p"],
    b"hidden": [b"hidden\r"],
    b"edit": [b"ab\x7fc"],
    b"bad": [b"\xe9abc!!", b"\xff", b"\xc3", b"d\xc3\xa9."],
    b"lines": [b"one\r", b"two two\r", b"3\rfour\r"],
    b"again": [b"after\r"],
    b"abx": [b"abx"], b"fix": [b"\x7fc\r"], b"eot": [b"\x04", b"\r"], b"eot_wait": [b"\x04", b"\r"], b"ctrl_d": [b"ab\x04c\x04\x7fd\r"], b"wake": [b"ab\x04"], b"yes": [b"yes\r"],
    b"late": [b"\x1b[24;80R"], b"own": [b"\x1b[5;7R"],
    b"ready": [], b"cont": [], b"left": [], b"reading": [],    # only signs for jobs_case
}
IN_READ, IN_WAIT = (b"fix", b"ctrl_d", b"wake"), (b"eot_wait",)   # typed when the program reads (fix: and has the text before it), or waits
MARK = re.compile(rb"@(\w+)\r?\n|(any key) to continue")


class Job:
    """argv in a process group of its own in the foreground of a new terminal; this process is the shell. leader: argv has the
    terminal and the session for itself, as the program of a terminal window or of script(1). answers: the terminal tells the
    cursor position when it is asked; without an answer the first output takes 200 ms"""

    def __init__(self, argv, leader=False, ignore=(), answers=True):
        self.answers, self.answered = answers, 0
        self.fd, self.tty = pty.openpty()
        self.leader = leader
        if not leader:
            fcntl.ioctl(self.tty, termios.TIOCSCTTY, 0)
        self.before = self.mode()
        self.out, self.asked, self.code = b"", 0, None
        self.pid = os.fork()
        if self.pid == 0:
            if leader:
                os.setsid()
                fcntl.ioctl(self.tty, termios.TIOCSCTTY, 0)
            else:
                os.setpgid(0, 0)
                os.tcsetpgrp(self.tty, os.getpid())
            for s in (signal.SIGTTOU, signal.SIGTTIN, signal.SIGTSTP, signal.SIGHUP, signal.SIGINT):
                signal.signal(s, signal.SIG_IGN if s in ignore else signal.SIG_DFL)
            for i in range(3):
                os.dup2(self.tty, i)
            os.close(self.fd)
            resource.setrlimit(resource.RLIMIT_CORE, (1, 1))   # no core dump, also where a program takes them
            os.execvp(argv[0], argv)

    def mode(self):
        """(a failure here is the test's: nothing says then that the mode came back)"""
        m = termios.tcgetattr(self.tty)
        return m[:4] + [m[6]]

    def pump(self, seconds):
        if select.select([self.fd], [], [], seconds)[0]:
            self.out += os.read(self.fd, 65536)
        while self.answers and self.out.count(b"\x1b[6n") > self.answered:
            self.answered += 1
            os.write(self.fd, b"\x1b[1;1R")

    def type_asked(self):
        for m in list(MARK.finditer(self.out))[self.asked:]:
            self.asked += 1
            word = m.group(1) or m.group(2)
            end = time.monotonic() + 3
            while (word in IN_READ and not reads(self, word == b"fix") or word in IN_WAIT and not waits(self)) and time.monotonic() < end:
                time.sleep(0.002)
            for piece in INPUT[word]:
                os.write(self.fd, piece)
                time.sleep(0.004)
            if "SIGNS" in os.environ and INPUT[word]:
                time.sleep(0.02)               # (the kernel hands it to the terminal's other side)
                self.sign("t%d" % self.asked)

    def sign(self, name="go"):
        """what the program or the shell waits for with sign() or UNTIL_END"""
        open(os.environ["SIGNS"] + name, "w").close()

    def until(self, done, seconds=20):
        """types what the program asks for, until done(). False: the time is over"""
        end = time.monotonic() + seconds
        while not done():
            if time.monotonic() > end:
                return False
            self.pump(0.02)
            self.type_asked()
        return True

    def said(self, what, seconds=20):
        return self.until(lambda: what in self.out, seconds)

    def ended(self, flags=0):
        if self.code is None:
            p, st = os.waitpid(self.pid, os.WNOHANG | flags)
            if p and os.WIFSTOPPED(st):
                return True
            if p:
                self.code = os.waitstatus_to_exitcode(st)
        return self.code is not None

    def finish(self, seconds=20):
        """the exit code, None: it still ran. The terminal is the shell's again; the output that is left is read"""
        if not self.until(self.ended, seconds):
            return None
        if not self.leader:
            os.tcsetpgrp(self.tty, os.getpgrp())
        while select.select([self.fd], [], [], 0.05)[0]:
            self.pump(0)
        return self.code

    def kill(self):
        try:
            os.killpg(self.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def text(self):
        return re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]", b"", self.out)


def in_shell(what):
    """what() in a session of its own; its result, an exit code"""
    pid = os.fork()
    if pid == 0:
        os.setsid()
        for s in (signal.SIGTTOU, signal.SIGTTIN, signal.SIGTSTP, signal.SIGHUP, signal.SIGINT):
            signal.signal(s, signal.SIG_IGN)
        code = 97
        try:
            code = what()
        except BaseException as e:
            print("FAIL:", type(e).__name__, e, "at line", e.__traceback__.tb_lineno if e.__traceback__ else 0)
        sys.stdout.flush()
        os._exit(code)
    return pid


def tty():
    j = Job(sys.argv[1:])
    code = j.finish(100)
    if code is None:
        print("FAIL: the program still ran after 100 s")
        j.kill()
        code = 92
    after = j.mode()
    sys.stdout.write(j.text().decode("utf-8", "replace"))
    if b"secret" in j.out.replace(b"@secret", b""):
        print("FAIL: a word typed without ENABLE_ECHO_INPUT is on the terminal")
        code = code or 90
    if after != j.before:
        print("FAIL: after the program the terminal has", differ(after, j.before))
        code = code or 91
    return code


ECHO, ICANON = termios.ECHO, termios.ICANON
UNTIL_END = 'while [ ! -e "$SIGNS"end ]; do sleep 0.02; done'


os.environ["PAGER_1440"] = """if 1:
    import os, sys, termios, time
    tty = os.open("/dev/tty", os.O_RDWR)
    os.read(0, 1)
    if sys.argv[1] == "wait":
        time.sleep(0.15)
    before = termios.tcgetattr(tty)
    m = termios.tcgetattr(tty)
    m[0] &= ~(termios.ICRNL | termios.IXON)
    m[3] &= ~(termios.ICANON | termios.ECHO | termios.IEXTEN)
    m[6][termios.VMIN] = 3
    termios.tcsetattr(tty, termios.TCSANOW, m)
    own = termios.tcgetattr(tty)
    if sys.argv[1] == "wait":
        time.sleep(0.35)                       # looks at the input beside this mode
    open(os.environ["SIGNS"] + "go", "w").close()
    while os.read(0, 4096):
        pass
    time.sleep(0.05)
    print("<kept>" if termios.tcgetattr(tty) == own else "<changed>", flush=True)
    termios.tcsetattr(tty, termios.TCSANOW, before)
"""


def waits(j):
    """does it wait for keys: a mode of its own (a look does not change VSUSP), which neither edits nor echoes"""
    m = j.mode()
    return m[4][termios.VSUSP] == b"\0" and not m[3] & (ECHO | ICANON)


def reads(j, keys=False):
    """does it read a line or keys (keys: only that, as for the rest of a line it has a part of)"""
    m = j.mode()[4]
    return not keys and m[termios.VEOF] == b"\0" or m[termios.VMIN] in (0, b"\0")


def differ(a, b):
    """how the mode a is not b, "" if it is"""
    words = ["%s %#x not %#x" % (n, x, y) for n, x, y in zip(("iflag", "oflag", "cflag", "lflag"), a, b) if x != y]
    return ", ".join(words + ["cc[%d] %r not %r" % (i, x, y) for i, (x, y) in enumerate(zip(a[4], b[4])) if x != y])


def jobs_case(name, arg):
    """the list of what is wrong"""
    bad = []

    def check(ok, what):
        if not ok:
            bad.append(what)
        return ok

    run = [sys.argv[-2], sys.argv[-1], "jobs"]
    if name == "signal":
        mode, sig = arg.split()
        j = Job(run + ["read", mode])
        check(j.said(b"@ready"), "it did not start")
        check(j.until(lambda: j.mode() != j.before, 3), "the terminal's mode never changed")
        time.sleep(0.05)
        if sig == "INT":
            os.write(j.fd, b"\x03")
        else:
            os.kill(j.pid, getattr(signal, "SIG" + sig))
        check(j.finish(8) == -getattr(signal, "SIG" + sig), "it ended with %s" % j.code)
    elif name == "stop":                       # stopped and continued: SIGTSTP, SIGSTOP, and Ctrl+Z while it reads nothing
        j = Job(run + (["stop"] if arg == "key" else ["read", "secret"]))
        check(j.said(b"@ready"), "it did not start")
        check(j.until(lambda: not j.mode()[3] & ECHO, 3), "the echo never went off")
        time.sleep(0.05)
        during = j.mode()
        if arg == "key":
            os.write(j.fd, b"\x1a")
        else:
            os.killpg(j.pid, getattr(signal, "SIG" + arg))
        if check(j.until(lambda: j.ended(os.WUNTRACED), 5) and j.code is None, "it did not stop (%s)" % j.code):
            os.tcsetpgrp(j.tty, os.getpgrp())
            if arg != "STOP":
                check(j.mode() == j.before, "stopped, it left the terminal with " + differ(j.mode(), j.before))
            m = termios.tcgetattr(j.tty)       # the shell sets its own
            m[3] |= ECHO | ICANON
            termios.tcsetattr(j.tty, termios.TCSANOW, m)
            time.sleep(0.05)
            os.tcsetpgrp(j.tty, j.pid)
            os.killpg(j.pid, signal.SIGCONT)
            check(j.until(lambda: not j.mode()[3] & ECHO, 2), "continued, the echo stayed on")
            if arg == "STOP":
                check(j.until(lambda: j.mode() == during, 2), "continued, the terminal has " + differ(j.mode(), during))
            if arg == "key":
                j.sign()
                check(j.said(b"@cont"), "it did not go on")
            os.write(j.fd, b"secret\r")
            check(j.finish(8) == 0, "it ended with %s" % j.code)
            check(b"<secret>" in j.out and j.out.count(b"secret") == 1, "the line after it")
    elif name == "leave":                      # the parent ends first. sh: a script, which leaves the terminal to the child
        j = Job(["sh", "-c", '"$@"; echo shell; ' + UNTIL_END, "sh"] + run + ["leave"] if arg == "sh" else run + ["leave"])
        check(j.said(b"@left") and j.said(b"@ready"), "it did not start")
        if arg == "sh":
            check(j.said(b"shell"), "the parent did not end")
            time.sleep(0.05)
            os.write(j.fd, b"secret\r")
            check(j.said(b"<secret>", 2), "the child did not get its line")
            check(b"secret" not in j.out.replace(b"<secret>", b""), "the child's password is on the terminal")
            check(j.until(lambda: j.mode() == j.before, 2), "the child left the terminal in another mode")
            j.sign("end")
            j.finish()
        else:
            check(j.finish(8) == 0, "it ended with %s" % j.code)
            check(j.mode() == j.before, "the parent left the terminal with " + differ(j.mode(), j.before))
        j.kill()
        time.sleep(0.05)
    elif name == "hup":                        # the terminal goes away, and nothing ends the program
        j = Job(run + ["hup", arg], ignore=(signal.SIGHUP,))
        check(j.said(b"@ready") and j.until(lambda: j.mode()[4][termios.VSUSP] == b"\0", 3), "it does not wait")
        os.close(j.tty)
        os.close(j.fd)
        end = time.monotonic() + 15
        while not j.ended() and time.monotonic() < end:
            time.sleep(0.01)
        check(j.code == 0, "it ended with %s" % j.code)
        j.kill()
        return bad
    elif name == "pager":                      # PROGRAM | pager, which puts back the mode it found
        j = Job(["sh", "-c", '"$@" | { read x; m=$(stty -g </dev/tty); : >"$SIGNS"go; cat; stty "$m" </dev/tty; }', "sh"] + run + ["idle", "p" + arg])
        check(j.finish(8) == 0, "it ended with %s" % j.code)
    elif name in ("script", "left"):           # PROGRAM; read x. left: a child of it still looks at the input
        j = Job(["sh", "-c", '"$@"; echo shell; read x; echo "<$x>"', "sh"] + run + (["idle", "s" + arg] if name == "script" else ["left", arg]))
        if name == "left":
            check(j.said(b"@ready"), "it did not start")
            j.sign()
            check(j.said(b"shell"), "it did not start")
            check(j.mode() == j.before, "the terminal has " + differ(j.mode(), j.before))
            os.write(j.fd, b"yes\r")
        if arg == "d":                         # Ctrl+D in the wait is a character, as on Windows: the script gets it
            check(j.said(b"@ready"), "it did not start")
            check(j.until(lambda: waits(j), 3), "the wait edits")
            os.write(j.fd, b"\x04")
            check(j.said(b"shell"), "the wait did not end")
            os.write(j.fd, b"\r")
        check(j.said(b"<\x04>" if arg == "d" else b"<yes>", 4), "the script's read")
        j.finish()
        j.kill()
    elif name == "orphan":                     # its child reads a line in the background when the user types one for the shell
        def cpu():
            """seconds, of the processes of the job"""
            t = 0
            for p in filter(str.isdigit, os.listdir("/proc")):
                try:
                    f = open("/proc/%s/stat" % p).read().rsplit(")", 1)[1].split()
                except OSError:
                    continue
                if int(f[2]) == j.pid:
                    t += int(f[11]) + int(f[12])
            return t / os.sysconf("SC_CLK_TCK")
        j = Job(run + ["leave"])
        check(j.said(b"@left") and j.said(b"@ready") and j.finish(8) == 0, "it did not start")
        before = cpu()
        os.write(j.fd, b"typed\r")
        j.said(b"(no line end)", 1.5)
        check(cpu() - before < 0.3, "the child used %.2f s of CPU" % (cpu() - before))
        check(j.said(b"(no line end)", 2), "the child's read goes on")
        check(j.until(lambda: not cpu(), 2), "the child goes on")
        j.kill()
    elif name == "gone" and arg[:4] == "pipe": # PROGRAM | cat: the shell waits for cat too, so the program's child still has the terminal
        j = Job(["bash", "-c", 'set -m; "$@" | cat', "bash"] + run + ["gone", "getch"])
        check(j.said(b"@ready"), "it did not start")
        leader = os.tcgetpgrp(j.tty)
        def ended():
            try:
                return open("/proc/%d/stat" % leader).read().rsplit(")", 1)[1].split()[0] in "ZX"
            except OSError:
                return True
        check(leader != j.pid and not ended(), "it is no job of its own")
        for step in ("read", "end") if arg == "pipe reads" else ("end", "read"):
            j.sign(step)
            check(j.until(ended, 3) if step == "end" else j.said(b"@reading", 3), "it did not " + step)
            check(b"@reading" not in j.out or j.until(lambda: not j.mode()[3] & (ECHO | ICANON), 3), "the child's _getch has echo and lines after " + step)
        os.write(j.fd, b"k")
        check(j.finish(3) == 0 and b"k" not in j.out.split(b"@reading")[-1], "it ended with %s, or the key is shown" % j.code)
    elif name == "gone":                       # it ends, or is killed, and only then its child reads a line, gets a key or waits
        if arg == "race":                      # the child reads between its last change of the mode and its end
            os.environ.update(TITANIA_TEST_HOOKS="1", TITANIA_TEST_TTY_WAIT="400")
        j = Job(run + ["gone", arg])
        check(j.said(b"@ready") and j.until(lambda: j.mode() != j.before, 3), "it did not start")
        if arg == "kill":
            os.kill(j.pid, signal.SIGKILL)
        j.sign("end")
        check(j.until(lambda: j.mode() == j.before if arg == "race" else j.ended(), 3), "it did not end")
        j.sign("read")
        check(j.said(b"@reading", 3), "the child does not read")
        check(j.until(lambda: j.mode() == j.before, 3) if arg == "kill" else not j.until(lambda: j.mode() != j.before, 0.2),
              "the shell's terminal has " + differ(j.mode(), j.before))
        check(j.until(j.ended, 3), "it did not end")
        os.tcsetpgrp(j.tty, os.getpgrp())
        j.kill()
    elif name == "echo":                       # a key comes while the cursor position is asked for and a line read shows its text
        j = Job(run + ["echo", arg], answers=False)
        check(j.said(b"\x1b[6n", 5), "it did not ask")
        if arg:
            j.sign("asked")
        check(j.said(b"ab", 5), "the line is not shown")
        os.write(j.fd, b"x")
        if check(j.said(b"<ab>", 3), "it hangs"):
            os.write(j.fd, b"y\r")
            check(j.finish(5) == 0 and b"<xy>" in j.out, "it ended with %s, or the key is gone" % j.code)
    elif name == "flush":
        j = Job(run + ["flush"], answers=False)
        check(j.finish(8) == 0 and b"<^[5;7R>" in j.out, "it ended with %s, or did not get its answer" % j.code)
    elif name == "busy":                       # another program that starts meanwhile finds the terminal as it was
        j = Job(run + ["busy"])
        check(j.said(b"@ready"), "it did not start")
        def queued():
            """seconds that the program and the test were ready and had no CPU: not the program's fault"""
            return sum(int(open("/proc/%s/schedstat" % p).read().split()[1]) for p in (j.pid, "self")) / 1e9
        since, stays, start = None, [0], time.monotonic()
        while (now := time.monotonic()) < start + 0.7:
            other = j.mode() != j.before
            if other and since is None:
                since, idle = now, queued()
            elif not other and since is not None:
                stays.append(now - since - (queued() - idle))
                since = None
        if since is not None:
            stays.append(now - since - (queued() - idle))
        most = (now - start) / 0.009 + 2       # one in 10 ms of a clock that counts whole ms
        check(len(stays) - 1 <= most, "%d changes to another mode, not %d" % (len(stays) - 1, most))
        share = sum(stays) * 100 / (now - start)   # (each of them is longer for this loop, which holds the terminal's lock most of the time)
        check(share < 10, "the other mode is there for %d %% of the time" % share)
        took = []
        for i in range(20):
            if not check(j.until(lambda: re.search(rb"\[%d (-?\d+) us\]" % i, j.out), 5), "no look %d" % i):
                break
            took.append(int(re.search(rb"\[%d (-?\d+) us\]" % i, j.out)[1]))
            check(j.mode() == j.before, "another mode after look %d" % i)
            j.sign("k%d" % i)
        most = (sorted(took) or [0])[len(took) * 9 // 10]
        check(most < 200, "one look of ten takes %d us" % most)
        check(j.finish(8) == 0, "it ended with %s" % j.code)
    elif name == "keys":                       # typed in the wait of a program that reads keys: each one once, and no echo
        pipe, how, late = arg[:4] == "cat ", arg.replace("cat ", ""), arg[:4] == "late"
        alt = arg == "alt"                     # keys that begin as an answer, while one is due
        j = Job((["sh", "-c", '"$@" | cat', "sh"] if pipe else []) + run + ["keys", "" if late or alt else how], answers=not late and not alt)
        check(j.said(b"go"), "it did not start")
        if late:                               # the terminal's answer comes when the program waits already: it is no key
            check(j.said(b"\x1b[6n"), "it did not ask")
            time.sleep(float(arg[5:]))
            os.write(j.fd, b"\x1b[24;80R")
            held = lambda: fcntl.ioctl(j.tty, termios.FIONREAD, b"\0" * 4) != b"\0" * 4
            check(j.until(lambda: not held(), 3), "nobody reads the answer")
            time.sleep(0.05)                   # (its wait begins again)
        want = b""
        for key, shown in ((b"\x1b[", b"[db:5b]"), (b"A", b"[41:41]"), (b"\x1b[", b"[db:5b]"), (b"1", b"[31:31]"), (b"b", b"[42:62]"), (b"q", b"[51:71]")) if alt else ((b"\x7f", b"[8:8]"), (b"a", b"[41:61]"), (b"\x7f", b"[8:8]"), (b"b", b"[42:62]"), (b"\x04", b"[44:4]"),
                           (b"\x15", b"[55:15]"), (b"\x17", b"[57:17]"), (b"\x13", b"[53:13]"), (b"\x1b[A", b"[26:0]"), (b"q", b"[51:71]")):
            want += shown + b"\n"
            if not check(j.until(lambda: waits(j), 3), "the terminal edits before %r" % key):
                break
            os.write(j.fd, key)
            if not check(j.until(lambda: j.out.count(shown) == want.count(shown), 3), "no %r" % key):
                break
        code = j.finish(8)
        out = j.text().replace(b"\r\n", b"\n")
        check(code == 0 and out.endswith(b"go\n" + want), "it ended with %s, or an echo" % j.code)
    elif name == "kill" and arg == "wait":     # SIGKILL in a wait, which is raw, also after a line: nothing is left that could give the terminal back
        j = Job(run + ["idle", "ct"])
        check(j.said(b"@ready"), "it did not start")
        check(j.until(lambda: waits(j), 3), "the wait edits")
        during = j.mode()
        os.kill(j.pid, signal.SIGKILL)
        check(j.finish(8) == -signal.SIGKILL, "it ended with %s" % j.code)
        check(j.mode() == during, "after it the terminal has " + differ(j.mode(), during))
        return bad
    elif name == "kill" and arg == "line":     # SIGKILL in a read of a line: the user can go on typing. (Ctrl+D and Ctrl+Z stay characters)
        j = Job(run + ["read", "line"])
        check(j.said(b"@ready") and j.until(lambda: reads(j), 3), "it does not read")
        os.kill(j.pid, signal.SIGKILL)
        check(j.finish(8) == -signal.SIGKILL, "it ended with %s" % j.code)
        check(j.mode()[:4] == j.before[:4], "after it the terminal has " + differ(j.mode(), j.before))
        return bad
    elif name == "less":                       # PROGRAM | less: that saves the mode after its first input and sets one of its own, which a program that only writes or waits leaves alone
        j = Job(["sh", "-c", '"$@" | %s -I -c "$PAGER_1440" %s' % (sys.executable, arg), "sh"] + run + (["idle", "pw"] if arg == "wait" else ["writer", "a"]))
        check(j.finish(8) == 0 and b"<kept>" in j.out, "it ended with %s, or changed the pager's mode" % j.code)
    elif name == "kill":                       # a signal without a handler, after a look
        j = Job(run + ["idle", "cl"])
        check(j.said(b"@ready"), "it did not start")
        time.sleep(0.1)
        os.kill(j.pid, getattr(signal, "SIG" + arg))
        check(j.finish(8) == -getattr(signal, "SIG" + arg), "it ended with %s" % j.code)
    elif name == "end":                        # by itself, while it reads keys
        j = Job(["sh", "-c", '"$@"; echo shell; ' + UNTIL_END, "sh"] + run + ["debug"] if arg == "debug" else run + ["end", arg])
        check(j.said(b"@ready") and j.until(lambda: reads(j), 3) and j.mode() != j.before, "it does not read")
        j.sign("stop" if arg == "debug" else "go")
        if arg == "debug":
            check(j.said(b"shell", 8) and j.until(lambda: j.mode() == j.before, 1), "the debugger's end left the terminal with " + differ(j.mode(), j.before))
            j.sign("end")
        check(j.finish(8) is not None, "it did not end")
    elif name == "leader" and arg == "stop":   # Ctrl+Z stops no program that has the session: it goes on as before
        j = Job(run + ["stop"], leader=True)
        check(j.said(b"@ready") and j.until(lambda: not j.mode()[3] & ECHO, 3), "it did not start")
        time.sleep(0.05)
        os.write(j.fd, b"\x1a")
        time.sleep(0.1)
        j.sign()
        check(j.said(b"@cont", 5), "it did not go on")
        os.write(j.fd, b"secret\r")
        check(j.finish(8) == 0, "it ended with %s" % j.code)
        check(b"<secret>" in j.out and j.out.count(b"secret") == 1, "the line after it")
    elif name == "race":                       # typed in the moment between a change of the mode and what counts the bytes
        os.environ.update(TITANIA_TEST_HOOKS="1", TITANIA_TEST_TTY_WAIT="150")
        j = Job(run + ["race"])
        for sign, line in ((b"@ready", b"abcd"), (b"@cont", b"efgh")):
            check(j.said(sign), "it did not come to " + sign.decode())
            time.sleep(0.05)
            os.write(j.fd, line + b"\r")
        check(j.finish(8) == 0, "it ended with %s" % j.code)
        for line in (b"abcd", b"efgh"):
            check(b"<%s>" % line in j.out and j.out.count(line) == 2, "%s: %d times" % (line.decode(), j.out.count(line) - 1))
    elif name == "query" and arg[:4] == "late":   # the terminal's answer comes when the program reads a line: nobody typed it
        j = Job(run + ["query"], answers=False)
        check(j.said(b"\x1b[6n"), "it did not ask")
        time.sleep(float(arg[5:]))
        for piece in (b"\x1b[24;80R",) if arg == "late 2" else (b"x\x1b[24;", b"80R"):
            os.write(j.fd, piece)
            time.sleep(0.03)
        os.write(j.fd, b"abz\x7fc\r")
        want = b"abc" if arg == "late 2" else b"xabc"
        check(j.finish(8) == 0 and b"<%s>" % want in j.out, "it ended with %s, or the answer is in the line" % j.code)
        check(b"80R" not in j.out, "the answer is on the terminal")
    elif name == "query" and arg:              # a key that is a sequence itself, before the terminal's answer
        j = Job(run + ["query"], answers=False)
        check(j.said(b"\x1b[6n"), "it did not ask")
        os.write(j.fd, b"Rx\x1b[Ayz\x1b[1;1Rw\r" if arg == "arrow" else b"Rx\x1b[Ayz\x1b[1;")
        if arg == "pieces":                    # the answer comes in two reads
            time.sleep(0.03)
            os.write(j.fd, b"1Rw\r")
        check(j.finish(8) == 0 and b"<Rxyzw>" in j.out, "it ended with %s, or keys are gone" % j.code)
    elif name == "attach":                     # (the terminal's answer is the first row, as without one: 5 lines, then [new], however late it comes)
        j = Job(run + ["attach"])
        check(j.said(b"@ready"), "its child did not start")
        j.sign()
        check(j.finish(8) == 0, "it ended with %s" % j.code)
        check(b"[old]" in j.out and re.search(rb"\x1b\[6;1H[^H]*\[new\]", j.out), "not on the terminal, or elsewhere: %r" % j.out)
        check(j.out.count(b"\x1b[6n") == 1, "%d questions for the cursor position" % j.out.count(b"\x1b[6n"))
    elif name == "children":                   # none of them asks the terminal, which would take what is typed for their parent
        j = Job(run + ["children", arg])
        if arg == "silent":
            os.write(j.fd, b"ab\r")
        check(j.finish(8) == 0, "it ended with %s" % j.code)
        lines = list(re.finditer(rb"<\d+,\d+>", j.out))
        check(len(lines) == 4, "%d lines of 4 children" % len(lines))
        asked = j.out[:lines[-1].end() if lines else None].count(b"\x1b[6n")
        check(asked == (arg == "go"), "%d questions for the cursor position" % asked)
        check(arg == "go" or b"<ab>" in j.out, "what was typed for the parent is gone")
    elif name == "close":                      # SIGHUP and SIGTERM are CTRL_CLOSE_EVENT; every way ends the program by that signal
        sig, how = arg.split()
        # Of the 5 s that Windows gives, 0.5 are left for a handler that hangs. For the others it is 65 s: only a program that waits for it is still there after 8 s.
        os.environ.update(TITANIA_TEST_HOOKS="1", TITANIA_TEST_CLOSE_LESS="4500" if how == "hang" else "-60000")
        j = Job(run + ["close", how], leader=sig == "terminal")
        check(j.said(b"@ready") and j.until(lambda: reads(j), 3), "it did not start")
        start = time.monotonic()
        if sig == "terminal":                  # the terminal's window is closed
            os.close(j.tty)
            os.close(j.fd)
        else:
            os.kill(j.pid, getattr(signal, "SIG" + sig))
            time.sleep(0.05)
            if not j.ended():
                os.kill(j.pid, getattr(signal, "SIG" + sig))   # the shell and the kernel both send it
        while not j.ended() and time.monotonic() < start + 8:
            time.sleep(0.005)
        took = time.monotonic() - start
        check(j.code == -getattr(signal, "SIG" + ("HUP" if sig == "terminal" else sig)), "it ended with %s" % j.code)
        check(os.path.exists(os.environ["SIGNS"] + "saved2") == (how in "01"), "the handler did not save, or ran")
        check(how != "hang" or took > 0.45, "it took %.2f s" % took)
        if sig == "terminal":
            j.kill()
            return bad
    elif name == "cmd":                        # Ctrl+C, Ctrl+Break and cmd.exe: sweep301 to 303, 452 to 454, 456, 457 cmd.*
        cmd, z = [sys.argv[-2], "C:\\windows\\system32\\cmd.exe"], lambda p: "Z:" + os.path.abspath(p).replace("/", "\\")
        child = '"%s" jobs ' % z(sys.argv[-1])
        late = {"child late": "thread", "set late": "thread", "twice": "thread", "own late": "signal", "nul late": "signal", "end TERM": "thread", "end HUP": "thread"}.get(arg)
        if late:                               # cmd.exe hears of it 0.3 s later: in its signal handler, or on the thread of its control handler
            os.environ.update(TITANIA_TEST_HOOKS="1", TITANIA_TEST_CTRL_LATE=late)
        arg = arg.replace(" late", "")
        key = b"\x1c" if arg[:6] == "break " else b"\x03"
        arg = arg.replace("break ", "")
        def ctrl_c(ready):
            check(j.said(ready), "no " + ready.decode())
            if arg[:4] != "loop":
                check(j.until(lambda: (waits if arg[:5] == "pause" else reads)(j), 3), "it does not read")
            time.sleep(0.05)
            os.write(j.fd, key)
        def answer(line, after=0):
            check(j.until(lambda: j.out.count(b"Terminate batch job (Y/N)? ") > after and reads(j), 3), "no question %d" % after)
            os.write(j.fd, line + b"\r")
        def batch(line):
            bat = os.environ["SIGNS"] + "x.bat"
            with open(bat, "w", newline="") as f:
                f.write("@echo off\r\n%s\r\necho [after] [%%errorlevel%%]\r\nexit 3\r\n" % line)
            os.environ["BAT"] = z(bat)
            return z(bat)
        def without(what, *args):              # without a terminal
            r = subprocess.run(run + [what] + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
            check(r.returncode == 0, "%s ended with %d: %r" % (what, r.returncode, r.stdout))
            return r.stdout
        if arg == "nobody":                    # that exit code alone brings the question: cmd.no_event.batch.program_ends_C000013A.input_is_NUL
            r = subprocess.run(cmd + "/q /c for %i in (1 2) do echo x%i&cmd /c exit -1073741510".split(" "), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            check(r.stdout == b"x1\r\nx2\r\n", "that exit code without an event ended a loop: %r" % r.stdout)
            batch("cmd /c exit -1073741510")
            out = without("nobody", "nwcp")
            j = Job(run + ["nobody", "nwp"])   # the same with a terminal, which is not cmd's input
            check(j.finish(5) == 0, "it ended with %s" % j.code)
            for o, n in (out, 4), (j.out, 3):
                check(o.count(b"[after] [-1073741510]") == o.count(b"^CTerminate batch job (Y/N)? ") == o.count(b"Terminate") == n, "%r" % o)
                check(o.count(b"^CTerminate batch job (Y/N)? n\r") == 1, "the answer from the pipe: %r" % o)
            return bad
        if arg[:4] == "end ":                  # the signal of a closed window ends the program first: nothing of the batch file runs after it
            sig, ran = getattr(signal, "SIG" + arg[4:]), os.environ["SIGNS"] + "ran"
            p = subprocess.Popen(cmd + ["/c", batch(child + "sleep\r\necho x>>" + z(ran))], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, start_new_session=True,
                                 preexec_fn=lambda: signal.signal(sig, signal.SIG_DFL))
            check(p.stdout.read(1) == b"R", "it did not start")
            os.killpg(p.pid, sig)
            got = p.stdout.read(), p.wait(5)
            check(got == (b"", -sig) and not os.path.exists(ran), "%r, the next line ran: %s" % (got, os.path.exists(ran)))
            return bad
        if arg[:6] == "order ":                # CTV-8: the signal of tt_ctrl_settle comes while cmd's first thread handles the closing one. ptrace makes that order
            sig, ran = getattr(signal, "SIG" + arg.split()[1]), os.environ["SIGNS"] + "ran"
            ptrace, CONT, SYSCALL, SEIZE = ctypes.CDLL(None, use_errno=True).ptrace, 7, 24, 0x4206
            ptrace.argtypes = [ctypes.c_long] * 4
            p = subprocess.Popen(cmd + ["/c", batch(child + "sleep\r\necho x>>" + z(ran))], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, start_new_session=True,
                                 preexec_fn=lambda: [signal.signal(s, signal.SIG_DFL) for s in ([sig, signal.SIGINT] if arg[-3:] == "INT" else [sig])])   # (else SIGINT is ignored)
            check(p.stdout.read(1) == b"R", "it did not start")
            if not check(ptrace(SEIZE, p.pid, 0, 0) == 0, "ptrace: " + os.strerror(ctypes.get_errno())):
                os.killpg(p.pid, signal.SIGKILL)
                return bad
            os.killpg(p.pid, sig)
            calls, held = -1, False            # stops around the system calls of the settle signal's handler; -1: it has not come
            while True:
                st = os.waitpid(p.pid, 0)[1]
                if not os.WIFSTOPPED(st):
                    break
                s, how = os.WSTOPSIG(st), CONT
                if s == signal.SIGTRAP:
                    s = 0
                    if calls >= 0:
                        calls += 1
                        how = CONT if calls == 2 else SYSCALL
                        if calls == 2:         # that handler has said its word, ctrl_close below it has not ended the process
                            time.sleep(0.3)
                elif s == sig and not held:    # the program ends meanwhile, and cmd's main thread waits in tt_ctrl_settle
                    held = True
                    time.sleep(0.3)
                elif held and s in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
                    calls, how = 0, SYSCALL
                ptrace(how, p.pid, 0, s)
            p.returncode = os.waitstatus_to_exitcode(st)
            check(held and p.returncode == -sig and not os.path.exists(ran), "it ended with %s, the next line ran: %s" % (p.returncode, os.path.exists(ran)))
            return bad
        if arg == "codes":                     # nobody presses anything
            with open(os.environ["SIGNS"] + "w.bat", "w", newline="") as f:
                f.write("@reg query HKCU\\nosuch 2>nul\r\n")
            lines = "@echo off\r\ncd /d %s\r\n" % z(os.environ["SIGNS"]) + "".join('cmd /c "%s" >nul\r\necho %%errorlevel%%\r\n' % l for l, _ in CODES)
            r = subprocess.run(cmd + ["/c", batch(lines)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            for (l, code), got in zip(CODES, r.stdout.decode().split("\r\n")):
                check(got == str(code), "%s ended with %s, not %d" % (l, got, code))
            check(r.returncode == 3, "it ended with %s" % r.returncode)
            for more, out in ("", b""), (" & echo x", b"x\r\n"):   # no batch file, no event: that exit code says nothing and stays
                r = subprocess.run(cmd + ("/c cmd /c exit -1073741510" + more).split(" "), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                check((r.stdout, r.stderr, r.returncode) == (out, b"", 0x3A), "%r" % (r,))
            return bad
        if arg in OUTPUTS:
            line, to, line_end, said, code = OUTPUTS[arg]
            name = os.environ["SIGNS"] + "out"
            open(name, "w").close()
            there = lambda: open(name, "rb").read()
            j = Job(["sh", "-c", 'exec "$0" "$@" ' + to.replace("OUT", name)] + cmd + ["/c", batch(line.replace("SLEEP", child + "sleep").replace("OUT", z(name)))])
            check(j.until(lambda: there()[:1] == b"R" or there()[-2:] == b". " and waits(j), 4), "it did not start")
            time.sleep(0.05)
            os.write(j.fd, b"\x03")
            question = b"Terminate batch job (Y/N)? "
            check(j.until(lambda: question in (there() if to else j.out) and reads(j), 3), "no question")
            check(there() == said.encode(), "%r" % there())
            os.write(j.fd, line_end + b"\r")
            check(j.finish(5) == code, "it ended with %s" % j.code)
            after = b"[after] [%d]\r\n" % (0 if line == "pause" else -1073741510) if code == 3 else b""
            check(there() == said.encode() + (after if to else b"") and (to or after.strip() in j.out), "%r" % there())
            check(j.out.count(b"^C") == (line != "pause") and j.out.count(question) == (not to), "the terminal")   # (its own ^C; pause turns its echo off)
            return bad
        if arg in RECORDED:
            line, sig, given, out, err, code = RECORDED[arg]
            line = line.replace("SLEEP", child.replace('"', "") + "sleep")
            what = ["/c"] + ([batch(line[4:])] if line[:4] == "bat " else line.split(" ")) if line else []
            if isinstance(given, str):         # a file
                with open(os.environ["SIGNS"] + "line", "w+b") as f:
                    f.write(given.encode())
                source = open(os.environ["SIGNS"] + "line", "rb")
            else:
                source = subprocess.DEVNULL if given is None else subprocess.PIPE
            p = subprocess.Popen(cmd + what, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.STDOUT if err is None else subprocess.PIPE,
                                 start_new_session=True, preexec_fn=lambda: [signal.signal(s, signal.SIG_DFL) for s in (signal.SIGINT, signal.SIGQUIT)])
            if source == subprocess.PIPE and arg != "pipe empty":
                p.stdin.write(given.replace(b"SLEEP", child.encode() + b"sleep"))
                p.stdin.close()
            got = p.stdout.read(1)
            check(got == b"R", "it did not start: %r" % got)
            time.sleep(0.05)
            os.killpg(p.pid, sig)
            if arg == "pipe empty":            # it waits for the answer
                while not got.endswith(b"? ") and (c := p.stdout.read(1)):
                    got += c
                time.sleep(0.3)
                check(p.poll() is None and not select.select([p.stdout], [], [], 0)[0], "it does not wait")
                p.stdin.write(given)
                p.stdin.close()
            got += p.stdout.read()
            if arg[:8] == "commands":          # (without the prompts and the commands themselves, which Windows shows)
                check(got.startswith(b"R^C") and got.endswith(b"after\r\n"), "%r" % got)
            else:
                check(got == out.replace("QUESTION", "Terminate batch job (Y/N)? ").encode(), "%r" % got)
            check(err is None or p.stderr.read() == err, "the error output")
            check(p.wait(5) == code, "it ended with %s" % p.returncode)
            return bad
        if arg == "prompt line":               # cmd.c.prompt.program_and_echo
            j = Job(cmd)
            check(j.until(lambda: b">" in j.out and reads(j), 4), "no prompt")
            os.write(j.fd, child.encode() + b"read line & echo [sec^ond]\r")
            ctrl_c(b"@ready")
            check(j.said(b"[second]", 3) and j.until(lambda: j.out.count(b">") >= 2 and reads(j), 4), "the rest of the line")
            os.write(j.fd, b"echo [%errorlevel%]\rexit 5\r")
            check(j.finish(5) == 5 and b"[-1073741510]" in j.out, "it ended with %s" % j.code)
            return bad
        if arg == "half line":                 # an event, no key: cmd.break.prompt.text_typed (with the key the terminal itself throws the text away)
            j = Job(cmd)
            check(j.until(lambda: b">" in j.out and reads(j), 4), "no prompt")
            os.write(j.fd, b"echo lost")
            time.sleep(0.05)
            os.killpg(j.pid, signal.SIGQUIT)
            time.sleep(0.2)
            os.write(j.fd, b"echo [%errorlevel%]\r")
            check(j.said(b"\nlostecho [0]", 3), "the line")
            os.write(j.fd, b"exit 5\r")
            check(j.finish(5) == 5, "it ended with %s" % j.code)
            return bad
        if arg == "pause alone":               # cmd.c.cmd_c.pause
            j = Job(cmd + ["/c", "pause"])
            j.asked = 1                        # (MARK: no key for this one)
            ctrl_c(b"Press any key")
            check(j.finish(5) == 0 and b"^C" not in j.out, "it ended with %s" % j.code)
            return bad
        if arg[:3] == "nul":                   # a signal to both: cmd.batch.program.input_is_NUL, cmd.break.batch.input_is_NUL
            p = subprocess.Popen(cmd + ["/c", batch(child + "sleep")], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True,   # (^C: cmd.c.output_file_error_console)
                                 preexec_fn=lambda: [signal.signal(s, signal.SIG_DFL) for s in (signal.SIGINT, signal.SIGQUIT)])
            check(p.stdout.read(1) == b"R", "it did not start")
            os.killpg(p.pid, signal.SIGQUIT if arg == "nul break" else signal.SIGINT)
            got = p.stdout.read(), p.wait(5)
            check(got == (b"^CTerminate batch job (Y/N)? \r\n[after] [-1073741510]\r\n", 3), "%r" % (got,))
            return bad
        if arg == "type":                      # Ctrl+C ends a long output
            with open(os.environ["SIGNS"] + "big", "wb") as f:
                f.write(b"0123456789abcde\n" * (8 << 16))
            j = Job(cmd + ["/c", batch("echo [go]\r\ntype " + z(os.environ["SIGNS"] + "big"))])
            check(j.said(b"abcde"), "it did not start")
            os.write(j.fd, b"\x03")
            n, end = 0, time.monotonic() + 3   # (not until(): it searches all that came so far after each piece)
            while b"Terminate" not in j.out[-200:] and time.monotonic() < end and select.select([j.fd], [], [], 1)[0]:
                n += len(j.out)
                j.out = j.out[-200:] + os.read(j.fd, 65536)
                n -= 200
            answer(b"n")
            check(j.finish(5) == 3 and b"[after]" in j.out and n < 4 << 20, "it ended with %s after %d characters" % (j.code, n))
            return bad
        if arg[:7] == "prompt ":                # a batch file started at the prompt. n: its exit 3 ends cmd.exe; y: only the batch file ends
            j = Job(cmd)
            check(j.until(lambda: b">" in j.out and reads(j), 4), "no prompt")
            os.write(j.fd, batch(child + "read line").encode() + b"\r")
            ctrl_c(b"@ready")
            answer(arg[7:].encode())
            if arg == "prompt y":
                check(j.until(lambda: j.out.count(b">") >= 2 and reads(j), 4), "no prompt again")
                os.write(j.fd, b"exit 5\r")
            check(j.finish(5) == (3 if arg == "prompt n" else 5) and (b"[after]" in j.out) == (arg == "prompt n"), "it ended with %s" % j.code)
            return bad
        if arg[:6] == "input ":                # set /p in a loop, its input is no console: it does not take the Ctrl+C away, and v gets its value
            with open(os.environ["SIGNS"] + "line", "w", newline="") as f:
                f.write("new\r\n")
            body = {"input nul": "<nul set /p v=x", "input file": "(set v=old&set /p v=<%s&if !v!==old echo [lost])" % z(os.environ["SIGNS"] + "line")}[arg]
            j = Job([cmd[0], cmd[1], "/v:on", "/c", batch("echo [go]\r\nfor /l %%i in (1,1,2000000000) do " + body)])
            check(j.said(b"[go]"), "it did not start")
            for i in range(5):
                time.sleep(0.03)
                os.write(j.fd, b"\x03")
                answer(b"y" if i == 4 else b"n", i)
            check(j.finish(5) == 255 and b"[lost]" not in j.out and b"[after]" not in j.out, "it ended with %s, or v kept its old value" % j.code)
            return bad
        if arg == "commands":                  # a cmd whose commands come from a file goes on (cmd.c.commands_from_a_pipe), then the batch file asks: it got the event too
            with open(os.environ["SIGNS"] + "line", "w", newline="") as f:
                f.write(child + "sleep\r\necho [n^ext]\r\nexit 5\r\n")   # (sleep does not read the file)
            j = Job(cmd + ["/c", batch("cmd <" + z(os.environ["SIGNS"] + "line"))])
            check(j.said(b"R"), "it did not start")
            time.sleep(0.05)
            os.write(j.fd, b"\x03")
            answer(b"n")
            check(j.finish(5) == 3 and b"[after] [5]" in j.out and b"[next]" in j.out, "it ended with %s, or did not go on" % j.code)
            return bad
        if arg[:5] == "group":
            batch(child + "sleep")
            without("group", arg[6:])
            return bad
        if arg == "walk":                      # no answer to the question loses files: Ctrl+C while for /r looks for them
            top = os.environ["SIGNS"] + "t"
            for i in range(1200):
                os.makedirs("%s/%d/%d" % (top, i // 100, i))
                if i % 100 == 99:
                    open("%s/%d/%d/a.x" % (top, i // 100, i), "w").close()
            j = Job(cmd + ["/c", batch("echo [go]\r\nfor /r %s %%%%i in (*.x) do echo [x]" % z(top))])
            check(j.said(b"[go]"), "it did not start")
            os.write(j.fd, b"\x03")
            check(j.said(b"Terminate batch job (Y/N)? ", 4) and j.until(lambda: reads(j), 3), "no question")
            check(b"[x]" not in j.out, "Ctrl+C came too late")
            os.write(j.fd, b"n\r")
            check(j.finish(5) == 3 and j.out.count(b"[x]") == 12, "it ended with %s and %d of 12 files" % (j.code, j.out.count(b"[x]")))
            return bad
        if arg in ("prompt", "child"):
            j = Job(cmd)
            prompts = lambda n: check(j.until(lambda: j.out.count(b">") >= n and reads(j), 4), "no prompt %d" % n)
            prompts(1)
            if arg == "child":
                os.write(j.fd, (child + "read line\r").encode())
                ctrl_c(b"@ready")
                prompts(2)
                os.write(j.fd, b"echo [%error")
                time.sleep(0.4 if late else 0)
                os.write(j.fd, b"level%]\r")
                check(j.said(b"[-1073741510]", 3), "the error level")
            else:
                for i in (1, 2):
                    os.write(j.fd, b"echo [lost]")
                    ctrl_c(b">")
                    prompts(i + 1)
                os.write(j.fd, b"echo [al^ive]\r")
                check(j.said(b"[alive]", 3) and b"\n[lost]" not in j.out, "the line after it")
            prompts(4 if arg == "prompt" else 3)
            os.write(j.fd, b"exit 5\r")
            check(j.finish(5) == 5, "it ended with %s" % j.code)
        else:
            line = {"set": "set /p x=name? \r\necho {%x%}", "pause": "pause", "alone": "cmd /c exit -1073741510", "loop 0": "echo [go]\r\nfor /l %%i in (1,0,1) do rem", "loop one": "echo [go]\r\nfor /l %%i in (0) do rem", "loop wrap": "echo [go]\r\nfor /l %%i in (2147483646,1,2147483647) do rem", "loop": "echo [go]\r\nfor /l %%i in (1,1,2000000000) do rem", "own": child + "handler"}.get(arg, child + "read line")
            j = Job(cmd + ["/c", batch(line)])
            j.asked = int(arg == "pause")      # (MARK: no key for this one)
            ctrl_c({"set": b"name? ", "pause": b"Press any key", "alone": b"^CTerminate batch job (Y/N)? "}.get(arg, b"[go]" if arg[:4] == "loop" else b"@ready"))
            if arg == "loop":                  # another answer: it asks again
                answer(b"x")
                answer(b"y", 1)
            elif arg == "twice":               # the second one while the first is still being handled
                check(j.said(b"Terminate batch job (Y/N)? ", 3), "no question")
                os.write(j.fd, b"\x03")
                time.sleep(0.05)
                answer(b"n")
            elif arg == "set":                 # no question: n is what it reads
                check(j.until(lambda: (b"^C" if key == b"\x03" else b"^\\") in j.out and reads(j), 3), "it does not read on")
                os.write(j.fd, b"n\r")
            else:                              # alone: Ctrl+C in the question, which stays
                answer(b"y" if arg == "yes" or arg[:4] == "loop" else b"n")
            goes_on = arg != "yes" and arg[:4] != "loop"
            check(j.finish(5) == (3 if goes_on else 255), "it ended with %s" % j.code)
            check(({"set": b"[after] [0]", "own": b"[after] [0]", "pause": b"[after] [0]"}.get(arg, b"[after] [-1073741510]") in j.out) == goes_on, "the rest of the batch file")
            check(j.out.count(b"Terminate") == {"set": 0, "loop": 2}.get(arg, 1), "the number of questions")
            check(arg != "own" or b"<after>" in j.out, "a child that takes Ctrl+C itself")
            check(arg != "set" or b"{n}" in j.out, "what set /p read")
            check(arg != "pause" or b". . . ^C\r" in j.out, "the ^C of pause")
    elif name == "query":
        j = Job(run + ["query"], answers=False)
        check(j.said(b"\x1b[6n"), "it did not ask")
        os.write(j.fd, b"abx\x7fc\r\x1b[1;1R")
        check(j.finish(8) == 0, "it ended with %s" % j.code)
        check(b"<abc>" in j.out and re.search(rb"abx\x08 \x08c\r+\n", j.out), "keys typed meanwhile")
    else:
        j = Job(run + [arg or name], leader=name == "leader")
        name = arg or name
        if name == "reattach":                 # (the child's sign; "ab" stays an unfinished line)
            check(j.said(b"@ready"), "it did not start")
            os.write(j.fd, b"ab")
        if name == "handler":
            check(j.said(b"@ready") and j.until(lambda: not j.mode()[3] & ECHO, 3), "it did not start")
            time.sleep(0.05)
            os.write(j.fd, b"\x03")
        check(j.finish(15) == 0, "it ended with %s" % j.code)
        out = j.text().replace(b"\r\n", b"\n")
        if name == "ahead":
            check(b"<hidden>" in out and out.count(b"hidden") == 2, "typed ahead without echo: shown or lost")
        if name == "after":
            check(out.count(b"<abc>") == 2 and len(re.findall(rb"(?<=\n)\x08 \x08c\r*\n", out)) == 2, "Backspace after a look")
        if name == "handler":
            check(b"<after>" in out and out.count(b"after") == 1, "the line after Ctrl+C")
        if name == "cancel":
            check(b"<abcd>" in out, "the line after the cancelled reads")
        if name == "role":
            check(out.count(b"abcd\n") == 3 and "[\u00e9]".encode() in out, "the child's echo or output")
        if name == "watch":
            out = re.sub(rb"\r+\n", b"\n", out)
            for line in (b"one", b"two two", b"3", b"four"):
                check(out.count(b"<%s>" % line) == 3, "the child read %s %d times of 3" % (line.decode(), out.count(b"<%s>" % line)))
                check(len(re.findall(rb"(?<!<)\b%s\n" % line, out)) == 3, "echo of %s" % line.decode())
        if name == "look":
            check(out.count(b"<abcd>") == 3 and len(re.findall(rb"(?<!<)abcd\r*\n", out)) == 3, "a line typed ahead: shown %d times of 3" % (out.count(b"abcd") - 3))
        if name == "write":
            for c in b"ab":
                check(out.count(b"[" + bytes([c]) * 58 + b"]\n") == 150, "whole lines of %c" % c)
    if j.code is None:
        j.kill()
    check(j.mode() == j.before, "after it the terminal has " + differ(j.mode(), j.before))
    if bad:
        bad.append("output: %r" % j.text()[-300:])
    return bad


CASES = [("signal", m + " " + s) for m in ("line", "secret", "wait", "events") for s in ("INT", "TERM", "HUP")]
CASES += [("stop", "TSTP"), ("stop", "STOP"), ("stop", "key"), ("leave", ""), ("leave", "sh")]
CASES += [(n, "") for n in ("ahead", "utf8", "cancel", "handler", "role", "watch", "write", "hup", "race", "query", "look")]
CASES += [("leader", "role"), ("leader", "stop"), ("hup", "events"), ("hup", "eventsA"), ("after", "")]
CASES += [("signal", "secret " + s) for s in ("ABRT", "ALRM", "USR1")] + [("kill", s) for s in ("KILL", "ALRM", "USR1")]
CASES += [(n, how) for n in ("pager", "script", "left") for how in ("l", "w")]   # it looks, it waits
CASES += [("script", "d"), ("left", "f"), ("orphan", ""), ("busy", ""), ("keys", ""), ("keys", "look"), ("keys", "text"), ("keys", "line"), ("less", "write"), ("less", "wait"), ("query", "arrow"), ("query", "pieces"), ("query", "late 0.3"), ("query", "late 2"), ("keys", "late 0.3"), ("keys", "late 2"), ("pager", "m"), ("kill", "line"), ("reattach", ""), ("kill", "wait")]
CASES += [("keys", "cat " + how) for how in ("look", "peek", "kbhit", "mode", "read", "getch")]   # behind a pipe a wait waits for keys once the program asked for them
CASES += [("gone", how) for how in ("line", "getch", "wait", "race", "kill", "pipe", "pipe reads")] + [("echo", ""), ("echo", "2"), ("flush", ""), ("keys", "alt")]
CASES += [("end", how) for how in ("fastfail", "FatalExit", "LdrFastFailInLoaderCallout", "exception", "debug")]

GROUPS = {"events": [("close", how) for how in ("HUP 1", "HUP 0", "TERM 1", "terminal 1", "terminal 0", "HUP hang", "TERM none")] + [("attach", ""), ("children", "go"), ("children", "silent")],
          "cmd": [("cmd", how) for how in ("prompt", "child", "yes", "no", "alone", "set", "pause", "loop", "loop 0", "loop one", "loop wrap", "own", "walk")],
          "nobody": [("cmd", how) for how in ("nobody", "group break", "group c", "group stop", "group nul", "nul", "nul break", "codes")],
          "late": [("cmd", how) for how in ("child late", "set late", "own late", "nul late", "twice", "type", "break prompt", "prompt n", "prompt y", "input nul", "input file", "commands", "end TERM", "end HUP")],
          "order": [("cmd", how) for how in ("order HUP", "order TERM", "order HUP INT", "order TERM INT")]}
# cmd.exe without a terminal: its command line (bat: that line in a batch file), the event, its input (None: NUL, bytes: a pipe, a string: a file),
# its output, its error output if that goes elsewhere, its exit code. As recorded: win-26100-q1440 run29, sweep452 to 454, 456, 457
ENDED, INT, BREAK = "R^CQUESTION%s\r\n[after] [-1073741510]\r\n", signal.SIGINT, signal.SIGQUIT
RECORDED = {
    "pipe n": ("bat SLEEP", INT, b"n\r\n", ENDED % "n", None, 3),
    "pipe y": ("bat SLEEP", INT, b"y\r\n", "R^CQUESTIONy\r\n", None, 255),
    "pipe x n": ("bat SLEEP", INT, b"x\r\nn\r\n", ENDED % "x\r\nQUESTIONn", None, 3),
    "pipe empty": ("bat SLEEP", INT, b"y\r\n", "R^CQUESTIONy\r\n", None, 255),
    "pipe closed": ("bat SLEEP", INT, b"", ENDED % "", None, 3),
    "file n": ("bat SLEEP", INT, "n\r\n", ENDED % "n", None, 3),
    "file y": ("bat SLEEP", INT, "y\r\n", "R^CQUESTIONy\r\n", None, 255),
    "two outputs": ("bat SLEEP", INT, None, "RQUESTION\r\n[after] [-1073741510]\r\n", b"^C", 3),
    "handled": ("bat SLEEP 130", INT, b"y\r\n", "RHQUESTIONy\r\n", None, 255),
    "handled by Break": ("bat SLEEP 130", BREAK, b"n\r\n", "RHQUESTIONn\r\n[after] [130]\r\n", None, 3),
    "another cmd": ("bat cmd /d /c SLEEP", INT, b"y\r\n", "R^C^CQUESTIONy\r\n", None, 255),
    "/c handled": ("SLEEP 7", INT, None, "RH", None, 7),
    "/c handled by Break": ("SLEEP 7", BREAK, None, "RH", None, 7),
    "/c handled & echo": ("SLEEP 7 & echo second", INT, None, "RHsecond\r\n", None, 0),
    "/c ended": ("SLEEP", INT, None, "R^C", None, -INT),
    "commands from a pipe": ("", INT, b"SLEEP\r\necho after\r\nexit 5\r\n", "", None, 5),
    "commands and Break": ("", BREAK, b"SLEEP\r\necho after\r\nexit 5\r\n", "", None, 5),
}
# the same with a terminal: the line of the batch file, where cmd.exe's output goes, the answer, what is in that file at the question, the exit code
OUTPUTS = {
    "to a file n": ("SLEEP", ">OUT 2>&1", b"n", "R^CTerminate batch job (Y/N)? ", 3),
    "to a file y": ("SLEEP", ">OUT 2>&1", b"y", "R^CTerminate batch job (Y/N)? ", 255),
    "without errors": ("SLEEP", ">OUT", b"n", "RTerminate batch job (Y/N)? ", 3),
    "pause to a file": ("pause", ">OUT 2>&1", b"n", "Press any key to continue . . . ^C\r\nTerminate batch job (Y/N)? ", 3),
    "own redirection": ("SLEEP >OUT", "", b"n", "R", 3),
}
# exit codes of cmd /c without an event: not recorded, as before this topic (question 53)
CODES = [(l, 7) for l in ("cmd /c exit 7 & echo a", "cmd /c exit 7 || echo a", "(cmd /c exit 7) & echo a", "cmd /c exit 7 & set v=1", "cmd /c exit 7 & rem", "cmd /c exit 7 & title a",
                          "if 1==1 cmd /c exit 7 & echo a", "(cmd /c exit 7 & echo a)", "for %%i in (1) do cmd /c exit 7 & echo a", "call cmd /c exit 7 & echo a", "call cmd /c exit 7 || echo a")]
CODES += [(l, 1) for l in ("reg query HKCU\\nosuch 2>nul & echo a", "reg query HKCU\\nosuch 2>nul || echo a", "reg query HKCU\\nosuch 2>nul & set v=1",
                           "w.bat & echo a", "w.bat || echo a", "call w.bat & echo a", "(call w.bat) & echo a")]
GROUPS["recorded"] = [("cmd", how) for how in list(RECORDED) + list(OUTPUTS) + ["prompt line", "half line", "pause alone", "break child", "break set", "break pause", "break yes", "break loop wrap"]]


def jobs():
    def one(name, arg):
        def body():
            with tempfile.TemporaryDirectory() as signs:
                os.environ["SIGNS"] = signs + "/"
                bad = jobs_case(name, arg)
            if bad:
                print("FAIL %s %s: %s" % (name, arg, "\n    ".join(bad)))
            return 1 if bad else 0
        return in_shell(body)

    which = sys.argv[2] if len(sys.argv) > 4 else "1/1"   # a name, or K/N: one part of N
    part = re.fullmatch(r"(\d+)/(\d+)", which)
    todo = CASES[int(part[1]) - 1::int(part[2])] if part else GROUPS.get(which) or [c for c in CASES if c[0] == which]
    if which in ("cmd", "nobody", "late", "order", "recorded"):                       # (makes the prefix with cmd.exe in it, if it is new)
        subprocess.run([sys.argv[-2], sys.argv[-1], "jobs", "none"], stdin=subprocess.DEVNULL)
    failed, running, total = 0, 0, len(todo)
    while todo or running:
        while todo and running < 4:
            one(*todo.pop(0))
            running += 1
        failed += os.wait()[1] != 0
        running -= 1
    print("CONSOLE JOBS OK" if total and not failed else "%d of %d cases failed" % (failed, total))
    return failed != 0 or not total


if sys.argv[1] == "--jobs":
    sys.exit(jobs())
sys.exit(os.waitstatus_to_exitcode(os.waitpid(in_shell(tty), 0)[1]))

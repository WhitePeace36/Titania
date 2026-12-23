#!/usr/bin/env python3
# dirwatch_ext.py TITANIA EXE: ReadDirectoryChangesW on a tree that another, native process changes (EXE: dirwatch.exe,
# which prints what it is told). The program is stopped (SIGSTOP) while the tree changes, so its watcher finds all
# events at once, in one order: what depends on how far the watcher had got is the same in every run.
import os, shutil, signal, subprocess, sys, tempfile, time

top = tempfile.mkdtemp(prefix="ttdwext")
W, OUT, REQ = top + "/w", top + "/out", top + "/request"
fails = 0

def check(what, ok, got=""):
    global fails
    if not ok:
        fails += 1
        print("FAIL %s %s" % (what, str(got)[:600]))

def touch(p): open(p, "w").close()
def win(p): return "Z:" + p.replace("/", "\\")
def on_alarm(*_): raise TimeoutError("the program printed nothing more")

def line():
    s = p.stdout.readline()
    if not s: raise EOFError("the program ended")
    return s.decode().strip()

def until(last):   # the lines before this one
    got = []
    while True:
        s = line()
        if s == last: return got
        got.append(s)

syncs = 0
def sync():        # everything the program printed for the changes so far
    global syncs
    got = []
    while True:
        syncs += 1
        touch(W + "/sync%d" % syncs)
        while True:
            s = line()
            if s == "1 sync%d" % syncs: return got
            if not s.startswith("1 sync"): got.append(s)
            if s == "lost": break      # maybe with the marker: another one

class Stopped:
    def __enter__(self):
        sync(); time.sleep(0.02)      # idle: nothing queued
        os.kill(p.pid, signal.SIGSTOP)
        os.waitpid(p.pid, os.WUNTRACED)
    def __exit__(self, *_): os.kill(p.pid, signal.SIGCONT)

def created_in(what, files):          # each new file must be reported, under this name
    sync(); sync()                    # the scan of new directories ends before the watcher takes the next change
    for f in files: touch(W + "/" + f)
    got = sync()
    check(what, got == ["1 " + f.replace("/", "\\") for f in files], got)

# as many files as make a quadratic backlog obvious
N, ROUNDS = 8000, 2
for d in ("w/d0", "w/d1", "w/sub/deep", "w/known/deep", "w/back/deep", "out"): os.makedirs(top + "/" + d)
for r in range(ROUNDS):
    for i in range(N):
        touch(W + "/d0/one%d.%d" % (r, i))
        touch(W + "/d%d/two%d.%d" % (i & 1, r, i))
for f in ("a0", "a1"): touch(W + "/" + f)

signal.signal(signal.SIGALRM, on_alarm)
signal.alarm(30)
p = subprocess.Popen([sys.argv[1], sys.argv[2], "print", win(W), win(REQ)], stdout=subprocess.PIPE)
try:
    until("ready")

    # What is made in a new directory at once is reported too, and once. Bug: only what came after the watch was.
    def fill(names):
        for d in names:
            os.makedirs(W + "/" + d + "/in"); touch(W + "/" + d + "/f"); touch(W + "/" + d + "/in/g")
        return sorted("1 " + d + e for d in names for e in ("", "\\f", "\\in", "\\in\\g"))
    # (a new level is looked into after the changes known by then, so the first marker may come before it: one for each)
    with Stopped(): want = fill(["s%d" % i for i in range(20)])
    got = sync() + sync() + sync()
    check("made in new directories", sorted(got) == want, got)
    for r in range(5):
        want = fill(["r%d_%d" % (r, i) for i in range(40)])
        got = sync() + sync() + sync()
        check("made in new directories, watcher awake", sorted(got) == want, set(want) ^ set(got) or got)

    # Many new directories with something in them at once: a CreateDirectoryW waits until they are watched, not until all is
    # listed and reported. Bug: it listed them itself. (All records fit into the buffer: none may be lost.)
    shares = []
    for r in range(3):
        with Stopped():
            want = fill(["f%d_%d" % (r, i) for i in range(500)])
            touch(REQ)
        t, got = time.monotonic(), []
        while len(got) < len(want) + 1:
            got.append(line())
            if got[-1] == "mkdir": answer = time.monotonic() - t
        shares.append(answer / (time.monotonic() - t))
        got.remove("mkdir")
        check("many new directories", sorted(got) == want, (len(got), sorted(set(want) ^ set(got))[:5]))
    print("CreateDirectoryW while new directories are listed (share of it): " + " ".join("%.2f" % s for s in shares))
    check("CreateDirectoryW while new directories are listed", sorted(shares)[1] < 0.6, shares)

    # A directory created and renamed at once. Bug: only the old name was tried, so it was never watched.
    with Stopped():
        for i in range(20):
            os.makedirs(W + "/t%d/in" % i)
            os.rename(W + "/t%d" % i, W + "/u%d" % i)
    created_in("created and renamed", ["u%d/%s" % (i, f) for i in range(20) for f in ("x", "in/y")])

    # The same while a CreateDirectoryW handles the changes, too. Bug: the watcher went on with later ones although that
    # thread was still looking for the subdirectories, so changes in them were lost.
    for r in range(6):
        with Stopped():
            for i in range(200):
                os.makedirs(W + "/v/in"); os.rename(W + "/v", W + "/v%d_%d" % (r, i))
            touch(REQ)
        sync(); sync()
        files = ["v%d_%d/in/y" % (r, i) for i in range(200)]
        for f in files: touch(W + "/" + f)
        got = [s for s in sync() + sync() if s != "mkdir"]
        check("another thread scans", got == ["1 " + f.replace("/", "\\") for f in files], len(got))

    # The same, renamed when the watcher knows the old name but has moves out of the tree to work off. Bug: the
    # subdirectories were looked for under the old name.
    with Stopped():
        os.makedirs(W + "/t/in")
        for i in range(2000):
            touch(W + "/d%d/m" % (i & 1))
            os.rename(W + "/d%d/m" % (i & 1), OUT + "/m")
    until("1 t")
    os.rename(W + "/t", W + "/u")
    created_in("renamed before the scan", ["u/x", "u/in/y"])

    # A watched directory moved into a new one. Bug: its changes were reported under the old path.
    with Stopped():
        os.mkdir(W + "/new")
        os.rename(W + "/sub", W + "/new/sub")
    created_in("moved into a new directory", ["new/sub/x", "new/sub/deep/y"])

    # A watched directory leaves the tree and comes back, all before the watcher looks. Bug: its watch ended with the
    # move out, and what happened in it after its return was lost.
    with Stopped():
        for i in range(50):
            os.rename(W + "/back", OUT + "/back")
            os.rename(OUT + "/back", W + "/back")
            touch(W + "/back/x%d" % i); touch(W + "/back/deep/y%d" % i)
    got = sync()
    check("out and back", got == [s for i in range(50) for s in
          ("2 back", "1 back", "1 back\\x%d" % i, "1 back\\deep\\y%d" % i)], got)

    # The same, but the watcher has handled the move out before the directory returns, under another name.
    os.rename(W + "/back", OUT + "/back")
    got = sync()
    check("out", got == ["2 back"], got)
    with Stopped():
        os.rename(OUT + "/back", W + "/back2")
        touch(W + "/back2/x"); touch(W + "/back2/deep/y")
    got = sync()
    check("back later", got == ["1 back2", "1 back2\\x", "1 back2\\deep\\y"], got)

    # While it is outside it changes: nothing of that is reported, and after its return it is watched as it is then.
    os.rename(W + "/back2", OUT + "/back")
    os.rename(OUT + "/back/deep", OUT + "/deep")
    os.makedirs(OUT + "/back/other/in"); touch(OUT + "/back/other/f"); touch(OUT + "/deep/f")
    got = sync()
    check("changed outside", got == ["2 back2"], got)
    os.rename(OUT + "/back", W + "/back")
    created_in("back after a change", ["back/z", "back/other/z", "back/other/in/z"])
    touch(OUT + "/deep/g")
    got = sync()
    check("left behind outside", got == [], got)

    # The same, all before the watcher looks. Bug: its watch ended with the change outside, although the return was among
    # the next events; what happened after that was lost.
    with Stopped():
        os.rename(W + "/back", OUT + "/back")
        touch(OUT + "/back/f"); os.mkdir(OUT + "/back/n")
        os.rename(OUT + "/back", W + "/back")
        touch(W + "/back/i"); touch(W + "/back/other/i")
    got = sync()
    check("changed outside and back", got == ["2 back", "1 back", "1 back\\i", "1 back\\other\\i"], got)
    created_in("made outside", ["back/n/i"])
    with Stopped():
        os.rename(W + "/back", OUT + "/back")
        os.rename(OUT + "/back/other", W + "/other")
        touch(W + "/other/j"); touch(W + "/other/in/j")
    got = sync()
    check("a part comes back", got == ["2 back", "1 other", "1 other\\j", "1 other\\in\\j"], got)

    # 70 KB of records at once, while a request waits: it gets one, what is kept is less than the first buffer's 128 KB.
    # Bug: the request got nothing until the buffer was full, so the changes were lost.
    with Stopped():
        for i in range(2500): touch(W + "/d0/%04d" % i)
    got = sync()
    check("70 KB of records", got == ["1 d0\\%04d" % i for i in range(2500)], (len(got), got[:3]))

    # The kernel's queue is full after the first half of a rename. Bug: the directory, and all that came later, was
    # not watched any more.
    room = int(open("/proc/sys/fs/inotify/max_queued_events").read()) - 1
    with Stopped():
        for i in range(room): os.chmod(W + "/a%d" % (i & 1), 0o600)
        os.rename(W + "/known", W + "/known2")
        os.makedirs(W + "/late/in")
    until("lost")
    files = ["known2/x", "known2/deep/y", "late/in/z"]
    for f in files: touch(W + "/" + f)     # at once: "lost" is only said when everything is watched again
    got = sync()
    check("queue overflow", got == ["1 " + f.replace("/", "\\") for f in files], got)

    # Files moved out of the tree while the watcher sleeps. Bug: the work was quadratic when they came from two
    # directories in turn, and a CreateDirectoryW anywhere waited for all of it.
    times = {"one": [], "two": []}
    for r in range(ROUNDS):
        for kind in ("one", "two"):
            with Stopped():
                for i in range(N):
                    os.rename(W + "/d%d/%s%d.%d" % (i & 1 if kind == "two" else 0, kind, r, i), OUT + "/f")
            t = time.monotonic()
            touch(REQ)
            until("mkdir")
            t1 = time.monotonic()
            sync()
            times[kind].append((t1 - t, time.monotonic() - t))
    print("CreateDirectoryW, all handled (s):", {k: ["%.4f %.4f" % x for x in v] for k, v in times.items()})
    for n, what in enumerate(("CreateDirectoryW", "all changes")):
        check("two directories, " + what, min(x[n] for x in times["two"]) < 8 * max(x[n] for x in times["one"]), times)

    # A steady stream of such moves: a CreateDirectoryW must end while it goes on.
    mover = os.fork()
    if not mover:
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.alarm(20)                   # (never outlives the test)
        for d in ("d0", "d1"): touch(W + "/" + d + "/s")
        while True:
            for d in ("d0", "d1"): os.rename(W + "/" + d + "/s", OUT + "/s"); os.rename(OUT + "/s", W + "/" + d + "/s")
    try:
        t = time.monotonic()
        for i in range(5):
            touch(REQ)
            until("mkdir")
        print("5 CreateDirectoryW during a stream of moves: %.4f s" % (time.monotonic() - t))
    finally:
        os.kill(mover, signal.SIGKILL); os.waitpid(mover, 0)
    sync()
    touch(W + "/quit")
    until("1 quit")
    check("exit status", p.wait() == 0, p.returncode)

    # The queue overflowed and a big tree is scanned again. Bug: ReadDirectoryChangesW for any other directory waited for that.
    for i in range(6000): os.makedirs(top + "/big/%d" % i)
    p = subprocess.Popen([sys.argv[1], sys.argv[2], "calls", win(top + "/big"), win(REQ)], stdout=subprocess.PIPE)
    shares = []
    for r in range(3):
        until("ready")
        os.kill(p.pid, signal.SIGSTOP); os.waitpid(p.pid, os.WUNTRACED)
        for i in range(room + 2): os.chmod(top + "/big/%d" % (i & 1), 0o700)
        touch(REQ + "%d" % r)
        os.kill(p.pid, signal.SIGCONT)
        longest, total = map(float, line().split())
        shares.append((longest / total, total))
    print("longest call during a scan (share of it, ms):", shares)
    check("another directory during a scan", min(shares)[0] < 0.5, shares)
    check("exit status", p.wait() == 0, p.returncode)

    # A file replaced while Z:\\ is watched. Bug: no path was below "/", so there was no REMOVED for it. (In a sandbox with a
    # small Z:\\: the host's is in a directory that cannot be listed.)
    sandbox = ["bwrap", "--perms", "0111", "--dir", "/host", "--dev-bind", "/", "/host/r"] + \
              [a for e in os.listdir("/") for a in ("--symlink", "/host/r/" + e, "/" + e)]
    if subprocess.run(sandbox + ["true"], stderr=subprocess.DEVNULL).returncode:
        print("skip: a file replaced below Z:\\ (no usable bwrap)")
    else:
        r = subprocess.run(sandbox + ["--chdir", os.getcwd(), sys.argv[1], sys.argv[2], "root"], stdout=subprocess.PIPE)
        check("a file replaced below Z:\\", r.returncode == 0 and r.stdout.strip() == b"2 t\\b.txt", (r.returncode, r.stdout))
except (TimeoutError, EOFError) as e:
    check("no answer:", False, e)
finally:
    signal.alarm(0)
    if p.poll() is None: p.kill(); p.wait()
    shutil.rmtree(top, ignore_errors=True)
if not fails: print("DIRWATCH EXT OK")
sys.exit(1 if fails else 0)

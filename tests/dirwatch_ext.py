#!/usr/bin/env python3
# dirwatch_ext.py TITANIA EXE: ReadDirectoryChangesW on a tree that another, native process changes (EXE: dirwatch.exe,
# which prints what it is told). The program is stopped (SIGSTOP) while the tree changes, so its watcher finds all
# events at once, in one order: what depends on how far the watcher had got is the same in every run.
import os, random, shutil, signal, subprocess, sys, tempfile, time
if subprocess.call(['sh', '-c', '. "$1"', __file__, os.path.dirname(os.path.abspath(__file__)) + '/in_sandbox.sh']): sys.exit(2)

# dirwatch_ext.py TITANIA EXE moved: the changes of DW-2 instead (what the watcher does not lose, and how long others wait)
PART = sys.argv[3:]
class Done(Exception): pass
top = tempfile.mkdtemp(prefix="ttdwext")
W, OUT, REQ = top + ("/p/w" if PART else "/w"), top + "/out", top + "/request"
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
N, ROUNDS = 8000, 0 if PART else 2
for d in ("d0", "d1", "sub/deep", "known/deep", "back/deep"): os.makedirs(W + "/" + d)
os.makedirs(OUT)
if PART: os.makedirs(W + "/shut/in"); os.chmod(W + "/shut", 0)
for r in range(ROUNDS):
    for i in range(N):
        touch(W + "/d0/one%d.%d" % (r, i))
        touch(W + "/d%d/two%d.%d" % (i & 1, r, i))
for f in ("a0", "a1"): touch(W + "/" + f)

def par_dirs(fn, strict=True):
    pids, bad = [], 0
    try:
        for k in range(4):
            pid = os.fork()
            if pid == 0:
                signal.alarm(0)
                try:
                    for i in range(k, 60, 4): fn(i)
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            pids.append(pid)
        for pid in list(pids):
            _, st = os.waitpid(pid, 0)
            pids.remove(pid)
            if st != 0 and bad == 0: bad = st
    except BaseException:
        for pid in pids:
            try: os.kill(pid, signal.SIGKILL)
            except OSError: pass
        for pid in pids:
            try: os.waitpid(pid, 0)
            except OSError: pass
        raise
    if strict and bad != 0: raise OSError("parallel dir setup failed: %d" % bad)

signal.signal(signal.SIGALRM, on_alarm)
signal.alarm(30)
p = subprocess.Popen([sys.argv[1], sys.argv[2], "print", win(W), win(REQ)], stdout=subprocess.PIPE)
try:
    until("ready")

    def dw2():
        # A folder that nobody may read gets no watch. Bug: also not when its permissions changed, all in it stayed unseen.
        check("a folder that cannot be read", not os.access(W + "/shut", os.R_OK))
        with Stopped(): os.makedirs(W + "/late/in"); touch(W + "/late/f"); os.chmod(W + "/late", 0)
        got = sync() + sync()
        check("a new folder that cannot be read", got == ["1 late"], got)
        os.chmod(W + "/late", 0o700); os.chmod(W + "/shut", 0o700)
        got = sync() + sync() + sync()
        check("what is in the new one, readable now", sorted(got) == ["1 late\\f", "1 late\\in"], got)
        created_in("in folders that can be read now", ["shut/x", "shut/in/y", "late/x", "late/in/y"])

        # Many files in a few new folders: a CreateDirectoryW, and any other call that waits for the watcher, ends long before all are
        # listed. Bug: who came first listed them all, and the others waited for that.
        names = [str(j) for j in range(4000)]
        def mk_h(i):
            d = W + "/h%d" % i
            os.mkdir(d)
            dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            try:
                for nm in names: os.mknod(nm, 0o100600, 0, dir_fd=dfd)
            finally:
                os.close(dfd)
        with Stopped():
            par_dirs(mk_h)
            touch(REQ)
        t = time.monotonic()
        while line() != "mkdir": pass
        answer = time.monotonic() - t
        sync(); sync()
        total = time.monotonic() - t
        print("CreateDirectoryW while 240000 new files are listed: %.4f s of %.4f s" % (answer, total))
        check("CreateDirectoryW while new files are listed", answer < total / 3, (answer, total))
        created_in("in one of these folders", ["h59/x"])

        # The folder above the watched one gets another name. Bug: folders made after that were looked for under the old one.
        os.rename(top + "/p", top + "/q")
        os.makedirs(top + "/q/w/n/in"); touch(top + "/q/w/n/f")
        globals()["W"] = top + "/q/w"
        got = sync() + sync() + sync()
        check("new folders below a parent with a new name", sorted(got) == ["1 n", "1 n\\f", "1 n\\in"], got)
        created_in("in these", ["n/x", "n/in/y"])
    if PART:
        dw2()
        touch(W + "/quit"); until("1 quit")
        check("exit status", p.wait() == 0, p.returncode)
        raise Done

    # What is made in a new directory at once is reported too, and once. Bug: only what came after the watch was.
    def fill(names):
        for d in names:
            os.makedirs(W + "/" + d + "/in"); touch(W + "/" + d + "/f"); touch(W + "/" + d + "/in/g")
        return sorted("1 " + d + e for d in names for e in ("", "\\f", "\\in", "\\in\\g"))
    def rm(d): shutil.rmtree(d)
    def clear(names):                 # (8192 directories are watched at most)
        for d in names: rm(W + "/" + d)
        sync()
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
        clear(["f%d_%d" % (r, i) for i in range(500)])
    print("CreateDirectoryW while new directories are listed (share of it): " + " ".join("%.2f" % s for s in shares))
    check("CreateDirectoryW while new directories are listed", sorted(shares)[1] < 0.6, shares)

    # A later change does not overtake what was in many new directories. Bug: the next request handled it before the watcher
    # had listed them.
    for r in range(3):
        with Stopped(): want = fill(["g%d_%d" % (r, i) for i in range(500)])
        got = sync() + sync() + sync()
        check("order after many new directories", sorted(got) == want, (len(got), sorted(set(want) ^ set(got))[:5]))
        clear(["g%d_%d" % (r, i) for i in range(500)])

    # Every kind of change, by another process, in or of a new directory D (with f and in/g), in every state of its watch.
    # E: another name next to D, O: a directory outside the tree (with x and y/h). Records: + ADDED, - REMOVED, < and > the
    # names of a rename. "listed": D is known, then the change; what Windows reports. "watched": D and its files are made at
    # once, the change begins with the first record: the same as listed after "+D +D/f +D/in +D/in/g", but these may be there
    # under the new path (moved: old=new), and those that left or ended before they were looked for may be missing (never:
    # each group as a whole). "unwatched": all is over before D gets a watch: D itself, and what is in it then.
    def new(d, n): os.makedirs(d); touch(d + "/" + n)
    mv, base = os.rename, "+D +D/f +D/in +D/in/g "
    g, inner, moved_in, moved_D = ["+D/in/g -D/in/g"], "+D +D/f +D/in ", "+D/in/g=+D/in2/g", "+D/f=+E/f +D/in=+E/in +D/in/g=+E/in/g"
    CHANGES = [   # what, how, listed, watched: moved, never; unwatched
        ("file created", lambda D, E, O: touch(D + "/n"), "+D/n", "", [], base + "+D/n"),
        ("file deleted", lambda D, E, O: os.unlink(D + "/f"), "-D/f", "", [], "+D +D/in +D/in/g"),
        ("file renamed", lambda D, E, O: mv(D + "/f", D + "/f2"), "<D/f >D/f2", "", [], "+D +D/f2 +D/in +D/in/g"),
        ("file renamed onto another", lambda D, E, O: (touch(D + "/t"), mv(D + "/t", D + "/f")), "+D/t <D/t >D/f", "", ["+D/f"], base),
        ("file into another directory", lambda D, E, O: mv(D + "/f", D + "/in/f"), "-D/f +D/in/f", "", [], "+D +D/in +D/in/f +D/in/g"),
        ("file moved in", lambda D, E, O: mv(O + "/x", D + "/x"), "+D/x", "", [], base + "+D/x"),
        ("file moved out", lambda D, E, O: mv(D + "/f", O + "/f"), "-D/f", "", [], "+D +D/in +D/in/g"),
        ("file deleted and created", lambda D, E, O: (os.unlink(D + "/f"), touch(D + "/f")), "-D/f +D/f", "", [], base),
        ("directory created", lambda D, E, O: new(D + "/m", "h"), "+D/m +D/m/h", "", [], base + "+D/m +D/m/h"),
        ("directory created and renamed", lambda D, E, O: (new(D + "/m/n", "h"), mv(D + "/m", D + "/m2")),
         "+D/m <D/m >D/m2 +D/m2/n +D/m2/n/h", "+D/m2/n=+D/m/n +D/m2/n/h=+D/m/n/h", [], base + "+D/m2 +D/m2/n +D/m2/n/h"),
        ("directory deleted", lambda D, E, O: rm(D + "/in"), "-D/in/g -D/in", "", g, "+D +D/f"),
        ("directory renamed", lambda D, E, O: mv(D + "/in", D + "/in2"), "<D/in >D/in2", moved_in, [], "+D +D/f +D/in2 +D/in2/g"),
        ("directory renamed and created", lambda D, E, O: (mv(D + "/in", D + "/in2"), new(D + "/in", "k")),
         "<D/in >D/in2 +D/in +D/in/k", moved_in, [], inner + "+D/in/k +D/in2 +D/in2/g"),
        ("directory into another", lambda D, E, O: mv(D + "/in", E), "-D/in +E", "+D/in/g=+E/g", [], "+D +D/f +E"),
        ("directory moved in", lambda D, E, O: mv(O + "/y", D + "/y"), "+D/y", "", [], base + "+D/y +D/y/h"),
        ("directory moved out", lambda D, E, O: mv(D + "/in", O + "/in"), "-D/in", "", ["+D/in/g"], "+D +D/f"),
        ("directory deleted and created", lambda D, E, O: (rm(D + "/in"), new(D + "/in", "k")), "-D/in/g -D/in +D/in +D/in/k", "", g, inner + "+D/in/k"),
        ("D renamed", lambda D, E, O: mv(D, E), "<D >E", moved_D, [], "+D <D >E +E/f +E/in +E/in/g"),
        ("D renamed and created", lambda D, E, O: (mv(D, E), new(D, "k")), "<D >E +D +D/k", moved_D, [],
         "+D <D >E +E/f +E/in +E/in/g +D +D/k"),
        ("D deleted", lambda D, E, O: rm(D), "-D/f -D/in/g -D/in -D", "", g, "+D -D"),
        ("D deleted and created", lambda D, E, O: (rm(D), new(D, "k")), "-D/f -D/in/g -D/in -D +D +D/k", "", g, "+D -D +D +D/k"),
        ("D moved out", lambda D, E, O: mv(D, O + "/D"), "-D", "", ["+D/f", "+D/in", "+D/in/g"], "+D -D"),
        ("D moved out and in", lambda D, E, O: (mv(D, O + "/D"), mv(O + "/D", E)), "-D +E", "", ["+D/f", "+D/in", "+D/in/g"], "+D -D +E"),
    ]
    def by_path(records):
        d = {}
        for r in records: d[r[1:]] = d.get(r[1:], "") + r[0]
        return d
    def after(records, there=()):   # the names then; None: one is not there when it is used, or not the directory that it is in
        there = set(there)
        below = lambda p: {q for q in there if q == p or q.startswith(p + "/")}
        for r in records:
            p = r[1:]
            if "/" in p and p.rsplit("/", 1)[0] not in there or r[0] in "-<" and p not in there or r[0] == "+" and p in there: return None
            if r[0] in "-<": left = below(p); there -= left; old = p
            elif r[0] == "+": there.add(p)
            else: there |= {p + q[len(old):] for q in left}
        return there
    def possible(listed, moved, never):   # each may be so or not
        some = [(m.split("="), 0) for m in moved.split()] + [(n.split(), 1) for n in never]
        for bits in range(1 << len(some)):
            want = (base + listed).split()
            for b, (what, gone) in enumerate(some):
                if not bits >> b & 1: continue
                if gone:
                    for n in what: want.remove(n)
                else: want[want.index(what[0])] = what[1]
            yield by_path(want)
    def signs(got):          # as records: (the name in W, sign and path)
        return [(s[2:].replace("\\", "/"), {"1": "+", "2": "-", "4": "<", "5": ">"}.get(s[0], "?")) for s in got]
    COPIES = 8
    for state in ("listed", "unwatched", "watched", "watched, all at once", "watched"):
        syncs += 1
        cases = [(c, "%s%d_%d" % ("ABCDEFGHIJKLMNOPQRSTUVWXYZ"[n], syncs, j)) for n, c in enumerate(CHANGES) for j in range(COPIES)]
        for c, d in cases: new(OUT + "/" + d, "x"); new(OUT + "/" + d + "/y", "h")
        def change():
            for c, d in cases: c[1](W + "/" + d, W + "/" + d + "e", OUT + "/" + d)
        got = []
        with Stopped():
            fill([d for c, d in cases])
            if state == "unwatched": change()
        if state == "listed":
            for i in range(4): sync()
            with Stopped(): change()
        elif state != "unwatched":
            got.append(line())             # all D have a watch before the first record comes
            if state != "watched":
                os.kill(p.pid, signal.SIGSTOP); os.waitpid(p.pid, os.WUNTRACED)
            change()
            os.kill(p.pid, signal.SIGCONT)
        for i in range(7): got += sync()
        of = {}
        for name, sign in signs(got):
            top_dir, slash, rest = name.partition("/")
            of.setdefault(top_dir.rstrip("e"), []).append(sign + ("E" if top_dir.endswith("e") else "D") + slash + rest)
        for (what, how, listed, moved, never, unwatched), d in cases:
            records = of.pop(d, [])
            if state == "listed": ok = by_path(records) == by_path(listed.split()) and after(records, by_path(base.split())) is not None
            elif state == "unwatched": ok = by_path(records) == by_path(unwatched.split()) and after(records) is not None
            else: ok = by_path(records) in possible(listed, moved, never) and after(records) is not None
            check("%s, D %s:" % (what, state), ok, " ".join(records))
        check("records of nothing, D %s:" % state, not of, of)
        clear([d for d in os.listdir(W) if d.rstrip("e") in {d for c, d in cases}])

    # Such changes at random while the watcher works, names come again: whoever applies the records has the tree in the end.
    # (No directory changes its parent: from one without a watch it would come as from outside, see "directory into another".)
    rnd = random.Random(1440)
    def tree(d): return {os.path.relpath(p + "/" + n, W) for p, ds, fs in os.walk(W + "/" + d) for n in ds + fs} | {d}
    for r in range(6):
        syncs += 1
        z = "z%d" % syncs
        os.mkdir(W + "/" + z)
        for i in range(400):
            dirs = [d for d, _, _ in os.walk(W + "/" + z)]
            d, e = rnd.choice(dirs), rnd.choice(dirs)
            a, b = (d + "/" + rnd.choice("abcd") for _ in range(2))
            if not os.path.exists(a): new(a, "f") if rnd.random() < 0.6 else touch(a)
            elif os.path.isdir(a) and rnd.random() < 0.4: rm(a)
            elif os.path.isdir(a):
                if not os.path.exists(b): mv(a, b)
            elif rnd.random() < 0.5: os.unlink(a)
            elif not os.path.exists(e + "/" + a[-1]): mv(a, e + "/" + a[-1])
        got = []
        for i in range(12): got += sync()
        records = [sign + name for name, sign in signs(got)]
        there = after(records)
        check("the tree after random changes", there == tree(z), there and sorted(there ^ tree(z)) or records[-20:])
        clear([z])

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
except Done: pass
except (TimeoutError, EOFError) as e:
    check("no answer:", False, e)
finally:
    signal.alarm(0)
    if p.poll() is None: p.kill(); p.wait()
    if PART and os.path.isdir(W + "/h0"):
        def rm_h(i):
            d = W + "/h%d" % i
            try:
                dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    for nm in os.listdir(dfd): os.unlink(nm, dir_fd=dfd)
                finally:
                    os.close(dfd)
                os.rmdir(d)
            except OSError:
                pass
        try: par_dirs(rm_h, strict=False)
        except OSError: pass
    shutil.rmtree(top, ignore_errors=True)
if not fails: print("DIRWATCH EXT OK")
sys.exit(1 if fails else 0)

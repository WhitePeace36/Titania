#!/usr/bin/env python3
"""Runs Titania's test programs on real Windows (own-tests.yml): run.py PACK SHARD SHARDS OUT.json PASS
PACK: jobs.json (pick.py), tests/ (the programs), http_server.py and tls_echo.py. Every job is a process of its own in a
new directory with its files, a fresh environment and 20 s. Pass 1: 3 at a time; pass 2: one at a time, and with
OWN_TRACE (own.c: goes on after a crash) and 90 s if pass 1 crashed or hung. SHARD "last": the jobs marked last, both
passes one at a time. A job has at most 3 GB and 300 processes, and the proxy settings of the user are reset after it: a
test that eats the machine or sets a proxy cuts the runner off, and all results of the shard are lost."""
import ctypes, json, os, re, shutil, struct, subprocess, sys, threading, time, winreg
from ctypes import wintypes as w

LIMIT, LIMIT_TRACE, DEADLINE = 20, 90, time.time() + 25 * 60
ROOT = "C:\\t"
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateJobObjectW.restype = w.HANDLE
k.CreateJobObjectW.argtypes = [w.LPVOID, w.LPCWSTR]
k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
k.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
k.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
k.CloseHandle.argtypes = [w.HANDLE]
resume = ctypes.WinDLL("ntdll").NtResumeProcess
resume.argtypes = [w.HANDLE]
KEEP = re.compile(r"(?i)^(SystemRoot|SystemDrive|windir|ComSpec|PATHEXT|OS|NUMBER_OF_PROCESSORS|PROCESSOR_.*|HOMEDRIVE|HOMEPATH|"
                  r"USERPROFILE|USERNAME|USERDOMAIN.*|COMPUTERNAME|LOGONSERVER|SESSIONNAME|APPDATA|LOCALAPPDATA|PROGRAMDATA|"
                  r"ALLUSERSPROFILE|PUBLIC|ProgramFiles.*|ProgramW6432|CommonProgram.*)$")
SYS = os.environ["SystemRoot"]
ENV = {a: b for a, b in os.environ.items() if KEEP.match(a)}
ENV["PATH"] = ";".join([SYS + "\\system32", SYS, SYS + "\\System32\\Wbem", SYS + "\\System32\\WindowsPowerShell\\v1.0"])
ports, printing = {}, threading.Lock()

def clean(s):
    for a, b in ((os.environ.get("USERNAME", ""), "<user>"), (os.environ.get("COMPUTERNAME", ""), "<pc>")):
        if len(a) > 2:
            s = re.sub(re.escape(a), b, s, flags=re.I)
    return s

def servers(pack):
    env = dict(os.environ, PATH=os.environ["PATH"] + ";C:\\Program Files\\Git\\usr\\bin;C:\\Program Files\\Git\\mingw64\\bin")
    for script, files in (("http_server.py", [["http"]]), ("http_server.py", [["--tls", "https"]]), ("tls_echo.py", [["echo", "chain"]])):
        a = files[0]
        names = [x for x in a if x != "--tls"]
        paths = [os.path.join(ROOT, "port-" + n) for n in names]
        for p in paths:
            if os.path.exists(p): os.remove(p)
        cmd = [sys.executable, "-I", os.path.join(pack, script)] + a[:len(a) - len(names)] + [paths[0], "3600"] + paths[1:]
        subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        for n, p in zip(names, paths):
            for _ in range(100):
                if os.path.exists(p) and open(p).read().strip():
                    ports[n] = open(p).read().strip(); break
                time.sleep(0.1)
    print("servers:", sorted(ports))

def lines(exe, offsets):
    """{return address, an offset in the .exe: "x.c:line(function)" of its call}, only for the test's own files"""
    d = open(exe, "rb").read(1024)
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    base = struct.unpack_from("<Q", d, pe + 24 + 24)[0] if struct.unpack_from("<H", d, pe + 24)[0] == 0x20B else struct.unpack_from("<I", d, pe + 24 + 28)[0]
    tool = shutil.which("addr2line") or "C:\\mingw64\\bin\\addr2line.exe"
    try:
        r = subprocess.run([tool, "-f", "-e", exe], input="".join("%x\n" % (base + max(int(o, 16) - 1, 0)) for o in offsets), capture_output=True, text=True, timeout=60).stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        return {}
    out = {}
    for o, fn, at in zip(offsets, r[::2], r[1::2]):
        m = re.search(r"tests[/\\](.+:\d+)", at)
        if m:
            out[o] = "%s(%s)" % (m.group(1), fn)
    return out

def one(pack, i, job, trace):
    d = os.path.join(ROOT, "%d%s" % (i, "t" if trace else ""))
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(os.path.join(d, "tmp"))
    for f in [job["exe"] + ".exe"] + job["files"]:
        to = os.path.join(d, f)
        os.makedirs(os.path.dirname(to), exist_ok=True)
        shutil.copyfile(os.path.join(pack, "tests", f), to)
    exe = os.path.join(d, job["exe"] + ".exe")
    env = dict(ENV, TEMP=d + "\\tmp", TMP=d + "\\tmp", **({"OWN_TRACE": "5"} if trace else {}))
    args = [ports.get(a[1:-1], "0") if a[:1] == "{" else a for a in job["args"]]
    log = os.path.join(ROOT, "%d.log" % i)
    jo = k.CreateJobObjectW(None, None)
    lim = (ctypes.c_byte * 144)()                       # JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    struct.pack_into("<I", lim, 16, 0x2000 | 0x800 | 0x200 | 8)     # KILL_ON_JOB_CLOSE, BREAKAWAY_OK, JOB_MEMORY, ACTIVE_PROCESS
    struct.pack_into("<I", lim, 40, 300)
    struct.pack_into("<Q", lim, 120, 3 << 30)
    k.SetInformationJobObject(jo, 9, lim, 144)
    t0, rc = time.time(), None
    with open(log, "wb") as out:
        try:                                            # CREATE_SUSPENDED, NO_WINDOW, DEFAULT_ERROR_MODE
            p = subprocess.Popen([exe] + args, cwd=d, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out, creationflags=4 | 0x08000000 | 0x04000000)
        except OSError as e:
            k.CloseHandle(jo)
            return dict(rc="nostart", sec=0, out="cannot start: %s" % e.winerror)
        k.AssignProcessToJobObject(jo, int(p._handle))
        resume(int(p._handle))
        try:
            rc = p.wait(LIMIT_TRACE if trace else LIMIT) & 0xFFFFFFFF
        except subprocess.TimeoutExpired:
            rc = "timeout"
        k.TerminateJobObject(jo, 1)
        k.CloseHandle(jo)
    sec = round(time.time() - t0, 1)
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0, winreg.KEY_SET_VALUE) as h:
            winreg.SetValueEx(h, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            for v in ("ProxyServer", "AutoConfigURL"):
                try: winreg.DeleteValue(h, v)
                except OSError: pass
    except OSError: pass
    b = open(log, "rb").read()
    if len(b) > 120000:
        b = b[:80000] + b"\n[...]\n" + b[-40000:]
    s = b.decode("utf-8", "replace").replace("\r", "").replace("\0", "")
    s = clean(s.replace(d, "<dir>"))
    if trace:
        pat = re.compile(r"(^OWN .*prog=)([0-9a-f,]*)$", re.M)
        at = lines(exe, sorted({x for m in pat.finditer(s) for x in m.group(2).split(",") if x}))
        s = pat.sub(lambda m: m.group(1) + " < ".join(dict.fromkeys(at[x] for x in m.group(2).split(",") if x in at)), s)
    shutil.rmtree(d, ignore_errors=True)
    return dict(rc=rc, sec=sec, out=s)

def main():
    pack, shard, shards, outf = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
    jobs = [j for j in json.load(open(os.path.join(pack, "jobs.json"))) if not j.get("missing")]
    normal = [j for j in jobs if not j["last"]]
    mine = [j for j in jobs if j["last"]] if shard == "last" else normal[int(shard)::shards]
    os.makedirs(ROOT, exist_ok=True)
    servers(pack)
    if sys.argv[5] == "2" and os.path.exists(outf):
        res = json.load(open(outf))
    else:
        res = [dict(exe=j["exe"], args=j["args"], marker=j["marker"], want=j["rc"]) for j in mine]
    def save():
        json.dump(res, open(outf + ".new", "w"), indent=0); os.replace(outf + ".new", outf)
    todo, lock = iter(range(len(mine))), threading.Lock()
    def worker():
        while time.time() < DEADLINE:
            with lock:
                i = next(todo, None)
            if i is None:
                return
            r = one(pack, i, mine[i], False)
            with lock:
                res[i]["p1"] = r
                save()
            with printing:
                print(1, mine[i]["exe"], r["rc"], r["sec"], flush=True)
    ts = [] if sys.argv[5] == "2" else [threading.Thread(target=worker) for _ in range(1 if shard == "last" else 3)]
    [t.start() for t in ts]; [t.join() for t in ts]
    for i, j in enumerate(mine if sys.argv[5] == "2" else []):
        a = res[i].get("p1")
        if not a or time.time() > DEADLINE:
            continue
        bad = a["rc"] == "timeout" or (isinstance(a["rc"], int) and a["rc"] >= 0x80000000)
        res[i]["p2"] = r = one(pack, i, j, bad)
        print(2, j["exe"], r["rc"], r["sec"], "trace" if bad else "", flush=True)
        save()
    print("jobs %d, second pass %d" % (len(res), sum("p2" in r for r in res)))

main()

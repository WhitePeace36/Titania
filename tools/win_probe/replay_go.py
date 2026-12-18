#!/usr/bin/env python3
"""Upstream Go standard library tests (GOOS=windows, CGO_ENABLED=0: pure-Go static .exe files that import Windows
system DLLs only) as a Windows oracle (Blueprint #19).

  replay_go.py build ARCH BINDIR --go VERSION [--log LOG]
      CI: `go test -c -trimpath -ldflags="-s -w"` of every PACKAGES entry (GOARCH amd64 for x64, 386 for x86) ->
      BINDIR/<binary>.exe, BINDIR/goroot/ (the part of GOROOT the tests read: every package directory as go test
      sees it, src/<pkg>/ with its files and testdata/, and EXTRA) and BINDIR/VERSION.txt; fails unless `go version`
      is VERSION
  replay_go.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 60] [--batch-timeout 600]
      CI on windows-latest: every test `<binary>.exe -test.list .*` prints (benchmarks never run), -j binaries
      at a time, each as `go test -json -short` runs it (-test.v=test2json -test.short -test.paniconexit0) in
      src/<pkg> of a fresh copy of goroot/, with its own TEMP/TMP, without the go command on PATH or any GO*
      variable: a test that needs `go build` or GOROOT skips, as it does under Titania.
  replay_go.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 60] [--batch-timeout 600] [--out DIR] [--only RE]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces: loopback only), each
      worker with its own prefix (and so its own TEMP), HOME and XDG_RUNTIME_DIR; the binaries and goroot/ are bound
      read-only, each run gets a fresh writable copy of goroot/ as on Windows. Writes DIR/titania_go_<arch>.tsv,
      DIR/diff_go_<arch>.md and DIR/logs/<arch>/<binary>/{_batch<N>,<Test>}.txt.
  replay_go.py selftest

How a binary runs: one batch process for its tests (-test.run '^(A|B|...)$', -test.timeout = --batch-timeout); a
top-level test's status is its own ^V-framed "--- PASS|FAIL|SKIP: NAME (..s)" line (the test2json framing: a test's
own output cannot forge it). When the batch dies (crash, --batch-timeout, no output for --timeout seconds) each test
it had started without a result runs once alone (-test.run '^NAME$', -test.timeout = --timeout) and the tests it had
not started go to a new batch: one crash or hang never hides the rest of the package.

TSV rows: binary::Test<TAB>STATUS<TAB>exit_code<TAB>note. binary is the .exe's name (go_os), Test a top-level Test*,
Example* or Fuzz* function (Fuzz: its seed corpus); STATUS is PASS, SKIP (both need exit 0 when run alone), FAIL
(also a lone run without its result line: lost output is not a pass) or TIMEOUT (a lone run killed or "panic: test
timed out"); exit_code that of the process the status came from; note: "solo[: ...]" when a lone run decided; the
skip reason, the first error or the crash line (none for a PASS).
Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD go | tar -x -C R
(RESULTS is R: R/go/go_win26100_<arch>.tsv, R/go/bin/<arch>/<binary>.exe and R/go/goroot/: publish keeps the
arch-independent goroot/ once).
"""
import argparse, itertools, math, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# the Win32 OS layer Go programs stand on (no cgo, no CRT: Go calls kernel32/ntdll/ws2_32 itself); every test
# self-contained (loopback only, -test.short skips the external-network and long ones)
PACKAGES = {
    'go_syscall': 'syscall',            # LoadDLL/Proc, CreateProcess, handles, env, token, Getwd
    'go_os': 'os',                      # files, dirs, links, junctions, Stat, Chmod, pipes, StartProcess, signals
    'go_os_exec': 'os/exec',            # CreateProcessW + PROC_THREAD_ATTRIBUTE_HANDLE_LIST, pipes, LookPath, kill
    'go_filepath': 'path/filepath',     # EvalSymlinks (symlinks, junctions, 8.3 names), Walk, Glob, Abs
    'go_sync': 'sync',                  # the runtime's semaphores and timers, async preemption (SuspendThread)
    'go_time': 'time',                  # clocks, waitable timers, sleeps, the registry's time zone data
    'go_net': 'net',                    # Winsock2 + IOCP: AcceptEx, ConnectEx, CancelIoEx, loopback TCP/UDP, DNS
    'go_io': 'io',                      # pipes, readers/writers over files
    'go_io_fs': 'io/fs',                # os.DirFS over the package directory
    'go_poll': 'internal/poll',         # the IOCP poller (FD, overlapped I/O, SetFileCompletionNotificationModes)
    'go_x509': 'crypto/x509',           # system roots: CertOpenStore, CertGetCertificateChain, policy checks
}
# the GOROOT files the tests read beside their package directories (src/<pkg>/: its files and testdata/, also the
# names Glob tests and os's ReadDir expect): net's ../testdata/, time's ../../lib/time/zoneinfo.zip (Windows has no
# tz database)
EXTRA = ('src/testdata', 'lib/time/zoneinfo.zip')
GOARCH = {'x64': 'amd64', 'x86': '386'}
STATUSES = ['PASS', 'FAIL', 'SKIP', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/go'     # a worker's directory inside the sandbox
# `go test -json -short` without its -test.timeout (ours below); paniconexit0: a test's os.Exit(0) is a failure
FLAGS = ['-test.v=test2json', '-test.short', '-test.paniconexit0']
NAME = r'(?:Test|Example|Fuzz)[A-Za-z0-9_]*'    # a top-level test: also a log name and a -test.run alternative
BINARY = r'(?:%s)' % '|'.join(PACKAGES)
KEY = r'(%s)::(%s)' % (BINARY, NAME)
# ^V (test2json's framing mark; a test's own ^V is escaped as ESC ^V): === RUN/PAUSE/CONT/NAME, a result, the end
FRAME = re.compile(r'(?<!\x1b)\x16(?:=== (RUN|PAUSE|CONT|NAME) +(\S*)|--- (PASS|FAIL|SKIP): (\S+) \(([\d.]+)s\)'
                   r'|(PASS|FAIL)$)')
TIMED_OUT = re.compile(r'^panic: test timed out after ', re.M)
CAUSE = re.compile(r'^(?:panic: |fatal error: |Exception 0x|runtime: |unexpected fault address).*$', re.M)
MAX_LOG = 64 << 20  # a run's output beyond this is killed (an endless print must not fill the disk)
MAX_RE = 12000      # -test.run length per batch (Windows' command line is 32767; os is ~7500)


def parse_list(text):
    """-test.list .* -> the tests to run, in list order (benchmarks never run without -test.bench)"""
    names = []
    for l in text.split('\n'):
        l = l.strip()
        if not l or re.fullmatch(r'Benchmark[A-Za-z0-9_]*', l):
            continue
        if not re.fullmatch(NAME, l):
            raise ValueError('-test.list: bad line %r' % l)
        names.append(l)
    if not names or len(set(names)) != len(names):
        raise ValueError('-test.list: %d tests, %d distinct' % (len(names), len(set(names))))
    return names


def clean(s):
    return re.sub(r'[\x00-\x1f]+', ' ', s).strip()[:200]


def parse(text):
    """test2json-framed output -> (results {test: (STATUS, seconds)}, started [test], notes {test: line}, done):
    top-level tests only (a subtest's name has a "/"); a result counts only after the test's own RUN; a note is a
    test's first error (^O), else its first output line; done: the last framing line is the final PASS/FAIL"""
    results, started, errs, firsts, cur, done = {}, [], {}, {}, None, False
    for line in text.split('\n'):
        line = line.rstrip('\r')     # (PASS|FAIL)$ must see the end of a CRLF line
        m = FRAME.search(line)
        out = line[:m.start()] if m else line
        if cur and clean(out):
            firsts.setdefault(cur, clean(out))
            if '\x0f' in out:
                errs.setdefault(cur, clean(out))
        if not m:
            continue
        done = bool(m.group(6))
        if m.group(1):
            top = m.group(2).split('/')[0]
            cur = top or None
            if m.group(1) == 'RUN' and top and m.group(2) == top and top not in started:
                started.append(top)
        elif m.group(3) and m.group(4) in started and m.group(4) not in results:
            results[m.group(4)] = (m.group(3), float(m.group(5)))
    return results, started, {n: errs.get(n) or firsts[n] for n in firsts}, done


def solo_status(text, code, killed, name):
    if killed or TIMED_OUT.search(text):
        return 'TIMEOUT'
    st = parse(text)[0].get(name, ('FAIL',))[0]
    return st if code == 0 or st == 'FAIL' else 'FAIL'


def crash_note(text, notes, name):
    m = CAUSE.search(text)
    lines = [clean(l) for l in text.split('\n') if clean(l) and not FRAME.search(l.rstrip('\r'))]
    return clean(m.group(0)) if m else notes.get(name) or (lines[-1] if lines else '(no output)')


def run_regex(names):
    return '^(%s)$' % '|'.join(names)


def test_binary(b, names, launch, logs):
    """-> rows (binary::test, STATUS, exit code, note, seconds, log) for NAMES of binary B; launch(args, log,
    solo) -> (exit code, killed, output) runs B with ARGS (a batch, or one test alone when SOLO); LOGS/B/ holds
    the logs, a row's log is relative to LOGS"""
    rows, pending, batch = [], list(names), 0
    while pending:
        take, n = [], 0
        for t in pending:     # a batch's -test.run fits a command line
            n += len(t) + 1
            if take and n > MAX_RE:
                break
            take.append(t)
        batch += 1
        log = '%s/_batch%d.txt' % (b, batch)
        start = time.time()
        code, killed, text = launch(['-test.run', run_regex(take)], os.path.join(logs, b, '_batch%d.txt' % batch), False)
        results, started, notes, done = parse(text)
        for t in take:
            if t in results:
                st = results[t][0]     # a PASS has no note: its log lines (paths, timings) would churn the TSV
                rows.append(('%s::%s' % (b, t), st, code, notes.get(t, '') if st != 'PASS' else '', results[t][1],
                             log))
        done = done and not killed
        left = [t for t in take if t not in results]
        # the process died before its first test of TAKE (none, or only a name it was not asked for): so would each
        if not done and not any(t in results or t in started for t in take):
            print('%s: batch %d started no test (exit %s%s): %s' % (b, batch, code, ', killed' if killed else '',
                                                                    crash_note(text, {}, '')), flush=True)
            rows += [('%s::%s' % (b, t), 'FAIL', code, 'no test started: ' + crash_note(text, {}, ''),
                      time.time() - start, log) for t in left]
            left = []
        # a clean end without a test's result, or a death while it ran: that test alone; the rest: the next batch
        solo = [t for t in left if done or t in started]
        pending = [t for t in left if t not in solo] + pending[len(take):]
        for t in solo:
            log = '%s/%s.txt' % (b, t)
            start = time.time()
            code, killed, text = launch(['-test.run', run_regex([t])], os.path.join(logs, b, '%s.txt' % t), True)
            st = solo_status(text, code, killed, t)
            res, _, notes, _ = parse(text)
            why = '' if st == 'PASS' else notes.get(t, '') if t in res else crash_note(text, notes, t)
            note = 'solo: ' + why if why else 'solo'
            rows.append(('%s::%s' % (b, t), st, code, note, time.time() - start, log))
    return rows


def kill(p):
    if os.name == 'nt':     # the test and any child it started (helper processes, cmd /c ...)
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:                   # own session: killing bwrap (--die-with-parent) ends its PID namespace
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(cmd, cwd, log, timeout, env=None, idle=None):
    """-> (exit code, killed, output): killed after TIMEOUT seconds, or IDLE seconds without new output; the output
    also goes to LOG (a file: a child left behind holding the handle cannot block us as a pipe would)"""
    with open(log, 'wb') as f:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                             start_new_session=os.name != 'nt')
        start = last = time.monotonic()
        size, killed = 0, False
        while True:
            try:
                code = p.wait(1)
                break
            except subprocess.TimeoutExpired:
                pass
            now, s = time.monotonic(), os.fstat(f.fileno()).st_size
            if s != size:
                size, last = s, now
            if now - start > timeout or (idle and now - last > idle) or s > MAX_LOG:
                kill(p)
                code, killed = p.wait(), True
                break
    with open(log, 'rb') as f:
        return code, killed, f.read(MAX_LOG).decode('utf-8', 'replace')


def rmtree(path):
    """shutil.rmtree for what a crashed or killed test left: 0555 dirs and read-only files (on Windows the
    read-only attribute) are made writable on the first error; symlinks and junctions are removed, never followed
    or chmodded through (a prefix's dosdevices link to /, the os and filepath tests' links)"""
    def link(p):
        return os.path.islink(p) or (hasattr(os.path, 'isjunction') and os.path.isjunction(p))

    def writable(p):
        if not link(p):
            os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)

    def retry(fn, p, _):
        if not os.path.lexists(p):
            return
        if p != path:       # unlinking needs a writable parent; never touch the parent of PATH itself
            writable(os.path.dirname(p))
        writable(p)
        if os.path.isdir(p) and not link(p):     # unlistable or not empty: all of it, then again
            for root, dirs, files in os.walk(p):    # top-down: a dir is made listable before os.walk enters it
                dirs[:] = [d for d in dirs if not link(os.path.join(root, d))]
                for x in dirs + files:
                    writable(os.path.join(root, x))
            shutil.rmtree(p)
        else:
            fn(p)
    try:
        shutil.rmtree(path, **{'onexc' if sys.version_info >= (3, 12) else 'onerror': retry})
    except FileNotFoundError:
        pass


def pkgdir(goroot, b, sep=os.sep):
    """B's package directory in GOROOT: the working directory go test gives its tests"""
    return sep.join([goroot, 'src'] + PACKAGES[b].split('/'))


def fresh_copy(src, dst):
    rmtree(dst)
    shutil.copytree(src, dst, symlinks=True)
    return dst


def write_tsv(path, header, rows):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# %s\n' % header)
        for r in sorted(rows, key=lambda r: r[0]):
            f.write('\t'.join(map(str, r[:4])) + '\n')
    os.replace(tmp, path)   # all or nothing: a killed run leaves no partial TSV for publish


def load(path):
    """-> (header, {binary::test: (STATUS, exit code, note)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                p = line.split('\t')
                if len(p) != 4 or p[1] not in STATUSES or not re.fullmatch(KEY, p[0]):  # p[0] names files and runs
                    raise ValueError('%s: bad row %r' % (path, line))
                rows[p[0]] = tuple(p[1:])
    return header, rows


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


def by_binary(keys):
    out = {}
    for k in keys:
        b, t = k.split('::')
        out.setdefault(b, []).append(t)
    return out


# ---- CI build ----

def copy_src(pkgdir, dst):
    """the package directory as go test sees it: its files and testdata/ (not the other packages under it)"""
    os.makedirs(dst, exist_ok=True)     # os/exec may come before os
    for e in sorted(os.scandir(pkgdir), key=lambda e: e.name):
        if e.is_file(follow_symlinks=False):
            shutil.copyfile(e.path, os.path.join(dst, e.name))
        elif e.name == 'testdata' and e.is_dir(follow_symlinks=False):
            shutil.copytree(e.path, os.path.join(dst, e.name), symlinks=True)


def cmd_build(a):
    def go(*args, **kw):
        return subprocess.run(['go'] + list(args), env=env, check=True, **kw)
    # GOTOOLCHAIN=local: exactly the installed toolchain, never a download; GOFLAGS: nothing from the runner
    env = dict(os.environ, GOOS='windows', GOARCH=GOARCH[a.arch], CGO_ENABLED='0', GOTOOLCHAIN='local', GOFLAGS='')
    version = go('version', capture_output=True, text=True).stdout.strip()
    if not re.match(r'go version %s ' % re.escape(a.go), version):
        sys.exit('go is %r, pinned %s' % (version, a.go))
    goroot = go('env', 'GOROOT', capture_output=True, text=True).stdout.strip()
    bindir = os.path.abspath(a.bindir)
    rmtree(bindir)
    tmp = os.path.join(bindir, 'tmp')
    os.makedirs(tmp)
    with open(a.log, 'w', encoding='utf-8') as log:
        log.write('%s\nGOOS=windows GOARCH=%s CGO_ENABLED=0 GOROOT=%s\n' % (version, GOARCH[a.arch], goroot))
        log.flush()
        # one go test -c for all: the packages build in parallel; -o DIR/ names each <last path element>.test.exe
        r = subprocess.run(['go', 'test', '-c', '-trimpath', '-ldflags=-s -w', '-o', tmp + os.sep]
                           + list(PACKAGES.values()), env=env, stdout=log, stderr=subprocess.STDOUT)
    if r.returncode:
        with open(a.log, encoding='utf-8') as f:
            print(f.read()[-8000:])
        sys.exit('go test -c failed (exit %d)' % r.returncode)
    info = []
    for b, pkg in PACKAGES.items():
        exe = os.path.join(bindir, b + '.exe')
        os.replace(os.path.join(tmp, pkg.split('/')[-1] + '.test.exe'), exe)
        copy_src(pkgdir(goroot, b), pkgdir(os.path.join(bindir, 'goroot'), b))
        m = go('version', '-m', exe, capture_output=True, text=True).stdout.replace(exe, b + '.exe')
        # pure Go for this arch, path-free (reproducible: the same Go gives the same bytes)
        for want in ('CGO_ENABLED=0', 'GOARCH=%s' % GOARCH[a.arch], 'GOOS=windows', '-trimpath=true'):
            if not re.search(r'^\s*build\s+%s$' % re.escape(want), m, re.M):
                sys.exit('%s: no "build %s" in go version -m:\n%s' % (b, want, m))
        info.append('=== %s (%s)\n%s' % (b, pkg, m))
    os.rmdir(tmp)
    for x in EXTRA:
        src, dst = os.path.join(goroot, *x.split('/')), os.path.join(bindir, 'goroot', *x.split('/'))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        (shutil.copytree if os.path.isdir(src) else shutil.copyfile)(src, dst)
    mb = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(bindir) for f in fs) / 1e6
    with open(os.path.join(bindir, 'VERSION.txt'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('%s, GOOS=windows GOARCH=%s CGO_ENABLED=0, go test -c -trimpath -ldflags="-s -w"\n%s'
                % (version, GOARCH[a.arch], '\n'.join(info)))
    with open(a.log, 'a', encoding='utf-8') as log:
        log.write('\n'.join(info) + '\nbin/%s: %.1f MB\n' % (a.arch, mb))
    if mb > 70:     # the budget (binaries ~52 MB, goroot/ ~14 MB): the same Go builds the same bytes
        print('::warning title=size::bin/%s is %.1f MB (budget 70)' % (a.arch, mb))
    print('%d test binaries -> %s (%.1f MB)' % (len(PACKAGES), bindir, mb))


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    logs = os.path.abspath(a.logs)
    # no go command and no GO* variable: testenv's go build / GOROOT tests skip as they do under Titania
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GO')}
    env['PATH'] = os.pathsep.join(p for p in env.get('PATH', '').split(os.pathsep)
                                  if p and not os.path.isfile(os.path.join(p.strip('"'), 'go.exe')))
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    tests = {}
    for b in PACKAGES:
        os.makedirs(os.path.join(logs, b), exist_ok=True)
        # in its package directory: time's init already loads ../../lib/time/zoneinfo.zip
        code, killed, text = run([os.path.join(bindir, b + '.exe'), '-test.list', '.*'],
                                 pkgdir(os.path.join(bindir, 'goroot'), b),
                                 os.path.join(logs, b, '_list.txt'), 120, env)
        try:
            if code or killed:
                raise ValueError('exit %s%s' % (code, ' (killed)' if killed else ''))
            tests[b] = parse_list(text)
        except ValueError as e:
            sys.exit('%s -test.list: %s' % (b, e))
    print('%d tests in %d binaries' % (sum(map(len, tests.values())), len(tests)), flush=True)

    def job(b):
        n = itertools.count()

        def launch(args, log, solo):
            # a new TEMP and working copy per process: temp names never race, a file a stray child still holds
            # never blocks the next run
            i = next(n)
            slot, wd = os.path.join(temp, 'go', '%s.%d' % (b, i)), os.path.join(temp, 'gowork', '%s.%d' % (b, i))
            os.makedirs(slot, exist_ok=True)
            fresh_copy(os.path.join(bindir, 'goroot'), wd)
            t, idle = limits(a, solo)
            r = run([os.path.join(bindir, b + '.exe')] + FLAGS + args + timeout_args(a, solo), pkgdir(wd, b), log, t,
                    dict(env, TEMP=slot, TMP=slot), idle)
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:    # a file still held open: only disk space, the next run starts fresh
                    print('cleanup: %s' % e, flush=True)
            return r
        rows = test_binary(b, tests[b], launch, logs)
        print_rows(b, rows)
        return rows

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = [r for rs in pool.map(job, sorted(tests, key=lambda b: -len(tests[b]))) for r in rs]
    write_tsv(a.out, 'Go stdlib %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


def timeout_args(a, solo):
    return ['-test.timeout', '%ds' % max(1, math.ceil(a.timeout if solo else a.batch_timeout))]   # never 0s: no limit


def limits(a, solo):
    """-> (timeout, idle) for run(): Go's own -test.timeout fires first (it prints the running tests' stacks); a
    batch silent for --timeout seconds is stuck in a test: its started tests then run alone"""
    return (a.timeout + 30, None) if solo else (a.batch_timeout + 60, a.timeout)


def print_rows(b, rows):
    for r in rows:
        if r[1] not in ('PASS', 'SKIP'):
            print('%-7s %s (exit %s, %.1fs): %s' % (r[1], r[0], r[2], r[4], r[3]), flush=True)
    print('%s: %s' % (b, summary(rows)), flush=True)


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, bindir, goroot, cwd, exe, args):
    """the bwrap command for one titania run of EXE in CWD (relative to BOX); SLOT, the worker's directory, is its
    HOME, XDG_RUNTIME_DIR and prefix parent, seen as BOX (short: Titania's sockets must fit sun_path); BINDIR and
    GOROOT are shared by every worker, read-only at BOX/bin and BOX/goroot"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still
    # connects); the homes go behind a tmpfs, only Titania's directory and the worker's slot come back;
    # --unshare-net: loopback only (bwrap brings lo up; every test here stays on 127.0.0.1/::1)
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc', '--tmpfs', '/tmp',
           '--tmpfs', '/run']
    for h in homes:
        cmd += ['--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir, '--bind', slot, BOX, '--ro-bind', bindir, BOX + '/bin', '--ro-bind', goroot,
            BOX + '/goroot', '--unshare-pid', '--unshare-ipc', '--unshare-net',
            '--die-with-parent', '--new-session', '--chdir', os.path.join(BOX, cwd), '--clearenv',
            '--unsetenv', 'WAYLAND_DISPLAY', '--unsetenv', 'XDG_RUNTIME_DIR']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, '%s/bin/%s.exe' % (BOX, exe)] + args


def report(arch, header, oracle, rows, listed, logdir):
    """the markdown diff; LISTED: the binary::test keys Titania's -test.list printed"""
    stats = {}
    for r in rows:
        k = (oracle[r[0]][0], r[1])
        stats[k] = stats.get(k, 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# Go stdlib %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/<binary>/_list.txt).' % logdir)
    elif missing:     # the same binaries: a test -test.list does not print under Titania is lost output
        out.append('Not listed under Titania (%d): %s%s.' % (len(missing), ', '.join(missing[:20]),
                                                             ', ...' if len(missing) > 20 else ''))
    out += ['', '| Windows \\ Titania | ' + ' | '.join(STATUSES) + ' |', '|---' * (len(STATUSES) + 1) + '|']
    for w in STATUSES:
        out.append('| %s | %s |' % (w, ' | '.join(str(stats.get((w, t), '')) for t in STATUSES)))
    sections = [('Windows PASS, Titania not', lambda w, t: w == 'PASS' and t != 'PASS'),
                ('Titania PASS, Windows not', lambda w, t: w != 'PASS' and t == 'PASS'),
                ('Other status changes', lambda w, t: w != t and 'PASS' not in (w, t))]
    for title, pick in sections:
        sel = [r for r in rows if pick(oracle[r[0]][0], r[1])]
        if not sel:
            continue
        out += ['', '## %s (%d)' % (title, len(sel))]
        groups = {}
        for r in sel:
            groups.setdefault(r[0].split('::')[0], []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, note, secs, log in sorted(groups[g]):
                w = oracle[n]
                line = '- `%s`: %s exit %s (Windows %s exit %s%s), %.1fs: %s ([log](%s/%s))' % (
                    n, st, code, w[0], w[1], ': ' + w[2] if w[2] else '', secs, note, logdir, log)
                out.append(line.replace('|', '\\|'))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'go', 'go_win26100_%s.tsv' % arch)
    bindir = os.path.realpath(os.path.join(a.results, 'go', 'bin', arch))
    goroot = os.path.realpath(os.path.join(a.results, 'go', 'goroot'))
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    if not oracle:
        print('%s: skipped, no rows in %s' % (arch, tsv), flush=True)
        return
    exes = sorted(by_binary(oracle))
    for b in exes:
        for p in (os.path.join(bindir, b + '.exe'), pkgdir(goroot, b)):
            if not os.path.exists(p):
                print('%s: skipped, no %s' % (arch, p), flush=True)
                return
    tests = by_binary(k for k in sorted(oracle) if not a.only or re.search(a.only, k))
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    for b in exes:
        os.makedirs(os.path.join(logs, b), exist_ok=True)
    # one slot per worker: our own directory, rebuilt each run (rmtree does not follow the prefix's symlinks);
    # bin/ and goroot/ are mount points for the shared read-only trees
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        rmtree(slot)
        for d in ('pfx', 'tmp', 'run', 'bin', 'goroot'):
            os.makedirs(os.path.join(slot, d), exist_ok=True)
        slots.put(slot)

    def warm(slot):     # creates the worker's prefix outside any test's timeout
        run(scope + sandbox(bwrap, homes, titania, slot, bindir, goroot, pkgdir('goroot', exes[0], '/'), exes[0],
                            ['-test.list', '.*']), slot,
            os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot)), 300)

    def list_one(b):
        slot = slots.get()
        try:
            code, killed, text = run(scope + sandbox(bwrap, homes, titania, slot, bindir, goroot,
                                                     pkgdir('goroot', b, '/'), b, ['-test.list', '.*']),
                                     slot, os.path.join(logs, b, '_list.txt'), 120)
        finally:
            slots.put(slot)
        try:
            if code or killed:  # an empty or cut listing parses: only a clean exit counts
                raise ValueError('no clean exit%s' % (' (killed)' if killed else ''))
            return ['%s::%s' % (b, n) for n in parse_list(text)]
        except ValueError as e:
            print('%s: -test.list under Titania: exit %s, %s' % (b, code, e), flush=True)
            return []

    def job(b):
        slot = slots.get()
        try:
            wd = os.path.join(slot, 'run', b)

            def launch(args, log, solo):
                fresh_copy(goroot, wd)     # writable, as the Windows run's copy: a test may write beside its sources
                t, idle = limits(a, solo)
                r = run(scope + sandbox(bwrap, homes, titania, slot, bindir, goroot, pkgdir('run/' + b, b, '/'), b,
                                        FLAGS + args + timeout_args(a, solo)), pkgdir(wd, b), log, t, None, idle)
                rmtree(wd)
                return r
            rows = test_binary(b, tests[b], launch, logs)
            print_rows('%s %s' % (arch, b), rows)
            return rows
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        # materialized before any test: a test must never take a slot whose prefix is still being made
        list(pool.map(warm, list(slots.queue)))
        listed = [k for l in pool.map(list_one, exes) for k in l]
        rows = [r for rs in pool.map(job, sorted(tests, key=lambda b: -len(tests[b]))) for r in rs]
    write_tsv(os.path.join(out, 'titania_go_%s.tsv' % arch), 'Go stdlib %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_go_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        f.write(report(arch, header, oracle, rows, listed, 'logs/' + arch))
    print('%s: %s (%s)' % (arch, md, summary(rows)), flush=True)


def cmd_replay(a):
    sys.path.insert(0, ROOT)
    from gen.wtest.run import require_bwrap, scope_prefix, _real_homes
    bwrap = require_bwrap()
    scope = scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, bwrap, scope, _real_homes())


# ---- selftest ----

# real go1.27.5 -test.v=test2json output (^V framing, ^O/^N around an error, a t.Log quoting a result line, a raw
# ^V print forging one for a test not yet run, a subtest, parallel tests, a fuzz seed, an example, output without
# a newline before a framing line)
V = '\x16'
FULL = '\n'.join([
    V + '=== RUN   TestA', '    fake_test.go:10: --- PASS: TestCrash (0.00s)', V + '--- PASS: TestHang (0.00s)',
    V + '--- PASS: TestA (0.00s)', V + '=== NAME  ', V + '=== RUN   TestSub', V + '=== RUN   TestSub/x',
    '    fake_test.go:12: nope', V + '--- SKIP: TestSub/x (0.00s)', V + '=== NAME  TestSub', V + '=== RUN   TestSub/y',
    V + '--- PASS: TestSub/y (0.00s)', V + '=== NAME  TestSub', V + '--- FAIL: TestSub (0.01s)', V + '=== NAME  ',
    V + '=== RUN   TestP1', V + '=== PAUSE TestP1', V + '=== NAME  ', V + '=== RUN   TestP2', V + '=== PAUSE TestP2',
    V + '=== NAME  ', V + '=== RUN   TestSkip', '    fake_test.go:17: skipping test: reason',
    V + '--- SKIP: TestSkip (0.00s)', V + '=== NAME  ', V + '=== RUN   TestHang', V + '--- PASS: TestHang (0.00s)',
    V + '=== NAME  ', V + '=== RUN   TestZ', 'no newline' + V + '--- PASS: TestZ (0.00s)', V + '=== NAME  ',
    V + '=== CONT  TestP1', V + '=== CONT  TestP2', '\x0f    fake_test.go:16: bad', '        line2\x0e',
    V + '--- FAIL: TestP2 (0.00s)', V + '--- PASS: TestP1 (0.05s)', V + '=== RUN   FuzzF',
    V + '=== RUN   FuzzF/seed#0', V + '--- PASS: FuzzF/seed#0 (0.00s)', V + '=== NAME  FuzzF',
    V + '--- PASS: FuzzF (0.00s)', V + '=== NAME  ', V + '=== RUN   Example', '    esc \x1b' + V + '--- PASS: X (0.00s)',
    V + '--- PASS: Example (0.00s)', V + '=== NAME   ', V + 'FAIL', ''])
CRASH = '\n'.join([
    V + '=== RUN   TestSkip', '    fake_test.go:17: skipping test: reason', V + '--- SKIP: TestSkip (0.00s)',
    V + '=== NAME  ', V + '=== RUN   TestCrash', V + '--- FAIL: TestCrash (0.00s)',
    'panic: runtime error: invalid memory address or nil pointer dereference [recovered, repanicked]',
    '[signal 0xc0000005 code=0x0 addr=0x0 pc=0x5f2cc7]', '', 'goroutine 8 [running]:', ''])
HANG = '\n'.join([V + '=== RUN   TestHang', 'panic: test timed out after 1s', '\trunning tests:', '\t\tTestHang (1s)',
                  '', 'goroutine 8 [running]:', ''])


def cmd_selftest(_):
    assert len(set(PACKAGES.values())) == len(PACKAGES) and all(re.fullmatch(BINARY, b) for b in PACKAGES)
    # go test -c -o DIR/ names a binary after its package's last path element: they must not collide
    assert len({p.split('/')[-1] for p in PACKAGES.values()}) == len(PACKAGES)
    assert pkgdir('run/go_os_exec', 'go_os_exec', '/') == 'run/go_os_exec/src/os/exec'
    lst = 'TestA\nTestSub\nTestP1\nBenchmarkB\nFuzzF\nExample\nExampleT_M\n'
    assert parse_list(lst) == ['TestA', 'TestSub', 'TestP1', 'FuzzF', 'Example', 'ExampleT_M']
    assert parse_list(lst.replace('\n', '\r\n')) == parse_list(lst)
    for bad in ('', 'BenchmarkB\n', 'TestA\nTestA\n', 'ok  \tos\t0.1s\n', 'Test-x\n', 'TestA/b\n', '../x\n',
                'TestÅ\n', 'testA\n', 'PASS\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad
        except ValueError:
            pass
    res, started, notes, done = parse(FULL)
    assert {k: v[0] for k, v in res.items()} == {'TestA': 'PASS', 'TestSub': 'FAIL', 'TestSkip': 'SKIP',
                                                 'TestHang': 'PASS', 'TestZ': 'PASS', 'TestP2': 'FAIL',
                                                 'TestP1': 'PASS', 'FuzzF': 'PASS', 'Example': 'PASS'}, res
    assert res['TestP1'][1] == 0.05 and res['TestSub'][1] == 0.01 and done
    assert started == ['TestA', 'TestSub', 'TestP1', 'TestP2', 'TestSkip', 'TestHang', 'TestZ', 'FuzzF', 'Example']
    assert notes['TestSkip'] == 'fake_test.go:17: skipping test: reason' and notes['TestP2'] == 'fake_test.go:16: bad'
    assert notes['TestA'] == 'fake_test.go:10: --- PASS: TestCrash (0.00s)' and notes['TestZ'] == 'no newline'
    crlf = parse(FULL.replace('\n', '\r\n'))
    assert crlf[0] == res and crlf[1] == started and crlf[3] and not parse(FULL.rsplit(V + 'FAIL', 1)[0])[3]
    res, started, notes, done = parse(CRASH)
    assert res == {'TestSkip': ('SKIP', 0.0), 'TestCrash': ('FAIL', 0.0)} and not done
    assert solo_status(CRASH, 2, False, 'TestCrash') == 'FAIL' and solo_status(HANG, 2, False, 'TestHang') == 'TIMEOUT'
    assert solo_status(CRASH, 0, True, 'TestSkip') == 'TIMEOUT' and solo_status(CRASH, 2, False, 'TestSkip') == 'FAIL'
    assert solo_status(CRASH, 0, False, 'TestSkip') == 'SKIP' and solo_status(FULL, 0, False, 'TestA') == 'PASS'
    assert solo_status(FULL, 1, False, 'TestA') == 'FAIL' and solo_status('', 0, False, 'TestA') == 'FAIL'
    assert solo_status(FULL, 0, False, 'TestX') == 'FAIL'
    for t, want in ((0.5, '1s'), (60, '60s'), (59.2, '60s')):     # -test.timeout 0s would mean no limit
        assert timeout_args(argparse.Namespace(timeout=t, batch_timeout=t), True)[1] == want, t
    assert crash_note(CRASH, notes, 'TestCrash').startswith('panic: runtime error: invalid memory address')
    assert crash_note('a\nlast\n\n', {}, 'T') == 'last' and crash_note('', {}, 'T') == '(no output)'
    assert crash_note(HANG, {}, 'T') == 'panic: test timed out after 1s'
    assert crash_note(V + '=== RUN   TestExit\n', {}, 'TestExit') == '(no output)'
    assert crash_note('last\r\n' + V + 'PASS\r\n', {}, 'T') == 'last'
    # test_binary's fallback: batch 1 dies in TestHang (TestP1/TestP2 paused, TestSkip passed, TestZ not started);
    # the started ones run alone, TestZ in batch 2, which exits cleanly without TestQ's result: TestQ alone
    calls = []
    script = {
        '^(TestSkip|TestP1|TestP2|TestHang|TestZ|TestQ)$': (2, True, '\n'.join([
            V + '=== RUN   TestSkip', V + '--- SKIP: TestSkip (0.00s)', V + '=== RUN   TestP1', V + '=== PAUSE TestP1',
            V + '=== RUN   TestP2', V + '=== PAUSE TestP2', V + '=== RUN   TestHang', 'stuck'])),
        '^(TestZ|TestQ)$': (1, False, V + '=== RUN   TestZ\n' + V + '--- FAIL: TestZ (0.20s)\n' + V + 'FAIL\n'),
        '^(TestP1)$': (0, False, V + '=== RUN   TestP1\n' + V + '--- PASS: TestP1 (0.00s)\n' + V + 'PASS\n'),
        '^(TestP2)$': (0, False, V + '=== RUN   TestP2\n' + V + '--- SKIP: TestP2 (0.00s)\n' + V + 'PASS\n'),
        '^(TestHang)$': (2, False, HANG),
        '^(TestQ)$': (3221225477, False, V + '=== RUN   TestQ\nException 0xc0000005 0x0 0x0 0x7ff6\n'),
    }

    def launch(args, log, solo):
        calls.append((args[1], solo, log))
        return script[args[1]]
    rows = test_binary('go_os', ['TestSkip', 'TestP1', 'TestP2', 'TestHang', 'TestZ', 'TestQ'], launch, '/l')
    got = {r[0]: r[1:4] + (r[5],) for r in rows}
    assert got == {'go_os::TestSkip': ('SKIP', 2, '', 'go_os/_batch1.txt'),
                   'go_os::TestP1': ('PASS', 0, 'solo', 'go_os/TestP1.txt'),
                   'go_os::TestP2': ('SKIP', 0, 'solo', 'go_os/TestP2.txt'),
                   'go_os::TestHang': ('TIMEOUT', 2, 'solo: panic: test timed out after 1s', 'go_os/TestHang.txt'),
                   'go_os::TestZ': ('FAIL', 1, '', 'go_os/_batch2.txt'),
                   'go_os::TestQ': ('FAIL', 3221225477, 'solo: Exception 0xc0000005 0x0 0x0 0x7ff6',
                                    'go_os/TestQ.txt')}, got
    assert [c[1] for c in calls] == [False, True, True, True, False, True]
    assert calls[0][2] == os.path.join('/l', 'go_os', '_batch1.txt')
    assert calls[1][2] == os.path.join('/l', 'go_os', 'TestP1.txt')
    # regression: on Windows (ntpath), launch receives native '\' log paths while row[5] keeps '/' for markdown links
    import ntpath
    saved_path = os.path
    try:
        os.path = ntpath
        win_calls = []
        win_rows = test_binary('go_os', ['TestP1'], lambda a, l, s: win_calls.append(l) or (
            (2, True, V + '=== RUN   TestP1\n') if not s else
            (0, False, V + '=== RUN   TestP1\n' + V + '--- PASS: TestP1 (0.00s)\n' + V + 'PASS\n')), r'C:\l')
        assert win_calls == [r'C:\l\go_os\_batch1.txt', r'C:\l\go_os\TestP1.txt'], win_calls
        assert win_rows[0][5] == 'go_os/TestP1.txt', win_rows
    finally:
        os.path = saved_path
    # a binary dying before its first test: every test FAIL from that one batch, no lone runs
    calls.clear()
    rows = test_binary('go_net', ['TestA', 'TestB'], lambda *x: calls.append(x) or (2, False, 'fatal error: x\n'), 'l')
    assert len(calls) == 1 and [r[1:4] for r in rows] == [('FAIL', 2, 'no test started: fatal error: x')] * 2
    # a batch that starts only a test it was not asked for, or an empty name, then dies: one batch, never a loop
    def junk_batch(*x):
        calls.append(x)
        assert len(calls) < 3, 'test_binary loops on %r' % junk
        return 2, False, junk + 'fatal error: x\n'
    other = V + '=== RUN   Other\n'
    for junk in (other, V + '=== RUN   \n', other + V + '--- PASS: Other (0.00s)\n'):
        calls.clear()
        rows = test_binary('go_net', ['TestA', 'TestB'], junk_batch, 'l')
        assert len(calls) == 1 and [r[1:4] for r in rows] == [('FAIL', 2, 'no test started: fatal error: x')] * 2
    # a long list: several batches, each -test.run within MAX_RE
    calls.clear()
    many = ['Test%s%04d' % ('x' * 40, i) for i in range(600)]
    rows = test_binary('go_os', many, lambda a, l, s: calls.append(a[1]) or (0, False, ''.join(
        '%s=== RUN   %s\n%s--- PASS: %s (0.00s)\n' % (V, t, V, t) for t in a[1][2:-2].split('|')) + V + 'PASS\n'), 'l')
    assert len(calls) > 1 and all(len(c) <= MAX_RE + 4 for c in calls) and len(rows) == 600
    assert {r[1] for r in rows} == {'PASS'} and [r[0] for r in rows] == ['go_os::' + t for t in many]
    for good in ('go_os::TestA', 'go_net::Example', 'go_io_fs::FuzzX_1', 'go_x509::ExampleT_M'):
        assert re.fullmatch(KEY, good), good
    for evil in ('go_os::', 'go_os::../x', 'go_os::TestA/b', 'go_os::TestA b', 'os::TestA', 'go_osx::TestA',
                 '../go_os::TestA', 'go_os::BenchmarkA', 'go_os::TestA::TestB', 'go_os::-x'):
        assert not re.fullmatch(KEY, evil), evil
    oracle = {'go_os::TestA': ('PASS', '0', ''), 'go_os::TestB': ('PASS', '0', ''),
              'go_net::TestC': ('SKIP', '0', 'skipping: x'), 'go_net::TestD': ('TIMEOUT', '2', '')}
    rows = [('go_os::TestA', 'PASS', 0, '', 0.1, 'go_os/_batch1.txt'),
            ('go_os::TestB', 'FAIL', 1, 'why|x', 0.2, 'go_os/_batch1.txt'),
            ('go_net::TestC', 'PASS', 0, '', 0.1, 'go_net/_batch1.txt'),
            ('go_net::TestD', 'FAIL', 2, 'solo: panic', 30.0, 'go_net/TestD.txt')]
    md = report('x64', 'h', oracle, rows, ['go_os::TestA', 'go_os::TestB', 'go_net::TestC'], 'logs/x64')
    assert md.startswith('# Go stdlib x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania (1): go_net::TestD.' in md and '## Windows PASS, Titania not (1)' in md
    assert '### go_os (1)' in md and 'why\\|x' in md and '(logs/x64/go_os/_batch1.txt)' in md
    assert '(Windows SKIP exit 0: skipping: x)' in md and '## Titania PASS, Windows not (1)' in md
    assert '## Other status changes (1)' in md and '(logs/x64/go_net/TestD.txt)' in md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', rows)
        with open(a, encoding='utf-8') as f:
            assert [l.split('\t')[0] for l in f.read().splitlines()[1:]] == sorted(oracle)
        assert load(a) == ('hdr', {r[0]: (r[1], str(r[2]), r[3]) for r in rows})
        for evil in ('../evil::TestA\tPASS\t0\t', 'go_os::TestA\tPASS\t0', 'go_os::TestA\tOK\t0\t',
                     'go_os::../x\tPASS\t0\t', 'go_os::TestA\tPASS\t0\ta\tb'):
            with open(a, 'w', encoding='utf-8') as f:
                f.write(evil + '\n')
            try:
                load(a)
                assert False, 'load accepted %r' % evil
            except ValueError:
                pass
        # copy_src: the package's files and testdata/, not its sub-packages
        pkg = os.path.join(d, 'pkg')
        for p in ('testdata/x', 'exec', 'signal'):
            os.makedirs(os.path.join(pkg, p))
        for p in ('a.go', 'a_test.go', 'testdata/x/f', 'exec/e.go'):
            open(os.path.join(pkg, p), 'w').close()
        copy_src(pkg, os.path.join(d, 'src'))
        got = sorted(os.path.relpath(os.path.join(r, f), os.path.join(d, 'src'))
                     for r, _, fs in os.walk(os.path.join(d, 'src')) for f in fs)
        assert got == ['a.go', 'a_test.go', os.path.join('testdata', 'x', 'f')], got
        assert fresh_copy(os.path.join(d, 'src'), os.path.join(d, 'wd')) and \
            fresh_copy(pkg, os.path.join(d, 'wd')) and os.path.isfile(os.path.join(d, 'wd', 'exec', 'e.go'))
        # run(): a child silent for IDLE seconds is killed, its output kept; a quick one is not
        t = time.monotonic()
        code, killed, text = run([sys.executable, '-c', 'import time; print("hi", flush=True); time.sleep(60)'],
                                 d, os.path.join(d, 'r.txt'), 30, idle=1)
        assert killed and text.strip() == 'hi' and time.monotonic() - t < 10, (code, killed, text)
        assert run([sys.executable, '-c', 'import sys; sys.exit(3)'], d, os.path.join(d, 'r.txt'), 30, idle=1) == \
            (3, False, '')
        # what a killed test leaves: a 0555 dir holding a 0444 file, an unlistable dir, a link out of the tree
        k = os.path.join(d, 'k')
        os.makedirs(os.path.join(k, 'ro', 'objects'))
        os.makedirs(os.path.join(k, 'none', 'x'))
        os.makedirs(os.path.join(d, 'keep'))
        open(os.path.join(k, 'ro', 'objects', 'f'), 'w').close()
        open(os.path.join(d, 'keep', 'g'), 'w').close()
        os.chmod(os.path.join(k, 'ro', 'objects', 'f'), 0o444)
        for x in ('ro/objects', 'ro', 'none'):
            os.chmod(os.path.join(k, x), 0o555 if x != 'none' else 0)
        if os.name != 'nt':
            os.symlink(os.path.join(d, 'keep'), os.path.join(k, 'link'))
        rmtree(k)
        rmtree(k)       # gone: no error
        assert not os.path.lexists(k) and os.path.isfile(os.path.join(d, 'keep', 'g'))
    if os.path.isfile(os.path.join(ROOT, 'gen', 'wtest', 'run.py')):     # a full checkout (CI has tools/win_probe)
        sys.path.insert(0, ROOT)
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', '/R/bin/x64', '/R/goroot', 'run/go_os',
                      'go_os', ['-test.list', '.*'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd.index('/home/u') < cmd.index('--ro-bind', 3) and cmd[-4:] == [
            '/r/build/titania', BOX + '/bin/go_os.exe', '-test.list', '.*']
        assert 'titania-no-such-server' in cmd and '--clearenv' in cmd and '/dev/shm' in cmd
        assert cmd[cmd.index('TITANIA_VCREDIST') + 1] == '0' and cmd[1:4] == ['--ro-bind', '/', '/']
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/go_os' and cmd[cmd.index('--bind') + 1] == '/o/w'
        # the shared trees: read-only, mounted over the worker's BOX after it
        i = cmd.index('/R/bin/x64')
        assert cmd[i - 1:i + 5] == ['--ro-bind', '/R/bin/x64', BOX + '/bin', '--ro-bind', '/R/goroot', BOX + '/goroot']
        assert cmd.index('--bind') < i
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-go.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        for s in ('replay_go.py build', 'replay_go.py windows', 'replay_go.py selftest', "'win-probe/go-stdlib'",
                  'actions/setup-go@v5', '--force-with-lease', 'for attempt in 1 2 3 4 5', 'SHA256SUMS'):
            assert s in y, (wf, s)
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml:
            doc = yaml.safe_load(y)
            assert doc['jobs']['publish']['if'] == '${{ !cancelled() }}' and True in doc   # "on:" loads as True
            assert doc['jobs']['run']['strategy']['matrix']['arch'] == ['x64', 'x86']
            assert doc[True]['push']['branches'] == ['win-probe/go-stdlib'] and 'workflow_dispatch' in doc[True]
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    b = sub.add_parser('build')
    b.add_argument('arch', choices=sorted(GOARCH))
    b.add_argument('bindir')
    b.add_argument('--go', required=True, help='the pinned Go version (go1.N.M)')
    b.add_argument('--log', default='build_go.log')
    b.set_defaults(fn=cmd_build)
    for name, fn, help in (('windows', cmd_windows, 'holds the <binary>.exe files and goroot/'),
                           ('replay', cmd_replay, 'a fetched win-probe-results tree')):
        p = sub.add_parser(name)
        p.add_argument('bindir' if name == 'windows' else 'results', help=help)
        p.add_argument('-j', '--jobs', type=int, default=4)
        p.add_argument('--timeout', type=float, default=60, help='seconds per lone test; a batch silent this long '
                                                                 'is stuck')
        p.add_argument('--batch-timeout', type=float, default=600, help='seconds per batch')
        p.set_defaults(fn=fn)
        if name == 'windows':
            p.add_argument('--out', required=True)
            p.add_argument('--logs', default='logs')
        else:
            p.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
            p.add_argument('--titania-x64', help='default build/titania')
            p.add_argument('--titania-x86', help='default build32/titania')
            p.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/go-replay'))
            p.add_argument('--only', help='regex over binary::Test: the tests to run')
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1 or getattr(a, 'timeout', 1) <= 0 or getattr(a, 'batch_timeout', 1) <= 0:
        ap.error('--jobs, --timeout and --batch-timeout must be positive')
    a.fn(a)


if __name__ == '__main__':
    main()

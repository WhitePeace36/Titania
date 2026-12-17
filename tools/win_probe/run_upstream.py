#!/usr/bin/env python3
"""Upstream self-checking suites, per test, on Win11 CI and under Titania (DESIGN #6). Standard library only.

  run_upstream.py run-go DIR --arch x64|x86 --out TSV [--logs DIR] [--timeout 300] [--titania PATH]
  run_upstream.py run-sqlite DIR --arch x64|x86 --out TSV [--logs DIR] [--timeout 300] [--titania PATH]
  run_upstream.py diff WIN_TSV TT_TSV [--limit 40]
  run_upstream.py selftest

DIR holds the exact binaries .github/workflows/win-upstream.yml built and ran: bin/<suite>/<arch>/ on the
win-upstream-results branch (gen/winoracle/replay.py fetch --branch win-upstream-results --out DIR). On Windows
they run natively; elsewhere under build/titania (x64) or build32/titania (x86) in gen/wtest/run.py's bwrap sandbox
(replay.py's sandbox_cmd). Each program runs alone, in a fresh empty directory, with a watchdog of --timeout s.
TSV: "#upstream-oracle v1 suite=S arch=A os=V" (its own header: gen/winoracle/replay.py rejects it, its statuses
differ), then key<TAB>PASS|FAIL|SKIP|CRASH|TIMEOUT<TAB>-<TAB>-<TAB>detail. A PASS
row's detail is "-" or deterministic (diff compares it); otherwise it is the first line that says what went wrong.
  go:     go.<pkg>.<Test[/sub]> from -test.v, <pkg> from the exe name (os_exec.test.exe: os_exec); go.<pkg>.@exit
  sqlite: sqlite.speedtest1[-wal].<step> and .verify (result hash), sqlite.vfs.<case>
          (tools/win_probe/upstream/sqlite_vfs_oracle.c), sqlite.mptest.<script>; <program>.@exit for each run
diff: BUG = Windows PASS and Titania not PASS (or no row, or another PASS detail); PASS; WIN_FAIL = Windows did not
pass (not actionable). Exit 0: a work queue, not a gate. run-* exit 1 without writing the TSV (and remove an old
one) when a program did not start, so a partial run never replaces complete results.
"""
import argparse, os, platform, re, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
from run_winetest import kill_tree, windows_setup    # noqa: E402

HEADER = '#upstream-oracle v1'
LOG_MAX = 64 << 20    # bytes: a program that prints more is stopped, as by the timeout
STATUSES = ('PASS', 'FAIL', 'SKIP', 'CRASH', 'TIMEOUT')
NOT_REACHED = 'not reached: the binary timed out'
# -test.run per package, the same on both OSes. runtime: the Windows-relevant core (async preemption through
# SuspendThread/GetThreadContext/SetThreadContext, callbacks, syscalls, SEH unwind, exceptions, timers, GC); most
# of its other tests build helper programs with the go tool, which neither run has (-trimpath, no GOROOT).
GO_RUN = {'runtime': '^(TestAsyncPreempt|TestPreempt|TestGoroutineParallelism|TestBlockLocked|TestLockOSThread|'
                     'TestStdCall|TestCDecl|TestCallback|TestSyscall|TestFloat|TestTimeBeginPeriod|TestNumCPU|'
                     'TestWERDialogue|TestZeroDivisionException|TestBigStackCallback|TestSeh|TestGc|TestPeriodicGC|'
                     'TestStackGrowth|TestTimer|TestNetpollBreak|TestSemaHandoff)'}
SPEEDTEST = {'speedtest1': ['--verify', '--size', '50'],
             'speedtest1-wal': ['--verify', '--size', '50', '--journal', 'wal', '--mmap', '67108864']}

GO_EVENT = re.compile(r'\s*=== (RUN|PAUSE|CONT|NAME)\s+(\S+)')
GO_RESULT = re.compile(r'--- (PASS|FAIL|SKIP): (\S+) \(\d+\.\d+s\)')
GO_LOG = re.compile(r'\s+\S+\.go:\d+: (.*)')
GO_TIMEOUT = 'panic: test timed out after'
GO_RUNNING = re.compile(r'^\t\t(\S+) \(\S+\)$', re.M)     # its "running tests:" list
# the line that says why a program died: a crash first, else the first error-like line
FATAL = re.compile(r'^.*(panic: |fatal error|Exception 0x|unexpected fault|signal arrived|unimplemented).*$', re.M)
CAUSE = re.compile(r'^(?!\s*(===|---) ).*([Ee]rror|Expected|FAILED).*$', re.M)    # not Go's RUN/PASS lines
SPEED_STEP = re.compile(r'\s*(\d+) - .*?(\d+\.\d{3}s)?$')
SPEED_HASH = re.compile(r'^Verification Hash: (\d+ \w+)', re.M)
MP_SUMMARY = re.compile(r'^Summary: (\d+) errors? out of (\d+) tests', re.M)


def clean(text):
    return ' '.join(str(text).split())[:200] or '-'


def cause(text, code):
    m = FATAL.search(text) or CAUSE.search(text)
    return clean(m.group(0)) if m else 'exit %s' % code


def exit_row(prefix, text, code, timed_out):
    """the <prefix>.@exit row: the program as a whole (exit 1 is a test failure, anything else a crash)"""
    st = 'PASS' if code == 0 and not timed_out else 'TIMEOUT' if timed_out else 'FAIL' if code == 1 else 'CRASH'
    return (prefix + '.@exit', st, '-' if st == 'PASS' else cause(text, code))


# ---- parsers: (output, exit code, timed out) -> [(key, status, detail)] ----
def parse_go(text, pkg, code, timed_out):
    status, detail, cur = {}, {}, None
    for line in text.splitlines():
        m = GO_EVENT.match(line)
        if m:
            cur = m.group(2)
            status.setdefault(cur, None)
            continue
        m = GO_RESULT.search(line)
        if m:
            cur = m.group(2)
            status[cur] = m.group(1)
            continue
        m = GO_LOG.match(line)
        if m and cur and cur not in detail:     # the first t.Log/t.Error/t.Skip line of the running test
            detail[cur] = m.group(1)
    hung = timed_out or GO_TIMEOUT in text
    running = GO_RUNNING.findall(text.partition('running tests:')[2])
    rows = []
    for name, st in status.items():
        if st is None:      # started, never finished: the binary hung or died in it
            # Go names the tests still running at its timeout; the others (paused) were only waiting for them
            stuck = not running or any(r == name or r.startswith(name + '/') for r in running)
            st, d = ('TIMEOUT', 'hung' if stuck else NOT_REACHED) if hung else ('CRASH', cause(text, code))
        else:
            # a parent that failed through its subtests says why the first of them did
            d = '-' if st == 'PASS' else clean(detail.get(name) or next(
                (v for k, v in detail.items() if k.startswith(name + '/')), '-'))
        rows.append(('go.%s.%s' % (pkg, name), st, d))
    return rows + [exit_row('go.' + pkg, text, code, hung)]


def parse_speedtest(text, name, code, timed_out):
    rows, prefix = [], 'sqlite.' + name
    for line in text.splitlines():
        m = SPEED_STEP.match(line)
        if m:
            ok = m.group(2) is not None
            rows.append(('%s.%s' % (prefix, m.group(1)), 'PASS' if ok else 'TIMEOUT' if timed_out else 'FAIL',
                         '-' if ok else cause(text, code)))
    m = SPEED_HASH.search(text)
    if m:
        rows.append((prefix + '.verify', 'PASS', m.group(1)))
    return rows + [exit_row(prefix, text, code, timed_out)]


def parse_vfs(text, code, timed_out):
    rows = []
    for line in text.splitlines():
        c = line.rstrip('\r').split('\t')
        if len(c) == 5 and c[0].startswith('sqlite.vfs.') and c[1] in STATUSES:
            rows.append((c[0], c[1], clean(c[4])))
    return rows + [exit_row('sqlite.vfs', text, code, timed_out)]


def parse_mptest(text, script, code, timed_out):
    key, m = 'sqlite.mptest.' + script, MP_SUMMARY.search(text)
    if timed_out:
        return [(key, 'TIMEOUT', 'timeout')]
    if not m:
        return [(key, 'CRASH', cause(text, code))]
    if code == 0 and m.group(1) == '0':
        return [(key, 'PASS', '%s tests' % m.group(2))]
    return [(key, 'FAIL', '%s errors out of %s tests: %s' % (m.group(1), m.group(2), cause(text, code)))]


# ---- running ----
def run_prog(cmd, log, timeout, env=None):
    """runs cmd in a fresh empty directory, output into log -> (exit code, timed out)"""
    cwd = tempfile.mkdtemp(prefix='upstream-')
    start, timed_out = time.time(), False
    try:
        with open(log, 'wb') as f:
            p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=f,
                                 stderr=subprocess.STDOUT, start_new_session=os.name != 'nt')
            code = None
            while code is None:
                try:
                    code = p.wait(1)
                except subprocess.TimeoutExpired:
                    if time.time() - start >= timeout or os.path.getsize(log) > LOG_MAX:
                        timed_out = True
                        if os.name == 'nt':
                            kill_tree(p)
                        else:   # own session: the group is bwrap and everything in its PID namespace
                            os.killpg(p.pid, 9)
                        code = p.wait()
    finally:
        shutil.rmtree(cwd, ignore_errors=True)
    return code, timed_out


def host(a, bindir):
    """-> (cmd(exe, args), path(name): how a program names the file bindir/name, env)"""
    if os.name == 'nt':
        # no GOROOT & co: the -trimpath tests then find no go tool, as under Titania
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith('GO')}
        return (lambda exe, args: [exe] + args), (lambda name: os.path.join(bindir, *name.split('/'))), env
    sys.path.insert(0, os.path.join(ROOT, 'gen/winoracle'))
    import replay    # gen/wtest/run.py's sandbox; imports pwd, so not on Windows
    titania = a.titania or os.path.join(ROOT, replay.TITANIA[a.arch])
    if not os.access(titania, os.X_OK):
        sys.exit('no titania binary at %s (--titania)' % titania)
    scope = replay.wtest.scope_prefix()
    # sandbox_cmd shows the exe's directory read-only at /tmp/wtest/bin; Z: is the sandbox's /
    return ((lambda exe, args: scope + replay.sandbox_cmd(titania, exe, True) + args),
            (lambda name: 'Z:\\tmp\\wtest\\bin\\' + name.replace('/', '\\')), None)


def run_suite(a, suite, jobs):
    """jobs: [(label, exe, args, parse(text, code, timed_out))] -> writes a.out"""
    bindir = os.path.abspath(a.dir)
    cmd, _, env = host(a, bindir)
    session = windows_setup() if os.name == 'nt' else 'titania'
    logs = a.logs or tempfile.mkdtemp(prefix='upstream-logs-')
    os.makedirs(logs, exist_ok=True)
    rows, missing = [], []
    print('%s %s: %d programs from %s, session %s' % (suite, a.arch, len(jobs), bindir, session), flush=True)
    for label, exe, args, parse in jobs:
        log = os.path.join(logs, label + '.log')
        start = time.time()
        try:
            if not os.path.isfile(os.path.join(bindir, exe)):     # bwrap would only say "exit 1"
                raise FileNotFoundError('no ' + exe)
            code, timed_out = run_prog(cmd(os.path.join(bindir, exe), args), log, a.timeout, env)
        except OSError as e:    # one program that cannot start must not end the suite
            print('%s cannot run: %s' % (label, e), flush=True)
            missing.append(label)
            continue
        with open(log, 'rb') as f:
            got = parse(f.read(LOG_MAX).decode('utf-8', 'replace'), code, timed_out)
        rows += got
        print('%s: exit %s%s, %.1f s, %s' % (label, code, ' (timeout)' if timed_out else '', time.time() - start,
              ' '.join('%s=%d' % (s, n) for s in STATUSES for n in [sum(r[1] == s for r in got)] if n)), flush=True)
    if missing:     # e.g. Defender quarantined an exe: fail, and publish no TSV that lacks its rows
        if os.path.exists(a.out):
            os.remove(a.out)
        sys.exit('%d programs did not start, no TSV written: %s' % (len(missing), ' '.join(missing)))
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, 'w', encoding='utf-8', newline='\n') as f:
        f.write('%s suite=%s arch=%s os=%s\n' % (HEADER, suite, a.arch,
                platform.version() if os.name == 'nt' else 'titania'))
        f.writelines('%s\t%s\t-\t-\t%s\n' % r for r in rows)
    print('%s: %d rows -> %s' % (suite, len(rows), a.out))


def cmd_run_go(a):
    exes = sorted(f for f in os.listdir(a.dir) if f.endswith('.test.exe'))
    if not exes:
        sys.exit('no *.test.exe in %s' % a.dir)
    jobs = []
    for exe in exes:
        pkg = exe[:-len('.test.exe')]
        args = ['-test.v', '-test.short', '-test.count=1', '-test.timeout=%ds' % max(a.timeout - 15, 10)]
        if pkg in GO_RUN:
            args.append('-test.run=' + GO_RUN[pkg])
        jobs.append((pkg, exe, args, lambda t, c, to, pkg=pkg: parse_go(t, pkg, c, to)))
    run_suite(a, 'go', jobs)


def cmd_run_sqlite(a):
    _, path, _ = host(a, os.path.abspath(a.dir))
    jobs = [(name, 'speedtest1.exe', args + ['speedtest.db'], lambda t, c, to, n=name: parse_speedtest(t, n, c, to))
            for name, args in SPEEDTEST.items()]
    jobs.append(('vfs', 'sqlite_vfs_oracle.exe', [], parse_vfs))
    scripts = sorted(f for f in os.listdir(os.path.join(a.dir, 'mptest')) if f.endswith('.test'))
    jobs += [('mptest-' + s[:-5], 'mptest.exe', ['mptest.db', path('mptest/' + s)],
              lambda t, c, to, s=s[:-5]: parse_mptest(t, s, c, to)) for s in scripts]
    run_suite(a, 'sqlite', jobs)


# ---- diff ----
def load(path):
    """-> {key: (status, detail)} in file order"""
    rows = {}
    with open(path, encoding='utf-8', errors='replace') as f:
        if not f.readline().startswith(HEADER + ' '):
            sys.exit('%s: not a run_upstream.py TSV (no "%s" header)' % (path, HEADER))
        for line in f:
            c = line.rstrip('\r\n').split('\t')
            if not line.startswith('#') and len(c) >= 2:
                rows[c[0]] = (c[1], c[4] if len(c) > 4 else '-')
    return rows


def classify(win, tt):
    """-> [(key, class, win status, titania status, detail)] in Windows' order"""
    out = []
    for key, (ws, wd) in win.items():
        ts, td = tt.get(key, ('MISSING', '-'))
        if ws != 'PASS':
            cls = 'WIN_FAIL'
        elif ts == 'PASS' and td == wd:
            cls = 'PASS'
        else:
            cls, td = 'BUG', ('Windows %s, Titania %s' % (wd, td) if ts == 'PASS' else td)
        out.append((key, cls, ws, ts, td))
    return out


def report(rows, limit):
    doms = {}
    for key, cls, *_ in rows:
        d = doms.setdefault('.'.join(key.split('.')[:2]), {'PASS': 0, 'BUG': 0, 'WIN_FAIL': 0})
        d[cls] += 1
    total = {c: sum(d[c] for d in doms.values()) for c in ('PASS', 'BUG', 'WIN_FAIL')}
    lines = ['| domain | tests | PASS | BUG | WIN_FAIL |', '|---|---:|---:|---:|---:|']
    for name, d in sorted(doms.items()) + [('**total**', total)]:
        lines.append('| %s | %d | %d | %d | %d |' % (name, sum(d.values()), d['PASS'], d['BUG'], d['WIN_FAIL']))
    # MISSING and not reached last: they follow a crash or a hang listed above them
    rank = {'CRASH': 0, 'TIMEOUT': 1, 'FAIL': 2, 'SKIP': 3, 'PASS': 4}
    bugs = sorted((r for r in rows if r[1] == 'BUG'), key=lambda r: 5 if r[4] == NOT_REACHED else rank.get(r[3], 6))
    if bugs:
        lines += ['', '### Top actionable failures (%d of %d BUG: Windows PASS, Titania not)' % (
            min(limit, len(bugs)), len(bugs)), '', '| key | Titania | detail |', '|---|---|---|']
        lines += ['| `%s` | %s | %s |' % (k, ts, d.replace('|', '\\|')) for k, _, _, ts, d in bugs[:limit]]
    return '\n'.join(lines)


def cmd_diff(a):
    print(report(classify(load(a.win), load(a.tt)), a.limit))


# ---- selftest ----
GO_FIXTURE = '''=== RUN   TestOK
--- PASS: TestOK (0.00s)
=== RUN   TestSkip
    os_test.go:10: skipping in short mode
--- SKIP: TestSkip (0.00s)
=== RUN   TestPar
=== PAUSE TestPar
=== RUN   TestFail
=== RUN   TestFail/sub
    exec_test.go:42: got 1, want 2
    exec_test.go:43: second
=== NAME  TestPar
    exec_test.go:7: par log
=== NAME  TestFail
--- FAIL: TestFail (0.01s)
    --- FAIL: TestFail/sub (0.01s)
=== CONT  TestPar
output glued--- PASS: TestPar (0.02s)
=== RUN   TestDies
Exception 0xc0000005 0x0 0x0 0x7ff6
PC=0x7ff6
'''


def selftest():
    rows = parse_go(GO_FIXTURE, 'os_exec', 2, False)
    want = [('go.os_exec.TestOK', 'PASS', '-'), ('go.os_exec.TestSkip', 'SKIP', 'skipping in short mode'),
            ('go.os_exec.TestPar', 'PASS', '-'), ('go.os_exec.TestFail', 'FAIL', 'got 1, want 2'),
            ('go.os_exec.TestFail/sub', 'FAIL', 'got 1, want 2'),
            ('go.os_exec.TestDies', 'CRASH', 'Exception 0xc0000005 0x0 0x0 0x7ff6'),
            ('go.os_exec.@exit', 'CRASH', 'Exception 0xc0000005 0x0 0x0 0x7ff6')]
    assert rows == want, rows
    hung = GO_FIXTURE.replace('Exception', 'panic: test timed out after 4m45s\nException')
    assert parse_go(hung, 'p', 2, False)[-2:] == [('go.p.TestDies', 'TIMEOUT', 'hung'),
                                                   ('go.p.@exit', 'TIMEOUT', 'panic: test timed out after 4m45s')]
    assert parse_go('=== RUN   TestA\n', 'p', -9, True)[0] == ('go.p.TestA', 'TIMEOUT', 'hung')
    go_hang = ('=== RUN   TestP\n=== PAUSE TestP\n=== RUN   TestW\n=== RUN   TestW/x\n'
               'panic: test timed out after 1m0s\n\trunning tests:\n\t\tTestW/x (1m0s)\n\ngoroutine 1 [running]:\n')
    assert parse_go(go_hang, 'p', 2, False) == [
        ('go.p.TestP', 'TIMEOUT', NOT_REACHED), ('go.p.TestW', 'TIMEOUT', 'hung'), ('go.p.TestW/x', 'TIMEOUT', 'hung'),
        ('go.p.@exit', 'TIMEOUT', 'panic: test timed out after 1m0s')]
    assert parse_go('=== RUN   TestA\n--- PASS: TestA (0.00s)\nPASS\n', 'p', 0, False) == [
        ('go.p.TestA', 'PASS', '-'), ('go.p.@exit', 'PASS', '-')]
    assert parse_go('', 'p', 1, False) == [('go.p.@exit', 'FAIL', 'exit 1')]
    assert parse_go('=== RUN   TestErrors\n--- FAIL: TestErrors (0.00s)\nFAIL\n', 'p', 1, False)[-1] == (
        'go.p.@exit', 'FAIL', 'exit 1')

    sp = (' 100 - 5000 INSERTs into table with no index.......   0.012s\n'
          ' 110 - 5000 ordered INSERTS with one index/PK.......   0.020s\n'
          '       TOTAL.......   0.032s\nVerification Hash: 123456 0a1b2c\n')
    assert parse_speedtest(sp, 'speedtest1', 0, False) == [
        ('sqlite.speedtest1.100', 'PASS', '-'), ('sqlite.speedtest1.110', 'PASS', '-'),
        ('sqlite.speedtest1.verify', 'PASS', '123456 0a1b2c'), ('sqlite.speedtest1.@exit', 'PASS', '-')]
    died = ' 100 - 5000 INSERTs.......   0.012s\n 120 - 5000 unordered....... SQL error: disk I/O error\n'
    assert parse_speedtest(died, 'speedtest1-wal', 1, False) == [
        ('sqlite.speedtest1-wal.100', 'PASS', '-'),
        ('sqlite.speedtest1-wal.120', 'FAIL', '120 - 5000 unordered....... SQL error: disk I/O error'),
        ('sqlite.speedtest1-wal.@exit', 'FAIL', '120 - 5000 unordered....... SQL error: disk I/O error')]

    vfs = 'sqlite.vfs.wal.a\tPASS\t-\t-\trows=400\nnoise\nsqlite.vfs.b\tFAIL\t-\t-\tlocked=0  unlocked=0\r\n'
    assert parse_vfs(vfs, 1, False) == [('sqlite.vfs.wal.a', 'PASS', 'rows=400'),
                                        ('sqlite.vfs.b', 'FAIL', 'locked=0 unlocked=0'),
                                        ('sqlite.vfs.@exit', 'FAIL', 'exit 1')]
    assert parse_mptest('BEGIN: x\nSummary: 0 errors out of 12 tests\nEND: x\n', 'config01', 0, False) == [
        ('sqlite.mptest.config01', 'PASS', '12 tests')]
    assert parse_mptest('00012.client02: line 5 of x.test:\nExpected [1]\n     Got [2]\n'
                        'Summary: 1 error out of 12 tests\n', 'c', 1, False) == [
        ('sqlite.mptest.c', 'FAIL', '1 errors out of 12 tests: Expected [1]')]
    assert parse_mptest('', 'c', 5, False) == [('sqlite.mptest.c', 'CRASH', 'exit 5')]
    assert parse_mptest('Summary: 0 errors out of 1 tests', 'c', None, True)[0][1] == 'TIMEOUT'

    win = {'go.os.A': ('PASS', '-'), 'go.os.B': ('PASS', '-'), 'go.os.C': ('PASS', '-'), 'go.os.D': ('SKIP', 'x'),
           'sqlite.speedtest1.verify': ('PASS', '9 aa'), 'go.net.E': ('FAIL', 'y'), 'go.net.F': ('PASS', '-'),
           'go.net.G': ('PASS', '-')}
    tt = {'go.os.A': ('PASS', '-'), 'go.os.B': ('FAIL', 'boom'), 'go.os.D': ('PASS', '-'),
          'sqlite.speedtest1.verify': ('PASS', '9 ab'), 'go.net.E': ('PASS', '-'), 'go.net.F': ('CRASH', 'Exc'),
          'go.os.Extra': ('FAIL', '-'), 'go.net.G': ('TIMEOUT', NOT_REACHED)}
    got = {k: (c, ts, d) for k, c, _, ts, d in classify(win, tt)}
    assert got == {'go.os.A': ('PASS', 'PASS', '-'), 'go.os.B': ('BUG', 'FAIL', 'boom'),
                   'go.os.C': ('BUG', 'MISSING', '-'), 'go.os.D': ('WIN_FAIL', 'PASS', '-'),
                   'sqlite.speedtest1.verify': ('BUG', 'PASS', 'Windows 9 aa, Titania 9 ab'),
                   'go.net.E': ('WIN_FAIL', 'PASS', '-'), 'go.net.F': ('BUG', 'CRASH', 'Exc'),
                   'go.net.G': ('BUG', 'TIMEOUT', NOT_REACHED)}, got
    md = report(classify(win, tt), 4)
    assert '| go.os | 4 | 1 | 2 | 1 |' in md and '| **total** | 8 | 1 | 5 | 2 |' in md, md
    assert '4 of 5 BUG' in md and md.index('`go.net.F` | CRASH') < md.index('`go.os.B` | FAIL'), md
    assert md.index('`go.os.B` | FAIL') < md.index('go.net.G') and 'go.os.C' not in md, md

    with tempfile.TemporaryDirectory() as tmp:
        tsv = os.path.join(tmp, 'w.tsv')
        with open(tsv, 'w', encoding='utf-8') as f:
            f.write(HEADER + ' suite=go arch=x64 os=10.0.26100\ngo.os.A\tPASS\t-\t-\t-\ngo.os.B\tSKIP\t-\t-\twhy\n')
        assert load(tsv) == {'go.os.A': ('PASS', '-'), 'go.os.B': ('SKIP', 'why')}
        with open(tsv, 'w', encoding='utf-8') as f:     # a win-probe TSV: other statuses
            f.write('#oracle v2 suite=go arch=x64 os=10.0.26100\ngo.os.A\tOK\t-\t-\t-\n')
        try:
            load(tsv)
            raise AssertionError('a win-probe TSV loaded')
        except SystemExit:
            pass
        # a program that did not start: exit 1, no TSV, and the old one is gone (it would be published or diffed)
        g = globals()
        saved, g['host'] = g['host'], lambda a, d: (None, None, None)
        try:
            run_suite(argparse.Namespace(dir=tmp, arch='x64', logs=tmp, out=tsv, timeout=10), 'go',
                      [('gone', 'gone.test.exe', [], None)])
            raise AssertionError('run_suite went on without gone.test.exe')
        except SystemExit as e:
            assert 'gone' in str(e) and not os.path.exists(tsv), e
        finally:
            g['host'] = saved
        log = os.path.join(tmp, 'p.log')
        py = [sys.executable, '-I', '-c']
        assert run_prog(py + ['import os, sys; print(os.listdir(".")); sys.exit(3)'], log, 10) == (3, False)
        with open(log, encoding='utf-8', errors='replace') as f:
            assert f.read().strip() == '[]'
        start = time.time()
        code, timed_out = run_prog(py + ['import time; time.sleep(60)'], log, 2)
        assert timed_out and time.time() - start < 15, (code, timed_out)
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name, fn in (('run-go', cmd_run_go), ('run-sqlite', cmd_run_sqlite)):
        p = sub.add_parser(name)
        p.add_argument('dir')
        p.add_argument('--arch', required=True, choices=('x64', 'x86'))
        p.add_argument('--out', required=True)
        p.add_argument('--logs', help='one <program>.log per run (default: a new temporary directory)')
        p.add_argument('--timeout', type=int, default=300, help='seconds per program')
        p.add_argument('--titania', help='not Windows: the titania binary (default build/titania or build32/titania)')
        p.set_defaults(fn=fn)
    p = sub.add_parser('diff')
    p.add_argument('win')
    p.add_argument('tt')
    p.add_argument('--limit', type=int, default=40)
    p.set_defaults(fn=cmd_diff)
    sub.add_parser('selftest').set_defaults(fn=lambda a: selftest())
    a = ap.parse_args()
    a.fn(a)


if __name__ == '__main__':
    main()

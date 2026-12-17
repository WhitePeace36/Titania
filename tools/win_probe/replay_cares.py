#!/usr/bin/env python3
"""c-ares' GoogleTest suite (arestest.exe: static c-ares 1.34.9 + GoogleTest 1.15.2, /MT static CRT) as a Windows oracle.

  replay_cares.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30]
      CI on windows-latest (.github/workflows/win-probe-cares.yml): every test BINDIR/arestest.exe
      --gtest_list_tests prints except the Live ones (upstream's ares-test-live.cc: real DNS on the internet, what
      upstream's CIs leave out with --gtest_filter=-*Live*), one process each (--gtest_filter=<exact name>), from a
      fresh working directory, -j at a time, each worker with its own TEMP/TMP (TempFile's tempnam), emptied after
      each test. The mock DNS servers listen on 127.0.0.1/::1 with ports the system picks, so workers never collide.
  replay_cares.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each test in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces: bwrap
      brings lo up, so 127.0.0.1 and ::1 work, nothing leaves the box), each worker with its own prefix (and so
      its own TEMP), HOME and XDG_RUNTIME_DIR. Writes DIR/titania_cares_<arch>.tsv, DIR/diff_cares_<arch>.md
      and DIR/logs/<arch>/<test>.txt ("/" in a test name as "-"). The namespace has lo only, no route: the
      SockStateDeliveryTest.* cases (a UDP query to TEST-NET-1 192.0.2.1 that must stay pending) fail here with
      any runtime (seen with a native Linux arestest under the same bwrap: 1196 of 1199 PASS).
  replay_cares.py selftest

TSV rows: test<TAB>STATUS<TAB>exit_code; test is GoogleTest's full name ([Prefix/]Suite.Test[/param]); STATUS is
PASS (exit 0, "[       OK ] test (" and "[  PASSED  ] 1 test."), SKIP (exit 0, "[  SKIPPED ] test (" and
"[  PASSED  ] 0 tests."), TIMEOUT (killed after --timeout) or FAIL (anything else, also exit 0 without those
lines: lost output is not a pass). Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD cares | tar -x -C R
(RESULTS is R: R/cares/cares_win26100_<arch>.tsv, R/cares/bin/<arch>/arestest.exe).
"""
import argparse, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = 'arestest.exe'
STATUSES = ['PASS', 'SKIP', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/ca'     # a worker's directory inside the sandbox
SUITE = r'\w+(?:/\w+)*'                     # Suite, Prefix/Suite, TypedSuite/0
TEST = r'\w+(?:/\w+)?'                      # Test, Test/param (param names are [A-Za-z0-9_])
NAME = r'%s\.%s' % (SUITE, TEST)            # \w . / only: no wildcard, ":" or "-" for --gtest_filter, "/" -> "-" names a log
# --gtest_list_tests: "Suite." then "  Test", each maybe followed by "  # GetParam() = ..." / "  # TypeParam = ..."
SUITE_LINE = re.compile(r'^(%s)\.(?:\s+#.*)?$' % SUITE)
TEST_LINE = re.compile(r'^  (%s)(?:\s+#.*)?$' % TEST)
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented|Assertion failed|abort\(\)|terminate called|'
                   r'Segmentation fault|Aborted).*$', re.M | re.I)


def is_live(name):
    return 'Live' in name   # upstream's own -*Live* filter: every test of ares-test-live.cc, nothing else


def parse_list(text):
    """--gtest_list_tests -> (the tests to run, in list order, the tests left out: [(name, why)])"""
    names, suite = [], None
    for l in text.splitlines():
        if not l.strip():
            continue
        m = SUITE_LINE.match(l)
        if m:
            suite = m.group(1)
            continue
        m = TEST_LINE.match(l)
        if not m or suite is None:
            raise ValueError('--gtest_list_tests: bad line %r' % l)
        names.append('%s.%s' % (suite, m.group(1)))
    if not names or len(set(names)) != len(names):
        raise ValueError('--gtest_list_tests: %d tests, %d distinct' % (len(names), len(set(names))))
    return [n for n in names if not is_live(n)], [(n, 'live') for n in names if is_live(n)]


def logname(name):
    return name.replace('/', '-')


def args_for(name):
    return ['--gtest_filter=' + name]


def status_of(text, code, timed_out, name):
    if timed_out:
        return 'TIMEOUT'
    if code != 0:
        return 'FAIL'
    n = re.escape(name)
    if re.search(r'^\[       OK \] %s \(' % n, text, re.M) and re.search(r'^\[  PASSED  \] 1 test\.', text, re.M):
        return 'PASS'
    if re.search(r'^\[  SKIPPED \] %s \(' % n, text, re.M) and re.search(r'^\[  PASSED  \] 0 tests\.', text, re.M):
        return 'SKIP'
    return 'FAIL'


def detail(text):
    """why a test failed: GoogleTest's first "file(line): error: what" (MSVC format; an SEH exception is "unknown
    file: error: ..."), else a crash line, else the last line"""
    m = re.search(r'^(.+?)(?:\((\d+)\))?: error: ?(.*?)\r?$', text, re.M)
    if m:
        where = re.split(r'[\\/]', m.group(1))[-1] + (':' + m.group(2) if m.group(2) else '')
        return ('%s (%s)' % (m.group(3).strip(), where))[:200]
    m = CAUSE.search(text)
    if m:
        return m.group(0).strip()[:200]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:200] if lines else '(no output)'


def kill(p):
    if os.name == 'nt':     # the test and any child it started
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:                   # own session: killing bwrap (--die-with-parent) ends its PID namespace
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(cmd, cwd, log, timeout, env=None):
    """-> (exit code, timed out, output); the output also goes to LOG (a file: a child left behind holding the
    handle cannot block us as a pipe would)"""
    with open(log, 'wb') as f:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                             start_new_session=os.name != 'nt')
        try:
            code, timed_out = p.wait(timeout), False
        except subprocess.TimeoutExpired:
            kill(p)
            code, timed_out = p.wait(), True
    with open(log, encoding='utf-8', errors='replace') as f:
        return code, timed_out, f.read(1 << 20)


def rmtree(path):
    """shutil.rmtree for what a crashed or killed test left: 0555 dirs and read-only files (on Windows the
    read-only attribute) are made writable on the first error; symlinks are removed, never followed (a prefix's
    dosdevices link to /)"""
    def writable(p):
        if not os.path.islink(p):
            os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)

    def retry(fn, p, _):
        if not os.path.lexists(p):
            return
        if p != path:       # unlinking needs a writable parent; never touch the parent of PATH itself
            writable(os.path.dirname(p))
        writable(p)
        if os.path.isdir(p) and not os.path.islink(p):     # unlistable or not empty: all of it, then again
            for root, dirs, files in os.walk(p):    # top-down: a dir is made listable before os.walk enters it
                for x in dirs + files:
                    writable(os.path.join(root, x))
            shutil.rmtree(p)
        else:
            fn(p)
    try:
        shutil.rmtree(path, **{'onexc' if sys.version_info >= (3, 12) else 'onerror': retry})
    except FileNotFoundError:
        pass


def fresh_workdir(parent, name):
    d = os.path.join(parent, name)
    rmtree(d)
    os.makedirs(d)
    return d


def write_tsv(path, header, rows):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# %s\n' % header)
        for r in sorted(rows, key=lambda r: r[0]):
            f.write('\t'.join(map(str, r[:3])) + '\n')
    os.replace(tmp, path)   # all or nothing: a killed run leaves no partial TSV for publish


def load(path):
    """-> (header, {test: (STATUS, exit code)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                t, s, c = line.split('\t')[:3]
                if s not in STATUSES or not re.fullmatch(NAME, t):     # t names a log file and a filter
                    raise ValueError('%s: bad row %r' % (path, line))
                rows[t] = (s, c)
    return header, rows


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    exe = os.path.join(bindir, EXE)
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    code, timed_out, text = run([exe, '--gtest_list_tests'], bindir, os.path.join(logs, '_list.txt'), 60)
    if code != 0 or timed_out:
        sys.exit('%s --gtest_list_tests: exit %s%s' % (EXE, code, ' (timeout)' if timed_out else ''))
    names, left = parse_list(text)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'cawork')
    # one TEMP per worker: tempnam names never race, what a killed test leaves goes with it
    slots = queue.Queue()
    for i in range(a.jobs):
        slots.put(fresh_workdir(os.path.join(temp, 'ca'), 'w%d' % i))
    print('%d tests, %d left out (live)' % (len(names), len(left)), flush=True)

    def one(n):
        slot = slots.get()
        try:
            start = time.time()
            wd = fresh_workdir(work, logname(n))
            code, timed_out, text = run([exe] + args_for(n), wd, os.path.join(logs, logname(n) + '.txt'),
                                        a.timeout, dict(os.environ, TEMP=slot, TMP=slot))
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:    # a file still held open: only disk space, the next test's names differ
                    print('cleanup: %s' % e, flush=True)
            os.makedirs(slot, exist_ok=True)
            st = status_of(text, code, timed_out, n)
            if st not in ('PASS', 'SKIP'):
                print('%-7s %s (exit %s, %.1fs): %s' % (st, n, code, time.time() - start, detail(text)), flush=True)
            return n, st, code
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(one, names))
    write_tsv(a.out, 'c-ares arestest %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, cwd, args):
    """the bwrap command for one titania run in CWD (relative to SLOT); SLOT, the worker's directory, is its HOME,
    XDG_RUNTIME_DIR and prefix parent, seen as BOX (short: Titania's sockets must fit sun_path)"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still
    # connects); the homes go behind a tmpfs, only Titania's directory and the worker's slot come back;
    # --unshare-net: bwrap sets up lo in the new namespace, the mock DNS servers on 127.0.0.1/::1 work, nothing else
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc', '--tmpfs', '/tmp',
           '--tmpfs', '/run']
    for h in homes:
        cmd += ['--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir, '--bind', slot, BOX, '--unshare-pid', '--unshare-ipc', '--unshare-net',
            '--die-with-parent', '--new-session', '--chdir', os.path.join(BOX, cwd), '--clearenv',
            '--unsetenv', 'WAYLAND_DISPLAY']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, BOX + '/bin/' + EXE] + args


def report(arch, header, oracle, rows, listed, logdir):
    """the markdown diff; LISTED: the tests Titania's --gtest_list_tests printed"""
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# c-ares %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/_list_*.txt).' % logdir)
    elif missing:     # the same binary: a test --gtest_list_tests does not print under Titania is lost output
        out.append('Not listed under Titania: %s.' % ', '.join(missing))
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
        for r in sel:   # by suite: AddressFamilies/MockChannelTest.X/ipv4 -> AddressFamilies/MockChannelTest
            groups.setdefault(r[0].split('.')[0], []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, secs, why in sorted(groups[g]):
                w = oracle[n]
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, logname(n)))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'cares', 'cares_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'cares', 'bin', arch)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, os.path.join(bindir, EXE), titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    names = [n for n in sorted(oracle) if not a.only or re.search(a.only, n)]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    os.makedirs(logs, exist_ok=True)
    # one slot per worker: our own directory, rebuilt each run (rmtree does not follow the prefix's symlinks)
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        rmtree(slot)
        shutil.copytree(bindir, os.path.join(slot, 'bin'))
        for d in ('pfx', 'tmp', 'run'):
            os.makedirs(os.path.join(slot, d), exist_ok=True)
        slots.put(slot)

    def warm(slot):     # creates the worker's prefix outside any test's timeout
        r = run(scope + sandbox(bwrap, homes, titania, slot, '', ['--gtest_list_tests']), slot,
                os.path.join(logs, '_list_%s.txt' % os.path.basename(slot)), 300)
        try:
            listed, left = parse_list(r[2])
            return listed + [n for n, _ in left]
        except ValueError as e:
            print('%s: --gtest_list_tests under Titania: exit %s, %s' % (os.path.basename(slot), r[0], e), flush=True)
            return []

    def one(n):
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), logname(n))
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, homes, titania, slot, 'run/' + logname(n),
                                                        args_for(n)),
                                        wd, os.path.join(logs, logname(n) + '.txt'), a.timeout)
            rmtree(wd)
            return n, status_of(text, code, timed_out, n), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        # materialized before any test: a test must never take a slot whose prefix is still being made
        listed = next((l for l in list(pool.map(warm, list(slots.queue))) if l), [])
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_cares_%s.tsv' % arch), 'c-ares %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_cares_%s.md' % arch)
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


def cmd_selftest(_):
    # GoogleTest 1.15's --gtest_list_tests output (trimmed) for c-ares 1.34.9's arestest
    listing = ('LibraryTest.\n  Version\n  InitClean\n'
               'DefaultChannelTest.\n  GetServers\n  LiveGetHostByNameV4\n  LiveGetHostByNameV4_virtualized\n'
               'Modes/DefaultChannelModeTest.\n  LiveGetLocalhostByNameV4/f  # GetParam() = "f"\n'
               'AddressFamilies/MockChannelTest.\n  Basic/ipv4_dual  # GetParam() = (2, true)\n'
               '  Basic/ipv6  # GetParam() = (23, false)\n'
               'Typed/0.  # TypeParam = int\n  Works\n')
    tests, left = parse_list(listing)
    assert tests == ['LibraryTest.Version', 'LibraryTest.InitClean', 'DefaultChannelTest.GetServers',
                     'AddressFamilies/MockChannelTest.Basic/ipv4_dual', 'AddressFamilies/MockChannelTest.Basic/ipv6',
                     'Typed/0.Works'], tests
    assert parse_list(listing.replace('\n', '\r\n')) == (tests, left)     # the CRT's text-mode stdout
    assert left == [(n, 'live') for n in ('DefaultChannelTest.LiveGetHostByNameV4',
                                          'DefaultChannelTest.LiveGetHostByNameV4_virtualized',
                                          'Modes/DefaultChannelModeTest.LiveGetLocalhostByNameV4/f')]
    for bad in ('', '\n\n', '  Orphan\n', listing + '  ../x\n', listing + 'junk\n', listing + '   Three\n',
                listing + '  Works\n', listing + 'A-B.\n  c\n', listing + 'S.\n  a*b\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad[-40:]
        except ValueError:
            pass
    n = 'AddressFamilies/MockChannelTest.Basic/ipv4_dual'
    assert args_for(n) == ['--gtest_filter=' + n] and logname(n) == 'AddressFamilies-MockChannelTest.Basic-ipv4_dual'
    ok = ('Note: Google Test filter = %s\n[==========] Running 1 test from 1 test suite.\n[ RUN      ] %s\n'
          '[       OK ] %s (12 ms)\n[==========] 1 test from 1 test suite ran. (13 ms total)\n'
          '[  PASSED  ] 1 test.\n' % (n, n, n))
    skip = ('[ RUN      ] %s\nx.cc(9): Skipped\n\n[  SKIPPED ] %s (0 ms)\n[  PASSED  ] 0 tests.\n'
            '[  SKIPPED ] 1 test, listed below:\n[  SKIPPED ] %s\n' % (n, n, n))
    bad = ('[ RUN      ] %s\nD:\\a\\ca\\test\\ares-test-mock.cc(123): error: Expected equality of these values:\n'
           '  ARES_SUCCESS\n[  FAILED  ] %s (5 ms)\n[  PASSED  ] 0 tests.\n[  FAILED  ] 1 test, listed below:\n'
           ' 1 FAILED TEST\n' % (n, n))
    seh = ('[ RUN      ] %s\nunknown file: error: SEH exception with code 0xc0000005 thrown in the test body.\n'
           '[  FAILED  ] %s (0 ms)\n' % (n, n))
    none = '[==========] Running 0 tests from 0 test suites.\n[  PASSED  ] 0 tests.\n'
    assert status_of(ok, 0, False, n) == 'PASS' and status_of(skip, 0, False, n) == 'SKIP'
    assert status_of(ok, 0, True, n) == 'TIMEOUT' and status_of(bad, 1, False, n) == 'FAIL'
    assert status_of(bad, 0, False, n) == 'FAIL' and status_of(seh, 1, False, n) == 'FAIL'
    assert status_of(ok, 3221225477, False, n) == 'FAIL' and status_of(ok, 1, False, n) == 'FAIL'
    assert status_of(ok.replace('[  PASSED  ] 1 test.\n', ''), 0, False, n) == 'FAIL'    # lost output is no pass
    assert status_of(ok.replace('PASSED  ] 1 test', 'PASSED  ] 2 tests'), 0, False, n) == 'FAIL'
    assert status_of(ok, 0, False, n[:-1]) == 'FAIL' and status_of(ok, 0, False, 'X/' + n) == 'FAIL'
    assert status_of(none, 0, False, n) == 'FAIL' and status_of('', 0, False, n) == 'FAIL'
    for crlf in (ok, skip, bad, seh):
        assert status_of(crlf.replace('\n', '\r\n'), 0, False, n) == status_of(crlf, 0, False, n)
    assert detail(bad.replace('\n', '\r\n')) == detail(bad) == \
        'Expected equality of these values: (ares-test-mock.cc:123)', detail(bad)
    assert detail(seh) == ('SEH exception with code 0xc0000005 thrown in the test body. (unknown file)'), detail(seh)
    assert detail('x\nabort() has been called\n') == 'abort() has been called'
    assert detail('a\nlast line\n\n') == 'last line' and detail('') == '(no output)'
    for good in (n, 'LibraryTest.Version', 'Typed/0.Works', 'A/B/C.d'):
        assert re.fullmatch(NAME, good), good
    for evil in ('main', '../x/y.z', 'a.b..', '-a.b', 'a.b:c.d', 'a.*', 'a.b/c/d', 'a b.c'):
        assert not re.fullmatch(NAME, evil), evil
    oracle = {'S.a': ('PASS', '0'), 'S.b': ('PASS', '0'), 'P/T.c/ipv4': ('FAIL', '1'), 'U.d': ('SKIP', '0')}
    rows = [('S.a', 'PASS', 0, 0.1, ''), ('S.b', 'FAIL', 1, 0.2, 'why|x'),
            ('P/T.c/ipv4', 'PASS', 0, 0.1, ''), ('U.d', 'TIMEOUT', 0, 30.0, '')]
    md = report('x64', 'h', oracle, rows, ['S.a', 'S.b', 'P/T.c/ipv4'], 'logs/x64')
    assert md.startswith('# c-ares x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania: U.d.' in md and '## Windows PASS, Titania not (1)' in md
    assert '### S (1)' in md and 'why\\|x' in md and '(logs/x64/S.b.txt)' in md
    assert '### P/T (1)' in md and '(logs/x64/P-T.c-ipv4.txt)' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (1)' in md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', [(t, s, c) for t, s, c, *_ in rows])
        with open(a, encoding='utf-8') as f:
            assert [l.split('\t')[0] for l in f.read().splitlines()[1:]] == sorted(oracle)     # sorted rows
        b = load(a)
        assert b == ('hdr', {t: (s, str(c)) for t, s, c, *_ in rows}), b
        with open(a, 'a', encoding='utf-8') as f:
            f.write('../evil/x.y\tPASS\t0\n')
        try:
            load(a)
            assert False, 'load accepted a path as a test name'
        except ValueError:
            pass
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
        assert fresh_workdir(d, 'k') == k and os.listdir(k) == []
    if os.path.isfile(os.path.join(ROOT, 'gen', 'wtest', 'run.py')):     # a full checkout (CI has tools/win_probe)
        sys.path.insert(0, ROOT)
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', 'run/t', ['--gtest_list_tests'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd.index('/home/u') < cmd.index('--ro-bind', 3) and cmd[-3:] == ['/r/build/titania',
                                                                                 BOX + '/bin/' + EXE, '--gtest_list_tests']
        assert 'titania-no-such-server' in cmd and '--clearenv' in cmd and '/dev/shm' in cmd
        assert cmd[cmd.index('TITANIA_VCREDIST') + 1] == '0'
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/t' and cmd[cmd.index('--bind') + 1] == '/o/w'
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds arestest.exe')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=30, help='seconds per test')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('replay')
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=30, help='seconds per test')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/cares-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""libevent's regress suite (libevent_regress.exe: static libevent 2.1.12, /MT static CRT) as a Windows oracle.

  replay_libevent.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30]
      CI on windows-latest (.github/workflows/win-probe-libevent.yml): every default-enabled test BINDIR/libevent_regress.exe
      --list-tests prints (excluding upstream's live_net and Off by default tests, matching upstream ctest), one process each
      (regress --no-fork --timeout 0 group/test: the process is the isolation tinytest's fork would give, and only
      our timeout runs, which kills the whole tree),
      from a fresh working directory, -j at a time, each worker with its own TEMP/TMP (regress_make_tmpfile's
      GetTempPath), emptied after each test.
  replay_libevent.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each test in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces: bwrap
      brings lo up, so 127.0.0.1 and ::1 work, nothing leaves the box), each worker with its own prefix (and so
      its own TEMP), HOME and XDG_RUNTIME_DIR. Writes DIR/titania_libevent_<arch>.tsv, DIR/diff_libevent_<arch>.md
      and DIR/logs/<arch>/<group.test>.txt.
  replay_libevent.py selftest

TSV rows: group/test<TAB>STATUS<TAB>exit_code; STATUS is PASS (exit 0, "group/test: " and "1 tests ok.  (0
skipped)"), SKIP (the same with "0 tests ok.  (N skipped)": tt_skip, or disabled on Windows), TIMEOUT (killed after
--timeout) or FAIL (anything else, also exit 0 without those lines: lost output is not a pass). Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD libevent_win26100_x64.tsv \\
      libevent_win26100_x86.tsv bin/libevent | tar -x -C R
"""
import argparse, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = 'libevent_regress.exe'
STATUSES = ['PASS', 'SKIP', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/le'     # a worker's directory inside the sandbox
# test/regress_main.c livenettests (the "live_net" alias): real DNS / getaddrinfo of internet names
LIVE_NET = ('util/getaddrinfo_live', 'dns/gethostbyname', 'dns/gethostbyname6', 'dns/gethostbyaddr',
            'dns/resolve_reverse')
NAME = r'\w+(?:/\w+)+'      # group/test, iocp/bufferevent/test: \w only, so a log file name as it is
# tinytest --list-tests (usage(groups, 1)): "Known tests are:", then "    name", "    name   (Off by default)" or
# "    name  (DISABLED)"
LIST_LINE = re.compile(r'^    (%s)(?:\s+\((Off by default|DISABLED)\))?\s*$' % NAME)
SUMMARY = re.compile(r'^(\d+) tests ok\.  \((\d+) skipped\)\s*$', re.M)
CAUSE = re.compile(r'^.*(\[err\]|timeout|No such test|Unknown option|unhandled exception|unimplemented|'
                   r'Segmentation fault|Aborted|Assertion failed|TESTS FAILED).*$', re.M)


def parse_list(text):
    """--list-tests -> (the tests to run, in list order, the tests left out: [(name, why)])"""
    lines = text.splitlines()
    try:
        start = next(i for i, l in enumerate(lines) if l.strip() == 'Known tests are:') + 1
    except StopIteration:
        raise ValueError('--list-tests: no "Known tests are:"')
    entries = []
    for l in lines[start:]:
        if not l.strip():
            continue
        m = LIST_LINE.match(l)
        if not m:
            raise ValueError('--list-tests: bad line %r' % l)
        entries.append((m.group(1), m.group(2)))
    names = [n for n, _ in entries]
    if not names or len(set(names)) != len(names):
        raise ValueError('--list-tests: %d tests, %d distinct' % (len(names), len(set(names))))
    run, left = [], []
    for n, flag in entries:
        if n in LIVE_NET:
            left.append((n, 'live_net'))
        elif flag == 'Off by default':
            left.append((n, 'off_by_default'))
        else:
            run.append(n)
    return run, left


def logname(name):
    return name.replace('/', '.')


def args_for(name):
    return ['--no-fork', '--timeout', '0', name]


def status_of(text, code, timed_out, name):
    if timed_out:
        return 'TIMEOUT'
    m = SUMMARY.search(text)
    if code != 0 or not m or not re.search(r'^%s: ' % re.escape(name), text, re.M):
        return 'FAIL'
    ok, skipped = int(m.group(1)), int(m.group(2))
    return 'PASS' if (ok, skipped) == (1, 0) else 'SKIP' if ok == 0 and skipped else 'FAIL'


def detail(text):
    """why a test failed: tinytest's first "FAIL file:line: what", else a crash line, else the last line"""
    m = re.search(r'^\s*FAIL (\S+?):(\d+): (.*)$', text, re.M)
    if m:
        return ('%s (%s:%s)' % (m.group(3).strip(), re.split(r'[\\/]', m.group(1))[-1], m.group(2)))[:200]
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
                if s not in STATUSES or not re.fullmatch(NAME, t):     # t names a log file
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
    code, timed_out, text = run([exe, '--list-tests'], bindir, os.path.join(logs, '_list.txt'), 60)
    if code != 0 or timed_out:
        sys.exit('%s --list-tests: exit %s%s' % (EXE, code, ' (timeout)' if timed_out else ''))
    names, left = parse_list(text)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'lework')
    # one TEMP per worker: GetTempFileName names never race, what a killed test leaves goes with it
    slots = queue.Queue()
    for i in range(a.jobs):
        slots.put(fresh_workdir(os.path.join(temp, 'le'), 'w%d' % i))
    print('%d tests, %d left out: %s' % (len(names), len(left), left), flush=True)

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
    write_tsv(a.out, 'libevent regress %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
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
    # --unshare-net: bwrap sets up lo in the new namespace, the loopback servers regress starts work, nothing else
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
    """the markdown diff; LISTED: the tests Titania's --list-tests printed"""
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# libevent %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/_list_*.txt).' % logdir)
    elif missing:     # the same binary: a test --list-tests does not print under Titania is lost output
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
        for r in sel:
            groups.setdefault(r[0].split('/')[0], []).append(r)      # area: iocp/bufferevent/x -> iocp
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, secs, why in sorted(groups[g]):
                w = oracle[n]
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, logname(n)))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'libevent_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'bin', 'libevent', arch)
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
        r = run(scope + sandbox(bwrap, homes, titania, slot, '', ['--list-tests']), slot,
                os.path.join(logs, '_list_%s.txt' % os.path.basename(slot)), 300)
        try:
            listed, left = parse_list(r[2])
            return listed + [n for n, _ in left]
        except ValueError as e:
            print('%s: --list-tests under Titania: exit %s, %s' % (os.path.basename(slot), r[0], e), flush=True)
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
    write_tsv(os.path.join(out, 'titania_libevent_%s.tsv' % arch), 'libevent %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_libevent_%s.md' % arch)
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
    # the real output of release-2.1.12-stable's regress (trimmed), as tinytest prints it
    listing = ('Options are: [--verbose|--quiet|--terse] [--no-fork] [--timeout <sec>]\n'
               "  Specify tests by name, or using a prefix ending with '..'\n"
               '  Use --list-tests for a list of tests.\nKnown tests are:\n    main/methods\n'
               '    util/getaddrinfo_live   (Off by default)\n    util/monotonic_res_precise   (Off by default)\n'
               '    bufferevent/bufferevent_zlib  (DISABLED)\n    dns/gethostbyname   (Off by default)\n'
               '    iocp/bufferevent/async_connect\n    dns/resolve_reverse   (Off by default)\n')
    tests, left = parse_list(listing)
    assert tests == ['main/methods', 'bufferevent/bufferevent_zlib', 'iocp/bufferevent/async_connect'], tests
    assert parse_list(listing.replace('\n', '\r\n')) == (tests, left)     # the CRT's text-mode stdout
    assert left == [('util/getaddrinfo_live', 'live_net'), ('util/monotonic_res_precise', 'off_by_default'),
                    ('dns/gethostbyname', 'live_net'), ('dns/resolve_reverse', 'live_net')], left
    for bad in ('', listing.replace('Known tests are:', 'Known:'), listing + '    ../x\n', listing + 'junk\n',
                listing + '    main/methods\n', 'Known tests are:\n\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad[-40:]
        except ValueError:
            pass
    n = 'main/methods'
    assert args_for(n) == ['--no-fork', '--timeout', '0', 'main/methods'] and logname(n) == 'main.methods'
    ok = 'main/methods: OK\n1 tests ok.  (0 skipped)\n'
    noisy = ('main/methods: [warn] Error from accept() call: Too many open files\nOK\n1 tests ok.  (0 skipped)\n')
    skip = 'main/methods: SKIPPED\n0 tests ok.  (1 skipped)\n'
    disabled = 'main/methods: SKIPPED\n0 tests ok.  (2 skipped)\n'
    bad = ('main/methods: \n  FAIL C:\\le\\test\\regress.c:123: assert(r == 0): -1 vs 0\n  [methods FAILED]\n'
           '1/1 TESTS FAILED. (0 skipped)\n')
    err = 'main/methods: [warn] socket: Too many open files\n[err] Could not start web server\n'
    assert status_of(ok, 0, False, n) == 'PASS' and status_of(noisy, 0, False, n) == 'PASS'
    assert status_of(skip, 0, False, n) == 'SKIP' and status_of(disabled, 0, False, n) == 'SKIP'
    assert status_of(ok, 0, True, n) == 'TIMEOUT' and status_of(bad, 1, False, n) == 'FAIL'
    assert status_of(bad, 0, False, n) == 'FAIL' and status_of(err, 1, False, n) == 'FAIL'
    assert status_of(ok, 3221225477, False, n) == 'FAIL' and status_of(ok, 1, False, n) == 'FAIL'
    assert status_of('main/methods: OK\n', 0, False, n) == 'FAIL'                   # lost output is no pass
    assert status_of(ok.replace('1 tests', '2 tests'), 0, False, n) == 'FAIL'
    assert status_of(ok, 0, False, 'main/method') == 'FAIL' and status_of(ok, 0, False, 'x/main/methods') == 'FAIL'
    assert status_of('', 0, False, n) == 'FAIL' and status_of('No such test as main/methods!\n', 1, False, n) == 'FAIL'
    for crlf in (ok, noisy, skip, bad):
        assert status_of(crlf.replace('\n', '\r\n'), 0, False, n) == status_of(crlf, 0, False, n)
    assert detail(bad.replace('\n', '\r\n')) == detail(bad) == 'assert(r == 0): -1 vs 0 (regress.c:123)', detail(bad)
    assert detail(err) == '[err] Could not start web server' and detail('timeout\n') == 'timeout'
    assert detail('a\nlast line\n\n') == 'last line' and detail('') == '(no output)'
    assert re.fullmatch(NAME, 'iocp/bufferevent/x') and not re.fullmatch(NAME, 'main')
    assert not re.fullmatch(NAME, '../x/y') and not re.fullmatch(NAME, 'a/b..') and not re.fullmatch(NAME, '+a/b')
    oracle = {'main/a': ('PASS', '0'), 'main/b': ('PASS', '0'), 'http/c': ('FAIL', '1'), 'dns/d': ('SKIP', '0')}
    rows = [('main/a', 'PASS', 0, 0.1, ''), ('main/b', 'FAIL', 1, 0.2, 'why|x'),
            ('http/c', 'PASS', 0, 0.1, ''), ('dns/d', 'TIMEOUT', 0, 30.0, '')]
    md = report('x64', 'h', oracle, rows, ['main/a', 'main/b', 'http/c'], 'logs/x64')
    assert md.startswith('# libevent x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania: dns/d.' in md and '## Windows PASS, Titania not (1)' in md
    assert '### main (1)' in md and 'why\\|x' in md and '(logs/x64/main.b.txt)' in md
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
            f.write('../evil/x\tPASS\t0\n')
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
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', 'run/t', ['--list-tests'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd.index('/home/u') < cmd.index('--ro-bind', 3) and cmd[-3:] == ['/r/build/titania',
                                                                                 BOX + '/bin/' + EXE, '--list-tests']
        assert 'titania-no-such-server' in cmd and '--clearenv' in cmd and '/dev/shm' in cmd
        assert cmd[cmd.index('TITANIA_VCREDIST') + 1] == '0'
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/t' and cmd[cmd.index('--bind') + 1] == '/o/w'
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds libevent_regress.exe')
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
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/libevent-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""SQLite 3 Win32 VFS suite (sqlite_vfs_test.exe: tools/win_probe/sqlite_vfs_suite.c + the pinned amalgamation,
MSVC /MT static CRT) as a Windows oracle (Blueprint #15).

  replay_sqlite.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30]
      CI on windows-latest (.github/workflows/win-probe-sqlite.yml): every test BINDIR/sqlite_vfs_test.exe
      --list-tests prints, one process each (--test NAME), in a fresh working directory (the test's databases),
      -j at a time, each worker with its own TEMP/TMP (SQLite's etilqs_* temp files; the temp tests count them),
      emptied after each test. Multi-process tests start the same exe as --child in the same directory.
  replay_sqlite.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each test in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces), each
      worker with its own prefix (and so its own TEMP), HOME and XDG_RUNTIME_DIR. Writes
      DIR/titania_sqlite_<arch>.tsv, DIR/diff_sqlite_<arch>.md and DIR/logs/<arch>/<test>.txt.
  replay_sqlite.py selftest

TSV rows: test<TAB>STATUS<TAB>exit_code; STATUS is PASS (exit 0 and the line "PASS <test>"), TIMEOUT (killed after
--timeout) or FAIL (anything else, also exit 0 without that line: lost output is not a pass). Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD sqlite | tar -x -C R
(RESULTS is R: R/sqlite/sqlite_win26100_<arch>.tsv, R/sqlite/bin/<arch>/sqlite_vfs_test.exe).
"""
import argparse, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = 'sqlite_vfs_test.exe'
STATUSES = ['PASS', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/sq'     # a worker's directory inside the sandbox
NAME = r'[a-z][a-z0-9_]*'       # names a log file and a working directory
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented|Assertion failed|abort\(\)|'
                   r'Segmentation fault|Aborted).*$', re.M | re.I)


def parse_list(text):
    """--list-tests -> the tests, in list order"""
    names = [l.strip() for l in text.splitlines() if l.strip()]
    bad = [n for n in names if not re.fullmatch(NAME, n)]
    if bad or not names or len(set(names)) != len(names):
        raise ValueError('--list-tests: %d tests, %d distinct, bad: %r' % (len(names), len(set(names)), bad[:3]))
    return names


def args_for(name):
    return ['--test', name]


def status_of(text, code, timed_out, name):
    if timed_out:
        return 'TIMEOUT'
    if code == 0 and re.search(r'^PASS %s\r?$' % re.escape(name), text, re.M):
        return 'PASS'
    return 'FAIL'


def detail(text):
    """why a test failed: the driver's FAIL line, else a crash line, else the last line"""
    m = re.search(r'^FAIL \S+: (.*?)\r?$', text, re.M)
    if m:
        return m.group(1).strip()[:200]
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
                if s not in STATUSES or not re.fullmatch(NAME, t):     # t names a log file and a directory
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
    names = parse_list(text)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'sqwork')
    # one TEMP per worker: the temp-file tests count etilqs_* there, what a killed test leaves goes with it
    slots = queue.Queue()
    for i in range(a.jobs):
        slots.put(fresh_workdir(os.path.join(temp, 'sq'), 'w%d' % i))
    print('%d tests' % len(names), flush=True)

    def one(n):
        slot = slots.get()
        try:
            start = time.time()
            wd = fresh_workdir(work, n)
            code, timed_out, text = run([exe] + args_for(n), wd, os.path.join(logs, n + '.txt'),
                                        a.timeout, dict(os.environ, TEMP=slot, TMP=slot))
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:    # a file still held open: only disk space, the next test's names differ
                    print('cleanup: %s' % e, flush=True)
            os.makedirs(slot, exist_ok=True)
            st = status_of(text, code, timed_out, n)
            if st != 'PASS':
                print('%-7s %s (exit %s, %.1fs): %s' % (st, n, code, time.time() - start, detail(text)), flush=True)
            return n, st, code
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(one, names))
    write_tsv(a.out, 'sqlite_vfs_test %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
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
    # --unshare-net: the suite needs no network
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


def group(name):
    return name.split('_')[0]     # lock_mp_busy_wait -> lock


def report(arch, header, oracle, rows, listed, logdir):
    """the markdown diff; LISTED: the tests Titania's --list-tests printed"""
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# SQLite VFS %s: Titania vs Windows' % arch, '',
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
            groups.setdefault(group(r[0]), []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, secs, why in sorted(groups[g]):
                w = oracle[n]
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, n))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'sqlite', 'sqlite_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'sqlite', 'bin', arch)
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
            return parse_list(r[2])
        except ValueError as e:
            print('%s: --list-tests under Titania: exit %s, %s' % (os.path.basename(slot), r[0], e), flush=True)
            return []

    def one(n):
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), n)
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, homes, titania, slot, 'run/' + n, args_for(n)),
                                        wd, os.path.join(logs, n + '.txt'), a.timeout)
            rmtree(wd)
            return n, status_of(text, code, timed_out, n), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        # materialized before any test: a test must never take a slot whose prefix is still being made
        listed = next((l for l in list(pool.map(warm, list(slots.queue))) if l), [])
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_sqlite_%s.tsv' % arch), 'sqlite %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_sqlite_%s.md' % arch)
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
    listing = 'open_create\r\nlock_mp_busy_wait\r\nwal_headers\r\n\r\n'     # the CRT's text-mode stdout
    assert parse_list(listing) == ['open_create', 'lock_mp_busy_wait', 'wal_headers']
    for bad in ('', '\n\n', 'a\na\n', 'Open\n', '../x\n', 'a b\n', 'a-b\n', '9a\n', 'x.y\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad
        except ValueError:
            pass
    n = 'lock_mp_busy_wait'
    assert args_for(n) == ['--test', n] and group(n) == 'lock'
    ok = 'PASS %s\r\n' % n
    bad = 'FAIL %s: line 812: ex(b, COUNT) == SQLITE_BUSY (got 0, want 5) -- rc 5 from "x": database is locked\n' % n
    assert status_of(ok, 0, False, n) == 'PASS' and status_of(ok, 0, True, n) == 'TIMEOUT'
    assert status_of(ok, 1, False, n) == 'FAIL' and status_of(ok, 3221225477, False, n) == 'FAIL'
    assert status_of(bad, 1, False, n) == 'FAIL' and status_of('', 0, False, n) == 'FAIL'    # lost output
    assert status_of(ok, 0, False, n[:-1]) == 'FAIL' and status_of(ok, 0, False, 'x' + n) == 'FAIL'
    assert status_of('PASS %s_x\n' % n, 0, False, n) == 'FAIL'
    assert detail(bad) == 'line 812: ex(b, COUNT) == SQLITE_BUSY (got 0, want 5) -- rc 5 from "x": database is locked'
    assert detail(bad.replace('\n', '\r\n')) == detail(bad)
    assert detail('x\nwine: Unhandled exception 0xc0000005\n') == 'wine: Unhandled exception 0xc0000005'
    assert detail('a\nlast line\n\n') == 'last line' and detail('') == '(no output)'
    oracle = {'lock_a': ('PASS', '0'), 'lock_b': ('PASS', '0'), 'wal_c': ('FAIL', '1'), 'mt_d': ('PASS', '0')}
    rows = [('lock_a', 'PASS', 0, 0.1, ''), ('lock_b', 'FAIL', 1, 0.2, 'why|x'),
            ('wal_c', 'PASS', 0, 0.1, ''), ('mt_d', 'TIMEOUT', 0, 30.0, '')]
    md = report('x64', 'h', oracle, rows, ['lock_a', 'lock_b', 'wal_c'], 'logs/x64')
    assert md.startswith('# SQLite VFS x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania: mt_d.' in md and '## Windows PASS, Titania not (2)' in md
    assert '### lock (1)' in md and 'why\\|x' in md and '(logs/x64/lock_b.txt)' in md
    assert '### mt (1)' in md and '## Titania PASS, Windows not (1)' in md and '### wal (1)' in md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', [(t, s, c) for t, s, c, *_ in rows])
        with open(a, encoding='utf-8') as f:
            assert [l.split('\t')[0] for l in f.read().splitlines()[1:]] == sorted(oracle)     # sorted rows
        b = load(a)
        assert b == ('hdr', {t: (s, str(c)) for t, s, c, *_ in rows}), b
        for evil in ('../evil\tPASS\t0\n', 'ok\tSKIP\t0\n'):
            with open(a, 'a', encoding='utf-8') as f:
                f.write(evil)
            try:
                load(a)
                assert False, 'load accepted %r' % evil
            except ValueError:
                pass
            write_tsv(a, 'hdr', [(t, s, c) for t, s, c, *_ in rows])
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
    w.add_argument('bindir', help='holds ' + EXE)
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
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/sqlite-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

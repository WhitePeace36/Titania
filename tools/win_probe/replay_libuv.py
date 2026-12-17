#!/usr/bin/env python3
"""libuv's own test suite (uv_run_tests_a.exe: static libuv, /MT static CRT) as a Windows oracle for Titania.

  replay_libuv.py windows BINDIR --out TSV [--logs DIR] [--timeout 15]
      CI on windows-latest (.github/workflows/win-probe-libuv.yml): every test of BINDIR/uv_run_tests_a.exe --list,
      one at a time (the tests use fixed TCP ports and pipe names), each in a fresh working directory holding
      BINDIR/test/fixtures (the tests open test/fixtures/... relative to it, as under ctest).
  replay_libuv.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 15] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86):
      each test in its own bwrap sandbox (host / read-only, private PID/IPC/network namespaces, so parallel workers
      never share a port), each worker with its own prefix, HOME and XDG_RUNTIME_DIR (so they never share a pipe
      name). Writes DIR/titania_libuv_<arch>.tsv, DIR/diff_libuv_<arch>.md and DIR/logs/<arch>/<test>.txt.
  replay_libuv.py selftest

TSV rows: test<TAB>STATUS<TAB>exit_code; STATUS is PASS (exit 0), SKIP (exit 7, TEST_SKIP), TIMEOUT (killed after
--timeout, or the runner's own "# timeout") or FAIL. Fetch the results first, e.g.:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD libuv_win26100_x64.tsv \\
      libuv_win26100_x86.tsv bin/libuv | tar -x -C R
"""
import argparse, os, platform, queue, re, shutil, signal, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = 'uv_run_tests_a.exe'
TEST_SKIP = 7                       # libuv test/task.h
STATUSES = ['PASS', 'SKIP', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/uv'                     # a worker's directory inside the sandbox
# --list: "name" or "name   (helpers: a b)"
LIST_LINE = re.compile(r'^(\w+)(?:\s+\(helpers:[^)]*\))?\s*$', re.M)
ASSERT = re.compile(r'^.*Assertion failed.*$', re.M)
CAUSE = re.compile(r'^.*(FATAL|fatal error|unhandled exception|unimplemented|Segmentation fault|Aborted|'
                   r'No test with that name|^# timeout|^# exit code).*$', re.M)


def status_of(text, code, timed_out):
    if timed_out:
        return 'TIMEOUT'
    if code == 0:
        return 'PASS'
    if code == TEST_SKIP:
        return 'SKIP'
    # the runner killed the test after its own per-test timeout: status stays 255 (test/runner.c)
    if code == 255 and re.search(r'^# timeout\s*$', text, re.M):
        return 'TIMEOUT'
    return 'FAIL'


def detail(text):
    """the line that says why a test failed (libuv ASSERT first), else the last line"""
    m = ASSERT.search(text) or CAUSE.search(text)
    if m:
        return m.group(0).strip()[:200]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:200] if lines else '(no output)'


def kill(p):
    if os.name == 'nt':     # the test and its helper children (spawn/ipc tests run the exe again)
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:                   # own session: killing bwrap (--die-with-parent) ends its PID namespace
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(cmd, cwd, log, timeout):
    """-> (exit code, timed out, output); the output also goes to LOG (a file, so a helper left behind holding
    the handle cannot block us as a pipe would)"""
    with open(log, 'wb') as f:     # Windows: no new process group, it would turn Ctrl+C off for the test
        p = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                             start_new_session=os.name != 'nt')
        try:
            code, timed_out = p.wait(timeout), False
        except subprocess.TimeoutExpired:
            kill(p)
            code, timed_out = p.wait(), True
    with open(log, encoding='utf-8', errors='replace') as f:
        return code, timed_out, f.read(1 << 20)


def fresh_workdir(parent, name, fixtures):
    d = os.path.join(parent, name)
    shutil.rmtree(d, ignore_errors=True)
    if os.path.isdir(fixtures):
        shutil.copytree(fixtures, os.path.join(d, 'test', 'fixtures'))
    else:
        os.makedirs(d)
    return d


def parse_list(text):
    return LIST_LINE.findall(text)


def write_tsv(path, header, rows):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# %s\n' % header)
        for r in rows:
            f.write('\t'.join(map(str, r[:3])) + '\n')
    os.replace(tmp, path)   # all or nothing: a killed run leaves no partial TSV for publish


def load(path, name_re=r'\w+'):
    """-> (header, {test: (STATUS, exit code)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                t, s, c = line.split('\t')[:3]
                if s not in STATUSES or not re.fullmatch(name_re, t):     # t names a log file
                    raise ValueError('%s: bad status in %r' % (path, line))
                rows[t] = (s, c)
    return header, rows


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    exe = os.path.join(bindir, EXE)
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    work = os.path.join(os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir, 'uvwork')
    code, _, text = run([exe, '--list'], bindir, os.path.join(logs, '_list.txt'), 120)
    names = parse_list(text)
    if code != 0 or not names:
        sys.exit('%s --list: exit %s, %d tests' % (exe, code, len(names)))
    rows = []
    for n in names:
        start = time.time()
        wd = fresh_workdir(work, n, os.path.join(bindir, 'test', 'fixtures'))
        code, timed_out, text = run([exe, n], wd, os.path.join(logs, n + '.txt'), a.timeout)
        shutil.rmtree(wd, ignore_errors=True)
        st = status_of(text, code, timed_out)
        rows.append((n, st, code))
        if st not in ('PASS', 'SKIP'):
            print('%-7s %s (exit %s, %.1fs): %s' % (st, n, code, time.time() - start, detail(text)), flush=True)
    write_tsv(a.out, 'libuv uv_run_tests_a %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)))


# ---- Titania replay ----

def sandbox(bwrap, titania, slot, cwd, args, exe=EXE):
    """the bwrap command for one titania run in CWD (relative to SLOT); SLOT, the worker's directory, is its
    HOME, XDG_RUNTIME_DIR and prefix parent, seen as BOX: Titania's pipe sockets under XDG_RUNTIME_DIR must fit
    sun_path (108 bytes) whatever the host path is"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still connects)
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc', '--tmpfs', '/tmp',
           '--tmpfs', '/run', '--ro-bind', tdir, tdir, '--bind', slot, BOX, '--unshare-pid', '--unshare-ipc',
           '--unshare-net', '--die-with-parent', '--new-session', '--chdir', os.path.join(BOX, cwd), '--clearenv']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, BOX + '/bin/' + exe] + args


def replay_arch(a, arch, bwrap, scope):
    tsv = os.path.join(a.results, 'libuv_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'bin', 'libuv', arch)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, os.path.join(bindir, EXE), titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    names = [n for n in oracle if not a.only or re.search(a.only, n)]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    os.makedirs(logs, exist_ok=True)
    # one slot per worker: our own directory, rebuilt each run (shutil.rmtree does not follow the prefix's symlinks)
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        shutil.rmtree(slot, ignore_errors=True)
        shutil.copytree(bindir, os.path.join(slot, 'bin'))
        for d in ('pfx', 'tmp', 'run'):
            os.makedirs(os.path.join(slot, d))
        slots.put(slot)

    def warm(slot):     # creates the worker's prefix, outside any test's timeout
        r = run(scope + sandbox(bwrap, titania, slot, '', ['--list']), slot,
                os.path.join(logs, '_list_%s.txt' % os.path.basename(slot)), 300)
        names = parse_list(r[2])
        if not names:
            print('%s: --list under Titania: exit %s, no tests (%s)' % (os.path.basename(slot), r[0], detail(r[2])),
                  flush=True)
        return names

    def one(n):
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), n, os.path.join(slot, 'bin', 'test', 'fixtures'))
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, titania, slot, 'run/' + n, [n]), wd,
                                        os.path.join(logs, n + '.txt'), a.timeout)
            shutil.rmtree(wd, ignore_errors=True)
            return n, status_of(text, code, timed_out), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        listed = next((l for l in list(pool.map(warm, list(slots.queue))) if l), [])
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_libuv_%s.tsv' % arch), 'libuv %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_libuv_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        f.write(report(arch, header, oracle, rows, listed, 'logs/' + arch))
    print('%s: %s' % (arch, md), flush=True)


def report(arch, header, oracle, rows, listed, logdir, suite='libuv',
           group=lambda n: n.split('_')[0]):
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# %s %s: Titania vs Windows' % (suite, arch), '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    unknown = sorted(set(listed) - set(oracle)) if listed else []
    if not listed:
        out.append('Titania could not list the tests (see %s/_list_*.txt).' % logdir)
    elif unknown:
        out.append('Listed under Titania, not in the oracle: %s.' % ', '.join(unknown))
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
            for n, st, code, secs, why in groups[g]:
                w = oracle[n]
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, n))
    return '\n'.join(out) + '\n'


def cmd_replay(a):
    sys.path.insert(0, ROOT)
    from gen.wtest.run import require_bwrap, scope_prefix
    bwrap = require_bwrap()
    scope = scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, bwrap, scope)


def cmd_selftest(_):
    assert parse_list('fs_stat\ntcp_ping_pong            (helpers: tcp4_echo_server)\nbogus line!\n') == \
        ['fs_stat', 'tcp_ping_pong']
    assert status_of('', 0, False) == 'PASS' and status_of('', 7, False) == 'SKIP'
    assert status_of('', 0, True) == 'TIMEOUT' and status_of('not ok 1 - x\n# timeout\n', 255, False) == 'TIMEOUT'
    assert status_of('', 255, False) == 'FAIL' and status_of('', 3221225477, False) == 'FAIL'
    text = '# exit code 3\nAssertion failed in test\\test-tcp.c on line 9: `r == 0` (-4091 == 0)\nnot ok 1 - x\n'
    assert detail(text).startswith('Assertion failed') and detail('') == '(no output)'
    oracle = {'tcp_a': ('PASS', '0'), 'tcp_b': ('PASS', '0'), 'fs_c': ('FAIL', '3'), 'udp_d': ('SKIP', '7')}
    rows = [('tcp_a', 'PASS', 0, 0.1, ''), ('tcp_b', 'FAIL', 3, 0.2, 'why|x'), ('fs_c', 'PASS', 0, 0.1, ''),
            ('udp_d', 'TIMEOUT', 0, 15.0, '')]
    md = report('x64', 'h', oracle, rows, list(oracle) + ['new_test'], 'logs/x64')
    assert '1 with the same status, 3 differ' in md and 'not in the oracle: new_test' in md
    assert '## Windows PASS, Titania not (1)' in md and '### tcp (1)' in md and 'why\\|x' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (1)' in md
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    w = sub.add_parser('windows')
    w.add_argument('bindir')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('--timeout', type=float, default=15, help='seconds per test')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('replay')
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=15, help='seconds per test')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/libuv-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

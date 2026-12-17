#!/usr/bin/env python3
"""libgit2's offline Clar suite (libgit2_tests.exe: static libgit2, /MT static CRT) as a Windows oracle for Titania.

  replay_libgit2.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 60]
      CI on windows-latest (.github/workflows/win-probe-libgit2.yml): every test of BINDIR/clar.suite (the table
      the build generated, online/stress/perf off as in libgit2's own "offline" ctest), one process each
      (libgit2_tests.exe -t -s<suite>::<test>$: TAP output, exact name), from a fresh working directory, -j at a
      time. The fixtures are where the build put them, C:/lg2/tests/resources (CLAR_FIXTURE_PATH is compiled in);
      CLAR_TMP, the root of Clar's sandbox, is a short fixed directory per worker (TEMP/lg/w0..), emptied after
      each test, so path lengths stay close to those under Titania.
  replay_libgit2.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 60] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each test in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces), each
      worker with its own prefix, HOME, CLAR_TMP and XDG_RUNTIME_DIR; RESULTS/bin/libgit2/fixtures/resources.tar.gz
      (the fixtures, shared by both arches) is unpacked into each prefix as C:\\lg2\\tests\\resources. Writes
      DIR/titania_libgit2_<arch>.tsv, DIR/diff_libgit2_<arch>.md and DIR/logs/<arch>/<suite.test>.txt.
  replay_libgit2.py selftest

TSV rows: suite::test<TAB>STATUS<TAB>exit_code; STATUS is PASS (exit 0, the test's "ok" line and "1..1"), SKIP (the
same with "ok N - # SKIP"), TIMEOUT (killed after --timeout) or FAIL (anything else, also exit 0 without the TAP
lines: lost output is not a pass). Fetch the results first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD libgit2_win26100_x64.tsv \\
      libgit2_win26100_x86.tsv bin/libgit2 | tar -x -C R
"""
import argparse, os, platform, queue, re, shutil, signal, subprocess, sys, tarfile, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = 'libgit2_tests.exe'
STATUSES = ['PASS', 'SKIP', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/lg'                     # a worker's directory inside the sandbox
FIXTURES = 'lg2/tests/resources'    # under C:\, as the workflow builds (CLAR_FIXTURE_PATH "C:/lg2/tests/resources/")
OFF = ('online', 'stress', 'perf')  # generate.py -xonline -xstress -xperf: need a network or hours
# suite::test; a suite with an alternate initializer is "merge::analysis (with bare repository)"
SUITE_NAME = r'\w+(?:::\w+)*(?: \([\w ]+\))?'
NAME = SUITE_NAME + r'::\w+'
# clar.suite: "static const struct clar_func _clar_cb_<id>[] = { { "test", &test_<id>__test }, ... };" and the
# suite table: { "suite::name", {init}, {cleanup}, _clar_cb_<id>, count, enabled }
CB = re.compile(r'_clar_cb_(\w+)\[\]\s*=\s*\{(.*?)\};', re.S)
CB_TEST = re.compile(r'\{\s*"(\w+)",\s*&')
SUITE = re.compile(r'"([^"]*)",\s*\{[^{}]*\},\s*\{[^{}]*\},\s*_clar_cb_(\w+),\s*\d+,\s*\d+')
LIST_LINE = re.compile(r'^\s*\d+: (%s)\s*$' % SUITE_NAME, re.M)      # -l: "  12: attr::file"
CAUSE = re.compile(r'^.*(Bail out!|unhandled exception|unimplemented|Segmentation fault|Aborted|'
                   r'No suite matching|failed to init libgit2).*$', re.M)


def parse_suite(text):
    """clar.suite -> (the tests to run, in table order, the tests left out: [(name, why)])"""
    cbs = {k: CB_TEST.findall(v) for k, v in CB.findall(text)}
    suites = SUITE.findall(text)
    count = re.search(r'_clar_suite_count = (\d+);', text)
    if not count or int(count.group(1)) != len(suites):
        raise ValueError('clar.suite: %d suites parsed, _clar_suite_count %s' % (len(suites), count and count.group(1)))
    names = [s for s, _ in suites]
    tests, left = [], []
    for i, (s, cb) in enumerate(suites):
        if cb not in cbs or not re.fullmatch(SUITE_NAME, s):
            raise ValueError('clar.suite: suite %r (_clar_cb_%s) unknown or malformed' % (s, cb))
        # clar's -s takes the first suite that is the argument or a ::-prefix of it and stops: status::worktree
        # shadows status::worktree::init, whose tests -s never reaches (shortcut: left out, until clar matches exactly)
        shadow = next((p for p in names[:i] if s.startswith(p + '::')), None)
        why = 'off' if s.split('::')[0] in OFF else 'shadowed by -s' + shadow if shadow else ''
        if why:
            left += [(s + '::' + t, why) for t in cbs[cb]]
        else:
            tests += [s + '::' + t for t in cbs[cb]]
    if not tests:
        raise ValueError('clar.suite: no tests')
    return tests, left


def parse_list(text):
    return LIST_LINE.findall(text)


def logname(name):     # ':' is no Windows file name character
    return re.sub(r'[^\w.]+', '_', name.replace('::', '.'))


def args_for(name):
    return ['-t', '-s%s$' % name]


def result(text, name):
    m = re.search(r'^(not ok|ok) \d+ - (# SKIP )?%s\s*$' % re.escape(name), text, re.M)
    return (m.group(1), bool(m.group(2))) if m else (None, False)


def status_of(text, code, timed_out, name):
    if timed_out:
        return 'TIMEOUT'
    r, skip = result(text, name)
    if code != 0 or r != 'ok' or not re.search(r'^1\.\.1\s*$', text, re.M):
        return 'FAIL'
    return 'SKIP' if skip else 'PASS'


def detail(text):
    """why a test failed: the TAP reason and where (file:line), else a crash line, else the last line"""
    m = re.search(r'^not ok .*$', text, re.M)
    why = m and re.search(r'reason: \|\n\s*(.*)', text[m.end():])
    if why:
        at = re.search(r"file: '(.*)'\n\s*line: (\d+)", text[m.end():])
        where = ' (%s:%s)' % (re.split(r'[\\/]', at.group(1))[-1], at.group(2)) if at else ''
        return (why.group(1).strip() + where)[:200]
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
    """shutil.rmtree for what a crashed or killed test left (Clar's clar_unsandbox never ran): 0555 dirs and
    read-only files (.git/objects; on Windows the read-only attribute) are made writable on the first error;
    symlinks are removed, never followed (a prefix's dosdevices link to /)"""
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
        for r in rows:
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
    with open(os.path.join(bindir, 'clar.suite'), encoding='utf-8') as f:
        names, left = parse_suite(f.read())
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'lgwork')
    # one CLAR_TMP (Clar's sandbox root, else GetTempPath) per worker: no two tests race for _mktemp_s names
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = fresh_workdir(os.path.join(temp, 'lg'), 'w%d' % i)
        slots.put(slot)
    print('%d tests, %d left out: %s' % (len(names), len(left), sorted({w for _, w in left})), flush=True)

    def one(n):
        slot = slots.get()
        try:
            start = time.time()
            wd = fresh_workdir(work, logname(n))
            code, timed_out, text = run([exe] + args_for(n), wd, os.path.join(logs, logname(n) + '.txt'),
                                        a.timeout, dict(os.environ, CLAR_TMP=slot))
            for d in (wd, slot):    # a crashed or killed test leaves its sandbox behind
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
    write_tsv(a.out, 'libgit2 libgit2_tests %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, cwd, args):
    """the bwrap command for one titania run in CWD (relative to SLOT); SLOT, the worker's directory, is its HOME,
    XDG_RUNTIME_DIR, CLAR_TMP and prefix parent, seen as BOX (short: Titania's sockets must fit sun_path)"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'CLAR_TMP': 'Z:' + (BOX + '/tmp').replace('/', '\\'),
           'TITANIA_VCREDIST': '0', 'PIPEWIRE_REMOTE': 'titania-no-such-server',
           'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still
    # connects); the homes go behind a tmpfs, only Titania's directory and the worker's slot come back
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
    """the markdown diff; LISTED: the suites Titania's -l printed"""
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# libgit2 %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted({n.rsplit('::', 1)[0] for n in oracle} - set(listed))
    if not listed:
        out.append('Titania could not list the suites (see %s/_list_*.txt).' % logdir)
    elif missing:     # the same binary: a suite -l does not print under Titania is lost output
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
            groups.setdefault(r[0].split('::')[0], []).append(r)      # area: checkout::crlf::x -> checkout
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, secs, why in groups[g]:
                w = oracle[n]
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, logname(n)))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'libgit2_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'bin', 'libgit2', arch)
    fixtures = os.path.join(a.results, 'bin', 'libgit2', 'fixtures', 'resources.tar.gz')
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, os.path.join(bindir, EXE), fixtures, titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    names = [n for n in oracle if not a.only or re.search(a.only, n)]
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

    def warm(slot):     # creates the worker's prefix outside any test's timeout, then C:\lg2\tests\resources in it
        r = run(scope + sandbox(bwrap, homes, titania, slot, '', ['-l']), slot,
                os.path.join(logs, '_list_%s.txt' % os.path.basename(slot)), 300)
        suites = parse_list(r[2])
        if not suites:
            print('%s: -l under Titania: exit %s, no suites (%s)' % (os.path.basename(slot), r[0], detail(r[2])),
                  flush=True)
        dest = os.path.join(slot, 'pfx', 'drive_c', os.path.dirname(FIXTURES))
        os.makedirs(dest, exist_ok=True)
        with tarfile.open(fixtures) as t:
            t.extractall(dest, filter='data')     # untrusted archive: nothing outside DEST, no devices
        return suites

    def one(n):
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), logname(n))
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, homes, titania, slot, 'run/' + logname(n),
                                                        args_for(n)),
                                        wd, os.path.join(logs, logname(n) + '.txt'), a.timeout)
            rmtree(wd)
            rmtree(os.path.join(slot, 'tmp'))      # CLAR_TMP: a crashed or killed test leaves its sandbox there
            os.makedirs(os.path.join(slot, 'tmp'))
            return n, status_of(text, code, timed_out, n), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        # materialized before any test: a test must never take a slot whose prefix is still being made
        listed = next((l for l in list(pool.map(warm, list(slots.queue))) if l), [])
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_libgit2_%s.tsv' % arch), 'libgit2 %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_libgit2_%s.md' % arch)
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
    suite = '''
static const struct clar_func _clar_cb_attr_file[] = {
    { "simple_read", &test_attr_file__simple_read },
    { "match_variants", &test_attr_file__match_variants }
};
static const struct clar_func _clar_cb_object_cache[] = {
    { "cache_counts", &test_object_cache__cache_counts }
};
static const struct clar_func _clar_cb_online_clone[] = {
    { "network_full", &test_online_clone__network_full }
};
static const struct clar_func _clar_cb_status_worktree[] = {
    { "whole_repository", &test_status_worktree__whole_repository }
};
static const struct clar_func _clar_cb_status_worktree_init[] = {
    { "cannot_retrieve", &test_status_worktree_init__cannot_retrieve }
};
static struct clar_suite _clar_suites[] = {
    {
        "attr::file",
        { NULL, NULL },
        { "cleanup", &test_attr_file__cleanup },
        _clar_cb_attr_file, 2, 1
    },
    {
        "object::cache (cache no blobs)",
        { "initialize_cache_no_blobs", &test_object_cache__initialize_cache_no_blobs },
        { "cleanup", &test_object_cache__cleanup },
        _clar_cb_object_cache, 1, 1
    },
    {
        "object::cache (cache all blobs)",
        { "initialize_cache_all_blobs", &test_object_cache__initialize_cache_all_blobs },
        { "cleanup", &test_object_cache__cleanup },
        _clar_cb_object_cache, 1, 1
    },
    {
        "online::clone",
        { "initialize", &test_online_clone__initialize },
        { NULL, NULL },
        _clar_cb_online_clone, 1, 0
    },
    {
        "status::worktree",
        { NULL, NULL },
        { NULL, NULL },
        _clar_cb_status_worktree, 1, 1
    },
    {
        "status::worktree::init",
        { NULL, NULL },
        { NULL, NULL },
        _clar_cb_status_worktree_init, 1, 1
    }
};
static const size_t _clar_suite_count = 6;
'''
    tests, left = parse_suite(suite)
    assert tests == ['attr::file::simple_read', 'attr::file::match_variants',
                     'object::cache (cache no blobs)::cache_counts', 'object::cache (cache all blobs)::cache_counts',
                     'status::worktree::whole_repository'], tests
    assert left == [('online::clone::network_full', 'off'),
                    ('status::worktree::init::cannot_retrieve', 'shadowed by -sstatus::worktree')], left
    for bad in ('', suite.replace('_clar_cb_attr_file[]', '_clar_cb_attr_fil[]'), suite.replace('= 6;', '= 7;'),
                suite.replace('"attr::file"', '"../attr"'), suite.replace('suite_count', 'suite_cnt')):
        try:
            parse_suite(bad)
            assert False, 'parse_suite accepted %r' % bad[:40]
        except ValueError:
            pass
    usage = ('Test suites (use -s<name> to run just one):\n    0: apply::both\n  200: pack::filelimit (tiny)\n'
             '  383: worktree::worktree\n  x: ../e\n  7: ../e\n')
    assert parse_list(usage) == ['apply::both', 'pack::filelimit (tiny)', 'worktree::worktree'], parse_list(usage)
    p = 'merge::analysis (with bare repository)::fastforward'
    assert re.fullmatch(NAME, p) and args_for(p) == ['-t', '-s' + p + '$']
    assert logname(p) == 'merge.analysis_with_bare_repository_.fastforward', logname(p)
    n = 'attr::file::simple_read'
    assert args_for(n) == ['-t', '-sattr::file::simple_read$'] and logname(n) == 'attr.file.simple_read'
    tap = 'TAP version 13\n# start of suite 1: attr::file\n%s\n1..1\n'
    ok, skip = tap % ('ok 1 - ' + n), tap % ('ok 1 - # SKIP ' + n)
    bad = tap % ('not ok 1 - %s\n    ---\n    reason: |\n      Expression is not true\n      extra\n    at:\n'
                 "      file: 'C:\\lg2\\tests\\libgit2\\attr\\file.c'\n      line: 42\n      function: 'x'\n    ---" % n)
    assert status_of(ok, 0, False, n) == 'PASS' and status_of(skip, 0, False, n) == 'SKIP'
    assert status_of(ok, 0, True, n) == 'TIMEOUT' and status_of(bad, 1, False, n) == 'FAIL'
    assert status_of(bad, 0, False, n) == 'FAIL' and status_of(ok, 3221225477, False, n) == 'FAIL'
    assert status_of(ok.replace('1..1', ''), 0, False, n) == 'FAIL'                   # lost output is no pass
    assert status_of(ok.replace('1..1', '1..0'), 0, False, n) == 'FAIL'
    assert status_of(ok, 0, False, n + 'x') == 'FAIL' and status_of(ok, 0, False, 'attr::file::simple') == 'FAIL'
    assert status_of('', 0, False, n) == 'FAIL'
    assert status_of(tap % ('ok 1 - ' + p), 0, False, p) == 'PASS'
    assert detail(bad) == 'Expression is not true (file.c:42)', detail(bad)
    assert detail('Bail out! No suite matching \'x\' found.\n') == "Bail out! No suite matching 'x' found."
    assert detail('a\nlast line\n\n') == 'last line' and detail('') == '(no output)'
    assert re.fullmatch(NAME, n) and not re.fullmatch(NAME, 'attr') and not re.fullmatch(NAME, '../x::y')
    oracle = {'attr::file::a': ('PASS', '0'), 'attr::file::b': ('PASS', '0'), 'checkout::crlf::c': ('FAIL', '1'),
              'repo::init::d': ('SKIP', '0')}
    rows = [('attr::file::a', 'PASS', 0, 0.1, ''), ('attr::file::b', 'FAIL', 1, 0.2, 'why|x'),
            ('checkout::crlf::c', 'PASS', 0, 0.1, ''), ('repo::init::d', 'TIMEOUT', 0, 60.0, '')]
    md = report('x64', 'h', oracle, rows, ['attr::file', 'checkout::crlf', 'online::clone'], 'logs/x64')
    assert md.startswith('# libgit2 x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania: repo::init.' in md and '## Windows PASS, Titania not (1)' in md
    assert '### attr (1)' in md and 'why\\|x' in md and '(logs/x64/attr.file.b.txt)' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (1)' in md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', [(t, s, c) for t, s, c, *_ in rows])
        b = load(a)
        assert b == ('hdr', {t: (s, str(c)) for t, s, c, *_ in rows}), b
        with open(a, 'a', encoding='utf-8') as f:
            f.write('../evil::x\tPASS\t0\n')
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
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', 'run/t', ['-l'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd.index('/home/u') < cmd.index('--ro-bind', 3) and cmd[-3:] == ['/r/build/titania',
                                                                                 BOX + '/bin/' + EXE, '-l']
        assert 'titania-no-such-server' in cmd and 'Z:\\tmp\\lg\\tmp' in cmd and '--clearenv' in cmd
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/t' and cmd[cmd.index('--bind') + 1] == '/o/w'
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds libgit2_tests.exe and the clar.suite its build generated')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=60, help='seconds per test')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('replay')
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=60, help='seconds per test')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/libgit2-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

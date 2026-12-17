#!/usr/bin/env python3
"""Abseil LTS 20260817.0's OS-facing GoogleTest programs (static Abseil + GoogleTest 1.15.2, /MT static CRT) as a
Windows oracle (Blueprint #14).

  replay_abseil.py targets
      the CMake targets the CI builds, one per line (.github/workflows/win-probe-abseil.yml takes them from here)
  replay_abseil.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30]
      CI on windows-latest: every test each BINDIR/<target>.exe --gtest_list_tests prints except DISABLED_* ones,
      one process each (--gtest_filter=<exact name>), from a fresh working directory, -j at a time, each worker
      with its own TEMP/TMP, emptied after each test; TZDIR=BINDIR/zoneinfo (Abseil's cctz test zones, what
      upstream's windows_msvc_cmake.bat sets: absl_time_test loads America/Los_Angeles & co. from there).
  replay_abseil.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each test in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces), each
      worker with its own prefix (and so its own TEMP), HOME and XDG_RUNTIME_DIR. Writes DIR/titania_abseil_<arch>.tsv,
      DIR/diff_abseil_<arch>.md and DIR/logs/<arch>/<target>/<test>.txt ("/" in a test name as "-").
  replay_abseil.py selftest

No test is left out beyond DISABLED_*: natively the slowest (Mutex.CVTime, Mutex.MuTime) take 8 s, far below the
30 s timeout. Upstream's Windows CI leaves absl_symbolize_test out of ctest; it is kept here (dbghelp
SymInitialize/SymFromAddr against its PDB, shipped beside it): whatever Windows does is the oracle.

TSV rows: target:test<TAB>STATUS<TAB>exit_code; target is the CMake target (the .exe's name), test GoogleTest's full
name ([Prefix/]Suite.Test[/param]); STATUS is PASS (exit 0, "[       OK ] test (" and "[  PASSED  ] 1 test."),
SKIP (exit 0, "[  SKIPPED ] test (" and "[  PASSED  ] 0 tests."), TIMEOUT (killed after --timeout) or FAIL
(anything else, also exit 0 without those lines: lost output is not a pass). Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD abseil | tar -x -C R
(RESULTS is R: R/abseil/abseil_win26100_<arch>.tsv, R/abseil/bin/<arch>/<target>.exe).
"""
import argparse, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Abseil's Win32-facing test programs (absl_cc_test NAME x -> target absl_x); pure-CPU ones (containers, strings,
# randen, distributions) are left out: they say nothing about the OS layer.
TARGETS = (
    # SRWLOCK + CONDITION_VARIABLE (Win32Waiter), timed waits, Sleep, thread creation and exit
    'absl_mutex_test', 'absl_notification_test', 'absl_barrier_test', 'absl_blocking_counter_test',
    'absl_per_thread_sem_test', 'absl_waiter_test',
    # system_clock/steady_clock (MSVC STL: GetSystemTimePreciseAsFileTime, QPC), Sleep, cctz zone files (TZDIR),
    # the Windows local zone (icu.dll)
    'absl_time_test',
    # CaptureStackBackTrace, dbghelp symbolization, failure signals (death tests: CreateProcess, pipes, events)
    'absl_stacktrace_test', 'absl_symbolize_test', 'absl_failure_signal_handler_test',
    # SpinLock (Sleep), call_once, sysinfo (CPU count, GetCurrentThreadId, the registry's ~MHz), thread identity
    # (implicit TLS, thread exit), the environment, C++ EH (/MT's RaiseException + RtlUnwindEx)
    'absl_spinlock_test', 'absl_call_once_test', 'absl_sysinfo_test', 'absl_thread_identity_test',
    'absl_scoped_set_env_test', 'absl_throw_delegate_test',
    # BCryptGenRandom (OS entropy), seeding, the thread-safe entropy pool
    'absl_random_internal_seed_material_test', 'absl_random_seed_sequences_test',
    'absl_random_internal_entropy_pool_test',
    # logging to stderr, timestamps, thread ids, CHECK/LOG(FATAL) death tests
    'absl_log_basic_test', 'absl_check_test', 'absl_log_internal_stderr_log_sink_test',
)
STATUSES = ['PASS', 'SKIP', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/ab'     # a worker's directory inside the sandbox
SUITE = r'\w+(?:/\w+)*'                     # Suite, Prefix/Suite, TypedSuite/0
TEST = r'\w+(?:/\w+)?'                      # Test, Test/param (param names are [A-Za-z0-9_])
NAME = r'%s\.%s' % (SUITE, TEST)            # \w . / only: no wildcard, ":" or "-" for --gtest_filter, "/" -> "-" names a log
KEY = r'(\w+):(%s)' % NAME                  # target:test, a TSV row's first column
# --gtest_list_tests: "Suite." then "  Test", each maybe followed by "  # GetParam() = ..." / "  # TypeParam = ...";
# gtest_main/gmock_main print "Running main() from ..." first
SUITE_LINE = re.compile(r'^(%s)\.(?:\s+#.*)?$' % SUITE)
TEST_LINE = re.compile(r'^  (%s)(?:\s+#.*)?$' % TEST)
MAIN_LINE = re.compile(r'^Running main\(\) from ')
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented|Assertion failed|abort\(\)|terminate called|'
                   r'Segmentation fault|Aborted|Check failed).*$', re.M | re.I)


def is_disabled(name):
    """GoogleTest's own rule: a DISABLED_ test or suite (any part of Prefix/Suite) never runs by default"""
    suite, test = name.split('.', 1)
    return test.startswith('DISABLED_') or any(p.startswith('DISABLED_') for p in suite.split('/'))


def parse_list(text):
    """--gtest_list_tests -> (the tests to run, in list order, the tests left out: [(name, why)])"""
    names, suite = [], None
    for l in text.splitlines():
        if not l.strip() or (suite is None and MAIN_LINE.match(l)):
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
    return [n for n in names if not is_disabled(n)], [(n, 'disabled') for n in names if is_disabled(n)]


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
    if os.name == 'nt':     # the test and any child it started (a death test's)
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
    """-> (header, {target:test: (STATUS, exit code)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                t, s, c = line.split('\t')[:3]
                if s not in STATUSES or not re.fullmatch(KEY, t):     # t names an .exe, a log file and a filter
                    raise ValueError('%s: bad row %r' % (path, line))
                rows[t] = (s, c)
    return header, rows


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    logs = os.path.abspath(a.logs)
    env = dict(os.environ, TZDIR=os.path.join(bindir, 'zoneinfo'))
    jobs, left = [], []
    for t in TARGETS:
        os.makedirs(os.path.join(logs, t), exist_ok=True)
        code, timed_out, text = run([os.path.join(bindir, t + '.exe'), '--gtest_list_tests'], bindir,
                                    os.path.join(logs, t, '_list.txt'), 60, env)
        if code != 0 or timed_out:
            sys.exit('%s --gtest_list_tests: exit %s%s' % (t, code, ' (timeout)' if timed_out else ''))
        names, out = parse_list(text)
        jobs += [(t, n) for n in names]
        left += ['%s:%s' % (t, n) for n, _ in out]
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'abwork')
    # one TEMP per worker: temp names never race, what a killed test leaves goes with it
    slots = queue.Queue()
    for i in range(a.jobs):
        slots.put(fresh_workdir(os.path.join(temp, 'ab'), 'w%d' % i))
    print('%d tests in %d programs, %d left out (disabled)%s' % (len(jobs), len(TARGETS), len(left),
                                                                 ': ' + ', '.join(left) if left else ''), flush=True)

    def one(job):
        t, n = job
        slot = slots.get()
        try:
            start = time.time()
            wd = fresh_workdir(work, '%s.%s' % (t, logname(n)))
            code, timed_out, text = run([os.path.join(bindir, t + '.exe')] + args_for(n), wd,
                                        os.path.join(logs, t, logname(n) + '.txt'), a.timeout,
                                        dict(env, TEMP=slot, TMP=slot))
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:    # a file still held open: only disk space, the next test's names differ
                    print('cleanup: %s' % e, flush=True)
            os.makedirs(slot, exist_ok=True)
            st = status_of(text, code, timed_out, n)
            if st not in ('PASS', 'SKIP'):
                print('%-7s %s:%s (exit %s, %.1fs): %s' % (st, t, n, code, time.time() - start, detail(text)),
                      flush=True)
            return '%s:%s' % (t, n), st, code
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(one, jobs))
    write_tsv(a.out, 'Abseil %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, cwd, exe, args):
    """the bwrap command for one titania run of EXE in CWD (relative to SLOT); SLOT, the worker's directory, is its
    HOME, XDG_RUNTIME_DIR and prefix parent, seen as BOX (short: Titania's sockets must fit sun_path)"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'TZDIR': 'Z:' + (BOX + '/bin/zoneinfo').replace('/', '\\'),     # Z: is the host's /
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still
    # connects); the homes go behind a tmpfs, only Titania's directory and the worker's slot come back;
    # --unshare-net: nothing leaves the box (no Abseil test here needs a network)
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc', '--tmpfs', '/tmp',
           '--tmpfs', '/run']
    for h in homes:
        cmd += ['--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir, '--bind', slot, BOX, '--unshare-pid', '--unshare-ipc', '--unshare-net',
            '--die-with-parent', '--new-session', '--chdir', os.path.join(BOX, cwd), '--clearenv',
            '--unsetenv', 'WAYLAND_DISPLAY']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, '%s/bin/%s.exe' % (BOX, exe)] + args


def report(arch, header, oracle, rows, listed, logdir):
    """the markdown diff; LISTED: the target:test keys Titania's --gtest_list_tests printed"""
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# Abseil %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/<target>/_list.txt).' % logdir)
    elif missing:     # the same binaries: a test --gtest_list_tests does not print under Titania is lost output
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
        for r in sel:   # by target and suite: absl_mutex_test:ThreadCounts/MutexVariableThreadCountTest
            groups.setdefault(r[0].split('.')[0], []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, secs, why in sorted(groups[g]):
                w = oracle[n]
                t, test = n.split(':', 1)
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, t, logname(test)))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'abseil', 'abseil_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'abseil', 'bin', arch)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    if not oracle:
        print('%s: skipped, no rows in %s' % (arch, tsv), flush=True)
        return
    exes = sorted({k.split(':')[0] for k in oracle})
    for t in exes:
        if not os.path.isfile(os.path.join(bindir, t + '.exe')):
            print('%s: skipped, no %s.exe in %s' % (arch, t, bindir), flush=True)
            return
    names = [n for n in sorted(oracle) if not a.only or re.search(a.only, n)]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    for t in exes:
        os.makedirs(os.path.join(logs, t), exist_ok=True)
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
        run(scope + sandbox(bwrap, homes, titania, slot, '', exes[0], ['--gtest_list_tests']), slot,
            os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot)), 300)

    def list_one(t):
        slot = slots.get()
        try:
            r = run(scope + sandbox(bwrap, homes, titania, slot, '', t, ['--gtest_list_tests']), slot,
                    os.path.join(logs, t, '_list.txt'), 120)
        finally:
            slots.put(slot)
        try:
            listed, left = parse_list(r[2])
            return ['%s:%s' % (t, n) for n in listed + [n for n, _ in left]]
        except ValueError as e:
            print('%s: --gtest_list_tests under Titania: exit %s, %s' % (t, r[0], e), flush=True)
            return []

    def one(n):
        t, test = n.split(':', 1)
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), '%s.%s' % (t, logname(test)))
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, homes, titania, slot, 'run/' + os.path.basename(wd),
                                                        t, args_for(test)),
                                        wd, os.path.join(logs, t, logname(test) + '.txt'), a.timeout)
            rmtree(wd)
            return n, status_of(text, code, timed_out, test), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        # materialized before any test: a test must never take a slot whose prefix is still being made
        list(pool.map(warm, list(slots.queue)))
        listed = [k for l in pool.map(list_one, exes) for k in l]
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_abseil_%s.tsv' % arch), 'Abseil %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_abseil_%s.md' % arch)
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


def cmd_targets(_):
    print('\n'.join(TARGETS))


def cmd_selftest(_):
    assert len(set(TARGETS)) == len(TARGETS) and all(re.fullmatch(r'absl_\w+_test', t) for t in TARGETS)
    # GoogleTest 1.15's --gtest_list_tests output (trimmed) for Abseil 20260817.0's tests
    listing = ('Running main() from gmock_main.cc\n'
               'Mutex.\n  Basic\n  DISABLED_Slow\n'
               'ThreadCounts/MutexVariableThreadCountTest.\n  Await/10  # GetParam() = 10\n'
               'Futex/WaiterTest/0.  # TypeParam = absl::lts_20260817::synchronization_internal::FutexWaiter\n'
               '  WaitNoTimeout\n'
               'AbslDeathTest/FailureSignalHandlerDeathTest.\n  AbslFailureSignal/SIGSEGV  # GetParam() = 11\n'
               'WithParam/BasicLogDeathTest.\n  Fatal/INFO  # GetParam() = >=INFO\n'
               'DISABLED_Suite.\n  A\nP/DISABLED_Typed/0.  # TypeParam = int\n  B\n')
    tests, left = parse_list(listing)
    assert tests == ['Mutex.Basic', 'ThreadCounts/MutexVariableThreadCountTest.Await/10', 'Futex/WaiterTest/0.WaitNoTimeout',
                     'AbslDeathTest/FailureSignalHandlerDeathTest.AbslFailureSignal/SIGSEGV',
                     'WithParam/BasicLogDeathTest.Fatal/INFO'], tests
    assert left == [(n, 'disabled') for n in ('Mutex.DISABLED_Slow', 'DISABLED_Suite.A', 'P/DISABLED_Typed/0.B')]
    assert parse_list(listing.replace('\n', '\r\n')) == (tests, left)     # the CRT's text-mode stdout
    gtest_main = 'Running main() from D:\\a\\gt\\googletest\\src\\gtest_main.cc\nS.\n  t\n'
    assert parse_list(gtest_main) == (['S.t'], [])
    for bad in ('', '\n\n', 'Running main() from x\n', '  Orphan\n', listing + '  ../x\n', listing + 'junk\n',
                listing + '   Three\n', listing + '  Basic/10\n  Basic/10\n', listing + 'A-B.\n  c\n',
                listing + 'S.\n  a*b\n', 'S.\n  t\nRunning main() from x\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad[-40:]
        except ValueError:
            pass
    n = 'ThreadCounts/MutexVariableThreadCountTest.Await/10'
    assert args_for(n) == ['--gtest_filter=' + n] and logname(n) == 'ThreadCounts-MutexVariableThreadCountTest.Await-10'
    ok = ('Running main() from gmock_main.cc\nNote: Google Test filter = %s\n'
          '[==========] Running 1 test from 1 test suite.\n[ RUN      ] %s\n'
          '[       OK ] %s (12 ms)\n[==========] 1 test from 1 test suite ran. (13 ms total)\n'
          '[  PASSED  ] 1 test.\n' % (n, n, n))
    skip = ('[ RUN      ] %s\nx.cc(9): Skipped\n\n[  SKIPPED ] %s (0 ms)\n[  PASSED  ] 0 tests.\n'
            '[  SKIPPED ] 1 test, listed below:\n[  SKIPPED ] %s\n' % (n, n, n))
    bad = ('[ RUN      ] %s\nD:\\a\\ab\\absl\\synchronization\\mutex_test.cc(123): error: Expected equality of these '
           'values:\n  x\n[  FAILED  ] %s (5 ms)\n[  PASSED  ] 0 tests.\n[  FAILED  ] 1 test, listed below:\n'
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
        'Expected equality of these values: (mutex_test.cc:123)', detail(bad)
    assert detail(seh) == ('SEH exception with code 0xc0000005 thrown in the test body. (unknown file)'), detail(seh)
    assert detail('x\nabort() has been called\n') == 'abort() has been called'
    assert detail('F1217 x.cc:5] Check failed: a == b\n*** SIGABRT\n') == 'F1217 x.cc:5] Check failed: a == b'
    assert detail('a\nlast line\n\n') == 'last line' and detail('') == '(no output)'
    for good in (n, 'Mutex.Basic', 'Futex/WaiterTest/0.WaitNoTimeout', 'A/B/C.d'):
        assert re.fullmatch(NAME, good) and re.fullmatch(KEY, 'absl_mutex_test:' + good), good
    for evil in ('main', '../x/y.z', 'a.b..', '-a.b', 'a.b:c.d', 'a.*', 'a.b/c/d', 'a b.c'):
        assert not re.fullmatch(NAME, evil) and not re.fullmatch(KEY, 'absl_x:' + evil), evil
    for evil in ('Mutex.Basic', ':Mutex.Basic', '../x:Mutex.Basic', 'a/b:Mutex.Basic', 'a.b:Mutex.Basic'):
        assert not re.fullmatch(KEY, evil), evil
    oracle = {'absl_m:S.a': ('PASS', '0'), 'absl_m:S.b': ('PASS', '0'), 'absl_t:P/T.c/ipv4': ('FAIL', '1'),
              'absl_t:U.d': ('SKIP', '0')}
    rows = [('absl_m:S.a', 'PASS', 0, 0.1, ''), ('absl_m:S.b', 'FAIL', 1, 0.2, 'why|x'),
            ('absl_t:P/T.c/ipv4', 'PASS', 0, 0.1, ''), ('absl_t:U.d', 'TIMEOUT', 0, 30.0, '')]
    md = report('x64', 'h', oracle, rows, ['absl_m:S.a', 'absl_m:S.b', 'absl_t:P/T.c/ipv4'], 'logs/x64')
    assert md.startswith('# Abseil x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania (1): absl_t:U.d.' in md and '## Windows PASS, Titania not (1)' in md
    assert '### absl_m:S (1)' in md and 'why\\|x' in md and '(logs/x64/absl_m/S.b.txt)' in md
    assert '### absl_t:P/T (1)' in md and '(logs/x64/absl_t/P-T.c-ipv4.txt)' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (1)' in md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    many = report('x64', 'h', {'absl_m:S.t%02d' % i: ('PASS', '0') for i in range(25)}, [], ['absl_m:S.t00'], 'l')
    assert 'Not listed under Titania (24): absl_m:S.t01, ' in many and 'absl_m:S.t20, ...' in many, many
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', [(t, s, c) for t, s, c, *_ in rows])
        with open(a, encoding='utf-8') as f:
            assert [l.split('\t')[0] for l in f.read().splitlines()[1:]] == sorted(oracle)     # sorted rows
        b = load(a)
        assert b == ('hdr', {t: (s, str(c)) for t, s, c, *_ in rows}), b
        for evil in ('../evil:x.y', 'S.a', 'absl_m:../x.y'):
            with open(a, 'w', encoding='utf-8') as f:
                f.write('%s\tPASS\t0\n' % evil)
            try:
                load(a)
                assert False, 'load accepted %r' % evil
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
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', 'run/t', 'absl_mutex_test',
                      ['--gtest_list_tests'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd.index('/home/u') < cmd.index('--ro-bind', 3) and cmd[-3:] == [
            '/r/build/titania', BOX + '/bin/absl_mutex_test.exe', '--gtest_list_tests']
        assert 'titania-no-such-server' in cmd and '--clearenv' in cmd and '/dev/shm' in cmd
        assert cmd[cmd.index('TITANIA_VCREDIST') + 1] == '0'
        assert cmd[cmd.index('TZDIR') + 1] == 'Z:\\tmp\\ab\\bin\\zoneinfo'
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/t' and cmd[cmd.index('--bind') + 1] == '/o/w'
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-abseil.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        # the workflow builds TARGETS (from "targets") and runs this script on what it built
        assert 'replay_abseil.py targets' in y and 'replay_abseil.py windows' in y and "'win-probe/abseil'" in y, wf
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml:
            doc = yaml.safe_load(y)
            assert doc['jobs']['publish']['if'] == '${{ !cancelled() }}' and True in doc   # "on:" loads as True
            assert doc['jobs']['run']['strategy']['matrix']['arch'] == ['x64', 'x86']
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('targets').set_defaults(fn=cmd_targets)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds the <target>.exe files and zoneinfo/')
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
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/abseil-replay'))
    r.add_argument('--only', help='regex over target:test: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

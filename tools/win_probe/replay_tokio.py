#!/usr/bin/env python3
"""Upstream mio 1.2.5 and tokio 1.54.2 integration tests (Rust libtest, x86_64/i686-pc-windows-msvc, +crt-static:
/MT static CRT) as a Windows oracle (Blueprint #18).

  replay_tokio.py targets CRATE
      CRATE's (mio, tokio) integration test targets the CI builds (cargo test --test NAME), one per line
  replay_tokio.py collect CRATE JSON BINDIR
      CI: from cargo test --no-run --message-format=json output (JSON), copy each of CRATE's test executables to
      BINDIR/<crate>_<target>.exe; fails unless every target is there exactly once
  replay_tokio.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30]
      CI on windows-latest: every test each BINDIR/<binary>.exe --list --format terse prints except #[ignore] ones,
      one process each (NAME --exact --test-threads=1 --nocapture), from a fresh working directory, -j at a time,
      each worker with its own TEMP/TMP, emptied after each test.
  replay_tokio.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each test in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces: loopback
      only), each worker with its own prefix (and so its own TEMP), HOME and XDG_RUNTIME_DIR. Writes
      DIR/titania_tokio_<arch>.tsv, DIR/diff_tokio_<arch>.md and DIR/logs/<arch>/<binary>/<test>.txt ("::" -> ".").
  replay_tokio.py selftest

TSV rows: binary::test<TAB>STATUS<TAB>exit_code; binary is <crate>_<target> (the .exe's name), test libtest's full
name (path::to::fn); STATUS is PASS (exit 0, "test NAME[ - should panic] ... " and "test result: ok. 1 passed;
0 failed; 0 ignored;"), TIMEOUT (killed after --timeout) or FAIL (anything else, also exit 0 without those lines:
lost output is not a pass).
Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD tokio | tar -x -C R
(RESULTS is R: R/tokio/tokio_win26100_<arch>.tsv, R/tokio/bin/<arch>/<binary>.exe).
"""
import argparse, json, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Win32 OS-layer tests only (all loopback / local, no internet, no admin, no long real-time sleeps); the Unix and
# pure-CPU ones (Interest bits, io_util adapters, macros) are left out: they say nothing about the OS layer.
TESTS = {
    # mio (features os-poll, os-ext, net): \Device\Afd + IOCTL_AFD_POLL, SIO_BASE_HANDLE, IOCP
    # (GetQueuedCompletionStatusEx, PostQueuedCompletionStatus as the waker, CancelIoEx), overlapped named pipes
    'mio': ('close_on_drop', 'events', 'poll', 'registering', 'regressions', 'tcp', 'tcp_listener', 'tcp_stream',
            'udp_socket', 'waker', 'win_named_pipe'),
    # tokio (feature full, parking_lot: keyed events / WaitOnAddress) on top of mio
    'tokio': (
        # named pipes (CreateNamedPipeW, ConnectNamedPipe, WaitNamedPipeW, pipe modes, ERROR_PIPE_BUSY/NO_DATA),
        # getaddrinfo (localhost), TCP/UDP over loopback, I/O driver shutdown
        'net_named_pipe', 'net_lookup_host', 'tcp_accept', 'tcp_connect', 'tcp_echo', 'tcp_shutdown', 'tcp_split',
        'tcp_stream', 'udp', 'io_driver_drop',
        # blocking-pool fs: CreateFileW share modes and flags, ReadFile/WriteFile, directories, hard and symbolic links
        'fs_file', 'fs_dir', 'fs_link', 'fs_open_options_windows', 'fs_symlink_file_windows',
        # CreateProcessW (cmd /c), exit codes, kill, wait via RegisterWaitForSingleObject, raw handles
        'process_smoke', 'process_raw_handle',
        # multi-thread scheduler: worker threads, thread park (WaitOnAddress), cross-thread wakeups
        'rt_threaded'),
}
STATUSES = ['PASS', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/tk'     # a worker's directory inside the sandbox
NAME = r'\w+(?:::\w+)*'                         # path::to::fn: no "-" a flag starts with, "::" -> "." names a log
BINARY = r'(?:%s)_\w+' % '|'.join(TESTS)
KEY = r'(%s)::(%s)' % (BINARY, NAME)            # binary::test, a TSV row's first column (\w has no ":")
LIST_LINE = re.compile(r'^(%s): test$' % NAME)  # --list --format terse; benchmarks ("NAME: bench") never run
CAUSE = re.compile(r'^.*(has overflowed its stack|memory allocation of|STATUS_\w+|unhandled exception|unimplemented|'
                   r'abort|Segmentation fault|error: test failed).*$', re.M | re.I)


def binaries():
    return ['%s_%s' % (c, t) for c in TESTS for t in TESTS[c]]


def parse_list(text):
    """--list --format terse -> the test names, in list order"""
    names = []
    for l in text.splitlines():
        if not l.strip():
            continue
        m = LIST_LINE.match(l)
        if not m:
            raise ValueError('--list: bad line %r' % l)
        names.append(m.group(1))
    if len(set(names)) != len(names):
        raise ValueError('--list: %d tests, %d distinct' % (len(names), len(set(names))))
    return names


def runnable(listed, ignored):
    """the tests to run: LISTED without the #[ignore] ones (--list --ignored)"""
    if not listed or not set(ignored) <= set(listed):
        raise ValueError('--list: %d tests, ignored ones not among them: %s' % (len(listed), set(ignored) - set(listed)))
    return [n for n in listed if n not in ignored]


def logname(name):
    return name.replace('::', '.')


def args_for(name):
    # --nocapture: what a test printed before a timeout kill is in its log too
    return [name, '--exact', '--test-threads=1', '--nocapture']


def status_of(text, code, timed_out, name):
    if timed_out:
        return 'TIMEOUT'
    if code != 0:
        return 'FAIL'
    # "test NAME ... ok" may be split by the test's own output (--nocapture): the summary says it passed;
    # a #[should_panic] test prints "test NAME - should panic ... ok"
    if re.search(r'^test %s(?: - should panic)? \.\.\. ' % re.escape(name), text, re.M) and \
            re.search(r'^test result: ok\. 1 passed; 0 failed; 0 ignored;', text, re.M):
        return 'PASS'
    return 'FAIL'


def detail(text):
    """why a test failed: the first panic ("message (file:line)"), else a crash line, else the last line"""
    m = re.search(r"^thread '[^']*' panicked at (.+?):(\d+):\d+:\r?\n(.*?)\r?$", text, re.M)
    if m:
        return ('%s (%s:%s)' % (m.group(3).strip(), re.split(r'[\\/]', m.group(1))[-1], m.group(2)))[:200]
    m = CAUSE.search(text)
    if m:
        return m.group(0).strip()[:200]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:200] if lines else '(no output)'


def kill(p):
    if os.name == 'nt':     # the test and any child it started (cmd /c ...)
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
    dosdevices link to /, fs_symlink_*_windows' links)"""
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
    """-> (header, {binary::test: (STATUS, exit code)})"""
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


# ---- CI build ----

def collect(crate, lines, bindir):
    """cargo's JSON messages (LINES) -> {target: executable} for CRATE's integration tests, all of them, once each"""
    want, got = set(TESTS[crate]), {}
    for line in lines:
        if not line.startswith('{'):
            continue
        m = json.loads(line)
        if m.get('reason') != 'compiler-artifact' or m['target']['kind'] != ['test'] or not m.get('executable'):
            continue
        t = m['target']['name']
        if t not in want or t in got:
            raise ValueError('%s: unexpected test executable %r (%s)' % (crate, t, m['executable']))
        got[t] = m['executable']
    if set(got) != want:
        raise ValueError('%s: no executable for %s' % (crate, ', '.join(sorted(want - set(got)))))
    os.makedirs(bindir, exist_ok=True)
    for t, exe in sorted(got.items()):
        shutil.copyfile(exe, os.path.join(bindir, '%s_%s.exe' % (crate, t)))
    return got


def cmd_collect(a):
    with open(a.json, encoding='utf-8-sig') as f:     # a PowerShell redirect may add a BOM
        got = collect(a.crate, [l.strip() for l in f], a.bindir)
    print('%s: %d test executables -> %s' % (a.crate, len(got), a.bindir))


# ---- Windows (CI) ----

def list_tests(exe, cwd, logdir):
    """-> (listed, ignored): --list --format terse, with and without --ignored"""
    out = []
    for extra, log in (([], '_list.txt'), (['--ignored'], '_ignored.txt')):
        code, timed_out, text = run([exe, '--list', '--format', 'terse'] + extra, cwd, os.path.join(logdir, log), 120)
        if code != 0 or timed_out:
            raise ValueError('%s --list%s: exit %s%s' % (exe, ' --ignored' if extra else '', code,
                                                         ' (timeout)' if timed_out else ''))
        out.append(parse_list(text))
    return out[0], out[1]


def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    logs = os.path.abspath(a.logs)
    jobs, left = [], []
    for b in binaries():
        os.makedirs(os.path.join(logs, b), exist_ok=True)
        try:
            listed, ignored = list_tests(os.path.join(bindir, b + '.exe'), bindir, os.path.join(logs, b))
            jobs += [(b, n) for n in runnable(listed, ignored)]
        except ValueError as e:
            sys.exit('%s: %s' % (b, e))
        left += ['%s::%s' % (b, n) for n in ignored]
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'tkwork')
    # one TEMP per worker: temp names never race, what a killed test leaves goes with it
    slots = queue.Queue()
    for i in range(a.jobs):
        slots.put(fresh_workdir(os.path.join(temp, 'tk'), 'w%d' % i))
    print('%d tests in %d programs, %d left out (#[ignore])%s' % (len(jobs), len(binaries()), len(left),
                                                                ': ' + ', '.join(left) if left else ''), flush=True)

    def one(job):
        b, n = job
        slot = slots.get()
        try:
            start = time.time()
            wd = fresh_workdir(work, '%s.%s' % (b, logname(n)))
            code, timed_out, text = run([os.path.join(bindir, b + '.exe')] + args_for(n), wd,
                                        os.path.join(logs, b, logname(n) + '.txt'), a.timeout,
                                        dict(os.environ, TEMP=slot, TMP=slot))
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:    # a file still held open: only disk space, the next test's names differ
                    print('cleanup: %s' % e, flush=True)
            os.makedirs(slot, exist_ok=True)
            st = status_of(text, code, timed_out, n)
            if st != 'PASS':
                print('%-7s %s::%s (exit %s, %.1fs): %s' % (st, b, n, code, time.time() - start, detail(text)),
                      flush=True)
            return '%s::%s' % (b, n), st, code
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(one, jobs))
    write_tsv(a.out, 'mio+tokio %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, cwd, exe, args):
    """the bwrap command for one titania run of EXE in CWD (relative to SLOT); SLOT, the worker's directory, is its
    HOME, XDG_RUNTIME_DIR and prefix parent, seen as BOX (short: Titania's sockets must fit sun_path)"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still
    # connects); the homes go behind a tmpfs, only Titania's directory and the worker's slot come back;
    # --unshare-net: loopback only (every test here stays on 127.0.0.1/::1)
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
    """the markdown diff; LISTED: the binary::test keys Titania's --list printed"""
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# mio+tokio %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/<binary>/_list.txt).' % logdir)
    elif missing:     # the same binaries: a test --list does not print under Titania is lost output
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
        for r in sel:   # by binary: tokio_net_named_pipe
            groups.setdefault(r[0].split('::')[0], []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, secs, why in sorted(groups[g]):
                w = oracle[n]
                b, test = n.split('::', 1)
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, b, logname(test)))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'tokio', 'tokio_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'tokio', 'bin', arch)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    if not oracle:
        print('%s: skipped, no rows in %s' % (arch, tsv), flush=True)
        return
    exes = sorted({k.split('::')[0] for k in oracle})
    for b in exes:
        if not os.path.isfile(os.path.join(bindir, b + '.exe')):
            print('%s: skipped, no %s.exe in %s' % (arch, b, bindir), flush=True)
            return
    names = [n for n in sorted(oracle) if not a.only or re.search(a.only, n)]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    for b in exes:
        os.makedirs(os.path.join(logs, b), exist_ok=True)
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
        run(scope + sandbox(bwrap, homes, titania, slot, '', exes[0], ['--list', '--format', 'terse']), slot,
            os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot)), 300)

    def list_one(b):
        slot = slots.get()
        try:
            r = run(scope + sandbox(bwrap, homes, titania, slot, '', b, ['--list', '--format', 'terse']), slot,
                    os.path.join(logs, b, '_list.txt'), 120)
        finally:
            slots.put(slot)
        try:
            if r[0] != 0 or r[1]:   # an empty or cut listing parses fine: only a clean exit counts
                raise ValueError('no clean exit%s' % (' (timeout)' if r[1] else ''))
            return ['%s::%s' % (b, n) for n in parse_list(r[2])]
        except ValueError as e:
            print('%s: --list under Titania: exit %s, %s' % (b, r[0], e), flush=True)
            return []

    def one(n):
        b, test = n.split('::', 1)
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), '%s.%s' % (b, logname(test)))
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, homes, titania, slot, 'run/' + os.path.basename(wd),
                                                        b, args_for(test)),
                                        wd, os.path.join(logs, b, logname(test) + '.txt'), a.timeout)
            rmtree(wd)
            return n, status_of(text, code, timed_out, test), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        # materialized before any test: a test must never take a slot whose prefix is still being made
        list(pool.map(warm, list(slots.queue)))
        listed = [k for l in pool.map(list_one, exes) for k in l]
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_tokio_%s.tsv' % arch), 'mio+tokio %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_tokio_%s.md' % arch)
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


def cmd_targets(a):
    print('\n'.join(TESTS[a.crate]))


def cmd_selftest(_):
    bins = binaries()
    assert len(set(bins)) == len(bins) and all(re.fullmatch(BINARY, b) for b in bins), bins
    # libtest's --list --format terse (Rust 1.99), a #[should_panic] and a module's test among them
    listing = 'drop_client: test\nmod_a::inner::t2: test\nsingle_client: test\nbench_x: bench\n'
    assert parse_list(listing.replace(' bench', ' test')) == ['drop_client', 'mod_a::inner::t2', 'single_client',
                                                              'bench_x']
    try:
        parse_list(listing)     # a benchmark: never in these targets, so a format change
        assert False
    except ValueError:
        pass
    ok_list = listing.replace('bench_x: bench\n', '')
    assert parse_list(ok_list.replace('\n', '\r\n')) == parse_list(ok_list) and parse_list('') == []
    assert runnable(parse_list(ok_list), ['single_client']) == ['drop_client', 'mod_a::inner::t2']
    for bad in ('x: test\nx: test\n', 'running 1 test\n', 'a b: test\n', '-x: test\n', 'a:::b: test\n',
                'a::: test\n', 'a: test: test\n', '../x: test\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad
        except ValueError:
            pass
    for listed, ign in (([], []), (['a'], ['b'])):
        try:
            runnable(listed, ign)
            assert False, (listed, ign)
        except ValueError:
            pass
    n = 'mod_a::inner::t2'
    assert args_for(n) == [n, '--exact', '--test-threads=1', '--nocapture'] and logname(n) == 'mod_a.inner.t2'
    ok = ('\nrunning 1 test\ntest %s ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; '
          '41 filtered out; finished in 0.01s\n\n' % n)
    split = ('\nrunning 1 test\ntest %s ... some output\nmore\nok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; '
             '0 measured; 0 filtered out; finished in 0.00s\n' % n)
    bad = ("\nrunning 1 test\ntest %s ... \nthread '%s' panicked at tokio\\tests\\net_named_pipe.rs:42:5:\n"
           "assertion `left == right` failed\n  left: 1\n right: 2\nnote: run with `RUST_BACKTRACE=1`\nFAILED\n\n"
           "failures:\n\nfailures:\n    %s\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; "
           "41 filtered out; finished in 0.00s\n\nerror: test failed, to rerun pass `--test net_named_pipe`\n"
           % (n, n, n))
    ign = ('\nrunning 1 test\ntest %s ... ignored\n\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; '
           '0 filtered out; finished in 0.00s\n' % n)
    none = '\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 42 filtered out\n'
    assert status_of(ok, 0, False, n) == 'PASS' and status_of(split, 0, False, n) == 'PASS'
    sp = ok.replace(n + ' ...', n + ' - should panic ...')     # #[should_panic] (Rust 1.99 libtest)
    assert status_of(sp, 0, False, n) == 'PASS' and status_of(sp, 101, False, n) == 'FAIL'
    assert status_of(ok.replace(n + ' ...', n + ' - should fail ...'), 0, False, n) == 'FAIL'
    assert status_of(ok, 0, True, n) == 'TIMEOUT' and status_of(bad, 101, False, n) == 'FAIL'
    assert status_of(bad, 0, False, n) == 'FAIL' and status_of(ok, 101, False, n) == 'FAIL'
    assert status_of(ok, 3221225477, False, n) == 'FAIL' and status_of(ign, 0, False, n) == 'FAIL'
    assert status_of(none, 0, False, n) == 'FAIL' and status_of('', 0, False, n) == 'FAIL'
    assert status_of(ok.replace('test result', 'x'), 0, False, n) == 'FAIL'      # lost output is no pass
    assert status_of(ok, 0, False, 't2') == 'FAIL' and status_of(ok, 0, False, 'x::' + n) == 'FAIL'
    for crlf in (ok, split, bad, ign):
        assert status_of(crlf.replace('\n', '\r\n'), 0, False, n) == status_of(crlf, 0, False, n)
    assert detail(bad.replace('\n', '\r\n')) == detail(bad) == \
        'assertion `left == right` failed (net_named_pipe.rs:42)', detail(bad)
    assert detail("thread 'main' panicked at src/x.rs:1:2:\nboom\n") == 'boom (x.rs:1)'
    assert detail("\nthread 'a::b' has overflowed its stack\nfatal runtime error: stack overflow, aborting\n") == \
        "thread 'a::b' has overflowed its stack"
    assert detail('running 1 test\nerror: process didn\'t exit successfully (exit code: 0xc0000005, '
                  'STATUS_ACCESS_VIOLATION)\n').endswith('STATUS_ACCESS_VIOLATION)')
    assert detail('a\nlast line\n\n') == 'last line' and detail('') == '(no output)'
    for good in (n, 'simple', 'a1::_b'):
        assert re.fullmatch(NAME, good) and re.fullmatch(KEY, 'tokio_net_named_pipe::' + good), good
    for evil in ('', '../x', 'a b', '-x', 'a::', '::a', 'a:b', 'a:::b', 'a.b', 'a/b', '*'):
        assert not re.fullmatch(NAME, evil) and not re.fullmatch(KEY, 'mio_tcp::' + evil), evil
    for evil in ('simple', '::simple', 'x_tcp::simple', '../mio_tcp::simple', 'mio_a/b::simple', 'mio-tcp::simple'):
        assert not re.fullmatch(KEY, evil), evil
    m = re.fullmatch(KEY, 'mio_tcp::a::b')
    assert m.groups() == ('mio_tcp', 'a::b')
    oracle = {'mio_tcp::a': ('PASS', '0'), 'mio_tcp::b': ('PASS', '0'), 'tokio_udp::m::c': ('FAIL', '101'),
              'tokio_udp::d': ('TIMEOUT', '1')}
    rows = [('mio_tcp::a', 'PASS', 0, 0.1, ''), ('mio_tcp::b', 'FAIL', 101, 0.2, 'why|x'),
            ('tokio_udp::m::c', 'PASS', 0, 0.1, ''), ('tokio_udp::d', 'FAIL', 1, 30.0, '')]
    md = report('x64', 'h', oracle, rows, ['mio_tcp::a', 'mio_tcp::b', 'tokio_udp::m::c'], 'logs/x64')
    assert md.startswith('# mio+tokio x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania (1): tokio_udp::d.' in md and '## Windows PASS, Titania not (1)' in md
    assert '### mio_tcp (1)' in md and 'why\\|x' in md and '(logs/x64/mio_tcp/b.txt)' in md
    assert '(logs/x64/tokio_udp/m.c.txt)' in md and '## Titania PASS, Windows not (1)' in md
    assert '## Other status changes (1)' in md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    many = report('x64', 'h', {'mio_tcp::t%02d' % i: ('PASS', '0') for i in range(25)}, [], ['mio_tcp::t00'], 'l')
    assert 'Not listed under Titania (24): mio_tcp::t01, ' in many and 'mio_tcp::t20, ...' in many, many
    with tempfile.TemporaryDirectory() as d:
        # cargo test --no-run --message-format=json: deps (no executable), a lib's unit tests, the test targets
        exes = {}
        msgs = [json.dumps({'reason': 'compiler-artifact', 'target': {'kind': ['lib'], 'name': 'mio'},
                            'executable': None}),
                json.dumps({'reason': 'build-finished', 'success': True}), 'not json from a build script']
        for t in TESTS['mio']:
            exes[t] = os.path.join(d, '%s-0123abcd.exe' % t)
            with open(exes[t], 'w') as f:
                f.write(t)
            msgs.append(json.dumps({'reason': 'compiler-artifact', 'target': {'kind': ['test'], 'name': t},
                                    'profile': {'test': True}, 'executable': exes[t]}))
        out = os.path.join(d, 'bin')
        assert collect('mio', msgs, out) == exes
        with open(os.path.join(out, 'mio_waker.exe')) as f:
            assert f.read() == 'waker'
        for evil in (msgs[:-1], msgs + msgs[-1:],
                     msgs + [json.dumps({'reason': 'compiler-artifact', 'target': {'kind': ['test'], 'name': 'x'},
                                         'executable': exes['tcp']})]):
            try:
                collect('mio', evil, out)
                assert False, 'collect accepted a bad build'
            except ValueError:
                pass
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', [(t, s, c) for t, s, c, *_ in rows])
        with open(a, encoding='utf-8') as f:
            assert [l.split('\t')[0] for l in f.read().splitlines()[1:]] == sorted(oracle)     # sorted rows
        b = load(a)
        assert b == ('hdr', {t: (s, str(c)) for t, s, c, *_ in rows}), b
        for evil in ('../evil::x', 'simple', 'mio_tcp::../x', 'mio_tcp::a\tSKIP'):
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
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', 'run/t', 'mio_tcp', ['--list'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd.index('/home/u') < cmd.index('--ro-bind', 3) and cmd[-3:] == [
            '/r/build/titania', BOX + '/bin/mio_tcp.exe', '--list']
        assert 'titania-no-such-server' in cmd and '--clearenv' in cmd and '/dev/shm' in cmd
        assert cmd[cmd.index('TITANIA_VCREDIST') + 1] == '0'
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/t' and cmd[cmd.index('--bind') + 1] == '/o/w'
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-tokio.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        # the workflow builds TESTS (from "targets"), gathers them with "collect" and runs this script on them
        for s in ('replay_tokio.py targets', 'replay_tokio.py collect', 'replay_tokio.py windows',
                  "'win-probe/tokio-mio'", "RUSTFLAGS = '-C target-feature=+crt-static'", 'i686-pc-windows-msvc',
                  '--profile minimal --target $triple', "CARGO_PROFILE_DEV_LTO = 'thin'", '--force-with-lease'):
            assert s in y, (wf, s)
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
    t = sub.add_parser('targets')
    t.add_argument('crate', choices=sorted(TESTS))
    t.set_defaults(fn=cmd_targets)
    c = sub.add_parser('collect')
    c.add_argument('crate', choices=sorted(TESTS))
    c.add_argument('json', help='cargo test --no-run --message-format=json output')
    c.add_argument('bindir')
    c.set_defaults(fn=cmd_collect)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds the <crate>_<target>.exe files')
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
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/tokio-replay'))
    r.add_argument('--only', help='regex over binary::test: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

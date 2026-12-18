#!/usr/bin/env python3
"""LLVM SupportTests (static LLVMSupport + vendored GoogleTest, MSVC /MT) as a Windows oracle (Blueprint #22).

Covers 1,500+ GoogleTest cases in SupportTests.exe: NTFS atomic POSIX rename (ReplaceFileTest),
\\\\?\\ long/UNC paths & reparse points (Path/FileSystemTest), mmap (MemoryBufferTest), JIT
VirtualAlloc/FlushInstructionCache (MemoryTest), DbgHelp SEH/VEH stack unwind (CrashRecoveryTest,
SignalsTest), Job objects/pipes/CreateProcessW (ProgramTest, ProcessTest), and LockFileEx
(LockFileManagerTest, FileOutputBufferTest).

  replay_llvm.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30] [--batch-timeout 180]
      CI on windows-latest: enumerates non-DISABLED_* tests via `SupportTests.exe --gtest_list_tests`,
      groups them by suite (chunked within MAX_FILTER), and runs -j suites concurrently with
      `--gtest_output=json:...` in fresh working directories and per-worker TEMP/TMP slots. If a batch
      crashes, hangs (idle for --timeout or total --batch-timeout), or exits early, already-completed
      tests keep their results, in-flight tests run solo (--timeout), and remaining tests move to a new
      batch so one crash or hang never hides the rest of the suite.
  replay_llvm.py titania RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--batch-timeout 180]
                                 [--out DIR] [--only REGEX]
      (alias: `replay`) Replays the packaged SupportTests.exe from a fetched win-probe-results tree under
      build/titania (x64) and build32/titania (x86) inside a bwrap sandbox (host / read-only, homes hidden,
      private PID/IPC/network namespaces), each worker with its own prefix, HOME and XDG_RUNTIME_DIR.
      Writes DIR/titania_llvm_<arch>.tsv, DIR/diff_llvm_<arch>.md and DIR/logs/<arch>/<suite>/*.txt.
  replay_llvm.py selftest
      Cross-platform self-check (Linux & Windows).

TSV rows: Suite.Test<TAB>STATUS<TAB>exit_code<TAB>note. STATUS is PASS, FAIL, SKIP or TIMEOUT;
PASS rows from a batch have an empty note (deterministic TSVs); solo rows prefix note with "solo".
Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD llvm | tar -x -C R
(RESULTS is R: R/llvm/llvm_win26100_<arch>.tsv and R/llvm/bin/<arch>/SupportTests.exe).
"""
import argparse, itertools, json, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = 'SupportTests.exe'
STATUSES = ['PASS', 'FAIL', 'SKIP', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/ll'      # worker directory inside bwrap (short: Titania sockets must fit sun_path)
SUITE = r'[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*'
TEST = r'[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)*'
NAME = r'%s\.%s' % (SUITE, TEST)  # ASCII identifiers + "/" only: safe for --gtest_filter and log filenames
SUITE_LINE = re.compile(r'^(%s)\.(?:\s+#.*)?$' % SUITE)
TEST_LINE = re.compile(r'^  (%s)(?:\s+#.*)?$' % TEST)
MAIN_LINE = re.compile(r'^Running main\(\) from ')
GTEST_RUN = re.compile(r'^\[ RUN      \] (%s)\r?$' % NAME)
GTEST_END = re.compile(r'^\[(       OK |  FAILED  |  SKIPPED )\] (%s) \((\d+) ms\)' % NAME)
GTEST_RAN = re.compile(r'^\[==========\] \d+ tests? from \d+ test (?:suites?|cases?) ran\.')
GTEST_PASSED_1 = re.compile(r'^\[  PASSED  \] 1 test\.', re.M)
GTEST_PASSED_0 = re.compile(r'^\[  PASSED  \] 0 tests\.', re.M)
ERR_LINE = re.compile(r'^(.+?)(?:\((\d+)\)|:(\d+))?: error: ?(.*?)\r?$', re.M)
SKIP_LINE = re.compile(r'^.+?(?:\(\d+\)|:\d+): Skipped(?:\s+(.*))?\r?$', re.M)
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented|Assertion failed|abort\(\)|terminate called|'
                   r'Segmentation fault|Aborted|Check failed|LLVM ERROR:|PLEASE submit a bug report|'
                   r'Exception Code: 0x|0x[cC]000[0-9a-fA-F]{4}).*$', re.M | re.I)
MAX_LOG = 64 << 20   # kill runaway output before it fills disk
MAX_FILTER = 12000   # --gtest_filter length cap per batch (Windows CreateProcess limit is 32767)


def clean(s):
    return re.sub(r'[\x00-\x1f]+', ' ', s).strip()[:200]


def is_disabled(name):
    suite, test = name.split('.', 1)
    return test.startswith('DISABLED_') or any(p.startswith('DISABLED_') for p in suite.split('/'))


def parse_list(text):
    """--gtest_list_tests -> (enabled tests in list order, disabled tests)"""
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
    return [n for n in names if not is_disabled(n)], [n for n in names if is_disabled(n)]


def logname(part):
    return part.replace('/', '-')


def by_suite(names):
    """Group Suite.Test names by suite while preserving order."""
    out = {}
    for n in names:
        out.setdefault(n.split('.', 1)[0], []).append(n)
    return out


def _failure_note(msg):
    """Format a GoogleTest JSON failure message ("path:line\\nmsg") concisely with basename:line."""
    lines = [l.strip() for l in msg.splitlines() if l.strip()]
    if not lines:
        return ''
    m = re.match(r'^(.+?)(?::(\d+)|\((\d+)\))$', lines[0])
    if m and len(lines) > 1:
        where = re.split(r'[\\/]', m.group(1))[-1] + ':' + (m.group(2) or m.group(3))
        return clean('%s (%s)' % (lines[1], where))
    return clean(' '.join(lines[:2]))


def parse_json(path):
    """Parse GoogleTest --gtest_output=json file -> {Suite.Test: (STATUS, seconds, note)} or None."""
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get('testsuites'), list):
        return None
    out = {}
    for ts in doc['testsuites']:
        if not isinstance(ts, dict) or not isinstance(ts.get('testsuite'), list):
            continue
        sname = ts.get('name', '')
        for tc in ts['testsuite']:
            if not isinstance(tc, dict) or tc.get('status') != 'RUN':
                continue
            cname = tc.get('classname') or sname
            tname = tc.get('name', '')
            full = '%s.%s' % (cname, tname)
            if not re.fullmatch(NAME, full):
                continue
            tstr = str(tc.get('time', '0s')).rstrip('s')
            try:
                secs = float(tstr)
            except ValueError:
                secs = 0.0
            fails = tc.get('failures') or []
            if fails:
                first = fails[0].get('failure', '') if isinstance(fails[0], dict) else str(fails[0])
                out[full] = ('FAIL', secs, _failure_note(first))
            elif tc.get('result') == 'SKIPPED':
                out[full] = ('SKIP', secs, '')
            elif tc.get('result') == 'COMPLETED':
                out[full] = ('PASS', secs, '')
            else:
                out[full] = ('FAIL', secs, clean(str(tc.get('result', 'unknown'))))
    return out


def parse_stdout(text):
    """Parse GoogleTest stdout -> (results {name: (STATUS, secs)}, started [name], notes {name: line}, ran_summary)."""
    results, started, notes, cur, ran = {}, [], {}, None, False
    status_map = {'       OK ': 'PASS', '  FAILED  ': 'FAIL', '  SKIPPED ': 'SKIP'}
    for raw in text.split('\n'):
        line = raw.rstrip('\r')
        m = GTEST_RUN.match(line)
        if m:
            cur = m.group(1)
            if cur not in started:
                started.append(cur)
            continue
        m = GTEST_END.match(line)
        if m:
            n = m.group(2)
            if n in started and n not in results:
                results[n] = (status_map[m.group(1)], int(m.group(3)) / 1000.0)
            if cur == n:
                cur = None
            continue
        if GTEST_RAN.match(line):
            ran = True
            cur = None
            continue
        if cur and cur not in notes:
            em = ERR_LINE.match(line)
            if em:
                where = re.split(r'[\\/]', em.group(1))[-1]
                ln = em.group(2) or em.group(3)
                if ln:
                    where += ':' + ln
                notes[cur] = clean('%s (%s)' % (em.group(4).strip(), where))
                continue
            sm = SKIP_LINE.match(line)
            if sm:
                notes[cur] = clean(sm.group(1) or 'Skipped')
    return results, started, notes, ran


def crash_note(text, notes, name):
    m = ERR_LINE.search(text)
    if m:
        where = re.split(r'[\\/]', m.group(1))[-1]
        ln = m.group(2) or m.group(3)
        if ln:
            where += ':' + ln
        return clean('%s (%s)' % (m.group(4).strip(), where))
    m = CAUSE.search(text)
    if m:
        return clean(m.group(0))
    if name and notes.get(name):
        return notes[name]
    lines = [clean(l) for l in text.split('\n')
             if clean(l) and not GTEST_RUN.match(l.rstrip('\r')) and not GTEST_END.match(l.rstrip('\r'))]
    return lines[-1] if lines else '(no output)'


def solo_outcome(name, code, killed, text, jres):
    """Determine (STATUS, note) for a lone --gtest_filter=NAME run."""
    res, _, notes, _ = parse_stdout(text)
    if killed:
        return 'TIMEOUT', crash_note(text, notes, name)
    if jres is not None and name in jres:
        st, _, jnote = jres[name]
        if st == 'FAIL' or code != 0:
            return 'FAIL', jnote or notes.get(name) or crash_note(text, notes, name)
        return st, '' if st == 'PASS' else (jnote or notes.get(name, ''))
    if code == 0 and name in res:
        st = res[name][0]
        if st == 'PASS' and GTEST_PASSED_1.search(text):
            return 'PASS', ''
        if st == 'SKIP' and GTEST_PASSED_0.search(text):
            return 'SKIP', notes.get(name, '')
    return 'FAIL', notes.get(name) or crash_note(text, notes, name)


def test_suite(suite, names, launch, logs):
    """Run all tests NAMES belonging to SUITE via launch(filter_str, log_path, solo) -> (code, killed, text, jres).
    Returns rows: (Suite.Test, STATUS, exit_code, note, seconds, rel_log_with_forward_slashes)."""
    sdir = logname(suite)
    rows, pending, batch = [], list(names), 0
    while pending:
        take, n = [], 0
        for t in pending:
            n += len(t) + 1
            if take and n > MAX_FILTER:
                break
            take.append(t)
        batch += 1
        rel_log = '%s/_batch%d.txt' % (sdir, batch)
        start = time.time()
        code, killed, text, jres = launch(':'.join(take), os.path.join(logs, sdir, '_batch%d.txt' % batch), False)
        sres, started, notes, ran = parse_stdout(text)
        # Prefer machine-readable JSON when the batch finished cleanly; otherwise fall back to stdout events.
        clean_done = (not killed) and code in (0, 1) and (jres is not None or ran)
        use_json = (not killed) and (jres is not None)
        merged = {}
        for t in take:
            if use_json and t in jres:
                st, secs, jnote = jres[t]
                note = '' if st == 'PASS' else (jnote or notes.get(t, ''))
                merged[t] = (st, secs, note)
            elif t in sres:
                st, secs = sres[t]
                note = '' if st == 'PASS' else notes.get(t, '')
                merged[t] = (st, secs, note)
        for t in take:
            if t in merged:
                st, secs, note = merged[t]
                rows.append((t, st, code, note, secs, rel_log))
        left = [t for t in take if t not in merged]
        # Process died before starting any requested test in TAKE: fail all in TAKE once, never loop.
        if not clean_done and not any(t in merged or t in started for t in take):
            why = crash_note(text, {}, '')
            print('%s: batch %d started no test (exit %s%s): %s' % (suite, batch, code, ', killed' if killed else '',
                                                                    why), flush=True)
            elapsed = time.time() - start
            rows += [(t, 'FAIL', code, 'no test started: ' + why, elapsed, rel_log) for t in left]
            left = []
        # Clean end missing a test, or crash/hang while started: run those solo; unstarted go to next batch.
        solo = [t for t in left if clean_done or t in started]
        pending = [t for t in left if t not in solo] + pending[len(take):]
        for t in solo:
            tpart = logname(t.split('.', 1)[1])
            rel_solo = '%s/%s.txt' % (sdir, tpart)
            t0 = time.time()
            scode, skilled, stext, sjres = launch(t, os.path.join(logs, sdir, '%s.txt' % tpart), True)
            st, why = solo_outcome(t, scode, skilled, stext, sjres)
            note = 'solo: ' + why if why else 'solo'
            rows.append((t, st, scode, note, time.time() - t0, rel_solo))
    return rows


def kill(p):
    if os.name == 'nt':
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(cmd, cwd, log, timeout, env=None, idle=None):
    """Run CMD -> (exit_code, killed, output); kills on TIMEOUT, IDLE silence, or MAX_LOG output."""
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
    """Remove tree left by a test (read-only files/dirs, symlinks/junctions removed without following)."""
    def link(p):
        return os.path.islink(p) or (hasattr(os.path, 'isjunction') and os.path.isjunction(p))

    def writable(p):
        if not link(p):
            os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)

    def retry(fn, p, _):
        if not os.path.lexists(p):
            return
        if p != path:
            writable(os.path.dirname(p))
        writable(p)
        if os.path.isdir(p) and not link(p):
            for root, dirs, files in os.walk(p):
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


def fresh_dir(parent, name):
    d = os.path.join(parent, name)
    rmtree(d)
    os.makedirs(d, exist_ok=True)
    return d


def write_tsv(path, header, rows):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# %s\n' % header)
        for r in sorted(rows, key=lambda r: r[0]):
            f.write('\t'.join(map(str, r[:4])) + '\n')
    os.replace(tmp, path)


def load(path):
    """-> (header, {Suite.Test: (STATUS, exit_code, note)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                p = line.split('\t')
                if len(p) != 4 or p[1] not in STATUSES or not re.fullmatch(NAME, p[0]):
                    raise ValueError('%s: bad row %r' % (path, line))
                rows[p[0]] = tuple(p[1:])
    return header, rows


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


def print_rows(label, rows):
    for r in rows:
        if r[1] not in ('PASS', 'SKIP'):
            print('%-7s %s (exit %s, %.1fs): %s' % (r[1], r[0], r[2], r[4], r[3]), flush=True)
    print('%s: %s' % (label, summary(rows)), flush=True)


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    exe = os.path.join(bindir, EXE)
    if not os.path.isfile(exe):
        sys.exit('no %s in %s' % (EXE, bindir))
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    code, killed, text = run([exe, '--gtest_list_tests'], bindir, os.path.join(logs, '_list.txt'), 120, os.environ)
    if code != 0 or killed:
        sys.exit('%s --gtest_list_tests: exit %s%s' % (EXE, code, ' (killed)' if killed else ''))
    enabled, disabled = parse_list(text)
    suites = by_suite(enabled)
    print('%d enabled tests (%d disabled) in %d suites' % (len(enabled), len(disabled), len(suites)), flush=True)
    for s in suites:
        os.makedirs(os.path.join(logs, logname(s)), exist_ok=True)
    work = os.path.join(temp, 'llvmwork')
    tmpbase = os.path.join(temp, 'llvmtmp')
    jdir = os.path.join(temp, 'llvmjson')
    for d in (work, tmpbase, jdir):
        os.makedirs(d, exist_ok=True)

    def job(suite):
        sdir = logname(suite)
        seq = itertools.count()

        def launch(flt, log, solo):
            i = next(seq)
            slot = fresh_dir(tmpbase, '%s.%d' % (sdir, i))
            wd = fresh_dir(work, '%s.%d' % (sdir, i))
            jpath = os.path.join(jdir, '%s.%d.json' % (sdir, i))
            if os.path.exists(jpath):
                os.remove(jpath)
            t = a.timeout if solo else a.batch_timeout
            idle = None if solo else a.timeout
            cmd = [exe, '--gtest_filter=' + flt, '--gtest_output=json:' + jpath]
            code, killed, out = run(cmd, wd, log, t, dict(os.environ, TEMP=slot, TMP=slot), idle)
            jres = None if killed else parse_json(jpath)
            if os.path.exists(jpath):
                try:
                    os.remove(jpath)
                except OSError:
                    pass
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:
                    print('cleanup: %s' % e, flush=True)
            return code, killed, out, jres

        rows = test_suite(suite, suites[suite], launch, logs)
        print_rows(suite, rows)
        return rows

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = [r for rs in pool.map(job, sorted(suites, key=lambda s: (-len(suites[s]), s))) for r in rs]
    write_tsv(a.out, 'LLVM SupportTests %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, bindir, cwd, args):
    """Build bwrap command running SupportTests.exe under TITANIA; SLOT is mounted at BOX, BINDIR ro at BOX/bin."""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc', '--tmpfs', '/tmp',
           '--tmpfs', '/run']
    for h in homes:
        cmd += ['--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir, '--bind', slot, BOX, '--ro-bind', bindir, BOX + '/bin',
            '--unshare-pid', '--unshare-ipc', '--unshare-net',
            '--die-with-parent', '--new-session', '--chdir', BOX + '/' + cwd if cwd else BOX, '--clearenv',
            '--unsetenv', 'WAYLAND_DISPLAY', '--unsetenv', 'XDG_RUNTIME_DIR']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, '%s/bin/%s' % (BOX, EXE)] + args


def report(arch, header, oracle, rows, listed, logdir):
    """Emit markdown diff comparing Titania rows against Windows oracle TSV."""
    stats = {}
    for r in rows:
        k = (oracle[r[0]][0], r[1])
        stats[k] = stats.get(k, 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# LLVM SupportTests %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/_list.txt).' % logdir)
    elif missing:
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
            groups.setdefault(r[0].split('.', 1)[0], []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, note, secs, log in sorted(groups[g]):
                w = oracle[n]
                line = '- `%s`: %s exit %s (Windows %s exit %s%s), %.1fs: %s ([log](%s/%s))' % (
                    n, st, code, w[0], w[1], ': ' + w[2] if w[2] else '', secs, note, logdir, log)
                out.append(line.replace('|', '\\|'))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'llvm', 'llvm_win26100_%s.tsv' % arch)
    bindir = os.path.realpath(os.path.join(a.results, 'llvm', 'bin', arch))
    exe = os.path.join(bindir, EXE)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, exe, titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    if not oracle:
        print('%s: skipped, no rows in %s' % (arch, tsv), flush=True)
        return
    suites = by_suite(k for k in sorted(oracle) if not a.only or re.search(a.only, k))
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    os.makedirs(logs, exist_ok=True)
    for s in suites:
        os.makedirs(os.path.join(logs, logname(s)), exist_ok=True)
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        rmtree(slot)
        for d in ('pfx', 'tmp', 'run', 'out', 'bin'):
            os.makedirs(os.path.join(slot, d), exist_ok=True)
        slots.put(slot)

    def warm(slot):
        run(scope + sandbox(bwrap, homes, titania, slot, bindir, '', ['--gtest_list_tests']),
            slot, os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot)), 300)

    def list_tests():
        slot = slots.get()
        try:
            code, killed, text = run(scope + sandbox(bwrap, homes, titania, slot, bindir, '', ['--gtest_list_tests']),
                                     slot, os.path.join(logs, '_list.txt'), 120)
        finally:
            slots.put(slot)
        try:
            if code or killed:
                raise ValueError('exit %s%s' % (code, ' (killed)' if killed else ''))
            enabled, disabled = parse_list(text)
            return enabled + disabled
        except ValueError as e:
            print('%s: --gtest_list_tests under Titania: %s' % (arch, e), flush=True)
            return []

    def job(suite):
        slot = slots.get()
        sdir = logname(suite)
        seq = itertools.count()
        try:
            def launch(flt, log, solo):
                i = next(seq)
                wname = '%s.%d' % (sdir, i)
                wd = fresh_dir(os.path.join(slot, 'run'), wname)
                jfile = 'gtest_%s_%d.json' % (sdir, i)
                jhost = os.path.join(slot, 'out', jfile)
                if os.path.exists(jhost):
                    os.remove(jhost)
                jwin = 'Z:' + (BOX + '/out/' + jfile).replace('/', '\\')
                t = a.timeout if solo else a.batch_timeout
                idle = None if solo else a.timeout
                args = ['--gtest_filter=' + flt, '--gtest_output=json:' + jwin]
                code, killed, text = run(scope + sandbox(bwrap, homes, titania, slot, bindir, 'run/' + wname, args),
                                         wd, log, t, None, idle)
                jres = None if killed else parse_json(jhost)
                if os.path.exists(jhost):
                    os.remove(jhost)
                rmtree(wd)
                return code, killed, text, jres

            rows = test_suite(suite, suites[suite], launch, logs)
            print_rows('%s %s' % (arch, suite), rows)
            return rows
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(warm, list(slots.queue)))
        listed = list_tests()
        rows = [r for rs in pool.map(job, sorted(suites, key=lambda s: (-len(suites[s]), s))) for r in rs]
    write_tsv(os.path.join(out, 'titania_llvm_%s.tsv' % arch), 'LLVM SupportTests %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_llvm_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        f.write(report(arch, header, oracle, rows, listed, 'logs/' + arch))
    print('%s: %s (%s)' % (arch, md, summary(rows)), flush=True)


def cmd_titania(a):
    sys.path.insert(0, ROOT)
    from gen.wtest.run import require_bwrap, scope_prefix, _real_homes
    bwrap = require_bwrap()
    scope = scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, bwrap, scope, _real_homes())


# ---- selftest ----

def cmd_selftest(_):
    listing = (
        'FileSystemTest.\n  Unique\n  DISABLED_Slow\n'
        'Inst/PathParam/0.  # TypeParam = int\n  LongPath/UNC  # GetParam() = 1\n'
        'DISABLED_Suite.\n  A\nP/DISABLED_Typed/0.  # TypeParam = char\n  B\n'
    )
    enabled, disabled = parse_list(listing)
    assert enabled == ['FileSystemTest.Unique', 'Inst/PathParam/0.LongPath/UNC'], enabled
    assert disabled == ['FileSystemTest.DISABLED_Slow', 'DISABLED_Suite.A', 'P/DISABLED_Typed/0.B'], disabled
    assert parse_list(listing.replace('\n', '\r\n')) == (enabled, disabled)
    assert parse_list('Running main() from TestMain.cpp\nS.\n  T\n') == (['S.T'], [])
    for bad in ('', '\n', '  Orphan\n', listing + '  ../x\n', listing + 'S.\n  a*b\n',
                'S.\n  A\n  A\n', 'A-B.\n  c\n', 'S.\n  T\nRunning main() from x\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad[-40:]
        except ValueError:
            pass

    assert by_suite(['S.A', 'P/Q.B/0', 'S.C']) == {'S': ['S.A', 'S.C'], 'P/Q': ['P/Q.B/0']}
    assert logname('Inst/PathParam/0') == 'Inst-PathParam-0'

    # stdout parser: normal + spoofed OK for unstarted test + CRLF + SEH error
    stdout_mix = '\n'.join([
        '[==========] Running 3 tests from 1 test suite.',
        '[ RUN      ] S.Ok',
        '[       OK ] S.Unstarted (0 ms)',
        '[       OK ] S.Ok (12 ms)',
        '[ RUN      ] S.Skip',
        'D:\\src\\llvm\\unittests\\Support\\Path.cpp(42): Skipped needs admin',
        '[  SKIPPED ] S.Skip (1 ms)',
        '[ RUN      ] S.Fail',
        'unknown file: error: SEH exception with code 0xc0000005 thrown in the test body.',
        '[  FAILED  ] S.Fail (3 ms)',
        '[==========] 3 tests from 1 test suite ran. (16 ms total)',
    ])
    sres, started, notes, ran = parse_stdout(stdout_mix)
    assert sres == {'S.Ok': ('PASS', 0.012), 'S.Skip': ('SKIP', 0.001), 'S.Fail': ('FAIL', 0.003)}, sres
    assert started == ['S.Ok', 'S.Skip', 'S.Fail'] and ran
    assert notes['S.Skip'] == 'needs admin' and '0xc0000005' in notes['S.Fail'], notes
    assert parse_stdout(stdout_mix.replace('\n', '\r\n')) == (sres, started, notes, ran)

    # JSON parser
    with tempfile.TemporaryDirectory() as d:
        jp = os.path.join(d, 'out.json')
        with open(jp, 'w', encoding='utf-8') as f:
            json.dump({'testsuites': [{'name': 'S', 'testsuite': [
                {'name': 'Ok', 'classname': 'S', 'status': 'RUN', 'result': 'COMPLETED', 'time': '0.015s'},
                {'name': 'Skip', 'classname': 'S', 'status': 'RUN', 'result': 'SKIPPED', 'time': '0.001s'},
                {'name': 'Fail', 'classname': 'S', 'status': 'RUN', 'result': 'COMPLETED', 'time': '0.020s',
                 'failures': [{'failure': 'D:\\a\\Path.cpp:99\nExpected: true\n  Actual: false', 'type': ''}]},
                {'name': 'Off', 'classname': 'S', 'status': 'NOTRUN', 'result': 'SUPPRESSED', 'time': '0s'},
            ]}]}, f)
        jres = parse_json(jp)
        assert jres == {
            'S.Ok': ('PASS', 0.015, ''),
            'S.Skip': ('SKIP', 0.001, ''),
            'S.Fail': ('FAIL', 0.02, 'Expected: true (Path.cpp:99)'),
        }, jres
        with open(jp, 'w', encoding='utf-8') as f:
            f.write('{truncated')
        assert parse_json(jp) is None and parse_json(os.path.join(d, 'missing.json')) is None

    # solo_outcome
    ok_solo = '[ RUN      ] S.A\n[       OK ] S.A (1 ms)\n[  PASSED  ] 1 test.\n'
    skip_solo = '[ RUN      ] S.A\nx.cpp:9: Skipped reason\n[  SKIPPED ] S.A (0 ms)\n[  PASSED  ] 0 tests.\n'
    assert solo_outcome('S.A', 0, False, ok_solo, {'S.A': ('PASS', 0.001, '')}) == ('PASS', '')
    assert solo_outcome('S.A', 1, False, ok_solo, {'S.A': ('PASS', 0.001, '')})[0] == 'FAIL'
    assert solo_outcome('S.A', 0, True, ok_solo, None)[0] == 'TIMEOUT'
    assert solo_outcome('S.A', 0, False, ok_solo, None) == ('PASS', '')
    assert solo_outcome('S.A', 0, False, ok_solo.replace('[  PASSED  ] 1 test.\n', ''), None)[0] == 'FAIL'
    assert solo_outcome('S.A', 0, False, skip_solo, None) == ('SKIP', 'reason')

    # test_suite batch + crash/hang isolation + missing test solo
    calls = []
    script = {
        'P/S.Ok:P/S.Crash:P/S.Next/0:P/S.Miss': (3221225477, False, '\n'.join([
            '[ RUN      ] P/S.Ok', '[       OK ] P/S.Ok (4 ms)',
            '[ RUN      ] P/S.Crash', 'Exception Code: 0xC0000005',
        ]), None),
        'P/S.Crash': (3221225477, False, '[ RUN      ] P/S.Crash\nException Code: 0xC0000005\n', None),
        'P/S.Next/0:P/S.Miss': (0, False, '[ RUN      ] P/S.Next/0\n[       OK ] P/S.Next/0 (2 ms)\n'
                                '[==========] 1 test from 1 test suite ran.\n',
                                {'P/S.Next/0': ('PASS', 0.002, '')}),
        'P/S.Miss': (0, True, '[ RUN      ] P/S.Miss\nstuck\n', None),
    }

    def fake_launch(flt, log, solo):
        calls.append((flt, solo, log))
        return script[flt]

    rows = test_suite('P/S', ['P/S.Ok', 'P/S.Crash', 'P/S.Next/0', 'P/S.Miss'], fake_launch, '/l')
    got = {r[0]: r[1:4] + (r[5],) for r in rows}
    assert got == {
        'P/S.Ok': ('PASS', 3221225477, '', 'P-S/_batch1.txt'),
        'P/S.Crash': ('FAIL', 3221225477, 'solo: Exception Code: 0xC0000005', 'P-S/Crash.txt'),
        'P/S.Next/0': ('PASS', 0, '', 'P-S/_batch2.txt'),
        'P/S.Miss': ('TIMEOUT', 0, 'solo: stuck', 'P-S/Miss.txt'),
    }, got
    assert [c[1] for c in calls] == [False, True, False, True]
    assert calls[0][2] == os.path.join('/l', 'P-S', '_batch1.txt')
    assert calls[1][2] == os.path.join('/l', 'P-S', 'Crash.txt')

    # ntpath regression check (#124): native '\' launch paths on Windows while row[5] keeps '/' for markdown links
    import ntpath
    saved_path = os.path
    try:
        os.path = ntpath
        win_calls = []
        win_rows = test_suite(
            'P/S', ['P/S.T/0'],
            lambda flt, log, solo: win_calls.append(log) or (
                (2, True, '[ RUN      ] P/S.T/0\n', None) if not solo else
                (0, False, '[ RUN      ] P/S.T/0\n[       OK ] P/S.T/0 (1 ms)\n[  PASSED  ] 1 test.\n',
                 {'P/S.T/0': ('PASS', 0.001, '')})),
            r'C:\l')
        assert win_calls == [r'C:\l\P-S\_batch1.txt', r'C:\l\P-S\T-0.txt'], win_calls
        assert win_rows[0][5] == 'P-S/T-0.txt', win_rows
    finally:
        os.path = saved_path

    # Startup crash (no test started / only unrequested test): fails in 1 batch, never loops
    for junk in ('fatal crash\n', '[ RUN      ] Other.X\nfatal crash\n'):
        calls.clear()
        rows = test_suite('S', ['S.A', 'S.B'], lambda *x: calls.append(x) or (2, False, junk, None), 'l')
        assert len(calls) == 1 and [r[1:4] for r in rows] == [('FAIL', 2, 'no test started: fatal crash')] * 2

    # Long suite chunking within MAX_FILTER
    calls.clear()
    many = ['BigSuite.Test%s%04d' % ('x' * 35, i) for i in range(400)]
    rows = test_suite('BigSuite', many, lambda flt, log, solo: calls.append(flt) or (
        0, False, '[==========] 1 test from 1 test suite ran.\n',
        {t: ('PASS', 0.001, '') for t in flt.split(':')}), 'l')
    assert len(calls) > 1 and all(len(c) <= MAX_FILTER for c in calls) and len(rows) == 400

    # TSV round-trip + malformed rejection + markdown diff report
    oracle = {'S.A': ('PASS', '0', ''), 'S.B': ('PASS', '0', ''), 'P/T.C/0': ('SKIP', '0', 'skip'),
              'U.D': ('TIMEOUT', '2', '')}
    rrows = [('S.A', 'PASS', 0, '', 0.1, 'S/_batch1.txt'),
             ('S.B', 'FAIL', 1, 'why|x', 0.2, 'S/_batch1.txt'),
             ('P/T.C/0', 'PASS', 0, '', 0.1, 'P-T/_batch1.txt'),
             ('U.D', 'FAIL', 2, 'solo: boom', 5.0, 'U/D.txt')]
    md = report('x64', 'hdr', oracle, rrows, ['S.A', 'S.B', 'P/T.C/0'], 'logs/x64')
    assert md.startswith('# LLVM SupportTests x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'Not listed under Titania (1): U.D.' in md and 'why\\|x' in md and '(logs/x64/S/_batch1.txt)' in md
    assert 'could not list' in report('x64', 'hdr', oracle, rrows, [], 'logs/x64')

    with tempfile.TemporaryDirectory() as d:
        tsv = os.path.join(d, 't.tsv')
        write_tsv(tsv, 'hdr', rrows)
        assert load(tsv) == ('hdr', {r[0]: (r[1], str(r[2]), r[3]) for r in rrows})
        for evil in ('../evil.A\tPASS\t0\t', 'S.A\tOK\t0\t', 'S.A\tPASS\t0', 'S.A\tPASS\t0\ta\tb'):
            with open(tsv, 'w', encoding='utf-8') as f:
                f.write(evil + '\n')
            try:
                load(tsv)
                assert False, 'load accepted %r' % evil
            except ValueError:
                pass
        t0 = time.monotonic()
        code, killed, text = run([sys.executable, '-c', 'import time; print("hi", flush=True); time.sleep(60)'],
                                 d, os.path.join(d, 'r.txt'), 30, idle=1)
        assert killed and text.strip() == 'hi' and time.monotonic() - t0 < 10
        assert run([sys.executable, '-c', 'import sys; sys.exit(3)'], d, os.path.join(d, 'r.txt'), 30, idle=1) == \
            (3, False, '')
        k = os.path.join(d, 'k')
        os.makedirs(os.path.join(k, 'ro', 'sub'))
        os.makedirs(os.path.join(d, 'keep'))
        open(os.path.join(k, 'ro', 'sub', 'f'), 'w').close()
        open(os.path.join(d, 'keep', 'g'), 'w').close()
        os.chmod(os.path.join(k, 'ro', 'sub', 'f'), 0o444)
        os.chmod(os.path.join(k, 'ro', 'sub'), 0o555)
        os.chmod(os.path.join(k, 'ro'), 0o555)
        if os.name != 'nt':
            os.symlink(os.path.join(d, 'keep'), os.path.join(k, 'link'))
        rmtree(k)
        rmtree(k)
        assert not os.path.lexists(k) and os.path.isfile(os.path.join(d, 'keep', 'g'))

    if os.path.isfile(os.path.join(ROOT, 'gen', 'wtest', 'run.py')):
        sys.path.insert(0, ROOT)
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', '/R/bin/x64', 'run/s', ['--gtest_list_tests'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd[-3:] == ['/r/build/titania', BOX + '/bin/' + EXE, '--gtest_list_tests']
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/s' and cmd[cmd.index('--bind') + 1] == '/o/w'
        assert cmd[cmd.index('--ro-bind', cmd.index('--bind')) + 1:cmd.index('--ro-bind', cmd.index('--bind')) + 3] == [
            '/R/bin/x64', BOX + '/bin']
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-llvm.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        for s in ('replay_llvm.py selftest', 'replay_llvm.py windows', "'win-probe/llvm-support'",
                  '-DLLVM_INCLUDE_TOOLS=ON', '-DLLVM_BUILD_TOOLS=OFF',
                  'ninja -C build SupportTests', '--force-with-lease', 'for attempt in 1 2 3 4 5', 'SHA256SUMS'):
            assert s in y, (wf, s)
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml:
            doc = yaml.safe_load(y)
            assert doc['jobs']['publish']['if'] == '${{ !cancelled() }}' and True in doc
            assert doc['jobs']['run']['strategy']['matrix']['arch'] == ['x64', 'x86']
            assert doc[True]['push']['branches'] == ['win-probe/llvm-support'] and 'workflow_dispatch' in doc[True]
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds SupportTests.exe')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=30, help='seconds per lone test / batch idle silence')
    w.add_argument('--batch-timeout', type=float, default=180, help='seconds per suite batch')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('titania', aliases=['replay'])
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=30, help='seconds per lone test / batch idle silence')
    r.add_argument('--batch-timeout', type=float, default=180, help='seconds per suite batch')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/llvm-replay'))
    r.add_argument('--only', help='regex over Suite.Test: the tests to run')
    r.set_defaults(fn=cmd_titania)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1 or getattr(a, 'timeout', 1) <= 0 or getattr(a, 'batch_timeout', 1) <= 0:
        ap.error('--jobs, --timeout and --batch-timeout must be positive')
    a.fn(a)


if __name__ == '__main__':
    main()

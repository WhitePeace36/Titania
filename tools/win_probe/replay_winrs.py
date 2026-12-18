#!/usr/bin/env python3
"""Upstream microsoft/windows-rs tests (Rust libtest, x86_64/i686-pc-windows-msvc, +crt-static:
/MT static CRT) as a Windows oracle (Blueprint #23).

Covers COM, WinRT (RoGetActivationFactory, RoActivateInstance, HSTRING, IInspectable,
Windows.Foundation.*, Windows.Foundation.Collections, Windows.Storage.Streams,
Windows.Data.Xml.Dom, windows-future), BSTR/VARIANT/PROPVARIANT, #[implement]/#[interface]/
marshaling/weak references, IErrorInfo/IRestrictedErrorInfo/HRESULT/NTSTATUS, and x64/x86 Win32 ABI.

  replay_winrs.py packages
      Workspace test packages CI builds, one per line.
  replay_winrs.py targets PACKAGE
      Integration test targets (--test NAME) for PACKAGE, one per line.
  replay_winrs.py collect PACKAGE JSON BINDIR
      CI: from `cargo test --no-run --message-format=json` output, copy each test executable to
      BINDIR/<binary>.exe; fails unless every target for PACKAGE is produced exactly once.
  replay_winrs.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30] [--batch-timeout 120]
      CI on windows-latest: enumerates each BINDIR/<binary>.exe via `--list --format terse`
      (minus `--ignored`), runs -j binaries concurrently with `--exact --test-threads=1 --nocapture`
      in fresh working directories and per-worker TEMP/TMP slots. If a batch crashes, hangs (idle
      for --timeout or total --batch-timeout), or exits early, already-completed tests keep their
      results, in-flight tests run solo (--timeout), and remaining tests move to a new batch.
  replay_winrs.py titania RESULTS [--arch x64 x86] [-j 4] [--timeout 30] [--batch-timeout 120]
                                  [--out DIR] [--only REGEX]
      (alias: `replay`) Replays the packaged binaries from a fetched win-probe-results tree under
      build/titania (x64) and build32/titania (x86) inside a bwrap sandbox (host / read-only,
      homes hidden, private PID/IPC/network namespaces), each worker with its own prefix, HOME
      and XDG_RUNTIME_DIR. Writes DIR/titania_winrs_<arch>.tsv, DIR/diff_winrs_<arch>.md and
      DIR/logs/<arch>/<binary>/*.txt.
  replay_winrs.py selftest
      Cross-platform self-check (Linux & Windows).

TSV rows: binary::test<TAB>STATUS<TAB>exit_code<TAB>note. STATUS is PASS, FAIL, SKIP or TIMEOUT;
PASS rows from a batch (or single-test binary) have an empty note (deterministic TSVs); solo
re-runs after a batch crash/hang/miss prefix note with "solo".
Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD winrs | tar -x -C R
(RESULTS is R: R/winrs/winrs_win26100_<arch>.tsv and R/winrs/bin/<arch>/<binary>.exe).
"""
import argparse, itertools, json, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
# Curated headless windows-rs (tag 73 / windows 0.62.2) integration tests: zero UI, GPU, media,
# WiFi, internet, or admin requirements; pure Rust test crates (no build.rs / extra DLLs).
TESTS = {
    # BSTR (SysAllocString/SysFreeString) & HSTRING (WindowsCreateString/Preallocate/Promote/Delete)
    'test_strings': ('bstr', 'hstring', 'hstring_builder'),
    # Core COM: CoTaskMemAlloc Array, IErrorInfo/IRestrictedErrorInfo, GUID, IUnknown refcounting
    'test_core': ('array', 'error', 'guid', 'unknown'),
    # HRESULT, NTSTATUS, FormatMessageW, CreateErrorInfo/SetErrorInfo, RoOriginateLanguageException
    'test_result': ('error', 'hresult', 'ntstatus'),
    'test_error': ('std', 'test'),
    # VARIANT & PROPVARIANT conversions, VariantClear/Copy, PropVariantClear/Copy
    'test_variant': ('tests',),
    # WinRT RoGetActivationFactory, IInspectable, Windows.Foundation.*, Storage.Streams, Xml.Dom
    'test_winrt': ('async', 'cast', 'collections', 'delegates', 'error', 'generic_guids',
                   'object', 'send_sync', 'uri', 'xml'),
    # Explicit CoInitializeEx(COINIT_MULTITHREADED) + RoActivateInstance(StringMap)
    'test_interop': ('activate_instance',),
    # Stock WinRT IIterable, IVectorView, IMapView, StringMap
    'test_collections': ('stock_iterable', 'stock_map_view', 'stock_vector_view', 'string_map'),
    # Stock WinRT IAsyncAction / IAsyncOperation / IAsyncInfo completion & error propagation
    'test_future': ('async_info', 'completed_finished', 'error', 'when'),
    # #[implement] COM & WinRT: agile, IBufferByteAccess, IClassFactory, COM chains, IInspectable, QI, IVector
    'test_implement': ('agile', 'buffer', 'class_factory', 'com', 'com_chain', 'identity',
                       'query', 'trust_level', 'vector'),
    # Custom #[interface] COM vtable ABI & Result HRESULT mapping
    'test_interface': ('com', 'result'),
    # CoIncrementMTAUsage, CoRegisterClassObject, CoCreateInstance, CoMarshalInterThreadInterfaceInStream
    'test_marshal': ('implement',),
    # IWeakReferenceSource / IWeakReference downgrade & upgrade, WeakRefCount tearoff
    'test_weak': ('weak',),
    'test_weak_ref': ('count',),
    # Win32 COM & x64/x86 ABI: IStream, DXGI COM inheritance, CreateUri, XmlLite, Winsock, layouts, cdecl/stdcall
    'test_win32': ('win32', 'winsock'),
    'test_win32_arrays': ('dxgi_adapter_desc1', 'xmllite'),
    'test_calling_convention': ('win',),
    'test_return_struct': ('win',),
    'test_struct_size': ('struct_size',),
    'test_structs': ('bstr', 'winrt'),
    'test_unions': ('win',),
    'test_array': ('winrt',),
}
STATUSES = ['PASS', 'FAIL', 'SKIP', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/wr'     # worker directory inside bwrap (short: Titania sockets must fit sun_path)
NAME = r'[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*'
BINARY = r'[a-z][a-z0-9_]*'
KEY = r'(%s)::(%s)' % (BINARY, NAME)
LIST_LINE = re.compile(r'^(%s): test$' % NAME)
TEST_START = re.compile(r'^test (%s)(?: - should panic)? \.\.\. (.*)$' % NAME)
RESULT_LINE = re.compile(r'^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored;')
PANIC_LINE = re.compile(r"^thread '[^']*' panicked at (.+?):(\d+):\d+:\r?\n(.*?)\r?$", re.M)
CAUSE = re.compile(r'^.*(has overflowed its stack|memory allocation of|STATUS_\w+|unhandled exception|'
                   r'unimplemented|Assertion failed|abort\(\)|Segmentation fault|Aborted|'
                   r'Exception Code: 0x|0x[cC]000[0-9a-fA-F]{4}|error: test failed).*$', re.M | re.I)
MAX_LOG = 16 << 20   # kill runaway output before it fills disk


def bin_name(pkg, target):
    short = pkg[5:] if pkg.startswith('test_') else pkg
    return '%s_%s' % (short, target)


def binaries():
    return [bin_name(p, t) for p in TESTS for t in TESTS[p]]


def clean(s):
    return re.sub(r'[\x00-\x1f]+', ' ', s).strip()[:200]


def logname(name):
    return name.replace('::', '.')


def parse_list(text):
    """--list --format terse -> test names in list order."""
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
    """LISTED minus #[ignore] tests (--list --ignored)."""
    if not listed or not set(ignored) <= set(listed):
        raise ValueError('--list: %d tests, ignored not among them: %s' % (len(listed), set(ignored) - set(listed)))
    ign = set(ignored)
    return [n for n in listed if n not in ign]


def detail(text):
    """Concise failure/crash reason (basename:line, no host absolute paths)."""
    m = PANIC_LINE.search(text)
    if m:
        where = re.split(r'[\\/]', m.group(1))[-1]
        return clean('%s (%s:%s)' % (m.group(3).strip(), where, m.group(2)))
    lines = []
    for raw in text.splitlines():
        line = raw.rstrip('\r')
        if RESULT_LINE.match(line):
            continue
        tm = TEST_START.match(line)
        if tm:
            tail = clean(tm.group(2))
            if tail and tail not in ('ok', 'FAILED', 'ignored'):
                lines.append(tail)
            continue
        c = clean(line)
        if c:
            lines.append(c)
    body = '\n'.join(lines)
    m = CAUSE.search(body)
    if m:
        return clean(m.group(0))
    return lines[-1] if lines else '(no output)'


def parse_batch(text, expected):
    """Parse sequential libtest `--test-threads=1 --nocapture` output for EXPECTED test names.
    Returns (results {name: STATUS}, started [name], notes {name: str}, summary (ok, p, f, i) or None)."""
    want = set(expected)
    results, started, chunks = {}, [], {}
    cur, summ = None, None
    in_fail_list, fail_list = False, set()
    status_map = {'ok': 'PASS', 'FAILED': 'FAIL', 'ignored': 'SKIP'}

    for raw in text.split('\n'):
        line = raw.rstrip('\r')
        rm = RESULT_LINE.match(line)
        if rm:
            summ = (rm.group(1) == 'ok', int(rm.group(2)), int(rm.group(3)), int(rm.group(4)))
            cur = None
            in_fail_list = False
            continue
        if line == 'failures:':
            in_fail_list = True
            cur = None
            continue
        if in_fail_list:
            s = line.strip()
            if s in want:
                fail_list.add(s)
            elif s.startswith('---- '):
                in_fail_list = False
            continue
        tm = TEST_START.match(line)
        if tm and tm.group(1) in want and tm.group(1) not in started:
            name, tail = tm.group(1), tm.group(2).strip()
            started.append(name)
            chunks[name] = []
            if tail in status_map:
                results[name] = status_map[tail]
                cur = None
            else:
                if tail:
                    chunks[name].append(tail)
                cur = name
            continue
        if cur is not None:
            s = line.strip()
            if s in status_map:
                results[cur] = status_map[s]
                cur = None
            else:
                chunks[cur].append(line)

    # Cross-check against libtest's authoritative summary & failures list on clean completion.
    if summ is not None:
        ok, p, f, i = summ
        if p + f + i == len(expected) and len(started) == len(expected) and len(fail_list) == f:
            inferred = {}
            for t in expected:
                if t in fail_list:
                    inferred[t] = 'FAIL'
                elif results.get(t) == 'SKIP':
                    inferred[t] = 'SKIP'
                else:
                    inferred[t] = 'PASS'
            if (sum(v == 'PASS' for v in inferred.values()) == p
                    and sum(v == 'SKIP' for v in inferred.values()) == i
                    and (ok == (f == 0))):
                results = inferred

    notes = {}
    for t, st in results.items():
        if st == 'FAIL':
            body = '\n'.join(chunks.get(t, ()))
            notes[t] = detail(body) if body.strip() else detail(text)
    return results, started, notes, summ


def solo_outcome(name, code, killed, text):
    """Determine (STATUS, note) for a lone `[name, '--exact', '--test-threads=1', '--nocapture']` run."""
    if killed:
        return 'TIMEOUT', detail(text)
    has_start = re.search(r'^test %s(?: - should panic)? \.\.\. ' % re.escape(name), text, re.M)
    if code == 0 and has_start:
        if re.search(r'^test result: ok\. 1 passed; 0 failed; 0 ignored;', text, re.M):
            return 'PASS', ''
        if re.search(r'^test result: ok\. 0 passed; 0 failed; 1 ignored;', text, re.M):
            return 'SKIP', ''
    return 'FAIL', detail(text)


def batch_args(names):
    return ['--exact', '--test-threads=1', '--nocapture'] + list(names)


def solo_args(name):
    return [name, '--exact', '--test-threads=1', '--nocapture']


def test_binary(binary, names, launch, logs):
    """Run all NAMES in BINARY via launch(args, log_path, solo) -> (code, killed, text).
    Returns rows: (binary::test, STATUS, exit_code, note, seconds, rel_log_with_forward_slashes)."""
    rows, pending, batch = [], list(names), 0
    while pending:
        if len(pending) == 1:
            t = pending.pop(0)
            tfile = '%s.txt' % logname(t)
            rel = '%s/%s' % (binary, tfile)
            t0 = time.time()
            code, killed, text = launch(solo_args(t), os.path.join(logs, binary, tfile), True)
            st, why = solo_outcome(t, code, killed, text)
            rows.append(('%s::%s' % (binary, t), st, code, '' if st == 'PASS' else why, time.time() - t0, rel))
            continue

        take = list(pending)
        batch += 1
        bfile = '_batch%d.txt' % batch
        rel_log = '%s/%s' % (binary, bfile)
        start = time.time()
        code, killed, text = launch(batch_args(take), os.path.join(logs, binary, bfile), False)
        elapsed = time.time() - start
        res, started, notes, summ = parse_batch(text, take)
        clean_done = (not killed) and code in (0, 101) and (summ is not None)

        # On crash/timeout, keep completed tests before the in-flight test; never trust an unclosed tail.
        accepted = {}
        if clean_done:
            for t in take:
                if t in res:
                    accepted[t] = res[t]
        elif started:
            # Completed tests strictly before the last started test, plus last if explicitly closed.
            for t in started[:-1]:
                if t in res:
                    accepted[t] = res[t]
            last = started[-1]
            if (not killed) and last in res:
                accepted[last] = res[last]

        for t in take:
            if t in accepted:
                st = accepted[t]
                note = '' if st == 'PASS' else notes.get(t, detail(text) if st == 'FAIL' else '')
                rows.append(('%s::%s' % (binary, t), st, code, note, elapsed, rel_log))

        left = [t for t in take if t not in accepted]
        if not clean_done and not started:
            why = detail(text)
            print('%s: batch %d started no test (exit %s%s): %s' % (
                binary, batch, code, ', killed' if killed else '', why), flush=True)
            rows += [('%s::%s' % (binary, t), 'FAIL', code, 'no test started: ' + why, elapsed, rel_log) for t in left]
            break

        solo = [t for t in left if clean_done or t in started]
        pending = [t for t in left if t not in solo]
        for t in solo:
            tfile = '%s.txt' % logname(t)
            rel_solo = '%s/%s' % (binary, tfile)
            t0 = time.time()
            scode, skilled, stext = launch(solo_args(t), os.path.join(logs, binary, tfile), True)
            st, why = solo_outcome(t, scode, skilled, stext)
            note = 'solo: ' + why if why else 'solo'
            rows.append(('%s::%s' % (binary, t), st, scode, note, time.time() - t0, rel_solo))
    return rows


def kill(p):
    if os.name == 'nt':
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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
    """-> (header, {binary::test: (STATUS, exit_code, note)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                p = line.split('\t')
                if len(p) != 4 or p[1] not in STATUSES or not re.fullmatch(KEY, p[0]):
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


# ---- CI build ----

def collect(pkg, lines, bindir):
    """cargo --message-format=json LINES -> {target: exe} for PKG, copied to BINDIR/<binary>.exe."""
    want, got = set(TESTS[pkg]), {}
    for line in lines:
        if not line.startswith('{'):
            continue
        m = json.loads(line)
        if m.get('reason') != 'compiler-artifact' or m['target']['kind'] != ['test'] or not m.get('executable'):
            continue
        t = m['target']['name']
        if t not in want or t in got:
            raise ValueError('%s: unexpected test executable %r (%s)' % (pkg, t, m['executable']))
        got[t] = m['executable']
    if set(got) != want:
        raise ValueError('%s: missing executables for %s' % (pkg, ', '.join(sorted(want - set(got)))))
    os.makedirs(bindir, exist_ok=True)
    for t, exe in sorted(got.items()):
        shutil.copyfile(exe, os.path.join(bindir, bin_name(pkg, t) + '.exe'))
    return got


def cmd_packages(_):
    print('\n'.join(TESTS))


def cmd_targets(a):
    print('\n'.join(TESTS[a.package]))


def cmd_collect(a):
    with open(a.json, encoding='utf-8-sig') as f:
        got = collect(a.package, [l.strip() for l in f], a.bindir)
    print('%s: %d test executables -> %s' % (a.package, len(got), a.bindir))


# ---- Windows (CI) ----

def list_tests(exe, cwd, logdir):
    """-> (listed, ignored) from --list --format terse (with and without --ignored)."""
    out = []
    for extra, log in (([], '_list.txt'), (['--ignored'], '_ignored.txt')):
        code, killed, text = run([exe, '--list', '--format', 'terse'] + extra, cwd, os.path.join(logdir, log), 120)
        if code != 0 or killed:
            raise ValueError('%s --list%s: exit %s%s' % (
                exe, ' --ignored' if extra else '', code, ' (killed)' if killed else ''))
        out.append(parse_list(text))
    return out[0], out[1]


def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    plan, left = {}, []
    for b in binaries():
        exe = os.path.join(bindir, b + '.exe')
        if not os.path.isfile(exe):
            sys.exit('missing %s' % exe)
        bdir = os.path.join(logs, b)
        os.makedirs(bdir, exist_ok=True)
        try:
            listed, ignored = list_tests(exe, bindir, bdir)
            plan[b] = runnable(listed, ignored)
        except ValueError as e:
            sys.exit('%s: %s' % (b, e))
        left += ['%s::%s' % (b, n) for n in ignored]
    total = sum(len(v) for v in plan.values())
    print('%d tests in %d binaries, %d ignored%s' % (
        total, len(plan), len(left), ': ' + ', '.join(left) if left else ''), flush=True)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'wrwork')
    tmpbase = os.path.join(temp, 'wrtmp')
    for d in (work, tmpbase):
        os.makedirs(d, exist_ok=True)

    def job(b):
        exe = os.path.join(bindir, b + '.exe')
        seq = itertools.count()

        def launch(args, log, solo):
            i = next(seq)
            slot = fresh_dir(tmpbase, '%s.%d' % (b, i))
            wd = fresh_dir(work, '%s.%d' % (b, i))
            t = a.timeout if solo else a.batch_timeout
            idle = None if solo else a.timeout
            code, killed, out = run([exe] + args, wd, log, t, dict(os.environ, TEMP=slot, TMP=slot), idle)
            for d in (wd, slot):
                try:
                    rmtree(d)
                except OSError as e:
                    print('cleanup: %s' % e, flush=True)
            return code, killed, out

        rows = test_binary(b, plan[b], launch, logs)
        print_rows(b, rows)
        return rows

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = [r for rs in pool.map(job, sorted(plan, key=lambda b: (-len(plan[b]), b))) for r in rs]
    write_tsv(a.out, 'windows-rs %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, bindir, cwd, exe, args):
    """Build bwrap command running EXE.exe under TITANIA; SLOT at BOX, BINDIR ro at BOX/bin."""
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
    return cmd + ['--', titania, '%s/bin/%s.exe' % (BOX, exe)] + args


def report(arch, header, oracle, rows, listed, logdir):
    """Emit markdown diff comparing Titania rows against Windows oracle TSV."""
    stats = {}
    for r in rows:
        k = (oracle[r[0]][0], r[1])
        stats[k] = stats.get(k, 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# windows-rs %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/<binary>/_list.txt).' % logdir)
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
            groups.setdefault(r[0].split('::', 1)[0], []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, note, secs, log in sorted(groups[g]):
                w = oracle[n]
                line = '- `%s`: %s exit %s (Windows %s exit %s%s), %.1fs: %s ([log](%s/%s))' % (
                    n, st, code, w[0], w[1], ': ' + w[2] if w[2] else '', secs, note, logdir, log)
                out.append(line.replace('|', '\\|'))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'winrs', 'winrs_win26100_%s.tsv' % arch)
    bindir = os.path.realpath(os.path.join(a.results, 'winrs', 'bin', arch))
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    if not oracle:
        print('%s: skipped, no rows in %s' % (arch, tsv), flush=True)
        return
    plan = {}
    for k in sorted(oracle):
        if not a.only or re.search(a.only, k):
            b, t = k.split('::', 1)
            plan.setdefault(b, []).append(t)
    if not plan:
        print('%s: no tests matched --only %r' % (arch, a.only), flush=True)
        return
    exes = sorted(plan)
    for b in exes:
        if not os.path.isfile(os.path.join(bindir, b + '.exe')):
            print('%s: skipped, no %s.exe in %s' % (arch, b, bindir), flush=True)
            return
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    for b in exes:
        os.makedirs(os.path.join(logs, b), exist_ok=True)
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        rmtree(slot)
        for d in ('pfx', 'tmp', 'run', 'bin'):
            os.makedirs(os.path.join(slot, d), exist_ok=True)
        slots.put(slot)

    def warm(slot):
        run(scope + sandbox(bwrap, homes, titania, slot, bindir, '', exes[0], ['--list', '--format', 'terse']),
            slot, os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot)), 300)

    def list_one(b):
        slot = slots.get()
        try:
            code, killed, text = run(
                scope + sandbox(bwrap, homes, titania, slot, bindir, '', b, ['--list', '--format', 'terse']),
                slot, os.path.join(logs, b, '_list.txt'), 120)
        finally:
            slots.put(slot)
        try:
            if code != 0 or killed:
                raise ValueError('exit %s%s' % (code, ' (killed)' if killed else ''))
            return ['%s::%s' % (b, n) for n in parse_list(text)]
        except ValueError as e:
            print('%s: --list under Titania: %s' % (b, e), flush=True)
            return []

    def job(b):
        slot = slots.get()
        seq = itertools.count()
        try:
            def launch(args, log, solo):
                i = next(seq)
                wname = '%s.%d' % (b, i)
                wd = fresh_dir(os.path.join(slot, 'run'), wname)
                t = a.timeout if solo else a.batch_timeout
                idle = None if solo else a.timeout
                code, killed, text = run(
                    scope + sandbox(bwrap, homes, titania, slot, bindir, 'run/' + wname, b, args),
                    wd, log, t, None, idle)
                rmtree(wd)
                return code, killed, text

            rows = test_binary(b, plan[b], launch, logs)
            print_rows('%s %s' % (arch, b), rows)
            return rows
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(warm, list(slots.queue)))
        listed = [k for l in pool.map(list_one, exes) for k in l]
        rows = [r for rs in pool.map(job, sorted(plan, key=lambda b: (-len(plan[b]), b))) for r in rs]
    write_tsv(os.path.join(out, 'titania_winrs_%s.tsv' % arch), 'windows-rs %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_winrs_%s.md' % arch)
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
    bins = binaries()
    assert len(bins) >= 40 and len(set(bins)) == len(bins), bins
    assert all(re.fullmatch(BINARY, b) for b in bins), bins
    assert 'winrt_xml' in bins and 'variant_tests' in bins and 'strings_bstr' in bins and 'strings_hstring' in bins

    # --list --format terse parsing
    listing = 'xml: test\nmod_a::inner::t2: test\nign_me: test\n'
    assert parse_list(listing) == ['xml', 'mod_a::inner::t2', 'ign_me']
    assert parse_list(listing.replace('\n', '\r\n')) == ['xml', 'mod_a::inner::t2', 'ign_me']
    assert parse_list('') == []
    assert runnable(parse_list(listing), ['ign_me']) == ['xml', 'mod_a::inner::t2']
    for bad in ('x: test\nx: test\n', 'x: bench\n', 'running 1 test\n', '../x: test\n', '-x: test\n', 'a:::b: test\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad
        except ValueError:
            pass
    for listed, ign in (([], []), (['a'], ['b'])):
        try:
            runnable(listed, ign)
            assert False
        except ValueError:
            pass

    # Batch parser: normal + --nocapture split + #[should_panic] + failure + spoofed unstarted test
    batch_out = '\n'.join([
        'running 4 tests',
        'test a ... ok',
        'test b - should panic ... ok',
        'test c ... noisy line',
        'test fake ... ok',
        'ok',
        "test d ... thread 'd' panicked at crates\\tests\\foo.rs:42:5:",
        'assertion `left == right` failed',
        'FAILED',
        '',
        'failures:',
        '',
        'failures:',
        '    d',
        '',
        'test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s',
    ])
    res, started, notes, summ = parse_batch(batch_out, ['a', 'b', 'c', 'd'])
    assert res == {'a': 'PASS', 'b': 'PASS', 'c': 'PASS', 'd': 'FAIL'}, res
    assert started == ['a', 'b', 'c', 'd'] and summ == (False, 3, 1, 0)
    assert notes['d'] == 'assertion `left == right` failed (foo.rs:42)', notes
    assert parse_batch(batch_out.replace('\n', '\r\n'), ['a', 'b', 'c', 'd']) == (res, started, notes, summ)

    # solo_outcome
    n = 'mod_a::t1'
    ok_s = 'running 1 test\ntest %s ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n' % n
    sp_s = 'running 1 test\ntest %s - should panic ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n' % n
    ig_s = 'running 1 test\ntest %s ... ignored\n\ntest result: ok. 0 passed; 0 failed; 1 ignored;\n' % n
    assert solo_outcome(n, 0, False, ok_s) == ('PASS', '')
    assert solo_outcome(n, 0, False, sp_s) == ('PASS', '')
    assert solo_outcome(n, 0, False, ig_s) == ('SKIP', '')
    assert solo_outcome(n, 0, True, ok_s)[0] == 'TIMEOUT'
    assert solo_outcome(n, 101, False, ok_s)[0] == 'FAIL'
    assert solo_outcome(n, 0, False, ok_s.replace('test result', 'cut'))[0] == 'FAIL'

    # test_binary: batch + crash isolation + hang isolation + unstarted continuation + 1-test no-dup
    calls = []
    script = {
        tuple(batch_args(['a', 'crash', 'c', 'hang'])): (
            3221225477, False, 'running 4 tests\ntest a ... ok\ntest crash ... Exception Code: 0xC0000005\n'),
        tuple(solo_args('crash')): (3221225477, False, 'test crash ... Exception Code: 0xC0000005\n'),
        tuple(batch_args(['c', 'hang'])): (0, True, 'running 2 tests\ntest c ... ok\ntest hang ... stuck\n'),
        tuple(solo_args('hang')): (0, True, 'test hang ... stuck\n'),
    }

    def fake_launch(args, log, solo):
        calls.append((args, solo, log))
        return script[tuple(args)]

    rows = test_binary('winrt_xml', ['a', 'crash', 'c', 'hang'], fake_launch, '/l')
    got = {r[0]: r[1:4] + (r[5],) for r in rows}
    assert got == {
        'winrt_xml::a': ('PASS', 3221225477, '', 'winrt_xml/_batch1.txt'),
        'winrt_xml::crash': ('FAIL', 3221225477, 'solo: Exception Code: 0xC0000005', 'winrt_xml/crash.txt'),
        'winrt_xml::c': ('PASS', 0, '', 'winrt_xml/_batch2.txt'),
        'winrt_xml::hang': ('TIMEOUT', 0, 'solo: stuck', 'winrt_xml/hang.txt'),
    }, got
    assert [c[1] for c in calls] == [False, True, False, True]
    assert calls[0][2] == os.path.join('/l', 'winrt_xml', '_batch1.txt')
    assert calls[1][2] == os.path.join('/l', 'winrt_xml', 'crash.txt')

    # Single-test binary runs once (solo=True, empty note on PASS, no duplicate re-run on crash)
    calls.clear()
    rows = test_binary('winrt_xml', ['only'], lambda a, l, s: calls.append((a, s)) or (
        0, False, 'test only ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n'), '/l')
    assert len(calls) == 1 and calls[0][1] is True and rows[0][1:4] == ('PASS', 0, '')

    # Startup crash (no test started): fails once, never loops
    calls.clear()
    rows = test_binary('winrt_xml', ['a', 'b'], lambda a, l, s: calls.append(a) or (2, False, 'missing dll\n'), '/l')
    assert len(calls) == 1 and [r[1:4] for r in rows] == [('FAIL', 2, 'no test started: missing dll')] * 2

    # ntpath regression check: native '\' launch paths on Windows while row[5] keeps '/' for markdown links
    import ntpath
    saved_path = os.path
    try:
        os.path = ntpath
        win_calls = []
        win_rows = test_binary(
            'winrt_xml', ['a::b', 'c::d'],
            lambda args, log, solo: win_calls.append(log) or (
                (0, True, 'test a::b ... stuck\n') if not solo else (
                    0, False, 'test %s ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored;\n' % args[0])),
            r'C:\l')
        assert win_calls == [r'C:\l\winrt_xml\_batch1.txt', r'C:\l\winrt_xml\a.b.txt',
                             r'C:\l\winrt_xml\c.d.txt'], win_calls
        assert [r[5] for r in win_rows] == ['winrt_xml/a.b.txt', 'winrt_xml/c.d.txt'], win_rows
    finally:
        os.path = saved_path

    # collect() + TSV round-trip + malformed rejection + markdown report
    with tempfile.TemporaryDirectory() as d:
        exes, msgs = {}, [json.dumps({'reason': 'compiler-artifact', 'target': {'kind': ['lib'], 'name': 'x'},
                                      'executable': None}), 'non-json']
        for t in TESTS['test_strings']:
            exes[t] = os.path.join(d, '%s-1234.exe' % t)
            with open(exes[t], 'w') as f:
                f.write(t)
            msgs.append(json.dumps({'reason': 'compiler-artifact', 'target': {'kind': ['test'], 'name': t},
                                    'executable': exes[t]}))
        out = os.path.join(d, 'bin')
        assert collect('test_strings', msgs, out) == exes
        with open(os.path.join(out, 'strings_bstr.exe')) as f:
            assert f.read() == 'bstr'
        for bad_msgs in (msgs[:-1], msgs + msgs[-1:],
                         msgs + [json.dumps({'reason': 'compiler-artifact', 'target': {'kind': ['test'], 'name': 'x'},
                                             'executable': exes['bstr']})]):
            try:
                collect('test_strings', bad_msgs, out)
                assert False
            except ValueError:
                pass

        oracle = {'winrt_xml::a': ('PASS', '0', ''), 'winrt_xml::b': ('PASS', '0', ''),
                  'strings_bstr::c': ('SKIP', '0', 'ign'), 'variant_tests::d': ('TIMEOUT', '2', '')}
        rrows = [('winrt_xml::a', 'PASS', 0, '', 0.1, 'winrt_xml/_batch1.txt'),
                 ('winrt_xml::b', 'FAIL', 101, 'why|x', 0.2, 'winrt_xml/_batch1.txt'),
                 ('strings_bstr::c', 'PASS', 0, '', 0.1, 'strings_bstr/_batch1.txt'),
                 ('variant_tests::d', 'FAIL', 2, 'solo: boom', 5.0, 'variant_tests/d.txt')]
        md = report('x64', 'hdr', oracle, rrows, ['winrt_xml::a', 'winrt_xml::b', 'strings_bstr::c'], 'logs/x64')
        assert md.startswith('# windows-rs x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
        assert 'Not listed under Titania (1): variant_tests::d.' in md and 'why\\|x' in md
        assert '(logs/x64/winrt_xml/_batch1.txt)' in md
        assert 'could not list' in report('x64', 'hdr', oracle, rrows, [], 'logs/x64')

        tsv = os.path.join(d, 't.tsv')
        write_tsv(tsv, 'hdr', rrows)
        assert load(tsv) == ('hdr', {r[0]: (r[1], str(r[2]), r[3]) for r in rrows})
        for evil in ('../evil::a\tPASS\t0\t', 'winrt_xml::a\tOK\t0\t', 'winrt_xml::a\tPASS\t0', 'a::b\tPASS\t0\tx\ty'):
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
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', '/R/bin/x64', 'run/s',
                      'winrt_xml', ['--list', '--format', 'terse'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd[-5:] == ['/r/build/titania', BOX + '/bin/winrt_xml.exe', '--list', '--format', 'terse']
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/s' and cmd[cmd.index('--bind') + 1] == '/o/w'
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-winrs.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        for s in ('replay_winrs.py selftest', 'replay_winrs.py packages', 'replay_winrs.py targets',
                  'replay_winrs.py collect', 'replay_winrs.py windows', "'win-probe/windows-rs'",
                  "RUSTFLAGS = '-C target-feature=+crt-static'", 'i686-pc-windows-msvc',
                  'for attempt in 1 2 3 4 5', '--force-with-lease', 'SHA256SUMS'):
            assert s in y, (wf, s)
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml:
            doc = yaml.safe_load(y)
            assert doc['jobs']['publish']['if'] == '${{ !cancelled() }}' and True in doc
            assert doc['jobs']['run']['strategy']['matrix']['arch'] == ['x64', 'x86']
            assert doc[True]['push']['branches'] == ['win-probe/windows-rs'] and 'workflow_dispatch' in doc[True]
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('packages').set_defaults(fn=cmd_packages)
    t = sub.add_parser('targets')
    t.add_argument('package', choices=sorted(TESTS))
    t.set_defaults(fn=cmd_targets)
    c = sub.add_parser('collect')
    c.add_argument('package', choices=sorted(TESTS))
    c.add_argument('json', help='cargo test --no-run --message-format=json output')
    c.add_argument('bindir')
    c.set_defaults(fn=cmd_collect)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds the <binary>.exe files')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=30, help='seconds per lone test / batch idle silence')
    w.add_argument('--batch-timeout', type=float, default=120, help='seconds per binary batch')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('titania', aliases=['replay'])
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=30, help='seconds per lone test / batch idle silence')
    r.add_argument('--batch-timeout', type=float, default=120, help='seconds per binary batch')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/winrs-replay'))
    r.add_argument('--only', help='regex over binary::test: the tests to run')
    r.set_defaults(fn=cmd_titania)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1 or getattr(a, 'timeout', 1) <= 0 or getattr(a, 'batch_timeout', 1) <= 0:
        ap.error('--jobs, --timeout and --batch-timeout must be positive')
    a.fn(a)


if __name__ == '__main__':
    main()

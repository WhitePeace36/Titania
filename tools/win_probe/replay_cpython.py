#!/usr/bin/env python3
"""CPython's own Win32 OS-layer regression tests (test_ntpath, test_os, test_winreg, test_mmap, test_subprocess,
test_socket, test_ctypes, test_select, test_selectors, test_threading, test_multiprocessing_spawn's process tests and
the OS-facing test_asyncio modules) on the official CPython embeddable build as a Windows oracle (Blueprint #17).

  replay_cpython.py payload EMBED MSI OUT
      the self-contained runtime: from EMBED (python-<ver>-embed-<arch>.zip, extracted) python.exe, the DLL, the
      stdlib zip, the VC runtime and the extension modules the tests use; from MSI (the same release's test.msi,
      extracted) the test extension modules and the Lib/test files the selected tests import or read; a ._pth that
      adds Lib; cpython_runner.py (it runs inside that Python)
  replay_cpython.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 120]
      CI on windows-latest: precompiles Lib (compileall; tests then run with -B), lists the tests of MODULES
      (cpython_runner.py list), then runs each test class in chunks of at most CHUNK methods, one process per
      chunk from a fresh working directory, -j at a time, each worker with its own TEMP/TMP
  replay_cpython.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 120] [--out DIR] [--only REGEX]
      the same payload from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each chunk in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network namespaces), each
      worker with its own prefix (and so its own TEMP), HOME and XDG_RUNTIME_DIR. Writes DIR/titania_cpython_<arch>.tsv,
      DIR/diff_cpython_<arch>.md and DIR/logs/<arch>/<module>.<Class>.<n>.txt
  replay_cpython.py selftest

Resources as regrtest -u subprocess: no network, urlfetch, cpu, walltime, largefile or console tests; _ssl, _hashlib,
sqlite and Tk are not shipped, so what needs them skips on both sides.

TSV rows: module.Class.method<TAB>STATUS<TAB>detail, sorted. STATUS: PASS (also an expected failure), SKIP (detail:
the reason), FAIL / ERROR (detail: the exception type and its WinError/errno, never the message: it holds temp paths),
TIMEOUT (the chunk was killed after --timeout before the test ended), CRASH (the process ended, no result: detail
rc=<exit code>). A failed or skipped setUpModule/setUpClass gives its status to each test it kept from running; a
failed tearDownClass/tearDownModule and a crash or hang after the last test get rows of their own:
module.Class.tearDownClass, module.Class.tearDownModule, module.Class.exit. Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD cpython | tar -x -C R
(RESULTS is R: R/cpython/cpython_win26100_<arch>.tsv, R/cpython/bin/<arch>/python.exe).
"""
import argparse, glob, os, platform, queue, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
MODULES = (
    'test.test_ntpath',             # GetFullPathNameW, GetFinalPathNameByHandleW (realpath), drives, UNC, junctions
    'test.test_os',                 # stat/lstat, symlinks/junctions, scandir, utime, rename/replace, pipes, dup2, urandom
    'test.test_winreg',             # RegCreateKeyEx, RegSetValueEx/RegQueryValueEx, enumeration, WOW64 views
    'test.test_mmap',               # CreateFileMappingW, MapViewOfFile, tagnames, resize, ACCESS_COPY
    'test.test_subprocess',         # CreateProcessW, pipes, handle inheritance, STARTUPINFO, exit codes, argv quoting
    'test.test_socket',             # Winsock2 loopback TCP/UDP/IPv6, non-blocking, socketpair, ioctl, share
    'test.test_ctypes',             # windll/oledll, stdcall/cdecl, GetLastError, callbacks, struct layout
    'test.test_select', 'test.test_selectors',      # select() on sockets and pipes
    'test.test_threading',          # threads, locks, events, conditions, TLS, interrupt_main
    'test.test_multiprocessing_spawn.test_processes',   # spawn, pipes, named pipes, semaphores, shared memory
    # IOCP (ProactorEventLoop), overlapped pipes, subprocesses, sockets; mocked loop internals are left out
    'test.test_asyncio.test_events', 'test.test_asyncio.test_windows_events', 'test.test_asyncio.test_windows_utils',
    'test.test_asyncio.test_subprocess', 'test.test_asyncio.test_sock_lowlevel', 'test.test_asyncio.test_streams',
    'test.test_asyncio.test_sendfile', 'test.test_asyncio.test_server',
)
# from the embeddable zip, beside python.exe (python3XX.dll and python3XX.zip are added by the ._pth's name)
EMBED_KEEP = ('python.exe', 'python3.dll', 'vcruntime140*.dll', 'LICENSE.txt', '_socket.pyd', 'select.pyd',
              '_multiprocessing.pyd', '_overlapped.pyd', '_asyncio.pyd', '_ctypes.pyd', 'libffi-8.dll', '_queue.pyd',
              'unicodedata.pyd', '_wmi.pyd')    # unicodedata: the idna codec (getaddrinfo); _wmi: platform
TEST_PYDS = ('_testcapi.pyd', '_testinternalcapi.pyd', '_testlimitedcapi.pyd', '_testbuffer.pyd', '_ctypes_test.pyd')
# Lib/test files the MODULES import (test.support's closure) or read, beside the MODULES themselves
LIB_KEEP = ('__init__.py', 'support/*.py', 'support/*/*.py', 'lock_tests.py', 'mapping_tests.py',
            'test_genericpath.py', 'win_console_handler.py', 'subprocessdata/*', '_test_multiprocessing.py', 'mp_*.py',
            'test_multiprocessing_spawn/__init__.py', 'test_asyncio/__init__.py', 'test_asyncio/utils.py',
            'test_asyncio/functional.py', 'test_asyncio/echo*.py',
            'certdata/ssl_cert.pem', 'certdata/ssl_key.pem', 'certdata/keycert3.pem', 'certdata/pycacert.pem')
# (test_asyncio/utils.py checks those four exist when imported)
CHUNK = 40          # methods per process at most: a slow class spreads over workers, a crash takes fewer tests along
STATUSES = ['PASS', 'SKIP', 'FAIL', 'ERROR', 'TIMEOUT', 'CRASH']
RANK = {'PASS': 0, 'SKIP': 1, 'FAIL': 2, 'ERROR': 3, 'CRASH': 4, 'TIMEOUT': 5}     # chunks' rows merge to the worst
EXTRA = ('exit', 'tearDownClass', 'tearDownModule')   # rows of their own (test methods all start with "test")
FIXTURES = ('import', 'setUpModule', 'setUpClass') + EXTRA[1:]
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/cp'     # a worker's directory inside the sandbox
IDENT = r'[A-Za-z_]\w*'
KEY = r'%s(?:\.%s){2,}' % (IDENT, IDENT)    # module.Class.method: a module path, a log name, an argv word
RESULT = 'cpython_result.txt'
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented|Windows fatal exception|Fatal Python error|'
                   r'Segmentation fault|Traceback \(most recent call last\)).*$', re.M | re.I)


def parse_list(text):
    """cpython_runner.py list's output -> sorted [(module, Class, method)]"""
    rows = []
    for l in text.splitlines():
        p = l.split('\t')
        if len(p) != 3 or not re.fullmatch(KEY, '.'.join(p)) or not re.fullmatch(IDENT, p[1]) or p[2] in EXTRA:
            raise ValueError('bad test list line %r' % l)
        rows.append(tuple(p))
    if not rows or len(set(rows)) != len(rows):
        raise ValueError('test list: %d tests, %d distinct' % (len(rows), len(set(rows))))
    return sorted(rows)


def split_key(k):
    m, c, t = k.rsplit('.', 2)
    return m, c, t


def chunks(tests):
    """[(module, Class, method)] -> [(module, Class, [methods])]: each class in runs of at most CHUNK"""
    by = {}
    for m, c, t in sorted(tests):
        by.setdefault((m, c), []).append(t)
    return [(m, c, ts[i:i + CHUNK]) for (m, c), ts in sorted(by.items()) for i in range(0, len(ts), CHUNK)]


def outcome(job, res, code, timed_out):
    """one chunk's rows [(key, STATUS, detail)] from its result file RES, exit CODE and whether it was killed"""
    m, c, methods = job
    pre = '%s.%s.' % (m, c)
    got, first, after, done = {}, None, [], False
    for l in res.splitlines():
        p = l.split('\t')
        if p[0] == 'R' and len(p) == 4 and p[2] in RANK and p[1].startswith(pre) and p[1][len(pre):] in methods:
            got[p[1]] = (p[2], p[3])
        elif p[0] == 'C' and len(p) == 4 and p[1] in RANK and p[2] in FIXTURES:
            if p[2] in EXTRA:
                after.append((pre + p[2], p[1], p[3]))
            elif first is None:
                first = (p[1], '%s: %s' % (p[2], p[3]))
        elif p == ['D']:
            done = True
    ended = 'TIMEOUT' if timed_out else 'CRASH' if not done or code else None
    why = 'timeout' if timed_out else 'rc=%s' % code
    rows = []
    for t in methods:
        k = pre + t
        if k in got:
            rows.append((k,) + got[k])
        elif first:
            rows.append((k,) + first)
        else:
            rows.append((k, ended or 'ERROR', why if ended else 'not run'))
    if ended and len(got) == len(methods):     # every test ended, the process did not
        rows.append((pre + 'exit', ended, why))
    return rows + after


def merge(rows):
    out = {}
    for k, st, d in rows:
        if k not in out or RANK[st] > RANK[out[k][0]]:
            out[k] = (st, d)
    return sorted((k,) + v for k, v in out.items())


def detail(text):
    """a crash's cause in a chunk's log: the first fatal-error line, else the last line"""
    m = CAUSE.search(text)
    if m:
        return m.group(0).strip()[:200]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:200] if lines else '(no output)'


def kill(p):
    if os.name == 'nt':     # the test and every child it started (multiprocessing, subprocess)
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


def read(path):
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            return f.read(4 << 20)
    except FileNotFoundError:
        return ''


def rmtree(path):
    """shutil.rmtree for what a crashed or killed test left: 0555 dirs and read-only files (on Windows the
    read-only attribute) are made writable on the first error; symlinks and NTFS junctions (test_os, test_ntpath)
    are removed, never followed (a prefix's dosdevices link to /)"""
    def is_link(p):
        return os.path.islink(p) or getattr(os.path, 'isjunction', lambda _: False)(p)

    def writable(p):
        if not is_link(p):
            os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)
        elif os.chmod in os.supports_follow_symlinks:   # Windows 3.13+: a read-only link itself, never its target
            os.chmod(p, 0o600, follow_symlinks=False)

    def retry(fn, p, _):
        if not os.path.lexists(p):
            return
        if p != path:       # unlinking needs a writable parent; never touch the parent of PATH itself
            writable(os.path.dirname(p))
        writable(p)
        if os.path.isdir(p) and not is_link(p):     # unlistable or not empty: all of it, then again
            for root, dirs, files in os.walk(p):    # top-down: a dir is made listable before os.walk enters it
                for x in dirs + files:
                    writable(os.path.join(root, x))
                dirs[:] = [x for x in dirs if not is_link(os.path.join(root, x))]  # os.walk enters junctions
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
    """-> (header, {module.Class.method: (STATUS, detail)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                p = line.split('\t')
                if len(p) != 3 or p[1] not in STATUSES or not re.fullmatch(KEY, p[0]):     # a module path, an argv word
                    raise ValueError('%s: bad row %r' % (path, line))
                rows[p[0]] = (p[1], p[2])
    return header, rows


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


def run_chunks(jobs, launch, slots, logs, timeout):
    """runs each chunk with LAUNCH(slot, workdir name, argv) -> (cmd, host workdir, env) -> sorted merged rows"""
    def one(ij):
        i, job = ij
        m, c, methods = job
        slot = slots.get()
        try:
            start = time.time()
            cmd, wd, env = launch(slot, '%s.%s.%d' % (m, c, i), ['run', RESULT, m, c] + methods)
            log = os.path.join(logs, '%s.%s.%d.txt' % (m, c, i))
            code, timed_out, text = run(cmd, wd, log, timeout, env)
            rows = outcome(job, read(os.path.join(wd, RESULT)), code, timed_out)
            try:
                rmtree(wd)
            except OSError as e:    # a file still held open: only disk space, the next chunk's names differ
                print('cleanup: %s' % e, flush=True)
            bad = [r for r in rows if r[1] in ('TIMEOUT', 'CRASH')]
            if bad:
                print('%s %s.%s #%d (%d tests, exit %s, %.1fs): %s' % (bad[0][1], m, c, i, len(methods), code,
                                                                       time.time() - start, detail(text)), flush=True)
            return rows
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(len(slots.queue)) as pool:
        return merge([r for rows in pool.map(one, enumerate(jobs)) for r in rows])


# ---- payload ----

def cmd_payload(a):
    embed, msi, out = (os.path.abspath(p) for p in (a.embed, a.msi, a.out))
    pth = glob.glob(os.path.join(embed, 'python3*._pth'))
    if len(pth) != 1:
        sys.exit('%s: expected one python3XX._pth, found %s' % (embed, pth))
    stem = os.path.basename(pth[0])[:-len('._pth')]     # python313
    rmtree(out)
    os.makedirs(out)

    def take(src_dir, pattern, dst_dir):
        hits = [p for p in glob.glob(os.path.join(src_dir, pattern)) if os.path.isfile(p)]
        if not hits:
            sys.exit('%s: nothing matches %s' % (src_dir, pattern))
        for p in hits:
            d = os.path.join(dst_dir, os.path.relpath(os.path.dirname(p), src_dir))
            os.makedirs(d, exist_ok=True)
            shutil.copy2(p, d)

    for pattern in EMBED_KEEP + (stem + '.dll', stem + '.zip'):
        take(embed, pattern, out)
    # an administrative install (msiexec /a) or msiextract: TARGETDIR\Lib\test and TARGETDIR\DLLs
    found = glob.glob(os.path.join(msi, '**', 'test', 'support', '__init__.py'), recursive=True)
    if len(found) != 1:
        sys.exit('%s: expected one Lib/test/support, found %s' % (msi, found))
    lib = os.path.dirname(os.path.dirname(found[0]))
    for n in TEST_PYDS:
        hits = glob.glob(os.path.join(msi, '**', n), recursive=True)
        if len(hits) != 1:
            sys.exit('%s: expected one %s, found %s' % (msi, n, hits))
        shutil.copy2(hits[0], out)
    for m in MODULES:
        rel = m.split('.', 1)[1].replace('.', '/')
        take(lib, rel + '.py' if os.path.isfile(os.path.join(lib, rel + '.py')) else rel + '/*.py',
             os.path.join(out, 'Lib', 'test'))
    for pattern in LIB_KEEP:
        take(lib, pattern, os.path.join(out, 'Lib', 'test'))
    shutil.copy2(os.path.join(HERE, 'cpython_runner.py'), out)
    # the embeddable build's ._pth is its whole sys.path (no site, environment or registry): add Lib for test
    with open(os.path.join(out, stem + '._pth'), 'w', encoding='utf-8', newline='\r\n') as f:
        f.write('%s.zip\n.\nLib\n' % stem)
    n = sum(len(fs) for _, _, fs in os.walk(out))
    mb = sum(os.path.getsize(os.path.join(r, x)) for r, _, fs in os.walk(out) for x in fs) / 1e6
    print('%s: %d files, %.1f MB' % (out, n, mb))


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    py = os.path.join(bindir, 'python.exe')
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'cpwork')
    # bytecode once, beside the sources (children inherit -B and read it)
    code, timed_out, text = run([py, '-m', 'compileall', '-q', 'Lib', 'cpython_runner.py'], bindir,
                                os.path.join(logs, '_compileall.txt'), 600)
    if code or timed_out:
        sys.exit('compileall: exit %s%s\n%s' % (code, ' (timeout)' if timed_out else '', text[-4000:]))
    wd = fresh_workdir(work, '_list')
    code, timed_out, text = run([py, '-B', '-m', 'cpython_runner', 'list', RESULT] + list(MODULES), wd,
                                os.path.join(logs, '_list.txt'), 600)
    if code or timed_out:
        sys.exit('cpython_runner list: exit %s%s\n%s' % (code, ' (timeout)' if timed_out else '', text[-4000:]))
    tests = parse_list(read(os.path.join(wd, RESULT)))
    jobs = chunks(tests)
    print('%d tests in %d chunks' % (len(tests), len(jobs)), flush=True)
    slots = queue.Queue()      # one TEMP per worker: temp names never race, what a killed chunk leaves goes with it
    for i in range(a.jobs):
        slots.put(fresh_workdir(os.path.join(temp, 'cp'), 'w%d' % i))

    def launch(slot, name, args):
        try:
            rmtree(slot)    # the last chunk's temp files
        except OSError as e:    # still held open by a killed chunk's child: only disk space
            print('cleanup: %s' % e, flush=True)
        os.makedirs(slot, exist_ok=True)
        return [py, '-B', '-m', 'cpython_runner'] + args, fresh_workdir(work, name), dict(os.environ, TEMP=slot,
                                                                                          TMP=slot)

    rows = run_chunks(jobs, launch, slots, logs, a.timeout)
    write_tsv(a.out, 'CPython %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, cwd, args):
    """the bwrap command for one titania run of python.exe ARGS in CWD (relative to SLOT); SLOT, the worker's
    directory, is its HOME, XDG_RUNTIME_DIR and prefix parent, seen as BOX (short: Titania's sockets must fit
    sun_path)"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still
    # connects); the homes go behind a tmpfs, only Titania's directory and the worker's slot come back;
    # --unshare-net: loopback only (network tests are off: regrtest -u subprocess)
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc', '--tmpfs', '/tmp',
           '--tmpfs', '/run']
    for h in homes:
        cmd += ['--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir, '--bind', slot, BOX, '--unshare-pid', '--unshare-ipc', '--unshare-net',
            '--die-with-parent', '--new-session', '--chdir', os.path.join(BOX, cwd), '--clearenv',
            '--unsetenv', 'WAYLAND_DISPLAY']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, BOX + '/bin/python.exe'] + args


def report(arch, header, oracle, rows, listed, logdir):
    """the markdown diff; LISTED: the keys cpython_runner.py list printed under Titania"""
    mine = {r[0]: (r[1], r[2]) for r in rows}
    keys = sorted(set(oracle) | set(mine))
    absent = ('ABSENT', '-')     # a fixture or exit row on one side only
    cols = STATUSES + [absent[0]]
    stats = {}
    for k in keys:
        s = (oracle.get(k, absent)[0], mine.get(k, absent)[0])
        stats[s] = stats.get(s, 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# CPython %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d rows, %d with the same status, %d differ.' % (header, len(keys), same, len(keys) - same)]
    tests = [k for k in oracle if split_key(k)[2] not in EXTRA]
    missing = sorted(set(tests) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/_list.txt).' % logdir)
    elif missing:
        out.append('Not listed under Titania (%d): %s%s.' % (len(missing), ', '.join(missing[:20]),
                                                             ', ...' if len(missing) > 20 else ''))
    out += ['', '| Windows \\ Titania | ' + ' | '.join(cols) + ' |', '|---' * (len(cols) + 1) + '|']
    for w in cols:
        out.append('| %s | %s |' % (w, ' | '.join(str(stats.get((w, t), '')) for t in cols)))
    sections = [('Windows PASS, Titania not', lambda w, t: w == 'PASS' and t != 'PASS'),
                ('Titania PASS, Windows not', lambda w, t: w != 'PASS' and t == 'PASS'),
                ('Other status changes', lambda w, t: w != t and 'PASS' not in (w, t))]
    for title, pick in sections:
        sel = [k for k in keys if pick(oracle.get(k, absent)[0], mine.get(k, absent)[0])]
        if not sel:
            continue
        out += ['', '## %s (%d)' % (title, len(sel))]
        groups = {}
        for k in sel:   # by module and class
            groups.setdefault(k.rsplit('.', 1)[0], []).append(k)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for k in groups[g]:
                w, t = oracle.get(k, absent), mine.get(k, absent)
                out.append('- `%s`: %s %s (Windows %s %s)' % (k.rsplit('.', 1)[1], t[0], t[1].replace('|', '\\|'),
                                                            w[0], w[1].replace('|', '\\|')))
    out += ['', 'Logs: %s/<module>.<Class>.<chunk>.txt' % logdir]
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'cpython', 'cpython_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'cpython', 'bin', arch)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, titania, os.path.join(bindir, 'python.exe'), os.path.join(bindir, 'cpython_runner.py')):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    tests = [split_key(k) for k in sorted(oracle) if split_key(k)[2] not in EXTRA and (not a.only or re.search(a.only, k))]
    if not tests:
        print('%s: skipped, no tests in %s' % (arch, tsv), flush=True)
        return
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    os.makedirs(logs, exist_ok=True)
    # one slot per worker: our own directory, rebuilt each run (rmtree does not follow the prefix's symlinks)
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        rmtree(slot)
        shutil.copytree(bindir, os.path.join(slot, 'bin'), ignore=shutil.ignore_patterns('__pycache__'))
        for d in ('pfx', 'tmp', 'run'):
            os.makedirs(os.path.join(slot, d), exist_ok=True)
        slots.put(slot)

    def warm(slot):     # the worker's prefix and bytecode, outside any chunk's timeout (chunks run with -B)
        r = run(scope + sandbox(bwrap, homes, titania, slot, 'bin', ['-m', 'compileall', '-q', 'Lib',
                                                                     'cpython_runner.py']),
                slot, os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot)), 900)
        if r[0] or r[1]:
            print('%s: compileall under Titania: exit %s%s' % (slot, r[0], ' (timeout)' if r[1] else ''), flush=True)

    def launch(slot, name, args):
        wd = fresh_workdir(os.path.join(slot, 'run'), name)
        return scope + sandbox(bwrap, homes, titania, slot, 'run/' + name, ['-B', '-m', 'cpython_runner'] + args), \
            wd, None

    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(warm, list(slots.queue)))
    slot = slots.queue[0]
    wd = fresh_workdir(os.path.join(slot, 'run'), '_list')
    r = run(scope + sandbox(bwrap, homes, titania, slot, 'run/_list', ['-B', '-m', 'cpython_runner', 'list', RESULT] +
                            list(MODULES)), wd, os.path.join(logs, '_list.txt'), 900)
    try:
        listed = ['.'.join(t) for t in parse_list(read(os.path.join(wd, RESULT)))]
    except ValueError as e:
        print('%s: cpython_runner list under Titania: exit %s, %s' % (arch, r[0], e), flush=True)
        listed = []
    rows = run_chunks(chunks(tests), launch, slots, logs, a.timeout)
    write_tsv(os.path.join(out, 'titania_cpython_%s.tsv' % arch), 'CPython %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_cpython_%s.md' % arch)
    if a.only:      # a subset: compare only what ran (and the fixture rows of its classes)
        ran, classes = {'.'.join(t) for t in tests}, {t[:2] for t in tests}
        oracle = {k: v for k, v in oracle.items() if k in ran or split_key(k)[2] in EXTRA and split_key(k)[:2] in classes}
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


# ---- selftest ----

SELFTEST_MOD = '''
import os, sys, unittest
class A(unittest.TestCase):
    def test_pass(self): pass
    def test_fail(self): self.assertEqual(1, 2)
    def test_error(self): os.stat(os.path.join(os.getcwd(), 'no such file'))
    @unittest.skip('why\\tnot')
    def test_skip(self): pass
    @unittest.expectedFailure
    def test_xfail(self): self.fail()
    @unittest.expectedFailure
    def test_xpass(self): pass
    def test_sub(self):
        for i in range(3):
            with self.subTest(i=i):
                if i == 1: self.skipTest('one')
                if i == 2: self.fail()
    def test_sub_skip(self):
        with self.subTest(i=0):
            self.skipTest('s')
    def test_cleanup(self):
        self.addCleanup(lambda: 1 / 0)
        self.fail()
class B(unittest.TestCase):
    @classmethod
    def setUpClass(cls): raise unittest.SkipTest('no B')
    def test_a(self): pass
class C(unittest.TestCase):
    @classmethod
    def tearDownClass(cls): raise RuntimeError('x')
    def test_a(self): pass
class D(unittest.TestCase):
    def test_a(self): pass
    def test_b(self): os._exit(3)
    def test_c(self): pass
@unittest.skipIf(True, 'class skip')
class F(unittest.TestCase):
    def test_a(self): pass
'''


def selftest_runner(d):
    """cpython_runner.py itself under this Python, on SELFTEST_MOD (test.support: a stub)"""
    shutil.copy2(os.path.join(HERE, 'cpython_runner.py'), d)
    os.makedirs(os.path.join(d, 'test', 'support'))
    open(os.path.join(d, 'test', '__init__.py'), 'w').close()
    with open(os.path.join(d, 'test', 'support', '__init__.py'), 'w') as f:
        f.write('verbose = 1\nuse_resources = None\ndef suppress_msvcrt_asserts(v): pass\n')
    with open(os.path.join(d, 'cpst_mod.py'), 'w') as f:
        f.write(SELFTEST_MOD)
    runner = [sys.executable, '-B', os.path.join(d, 'cpython_runner.py')]
    res = os.path.join(d, 'res.txt')
    p = subprocess.run(runner + ['list', res, 'cpst_mod'], cwd=d, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    tests = parse_list(read(res))
    assert len(tests) == 15 and tests[0] == ('cpst_mod', 'A', 'test_cleanup'), tests
    p = subprocess.run(runner + ['list', res, 'cpst_nope'], cwd=d, capture_output=True, text=True)
    assert p.returncode != 0 and 'cpst_nope' in p.stderr, p.stderr
    got = {}
    for job in chunks(tests):
        p = subprocess.run(runner + ['run', res, job[0], job[1]] + job[2], cwd=d, capture_output=True, text=True)
        got.update({k: (s, x) for k, s, x in outcome(job, read(res), p.returncode, False)})
    want = {'A.test_pass': ('PASS', '-'), 'A.test_fail': ('FAIL', 'AssertionError'),
            'A.test_error': ('ERROR', 'FileNotFoundError [%s 2]' % ('WinError' if os.name == 'nt' else 'Errno')), 'A.test_skip': ('SKIP', 'why not'),
            'A.test_xfail': ('PASS', 'expected failure'), 'A.test_xpass': ('FAIL', 'unexpected success'),
            'A.test_sub': ('FAIL', 'AssertionError'), 'A.test_sub_skip': ('SKIP', 's'),
            'A.test_cleanup': ('ERROR', 'ZeroDivisionError'), 'B.test_a': ('SKIP', 'setUpClass: no B'),
            'C.test_a': ('PASS', '-'), 'C.tearDownClass': ('ERROR', 'RuntimeError'), 'D.test_a': ('PASS', '-'),
            'D.test_b': ('CRASH', 'rc=3'), 'D.test_c': ('CRASH', 'rc=3'),
            'F.test_a': ('SKIP', 'class skip')}
    assert got == {'cpst_mod.' + k: v for k, v in want.items()}, sorted(set(got.items()) ^ {('cpst_mod.' + k, v) for k, v in want.items()})
    p = subprocess.run(runner + ['run', res, 'cpst_gone', 'A', 'test_a'], cwd=d, capture_output=True, text=True)
    assert outcome(('cpst_gone', 'A', ['test_a']), read(res), p.returncode, False) == [
        ('cpst_gone.A.test_a', 'ERROR', 'import: ModuleNotFoundError')], read(res)


def cmd_selftest(_):
    assert len(set(MODULES)) == len(MODULES) and all(re.fullmatch(r'test(?:\.%s)+' % IDENT, m) for m in MODULES)
    t = [('test.test_os', 'StatTests', 'test_%03d' % i) for i in range(CHUNK + 1)] + [('test.test_mmap', 'M', 'test_a')]
    assert chunks(t) == [('test.test_mmap', 'M', ['test_a']), ('test.test_os', 'StatTests', [x[2] for x in t[:CHUNK]]),
                         ('test.test_os', 'StatTests', ['test_%03d' % CHUNK])]
    lst = 'test.test_os\tStatTests\ttest_stat\r\ntest.test_asyncio.test_events\tProactorEventLoopTests\ttest_x\n'
    assert parse_list(lst) == [('test.test_asyncio.test_events', 'ProactorEventLoopTests', 'test_x'),
                               ('test.test_os', 'StatTests', 'test_stat')]
    for bad in ('', 'a\tb\n', 'a\tb.c\td\n', '../x\tB\ttest_a\n', 'm\tC\texit\n', 'm\tC\ttest a\n',
                'm\tC\ttest_a\nm\tC\ttest_a\n', 'm\tC\ttest_a\textra\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad
        except ValueError:
            pass
    assert split_key('test.test_asyncio.test_events.P.test_x') == ('test.test_asyncio.test_events', 'P', 'test_x')
    job = ('m', 'C', ['test_a', 'test_b', 'test_c'])
    r = 'R\tm.C.test_a\tPASS\t-\nR\tm.C.test_b\tSKIP\twhy\n'
    assert outcome(job, r, 3221225477, False) == [('m.C.test_a', 'PASS', '-'), ('m.C.test_b', 'SKIP', 'why'),
                                                  ('m.C.test_c', 'CRASH', 'rc=3221225477')]
    assert outcome(job, r, None, True)[2] == ('m.C.test_c', 'TIMEOUT', 'timeout')
    assert outcome(job, r + 'D\n', 0, False)[2] == ('m.C.test_c', 'ERROR', 'not run')
    full = r + 'R\tm.C.test_c\tFAIL\tAssertionError\nC\tERROR\ttearDownModule\tOSError\n'
    assert outcome(job, full + 'D\n', 0, False) == [('m.C.test_a', 'PASS', '-'), ('m.C.test_b', 'SKIP', 'why'),
                                                     ('m.C.test_c', 'FAIL', 'AssertionError'),
                                                     ('m.C.tearDownModule', 'ERROR', 'OSError')]
    assert outcome(job, full, 0, False)[3] == ('m.C.exit', 'CRASH', 'rc=0')     # no "D": lost output, no pass
    assert outcome(job, full + 'D\n', None, True)[3] == ('m.C.exit', 'TIMEOUT', 'timeout')
    assert outcome(job, full + 'D\n', 1, False)[3] == ('m.C.exit', 'CRASH', 'rc=1')
    pre = 'C\tSKIP\tsetUpClass\tno gui\nC\tERROR\tsetUpModule\tlater\nD\n'
    assert [x[1:] for x in outcome(job, pre, 0, False)] == [('SKIP', 'setUpClass: no gui')] * 3
    assert outcome(job, 'C\tERROR\timport\tModuleNotFoundError\n', 1, False)[0] == (
        'm.C.test_a', 'ERROR', 'import: ModuleNotFoundError')
    # foreign or malformed lines count for nothing
    junk = 'R\tm.C.test_z\tPASS\t-\nR\tm.D.test_a\tPASS\t-\nR\tm.C.test_a\tWIN\t-\nC\tPASS\trm -rf\tx\nX\nD\textra\n'
    assert [x[1] for x in outcome(job, junk, 0, False)] == ['CRASH'] * 3
    assert merge([('k', 'PASS', '-'), ('k', 'ERROR', 'e'), ('k', 'SKIP', 's'), ('j', 'TIMEOUT', 't'),
                  ('j', 'CRASH', 'c')]) == [('j', 'TIMEOUT', 't'), ('k', 'ERROR', 'e')]
    assert detail('x\nWindows fatal exception: access violation\n\nCurrent thread') == \
        'Windows fatal exception: access violation'
    assert detail('a\nlast line\n\n') == 'last line' and detail('') == '(no output)'
    for good in ('test.test_os.StatTests.test_stat', 'test.test_asyncio.test_events.P.test_x', 'm.C.exit'):
        assert re.fullmatch(KEY, good), good
    for evil in ('m.C', '../x.C.t', 'm.C.t/x', 'm..C.t', 'm.C.t\\x', '-m.C.t', 'm.C.t x', 'm.C.t:x'):
        assert not re.fullmatch(KEY, evil), evil
    oracle = {'m.S.test_a': ('PASS', '-'), 'm.S.test_b': ('PASS', '-'), 'm.T.test_c': ('FAIL', 'AssertionError'),
              'm.U.test_d': ('SKIP', 'why'), 'm.S.tearDownClass': ('ERROR', 'OSError')}
    rows = [('m.S.test_a', 'PASS', '-'), ('m.S.test_b', 'FAIL', 'x|y'), ('m.T.test_c', 'PASS', '-'),
            ('m.U.test_d', 'TIMEOUT', 'timeout'), ('m.U.exit', 'TIMEOUT', 'timeout')]
    md = report('x64', 'h', oracle, rows, ['m.S.test_a', 'm.S.test_b', 'm.T.test_c'], 'logs/x64')
    assert md.startswith('# CPython x64: Titania vs Windows') and '6 rows, 1 with the same status, 5 differ' in md, md
    assert 'Not listed under Titania (1): m.U.test_d.' in md and '## Windows PASS, Titania not (1)' in md
    assert '### m.U (2)' in md and '### m.S (1)' in md and 'x\\|y' in md and '- `tearDownClass`: ABSENT - (Windows ERROR OSError)' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (3)' in md, md
    assert '- `exit`: TIMEOUT timeout (Windows ABSENT -)' in md and '| PASS | 1 |  | 1 |  |  |  |  |' in md, md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', rows)
        with open(a, encoding='utf-8') as f:
            assert [l.split('\t')[0] for l in f.read().splitlines()[1:]] == sorted(r[0] for r in rows)
        assert load(a) == ('hdr', {k: (s, x) for k, s, x in rows})
        for evil in ('../evil.x.y\tPASS\t-', 'S.a\tPASS\t-', 'm.C.t\tOK\t-', 'm.C.t\tPASS', 'm.C.t\tPASS\t-\tx'):
            with open(a, 'w', encoding='utf-8') as f:
                f.write(evil + '\n')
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
        else:       # what test_os/test_ntpath leave: a junction out of the tree, read-only where Python can say so
            import _winapi
            _winapi.CreateJunction(os.path.join(d, 'keep'), os.path.join(k, 'none', 'link'))
            if os.chmod in os.supports_follow_symlinks:
                os.chmod(os.path.join(k, 'none', 'link'), 0o444, follow_symlinks=False)
            os.chmod(os.path.join(d, 'keep', 'g'), 0o444)   # must stay read-only: rmtree never reached it
        rmtree(k)
        rmtree(k)       # gone: no error
        assert not os.path.lexists(k) and os.path.isfile(os.path.join(d, 'keep', 'g'))
        assert os.name != 'nt' or not os.access(os.path.join(d, 'keep', 'g'), os.W_OK)
        assert fresh_workdir(d, 'k') == k and os.listdir(k) == []
        rd = os.path.join(d, 'r')
        os.makedirs(rd)
        selftest_runner(rd)
    if os.path.isfile(os.path.join(ROOT, 'gen', 'wtest', 'run.py')):     # a full checkout (CI has tools/win_probe)
        sys.path.insert(0, ROOT)
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', 'run/t', ['-B', '-m', 'cpython_runner'])
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd.index('/home/u') < cmd.index('--ro-bind', 3) and cmd[-5:] == [
            '/r/build/titania', BOX + '/bin/python.exe', '-B', '-m', 'cpython_runner']
        assert 'titania-no-such-server' in cmd and '--clearenv' in cmd and '/dev/shm' in cmd
        assert cmd[cmd.index('TITANIA_VCREDIST') + 1] == '0'
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/t' and cmd[cmd.index('--bind') + 1] == '/o/w'
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-cpython.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        assert 'replay_cpython.py payload' in y and 'replay_cpython.py windows' in y and "'win-probe/cpython-os'" in y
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
    p = sub.add_parser('payload')
    p.add_argument('embed', help='the extracted embeddable zip')
    p.add_argument('msi', help="the extracted test.msi (msiexec /a's TARGETDIR)")
    p.add_argument('out')
    p.set_defaults(fn=cmd_payload)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='a payload: python.exe, Lib/test, cpython_runner.py')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=120, help='seconds per chunk')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('replay')
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=120, help='seconds per chunk')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/cpython-replay'))
    r.add_argument('--only', help='regex over module.Class.method: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

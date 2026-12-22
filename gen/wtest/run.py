#!/usr/bin/env python3
"""Run Wine's conformance tests (built by gen/wtest/build.sh) under a Titania build, or compare two results.

  run.py run --titania build/titania --arch x86_64 --out DIR [-j N] [--timeout S] [dll[:unit] ...]
  run.py compare OLD.tsv NEW.tsv        prints every status change and other regressions and fixes, exit 1 on a regression
  run.py selftest

One process per test unit, as winetest does, each in its own bwrap sandbox: the host / is read-only, the real
home is hidden, PID/IPC/network namespaces are private and the only writable place is a tmpfs (/tmp/wtest: working
directory, prefix, HOME, XDG dirs) that vanishes with the sandbox; /run, /dev/shm and the hidden home are small
private tmpfs too. Z: maps the host /, so a test that deletes
files reaches nothing real. Windows are shown on a private headless Weston (pixman), Vulkan is lavapipe.
Writes DIR/<arch>/<dll>/<unit>.txt (output), DIR/results-<arch>.tsv and DIR/summary-<arch>.md after every unit;
a TSV that exists is updated per unit (a partial selection keeps the other rows). Exit 1 when something selected
does not exist. Build and run must use the same WTEST_OUT (default ~/.cache/titania-wtest).
"""
import argparse, os, pwd, re, shutil, signal, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
WTEST_OUT = os.environ.get('WTEST_OUT', os.path.expanduser('~/.cache/titania-wtest'))
COLS = ['dll', 'unit', 'status', 'executed', 'failures', 'todo', 'skipped', 'seconds', 'note']
RANK = {'ok': 0, 'fail': 1, 'crash': 2, 'timeout': 3, 'missing': 4}    # all different: compare lists every status change

# The summary of wine/test.h: "<pid>:<unit>:<elapsed> N tests executed (T marked as todo, [K as flaky, ]F failures), S skipped."
SUMMARY = re.compile(r'^[0-9a-f]+:(\w+):\S* ?(\d+) tests executed \((\d+) marked as todo, (?:(\d+) as flaky, )?'
                     r'(\d+) failures?\), (\d+) skipped\.', re.M)
# first line that says why a unit died; shown in the note column
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented[: ]|Segmentation fault|'
                   r'SIGSEGV|SIGABRT|SIGILL|SIGBUS|Aborted|stack overflow|Assertion).*$', re.M)
NO_COMPOSITOR = 'wtest: no compositor after 5 s'
LOG_MAX = 64 << 20    # bytes: a unit that prints more is stopped, as by the timeout

# What winetest sets for its children (programs/winetest/main.c), with the platform pinned: wine/test.h takes
# WINETEST_PLATFORM first and only then probes ntdll for wine_server_call. "windows" turns todo_wine/flaky_wine off
# and broken() on, so every check expects what real Windows does.
WINETEST_ENV = {'WINETEST_PLATFORM': 'windows', 'WINETEST_DEBUG': '1', 'WINETEST_INTERACTIVE': '0',
                'WINETEST_REPORT_SUCCESS': '0', 'WINETEST_COLOR': '0'}
# as tests/run_tests.sh: no Proton or bundled components, no desktop integration, message boxes answer themselves
TITANIA_ENV = {'TITANIA_PROTON': '0', 'TITANIA_BUNDLED': '0', 'TITANIA_SHORTCUTS': '0', 'TITANIA_VCREDIST': '0',
               'TITANIA_MSGBOX': 'auto', 'TITANIA_LOCALE': 'en-US', 'TITANIA_UI_LANGUAGE': 'en-US'}

# Waits (bounded, 5 s) for the private compositor and runs the test as a child (the shell reports a fatal signal,
# "Segmentation fault", which is otherwise silent); when the shell exits the PID namespace and Weston go too.
# No core dumps: the kernel hands them to the host's coredump service (WTEST_CORES=1 keeps them for crash debugging).
INNER = ('[ -n "$WTEST_CORES" ] || ulimit -c 0; '
         'mkdir -p /tmp/wtest/xdg /tmp/wtest/home /tmp/wtest/tmp /tmp/wtest/work; chmod 700 /tmp/wtest/xdg; cd /tmp/wtest/work; '
         'if [ -n "$WTEST_WESTON" ]; then weston --backend=headless --renderer=pixman --width=1280 --height=720 '
         '--socket=wtest --idle-time=0 >/dev/null 2>&1 & i=0; '
         'while [ ! -S /tmp/wtest/xdg/wtest ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; '
         '[ -S /tmp/wtest/xdg/wtest ] || { echo "' + NO_COMPOSITOR + '"; exit 97; }; '
         'export WAYLAND_DISPLAY=wtest; fi; "$@"; exit $?')
# Bounds what one unit can take from the host: the scope execs bwrap in place, so the recorded PID stays valid.
SCOPE = ['systemd-run', '--user', '--scope', '--quiet', '--collect', '-p', 'MemoryMax=4G', '-p', 'MemorySwapMax=0',
         '-p', 'TasksMax=2048', '--']
BINDS = []          # more directories to show, read-only (gen/conformance: DXVK)
RUNNING = set()    # the sandboxes alive now, for Ctrl-C
_BWRAP = None      # resolved bwrap binary once verified to work


def require_bwrap():
    """Verify bwrap is installed and can create isolated namespaces; fail hard otherwise (never run unsandboxed)."""
    global _BWRAP
    if _BWRAP is not None:
        return _BWRAP
    bwrap = shutil.which('bwrap')
    if not bwrap:
        sys.exit('bwrap is required to run Titania safely, but was not found on PATH (refusing unsandboxed execution)')
    try:
        p = subprocess.run([bwrap, '--ro-bind', '/', '/', '--unshare-pid', '--unshare-ipc', '--unshare-net',
                            '--clearenv', '--', '/bin/true'],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        sys.exit('bwrap sandbox check failed (refusing unsandboxed execution): %s' % e)
    if p.returncode != 0:
        sys.exit('bwrap sandbox check failed (exit %d, refusing unsandboxed execution): %s'
                 % (p.returncode, p.stderr.strip()[:300]))
    _BWRAP = bwrap
    return _BWRAP


def _real_homes():
    """Host home directories that must be hidden behind a fresh tmpfs inside the sandbox."""
    homes = set()
    for h in (os.path.expanduser('~'), pwd.getpwuid(os.getuid()).pw_dir):
        if h and os.path.isdir(h):
            rp = os.path.realpath(h)
            if rp != '/':
                homes.add(rp)
    return sorted(homes)


def scope_prefix():
    """SCOPE when the user's systemd accepts such a scope, else nothing (the tmpfs caps remain)"""
    try:
        ok = subprocess.run(SCOPE + ['true'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    if not ok:
        print('NOTE: no systemd user scope: units run without a memory and task limit', flush=True)
    return SCOPE if ok else []


SIBLING_DIR = {'build': 'build32', 'build32': 'build', 'x86_64': 'i386', 'i386': 'x86_64'}


def sandbox(titania, exe, unit, weston, hosts=None):
    bwrap = require_bwrap()
    titania = os.path.realpath(titania)
    tdir = os.path.dirname(titania)
    sib_name = SIBLING_DIR.get(os.path.basename(tdir))
    sib = None
    if sib_name:
        cand = os.path.join(os.path.dirname(tdir), sib_name)
        if os.path.isfile(os.path.join(cand, 'titania')):
            sib = (os.path.realpath(cand), cand)
    deps = None
    deps_cand = os.path.join(os.path.dirname(tdir), 'deps')
    if os.path.isdir(deps_cand):
        deps = (os.path.realpath(deps_cand), deps_cand)
    homes = _real_homes()
    forbidden = set(homes) | {'/', '/home', '/run', '/tmp', '/dev', '/proc', '/tmp/wtest'}
    check_dirs = [('titania dir', tdir)] + [('bind dir', os.path.realpath(x)) for x in BINDS]
    if sib:
        check_dirs += [('sibling titania dir', sib[0]), ('sibling titania mount', sib[1])]
    if deps:
        check_dirs += [('deps dir', deps[0]), ('deps mount', deps[1])]
    for label, d in check_dirs:
        if (d in forbidden or any(h == d or h.startswith(d + '/') for h in homes)
                or d.startswith(('/run/', '/dev/', '/proc/', '/tmp/wtest/'))):
            sys.exit('refusing to bind-mount %s (%s) into sandbox' % (label, d))
    # Mandatory isolation vars come last so TITANIA_ENV / WINETEST_ENV can never override them or leak host sockets.
    env = {**TITANIA_ENV, **WINETEST_ENV,
           'PATH': '/usr/bin:/bin', 'HOME': '/tmp/wtest/home', 'TMPDIR': '/tmp/wtest/tmp',
           'XDG_RUNTIME_DIR': '/tmp/wtest/xdg', 'TITANIA_PREFIX': '/tmp/wtest/prefix', 'LANG': 'C.UTF-8',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/tmp/wtest/no-bus',
           'VK_DRIVER_FILES': '/usr/share/vulkan/icd.d/lvp_icd.json', 'LIBGL_ALWAYS_SOFTWARE': '1',
           'WTEST_WESTON': '1' if weston else '', 'WTEST_CORES': os.environ.get('WTEST_CORES', '')}
    env.pop('WAYLAND_DISPLAY', None)
    small = str(64 << 20)
    # --size caps the next tmpfs only (they are RAM): 1 GiB for what a unit writes, the home is only hidden
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--size', small, '--tmpfs', '/dev/shm', '--proc', '/proc',
           '--size', small, '--tmpfs', '/run', '--size', str(1 << 30), '--tmpfs', '/tmp']
    for h in homes:
        cmd += ['--size', str(1 << 20), '--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir]
    if sib:
        cmd += ['--ro-bind', sib[0], sib[1]]
    if deps:
        cmd += ['--ro-bind', deps[0], deps[1]]
    cmd += ['--ro-bind', exe, '/tmp/wtest/' + os.path.basename(exe), '--unshare-pid', '--unshare-ipc', '--unshare-net',
            '--die-with-parent', '--new-session', '--chdir', '/tmp/wtest', '--clearenv']
    for d in BINDS:
        d = os.path.realpath(d)
        cmd += ['--ro-bind', d, d]
    if hosts:    # names for units that resolve public hosts: the sandbox has no DNS
        cmd += ['--ro-bind', os.path.abspath(hosts), '/etc/hosts']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', 'sh', '-c', INNER, 'sh', titania, '/tmp/wtest/' + os.path.basename(exe), unit]


def parse(text, unit, timed_out, code):
    """-> (status, executed, failures, todo, skipped, note) from one unit's output"""
    cause = CAUSE.search(text)
    note = cause.group(0).strip()[:160].replace('\t', ' ') if cause else ''
    # a unit that dies or hangs has no counts: at least say how far it got (lines, so muted repeats are not in it)
    seen = '%d failure lines before' % len(re.findall(r'^\S+:\d+: Test failed', text, re.M))
    if NO_COMPOSITOR in text:
        return ('crash', 0, 0, 0, 0, NO_COMPOSITOR)
    if timed_out:
        return ('timeout', 0, 0, 0, 0, '; '.join(x for x in (seen, note) if x))
    # Children print a summary under the same unit name. wine/test.h exits with min(failures, 255), so the unit's own
    # summary is the last one that fits the exit code (normally the last line); none: it died before or after it.
    sums = [m for m in SUMMARY.finditer(text) if m.group(1) == unit]
    own = [m for m in sums if min(int(m.group(5)), 255) == code]
    if not own:
        where = 'after a summary line' if sums else 'no summary line'
        return ('crash', 0, 0, 0, 0, '%s; %s' % (seen, note or 'exit %d, %s' % (code, where)))
    ex, todo, fail, skip = (int(own[-1].group(i)) for i in (2, 3, 5, 6))
    note = 'no checks' if ex == 0 else '' if own[-1] is sums[-1] else 'a child printed after the summary'
    return ('fail' if fail else 'ok', ex, fail, todo, skip, note)


def run_unit(args, dll, unit, exe):
    log = os.path.join(args.out, args.arch, dll, unit + '.txt')
    os.makedirs(os.path.dirname(log), exist_ok=True)
    start = time.time()
    timed_out = False
    with open(log, 'wb') as f:
        # own session: the recorded PID is also the process group, and killing bwrap ends its PID namespace
        p = subprocess.Popen(args.scope + sandbox(args.titania, exe, unit, not args.headless, args.hosts),
                             stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
        RUNNING.add(p)
        code = None
        while code is None:
            try:
                code = p.wait(min(1, args.timeout))
            except subprocess.TimeoutExpired:
                if time.time() - start >= args.timeout or os.path.getsize(log) > LOG_MAX:
                    timed_out = True
                    kill(p)
                    code = p.wait()
        RUNNING.discard(p)
    with open(log, errors='replace') as f:
        text = f.read(LOG_MAX)
    row = (dll, unit) + parse(text, unit, timed_out, code)
    return row[:7] + ('%.1f' % (time.time() - start), row[7])


def kill(p):
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def units_of(dll):
    """the units of <dll>_test.exe, from the testlist.c Wine's makedep generated"""
    try:
        with open(os.path.join(WTEST_OUT, 'wine-build/dlls', dll, 'tests/testlist.c')) as f:
            return re.findall(r'^extern void func_(\w+)\(void\);', f.read(), re.M)
    except OSError:
        return []


def write_results(args, rows):
    base = os.path.join(args.out, 'results-%s.tsv' % args.arch)
    with open(base + '.tmp', 'w') as f:
        f.write('\t'.join(COLS) + '\n')
        for r in rows:
            f.write('\t'.join(str(x) for x in r) + '\n')
    os.replace(base + '.tmp', base)     # never a half-written TSV
    with open(os.path.join(args.out, 'summary-%s.md' % args.arch), 'w') as f:
        f.write('| DLL | units | ok | fail | crash | timeout | checks | failures |\n|---|---|---|---|---|---|---|---|\n')
        dlls = list(dict.fromkeys(r[0] for r in rows))
        for d in dlls + ['total']:
            rs = [r for r in rows if d in (r[0], 'total')]
            n = lambda s: sum(1 for r in rs if r[2] == s)
            f.write('| %s | %d | %d | %d | %d | %d | %d | %d |\n' % (d, len(rs), n('ok'), n('fail'),
                    n('crash') + n('missing'), n('timeout'), sum(r[3] for r in rs), sum(r[4] for r in rs)))
    return base


def cmd_run(args):
    require_bwrap()
    args.titania = os.path.realpath(args.titania)
    args.out = os.path.abspath(args.out)
    if not os.path.isfile(args.titania):
        sys.exit('no titania binary at ' + args.titania)
    os.makedirs(args.out, exist_ok=True)
    # the TSV holds the latest result of every unit: rows of an earlier run stay until their unit runs again
    tsv = os.path.join(args.out, 'results-%s.tsv' % args.arch)
    rows = {}
    if os.path.isfile(tsv):
        for k, r in load(tsv).items():
            rows[k] = tuple(int(r[c]) if c in COLS[3:7] else r[c] for c in COLS)
    jobs = {}
    missing = lambda dll, unit, why: rows.update({(dll, unit): (dll, unit, 'missing', 0, 0, 0, 0, '0.0', why)})
    core = [l.strip() for l in open(os.path.join(HERE, 'core.txt')) if l.strip() and not l.startswith('#')]
    for sel in args.tests or core:
        dll, _, only = sel.partition(':')
        exe = os.path.join(WTEST_OUT, 'wine-build/dlls', dll, 'tests', args.arch + '-windows', dll + '_test.exe')
        units = units_of(dll)
        if not os.path.isfile(exe) or not units:
            for k in [k for k in rows if k[0] == dll]:
                del rows[k]         # its old results are gone with it: compare reports them
            missing(dll, '-', 'no test executable: gen/wtest/build.sh ' + dll)
        elif only and only not in units:
            missing(dll, only, 'no unit %s in %s' % (only, dll))
        else:
            rows.pop((dll, '-'), None)
            jobs.update({(dll, u): exe for u in units if not only or u == only})    # a dict: each unit once
    args.scope = scope_prefix()
    pool = ThreadPoolExecutor(args.jobs)
    try:
        for row in pool.map(lambda j: run_unit(args, *j, jobs[j]), jobs):
            rows[row[:2]] = row
            write_results(args, rows.values())
            if row[2] != 'ok' or args.verbose:
                print('%-8s %s:%s  %s/%s failed  %s' % (row[2], row[0], row[1], row[4], row[3], row[8]), flush=True)
    except KeyboardInterrupt:
        pool.shutdown(wait=False, cancel_futures=True)
        for p in list(RUNNING):
            kill(p)
        print('interrupted: the results so far are kept', flush=True)
        sys.exit(130)
    finally:
        pool.shutdown()
        print('results:', write_results(args, rows.values()))
    sys.exit(1 if any(r[2] == 'missing' for r in rows.values()) else 0)


def load(path):
    with open(path) as f:
        head = f.readline().rstrip('\n').split('\t')
        return {(r['dll'], r['unit']): r for r in (dict(zip(head, l.rstrip('\n').split('\t'))) for l in f)}


def compare(old, new):
    """-> (regressions, fixes, other) as printable lines. A unit only NEW has is none of them. At equal status: fewer
    failures is a fix; a unit that still dies but elsewhere (its note changed) is other; under 90 % of the checks executed is a regression (the unit bails out early); more failures
    is one too, unless more checks ran (the unit gets further: other). A change of status is always listed."""
    reg, fix, other = [], [], []
    for key in sorted(old):
        o, n = old[key], new.get(key)
        if not n:
            if o['status'] != 'missing':
                reg.append('%s:%s  %s %s/%s -> not in NEW' % (key + (o['status'], o['failures'], o['executed'])))
            continue
        ro, rn = RANK[o['status']], RANK[n['status']]
        fo, fn, eo, en = (int(x) for x in (o['failures'], n['failures'], o['executed'], n['executed']))
        line = '%s:%s  %s %d/%d -> %s %d/%d' % (key + (o['status'], fo, eo, n['status'], fn, en))
        if rn != ro:
            (reg if rn > ro else fix).append(line)
        elif ro >= RANK['crash']:
            was, now = (re.sub(r'\b[0-9A-F]{8,16}\b', '', x['note']) for x in (o, n))   # without the address (ASLR)
            if was != now:
                other.append('%s  (%s -> %s)' % (line, o['note'], n['note']))
        elif en < 0.9 * eo:
            reg.append(line + '  (fewer checks executed)')
        elif fn > fo:
            (other if en > eo else reg).append(line + ('  (more checks executed)' if en > eo else ''))
        elif fn < fo:
            fix.append(line)
    return reg, fix, other


def cmd_compare(args):
    reg, fix, other = compare(load(args.old), load(args.new))
    for title, lines in (('REGRESSIONS', reg), ('FIXES', fix), ('OTHER (more failures in more checks, dies elsewhere)', other)):
        print('%s (%d)' % (title, len(lines)))
        for l in lines:
            print('  ' + l)
    sys.exit(1 if reg else 0)


def cmd_selftest(args):
    ok = '0124:rtl: 5 tests executed (0 marked as todo, 0 as flaky, 0 failures), 2 skipped.\n'
    assert parse(ok, 'rtl', False, 0) == ('ok', 5, 0, 0, 2, '')
    child = '0200:rtl: 1 tests executed (0 marked as todo, 0 failures), 0 skipped.\n'       # the format before Wine 9
    bad = (child + 'rtl.c:5: Test failed: x\n'
           '0124:rtl:1.2 9 tests executed (1 marked as todo, 0 as flaky, 1 failure), 0 skipped.\n')
    assert parse(bad, 'rtl', False, 1) == ('fail', 9, 1, 1, 0, '')
    assert parse(bad + child, 'rtl', False, 1) == ('fail', 9, 1, 1, 0, 'a child printed after the summary')
    assert parse(bad, 'rtl', True, -9) == ('timeout', 0, 0, 0, 0, '1 failure lines before')
    assert parse('[titania:5] unimplemented: ntdll!Foo called\n', 'rtl', False, 3)[0] == 'crash'
    assert parse(ok, 'other', False, 0)[0] == 'crash'
    assert parse(ok, 'rtl', False, 139)[5] == '0 failure lines before; exit 139, after a summary line'
    assert parse(ok.replace('0 failures', '300 failures'), 'rtl', False, 255)[:3] == ('fail', 5, 300)
    assert parse(ok.replace(' 5 tests', ' 0 tests'), 'rtl', False, 0)[5] == 'no checks'
    assert parse(NO_COMPOSITOR + '\n', 'rtl', False, 97) == ('crash', 0, 0, 0, 0, NO_COMPOSITOR)
    row = lambda s, f, e=9, note='': {'status': s, 'failures': str(f), 'executed': str(e), 'note': note}
    old = {('a', 'x'): row('ok', 0), ('a', 'y'): row('fail', 5), ('a', 'z'): row('crash', 0),
           ('a', 'gone'): row('ok', 0),
           ('a', 'early'): row('ok', 0, 500), ('a', 'further'): row('fail', 3, 10), ('a', 'worse'): row('fail', 3),
           ('a', 'hangs'): row('crash', 0), ('a', 'later'): row('crash', 0, 0, '3 lines'), ('a', 'unhung'): row('timeout', 0),
           ('b', '-'): row('missing', 0, 0)}
    new = {('a', 'x'): row('timeout', 0), ('a', 'y'): row('fail', 2), ('a', 'z'): row('crash', 0),
           ('a', 'early'): row('ok', 0, 0), ('a', 'further'): row('fail', 5, 500), ('a', 'worse'): row('fail', 4),
           ('a', 'hangs'): row('timeout', 0), ('a', 'later'): row('crash', 0, 0, '9 lines'), ('a', 'unhung'): row('crash', 0),
           ('a', 'new'): row('fail', 1)}
    reg, fix, other = compare(old, new)
    assert [l.split()[0] for l in reg] == ['a:early', 'a:gone', 'a:hangs', 'a:worse', 'a:x'], reg
    assert [l.split()[0] for l in fix] == ['a:unhung', 'a:y'], fix
    assert [l.split()[0] for l in other] == ['a:further', 'a:later'], other
    saved = dict(TITANIA_ENV)
    try:
        TITANIA_ENV.update(WAYLAND_DISPLAY='wayland-1', PIPEWIRE_REMOTE='', HOME='/bad', TITANIA_PREFIX='/bad')
        scmd = sandbox('/tmp/titania-selftest/titania', '/bin/true', 'u', False)
    finally:
        TITANIA_ENV.clear()
        TITANIA_ENV.update(saved)
    assert os.path.basename(scmd[0]) == 'bwrap'
    for flag in ('--clearenv', '--unshare-pid', '--unshare-ipc', '--unshare-net'):
        assert flag in scmd, flag
    senv = {scmd[i + 1]: scmd[i + 2] for i in range(len(scmd) - 2) if scmd[i] == '--setenv'}
    assert senv['PIPEWIRE_REMOTE'] == 'titania-no-such-server'
    assert senv['HOME'] == '/tmp/wtest/home' and senv['TITANIA_PREFIX'] == '/tmp/wtest/prefix'
    assert senv['XDG_RUNTIME_DIR'] == '/tmp/wtest/xdg'
    assert senv['DBUS_SESSION_BUS_ADDRESS'] == 'unix:path=/tmp/wtest/no-bus'
    assert 'WAYLAND_DISPLAY' not in senv
    for bad_path in ('/tmp/titania', '/dev/titania', '/proc/titania', '/run/titania', '/tmp/wtest/titania'):
        try:
            sandbox(bad_path, '/bin/true', 'u', False)
        except SystemExit:
            pass
        else:
            raise AssertionError('sandbox accepted forbidden titania path: ' + bad_path)
    saved_binds = list(BINDS)
    try:
        for bad_bind in ('/tmp', '/dev', '/dev/shm', '/proc', '/run'):
            BINDS[:] = [bad_bind]
            try:
                sandbox('/tmp/titania-selftest/titania', '/bin/true', 'u', False)
            except SystemExit:
                pass
            else:
                raise AssertionError('sandbox accepted forbidden bind dir: ' + bad_bind)
    finally:
        BINDS[:] = saved_binds
    import tempfile
    with tempfile.TemporaryDirectory(prefix='titania-wtest-sib-') as td:
        b64, b32 = os.path.join(td, 'build'), os.path.join(td, 'build32')
        real_deps = os.path.join(td, 'real-deps')
        deps_link = os.path.join(td, 'deps')
        os.makedirs(b64); os.makedirs(b32); os.makedirs(real_deps)
        os.symlink(real_deps, deps_link)
        for p in (os.path.join(b64, 'titania'), os.path.join(b32, 'titania')):
            open(p, 'wb').close()
        c64 = sandbox(os.path.join(b64, 'titania'), '/bin/true', 'u', False)
        c32 = sandbox(os.path.join(b32, 'titania'), '/bin/true', 'u', False)
        assert ['--ro-bind', os.path.realpath(b32), os.path.realpath(b32)] in [c64[i:i + 3] for i in range(len(c64) - 2)]
        assert ['--ro-bind', os.path.realpath(b64), os.path.realpath(b64)] in [c32[i:i + 3] for i in range(len(c32) - 2)]
        deps_bind = ['--ro-bind', os.path.realpath(real_deps), os.path.join(os.path.realpath(td), 'deps')]
        assert deps_bind in [c64[i:i + 3] for i in range(len(c64) - 2)]
        assert deps_bind in [c32[i:i + 3] for i in range(len(c32) - 2)]
        os.unlink(deps_link)
        os.symlink('/dev', deps_link)
        try:
            sandbox(os.path.join(b32, 'titania'), '/bin/true', 'u', False)
        except SystemExit:
            pass
        else:
            raise AssertionError('sandbox accepted forbidden deps symlink -> /dev')
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    r = sub.add_parser('run')
    r.add_argument('--titania', required=True, help='the titania binary of the matching architecture')
    r.add_argument('--arch', choices=['x86_64', 'i386'], default='x86_64')
    r.add_argument('--out', required=True)
    r.add_argument('--timeout', type=int, default=120, help='seconds per unit')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--headless', action='store_true', help='no private Weston')
    r.add_argument('--hosts', help='a hosts file to show as /etc/hosts (the sandbox has no network, so no DNS)')
    r.add_argument('-v', '--verbose', action='store_true', help='print passing units too')
    r.add_argument('tests', nargs='*', help='dll or dll:unit (default: gen/wtest/core.txt)')
    r.set_defaults(fn=cmd_run)
    c = sub.add_parser('compare')
    c.add_argument('old')
    c.add_argument('new')
    c.set_defaults(fn=cmd_compare)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    args.fn(args)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Run Wine's conformance tests (built by gen/wtest/build.sh) under a Titania build, or compare two results.

  run.py run --titania build/titania --arch x86_64 --out DIR [-j N] [--timeout S] [dll[:unit] ...]
  run.py compare OLD.tsv NEW.tsv        prints only regressions and fixes, exit 1 on a regression
  run.py selftest

One process per test unit, as winetest does, each in its own bwrap sandbox: the host / is read-only, the real
home is hidden, PID/IPC/network namespaces are private and the only writable place is a tmpfs (/tmp/wtest: working
directory, prefix, HOME, XDG dirs) that vanishes with the sandbox. Z: maps the host /, so a test that deletes
files reaches nothing real. Windows are shown on a private headless Weston (pixman), Vulkan is lavapipe.
Writes DIR/<arch>/<dll>/<unit>.txt (output), DIR/results-<arch>.tsv and DIR/summary-<arch>.md.
"""
import argparse, os, re, signal, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
WTEST_OUT = os.environ.get('WTEST_OUT', os.path.expanduser('~/.cache/titania-wtest'))
COLS = ['dll', 'unit', 'status', 'executed', 'failures', 'todo', 'skipped', 'seconds', 'note']
RANK = {'ok': 0, 'fail': 1, 'crash': 2, 'timeout': 2, 'missing': 2}

# The summary of wine/test.h: "<pid>:<unit>:<elapsed> N tests executed (T marked as todo, [K as flaky, ]F failures), S skipped."
SUMMARY = re.compile(r'^[0-9a-f]+:(\w+):\S* ?(\d+) tests executed \((\d+) marked as todo, (?:(\d+) as flaky, )?'
                     r'(\d+) failures?\), (\d+) skipped\.', re.M)
# first line that says why a unit died; shown in the note column
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented[: ]|Segmentation fault|'
                   r'SIGSEGV|SIGABRT|SIGILL|SIGBUS|stack overflow|Assertion).*$', re.M)

# What winetest sets for its children (programs/winetest/main.c), with the platform pinned: wine/test.h takes
# WINETEST_PLATFORM first and only then probes ntdll for wine_server_call. "windows" turns todo_wine/flaky_wine off
# and broken() on, so every check expects what real Windows does.
WINETEST_ENV = {'WINETEST_PLATFORM': 'windows', 'WINETEST_DEBUG': '1', 'WINETEST_INTERACTIVE': '0',
                'WINETEST_REPORT_SUCCESS': '0', 'WINETEST_COLOR': '0'}
# as tests/run_tests.sh: no Proton or bundled components, no desktop integration, message boxes answer themselves
TITANIA_ENV = {'TITANIA_PROTON': '0', 'TITANIA_BUNDLED': '0', 'TITANIA_SHORTCUTS': '0', 'TITANIA_VCREDIST': '0',
               'TITANIA_MSGBOX': 'auto', 'TITANIA_LOCALE': 'en-US', 'TITANIA_UI_LANGUAGE': 'en-US'}

# Waits (bounded, 5 s) for the private compositor, then runs the test (no exec: Weston must not become the test's
# child); when the shell exits the PID namespace and Weston go too.
# No core dumps: the kernel hands them to the host's coredump service (WTEST_CORES=1 keeps them for crash debugging).
INNER = ('[ -n "$WTEST_CORES" ] || ulimit -c 0; mkdir -p /tmp/wtest/xdg /tmp/wtest/home /tmp/wtest/tmp; chmod 700 /tmp/wtest/xdg; '
         'if [ -n "$WTEST_WESTON" ]; then weston --backend=headless --renderer=pixman --width=1280 --height=720 '
         '--socket=wtest --idle-time=0 >/dev/null 2>&1 & i=0; '
         'while [ ! -S /tmp/wtest/xdg/wtest ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; '
         'export WAYLAND_DISPLAY=wtest; fi; "$@"')


def sandbox(titania, exe, unit, weston):
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/tmp/wtest/home', 'TMPDIR': '/tmp/wtest/tmp',
           'XDG_RUNTIME_DIR': '/tmp/wtest/xdg',
           'TITANIA_PREFIX': '/tmp/wtest/prefix', 'LANG': 'C.UTF-8',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/tmp/wtest/no-bus',
           'VK_DRIVER_FILES': '/usr/share/vulkan/icd.d/lvp_icd.json', 'LIBGL_ALWAYS_SOFTWARE': '1',
           'WTEST_WESTON': '1' if weston else '', 'WTEST_CORES': os.environ.get('WTEST_CORES', ''),
           **TITANIA_ENV, **WINETEST_ENV}
    tdir = os.path.dirname(titania)
    cmd = ['bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/run',
           '--size', str(1 << 30), '--tmpfs', '/tmp',     # 1 GiB of RAM at most for what a unit writes
           '--size', str(1 << 20), '--tmpfs', os.path.expanduser('~'), '--ro-bind', tdir, tdir,   # hides the real home
           '--ro-bind', exe, '/tmp/wtest/' + os.path.basename(exe),
           '--unshare-pid', '--unshare-ipc', '--unshare-net', '--die-with-parent', '--chdir', '/tmp/wtest', '--clearenv']
    for k, v in env.items():
        cmd += ['--setenv', k, v]
    return cmd + ['--', 'sh', '-c', INNER, 'sh', titania, '/tmp/wtest/' + os.path.basename(exe), unit]


def parse(text, unit, timed_out, code):
    """-> (status, executed, failures, todo, skipped, note) from one unit's output"""
    last = None
    for m in SUMMARY.finditer(text):
        if m.group(1) == unit:
            last = m           # children print one too; the parent's comes last and includes their failures
    cause = CAUSE.search(text)
    note = cause.group(0).strip()[:160].replace('\t', ' ') if cause else ''
    if timed_out:
        return ('timeout', 0, 0, 0, 0, note)
    ex, todo, fail, skip = (int(last.group(i)) for i in (2, 3, 5, 6)) if last else (0, 0, 0, 0)
    # wine/test.h exits with min(failures, 255): any other code means the unit's own process died before its
    # summary (the last one seen is then a child's) or after it
    if not last or code != min(fail, 255):
        where = 'after a summary line' if last else 'no summary line'
        return ('crash', 0, 0, 0, 0, note or 'exit %d, %s' % (code, where))
    return ('fail' if fail else 'ok', ex, fail, todo, skip, '')


def run_unit(args, dll, unit, exe):
    log = os.path.join(args.out, args.arch, dll, unit + '.txt')
    os.makedirs(os.path.dirname(log), exist_ok=True)
    start = time.time()
    timed_out = False
    with open(log, 'wb') as f:
        # own session: the recorded PID is also the process group, and killing bwrap ends its PID namespace
        p = subprocess.Popen(sandbox(args.titania, exe, unit, not args.headless), stdin=subprocess.DEVNULL,
                             stdout=f, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            code = p.wait(args.timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            code = p.wait()
    with open(log, errors='replace') as f:
        text = f.read()
    row = (dll, unit) + parse(text, unit, timed_out, code)
    return row[:7] + ('%.1f' % (time.time() - start), row[7])


def units_of(dll):
    """the units of <dll>_test.exe, from the testlist.c Wine's makedep generated"""
    try:
        with open(os.path.join(WTEST_OUT, 'wine-build/dlls', dll, 'tests/testlist.c')) as f:
            return re.findall(r'^extern void func_(\w+)\(void\);', f.read(), re.M)
    except OSError:
        return []


def write_results(args, rows):
    base = os.path.join(args.out, 'results-%s.tsv' % args.arch)
    with open(base, 'w') as f:
        f.write('\t'.join(COLS) + '\n')
        for r in rows:
            f.write('\t'.join(str(x) for x in r) + '\n')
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
    args.titania = os.path.realpath(args.titania)
    args.out = os.path.abspath(args.out)
    jobs, rows = [], []
    core = [l.strip() for l in open(os.path.join(HERE, 'core.txt')) if l.strip() and not l.startswith('#')]
    for sel in args.tests or core:
        dll, _, only = sel.partition(':')
        exe = os.path.join(WTEST_OUT, 'wine-build/dlls', dll, 'tests', args.arch + '-windows', dll + '_test.exe')
        units = units_of(dll)
        if not os.path.isfile(exe) or not units:
            rows.append((dll, '-', 'missing', 0, 0, 0, 0, '0.0', 'no test executable: gen/wtest/build.sh ' + dll))
            continue
        jobs += [(dll, u, exe) for u in units if not only or u == only]
    with ThreadPoolExecutor(args.jobs) as pool:
        for row in pool.map(lambda j: run_unit(args, *j), jobs):
            rows.append(row)
            if row[2] != 'ok' or args.verbose:
                print('%-8s %s:%s  %s/%s failed  %s' % (row[2], row[0], row[1], row[4], row[3], row[8]), flush=True)
    print('results:', write_results(args, rows))


def load(path):
    with open(path) as f:
        head = f.readline().rstrip('\n').split('\t')
        return {(r['dll'], r['unit']): r for r in (dict(zip(head, l.rstrip('\n').split('\t'))) for l in f)}


def compare(old, new):
    """-> (regressions, fixes) as printable lines; a unit only one side has is neither"""
    reg, fix = [], []
    for key in sorted(old.keys() & new.keys()):
        o, n = old[key], new[key]
        a = (RANK[o['status']], int(o['failures']))
        b = (RANK[n['status']], int(n['failures']))
        if a != b:
            line = '%s:%s  %s %s/%s -> %s %s/%s' % (key + (o['status'], o['failures'], o['executed'],
                                                             n['status'], n['failures'], n['executed']))
            (reg if b > a else fix).append(line)
    return reg, fix


def cmd_compare(args):
    reg, fix = compare(load(args.old), load(args.new))
    for title, lines in (('REGRESSIONS', reg), ('FIXES', fix)):
        print('%s (%d)' % (title, len(lines)))
        for l in lines:
            print('  ' + l)
    sys.exit(1 if reg else 0)


def cmd_selftest(args):
    ok = '0124:rtl: 5 tests executed (0 marked as todo, 0 as flaky, 0 failures), 2 skipped.\n'
    assert parse(ok, 'rtl', False, 0) == ('ok', 5, 0, 0, 2, '')
    child = '0200:rtl: 1 tests executed (0 marked as todo, 0 failures), 0 skipped.\n'       # the format before Wine 9
    bad = child + '0124:rtl:1.2 9 tests executed (1 marked as todo, 0 as flaky, 1 failure), 0 skipped.\n'
    assert parse(bad, 'rtl', False, 1) == ('fail', 9, 1, 1, 0, '')
    assert parse(ok, 'rtl', True, -9)[0] == 'timeout'
    assert parse('wine: Call to unimplemented function ntdll.Foo\n', 'rtl', False, 3)[0] == 'crash'
    assert parse(ok, 'other', False, 0)[0] == 'crash'
    assert parse(ok, 'rtl', False, 139) == ('crash', 0, 0, 0, 0, 'exit 139, after a summary line')
    assert parse(ok.replace('0 failures', '300 failures'), 'rtl', False, 255)[:3] == ('fail', 5, 300)
    row = lambda s, f: {'status': s, 'failures': str(f), 'executed': '9'}
    reg, fix = compare({('a', 'x'): row('ok', 0), ('a', 'y'): row('fail', 5), ('a', 'z'): row('crash', 0)},
                       {('a', 'x'): row('timeout', 0), ('a', 'y'): row('fail', 2), ('a', 'z'): row('crash', 0)})
    assert len(reg) == 1 and reg[0].startswith('a:x') and len(fix) == 1 and fix[0].startswith('a:y')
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

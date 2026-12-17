#!/usr/bin/env python3
"""ninja's own GoogleTest suite (ninja_test.exe: MSVC C++, /MT static CRT) as a Windows oracle for Titania.

  replay_ninja.py windows BINDIR --out TSV [--logs DIR] [--timeout 15]
      CI on windows-latest (.github/workflows/win-probe-ninja.yml): every Suite.Test of BINDIR/ninja_test.exe
      --gtest_list_tests, one at a time (--gtest_filter=Suite.Test), each in a fresh working directory.
  replay_ninja.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 15] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      in the bwrap sandboxes of replay_libuv.py (host / read-only, private PID/IPC/network namespaces, per-worker
      prefix, HOME and XDG_RUNTIME_DIR). Writes DIR/titania_ninja_<arch>.tsv, DIR/diff_ninja_<arch>.md and
      DIR/logs/<arch>/<Suite.Test>.txt.
  replay_ninja.py selftest

TSV rows: Suite.Test<TAB>STATUS<TAB>exit_code; STATUS is PASS (exit 0, gtest's "[       OK ]"), SKIP (exit 0,
GTEST_SKIP or a DISABLED_ test the filter ran none of), TIMEOUT (killed after --timeout) or FAIL (anything else,
also exit 0 without a gtest verdict: lost output is not a pass). Fetch the results first, e.g.:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD ninja_win26100_x64.tsv \\
      ninja_win26100_x86.tsv bin/ninja | tar -x -C R
"""
import argparse, os, platform, queue, re, shutil, sys, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # -I drops the script's directory
from replay_libuv import ROOT, STATUSES, TITANIA, run, write_tsv, load, sandbox, report

EXE = 'ninja_test.exe'
# shortcut: Suite.Test only (ninja 1.12.1 has no TEST_P/TYPED_TEST), widen with a '/'-safe log name if it gains some
NAME = r'\w+\.\w+'
SUITE_LINE = re.compile(r'^(\w+)\.\s*(?:#.*)?$')        # "BuildTest." (typed suites add "  # TypeParam = ...")
TEST_LINE = re.compile(r'^  (\w+)\s*(?:#.*)?$')         # "  Clean" (value-parameterized: "  # GetParam() = ...")
# MSVC gtest: "file(12): error: ...", others "file:12: Failure"; ninja's Fatal(); crashes gtest caught
CAUSE = re.compile(r'^.*(\): error: |: Failure$|ninja: fatal:|SEH exception|unhandled exception|unimplemented|'
                   r'Segmentation fault|Aborted).*$', re.M)


def parse_list(text):
    names, suite = [], None
    for line in text.splitlines():
        m = SUITE_LINE.match(line)
        if m:
            suite = m.group(1)
            continue
        m = TEST_LINE.match(line)
        if m and suite:
            names.append(suite + '.' + m.group(1))
        else:
            suite = None
    return names


def status_of(text, code, timed_out):
    if timed_out:
        return 'TIMEOUT'
    if code != 0:
        return 'FAIL'
    if re.search(r'^\[       OK \] ', text, re.M):
        return 'PASS'
    if re.search(r'^\[  SKIPPED \] |^\[==========\] 0 tests from ', text, re.M):
        return 'SKIP'
    return 'FAIL'


def detail(text):
    """the line that says why a test failed (the first gtest failure), else the last line"""
    m = CAUSE.search(text)
    if m:
        return m.group(0).strip()[:200]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:200] if lines else '(no output)'


def fresh_workdir(parent, name):
    d = os.path.join(parent, name)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    return d


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    exe = os.path.join(bindir, EXE)
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    work = os.path.join(os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir, 'njwork')
    code, _, text = run([exe, '--gtest_list_tests'], bindir, os.path.join(logs, '_list.txt'), 120)
    names = parse_list(text)
    if code != 0 or not names:
        sys.exit('%s --gtest_list_tests: exit %s, %d tests' % (exe, code, len(names)))
    rows = []
    for n in names:
        start = time.time()
        wd = fresh_workdir(work, n)
        code, timed_out, text = run([exe, '--gtest_filter=' + n], wd, os.path.join(logs, n + '.txt'), a.timeout)
        shutil.rmtree(wd, ignore_errors=True)
        st = status_of(text, code, timed_out)
        rows.append((n, st, code))
        if st not in ('PASS', 'SKIP'):
            print('%-7s %s (exit %s, %.1fs): %s' % (st, n, code, time.time() - start, detail(text)), flush=True)
    write_tsv(a.out, 'ninja ninja_test %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)))


# ---- Titania replay ----

def replay_arch(a, arch, bwrap, scope):
    tsv = os.path.join(a.results, 'ninja_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'bin', 'ninja', arch)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, os.path.join(bindir, EXE), titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv, NAME)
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
        r = run(scope + sandbox(bwrap, titania, slot, '', ['--gtest_list_tests'], EXE), slot,
                os.path.join(logs, '_list_%s.txt' % os.path.basename(slot)), 300)
        names = parse_list(r[2])
        if not names:
            print('%s: --gtest_list_tests under Titania: exit %s, no tests (%s)'
                  % (os.path.basename(slot), r[0], detail(r[2])), flush=True)
        return names

    def one(n):
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), n)
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, titania, slot, 'run/' + n, ['--gtest_filter=' + n],
                                                        EXE), wd, os.path.join(logs, n + '.txt'), a.timeout)
            shutil.rmtree(wd, ignore_errors=True)
            return n, status_of(text, code, timed_out), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        listed = next((l for l in list(pool.map(warm, list(slots.queue))) if l), [])
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_ninja_%s.tsv' % arch), 'ninja %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_ninja_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        f.write(report(arch, header, oracle, rows, listed, 'logs/' + arch, 'ninja', lambda n: n.split('.')[0]))
    print('%s: %s' % (arch, md), flush=True)


def cmd_replay(a):
    sys.path.insert(0, ROOT)
    from gen.wtest.run import require_bwrap, scope_prefix
    bwrap = require_bwrap()
    scope = scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, bwrap, scope)


def cmd_selftest(_):
    listing = ('BuildLogTest.\n  WriteRead\n  DoubleEntry\nPrefix/ParamTest.\n  Bad/0  # GetParam() = 1\n'
               'SubprocessTest.  # TypeParam = int\n  BadCommandStdout  # GetParam() = x\nnoise line\n  Orphan\n')
    assert parse_list(listing) == ['BuildLogTest.WriteRead', 'BuildLogTest.DoubleEntry',
                                   'SubprocessTest.BadCommandStdout'], parse_list(listing)
    ok = '[ RUN      ] A.B\n[       OK ] A.B (0 ms)\n[  PASSED  ] 1 test.\n'
    assert status_of(ok, 0, False) == 'PASS' and status_of(ok, 0, True) == 'TIMEOUT'
    assert status_of('[ RUN      ] A.B\n[  SKIPPED ] A.B (0 ms)\n', 0, False) == 'SKIP'
    assert status_of('[==========] 0 tests from 0 test suites ran. (0 ms total)\n', 0, False) == 'SKIP'
    assert status_of('', 0, False) == 'FAIL' and status_of(ok, 1, False) == 'FAIL'
    assert status_of('', 3221225477, False) == 'FAIL'
    fail = ('[ RUN      ] A.B\nC:\\n\\src\\build_test.cc(42): error: Expected equality of these values:\n  1\n'
            '[  FAILED  ] A.B (1 ms)\n')
    assert detail(fail).endswith('(42): error: Expected equality of these values:'), detail(fail)
    assert detail('ninja: fatal: chdir: x\n') == 'ninja: fatal: chdir: x' and detail('') == '(no output)'
    oracle = {'BuildTest.A': ('PASS', '0'), 'BuildTest.B': ('PASS', '0'), 'DiskTest.C': ('FAIL', '1'),
              'SubprocessTest.D': ('SKIP', '0')}
    rows = [('BuildTest.A', 'PASS', 0, 0.1, ''), ('BuildTest.B', 'FAIL', 1, 0.2, 'why|x'),
            ('DiskTest.C', 'PASS', 0, 0.1, ''), ('SubprocessTest.D', 'TIMEOUT', 0, 15.0, '')]
    md = report('x64', 'h', oracle, rows, list(oracle) + ['New.Test'], 'logs/x64', 'ninja', lambda n: n.split('.')[0])
    assert md.startswith('# ninja x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'not in the oracle: New.Test' in md and '## Windows PASS, Titania not (1)' in md
    assert '### BuildTest (1)' in md and 'why\\|x' in md and '(logs/x64/BuildTest.B.txt)' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (1)' in md
    assert re.fullmatch(NAME, 'BuildTest.A') and not re.fullmatch(NAME, '../x.y') and not re.fullmatch(NAME, 'a.b.c')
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
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/ninja-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

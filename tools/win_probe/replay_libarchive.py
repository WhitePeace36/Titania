#!/usr/bin/env python3
"""libarchive's own test suite (libarchive_test.exe: static libarchive, /MT static CRT) as a Windows oracle for Titania.

  replay_libarchive.py windows BINDIR --ref REFDIR --out TSV [--logs DIR] [--timeout 15]
      CI on windows-latest (.github/workflows/win-probe-libarchive.yml): every test BINDIR/libarchive_test.exe -h
      lists, one at a time (libarchive_test.exe -vv -r REFDIR test_x), each from a fresh working directory. The
      harness makes its own TMPDIR/libarchive_test.exe.<time>-NNN work directory; TMPDIR is a short fixed root so
      path lengths stay close to those under Titania (Z:\\tmp\\uv\\tmp).
  replay_libarchive.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 15] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      in the bwrap sandboxes of replay_libuv.py (host / read-only, private PID/IPC/network namespaces, per-worker
      prefix, HOME, TMPDIR and XDG_RUNTIME_DIR); RESULTS/bin/libarchive/ref (the *.uu reference files, shared by
      both arches) is copied into each worker. Writes DIR/titania_libarchive_<arch>.tsv, DIR/diff_libarchive_<arch>.md
      and DIR/logs/<arch>/<test>.txt.
  replay_libarchive.py selftest

TSV rows: test<TAB>STATUS<TAB>exit_code; STATUS is PASS (exit 0, "Tests run: 1", "Tests failed: 0", no skips),
SKIP (the same with "Skips reported" > 0: some checks skipped, none failed), TIMEOUT (killed after --timeout) or
FAIL (anything else, also exit 0 without the harness's totals: lost output is not a pass). Fetch the results first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD libarchive_win26100_x64.tsv \\
      libarchive_win26100_x86.tsv bin/libarchive | tar -x -C R
"""
import argparse, os, platform, queue, re, shutil, sys, time
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # -I drops the script's directory
from replay_libuv import BOX, ROOT, STATUSES, TITANIA, run, write_tsv, load, sandbox, report
from replay_ninja import fresh_workdir

EXE = 'libarchive_test.exe'
NAME = r'test_\w+'      # a log file name and a harness pattern: no '*', '^' or '\\' (test_filter's wildcards)
LIST_LINE = re.compile(r'^  \d+: (%s)\s*$' % NAME, re.M)       # usage()'s "Available tests:" list
# MSVC failure_start(): "path\test_x.c(42): Assertion failed: ..." (skips use the same form, "SKIPPING: ...")
CAUSE = re.compile(r'^.*(\(\d+\): (?!SKIPPING)|unhandled exception|unimplemented|Segmentation fault|Aborted|'
                   r'INVALID Test|Unable to locate known reference file).*$', re.M)


def parse_list(text):
    return LIST_LINE.findall(text)


def total(text, what):
    m = re.search(r'^\s*%s:\s*(\d+)\s*$' % what, text, re.M)
    return int(m.group(1)) if m else None


def status_of(text, code, timed_out):
    if timed_out:
        return 'TIMEOUT'
    if code != 0 or total(text, 'Tests run') != 1 or total(text, 'Tests failed') != 0:
        return 'FAIL'
    skips = total(text, 'Skips reported')
    if skips is None:
        return 'FAIL'
    return 'SKIP' if skips else 'PASS'


def detail(text):
    """the line that says why a test failed (the first failed assertion), else the last line"""
    m = CAUSE.search(text)
    if m:
        return m.group(0).strip()[:200]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:200] if lines else '(no output)'


def args_for(refdir, name):
    return ['-vv', '-r', refdir, name]


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    exe = os.path.join(bindir, EXE)
    refdir = os.path.abspath(a.ref)
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'lawork')
    os.environ['TMPDIR'] = os.path.join(temp, 'la')     # the harness's first choice for its work directory
    os.makedirs(os.environ['TMPDIR'], exist_ok=True)
    # -h is no option: usage() lists the tests and exits 1
    code, _, text = run([exe, '-h'], bindir, os.path.join(logs, '_list.txt'), 120)
    names = parse_list(text)
    if not names:
        sys.exit('%s -h: exit %s, no tests listed' % (exe, code))
    rows = []
    for n in names:
        start = time.time()
        wd = fresh_workdir(work, n)
        code, timed_out, text = run([exe] + args_for(refdir, n), wd, os.path.join(logs, n + '.txt'), a.timeout)
        shutil.rmtree(wd, ignore_errors=True)
        st = status_of(text, code, timed_out)
        rows.append((n, st, code))
        if st not in ('PASS', 'SKIP'):
            print('%-7s %s (exit %s, %.1fs): %s' % (st, n, code, time.time() - start, detail(text)), flush=True)
    write_tsv(a.out, 'libarchive libarchive_test %s on Windows %s' % (os.path.basename(bindir), platform.version()),
              rows)
    print('%s: %s' % (a.out, ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)))


# ---- Titania replay ----

def replay_arch(a, arch, bwrap, scope):
    tsv = os.path.join(a.results, 'libarchive_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'bin', 'libarchive', arch)
    refdir = os.path.join(a.results, 'bin', 'libarchive', 'ref')
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, os.path.join(bindir, EXE), os.path.join(refdir, 'test_compat_gtar_1.tar.uu'), titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv, NAME)
    names = [n for n in oracle if not a.only or re.search(a.only, n)]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    os.makedirs(logs, exist_ok=True)
    # an absolute Windows path: the harness chdirs into its work directory before it opens a reference file
    ref = 'Z:' + (BOX + '/ref').replace('/', '\\')
    # one slot per worker: our own directory, rebuilt each run (shutil.rmtree does not follow the prefix's symlinks)
    slots = queue.Queue()
    for i in range(a.jobs):
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        shutil.rmtree(slot, ignore_errors=True)
        shutil.copytree(bindir, os.path.join(slot, 'bin'))
        shutil.copytree(refdir, os.path.join(slot, 'ref'))
        for d in ('pfx', 'tmp', 'run'):
            os.makedirs(os.path.join(slot, d))
        slots.put(slot)

    def warm(slot):     # creates the worker's prefix, outside any test's timeout
        r = run(scope + sandbox(bwrap, titania, slot, '', ['-h'], EXE), slot,
                os.path.join(logs, '_list_%s.txt' % os.path.basename(slot)), 300)
        names = parse_list(r[2])
        if not names:
            print('%s: -h under Titania: exit %s, no tests (%s)' % (os.path.basename(slot), r[0], detail(r[2])),
                  flush=True)
        return names

    def one(n):
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), n)
            start = time.time()
            code, timed_out, text = run(scope + sandbox(bwrap, titania, slot, 'run/' + n, args_for(ref, n), EXE),
                                        wd, os.path.join(logs, n + '.txt'), a.timeout)
            shutil.rmtree(wd, ignore_errors=True)
            return n, status_of(text, code, timed_out), code, time.time() - start, detail(text)
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        listed = next((l for l in list(pool.map(warm, list(slots.queue))) if l), [])
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_libarchive_%s.tsv' % arch), 'libarchive %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_libarchive_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        # group by format/area: test_read_format_zip_x -> read
        f.write(report(arch, header, oracle, rows, listed, 'logs/' + arch, 'libarchive', lambda n: n.split('_')[1]))
    print('%s: %s' % (arch, md), flush=True)


def cmd_replay(a):
    sys.path.insert(0, ROOT)
    from gen.wtest.run import require_bwrap, scope_prefix
    bwrap = require_bwrap()
    scope = scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, bwrap, scope)


def cmd_selftest(_):
    usage = ('Unrecognized option \'h\'\nUsage: libarchive_test.exe [options] <test> <test> ...\n'
             'Available tests:\n  0: test_acl_nfs4\n  1: test_archive_api_feature\n  637: test_zip_filename_encoding\n'
             '  -r <dir>   Path to dir containing reference files.\n  2: ../evil\n')
    assert parse_list(usage) == ['test_acl_nfs4', 'test_archive_api_feature', 'test_zip_filename_encoding'], \
        parse_list(usage)
    totals = ('\nTotals:\n  Tests run:                1\n  Tests failed:             %d\n'
              '  Assertions checked:      12\n  Assertions failed:        %d\n  Skips reported:           %d\n')
    ok, skip, bad = totals % (0, 0, 0), totals % (0, 0, 2), totals % (1, 3, 0)
    assert status_of(ok + '1 tests passed, no failures\n', 0, False) == 'PASS'
    assert status_of(skip, 0, False) == 'SKIP' and status_of(ok, 0, True) == 'TIMEOUT'
    assert status_of(bad, 1, False) == 'FAIL' and status_of(bad, 0, False) == 'FAIL'
    assert status_of('', 0, False) == 'FAIL' and status_of(ok, 3221225477, False) == 'FAIL'
    assert status_of(ok.replace('Tests run:                1', 'Tests run:                0'), 0, False) == 'FAIL'
    assert status_of(ok.replace('Skips', 'Skipz'), 0, False) == 'FAIL'
    fail = ('  0: test_x\nD:\\la\\test\\test_x.c(10): SKIPPING: symlink\n'
            'D:\\la\\test\\test_x.c(42): Assertion failed: Ints not equal\n      r=-30\n' + bad)
    assert detail(fail) == 'D:\\la\\test\\test_x.c(42): Assertion failed: Ints not equal', detail(fail)
    assert detail('*** INVALID Test test_y\nUsage: x\n') == '*** INVALID Test test_y' and detail('') == '(no output)'
    assert args_for('Z:\\tmp\\uv\\ref', 'test_x') == ['-vv', '-r', 'Z:\\tmp\\uv\\ref', 'test_x']
    oracle = {'test_read_a': ('PASS', '0'), 'test_read_b': ('PASS', '0'), 'test_write_c': ('FAIL', '1'),
              'test_sparse_d': ('SKIP', '0')}
    rows = [('test_read_a', 'PASS', 0, 0.1, ''), ('test_read_b', 'FAIL', 1, 0.2, 'why|x'),
            ('test_write_c', 'PASS', 0, 0.1, ''), ('test_sparse_d', 'TIMEOUT', 0, 15.0, '')]
    md = report('x64', 'h', oracle, rows, list(oracle) + ['test_new'], 'logs/x64', 'libarchive',
                lambda n: n.split('_')[1])
    assert md.startswith('# libarchive x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert 'not in the oracle: test_new' in md and '## Windows PASS, Titania not (1)' in md
    assert '### read (1)' in md and 'why\\|x' in md and '(logs/x64/test_read_b.txt)' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (1)' in md
    assert re.fullmatch(NAME, 'test_read_a') and not re.fullmatch(NAME, 'test_*') and not re.fullmatch(NAME, '../x')
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    w = sub.add_parser('windows')
    w.add_argument('bindir')
    w.add_argument('--ref', required=True, help='the directory of the *.uu reference files')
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
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/libarchive-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

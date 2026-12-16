#!/usr/bin/env python3
"""Run the conformance test units (built by "make conformance-bins") on real Windows, serially, for
.github/workflows/win-conformance.yml. Standard library only.

  run_winetest.py --units units.tsv --bins DIR --out DIR [--shard I/N] [--timeout 120]
  run_winetest.py --selftest      (Linux, in the bins job: WINETEST_ENV drift, sharding, unit list, run loop with
                                   mock units, summary)

units.tsv: test <tab> unit <tab> exe (relative to --bins), from "conformance.py units". Units run one at a time: they
share the clipboard, focus and HKCU. Each one runs in a fresh %TEMP%\\wt\\<n> with gen/wtest/run.py's WINETEST_ENV.
Writes OUT/<test>/<unit>.txt (output, then a "wtest-exitcode: N|timeout" footer that conformance.py parse-win-dir
reads), OUT/session-<I>.txt (the Windows session: 0 means no interactive desktop) and OUT/summary-<I>.tsv.
"""
import argparse, os, shutil, subprocess, sys, tempfile, time

# gen/wtest/run.py's WINETEST_ENV (it imports pwd, so it cannot be imported on Windows; --selftest compares the two)
WINETEST_ENV = {'WINETEST_PLATFORM': 'windows', 'WINETEST_DEBUG': '1', 'WINETEST_INTERACTIVE': '0',
                'WINETEST_REPORT_SUCCESS': '0', 'WINETEST_COLOR': '0'}
LOG_MAX = 64 << 20    # bytes: a unit that prints more is stopped, as by the timeout (gen/wtest/run.py)
FOOTER = 'wtest-exitcode: '


def read_units(path):
    """[(test, unit, exe)] in a stable order"""
    with open(path) as f:
        rows = [l.rstrip('\n').split('\t') for l in f if l.strip() and not l.startswith('#')]
    bad = [r for r in rows if len(r) != 3 or not all(r)]
    if bad:
        sys.exit('%s: not "test<tab>unit<tab>exe": %r' % (path, bad[0]))
    return sorted(set(map(tuple, rows)))


def shard(units, spec):
    """the units of shard I of N ("I/N", 0 <= I < N): every N-th, so the heavy tests of one DLL spread out"""
    i, _, n = spec.partition('/')
    i, n = int(i), int(n)
    if not 0 <= i < n:
        sys.exit('--shard %s: need 0 <= I < N' % spec)
    return units[i::n]


def windows_setup():
    """-> the session id. Crashes end the process instead of waiting on a WER or critical-error dialog (inherited)."""
    import ctypes
    k32 = ctypes.windll.kernel32
    k32.SetErrorMode(0x0001 | 0x0002)    # SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX
    sid = ctypes.c_ulong()
    if not k32.ProcessIdToSessionId(k32.GetCurrentProcessId(), ctypes.byref(sid)):
        return 'unknown (error %d)' % ctypes.GetLastError()
    return str(sid.value)


def kill_tree(p):
    if os.name == 'nt':
        subprocess.run(['taskkill', '/T', '/F', '/PID', str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        p.kill()    # taskkill can miss a process that is just starting; harmless when it is gone
    except OSError:
        pass


def run_unit(exe, unit, log, cwd, timeout):
    """-> exit code, or 'timeout'"""
    shutil.rmtree(cwd, ignore_errors=True)
    os.makedirs(cwd)
    os.makedirs(os.path.dirname(log), exist_ok=True)
    start = time.time()
    with open(log, 'wb') as f:
        p = subprocess.Popen([exe, unit], cwd=cwd, env={**os.environ, **WINETEST_ENV},
                             stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT)
        code = None
        while code is None:
            try:
                code = p.wait(1)
            except subprocess.TimeoutExpired:
                if time.time() - start >= timeout or os.path.getsize(log) > LOG_MAX:
                    kill_tree(p)
                    p.wait()
                    code = 'timeout'
    with open(log, 'ab') as f:
        f.write(('\n%s%s\n' % (FOOTER, code)).encode())
    return code


def run(a):
    units = shard(read_units(a.units), a.shard)
    idx = a.shard.partition('/')[0]
    os.makedirs(a.out, exist_ok=True)
    session = windows_setup() if os.name == 'nt' else 'not windows'
    with open(os.path.join(a.out, 'session-%s.txt' % idx), 'w') as f:
        f.write('session %s\n' % session)
    print('shard %s: %d units, session %s' % (a.shard, len(units), session), flush=True)
    work = os.path.join(tempfile.gettempdir(), 'wt')
    rows = []
    for n, (test, unit, exe) in enumerate(units):
        path = os.path.join(a.bins, exe)
        start = time.time()
        try:
            code = run_unit(os.path.abspath(path), unit, os.path.join(a.out, test, unit + '.txt'),
                            os.path.join(work, str(n)), a.timeout)
        except OSError as e:    # one unit that cannot start must not end the shard; no footer: parse-win-dir skips it
            print('%s:%s cannot run: %s' % (test, unit, e), flush=True)
            continue
        rows.append((test, unit, str(code), '%.1f' % (time.time() - start)))
        print('%s:%s exit %s, %s s' % rows[-1], flush=True)
    write_summary(os.path.join(a.out, 'summary-%s.tsv' % idx), rows)
    bad = sum(r[2] != '0' for r in rows)
    print('shard %s: %d units ran, %d exit non-zero or time out, %d did not start' % (
        a.shard, len(rows), bad, len(units) - len(rows)))
    if len(rows) < len(units):    # e.g. Defender quarantined an exe: the job must not look green (artifacts still upload)
        sys.exit('shard %s: %d units did not start' % (a.shard, len(units) - len(rows)))


def write_summary(path, rows):
    with open(path, 'w') as f:
        f.write('# test\tunit\texit code or timeout\tseconds\n')
        f.writelines('\t'.join(r) + '\n' for r in rows)


def selftest():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../gen/wtest'))
    sys.dont_write_bytecode = True
    import run as wtest
    assert WINETEST_ENV == wtest.WINETEST_ENV, 'WINETEST_ENV differs from gen/wtest/run.py'
    with tempfile.TemporaryDirectory() as tmp:
        units = [('ntdll', 'u%d' % i, 'ntdll/ntdll_test.exe') for i in range(5)] + [
            ('titania/kernel32', 'slow', 'titania/kernel32/kernel32_test.exe')]
        tsv = os.path.join(tmp, 'units.tsv')
        with open(tsv, 'w') as f:
            f.write('# comment\n' + ''.join('\t'.join(u) + '\n' for u in reversed(units)) + '\n')
        got = read_units(tsv)
        assert got == sorted(units), got
        parts = [shard(got, '%d/3' % i) for i in range(3)]
        assert sorted(sum(parts, [])) == got and all(len(p) == 2 for p in parts), parts
        assert shard(got, '0/1') == got
        for bad in ('3/3', '-1/2'):
            try:
                shard(got, bad)
            except SystemExit:
                continue
            raise AssertionError('shard accepted ' + bad)
        # the run loop: a mock "exe" that prints a summary and exits with its failure count, one that hangs
        bins = os.path.join(tmp, 'bins')
        for test, _, exe in units:
            os.makedirs(os.path.join(bins, test), exist_ok=True)
            with open(os.path.join(bins, exe), 'w') as f:
                f.write('#!%s -I\nimport os, sys, time\nu = sys.argv[1]\n'
                        'assert os.environ["WINETEST_PLATFORM"] == "windows" and os.listdir(".") == []\n'
                        'if u == "slow": time.sleep(30)\n'
                        'n = int(u[1:]) %% 2\nprint("%%s.c:7: Test failed: x" %% u if n else "")\n'
                        'print("0a1b:%%s:0.1 9 tests executed (0 marked as todo, %%d failures), 0 skipped." %% (u, n))\n'
                        'sys.exit(n)\n' % sys.executable)
            os.chmod(os.path.join(bins, exe), 0o755)
        out = os.path.join(tmp, 'out')
        start = time.time()
        run(argparse.Namespace(units=tsv, bins=bins, out=out, shard='0/1', timeout=2))
        assert time.time() - start < 20, 'the timeout did not stop the hanging unit'
        with open(os.path.join(out, 'ntdll/u1.txt')) as f:
            text = f.read()
        assert 'u1.c:7: Test failed' in text and text.endswith('\nwtest-exitcode: 1\n'), text
        status = wtest.parse(text, 'u1', False, 1)
        assert status[:3] == ('fail', 9, 1), status
        with open(os.path.join(out, 'titania/kernel32/slow.txt')) as f:
            assert f.read().endswith('\nwtest-exitcode: timeout\n')
        with open(os.path.join(out, 'summary-0.tsv')) as f:
            summary = [l.split('\t')[:3] for l in f if not l.startswith('#')]
        assert summary == [['ntdll', 'u%d' % i, str(i % 2)] for i in range(5)] + [
            ['titania/kernel32', 'slow', 'timeout']], summary
        with open(os.path.join(out, 'session-0.txt')) as f:
            assert f.read().startswith('session ')
        with open(tsv, 'w') as f:    # with one unit that cannot start, run() exits non-zero after the others
            f.write('ntdll\tgone\tntdll/missing.exe\nntdll\tu0\tntdll/ntdll_test.exe\n')
        try:
            run(argparse.Namespace(units=tsv, bins=bins, out=out, shard='0/1', timeout=2))
        except SystemExit as e:
            assert e.code and 'did not start' in str(e.code), e.code
        else:
            raise AssertionError('a unit that did not start left the shard green')
        with open(os.path.join(out, 'summary-0.tsv')) as f:
            assert [l.split('\t')[:3] for l in f if not l.startswith('#')] == [['ntdll', 'u0', '0']]
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--units')
    ap.add_argument('--bins')
    ap.add_argument('--out')
    ap.add_argument('--shard', default='0/1', help='I/N: run every N-th unit, starting at the I-th (0-based)')
    ap.add_argument('--timeout', type=int, default=120)
    ap.add_argument('--selftest', action='store_true')
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not (a.units and a.bins and a.out):
        ap.error('--units, --bins and --out are needed')
    run(a)


if __name__ == '__main__':
    main()

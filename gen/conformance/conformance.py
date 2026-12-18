#!/usr/bin/env python3
"""Run the conformance tests (built by "make conformance-bins") and compare with the expected results.

  conformance.py run ARCH BUILD [-j N] [--timeout S] [--unit U] [--repeat N] test[:unit] ...   ("make conformance")
  conformance.py update ARCH BUILD [test ...]     the last results become the expected ones ("make conformance-update")
  conformance.py select [--base REF]              the tests the changed source files can affect ("make conformance")
  conformance.py table                            the table of docs/CONFORMANCE.md, from the expected results
  conformance.py units BUILD test ...             the built units: test, unit, exe (for tools/win_probe/run_winetest.py)
  conformance.py parse-win-dir DIR OUT_TSV        updates OUT_TSV with run_winetest.py's DIR/<test>/<unit>.txt
  conformance.py classify ARCH [--win TSV] [--out-tsv TSV]   Titania's expected results against Windows 11 26100's
  conformance.py selftest

A test is a DLL or program ("ntdll", "cmd": Wine's tests and Titania's own for it), or "all".
Every unit runs alone in gen/wtest/run.py's sandbox. Files, in tests/conformance/:
  expected-<arch>.tsv   unit, status, checks, the lines with failures ("rtl.c:12,15"; more than LINES_MAX: "+N")
  flaky.txt             lines (or "*": the status) that differ from run to run and are not compared
  status.txt            tests that are not built: deferred or nobuild, and why
  windows-26100-<arch>.tsv  the same columns as expected-<arch>.tsv, from a run on Windows 11 10.0.26100
                        (.github/workflows/win-conformance.yml; optional in run: lines failing on Win11 are
                        WINDRIFT and never regressions; lines passing on Titania but failing on Win11 warn [WINEISM])
Exit 1: something got worse (excluding WINDRIFT lines that also fail on Windows 11 26100). "missing": Titania has no such DLL, "noload": no DLL the test is linked to; "missing", "noload" and "deferred" never fail.
"""
import argparse, os, re, subprocess, sys, tempfile, time, types
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CONF = os.path.join(ROOT, 'tests/conformance')
sys.dont_write_bytecode = True
for d in (HERE, os.path.join(ROOT, 'gen/wtest'), os.path.join(ROOT, 'tests')):
    sys.path.insert(0, d)
import affected, mk     # noqa: E402 (tests/affected.py, mk.py)
import run as wtest     # noqa: E402 (gen/wtest/run.py)

RANK = {'ok': 0, 'fail': 1, 'timeout': 2, 'crash': 2, 'missing': 3, 'noload': 3}
# DXVK and VKD3D-Proton for the Direct3D tests (on software Vulkan): packaging/deps.sh's layout
D3D = os.environ.get('CONFORMANCE_D3D') or next((d for d in (os.path.join(ROOT, 'deps'), os.path.expanduser(
    '~/Projects/titania-deps/titania-built')) if os.path.isdir(d + '/dxvk')), '')
LINES_MAX = 300
NO_DLL = re.compile(r'^\[titania:\d+\] \S+_test\.exe: cannot load dependency (\S+)', re.M)
FAILED = re.compile(r'([\w.+-]+\.[ch]:\d+):\S* (?:Test failed|Test succeeded inside todo block|unhandled exception)')


# ---- the files in tests/conformance ----
def read_table(name):
    """the rows of a file in tests/conformance, without comments; [] when there is none"""
    try:
        with open(os.path.join(CONF, name)) as f:
            return [l.rstrip('\n').split('\t') for l in f if l.strip() and not l.startswith('#')]
    except FileNotFoundError:
        return []


def load_results(path):
    """unit -> {status, checks, lines: set, more: number of failing lines beyond the listed ones}"""
    out = {}
    if os.path.isfile(path):
        with open(path) as f:
            for l in f:
                if l.startswith('#') or not l.strip():
                    continue
                unit, status, checks, lines = (l.rstrip('\n').split('\t') + [''] * 3)[:4]
                got, more = set(), 0
                for word in lines.split():
                    if word[0] == '+':
                        more = int(word)
                        continue
                    f_, _, nums = word.rpartition(':')
                    got.update('%s:%s' % (f_, n) for n in nums.split(','))
                out[unit] = {'status': status, 'checks': int(checks or 0), 'lines': got, 'more': more}
    return out


def line_key(l):
    f, _, n = l.rpartition(':')
    return f, int(n)


def save_results(path, rows, head):
    with open(path + '.tmp', 'w') as f:
        f.write(head)
        for unit in sorted(rows):
            r = rows[unit]
            lines = sorted(r['lines'], key=line_key)
            more = r['more'] + len(lines) - len(lines[:LINES_MAX])
            by_file = {}
            for l in lines[:LINES_MAX]:
                name, n = line_key(l)
                by_file.setdefault(name, []).append(str(n))
            words = ['%s:%s' % (k, ','.join(v)) for k, v in by_file.items()] + (['+%d' % more] if more else [])
            f.write('\t'.join([unit, r['status'], str(r['checks']), ' '.join(words)]).rstrip('\t') + '\n')
    os.replace(path + '.tmp', path)


def load_flaky():
    out = {}
    for row in read_table('flaky.txt'):
        out.setdefault(row[0], set()).update(row[1].split() if len(row) > 1 else ['*'])
    return out


# ---- comparing ----
def fmt_lines(lines):
    return ' '.join(lines[:12]) + (' ... (%d lines)' % len(lines) if len(lines) > 12 else '')


def win_ref(win):
    """True when `win` is a usable Windows 11 26100 reference row (completed, not crash/timeout/noload/missing)"""
    return bool(win and win['status'] in ('ok', 'fail'))


def windrift_lines(old, new, flaky, win):
    """newly failing lines in `new` (relative to `old`) that also fail on real Windows 11 26100"""
    if not win_ref(win) or '*' in flaky or new['status'] not in ('ok', 'fail'):
        return []
    old_lines = old['lines'] if old and old['status'] in ('ok', 'fail') else set()
    return sorted((new['lines'] - old_lines - flaky) & win['lines'], key=line_key)


def wineism_lines(r, win, flaky):
    """lines failing on Windows 11 26100 that Titania passed (empty on bailout, LINES_MAX overflow, or invalid Win11 ref)"""
    if not win_ref(win) or '*' in flaky or r['status'] not in ('ok', 'fail'):
        return []
    if r['more'] or len(r['lines']) > LINES_MAX or r['checks'] < win['checks'] / 2:
        return []
    return sorted(win['lines'] - r['lines'] - flaky, key=line_key)


def worse(old, new, flaky, win=None):
    """why `new` is worse than `old`, or None; lines also failing on real Windows 11 26100 are WINDRIFT, never regressions"""
    wl = win['lines'] if win_ref(win) else set()
    windrift_fail = (new['status'] == 'fail' and bool(new['lines']) and not new['more']
                     and bool(new['lines'] & wl) and not (new['lines'] - wl - flaky))
    if not old:
        if new['status'] in ('ok', 'missing', 'noload') or windrift_fail:
            return None
        return 'no expected result yet (%s)' % new['status']
    if '*' in flaky:
        return None
    if RANK[new['status']] > RANK[old['status']]:
        if not (old['status'] == 'ok' and windrift_fail):
            return '%s -> %s' % (old['status'], new['status'])
    if RANK[new['status']] > 1 or RANK[old['status']] > 1:
        return None
    more = sorted(new['lines'] - old['lines'] - flaky - wl, key=line_key)
    if more and (not old['more'] or len(new['lines'] - flaky - wl) > len(old['lines'] - wl) + old['more']):
        return 'fails at ' + fmt_lines(more)
    if new['checks'] < old['checks'] / 2:
        return 'only %d checks, were %d' % (new['checks'], old['checks'])
    return None


def better(old, new, flaky):
    if not old or '*' in flaky:
        return None
    if RANK[new['status']] < RANK[old['status']]:
        return '%s -> %s' % (old['status'], new['status'])
    if RANK[new['status']] > 1:
        return None
    gone = old['lines'] - new['lines'] - flaky
    return '%d lines no longer fail' % len(gone) if gone and not old['more'] else None


def merge(old, new, flaky):
    """the row to record: flaky lines out, and the number of checks only when it really changed"""
    r = dict(new, lines=new['lines'] - flaky)
    if old and abs(old['checks'] - r['checks']) <= old['checks'] // 10:
        r['checks'] = old['checks']
    return r


# ---- running ----
def d3d_dirs(arch):
    dirs = [D3D + '/dxvk/' + ('x64' if arch == 'x86_64' else 'x32'),
            D3D + '/vkd3d-proton/' + ('x64' if arch == 'x86_64' else 'x86')]
    return [os.path.realpath(d) for d in dirs if D3D and os.path.isdir(d)]


def sandbox_args(a, out):
    wtest.require_bwrap()
    titania = os.path.realpath(a.titania or os.path.join(ROOT, a.build, 'titania'))
    if not os.path.isfile(titania):
        sys.exit('no Titania at %s: name one with TITANIA=' % titania)
    wtest.BINDS[:] = d3d_dirs(a.arch)
    if wtest.BINDS:
        wtest.TITANIA_ENV['TITANIA_DLL_PATH'] = ':'.join(wtest.BINDS)
    else:
        wtest.TITANIA_ENV.pop('TITANIA_DLL_PATH', None)
    return types.SimpleNamespace(titania=titania, arch=a.arch,
                                 out=out, timeout=a.timeout, headless=False, hosts=None, scope=wtest.scope_prefix())


def _parse_have_dlls(returncode, stdout, stderr, arch, dlls, ask):
    if returncode != 0 or '==\n' not in stdout:
        sys.exit('cannot list what Titania has (exit %d):\n%s' % (returncode, (stdout + stderr)[-500:]))
    found, _, unresolved = stdout.partition('==\n')
    files = {l.rpartition('/')[2].lower() for l in found.splitlines()
             if ('syswow64' if arch == 'x86_64' else 'system32') not in l.lower()}
    if 'kernel32.dll' not in files:
        sys.exit('cannot list what Titania has:\n' + (stdout + stderr)[-500:])
    for d in d3d_dirs(arch):
        files.update(f.lower() for f in os.listdir(d))
    return (dlls & files) | {a.partition('!')[0] for a in set(ask) - set(unresolved.split('\n'))}


def have_dlls(sb, exe, tests):
    """the names (lower case) of the DLLs and programs among `tests` (name -> source directory) that Titania has:
    a file in a fresh prefix's Windows directories, or a builtin that resolves one of the exports Wine's has"""
    dlls = {mk.test_vars(t, s)['TESTDLL'][0].lower() for t, s in tests.items()}
    dlls = {d if '.' in d else d + '.dll' for d in dlls}
    ask = []
    for d in sorted(dlls):
        name = d.removesuffix('.dll')
        spec = '%s/dlls/%s/%s.spec' % (mk.WINE, name, name)
        ask += ['%s!%s' % (d, e[3]) for e in (mk.spec_exports(spec, sb.arch) if mk.exists(spec) else ()) if e[3] != '@']
    cmd = wtest.sandbox(sb.titania, exe, '--list', False)
    cmd[cmd.index('--') + 3] = wtest.INNER.replace(
        '"$@"; exit $?', '"$@" >/dev/null 2>&1; find "$TITANIA_PREFIX"/drive_c/windows -maxdepth 3 -type f; '
        'echo ==; "$1" --resolve < /tmp/wtest/ask')
    with tempfile.NamedTemporaryFile('w', dir=sb.out) as f:
        f.write(''.join(a + '\n' for a in ask))
        f.flush()
        i = cmd.index('--unshare-pid')
        cmd[i:i] = ['--ro-bind', f.name, '/tmp/wtest/ask']
        p = subprocess.run(sb.scope + cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    return _parse_have_dlls(p.returncode, p.stdout, p.stderr, sb.arch, dlls, ask)


def run_one(sb, test, unit, exe):
    """-> the unit's result row"""
    r = wtest.run_unit(sb, test, unit, exe)
    log = os.path.join(sb.out, sb.arch, test, unit + '.txt')
    with open(log, errors='replace') as f:
        text = f.read(wtest.LOG_MAX)
    if len(text) > 1 << 20:     # logs stay small: the start and the end say enough
        with open(log, 'w') as f:
            f.write(text[:1 << 19] + '\n... (cut) ...\n' + text[-(1 << 19):])
    no_dll = NO_DLL.search(text)
    if r[2] == 'crash' and no_dll:
        r = r[:2] + ('noload',) + r[3:8] + ('does not load: ' + no_dll.group(1),)
    return {'status': r[2], 'checks': r[3], 'lines': set(FAILED.findall(text)), 'more': 0, 'note': r[8]}


def cmd_run(a):
    out = os.path.join(ROOT, a.build, 'conformance/run')
    os.makedirs(out, exist_ok=True)
    bins = os.path.join(ROOT, a.build, 'conformance/t')
    sb = sandbox_args(a, out)
    print('testing %s, built %s' % (sb.titania, time.strftime('%Y-%m-%d %H:%M', time.localtime(os.path.getmtime(sb.titania)))),
          flush=True)
    skip, flaky, all_tests = mk.not_built(), load_flaky(), mk.tests()
    expected = load_results(os.path.join(CONF, 'expected-%s.tsv' % a.arch))
    win_results = load_results(os.path.join(CONF, 'windows-26100-%s.tsv' % a.arch))
    wanted_list = mk.wanted([t + (':' + a.unit if a.unit else '') for t in a.tests])
    wanted_tests = {t: all_tests[t] for t, _ in wanted_list if t not in skip}
    have, jobs, rows = None, [], {}
    for test, unit in wanted_list:
        src = all_tests[test]
        units = [unit] if unit else mk.units_of(test, src)
        dll = mk.test_vars(test, src)['TESTDLL'][0].lower()
        if test in skip:
            rows.update({'%s:%s' % (test, u): {'status': skip[test][0]} for u in units})
            print('%-9s %s: %s' % (skip[test][0], test, skip[test][1]))
            continue
        exe = os.path.join(bins, test, mk.exe_of(test, src))
        if not os.path.isfile(exe):
            sys.exit('%s is not built: make conformance-bins DLL=%s' % (exe, test.split('/')[-1]))
        if have is None:
            have = have_dlls(sb, exe, wanted_tests)
        if (dll if '.' in dll else dll + '.dll') not in have:
            rows.update({'%s:%s' % (test, u): dict(status='missing', checks=0, lines=set(), more=0) for u in units})
        else:
            jobs += [(test, u, exe) for u in units]
    last = os.path.join(out, 'results-%s.tsv' % a.arch)
    results = load_results(last)
    results.update({u: r for u, r in rows.items() if r['status'] == 'missing'})
    reg, fix, windrift, wineisms, unsteady = [], [], [], {}, {}
    n = dict.fromkeys(RANK, 0)
    n['missing'] = sum(r['status'] == 'missing' for r in rows.values())

    def record(key, old, r, fl, win, why):
        results[key] = merge(old, r, fl)
        n[r['status']] += 1
        wi = wineism_lines(r, win, fl)
        if wi:
            wineisms[key] = wi
        if why:
            reg.append(key)
            print('%-9s %s: %s  %s' % ('WORSE' if old else 'NEW', key, why, r['note']), flush=True)
        else:
            b = better(old, r, fl)
            if b:
                fix.append(key)
                print('better    %s: %s' % (key, b), flush=True)
            wd = windrift_lines(old, r, fl, win)
            if wd:
                windrift.append(key)
                print('windrift  %s: %s (matches Win11)' % (key, fmt_lines(wd)), flush=True)
        save_results(last, results, '')

    def job(j):
        key = '%s:%s' % j[:2]
        return key, [run_one(sb, *j) for _ in range(a.repeat)]

    job_by_key = {'%s:%s' % j[:2]: j for j in jobs}
    retry = []
    try:
        with ThreadPoolExecutor(a.jobs) as pool:
            try:
                for key, got in pool.map(job, jobs):
                    r, old, fl, win = got[0], expected.get(key), flaky.get(key, set()), win_results.get(key)
                    if len({g['status'] for g in got}) > 1:
                        unsteady[key] = {'*'}
                        r = max(got, key=lambda g: RANK[g['status']])
                    elif len(got) > 1:
                        varying = set.union(*(g['lines'] for g in got)) - set.intersection(*(g['lines'] for g in got))
                        if varying:
                            unsteady[key] = varying
                    fl = fl | unsteady.get(key, set())
                    why = worse(old, r, fl, win)
                    if why and a.repeat == 1 and old:
                        retry.append((key, old, r, fl, win, why))
                        continue
                    record(key, old, r, fl, win, why)
            except KeyboardInterrupt:
                pool.shutdown(wait=False, cancel_futures=True)
                for p in list(wtest.RUNNING):
                    wtest.kill(p)
                raise
        # Once more, alone after the worker pool has drained: a load spike is no regression.
        for key, old, r, fl, win, why in retry:
            r2 = run_one(sb, *job_by_key[key])
            why2 = worse(old, r2, fl, win)
            if not why2:
                print('UNSTEADY  %s: %s the first time, not the second' % (key, why), flush=True)
                record(key, old, r2, fl, win, None)
            else:
                record(key, old, r2, fl, win, why2)
    except KeyboardInterrupt:
        for p in list(wtest.RUNNING):
            wtest.kill(p)
        sys.exit(130)
    save_results(last, results, '')
    wd_s = ', %d windrift' % len(windrift) if windrift else ''
    print('%s: %d ok, %d with failures, %d crash, %d time out, %d do not load, %d missing; %d worse, %d better%s   (logs: %s)' % (
        a.arch, n['ok'], n['fail'], n['crash'], n['timeout'], n['noload'], n['missing'], len(reg), len(fix), wd_s,
        os.path.relpath(os.path.join(out, a.arch), ROOT)))
    if wineisms:
        wi_n = sum(len(v) for v in wineisms.values())
        wi_u = len(wineisms)
        detail = ', '.join('%s (%s)' % (k, fmt_lines(v)) for k, v in sorted(wineisms.items())[:8])
        if wi_u > 8:
            detail += ' ... (+%d units)' % (wi_u - 8)
        print('[WINEISM] %d %s across %d %s pass on Titania but fail on Windows 11 26100: %s' % (
            wi_n, 'line' if wi_n == 1 else 'lines', wi_u, 'unit' if wi_u == 1 else 'units', detail))
    if unsteady:
        add_flaky(unsteady)
        print('%d units differ from run to run: added to tests/conformance/flaky.txt' % len(unsteady))
    if fix or reg or windrift:
        print('to record these results: make conformance-update%s' % (' ARCH=i386' if a.arch == 'i386' else ''))
    sys.exit(1 if reg else 0)


FLAKY_HEAD = """# What differs from run to run (timing, load) and is not compared: unit <tab> lines, or * for the status.
# make conformance DLL=... REPEAT=4 adds to it.
"""


def add_flaky(new):
    rows = load_flaky()
    for k, v in new.items():
        rows.setdefault(k, set()).update(v)
    with open(os.path.join(CONF, 'flaky.txt'), 'w') as f:
        f.write(FLAKY_HEAD)
        for k in sorted(rows):
            f.write('%s\t%s\n' % (k, '*' if '*' in rows[k] else ' '.join(sorted(rows[k], key=line_key))))


EXPECTED_HEAD = """# Expected results of the conformance tests (%s); written by "make conformance-update", see docs/CONFORMANCE.md.
# unit, status, checks (about), lines with failed checks
"""


def cmd_update(a):
    last = load_results(os.path.join(ROOT, a.build, 'conformance/run/results-%s.tsv' % a.arch))
    path = os.path.join(CONF, 'expected-%s.tsv' % a.arch)
    rows, all_tests, skip, flaky = load_results(path), mk.tests(), mk.not_built(), load_flaky()
    valid = {'%s:%s' % (t, u) for t, d in all_tests.items() if t not in skip for u in mk.units_of(t, d)}
    pick = {t for t, _ in mk.wanted(a.tests)} if a.tests else set(all_tests)
    changed = 0
    for key, r in last.items():
        if key in valid and key.rpartition(':')[0] in pick:
            r = merge(rows.get(key), r, flaky.get(key, set()))
            changed += r != rows.get(key)
            rows[key] = r
    rows = {k: r for k, r in rows.items() if k in valid}
    save_results(path, rows, EXPECTED_HEAD % a.arch)
    print('%s: %d units changed' % (os.path.relpath(path, ROOT), changed))


# ---- which tests a change can affect ----
def cmd_select(a):
    base = affected.git('merge-base', a.base, 'HEAD').strip()
    files = set(affected.git('diff', '--name-only', base).split())
    files |= set(affected.git('ls-files', '--others', '--exclude-standard').split())
    units, unknown = select(sorted(files))
    for f in unknown:
        print('cannot tell what %s affects: name the DLLs yourself' % f, file=sys.stderr)
    print(' '.join(units))


def select(files):
    """-> (units the files can affect, files it cannot tell about)"""
    all_tests, skip = mk.tests(), mk.not_built()
    bare_names = {t.removeprefix('titania/') for t in all_tests}
    units, unknown, todo = set(), [], list(files)
    while todo:
        f = todo.pop()
        m = re.match(r'tests/conformance/titania/([^/]+)/(.+)\.c$', f)
        if m:
            d, u = m.groups()
            t = 'titania/' + d
            if t in all_tests and t not in skip:
                if u in mk.units_of(t, all_tests[t]):
                    units.add('%s:%s' % (t, u))
                else:
                    units.add(t)
        if not f.startswith(('src/', 'include/')):
            continue
        if not f.endswith('.cpp'):
            inc = affected.includers(f)
            if len(inc) > affected.WIDE:
                unknown.append(f)
            else:
                todo += inc
            continue
        text = affected.read(f) or ''
        names = affected.src_names(text)
        dlls = {d.lower().removesuffix('.dll') for d in re.findall(r'TT_EXPORTS\(\s*"([^"]+)"', text)}
        stem = os.path.basename(f)[:-4]
        # foo_bar.cpp belongs to foo; the longest test name it starts with
        by_name = max((t for t in bare_names if stem == t or stem.startswith(t + '_')), key=len, default=None)
        cands = dlls | ({by_name} if by_name else set())
        cands = (cands | {'titania/' + d for d in cands}) & set(all_tests) - set(skip)
        found = False
        for t in sorted(cands):
            v = mk.test_vars(t, all_tests[t])
            for u in mk.units_of(t, all_tests[t]):
                used = affected.calls(mk.read(mk.source_file(all_tests[t], v, u + '.c')))
                used |= {n + s for n in used for s in 'AW'}
                if names & used:
                    units.add('%s:%s' % (t, u))
                    found = True
        if not found and by_name:
            fallbacks = [t for t in (by_name, 'titania/' + by_name) if t in all_tests and t not in skip]
            if fallbacks:
                units.update(fallbacks)
            else:
                unknown.append(f)
        elif not found:
            unknown.append(f)
    return sorted(units), sorted(unknown)


# ---- Windows 11 26100 as the reference (.github/workflows/win-conformance.yml) ----
FOOTER = re.compile(r'^wtest-exitcode: (\w+)\s*\Z', re.M)    # tools/win_probe/run_winetest.py
NOLOAD_CODES = (0xC0000135, 0xC0000139)    # STATUS_DLL_NOT_FOUND, STATUS_ENTRYPOINT_NOT_FOUND: Windows has no such DLL
WIN_HEAD = """# Results of the conformance tests (%s) on Windows 11 10.0.26100, from .github/workflows/win-conformance.yml.
# unit, status, checks, lines with failed checks
"""
CLASSES = ('BUG-P0', 'BUG', 'BAIL', 'WINEISM', 'WINDRIFT')


def cmd_units(a):
    bins = os.path.join(ROOT, a.build, 'conformance/t')
    all_tests, skip = mk.tests(), mk.not_built()
    for test, unit in mk.wanted(a.tests):
        exe = '%s/%s' % (test, mk.exe_of(test, all_tests[test]))
        if test in skip or not os.path.isfile(os.path.join(bins, exe)):
            print('%s: not built' % test, file=sys.stderr)
            continue
        for u in [unit] if unit else mk.units_of(test, all_tests[test]):
            print('%s\t%s\t%s' % (test, u, exe))


def parse_win_log(text, unit):
    """a run_winetest.py log -> the unit's result row (as run_one's), or None when the run was cut before the footer"""
    m = FOOTER.search(text)
    if not m:
        return None
    code = None if m.group(1) == 'timeout' else int(m.group(1))
    r = wtest.parse(text, unit, code is None, code)
    return {'status': 'noload' if code in NOLOAD_CODES else r[0], 'checks': r[1],
            'lines': set(FAILED.findall(text)), 'more': 0}


def cmd_parse_win_dir(a):
    rows, cut = load_results(a.out_tsv), []
    for top, _, files in os.walk(a.dir):
        if top == a.dir:    # run_winetest.py's session-*.txt and summary-*.tsv
            continue
        test = os.path.relpath(top, a.dir).replace(os.sep, '/')
        for name in sorted(f for f in files if f.endswith('.txt')):
            with open(os.path.join(top, name), 'rb') as f:
                text = f.read(wtest.LOG_MAX)    # and the end, with the footer, of a log the size limit stopped
                f.seek(max(f.tell(), os.fstat(f.fileno()).st_size - 4096))
                r = parse_win_log((text + f.read()).decode(errors='replace'), name[:-4])
            key = '%s:%s' % (test, name[:-4])
            if r:
                rows[key] = r
            else:
                cut.append(key)
    save_results(a.out_tsv, rows, WIN_HEAD % a.arch)
    print('%s: %d units%s' % (a.out_tsv, len(rows), '; no exit code, not recorded: ' + ' '.join(cut) if cut else ''))


def classify(tt, win, flaky):
    """Titania's results against Windows' -> [(class, unit, what)]: a failing line, or for BUG-P0/BAIL the unit"""
    out = []
    for key in sorted(tt.keys() & win.keys()):
        t, w, fl = tt[key], win[key], flaky.get(key, set())
        if '*' in fl or w['status'] not in ('ok', 'fail') or t['status'] in ('missing', 'noload'):
            continue    # Windows crashed or has no such DLL, or a status that differs from run to run: no reference
        if t['status'] in ('crash', 'timeout'):
            out.append(('BUG-P0', key, '%s; Windows %s' % (t['status'], w['status'])))
            continue
        bail = t['checks'] < w['checks'] / 2
        if bail:
            out.append(('BAIL', key, '%d checks, Windows %d' % (t['checks'], w['checks'])))
        tl, wl = t['lines'] - fl, w['lines'] - fl
        # a side with lines beyond LINES_MAX ("+N") may fail anywhere: no "passes there" claim against it
        out += [('BUG', key, l) for l in sorted(tl - wl, key=line_key) if not w['more']]
        out += [('WINDRIFT', key, l) for l in sorted(tl & wl, key=line_key)]
        # a unit Titania bailed out of never reached most of Windows' failing lines: not "passes on Titania"
        out += [('WINEISM', key, l) for l in sorted(wl - tl, key=line_key) if not t['more'] and not bail]
    return out


def cmd_classify(a):
    tt_path = os.path.join(CONF, 'expected-%s.tsv' % a.arch)
    win_path = a.win or os.path.join(CONF, 'windows-26100-%s.tsv' % a.arch)
    tt, win = load_results(tt_path), load_results(win_path)
    if not win:
        sys.exit('no Windows results in %s: the win-probe-results branch has them '
                 '(git show origin/win-probe-results:conformance/%s)' % (win_path, os.path.basename(win_path)))
    rows = classify(tt, win, load_flaky())
    by_test = {}
    for c, key, _ in rows:
        by_test.setdefault(key.rpartition(':')[0], dict.fromkeys(CLASSES, 0))[c] += 1
    total = {c: sum(n[c] for n in by_test.values()) for c in CLASSES}
    print('%s: Titania (%s) against Windows 11 26100 (%s), %d units in both' % (
        a.arch, os.path.relpath(tt_path, ROOT), win_path, len(tt.keys() & win.keys())))
    fmt = '%-24s' + ' %9s' * len(CLASSES)
    print(fmt % (('test',) + CLASSES))
    for t, n in sorted(by_test.items(), key=lambda kv: tuple(-kv[1][c] for c in CLASSES) + (kv[0],)):
        print(fmt % ((t,) + tuple(n[c] for c in CLASSES)))
    print(fmt % (('all',) + tuple(total[c] for c in CLASSES)))
    if a.out_tsv:
        with open(a.out_tsv, 'w') as f:
            f.write('# class\tunit\tline, or why\n')
            f.writelines('%s\t%s\t%s\n' % r for r in sorted(rows, key=lambda r: (CLASSES.index(r[0]), r[1])))


# ---- docs/CONFORMANCE.md ----
def cmd_table(a):
    exp = {arch: load_results(os.path.join(CONF, 'expected-%s.tsv' % arch)) for arch in mk.TRIPLE}
    skip = mk.not_built()
    cell = lambda rs: ' / '.join(str(sum(r['status'] in s for r in rs))
                                 for s in (('ok',), ('fail',), ('crash', 'timeout'), ('missing', 'noload')))
    lines, total = [], {arch: [] for arch in mk.TRIPLE}
    for t, src in sorted(mk.tests().items()):
        units = mk.units_of(t, src)
        if t in skip:
            lines.append('| %s | %d | %s | |' % (t, len(units), skip[t][0]))
            continue
        cells = []
        for arch in mk.TRIPLE:
            rs = [exp[arch]['%s:%s' % (t, u)] for u in units if '%s:%s' % (t, u) in exp[arch]]
            total[arch] += rs
            cells.append(cell(rs) if rs else '-')
        lines.append('| %s | %d | %s |' % (t, len(units), ' | '.join(cells)))
    lines.append('| **all** | %d | %s |' % (max(len(v) for v in total.values()),
                                            ' | '.join(cell(total[arch]) if total[arch] else '-' for arch in mk.TRIPLE)))
    table = ('| test | units | x64: ok / failures / crash or time-out / missing | i386 |\n|---|---|---|---|\n'
             + '\n'.join(lines) + '\n')
    path = os.path.join(ROOT, 'docs/CONFORMANCE.md')
    with open(path) as f:
        text = f.read()
    start, end = '<!-- table: make conformance-doc -->\n', '<!-- end of table -->'
    head, rest = text.split(start)
    with open(path, 'w') as f:
        f.write(head + start + table + end + rest.split(end)[1])


def cmd_selftest(_):
    row = lambda s, n=100, lines=(): {'status': s, 'checks': n, 'lines': set(lines), 'more': 0}
    no = set()
    assert not worse(row('ok'), row('ok'), no)
    assert worse(row('ok'), row('fail', 100, ['a.c:5']), no) and worse(row('fail'), row('crash'), no)
    assert worse(row('fail', 100, ['a.c:5']), row('fail', 100, ['a.c:5', 'a.c:7']), no) == 'fails at a.c:7'
    assert not worse(row('fail', 100, ['a.c:5']), row('fail', 100, ['a.c:5', 'a.c:7']), {'a.c:7'})
    assert not worse(row('ok'), row('fail', 100, ['a.c:7']), no, row('fail', 100, ['a.c:7']))
    assert worse(row('ok'), row('fail', 100, ['a.c:7']), no, row('ok', 100)) == 'ok -> fail'
    assert wineism_lines(row('ok', 100), row('fail', 100, ['a.c:7']), no) == ['a.c:7']
    assert wineism_lines(row('ok', 10), row('fail', 100, ['a.c:7']), no) == []
    assert not worse(row('ok'), row('crash'), {'*'}) and worse(row('ok', 100), row('ok', 40), no)
    assert worse(None, row('fail'), no) and not worse(None, row('ok'), no)
    assert not worse(None, row('noload'), no) and not worse(row('missing'), row('noload'), no) and worse(row('ok'), row('noload'), no)
    assert worse(row('crash'), row('noload'), no) and worse(row('crash'), row('missing'), no)
    assert better(row('fail', 100, ['a.c:5']), row('ok'), no) and not better(row('ok'), row('ok'), no)
    assert not worse(row('crash'), row('fail', 9, ['a.c:1']), no)
    many = dict(row('fail', 9, ['a.c:%d' % i for i in range(LINES_MAX)]), more=4)
    assert not worse(many, row('fail', 9, ['a.c:%d' % i for i in range(1, LINES_MAX + 4)]), no)
    # M3: flaky lines are excluded when comparing against old['more'] cap, and todo successes match FAILED
    assert not worse(many, row('fail', 9, ['a.c:%d' % i for i in range(1, LINES_MAX + 4)] + ['a.c:9999']), {'a.c:9999'})
    assert merge(row('ok', 100), row('ok', 105), no)['checks'] == 100
    assert merge(None, row('fail', 1, ['a.c:5']), {'a.c:5'})['lines'] == set()
    assert FAILED.findall('x.c:12:0.5 Test failed: no\nnoise y.c:3: Test failed: ctx: z\n'
                          'z.c:8: Test succeeded inside todo block: ok\n') == ['x.c:12', 'y.c:3', 'z.c:8']
    tmp = os.path.join(CONF, '.selftest.tsv')
    rows = {'a:b': many, 'a:c': row('crash', 0)}
    save_results(tmp, rows, '# head\n')
    try:
        assert load_results(tmp) == rows
    finally:
        os.remove(tmp)
    # Windows 26100: run_winetest.py logs and the five classes
    summ = '0a1b:rtl:0.5 %d tests executed (0 marked as todo, %d failures), 0 skipped.\n'
    assert parse_win_log('rtl.c:5: Test failed: x\n' + summ % (40, 1) + 'wtest-exitcode: 1\n', 'rtl') == \
        row('fail', 40, ['rtl.c:5'])
    assert parse_win_log(summ % (40, 0) + '\nwtest-exitcode: 0\n', 'rtl') == row('ok', 40)
    assert parse_win_log('x\nwtest-exitcode: timeout\n', 'rtl')['status'] == 'timeout'
    assert parse_win_log('x\nwtest-exitcode: 3221225781\n', 'rtl')['status'] == 'noload'
    assert parse_win_log('x\nwtest-exitcode: 3221225477\n', 'rtl')['status'] == 'crash'
    assert parse_win_log(summ % (40, 0), 'rtl') is None
    tt = {'a:p0': row('crash', 0), 'a:line': row('fail', 90, ['a.c:1', 'a.c:2']), 'b:bail': row('ok', 10),
          'b:wineism': row('ok', 50), 'b:noref': row('fail', 9, ['b.c:1']), 'b:flaky': row('fail', 9, ['b.c:3']),
          'b:cut': dict(row('fail', 9, ['b.c:1']), more=5), 'b:titania-only': row('crash')}
    win = {'a:p0': row('ok', 50), 'a:line': row('fail', 90, ['a.c:2', 'a.c:3']), 'b:bail': row('ok', 30),
           'b:wineism': row('fail', 50, ['b.c:9']), 'b:noref': row('crash'), 'b:flaky': row('fail', 9, ['b.c:3']),
           'b:cut': row('fail', 9, ['b.c:2']), 'c:windows-only': row('ok')}
    got = classify(tt, win, {'b:flaky': {'b.c:3'}})
    assert got == [('BUG', 'a:line', 'a.c:1'), ('WINDRIFT', 'a:line', 'a.c:2'), ('WINEISM', 'a:line', 'a.c:3'),
                   ('BUG-P0', 'a:p0', 'crash; Windows ok'), ('BAIL', 'b:bail', '10 checks, Windows 30'),
                   ('BUG', 'b:cut', 'b.c:1'), ('WINEISM', 'b:wineism', 'b.c:9')], got
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(d + '/w/titania/ntdll')
        with open(d + '/w/titania/ntdll/rtl.txt', 'w') as f:
            f.write('rtl.c:5: Test failed: x\n' + summ % (40, 1) + 'wtest-exitcode: 1\n')
        with open(d + '/w/titania/ntdll/cut.txt', 'w') as f:
            f.write('started\n')
        with open(d + '/w/titania/ntdll/big.txt', 'w', newline='\r\n') as f:    # past LOG_MAX, Windows newlines
            f.write('a.c:1: Test failed: x\n' + ' ' * wtest.LOG_MAX + '\nwtest-exitcode: timeout\n')
        with open(d + '/w/session-0.txt', 'w') as f:
            f.write('session 1\n')
        save_results(d + '/out.tsv', {'old:keep': row('ok', 3)}, '')
        cmd_parse_win_dir(types.SimpleNamespace(dir=d + '/w', out_tsv=d + '/out.tsv', arch='x86_64'))
        assert load_results(d + '/out.tsv') == {'old:keep': row('ok', 3), 'titania/ntdll:rtl': row('fail', 40, ['rtl.c:5']),
                                                  'titania/ntdll:big': row('timeout', 0, ['a.c:1'])}
    # H5: x86_64 spec_exports excludes arm64ec-only symbols and keeps -arch=!arm64ec
    specs32 = list(mk.spec_exports('tests/conformance/wine/dlls/kernel32/kernel32.spec', 'i386'))
    assert ('CreateFileW' in {s[3] for s in specs32}) and mk.def_name('stdcall', [], 'Beep', ['long', 'long'], 'i386') == 'Beep@8'
    specs64_k32 = {s[3] for s in mk.spec_exports('tests/conformance/wine/dlls/kernel32/kernel32.spec', 'x86_64')}
    specs64_nt = {s[3] for s in mk.spec_exports('tests/conformance/wine/dlls/ntdll/ntdll.spec', 'x86_64')}
    assert '__chkstk_arm64ec' not in specs64_k32 and 'KiUserEmulationDispatcher' not in specs64_nt
    # H3: titania/<dll> testlist.c has a non-empty prerequisite (src dir) even without Makefile.in
    r_mk = mk.Rules('x86_64', 'build/conformance')
    r_mk.test('titania/kernel32', 'tests/conformance/titania/kernel32')
    tl_rule = next(l for l in r_mk.lines if l.startswith('build/conformance/t/titania/kernel32/testlist.c:'))
    assert tl_rule.split(':', 1)[1].strip() == 'tests/conformance/titania/kernel32', tl_rule
    # H4: select() includes titania/<dll> units for src changes and validates titania/<dll>/<file>.c
    sel_titania, _ = select(['tests/conformance/titania/kernel32/objects.c'])
    assert sel_titania == ['titania/kernel32:objects'], sel_titania
    sel_helper, _ = select(['tests/conformance/titania/kernel32/nonunit_helper.c'])
    assert sel_helper == ['titania/kernel32'], sel_helper
    sel_ws, _ = select(['src/ws2_32.cpp'])
    assert 'titania/ws2_32:names' in sel_ws, sel_ws
    # M1: _parse_have_dlls fails hard on non-zero returncode or missing == separator
    for rc, out_s in ((1, 'C:/windows/system32/kernel32.dll\n==\n'), (0, 'C:/windows/system32/kernel32.dll\n')):
        try:
            _parse_have_dlls(rc, out_s, 'err', 'x86_64', {'kernel32.dll'}, ['kernel32.dll!CreateFileW'])
        except SystemExit:
            pass
        else:
            raise AssertionError('_parse_have_dlls accepted rc=%d stdout=%r' % (rc, out_s))
    got_have = _parse_have_dlls(0, '/p/drive_c/windows/system32/kernel32.dll\n==\nfoo.dll!Bar\n', '',
                                'x86_64', {'kernel32.dll', 'foo.dll'}, ['foo.dll!Bar', 'kernel32.dll!CreateFileW'])
    assert 'kernel32.dll' in got_have and 'foo.dll' not in got_have, got_have
    # M4: partial coverage preserves 'own test' and prev_checked, keeps newly added untested exports
    import coverage
    st = coverage.compute_states(
        'foo', {'CheckedNow', 'PrevChecked', 'OwnOnly', 'WasCalled', 'BrandNew'},
        checked={'CheckedNow'}, own={'OwnOnly'}, called=set(), named=set(),
        missing=True, old_state={'WasCalled': 'called'}, prev_checked={'PrevChecked'},
    )
    assert st == {
        'CheckedNow': 'checked', 'PrevChecked': 'checked', 'OwnOnly': 'own test',
        'WasCalled': 'called', 'BrandNew': 'untested',
    }, st
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name, fn in (('run', cmd_run), ('update', cmd_update)):
        p = sub.add_parser(name)
        p.add_argument('arch', choices=list(mk.TRIPLE))
        p.add_argument('build', help='the build directory: build or build32')
        p.add_argument('tests', nargs='*' if name == 'update' else '+')
        p.set_defaults(fn=fn)
        if name == 'run':
            p.add_argument('-j', '--jobs', type=int, default=4)
            p.add_argument('--timeout', type=int, default=120)
            p.add_argument('--titania', help="the titania binary to test (default: the build directory's)")
            p.add_argument('--unit')
            p.add_argument('--repeat', type=int, default=1, help='run each unit N times and record what differs')
    p = sub.add_parser('select')
    p.add_argument('--base', default='origin/main')
    p.set_defaults(fn=cmd_select)
    sub.add_parser('table').set_defaults(fn=cmd_table)
    p = sub.add_parser('units')
    p.add_argument('build')
    p.add_argument('tests', nargs='+')
    p.set_defaults(fn=cmd_units)
    p = sub.add_parser('parse-win-dir')
    p.add_argument('dir')
    p.add_argument('out_tsv')
    p.add_argument('--arch', choices=list(mk.TRIPLE), default='x86_64', help='for the file header only')
    p.set_defaults(fn=cmd_parse_win_dir)
    p = sub.add_parser('classify')
    p.add_argument('arch', choices=list(mk.TRIPLE))
    p.add_argument('--win', help='Windows results (default: tests/conformance/windows-26100-ARCH.tsv)')
    p.add_argument('--out-tsv', help='write every finding: class, unit, line')
    p.set_defaults(fn=cmd_classify)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    a.fn(a)


if __name__ == '__main__':
    main()

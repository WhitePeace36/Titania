#!/usr/bin/env python3
"""Same binary, two OSes: replay the Win11 oracle binaries under Titania and diff against Windows' results.

  replay.py fetch [--remote titania-push] [--branch win-probe-results] [--out DIR]
  replay.py run SUITE ARCH [--results DIR] [--titania PATH] [--exe PATH] [--timeout 120] [--headless] [--out TSV]
  replay.py diff WIN_TSV TT_TSV [--flaky FILE] [--accepted FILE] [--stateful] [--out-tsv FILE] [--out-md FILE]
  replay.py queue [--results DIR] [--run] [--titania-x64 PATH] [--titania-x86 PATH] [--accepted FILE]
  replay.py selftest

fetch unpacks the win-probe-results tip into ~/.cache/titania-winoracle/<sha>/ (and points "latest" at it).
run starts bin/<suite>/<arch>/<suite>_<arch>.exe, <suite>_oracle.exe or the directory's only .exe (or --exe, e.g. a MinGW build) under build/titania (x64) or
build32/titania (x86) in gen/wtest/run.py's bwrap sandbox; the TSV ends with "#titania exit=N timeout=0|1".
Rows: v1 "key val err extra" or v2 "key status ret err detail" (after "#oracle v2 ..."); "#" lines, INFO rows and
rows Windows skipped (SKIP:...) are not compared. A divergence is EXC_DIFF (status), RET, ERR or DETAIL, in that
order; TT_MISSING: Titania has no such row (it died or stopped early). Not counted as failures: WIN_FLAKY (key in
flaky-<suite>-<arch>.txt: differed between two Windows runs), SKU (glob in tests/winoracle/accepted.tsv: Server SKU
behaviour) and, with --stateful (default for sweep*), TAINT: after the first real divergence in a domain (first
two dotted parts of the key) the domain's later rows follow from it. Exit 0: a work queue, not a gate.
"""
import argparse, fnmatch, os, re, shutil, subprocess, sys, tarfile, tempfile, time
from collections import defaultdict
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
CACHE = os.path.expanduser('~/.cache/titania-winoracle')
ACCEPTED = os.path.join(ROOT, 'tests/winoracle/accepted.tsv')
ARCH = {'x64': 'x64', 'x86_64': 'x64', 'amd64': 'x64', 'x86': 'x86', 'i386': 'x86', 'i686': 'x86'}
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
WIN_TSV = re.compile(r'^(\w+)_win26100_(x64|x86)\.tsv$')
UPSTREAM = '#upstream-oracle'     # tools/win_probe/run_upstream.py's TSVs: PASS/FAIL statuses, not this format
STATUS = re.compile(r'^(OK|INFO|TIMEOUT|(EXC|SKIP|CRASH):.*)$')    # the v2 status column
NOT_FAILURES = ('WIN_FLAKY', 'SKU', 'TAINT')
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, 'gen/wtest'))
import run as wtest     # noqa: E402 (gen/wtest/run.py: the sandbox)


# ---- files ----
def load(path):
    """-> (rows {key: (status, ret, err, detail)} in file order, meta {k: v} from #oracle/#titania lines)"""
    rows, meta, v2 = {}, {}, False
    with open(path, errors='replace') as f:
        for line in f:
            line = line.rstrip('\r\n')
            if line.startswith('#'):
                if line.startswith(UPSTREAM):
                    raise SystemExit('%s: an upstream-oracle TSV, compare it with tools/win_probe/run_upstream.py diff'
                                     % path)
                if line.startswith(('#oracle', '#titania')):
                    v2 |= line.startswith('#oracle v2')
                    meta.update(re.findall(r'(\w+)=(\S+)', line))
                continue
            if not line.strip():
                continue
            c = line.split('\t', 4)
            if v2 or (len(c) == 5 and STATUS.match(c[1])):
                key, row = c[0], tuple((c[1:] + [''] * 4)[:4])
            else:   # v1: val is the return value, extra (may hold tabs) the detail; status is OK
                c = line.split('\t', 3)
                key, row = c[0], ('OK',) + tuple((c[1:] + [''] * 3)[:3])
                if row[1].startswith('SKIP'):   # v1 oracles write a skip as the value: emit(k, "SKIP", "-", "-")
                    row = (row[1],) + row[1:]
            n, k = 1, key
            while k in rows:    # a repeated key stays a row of its own
                n += 1
                k = '%s#%d' % (key, n)
            rows[k] = row
    return rows, meta


def read_lines(path):
    """non-comment lines of a file, [] when path is None or missing"""
    if not path or not os.path.exists(path):
        return []
    with open(path, errors='replace') as f:
        return [s.rstrip('\r\n') for s in f if s.strip() and not s.startswith('#')]


def read_accepted(path):
    rules = []
    for line in read_lines(path):
        glob, _, reason = line.partition('\t')
        if not reason.strip():
            sys.exit('%s: every rule needs "key-glob<TAB>reason": %r' % (path, line))
        rules.append(glob.strip())
    return rules


# ---- diff ----
def domain(key):
    return '.'.join(key.split('.')[:2])


def classify(w, t):
    """the divergence class of one Windows row against Titania's, None when they match"""
    if t is None:
        return 'TT_MISSING'
    for i, cls in enumerate(('EXC_DIFF', 'RET', 'ERR', 'DETAIL')):
        if w[i] != t[i]:
            return cls
    return None


def diff(win, tt, flaky=(), accepted=(), stateful=False):
    """-> [(key, class, win_row, tt_row)] for every compared Windows row (class None: match)"""
    out, tainted, flaky = [], set(), {k.split('\t')[0].strip() for k in flaky}    # the key column of each line
    for key, w in win.items():
        if w[0] == 'INFO' or w[0].startswith('SKIP'):
            continue
        t = tt.get(key)
        if t is not None and t[0] == 'INFO':
            t = None
        cls = classify(w, t)
        base = key.split('#')[0]
        if cls and cls != 'TT_MISSING':
            if base in flaky:
                cls = 'WIN_FLAKY'
            elif any(fnmatch.fnmatchcase(base, g) for g in accepted):
                cls = 'SKU'
            elif stateful and domain(key) in tainted:
                cls = 'TAINT'
            elif stateful:
                tainted.add(domain(key))
        out.append((key, cls, w, t))
    return out


def summarize(result):
    """-> {domain: counters} in first-seen order; 'real' counts independent divergences"""
    s = {}
    for key, cls, _, _ in result:
        d = s.setdefault(domain(key), defaultdict(int, first=''))
        d['total'] += 1
        if cls is None:
            d['match'] += 1
        elif cls == 'TT_MISSING':
            d['missing'] += 1
        elif cls in NOT_FAILURES:
            d[cls.lower().replace('win_', '')] += 1
        else:
            d['real'] += 1
            d['first'] = d['first'] or '%s (%s)' % (key, cls)
    return s


COLS = ('total', 'match', 'real', 'taint', 'flaky', 'sku', 'missing')


def table(s, title):
    lines = ['## ' + title, '', '| domain | ' + ' | '.join(COLS) + ' | first divergence |',
             '|---' * (len(COLS) + 2) + '|']
    tot = defaultdict(int)
    for name, d in s.items():
        lines.append('| %s | %s | %s |' % (name, ' | '.join(str(d[c]) for c in COLS), d['first']))
        for c in COLS:
            tot[c] += d[c]
    lines.append('| **all** | %s | |' % ' | '.join(str(tot[c]) for c in COLS))
    return '\n'.join(lines) + '\n', tot


def diff_files(win_tsv, tt_tsv, flaky_file=None, accepted_file=ACCEPTED, stateful=None):
    win, wmeta = load(win_tsv)
    tt, tmeta = load(tt_tsv)
    suite = wmeta.get('suite') or os.path.basename(win_tsv)
    if stateful is None:
        stateful = suite.startswith('sweep')
    result = diff(win, tt, read_lines(flaky_file), read_accepted(accepted_file), stateful)
    stop = ' (Titania exit=%s timeout=%s)' % (tmeta.get('exit', '?'), tmeta.get('timeout', '?'))
    return result, summarize(result), '%s vs %s%s%s' % (os.path.basename(win_tsv), os.path.basename(tt_tsv),
                                                       stop, ', stateful' if stateful else '')


def cmd_diff(a):
    result, s, title = diff_files(a.win_tsv, a.tt_tsv, a.flaky, a.accepted, True if a.stateful else None)
    md, _ = table(s, title)
    print(md, end='')
    if a.out_tsv:
        with open(a.out_tsv, 'w') as f:
            f.write('#key\tclass\twin_status\twin_ret\twin_err\twin_detail\ttt_status\ttt_ret\ttt_err\ttt_detail\n')
            for key, cls, w, t in result:
                if cls:
                    f.write('\t'.join((key, cls) + w + (t or ('', '', '', ''))) + '\n')
    if a.out_md:
        with open(a.out_md, 'w') as f:
            f.write(md)


# ---- fetch ----
def git(*args):
    return subprocess.run(('git',) + args, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()


def inventory(results):
    """-> sorted [(suite, arch, win_tsv)] in a results tree"""
    found = []
    for p in Path(results).rglob('*_win26100_*.tsv'):
        m = WIN_TSV.match(p.name)
        if m and 'titania' not in p.relative_to(results).parts:     # not replay's own runs
            with open(p, errors='replace') as f:
                if f.readline().startswith(UPSTREAM):   # run_upstream.py's: same name pattern, other format
                    continue
            found.append((m.group(1), m.group(2), str(p)))
    return sorted(found)


def find(results, name):
    """the first file called name under results, else None"""
    return next((str(p) for p in sorted(Path(results).rglob(name))), None)


def exe_of(results, suite, arch):
    """win-probe.yml names it <suite>_<arch>.exe or <suite>_oracle.exe; else the directory's only .exe"""
    d = os.path.join(results, 'bin', suite, arch)
    for name in ('%s_%s.exe' % (suite, arch), '%s_oracle.exe' % suite):
        if os.path.isfile(os.path.join(d, name)):
            return os.path.join(d, name)
    exes = sorted(Path(d).glob('*.exe')) if os.path.isdir(d) else []
    return str(exes[0]) if len(exes) == 1 and exes[0].is_file() else None


def cmd_fetch(a):
    git('fetch', '--quiet', a.remote, a.branch)
    sha = git('rev-parse', 'FETCH_HEAD')
    out = a.out or os.path.join(CACHE, sha[:12])
    if not os.path.isdir(out):
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        tmp = tempfile.mkdtemp(prefix='.fetch-', dir=os.path.dirname(os.path.abspath(out)))
        try:    # unpacked beside the target and renamed: a half-written tree is never taken for a result
            arc = subprocess.Popen(['git', 'archive', '--format=tar', sha], cwd=ROOT, stdout=subprocess.PIPE)
            with tarfile.open(fileobj=arc.stdout, mode='r|') as tar:
                tar.extractall(tmp, filter='data')     # untrusted CI output: no links out, no devices
            if arc.wait():
                sys.exit('git archive %s failed' % sha)
            os.rename(tmp, out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if not a.out:
        link = os.path.join(CACHE, '.latest-new')
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(os.path.basename(out), link)
        os.replace(link, os.path.join(CACHE, 'latest'))
    print('%s %s -> %s' % (a.branch, sha[:12], out))
    for suite, arch, _ in inventory(out):
        print('  %-12s %s  exe=%s flaky=%s' % (suite, arch, 'yes' if exe_of(out, suite, arch) else 'no',
                                                'yes' if find(out, 'flaky-%s-%s.txt' % (suite, arch)) else 'no'))


# ---- run ----
def sandbox_cmd(titania, exe, headless):
    """gen/wtest/run.py's sandbox, without its unit argument (the oracles read argv), with the .exe's whole
    directory shown read-only at /tmp/wtest/bin so the DLLs and manifests shipped beside it load"""
    exe = os.path.realpath(exe)
    d = os.path.dirname(exe)
    if (d in ('/', '/home', '/run', '/tmp', '/dev', '/proc') or d.startswith(('/run/', '/dev/', '/proc/', '/tmp/wtest'))
            or any(h == d or h.startswith(d + '/') for h in wtest._real_homes())):
        sys.exit('refusing to bind-mount %s into the sandbox: give the oracle .exe a directory of its own' % d)
    cmd = wtest.sandbox(titania, exe, '', not headless)[:-1]
    i = cmd.index(exe)      # wtest binds only the file: --ro-bind EXE /tmp/wtest/NAME
    cmd[i:i + 2] = [d, '/tmp/wtest/bin']
    cmd[-1] = '/tmp/wtest/bin/' + os.path.basename(exe)
    return cmd


def run_one(suite, arch, results, titania=None, exe=None, timeout=120, out=None, headless=False):
    """-> the Titania TSV written, None when there is no binary to run"""
    exe = exe or exe_of(results, suite, arch)
    if not exe:
        print('%s %s: no oracle .exe in %s/bin/%s/%s and no --exe' % (suite, arch, results, suite, arch))
        return None
    titania = titania or os.path.join(ROOT, TITANIA[arch])
    if not os.access(titania, os.X_OK):
        sys.exit('no titania binary at %s' % titania)
    out = out or os.path.join(results, 'titania', '%s_titania_%s.tsv' % (suite, arch))
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    cmd = wtest.scope_prefix() + sandbox_cmd(titania, exe, headless)
    start, timed_out = time.time(), False
    err = os.path.splitext(out)[0] + '_err.log'
    with open(out, 'w') as so, open(err, 'w') as se:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=so, stderr=se, start_new_session=True)
        code = None
        while code is None:     # a hung or endlessly printing oracle is stopped, the whole PID namespace with it
            try:
                code = p.wait(1)
            except subprocess.TimeoutExpired:
                if time.time() - start >= timeout or os.path.getsize(out) + os.path.getsize(err) > wtest.LOG_MAX:
                    timed_out = True
                    wtest.kill(p)
                    code = p.wait()
    with open(out, 'a') as so:
        so.write('\n#titania exit=%d timeout=%d\n' % (code, timed_out))
    print('%s %s: exit %d%s, %.1f s -> %s' % (suite, arch, code, ' (timeout)' if timed_out else '',
                                              time.time() - start, out))
    return out


def cmd_run(a):
    run_one(a.suite, ARCH[a.arch], a.results, a.titania, a.exe, a.timeout, a.out, a.headless)


# ---- queue ----
def cmd_queue(a):
    work = []
    for suite, arch, win_tsv in inventory(a.results):
        tt = os.path.join(a.results, 'titania', '%s_titania_%s.tsv' % (suite, arch))
        if a.run:
            tt = run_one(suite, arch, a.results, a.titania_x64 if arch == 'x64' else a.titania_x86,
                         timeout=a.timeout, headless=a.headless) or tt
        if not os.path.exists(tt):
            continue
        _, s, _ = diff_files(win_tsv, tt, find(a.results, 'flaky-%s-%s.txt' % (suite, arch)), a.accepted)
        work += [(d['real'], d['missing'], suite, arch, name, d['first']) for name, d in s.items()
                 if d['real'] or d['missing']]
    work.sort(key=lambda w: (-w[0], -w[1], w[2], w[3], w[4]))
    print('| # | real | missing | suite | arch | domain | first divergence |\n|---|---|---|---|---|---|---|')
    for i, w in enumerate(work, 1):
        print('| %d | %d | %d | %s | %s | %s | %s |' % ((i,) + w))
    if not work:
        print('no divergences (or no Titania results under %s/titania: use --run)' % a.results)


# ---- selftest ----
def cmd_selftest(_):
    with tempfile.TemporaryDirectory() as d:
        def put(name, text):
            p = os.path.join(d, name)
            with open(p, 'w') as f:
                f.write(text)
            return p

        # v1: 4 columns, "#" lines skipped; a tab in the extra column does not make it v2
        v1 = put('sweep9_win26100_x64.tsv', '# sweep9\nfuzz.a.0\tv:1\t0\tc=1\nfuzz.a.1\tv:2\t5\ta\tb\n')
        rows, _ = load(v1)
        assert rows == {'fuzz.a.0': ('OK', 'v:1', '0', 'c=1'), 'fuzz.a.1': ('OK', 'v:2', '5', 'a\tb')}, rows
        rows, _ = load(put('s.tsv', 'k.s.1\tSKIP\t-\t-\nk.s.2\tSKIP:no audio\t-\t-\n'))   # v1 skip, in the value
        assert rows == {'k.s.1': ('SKIP', 'SKIP', '-', '-'), 'k.s.2': ('SKIP:no audio',) * 2 + ('-', '-')}, rows
        assert diff(rows, {'k.s.1': ('OK', '0', '0', '-')}, stateful=True) == [], 'a Windows skip is compared'
        rows, _ = load(put('h.tsv', 'k.y.1\tSKIP:no audio\t-\t-\t-\n'))     # v2 row without the header
        assert rows == {'k.y.1': ('SKIP:no audio', '-', '-', '-')}, rows
        # v2: header, 5 columns, INFO rows read but never compared, repeated keys kept apart
        v2 = put('w2.tsv', '#oracle v2 suite=core arch=x64 product=3\nk.x.1\tOK\t1\t0\t-\nk.x.2\tINFO\tbuild\t-\t-\n'
                           'k.x.1\tEXC:C0000005\t-\t-\t-\n')
        rows, meta = load(v2)
        assert meta['suite'] == 'core' and meta['product'] == '3', meta
        assert rows['k.x.1#2'] == ('EXC:C0000005', '-', '-', '-') and rows['k.x.2'][0] == 'INFO', rows
        # run_upstream.py's TSVs: same name pattern, PASS/FAIL statuses: load refuses them, the inventory skips them
        up = put('go_win26100_x64.tsv', '#upstream-oracle v1 suite=go arch=x64\ngo.os.A\tFAIL\t-\t-\t-\n')
        try:
            load(up)
            raise AssertionError('an upstream-oracle TSV loaded')
        except SystemExit:
            pass
        assert inventory(d) == [('sweep9', 'x64', v1)], inventory(d)

        def classes(win, tt, **kw):
            return {k: c for k, c, _, _ in diff(win, tt, **kw)}
        w = {'a.b.1': ('OK', '1', '0', 'x'), 'a.b.2': ('OK', '1', '0', 'x'), 'a.b.3': ('OK', '1', '0', 'x'),
             'a.b.4': ('OK', '1', '0', 'x'), 'a.b.5': ('INFO', 't', '', ''), 'a.b.6': ('SKIP:sku', '', '', '')}
        t = {'a.b.1': ('OK', '1', '0', 'x'), 'a.b.2': ('OK', '2', '0', 'x'), 'a.b.3': ('OK', '1', '5', 'x'),
             'a.b.4': ('EXC:C0000005', '-', '-', '-')}
        assert classes(w, t) == {'a.b.1': None, 'a.b.2': 'RET', 'a.b.3': 'ERR', 'a.b.4': 'EXC_DIFF'}
        assert classes({'a.b.1': ('OK', '1', '0', 'x')}, {'a.b.1': ('OK', '1', '0', 'y')}) == {'a.b.1': 'DETAIL'}
        # Titania stopped early: the rest is TT_MISSING, never TAINT, and it does not start a taint
        w = {'f.s.%d' % i: ('OK', str(i), '0', '-') for i in range(5)}
        t = {'f.s.0': w['f.s.0'], 'f.s.1': w['f.s.1']}
        assert classes(w, t, stateful=True) == {'f.s.0': None, 'f.s.1': None, 'f.s.2': 'TT_MISSING',
                                                'f.s.3': 'TT_MISSING', 'f.s.4': 'TT_MISSING'}
        # stateful: the first divergence of a domain is real, the domain's later ones TAINT, the next domain is clean
        w = {'fuzz.icu.0': ('OK', '1', '0', '-'), 'fuzz.icu.1': ('OK', '1', '0', '-'),
             'fuzz.icu.2': ('OK', '1', '0', '-'), 'fuzz.icu.3': ('OK', '1', '0', '-'),
             'fuzz.ktm.0': ('OK', '1', '0', '-'), 'fuzz.ktm.1': ('OK', '1', '0', '-')}
        t = dict(w, **{'fuzz.icu.1': ('OK', '2', '0', '-'), 'fuzz.icu.3': ('OK', '1', '6', '-'),
                       'fuzz.ktm.1': ('OK', '1', '0', 'z')})
        assert classes(w, t, stateful=True) == {'fuzz.icu.0': None, 'fuzz.icu.1': 'RET', 'fuzz.icu.2': None,
                                                'fuzz.icu.3': 'TAINT', 'fuzz.ktm.0': None, 'fuzz.ktm.1': 'DETAIL'}
        assert classes(w, t)['fuzz.icu.3'] == 'ERR'     # without --stateful every divergence counts
        # flaky and SKU rows are not failures and do not taint their domain
        c = classes(w, t, flaky=['fuzz.icu.1\tv:1 v:2'], accepted=['fuzz.ktm.*'], stateful=True)
        assert c['fuzz.icu.1'] == 'WIN_FLAKY' and c['fuzz.icu.3'] == 'ERR' and c['fuzz.ktm.1'] == 'SKU', c
        s = summarize(diff(w, t, flaky=['fuzz.icu.1'], accepted=['fuzz.ktm.*'], stateful=True))
        assert (s['fuzz.icu']['real'], s['fuzz.icu']['flaky'], s['fuzz.ktm']['sku']) == (1, 1, 1), s
        assert s['fuzz.icu']['first'] == 'fuzz.icu.3 (ERR)' and s['fuzz.ktm']['real'] == 0, s

        # the files end to end: v1 Windows against a v2 Titania run that stopped; sweep* turns stateful on
        tt = put('sweep9_titania_x64.tsv', '#oracle v2 suite=sweep9\nfuzz.a.0\tOK\tv:9\t0\tc=1\n'
                                           '\n#titania exit=139 timeout=0\n')
        acc = put('acc.tsv', '# key-glob\treason\nnope.*\tServer SKU has no audio\n')
        flk = put('flaky.txt', '# keys\nnone.0 \tdiffered\n')
        result, s, title = diff_files(v1, tt, flk, acc)
        assert [c for _, c, _, _ in result] == ['RET', 'TT_MISSING'] and 'exit=139' in title, (result, title)
        assert 'stateful' in title and s['fuzz.a']['missing'] == 1
        md, tot = table(s, title)
        assert '| fuzz.a | 2 | 0 | 1 | 0 | 0 | 0 | 1 | fuzz.a.0 (RET) |' in md and tot['real'] == 1, md
        bad = put('bad.tsv', 'k.*\n')
        try:
            read_accepted(bad)
            raise AssertionError('a rule without a reason must be refused')
        except SystemExit:
            pass
        # exe_of: <suite>_<arch>.exe, <suite>_oracle.exe, else the only .exe; none or several: None
        for suite, name in (('trap', 'trap_x64.exe'), ('loader', 'loader_oracle.exe'), ('odd', 'probe.exe')):
            os.makedirs(os.path.join(d, 'r', 'bin', suite, 'x64'))
            want = put('r/bin/%s/x64/%s' % (suite, name), '')
            if suite != 'odd':
                put('r/bin/%s/x64/helper.exe' % suite, '')     # a DLL host beside it does not confuse the pick
            assert exe_of(os.path.join(d, 'r'), suite, 'x64') == want, (suite, exe_of(os.path.join(d, 'r'), suite, 'x64'))
        put('r/bin/odd/x64/other.exe', '')
        assert exe_of(os.path.join(d, 'r'), 'odd', 'x64') is None and exe_of(os.path.join(d, 'r'), 'none', 'x86') is None
        # run: the oracle gets no extra argv, display and sound stay private
        if shutil.which('bwrap'):
            os.mkdir(os.path.join(d, 'bin'))
            exe, ti = put('bin/x.exe', ''), put('titania', '')
            cmd = sandbox_cmd(ti, exe, True)
            assert cmd[-2:] == [os.path.realpath(ti), '/tmp/wtest/bin/x.exe'], cmd[-3:]
            i = cmd.index(os.path.dirname(os.path.realpath(exe)))
            assert cmd[i - 1:i + 2] == ['--ro-bind', cmd[i], '/tmp/wtest/bin'] and os.path.realpath(exe) not in cmd
            env = {cmd[i + 1]: cmd[i + 2] for i, v in enumerate(cmd) if v == '--setenv'}
            assert 'WAYLAND_DISPLAY' not in env and env['PIPEWIRE_REMOTE'] == 'titania-no-such-server'
            for bad in ('/x.exe', os.path.join(os.path.expanduser('~'), 'x.exe')):
                try:
                    sandbox_cmd(ti, bad, True)
                    raise AssertionError('%s: its directory must not be shown in the sandbox' % bad)
                except SystemExit:
                    pass
            assert '--unshare-pid' in cmd and '--die-with-parent' in cmd and cmd[1:4] == ['--ro-bind', '/', '/']
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    latest = os.path.join(CACHE, 'latest')
    f = sub.add_parser('fetch')
    f.add_argument('--remote', default='titania-push')
    f.add_argument('--branch', default='win-probe-results')
    f.add_argument('--out', help='default: %s/<sha>' % CACHE)
    f.set_defaults(fn=cmd_fetch)
    r = sub.add_parser('run')
    r.add_argument('suite')
    r.add_argument('arch', choices=sorted(ARCH))
    r.add_argument('--results', default=latest)
    r.add_argument('--titania', help='default: build/titania (x64), build32/titania (x86)')
    r.add_argument('--exe', help='the oracle to run instead of the fetched MSVC build')
    r.add_argument('--out', help='default: RESULTS/titania/<suite>_titania_<arch>.tsv')
    d = sub.add_parser('diff')
    d.add_argument('win_tsv')
    d.add_argument('tt_tsv')
    d.add_argument('--flaky')
    d.add_argument('--accepted', default=ACCEPTED)
    d.add_argument('--stateful', action='store_true', help='taint per domain (default for sweep*)')
    d.add_argument('--out-tsv')
    d.add_argument('--out-md')
    d.set_defaults(fn=cmd_diff)
    q = sub.add_parser('queue')
    q.add_argument('--results', default=latest)
    q.add_argument('--run', action='store_true', help='run every suite with a fetched binary first')
    q.add_argument('--titania-x64')
    q.add_argument('--titania-x86')
    q.add_argument('--accepted', default=ACCEPTED)
    for p, fn in ((r, cmd_run), (q, cmd_queue)):
        p.add_argument('--timeout', type=int, default=120, help='seconds')
        p.add_argument('--headless', action='store_true', help='no private Weston')
        p.set_defaults(fn=fn)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    a.fn(a)


if __name__ == '__main__':
    main()

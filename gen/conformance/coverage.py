#!/usr/bin/env python3
"""Which of Titania's exports do the tests call?   ("make conformance-coverage [DLL=...]")

  coverage.py run ARCH BUILD [-j N] test[:unit] ...    runs the units with TITANIA_RELAY=count, keeps what they called
  coverage.py report ARCH BUILD [dll ...]              writes docs/conformance/<dll>.txt and the table in docs/CONFORMANCE.md

An export is
  checked      called by a conformance unit (the relay saw it) whose source names it
  own test     named in one of Titania's tests/*.c (they are not run here, and some only look whether it exists)
  called       called, but no test names it: something else the test does calls it, nothing looks at its result
  not reached  a conformance unit names it, but the call was not seen: skipped, or the unit crashes before it (a crash
               also loses the calls the unit made)
  untested     neither
Calls are counted by function name, so kernelbase!CreateFileW counts for kernel32's (the same function); Dll*
functions, which every DLL has its own of, count per DLL.
docs/conformance/<dll>.txt lists all unchecked exports (third column: why an export cannot be tested, kept across
runs) plus `# checked:` comment lines recording exports verified by conformance relay logs.
A report without calls for every conformance test preserves previously recorded `# checked:` and better states
without overwriting 'own test' or dropping newly added untested exports.
"""
import argparse, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import conformance as c     # noqa: E402 (also sets up the paths of the next ones)
import mk                   # noqa: E402
import run as wtest         # noqa: E402 (gen/wtest/run.py)

NETWORK = ('ws2_32 mswsock wsock32 iphlpapi dnsapi winhttp wininet urlmon httpapi secur32 schannel netapi32 wlanapi websocket '
           'dhcpcsvc rasapi32 fwpuclnt webservices winnsi netprofm').split()
CORE = ('ntdll kernel32 kernelbase advapi32 sechost user32 gdi32 combase ole32 oleaut32 rpcrt4 shell32 shlwapi shcore '
        'ucrtbase msvcrt bcrypt crypt32 version psapi').split()
CALL = re.compile(r'^\[titania:\d+\]\s+\d+\s+(\S+)!(\S+)$', re.M)
COMMENT = re.compile(r'"(?:[^"\\\n]|\\.)*"|/\*.*?\*/|//[^\n]*', re.S)
IDENT = re.compile(r'[A-Za-z_]\w*')
DOCS = os.path.join(c.ROOT, 'docs/conformance')
STATES = ['checked', 'own test', 'called', 'not reached', 'untested']
STATE_RANK = {s: i for i, s in enumerate(STATES)}


def key(dll, name):
    return '%s!%s' % (dll, name) if name.startswith('Dll') else name


def cmd_run(a):
    out = os.path.join(c.ROOT, a.build, 'conformance/relay')
    os.makedirs(out, exist_ok=True)
    # the counts are printed at exit, and after 100 s for units that run into the timeout
    wtest.TITANIA_ENV.update(TITANIA_RELAY='count', TITANIA_RELAY_DUMP_N='1000000', TITANIA_RELAY_DUMP_SECS='100')
    sb, all_tests, skip = c.sandbox_args(a, out), mk.tests(), mk.not_built()
    jobs = []
    for test, unit in mk.wanted(a.tests):
        src = all_tests[test]
        exe = os.path.join(c.ROOT, a.build, 'conformance/t', test, mk.exe_of(test, src))
        if test not in skip and os.path.isfile(exe):
            jobs += [(test, u, exe) for u in ([unit] if unit else mk.units_of(test, src))]

    def one(j):
        row = wtest.run_unit(sb, *j)
        log = os.path.join(out, a.arch, j[0], j[1] + '.txt')
        with open(log, errors='replace') as f:
            calls = sorted({'%s!%s' % (d.lower().removesuffix('.dll'), n) for d, n in CALL.findall(f.read(wtest.LOG_MAX))})
        with open(log, 'w') as f:       # the calls instead of the output
            f.write(''.join(x + '\n' for x in calls))
        return j, row[2], len(calls)
    with ThreadPoolExecutor(a.jobs) as pool:
        for j, status, n in pool.map(one, jobs):
            print('%-8s %s:%s called %d functions' % (status, j[0], j[1], n), flush=True)


def exports(sb, dlls):
    """dll -> its exports: the functions of Windows' that Titania resolves, and the ones of its TT_EXPORTS tables"""
    own = {d: set() for d in dlls}
    tables = subprocess.run([sys.executable, '-I', os.path.join(c.ROOT, 'gen/list_exports.py'), os.path.join(c.ROOT, 'src')],
                            capture_output=True, text=True, check=True).stdout
    for l in tables.splitlines():
        d, _, n = l.partition('\t')
        d = d.lower().removesuffix('.dll')
        if d in own and not n.startswith('#'):
            own[d].add(n)
    ask = []
    # Conditional-prefix builtins (mscoree, gameinput) crash `titania --resolve` because tt_prefix is NULL there.
    for d in dlls:
        if d in ('mscoree', 'gameinput'):
            continue
        spec = '%s/dlls/%s/%s.spec' % (mk.WINE, d, d)
        if mk.exists(spec):
            ask += ['%s.dll!%s' % (d, e[3]) for e in mk.spec_exports(spec, sb.arch)
                    if e[3] != '@' and not e[3].startswith(('__wine', 'wine_'))]
    cmd = wtest.sandbox(sb.titania, '/bin/true', '', False)
    with tempfile.NamedTemporaryFile('w', dir=sb.out) as f:
        f.write(''.join(x + '\n' for x in ask))
        f.flush()
        i = cmd.index('--unshare-pid')
        cmd[i:i] = ['--ro-bind', f.name, '/tmp/wtest/ask']
        cmd[cmd.index('--') + 3] = 'ulimit -c 0; mkdir -p $HOME $XDG_RUNTIME_DIR; "$1" --resolve < /tmp/wtest/ask'
        p = subprocess.run(sb.scope + cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    if p.returncode:
        sys.exit('titania --resolve failed: ' + p.stderr[-500:])
    for x in set(ask) - set(p.stdout.split('\n')):
        d, _, n = x.partition('.dll!')
        own[d].add(n)
    return own


def names_in(path):
    return set(IDENT.findall(COMMENT.sub(lambda m: m.group(0) if m.group(0)[0] == '"' else ' ', mk.read(path))))


def compute_states(dll, names, checked, own, called, named, missing, old_state, prev_checked):
    """Classify each export in `names`; when `missing` is truthy (partial run), preserve
    recorded prior checked/better states without overwriting 'own test' or dropping new untested exports."""
    state = {}
    for n in names:
        k = key(dll, n)
        shared = n.startswith('Dll')    # a name says nothing about which DLL's is meant
        cur = ('checked' if k in checked else 'own test' if n in own and not shared else 'called' if k in called
               else 'not reached' if n in named and not shared else 'untested')
        if missing:
            if n in prev_checked:
                cur = 'checked'
            elif n in old_state and old_state[n] in STATE_RANK and STATE_RANK[old_state[n]] < STATE_RANK[cur]:
                cur = old_state[n]
        state[n] = cur
    return state


def format_checked_lines(names):
    """Format sorted checked export names as `# checked:` comment lines, grouped by initial letter."""
    lines, cur, group = [], '', ''
    for n in sorted(names):
        g = n[0].upper() if n else ''
        if cur and (g != group or len(cur) + 1 + len(n) > 100):
            lines.append(cur + '\n')
            cur = ''
        cur = (cur + ' ' + n) if cur else ('# checked: ' + n)
        group = g
    if cur:
        lines.append(cur + '\n')
    return lines


def table_is_full():
    start, end = '<!-- coverage: make conformance-coverage -->\n', '<!-- end of coverage -->'
    path = os.path.join(c.ROOT, 'docs/CONFORMANCE.md')
    with open(path) as f:
        text = f.read()
    if start not in text:
        return False
    table = text.split(start, 1)[1].split(end, 1)[0]
    return bool(re.search(r'^\| \w+ \|', table, re.M)) and '*(partial:' not in table


def cmd_report(a):
    relay = os.path.join(c.ROOT, a.build, 'conformance/relay')
    os.makedirs(relay, exist_ok=True)
    a.timeout = 120
    sb = c.sandbox_args(a, relay)
    called, named, checked, own, missing = set(), set(), set(), set(), []
    skip = mk.not_built()
    for test, src in mk.tests().items():
        headers = set()
        v = mk.test_vars(test, src)
        for f in os.listdir(os.path.join(c.ROOT, src)):
            if f.endswith('.h'):
                headers |= names_in(src + '/' + f)
        for u in mk.units_of(test, src):
            log = os.path.join(relay, a.arch, test, u + '.txt')
            n = headers | names_in(mk.source_file(src, v, u + '.c'))
            named |= n
            if os.path.isfile(log):
                with open(log) as f:
                    got = {tuple(l.rstrip('\n').split('!', 1)) for l in f}
                called |= {key(*g) for g in got}
                checked |= {key(*g) for g in got if g[1] in n}
            elif test not in skip:
                missing.append(test)
    for f in sorted(os.listdir(os.path.join(c.ROOT, 'tests'))):
        if f.endswith('.c'):
            own |= names_in('tests/' + f)
    scope = a.dlls or NETWORK + CORE
    total = {}
    os.makedirs(DOCS, exist_ok=True)
    for d, names in exports(sb, scope).items():
        path = os.path.join(DOCS, d + '.txt')
        old_state, reasons, prev_checked = {}, {}, set()
        if os.path.isfile(path):
            with open(path) as f:
                for l in f:
                    if l.startswith('# checked:'):
                        prev_checked.update(l[len('# checked:'):].split())
                    elif not l.startswith('#') and l.strip():
                        r = l.rstrip('\n').split('\t')
                        old_state[r[0]] = r[1] if len(r) > 1 else 'untested'
                        if len(r) > 2:
                            reasons[r[0]] = r[2]
        state = compute_states(d, names, checked, own, called, named, bool(missing), old_state, prev_checked)
        count = total[d] = {s: sum(x == s for x in state.values()) for s in STATES}
        with open(path, 'w') as f:
            f.write('# %s: exports no test checks (gen/conformance/coverage.py). export, state, why it cannot be tested\n' % d)
            for n in sorted(names):
                if state[n] not in ('checked', 'own test'):
                    f.write('\t'.join([n, state[n]] + ([reasons[n]] if n in reasons else [])) + '\n')
            f.writelines(format_checked_lines(n for n in names if state[n] == 'checked'))
        print('%-14s %5d exports: %s' % (d, len(names), ', '.join('%d %s' % (count[s], s) for s in STATES)))
    if missing:
        n_miss = len(set(missing))
        if table_is_full():
            print('no calls recorded for %d tests, so the table stays as it is: make conformance-coverage DLL=all'
                  % n_miss)
        else:
            write_table(total, missing=n_miss)
            print('no calls recorded for %d tests (updated partial table; full run: make conformance-coverage DLL=all)'
                  % n_miss)
    else:
        write_table(total)


def write_table(total, missing=0):
    """the rows of `total` in docs/CONFORMANCE.md's coverage table; the other rows stay"""
    start, end = '<!-- coverage: make conformance-coverage -->\n', '<!-- end of coverage -->'
    path = os.path.join(c.ROOT, 'docs/CONFORMANCE.md')
    with open(path) as f:
        head, rest = f.read().split(start)
    table, tail = rest.split(end)
    rows = {m.group(1): m.group(0) for m in re.finditer(r'^\| (\w+) \|.*$', table, re.M)}
    for d, n in total.items():
        rows[d] = '| %s | %d | %s |' % (d, sum(n.values()), ' | '.join(str(n[s]) for s in STATES))
    rows.pop('all', None)
    rows.pop('DLL', None)
    order = [d for d in NETWORK + CORE if d in rows] + sorted(set(rows) - set(NETWORK + CORE))
    if not order:
        return
    sums = [sum(int(x) for x in col) for col in zip(*(rows[d].strip('| ').split(' | ')[1:] for d in order))]
    lines = ['| DLL | exports | %s |' % ' | '.join(STATES), '|---' * (len(STATES) + 2) + '|'] \
        + [rows[d] for d in order] + ['| all | %s |' % ' | '.join(map(str, sums))]
    if missing:
        lines.append('\n*(partial: %d tests had no relay log yet; run `make conformance-coverage DLL=all` for full counts)*'
                     % missing)
    with open(path, 'w') as f:
        f.write(head + start + '\n'.join(lines) + '\n' + end + tail)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name, fn in (('run', cmd_run), ('report', cmd_report)):
        p = sub.add_parser(name)
        p.add_argument('arch', choices=list(mk.TRIPLE))
        p.add_argument('build')
        p.add_argument('--titania')
        p.set_defaults(fn=fn)
        if name == 'run':
            p.add_argument('-j', '--jobs', type=int, default=4)
            p.add_argument('--timeout', type=int, default=120)
            p.add_argument('tests', nargs='+')
        else:
            p.add_argument('dlls', nargs='*')
    a = ap.parse_args()
    a.fn(a)


if __name__ == '__main__':
    main()

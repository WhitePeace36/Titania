#!/usr/bin/env python3
"""Which run() tests of tests/run_tests.sh a change can reach (make check-affected).

Usage: tests/affected.py [--base REF | --commit REV] [--explain] [--files FILE...]
  changed files: git diff BASE...HEAD, uncommitted and untracked files (--commit: that commit alone)
  stdout: NONE (no test can see the change), FULL, or an ERE for TITANIA_TEST_ONLY
  stderr: "affected: N tests (files)" / "affected: FULL (file: why)" / "affected: none (...)";
          --explain (or AFFECTED_EXPLAIN=1) adds file -> tests

Rules, in this order for each changed file (tests/affected.map first, then the automatic ones):
  - tests/affected.map: FULL, NONE, or an ERE on run() names that adds to the automatic rules
  - tests/run_tests.sh: the run() entries whose lines changed; any other changed line -> FULL
  - Makefile: the test programs of changed TESTS names and $(BUILD)/tests/ rules; any other line -> FULL
  - tests/<file>: the run() entries whose command or script uses it or a test program built from it
  - src/<f>.cpp: the run() entries whose test sources name a function f exports or implements (TT_EXPORTS
    tables, WINAPI tt_* definitions, A/W forms) or a CLSID it registers, and those of the test program
    named like f (wic_codecs -> wic, user32_ext -> user32ext)
  - a header or .inc: the selection of the files that include it (more than WIDE includers -> FULL)
  - anything that no rule reaches -> FULL (add a line to tests/affected.map)
"""
import fnmatch, functools, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WIDE = 12          # a header included by more source files than this is a core header: FULL
MAX_RE = 100000    # longer selections run FULL (an environment string is at most 128 KiB)
CALLS = r'(?:^|[\s;&|(])(run|run_serial|run_dxvk|remote_test)\s+"((?:[^"\\]|\\.)*)"'
SKIPS = r'(?:^|[\s;&|(])(?:skip|kwin_missing)\s+(?:"((?:[^"\\]|\\.)*)"|(\w+))'
STOP = re.compile(r'\s*(run|run_serial|run_dxvk|remote_test|par_group|par_flush|par_defer|par_serial_begin|par_serial_end|skip|fi|done|else|elif|esac|if|for|while|#|\}|\w+=)')
REFS = re.compile(r'[\w.+-]+\.(?:exe|dll|so)\b|(?:\.\./\.\./)?tests/[\w.-]+|(?:\.\./\.\./)?gen/[\w.-]+')
IDENT = re.compile(r'[A-Za-z_]\w*')


def calls(text):
    """What a test source can reach: names it calls or takes the address of (comments and other identifiers
    out: a local `select` or "connect" in a comment is no Winsock call), whole-identifier string literals
    (GetProcAddress) and CLSIDs."""
    out = set()
    def lit(m):
        if m.group(1) is None: return ' '   # a comment
        if re.fullmatch(r'[A-Za-z_]\w*', m.group(1)): out.add(m.group(1))
        return '""'
    text = re.sub(r'"((?:[^"\\\n]|\\.)*)"|/\*.*?\*/|//[^\n]*|\'(?:[^\'\\\n]|\\.)*\'', lit, text, flags=re.S)
    out.update(re.findall(r'(?<![\w.>])([A-Za-z_]\w*)\s*\(', text))
    out.update(re.findall(r'[(,=&]\s*([A-Za-z_]\w*)\s*[,);]', text))   # passed or stored as a pointer
    out.update(re.findall(r'\b(?:CLSID|IID)_\w+', text))
    return out


def git(*args):
    return subprocess.run(['git', '-C', ROOT] + list(args), capture_output=True, text=True, check=True).stdout


def read(path):
    try:
        with open(os.path.join(ROOT, path), encoding='utf-8', errors='replace') as f:
            return f.read()
    except OSError:
        return None


def unquote(s):  # a shell double-quoted string's text
    return re.sub(r'\\([\\"$`])', r'\1', s)


# ---- the runner: run() entries (name, line span, the files and programs they use) ----
def parse_runner(text):
    lines = text.split('\n')
    funcs, cur = {}, None
    for i, l in enumerate(lines):
        m = re.match(r'(\w+)\(\)\s*\{', l)
        if m: cur = m.group(1); funcs[cur] = []; continue
        if cur and l.startswith('}'): cur = None; continue
        if cur: funcs[cur].append(l)
    entries, labels = [], set()
    for i, l in enumerate(lines):
        for m in re.finditer(SKIPS, l):
            if m.group(1) or m.group(2): labels.add(unquote(m.group(1) or m.group(2)))
        m = re.search(CALLS, l)
        if not m or m.group(2).startswith('$'):
            continue
        end = i
        while end + 1 < len(lines) and lines[end + 1].strip() and not STOP.match(lines[end + 1]) \
                and not re.search(CALLS, lines[end + 1]):
            end += 1
        cmd = '\n'.join(lines[i:end + 1])
        if m.group(1) not in ('run', 'run_serial'):   # remote_test: the helper's own command
            cmd += '\n' + '\n'.join(funcs.get(m.group(1), []))
        entries.append({'name': unquote(m.group(2)), 'start': i + 1, 'end': end + 1, 'cmd': cmd})
    return entries, labels


def regions(text):
    """Line ranges (1-based) between two "#@ TAG" lines: the setup of the run() entries in them."""
    out, open_ = [], {}
    for i, l in enumerate(text.split('\n'), 1):
        m = re.match(r'\s*#@ (\w+)\s*$', l)
        if m:
            t = m.group(1)
            if t in open_: out.append((open_.pop(t), i))
            else: open_[t] = i
    return out


def setup_of(text, ents, n):
    """The run() entries a setup line (not in a run() command) prepares: those of its #@ regions, else those of
    its if/for/function block; None at the top level."""
    rs = [r for r in regions(text) if r[0] < n < r[1]]
    if rs:
        return [e for e in ents if any(a < e['start'] < b for a, b in rs)]
    b = block(text.split('\n'), n - 1)
    return None if b is None else [e for e in ents if b[0] < e['start'] <= b[1] + 1]


def norm_ref(r):
    return r[6:] if r.startswith('../../') else r


@functools.cache
def own_refs(path):
    """The names in a script's own text (searched once: hundreds of entries run the same scripts)."""
    text = read(path) if path.endswith(('.sh', '.py')) else None
    return {norm_ref(r) for r in REFS.findall(text or '') + ['tests/' + s for s in re.findall(r"""(?:^\. "\$\(dirname "\$0"\)/|'/(?=in_sandbox))([\w.-]+)""", text or '', re.M)]}


def script_refs(path, seen):
    """Programs and files a tests/ or gen/ script (and the scripts it runs) uses."""
    if path in seen: return set()
    seen.add(path)
    out = set()
    for r in own_refs(path):
        if r == 'tests/run_tests.sh': continue   # a script that names the runner (in a comment) is not run by it
        out.add(r)
        if r.startswith(('tests/', 'gen/')): out |= script_refs(r, seen)
    return out


# ---- the Makefile: test programs and what they are built from ----
def parse_make(text):
    tests = re.search(r'^TESTS\s*:=(.*)$', text, re.M).group(1).split()
    deps, adeps, cur = {}, {}, None   # artifact -> tests/ files; artifact -> artifacts it needs
    for l in text.split('\n'):
        m = re.match(r'\$\(BUILD\)/tests/(\S+?)\s*:(?!=)(.*)', l)
        if m and not l.startswith('\t'):
            cur = os.path.basename(m.group(1))
            if cur == '%.exe': cur = None; continue
            body = m.group(2)
        elif l.startswith('\t') and cur:
            body = l
        else:
            cur = None if not l.startswith('#') else cur
            continue
        deps.setdefault(cur, set()).update(re.findall(r'(?<![\w/])tests/[\w.-]+', body))
        adeps.setdefault(cur, set()).update(os.path.basename(x) for x in re.findall(r'\$\(BUILD\)/tests/(\S+?)(?=[\s|]|$)', body)
                                            if not x.endswith('.o'))
    for t in tests:   # the pattern rule: tests/%.c
        a = t + '.exe'
        if not any(d.endswith('.c') or d.endswith('.cpp') for d in deps.get(a, ())):
            deps.setdefault(a, set()).add('tests/' + t + '.c')
    return tests, deps, adeps


class Index:
    def __init__(self):
        self.runner = read('tests/run_tests.sh')
        self.entries, self.labels = parse_runner(self.runner)
        self.make = read('Makefile')
        self.tests, self.deps, self.adeps = parse_make(self.make)
        # artifact -> itself and the artifacts built with it (fakedll.dll -> dllpath.exe, files.exe)
        def users(a, seen):
            out = {a}
            for b, ds in self.adeps.items():
                if a in ds and b not in seen: seen.add(b); out |= users(b, seen)
            return out
        self.art_users = {a: users(a, {a}) for a in set(self.deps) | {x for ds in self.adeps.values() for x in ds}}
        # sources of an artifact (with the headers they include)
        self.art_src = {}
        for a in self.art_users:
            srcs, todo = set(), list(self.deps.get(a, ())) + [s for b in self.adeps.get(a, ()) for s in self.deps.get(b, ())]
            while todo:
                s = todo.pop()
                if s in srcs: continue
                srcs.add(s)
                t = read(s) if s.endswith(('.c', '.cpp', '.h', '.idl')) else None
                for h in re.findall(r'#\s*include\s+"([^"]+)"', t or ''):
                    todo.append(os.path.normpath(os.path.join(os.path.dirname(s), h)))
            self.art_src[a] = srcs
        # per entry: the files and programs it uses, and the identifiers of their sources
        prev = set()
        for e in self.entries:
            refs = {norm_ref(r) for r in REFS.findall(e['cmd'])}
            for r in list(refs):
                if r.startswith(('tests/', 'gen/')): refs |= script_refs(r, set())
            if not any(r.endswith(('.exe', '.dll', '.so')) for r in refs):
                refs |= prev   # a check on the previous test's output (uinput pad log, monitor capture)
            prev = {r for r in refs if r.endswith(('.exe', '.dll', '.so'))} or prev
            e['refs'] = refs
            srcs = set()
            for r in refs:
                b = os.path.basename(r)
                if b in self.art_src: srcs |= self.art_src[b]
            e['srcs'] = srcs
        self._tok, self._calls = {}, {}

    def tokens(self, e):
        key = id(e)
        if key not in self._tok:
            toks = set()
            for s in e['srcs']:
                if s not in self._calls:
                    self._calls[s] = {x for t in calls(read(s) or '') for x in (t, t + 'A', t + 'W')}
                toks |= self._calls[s]
            self._tok[key] = toks
        return self._tok[key]

    def by_artifacts(self, arts):
        arts = set().union(*(self.art_users.get(a, {a}) for a in arts)) if arts else set()
        return [e for e in self.entries if any(os.path.basename(r) in arts for r in e['refs'])]

    def by_file(self, path):
        """A tests/ file: the entries that use it or a program built from it, and those whose setup uses it."""
        arts = {a for a, ss in self.art_src.items() if path in ss}
        got = [e for e in self.entries if path in e['refs'] or any(os.path.basename(r) in arts for r in e['refs'])]
        for n, l in enumerate(self.runner.split('\n'), 1):
            if path in {norm_ref(r) for r in REFS.findall(l)} and not any(e['start'] <= n <= e['end'] for e in self.entries):
                got += setup_of(self.runner, self.entries, n) or []
        return got


# ---- src/: what a source file exports ----
def src_names(text):
    names = set()
    for m in re.finditer(r'TT_EXPORTS\(\s*"[^"]+"\s*,\s*\w+\s*,(.*?)\)\s*$', text, re.S | re.M):
        for x in re.finditer(r'TT_X\((\w+)\)|\{\s*"([^"#][^"]*)"\s*,', m.group(1)):
            names.add(x.group(1) or x.group(2))
    for l in text.split('\n'):   # definitions (at the top level: cdecl CRT functions have no WINAPI)
        if ('WINAPI' in l or re.match(r'[A-Za-z_]', l)) and not l.rstrip().endswith(';'):
            names.update(re.findall(r'\btt_(\w+)\s*\(', l)[:1])
    names.update(re.findall(r'TT_COM_CLASS\(\s*\w+\s*,\s*(\w+)', text))
    return {n for n in names if re.fullmatch(r'\w+', n) and len(n) > 3}


def includers(path):
    base = os.path.basename(path)
    out = []
    for d in ('src', 'src/util', 'include'):
        dp = os.path.join(ROOT, d)
        if not os.path.isdir(dp): continue
        for f in sorted(os.listdir(dp)):
            p = d + '/' + f
            if p != path and f.endswith(('.cpp', '.h', '.inc')) and \
                    re.search(r'#\s*include\s+"(?:[^"]*/)?' + re.escape(base) + '"', read(p) or ''):
                out.append(p)
    return out


def load_map():
    rules = []
    for n, l in enumerate((read('tests/affected.map') or '').split('\n'), 1):
        l = l.split(' #', 1)[0].strip() if not l.lstrip().startswith('#') else ''
        if l:
            glob, _, act = l.partition(' ')
            rules.append((glob, act.strip(), n))
    return rules


# ---- the diff of the runner and the Makefile ----
def hunks(rev_a, rev_b, path):
    """(old line numbers, new line numbers) changed in path between two revisions (rev_b None: the work tree)."""
    args = ['diff', '-U0', '--no-renames', rev_a] + ([rev_b] if rev_b else []) + ['--', path]
    old, new = [], []
    for m in re.finditer(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@', git(*args), re.M):
        o, oc, n, nc = int(m.group(1)), int(m.group(2) or 1), int(m.group(3)), int(m.group(4) or 1)
        old += range(o, o + oc); new += range(n, n + nc)
    return old, new


def show(rev, path):
    return git('show', f'{rev}:{path}') if rev else read(path)


def indent(l):
    return len(l) - len(l.lstrip())


OPENER = re.compile(r'\s*(?:if|for|while|case)\b|\s*\w+\(\)\s*\{')


def block(lines, i):
    """The lines (0-based, inclusive) of the if/for/while/case/function block a setup line belongs to, None at
    the top level: its run() entries are the tests the line prepares."""
    k = indent(lines[i])
    if not OPENER.match(lines[i]) or re.match(r'\s*if\b.*\bfi\s*$', lines[i]):
        if k == 0: return None
        j = i - 1
        while j >= 0 and (not lines[j].strip() or indent(lines[j]) >= k or re.match(r'\s*(else|elif)\b', lines[j])):
            j -= 1
        if j < 0: return None
        i, k = j, indent(lines[j])
    e = i + 1
    while e < len(lines) and (not lines[e].strip() or indent(lines[e]) > k or re.match(r'\s*(else|elif)\b', lines[e])):
        e += 1
    return i, e


def runner_change(idx, rev_a, rev_b):
    old, new = hunks(rev_a, rev_b, 'tests/run_tests.sh')
    picked = set()
    for nums, rev in ((new, rev_b), (old, rev_a)):
        text = show(rev, 'tests/run_tests.sh')
        lines = text.split('\n')
        ents = parse_runner(text)[0]
        for n in nums:
            l = lines[n - 1].strip() if n - 1 < len(lines) else ''
            hit = [e for e in ents if e['start'] <= n <= e['end']]
            if not hit and l and not l.startswith('#'):
                hit = setup_of(text, ents, n)
                if hit is None: return None, f'line {n} outside run() and blocks'
                if not hit: return None, f'line {n} in a block without run()'
            if nums is new: picked |= {e['name'] for e in hit}
    return {e['name'] for e in idx.entries if e['name'] in picked}, None


def make_change(idx, rev_a, rev_b):
    old, new = hunks(rev_a, rev_b, 'Makefile')
    arts = set()
    texts = {}
    for side, nums, rev in (('new', new, rev_b), ('old', old, rev_a)):
        texts[side] = show(rev, 'Makefile')
        lines = texts[side].split('\n')
        for n in nums:
            l = lines[n - 1] if n - 1 < len(lines) else ''
            if not l.strip() or l.startswith('#'): continue
            if re.match(r'TESTS\s*:=', l): continue
            i = n - 1
            while i > 0 and lines[i].startswith('\t'): i -= 1
            m = re.match(r'\$\(BUILD\)/tests/(\S+?)\s*:(?!=)', lines[i])
            if not m or m.group(1) == '%.exe': return None, f'line {n} is not a test program rule'
            arts.add(os.path.basename(m.group(1)))
    t_new = set(parse_make(texts['new'])[0]); t_old = set(parse_make(texts['old'])[0])
    arts |= {t + '.exe' for t in t_new ^ t_old}
    return arts, None


def main():
    argv = sys.argv[1:]
    explain = '--explain' in argv or os.environ.get('AFFECTED_EXPLAIN', '0') not in ('', '0')
    base = 'origin/main'; commit = None
    if '--base' in argv: base = argv[argv.index('--base') + 1]
    if '--commit' in argv: commit = argv[argv.index('--commit') + 1]
    if '--files' in argv:   # these files as the change (the runner and the Makefile: against BASE)
        rev_a, rev_b = git('merge-base', base, 'HEAD').strip(), None
        files = argv[argv.index('--files') + 1:]
    elif commit:
        rev_a, rev_b = commit + '^', commit
        files = git('diff', '--name-only', '--no-renames', rev_a, rev_b).split()
    else:
        rev_a, rev_b = git('merge-base', base, 'HEAD').strip(), None
        files = set(git('diff', '--name-only', '--no-renames', rev_a + '...HEAD').split())
        files |= set(git('diff', '--name-only', '--no-renames', 'HEAD').split())
        files |= set(git('ls-files', '--others', '--exclude-standard').split())
        files = sorted(files)

    def out(sel, line, why=()):
        print(line, file=sys.stderr)
        if explain:
            for f, names in why:
                print(f'  {f} -> ' + ('; '.join(n.split(' (')[0] for n in names) if not isinstance(names, str) else names),
                      file=sys.stderr)
        print(sel)

    rules = load_map()
    idx = None
    selected, why, full = set(), [], None
    srcidx, common = {}, set()
    for f in files:
        acts = [(a, n) for g, a, n in rules if fnmatch.fnmatch(f, g)]
        if any(a == 'FULL' for a, _ in acts):
            full = full or (f, f'tests/affected.map:{[n for a, n in acts if a == "FULL"][0]}'); why.append((f, 'FULL')); continue
        if any(a == 'NONE' for a, _ in acts):
            why.append((f, 'none')); continue
        idx = idx or Index()
        names, more, reason = set(), set(), None
        for a, _ in acts:
            rx = re.compile(a.lstrip('+'))
            (more if a[0] == '+' else names).update(e['name'] for e in idx.entries if rx.search(e['name']))

        def src_sel(p, seen):
            if p in seen: return set(), None
            seen.add(p)
            if p.endswith('.cpp'):
                text = read(p)
                if text is None: return set(), 'deleted'
                if not srcidx:   # names many DLLs define (DllGetClassObject, DllMain) say nothing about which one
                    for q in os.listdir(os.path.join(ROOT, 'src')):
                        if q.endswith('.cpp'): srcidx['src/' + q] = src_names(read('src/' + q))
                    seen_n = {}
                    for ns in srcidx.values():
                        for n_ in ns: seen_n[n_] = seen_n.get(n_, 0) + 1
                    common.update(n_ for n_, c in seen_n.items() if c > 3)
                ex = srcidx.get(p) or src_names(text)
                ex = ex - common
                got = {e['name'] for e in idx.entries if ex and ex & idx.tokens(e)}
                parts = os.path.basename(p)[:-4].split('_')
                for k in range(len(parts), 0, -1):
                    cands = {'_'.join(parts[:k]) + '.exe', ''.join(parts[:k]) + '.exe'} & set(idx.art_users)
                    if cands:
                        got |= {e['name'] for e in idx.by_artifacts(cands)}; break
                return got, None
            inc = includers(p)
            if len(inc) > WIDE: return None, f'included by {len(inc)} files'
            got = set()
            for q in inc:
                qa = [a for g, a, _ in rules if fnmatch.fnmatch(q, g)]
                if 'FULL' in qa: return None, f'included by {q}'
                for a in qa:
                    if a != 'NONE': got |= {e['name'] for e in idx.entries if re.search(a, e['name'])}
                g, r = src_sel(q, seen)
                if g is None: return None, r
                got |= g
            return got, None

        if f == 'tests/run_tests.sh':
            got, reason = runner_change(idx, rev_a, rev_b)
        elif f == 'Makefile':
            arts, reason = make_change(idx, rev_a, rev_b)
            got = None if arts is None else {e['name'] for e in idx.by_artifacts(arts)}
        elif f.startswith(('tests/', 'gen/')):
            got = {e['name'] for e in idx.by_file(f)}
            if f.endswith('.h'):
                got |= {e['name'] for e in idx.entries if f in e['srcs']}
        elif f.startswith(('src/', 'include/')) and f.endswith(('.cpp', '.h', '.inc')):
            got, reason = src_sel(f, set())
        else:
            got = set()
        if got is None:
            full = full or (f, reason); why.append((f, 'FULL: ' + reason)); continue
        names |= got
        if not names and f in ('tests/run_tests.sh', 'Makefile'):
            why.append((f, 'none (comments)')); continue
        if not names:
            full = full or (f, 'no rule reaches it: add it to tests/affected.map'); why.append((f, 'FULL: unmapped')); continue
        names |= more
        selected |= names
        why.append((f, sorted(names)))

    if full:
        return out('FULL', f'affected: FULL ({full[0]}: {full[1]})', why)
    if not selected:
        return out('NONE', f'affected: none ({len(files)} changed files reach no test)' if files else 'affected: none (no changes)', why)
    def rx(name):
        parts = re.split(r'\$(?:\{[^}]*\}|\([^)]*\)|\w+|\$)', name)
        return '^' + '.*'.join(re.sub(r'([\\.\[\]()*+?{}|^$])', r'\\\1', p) for p in parts) + '$'
    names = sorted(selected)
    labels = sorted(l for l in idx.labels if any(n.startswith(l) for n in names))
    regex = '|'.join(rx(n) for n in names + labels)
    if len(regex) > MAX_RE:
        return out('FULL', f'affected: FULL ({len(names)} tests: more than the selection can hold)', why)
    reached = [f for f, n in why if not isinstance(n, str)]
    out(regex, f'affected: {len(names)} tests ({", ".join(reached[:4])}{", ..." if len(reached) > 4 else ""})', why)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""50 of ReactOS's apitests (ntdll, kernel32, user32, gdi32, advapi32, ws2_32) as a Windows oracle (Blueprint #16).

  replay_reactos.py stage APITESTS OUT
      copies the UNITS from a reactos/reactos checkout's modules/rostests/apitests to OUT/<dll>/ with a generated
      testlist.c (main: ros_apitest_shim.h) and precomp.h/ws2_32.h, OUT/inc/ (the shim, apitest_guard.h, stubs for
      apitest.h, wine/test.h, pseh/pseh2.h and ndk/*.h), OUT/ntstub/ (see NTDLL), OUT/cl.rsp (cl flags) and
      OUT/libs.rsp (import libraries)
  replay_reactos.py dlls
      the DLLs, one per line: .github/workflows/win-probe-reactos.yml builds OUT/<dll>/*.c into ros_<dll>.exe
  replay_reactos.py check APITESTS [--work DIR]
      stage, then compile and link every ros_<dll>.exe with x86_64- and i686-w64-mingw32-gcc (Linux; the CI builds
      with MSVC /MT): run after a change to UNITS, the pinned commit or the shim
  replay_reactos.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 30]
      CI on windows-latest: every test each BINDIR/ros_<dll>.exe --list-tests prints, one process each
      (ros_<dll>.exe <test>), from a fresh working directory with its own TEMP/TMP, -j at a time; user32's tests one
      after the other (focus, the cursor and the keyboard state are the desktop's).
  replay_reactos.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 60] [--out DIR] [--only REGEX]
      the same binaries from a fetched win-probe-results tree under build/titania (x64) and build32/titania (x86),
      each test in gen/wtest/run.py's bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network
      namespaces, a fresh tmpfs prefix, made within --timeout; a private headless Weston for user32, gdi32 and
      ws2_32 (WSAAsyncSelect's window)). Writes DIR/titania_reactos_<arch>.tsv, DIR/diff_reactos_<arch>.md and
      DIR/logs/<arch>/<dll>/<test>.txt.
  replay_reactos.py selftest

The tests are wine/test.h tests: they count failed checks and exit with that count. Old ReactOS tests can expect
what an older Windows did, so Windows 11 itself fails some checks; a status alone would hide whether Titania fails
the same ones. A row therefore also holds the checks that failed:
  dll:test<TAB>STATUS<TAB>exit_code<TAB>failed (file.c:line,... sorted, "-" for none)
STATUS: PASS (its own summary line, no failed check), SKIP (no check ran, something skipped), FAIL (a failed check,
also one a child it started printed, or no summary line fitting the exit code: it crashed or exited early), TIMEOUT.
Titania matches Windows on a test when the status and the failed checks are the same. Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD reactos | tar -x -C R
(RESULTS is R: R/reactos/reactos_win26100_<arch>.tsv, R/reactos/bin/<arch>/ros_<dll>.exe).
"""
import argparse, os, platform, re, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SHIM = 'ros_apitest_shim.h'
# Picked from the pinned commit's apitests: what builds with the SDK and the shim (no ReactOS-private headers, no
# resources or helper DLLs), needs no network (the sandbox has none) and no console or interactive desktop.
UNITS = {
    # path names (DOS/NT conversion, types, 8.3), Nt file/key/memory calls
    'ntdll': ('NtCreateFile', 'NtFreeVirtualMemory', 'NtOpenKey', 'NtProtectVirtualMemory', 'RtlCopyMappedMemory',
              'RtlDetermineDosPathNameType', 'RtlDosPathNameToNtPathName_U', 'RtlGetFullPathName_U',
              'RtlGetLengthWithoutLastFullDosOrNtPathElement', 'RtlGetLongestNtPathLength', 'RtlIsNameLegalDOS8Dot3',
              'RtlUnicodeStringToAnsiString'),
    # files, directories, pipes and mailslots, code pages, child processes (GetModuleFileName, TerminateProcess)
    'kernel32': ('FindFiles', 'GetCurrentDirectory', 'GetModuleFileName', 'lstrcpynW', 'Mailslot',
                 'MultiByteToWideChar', 'Pipes', 'ReadFile', 'SetCurrentDirectory', 'TerminateProcess',
                 'WideCharToMultiByte', 'WriteFile'),
    'user32': ('EnumDisplaySettings', 'GetKeyState', 'GetSystemMetrics', 'RealGetWindowClass', 'RegisterClassEx',
               'ScrollDC'),
    # regions, transforms, DCs, fonts, DIBs
    'gdi32': ('CombineRgn', 'CombineTransform', 'CreateCompatibleDC', 'CreateFontIndirect', 'GetDIBColorTable',
              'GetRandomRgn', 'SetDIBits', 'SetWorldTransform'),
    'advapi32': ('DuplicateTokenEx', 'RegEnumValueW', 'RegOpenKeyExW', 'RegQueryInfoKey', 'RegQueryValueExW'),
    # loopback sockets, services file, WSAStartup/no startup, WSAAsyncSelect
    'ws2_32': ('bind', 'close', 'getnameinfo', 'getservbyname', 'nostartup', 'WSAAsync', 'WSAStartup'),
}
SERIAL = {'user32'}                         # on Windows: one test at a time (the desktop's state)
GUI = {'user32', 'gdi32', 'ws2_32'}         # under Titania: with a compositor
# the same for MSVC and mingw: ReactOS's swprintf(buf, fmt, ...) without a count, its CRT names, Windows 10 headers
DEFINES = ('_CRT_NON_CONFORMING_SWPRINTFS', '_CRT_SECURE_NO_WARNINGS', '_CRT_SECURE_NO_DEPRECATE',
           '_WIN32_WINNT=0x0A00', 'WINVER=0x0A00')
LIBS = ('kernel32', 'user32', 'gdi32', 'advapi32', 'ws2_32', 'shlwapi')     # + ntdll: NTDLL
# The ntdll exports the units import and their i386 stdcall argument bytes (the "@N" of _Name@N). The SDK's
# ntdll.lib has only the documented ones, so stage writes a stub ntdll.c + ntdll.def; the CI links it as a DLL
# for its import library (exports by name, i386 callers' __imp__Name@N resolved), "check" makes one from this
# table with dlltool and links the units against it: a missing name or a wrong size fails there.
NTDLL = {'NtAllocateVirtualMemory': 24, 'NtClose': 4, 'NtCreateFile': 44, 'NtFreeVirtualMemory': 16, 'NtOpenKey': 12,
         'NtProtectVirtualMemory': 20, 'NtQueryObject': 20, 'RtlCompareMemory': 12,
         'RtlDetermineDosPathNameType_U': 4, 'RtlDosPathNameToNtPathName_U': 16, 'RtlFreeHeap': 12,
         'RtlGetFullPathName_U': 16, 'RtlGetLengthWithoutLastFullDosOrNtPathElement': 12,
         'RtlGetLongestNtPathLength': 0, 'RtlGetVersion': 4, 'RtlInitUnicodeString': 8, 'RtlIsNameLegalDOS8Dot3': 12,
         'RtlReleaseRelativeName': 4, 'RtlUnicodeStringToAnsiString': 12}
STATUSES = ['PASS', 'SKIP', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
KEY = r'(%s):(\w+)' % '|'.join(UNITS)       # dll:test: names an .exe, a log file and the test argument
# shim's main(), as wine/test.h: "<pid>:<test>: N tests executed (T marked as todo, K as flaky, F failures), S skipped."
SUMMARY = re.compile(r'^[0-9a-f]+:(\w+): (\d+) tests executed \((\d+) marked as todo, (\d+) as flaky, '
                     r'(\d+) failures\), (\d+) skipped\.\r?$', re.M)
FAILED = re.compile(r'^([\w.-]+\.[ch]):(\d+): Test failed', re.M)
CAUSE = re.compile(r'^.*(unhandled exception|unimplemented|Assertion failed|abort\(\)|Segmentation fault|'
                   r'Aborted|stack overflow|no compositor).*$', re.M | re.I)
STARTS = re.compile(r'^\s*START_TEST\((\w+)\)', re.M)
STUBS = re.compile(r'^\s*#\s*include\s*[<"]((?:ndk/\w+|apitest|wine/test|pseh/pseh2)\.h)[>"]', re.M)


def exe_name(dll):
    return 'ros_%s.exe' % dll


# ---- stage / check ----

def stage(apitests, out):
    """-> {dll: [test names]}; see the docstring"""
    rmtree(out)
    inc = os.path.join(out, 'inc')
    os.makedirs(inc)
    shutil.copy(os.path.join(HERE, SHIM), inc)
    shutil.copy(os.path.join(apitests, 'include', 'apitest_guard.h'), inc)
    local = '/* replay_reactos.py stage: the precomp.h of ReactOS apitests */\n#include "%s"\n' \
            '#include "apitest_guard.h"\n' % SHIM
    stub = '/* replay_reactos.py stage */\n#include "%s"\n' % SHIM

    def stubs(src):     # the ReactOS headers SRC includes that the shim stands in for
        for h in STUBS.findall(src):
            p = os.path.join(inc, *h.split('/'))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, 'w', encoding='utf-8', newline='\n') as f:
                f.write(stub)
    with open(os.path.join(inc, 'apitest_guard.h'), encoding='utf-8', errors='replace') as f:
        stubs(f.read())
    tests = {}
    for dll, units in UNITS.items():
        d = os.path.join(out, dll)
        os.makedirs(d)
        names = []
        for u in units:
            with open(os.path.join(apitests, dll, u + '.c'), encoding='utf-8', errors='replace') as f:
                src = f.read()
            found = STARTS.findall(src)
            if not found:
                raise ValueError('%s/%s.c: no START_TEST' % (dll, u))
            names += found
            stubs(src)
            shutil.copy(os.path.join(apitests, dll, u + '.c'), d)
        if len(set(names)) != len(names):
            raise ValueError('%s: a test name twice: %s' % (dll, names))
        names.sort()
        for h in ('precomp.h', 'ws2_32.h'):     # ws2_32's tests include "ws2_32.h" instead
            with open(os.path.join(d, h), 'w', encoding='utf-8', newline='\n') as f:
                f.write(local)
        with open(os.path.join(d, 'testlist.c'), 'w', encoding='utf-8', newline='\n') as f:
            f.write('/* replay_reactos.py stage */\n#define STANDALONE\n#include "%s"\n\n' % SHIM)
            f.write(''.join('void func_%s(void);\n' % n for n in names))
            f.write('\nconst struct test winetest_testlist[] = {\n')
            f.write(''.join('    { "%s", func_%s },\n' % (n, n) for n in names))
            f.write('    { 0, 0 }\n};\n')
        tests[dll] = names
    ntstub = os.path.join(out, 'ntstub')
    os.makedirs(ntstub)
    with open(os.path.join(ntstub, 'ntdll.c'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('/* replay_reactos.py stage: only for its import library (the stdcall sizes make the i386 names) */\n')
        f.write(''.join('int __stdcall %s(%s) { return 0; }\n' % (n, ', '.join('int a%d' % i for i in range(b // 4))
                                                                  or 'void') for n, b in sorted(NTDLL.items())))
    with open(os.path.join(ntstub, 'ntdll.def'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('LIBRARY ntdll.dll\nEXPORTS\n' + ''.join('    %s\n' % n for n in sorted(NTDLL)))
    with open(os.path.join(out, 'cl.rsp'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('/I"%s"\n' % os.path.abspath(inc) + ''.join('/D%s\n' % x for x in DEFINES))
    with open(os.path.join(out, 'libs.rsp'), 'w', encoding='utf-8', newline='\n') as f:
        f.write('"%s"\n' % os.path.abspath(os.path.join(ntstub, 'ntdll.lib')) + ''.join('%s.lib\n' % x for x in LIBS))
    return tests


def cmd_stage(a):
    tests = stage(a.apitests, a.out)
    print('%s: %d tests in %d files' % (a.out, sum(map(len, tests.values())), sum(map(len, UNITS.values()))))


def cmd_check(a):
    work = os.path.abspath(a.work or tempfile.mkdtemp(prefix='ros-check-'))
    out = os.path.join(work, 'stage')
    stage(a.apitests, out)
    bad = 0
    for cc in ('x86_64-w64-mingw32-gcc', 'i686-w64-mingw32-gcc'):
        lib = os.path.join(work, cc.split('-')[0], 'ntstub')
        os.makedirs(lib, exist_ok=True)
        # an import library of NTDLL alone (i386: Name@N, imported as Name): the units link against it, not mingw's
        with open(os.path.join(lib, 'ntdll.def'), 'w') as f:
            f.write('LIBRARY ntdll.dll\nEXPORTS\n' + ''.join('%s%s\n' % (n, '@%d' % b if cc.startswith('i686') else '')
                                                         for n, b in sorted(NTDLL.items())))
        subprocess.run([cc[:-3] + 'dlltool', '-k', '-d', os.path.join(lib, 'ntdll.def'), '-l',
                        os.path.join(lib, 'libntdll.a')], check=True)
        for dll in UNITS:
            d = os.path.join(out, dll)
            exe = os.path.join(work, cc.split('-')[0], exe_name(dll))
            # what MSVC rejects or links wrongly (an undeclared ntdll call: a wrong x86 stdcall name) is an error
            cmd = ([cc, '-O0', '-w', '-Werror=implicit-function-declaration', '-Werror=int-conversion',
                    '-Werror=incompatible-pointer-types', '-I', os.path.join(out, 'inc')] +
                   ['-D' + x for x in DEFINES] + sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith('.c'))
                   + ['-o', exe, '-L', lib, '-lntdll'] + ['-l' + x for x in LIBS])
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            print('%-4s %s %s' % ('ok' if p.returncode == 0 else 'FAIL', cc, dll), flush=True)
            if p.returncode:
                print(p.stdout[-4000:])
                bad += 1
    print('%s: %s' % (work, 'all built' if not bad else '%d builds failed' % bad))
    sys.exit(1 if bad else 0)


# ---- results ----

def parse_list(text, strict=True):
    """--list-tests -> the test names, in order; not STRICT: lines that are no name (a runtime's messages on
    stderr, which the sandbox merges) are left out"""
    names = [l.strip() for l in text.splitlines() if l.strip() and (strict or re.fullmatch(r'\w+', l.strip()))]
    bad = [n for n in names if not re.fullmatch(r'\w+', n)]
    if not names or bad or len(set(names)) != len(names):
        raise ValueError('--list-tests: %d names, %d distinct, bad: %r' % (len(names), len(set(names)), bad[:3]))
    return names


def failed_sites(text):
    """the failed checks, "file.c:line", sorted by file and line"""
    sites = {(m.group(1), int(m.group(2))) for m in FAILED.finditer(text)}
    return ['%s:%d' % s for s in sorted(sites)]


def status_of(text, code, timed_out, test):
    if timed_out:
        return 'TIMEOUT'
    # a child the test started prints a summary under the same name: the test's own one is the last that fits
    # the exit code (min(failures, 255)); none: it crashed or exited before or after its summary
    own = [m for m in SUMMARY.finditer(text) if m.group(1) == test and min(int(m.group(5)), 255) == code]
    if not own:
        return 'FAIL'
    executed, failures, skipped = (int(own[-1].group(i)) for i in (2, 5, 6))
    if failures or FAILED.search(text):
        return 'FAIL'
    return 'SKIP' if executed == 0 and skipped else 'PASS'


def detail(text):
    """why a test failed: its first failed check, else a crash line, else the last line"""
    m = re.search(r'^[\w.-]+\.[ch]:\d+: Test failed.*?\r?$', text, re.M) or \
        CAUSE.search(text)
    if m:
        return m.group(0).strip()[:200]
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1][:200] if lines else '(no output)'


def write_tsv(path, header, rows):
    """rows: (key, STATUS, exit code, [sites], ...)"""
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# %s\n# dll:test\tSTATUS\texit_code\tfailed checks\n' % header)
        for r in sorted(rows, key=lambda r: r[0]):
            f.write('%s\t%s\t%s\t%s\n' % (r[0], r[1], r[2], ','.join(r[3]) or '-'))
    os.replace(tmp, path)   # all or nothing: a killed run leaves no partial TSV for publish


def load(path):
    """-> (header, {dll:test: (STATUS, exit code, [sites])})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
                continue
            if not line:
                continue
            c = line.split('\t')
            if len(c) != 4 or c[1] not in STATUSES or not re.fullmatch(KEY, c[0]) or c[0] in rows:
                raise ValueError('%s: bad row %r' % (path, line))
            rows[c[0]] = (c[1], c[2], [] if c[3] == '-' else c[3].split(','))
    return header, rows


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


def kill(p):
    if os.name == 'nt':     # the test and any child it started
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


def rmtree(path):
    """shutil.rmtree for what a crashed or killed test left: 0555 dirs and read-only files (on Windows the
    read-only attribute) are made writable on the first error; symlinks and NTFS junctions are removed, never
    followed"""
    def is_link(p):     # os.path.isjunction: 3.12+; os.walk and chmod follow junctions, shutil.rmtree does not
        return os.path.islink(p) or getattr(os.path, 'isjunction', lambda _: False)(p)

    def writable(p):
        if not is_link(p):
            os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)
        elif os.chmod in os.supports_follow_symlinks:     # a read-only junction (Windows, 3.13+): the link itself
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
                dirs[:] = [x for x in dirs if not is_link(os.path.join(root, x))]   # never enter a junction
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


def lanes(keys):
    """the tests as lists run one after the other: one list for a SERIAL DLL's tests, one per test otherwise"""
    serial = {}
    out = []
    for k in keys:
        dll = k.split(':')[0]
        if dll in SERIAL:
            serial.setdefault(dll, []).append(k)
        else:
            out.append([k])
    return [serial[d] for d in sorted(serial)] + out   # the long lanes first


# ---- Windows (CI) ----

def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    logs = os.path.abspath(a.logs)
    temp = os.environ.get('RUNNER_TEMP') or os.environ.get('TEMP') or bindir
    work = os.path.join(temp, 'roswork')
    keys = []
    for dll in UNITS:
        os.makedirs(os.path.join(logs, dll), exist_ok=True)
        code, timed_out, text = run([os.path.join(bindir, exe_name(dll)), '--list-tests'], bindir,
                                    os.path.join(logs, dll, '_list.txt'), 60)
        if code != 0 or timed_out:
            sys.exit('%s --list-tests: exit %s%s' % (exe_name(dll), code, ' (timeout)' if timed_out else ''))
        keys += ['%s:%s' % (dll, n) for n in parse_list(text)]
    print('%d tests in %d programs' % (len(keys), len(UNITS)), flush=True)

    def one(k, slot):
        dll, test = k.split(':')
        start = time.time()
        wd = fresh_workdir(work, '%s.%s' % (dll, test))
        code, timed_out, text = run([os.path.join(bindir, exe_name(dll)), test], wd,
                                    os.path.join(logs, dll, test + '.txt'), a.timeout,
                                    dict(os.environ, TEMP=slot, TMP=slot))
        for d in (wd, slot):
            try:
                rmtree(d)
            except OSError as e:    # a file still held open: only disk space, the next test's names differ
                print('cleanup: %s' % e, flush=True)
        os.makedirs(slot, exist_ok=True)
        st = status_of(text, code, timed_out, test)
        if st != 'PASS':
            print('%-7s %s (exit %s, %.1fs): %s' % (st, k, code, time.time() - start, detail(text)), flush=True)
        return k, st, code, failed_sites(text)

    def lane(job):
        i, ks = job     # each lane its own TEMP: temp names never race, what a killed test leaves goes with it
        slot = fresh_workdir(os.path.join(temp, 'rostmp'), 'l%d' % i)
        return [one(k, slot) for k in ks]

    with ThreadPoolExecutor(a.jobs) as pool:
        rows = [r for l in pool.map(lane, enumerate(lanes(keys))) for r in l]
    write_tsv(a.out, 'ReactOS apitests %s on Windows %s' % (os.path.basename(bindir), platform.version()), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def report(arch, header, oracle, rows, listed, logdir):
    """the markdown diff; rows: (key, STATUS, exit code, [sites], seconds, why); LISTED: the keys Titania's
    --list-tests printed"""
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    exact = sum(oracle[r[0]][0] == r[1] and oracle[r[0]][2] == r[3] for r in rows)
    out = ['# ReactOS apitests %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d of them with the same failed checks, %d differ.'
           % (header, len(rows), same, exact, len(rows) - exact)]
    missing = sorted(set(oracle) - set(listed))
    if not listed:
        out.append('Titania could not list the tests (see %s/<dll>/_list.txt).' % logdir)
    elif missing:     # the same binaries: a test --list-tests does not print under Titania is lost output
        out.append('Not listed under Titania (%d): %s.' % (len(missing), ', '.join(missing)))
    out += ['', '| Windows \\ Titania | ' + ' | '.join(STATUSES) + ' |', '|---' * (len(STATUSES) + 1) + '|']
    for w in STATUSES:
        out.append('| %s | %s |' % (w, ' | '.join(str(stats.get((w, t), '')) for t in STATUSES)))
    sections = [('Windows PASS, Titania not', lambda w, r: w[0] == 'PASS' and r[1] != 'PASS'),
                ('Titania PASS, Windows not', lambda w, r: w[0] != 'PASS' and r[1] == 'PASS'),
                ('Other status changes', lambda w, r: w[0] != r[1] and 'PASS' not in (w[0], r[1])),
                ('Both FAIL, other checks failed', lambda w, r: w[0] == r[1] == 'FAIL' and w[2] != r[3])]
    for title, pick in sections:
        sel = sorted(r for r in rows if pick(oracle[r[0]], r))
        if not sel:
            continue
        out += ['', '## %s (%d)' % (title, len(sel)), '']
        for n, st, code, sites, secs, why in sel:
            w = oracle[n]
            dll, test = n.split(':')
            line = '- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s/%s.txt))' % (
                n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, dll, test)
            more, fewer = [s for s in sites if s not in w[2]], [s for s in w[2] if s not in sites]
            out.append(line + ''.join('\n  - %s: %s' % (t, ', '.join(x)) for t, x in
                                      (('failed only under Titania', more), ('failed only on Windows', fewer)) if x))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, wt, scope):
    tsv = os.path.join(a.results, 'reactos', 'reactos_win26100_%s.tsv' % arch)
    bindir = os.path.join(a.results, 'reactos', 'bin', arch)
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in [tsv, titania] + [os.path.join(bindir, exe_name(d)) for d in UNITS]:
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    if not oracle:
        print('%s: skipped, no rows in %s' % (arch, tsv), flush=True)
        return
    oracle = {n: w for n, w in oracle.items() if not a.only or re.search(a.only, n)}
    names = sorted(oracle)
    if not names:
        print('%s: skipped, no test matches --only' % arch, flush=True)
        return
    dlls = [d for d in UNITS if any(n.startswith(d + ':') for n in names)]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    for d in UNITS:
        os.makedirs(os.path.join(logs, d), exist_ok=True)

    def box(dll, arg, log, timeout):
        exe = os.path.realpath(os.path.join(bindir, exe_name(dll)))
        return run(scope + wt.sandbox(titania, exe, arg, dll in GUI), out, log, timeout)

    def list_one(dll):
        r = box(dll, '--list-tests', os.path.join(logs, dll, '_list.txt'), a.timeout)
        try:
            return ['%s:%s' % (dll, n) for n in parse_list(r[2], strict=False)]
        except ValueError as e:
            print('%s: --list-tests under Titania: exit %s, %s' % (dll, r[0], e), flush=True)
            return []

    def one(n):
        dll, test = n.split(':')
        start = time.time()
        code, timed_out, text = box(dll, test, os.path.join(logs, dll, test + '.txt'), a.timeout)
        return n, status_of(text, code, timed_out, test), code, failed_sites(text), time.time() - start, detail(text)

    with ThreadPoolExecutor(a.jobs) as pool:
        listed = [k for l in pool.map(list_one, dlls) for k in l]
        rows = list(pool.map(one, names))
    write_tsv(os.path.join(out, 'titania_reactos_%s.tsv' % arch), 'ReactOS apitests %s under %s' % (arch, titania),
              rows)
    md = os.path.join(out, 'diff_reactos_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        f.write(report(arch, header, oracle, rows, listed, 'logs/' + arch))
    print('%s: %s (%s)' % (arch, md, summary(rows)), flush=True)


def cmd_replay(a):
    sys.path.insert(0, ROOT)
    import gen.wtest.run as wt
    wt.require_bwrap()
    scope = wt.scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, wt, scope)


def cmd_dlls(_):
    print('\n'.join(UNITS))


def cmd_selftest(_):
    assert sum(map(len, UNITS.values())) == 50 and SERIAL <= set(UNITS) and GUI <= set(UNITS)
    assert all(re.fullmatch(r'\w+', u) for us in UNITS.values() for u in us) and 'ntdll' not in LIBS
    assert all(b % 4 == 0 and b <= 64 for b in NTDLL.values())
    with open(os.path.join(HERE, SHIM), encoding='utf-8') as f:
        shim = f.read()
    # the shim prints what SUMMARY and FAILED read
    fmt = '"%04lx:%s: %ld tests executed (%ld marked as todo, 0 as flaky, %ld failures), %ld skipped.\\n"'
    assert fmt in shim and '"Test failed: "' in shim and '"%s:%d: %s"' in shim, 'shim output format changed'
    assert parse_list('A\r\nb_2\n\nC\n') == ['A', 'b_2', 'C']
    assert parse_list('wine: created x\nA\n[warn] b\nB\n', strict=False) == ['A', 'B']
    for bad in ('', '\n', 'a b\n', 'a\na\n', '../x\n', 'usage: x\n'):
        try:
            parse_list(bad)
            assert False, 'parse_list accepted %r' % bad
        except ValueError:
            pass
    s = lambda t, ex, fail, skip, pid='1a2b': \
        '%s:%s: %d tests executed (0 marked as todo, 0 as flaky, %d failures), %d skipped.\n' % (pid, t, ex, fail, skip)
    ok = 'x.c:5: trace\n' + s('T', 9, 0, 0)
    bad = 'T.c:12: Test failed: x\nT.c:3: Test failed: y\nT.c:12: Test failed: z\n' + s('T', 9, 3, 0)
    assert status_of(ok, 0, False, 'T') == 'PASS' and status_of(ok, 0, True, 'T') == 'TIMEOUT'
    assert status_of(s('T', 0, 0, 2), 0, False, 'T') == 'SKIP' and status_of(s('T', 0, 0, 0), 0, False, 'T') == 'PASS'
    assert status_of(s('T', 3, 0, 2), 0, False, 'T') == 'PASS'
    assert status_of(bad, 3, False, 'T') == 'FAIL' and failed_sites(bad) == ['T.c:3', 'T.c:12']
    assert status_of(ok, 0xC0000005, False, 'T') == 'FAIL' and status_of('', 0, False, 'T') == 'FAIL'
    assert status_of(ok, 0, False, 'U') == 'FAIL' and status_of(ok.replace('T:', 'TT:'), 0, False, 'T') == 'FAIL'
    assert status_of(ok.replace('skipped.', 'skipped'), 0, False, 'T') == 'FAIL'    # lost output is no pass
    assert status_of(s('T', 900, 300, 0), 255, False, 'T') == 'FAIL'
    # a child's summary (and failed check) before the test's own: the own one is the last fitting the exit code
    child = 'c.c:7: Test failed: in child\n' + s('T', 2, 1, 0, 'f00') + s('T', 5, 0, 0)
    assert status_of(child, 0, False, 'T') == 'FAIL' and failed_sites(child) == ['c.c:7']
    assert status_of(s('T', 5, 0, 0) + s('T', 2, 1, 0), 0, False, 'T') == 'PASS'
    assert status_of(s('T', 5, 0, 0), 1, False, 'T') == 'FAIL'     # died after its summary
    for t in (ok, bad, child):
        crlf = t.replace('\n', '\r\n')
        assert status_of(crlf, 0, False, 'T') == status_of(t, 0, False, 'T') and failed_sites(crlf) == failed_sites(t)
    assert detail(bad) == 'T.c:12: Test failed: x' and detail(bad.replace('\n', '\r\n')) == detail(bad)
    assert detail('x\nabort() has been called\n') == 'abort() has been called' and detail('') == '(no output)'
    assert detail('a\nlast\n\n') == 'last'
    if os.path.isfile(os.path.join(ROOT, 'gen', 'wtest', 'run.py')):     # a full checkout (CI has tools/win_probe)
        sys.path.insert(0, ROOT)
        import gen.wtest.run as wt
        for t in (ok, bad, child):      # the same summaries as Wine's test.h (the conformance runner's parser)
            assert [m.groups()[:2] for m in wt.SUMMARY.finditer(t)] == [m.groups()[:2] for m in SUMMARY.finditer(t)]
    for good in ('ntdll:NtCreateFile', 'ws2_32:bind', 'kernel32:MailslotRead'):
        assert re.fullmatch(KEY, good), good
    for evil in ('ntdll:', 'x:y', 'ntdll:../x', 'ntdll:a b', 'ntdll:a:b', ':ntdll', 'ntdll/x:y'):
        assert not re.fullmatch(KEY, evil), evil
    assert lanes(['ntdll:A', 'user32:B', 'gdi32:C', 'user32:D']) == [['user32:B', 'user32:D'], ['ntdll:A'],
                                                                    ['gdi32:C']]
    oracle = {'ntdll:A': ('PASS', '0', []), 'ntdll:B': ('PASS', '0', []), 'gdi32:C': ('FAIL', '2', ['C.c:1', 'C.c:9']),
              'ws2_32:D': ('SKIP', '0', []), 'gdi32:E': ('FAIL', '1', ['E.c:4'])}
    rows = [('ntdll:A', 'PASS', 0, [], 0.1, ''), ('ntdll:B', 'FAIL', 1, ['B.c:3'], 0.2, 'why|x'),
            ('gdi32:C', 'FAIL', 2, ['C.c:1', 'C.c:7'], 0.1, 'C.c:7: Test failed'), ('ws2_32:D', 'TIMEOUT', 0, [], 30.0, ''),
            ('gdi32:E', 'PASS', 0, [], 0.1, '')]
    md = report('x64', 'h', oracle, rows, ['ntdll:A', 'ntdll:B', 'gdi32:C', 'gdi32:E'], 'logs/x64')
    assert md.startswith('# ReactOS apitests x64: Titania vs Windows') and \
        '5 tests run, 2 with the same status, 1 of them with the same failed checks, 4 differ.' in md, md
    assert 'Not listed under Titania (1): ws2_32:D.' in md and '## Windows PASS, Titania not (1)' in md
    assert 'why\\|x' in md and '(logs/x64/ntdll/B.txt)' in md and '  - failed only under Titania: B.c:3' in md
    assert '## Titania PASS, Windows not (1)' in md and '## Other status changes (1)' in md
    assert '## Both FAIL, other checks failed (1)' in md and \
        '  - failed only under Titania: C.c:7\n  - failed only on Windows: C.c:9' in md, md
    assert 'could not list' in report('x64', 'h', oracle, rows, [], 'logs/x64')
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', [r[:4] for r in rows])
        with open(a, encoding='utf-8') as f:
            body = f.read().splitlines()
        assert [l.split('\t')[0] for l in body[2:]] == sorted(oracle) and 'gdi32:C\tFAIL\t2\tC.c:1,C.c:7' in body
        assert load(a) == ('hdr', {r[0]: (r[1], str(r[2]), r[3]) for r in rows}), load(a)
        for evil in ('../evil:x\tPASS\t0\t-', 'ntdll:A\tPASS\t0', 'ntdll:A\tOK\t0\t-', 'ntdll:A\tPASS\t0\t-\nntdll:A\tPASS\t0\t-'):
            with open(a, 'w', encoding='utf-8') as f:
                f.write(evil + '\n')
            try:
                load(a)
                assert False, 'load accepted %r' % evil
            except ValueError:
                pass
        # stage: a fake apitests tree
        api = os.path.join(d, 'api')
        os.makedirs(os.path.join(api, 'include'))
        with open(os.path.join(api, 'include', 'apitest_guard.h'), 'w') as f:
            f.write('#include <ndk/mmfuncs.h>\n')
        for dll, units in UNITS.items():
            os.makedirs(os.path.join(api, dll))
            for u in units:
                with open(os.path.join(api, dll, u + '.c'), 'w') as f:
                    f.write('#include "precomp.h"\n#include <ndk/rtlfuncs.h>\n # include <pseh/pseh2.h>\n'
                            'START_TEST(%s)\n{\n}\n' % ('MailslotRead' if u == 'Mailslot' else u))
        out = os.path.join(d, 'st')
        os.makedirs(os.path.join(out, 'stale'))
        tests = stage(api, out)
        assert not os.path.exists(os.path.join(out, 'stale')) and tests['kernel32'][3] == 'MailslotRead', tests
        assert tests['ntdll'] == sorted(UNITS['ntdll'])
        with open(os.path.join(out, 'kernel32', 'testlist.c')) as f:
            tl = f.read()
        assert tl.startswith('/* replay_reactos.py stage */\n#define STANDALONE\n#include "ros_apitest_shim.h"\n')
        assert 'void func_MailslotRead(void);\n' in tl and '    { "MailslotRead", func_MailslotRead },\n' in tl
        assert tl.endswith('    { 0, 0 }\n};\n') and tl.count('func_') == 2 * len(UNITS['kernel32'])
        for p in ('inc/ros_apitest_shim.h', 'inc/apitest_guard.h', 'inc/ndk/rtlfuncs.h', 'inc/ndk/mmfuncs.h', 'inc/pseh/pseh2.h',
                  'ws2_32/ws2_32.h', 'ntdll/precomp.h', 'gdi32/SetDIBits.c'):
            assert os.path.isfile(os.path.join(out, p)), p
        assert not os.path.exists(os.path.join(out, 'inc', 'apitest.h'))    # only what the units include
        with open(os.path.join(out, 'cl.rsp')) as f:
            assert f.read().splitlines()[1:] == ['/D' + x for x in DEFINES]
        with open(os.path.join(out, 'libs.rsp')) as f:
            assert f.read().splitlines() == ['"%s"' % os.path.join(out, 'ntstub', 'ntdll.lib')] + \
                ['%s.lib' % x for x in LIBS]
        with open(os.path.join(out, 'ntstub', 'ntdll.c')) as f:
            c = f.read().splitlines()
        assert len(c) == len(NTDLL) + 1 and 'int __stdcall NtClose(int a0) { return 0; }' in c and \
            'int __stdcall RtlGetLongestNtPathLength(void) { return 0; }' in c and \
            'int __stdcall NtCreateFile(%s) { return 0; }' % ', '.join('int a%d' % i for i in range(11)) in c
        with open(os.path.join(out, 'ntstub', 'ntdll.def')) as f:
            assert f.read() == 'LIBRARY ntdll.dll\nEXPORTS\n' + ''.join('    %s\n' % n for n in sorted(NTDLL))
        with open(os.path.join(api, 'ntdll', 'NtOpenKey.c'), 'w') as f:
            f.write('/* START_TEST(x) */\n')
        try:
            stage(api, out)
            assert False, 'stage took a unit without START_TEST'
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
        # links out of the tree (on Windows read-only junctions onto a read-only file): removed, targets left as they are
        for x in ('link', 'none/link'):
            if os.name != 'nt':
                os.symlink(os.path.join(d, 'keep'), os.path.join(k, x))
            else:
                import _winapi
                _winapi.CreateJunction(os.path.join(d, 'keep'), os.path.join(k, x))
                if os.chmod in os.supports_follow_symlinks:
                    os.chmod(os.path.join(k, x), 0o444, follow_symlinks=False)
        os.chmod(os.path.join(d, 'keep', 'g'), 0o444)
        for x in ('ro/objects', 'ro', 'none'):
            os.chmod(os.path.join(k, x), 0o555 if x != 'none' else 0)
        rmtree(k)
        rmtree(k)       # gone: no error
        assert not os.path.lexists(k) and os.path.isfile(os.path.join(d, 'keep', 'g'))
        assert not os.stat(os.path.join(d, 'keep', 'g')).st_mode & 0o200, 'rmtree followed a link'
        assert fresh_workdir(d, 'k') == k and os.listdir(k) == []
    wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-reactos.yml')
    if os.path.isfile(wf):
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        assert 'replay_reactos.py stage' in y and 'replay_reactos.py windows' in y and \
            "'win-probe/reactos-apitests'" in y and 'replay_reactos.py dlls' in y, wf
        try:
            import yaml
        except ImportError:
            yaml = None
        if yaml:
            doc = yaml.safe_load(y)
            assert doc['jobs']['publish']['if'] == '${{ !cancelled() }}' and True in doc   # "on:" loads as True
            assert doc['jobs']['run']['strategy']['matrix']['arch'] == ['x64', 'x86']
            assert re.fullmatch(r'[0-9a-f]{40}', doc['env']['REACTOS_COMMIT'])
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('stage')
    s.add_argument('apitests', help="a reactos/reactos checkout's modules/rostests/apitests")
    s.add_argument('out')
    s.set_defaults(fn=cmd_stage)
    sub.add_parser('dlls').set_defaults(fn=cmd_dlls)
    c = sub.add_parser('check')
    c.add_argument('apitests')
    c.add_argument('--work', help='default: a new temporary directory')
    c.set_defaults(fn=cmd_check)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds the ros_<dll>.exe files')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=30, help='seconds per test')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('replay')
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=60, help='seconds per test, with making its prefix')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/reactos-replay'))
    r.add_argument('--only', help='regex over dll:test: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

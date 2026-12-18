#!/usr/bin/env python3
"""curl's own test cases that need no test server (static libcurl, Schannel + WinIDN + SSPI, /MT) as a Windows oracle.

  replay_curl.py cases SRCDIR BINDIR
      CI on windows-latest (.github/workflows/win-probe-curl.yml), after the build: reads the features of
      BINDIR/curl.exe (--disable --version, --disable --manual) and BINDIR/curlinfo.exe as runtests.pl does, then
      every SRCDIR/tests/data/testNNNN through runtests.pl's preprocessor (%if FEATURE, %TESTNUMBER, %LOGDIR,
      %HOSTIP, %NOLISTENPORT, %SP, %hex[], %b64[], %repeat[], ...) and writes BINDIR/cases.json: each test runtests.pl
      would run that needs no server (<server> none or file) and no Perl/shell (no <precheck>, no command type=perl),
      not in DISABLED, not flaky/timing-dependent, with its command line (runner.pm's: curl.exe -q --output/--include
      --trace-ascii ..., units.exe unitNNNN ..., tunits.exe toolNNNN ..., libtests.exe libNNNN ...), the files and
      stdin it is given, <setenv>, the expected exit code (<errorcode>, 0 by default) and <verify><stdout>.
      %PWD and %FILE_PWD stay in cases.json: the run puts in its own working directory.
  replay_curl.py windows BINDIR --out TSV [--logs DIR] [-j 4] [--timeout 60]
      runs every case of BINDIR/cases.json from a fresh working directory (with log/ as runtests.pl's LOGDIR), -j at a
      time, with runner.pm's environment (CURL_MEMDEBUG, CURL_FORCETIME, CURL_GLOBAL_INIT, HOME/CURL_HOME =
      the working directory, COLUMNS=79, CURL_TESTNUM, no *_proxy).
  replay_curl.py replay RESULTS [--arch x64 x86] [-j 4] [--timeout 60] [--out DIR] [--only REGEX]
      the same binaries and cases.json from a fetched win-probe-results tree under build/titania (x64) and
      build32/titania (x86), each case in a bwrap sandbox (host / read-only, homes hidden, private PID/IPC/network
      namespaces: lo only), the binaries read-only at BOX/bin, each worker with its own prefix, the case's environment
      as TITANIA_WINENV_<NAME> (HOME and XDG_* never reach a Windows program otherwise). Writes
      DIR/titania_curl_<arch>.tsv, DIR/diff_curl_<arch>.md and DIR/logs/<arch>/<test>.txt.
  replay_curl.py selftest

TSV rows: test<TAB>STATUS<TAB>exit_code; test is <kind><number> (kind: unit, tunit, lib or curl, the program that
runs it); STATUS is PASS (the expected exit code and, if the test has <verify><stdout>, that stdout as runtests.pl
compares it: byte for byte, CRLF as LF for mode="text"), TIMEOUT (killed after --timeout) or FAIL. Fetch first:
  git fetch REMOTE win-probe-results && mkdir R && git archive FETCH_HEAD curl | tar -x -C R
(RESULTS is R: R/curl/curl_win26100_<arch>.tsv, R/curl/bin/<arch>/{curl,curlinfo,units,tunits,libtests}.exe and
cases.json).
"""
import argparse, json, os, platform, queue, re, shlex, shutil, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXES = {'curl': 'curl.exe', 'unit': 'units.exe', 'tunit': 'tunits.exe', 'lib': 'libtests.exe'}
STATUSES = ['PASS', 'FAIL', 'TIMEOUT']
TITANIA = {'x64': 'build/titania', 'x86': 'build32/titania'}
BOX = '/tmp/cu'     # a worker's directory inside the sandbox
NAME = r'(?:unit|tunit|lib|curl)\d+'
# servers.pm's values for what a server-less test may name (USER: any fixed login)
FIXED = {'CLIENT6IP-NB': '::1', 'CLIENT6IP': '[::1]', 'CLIENTIP': '127.0.0.1', 'HOST6IP': '[::1]',
         'HOSTIP': '127.0.0.1', 'NOLISTENPORT': '47', 'DEV_NULL': 'NUL', 'USER': 'curltest', 'LOGDIR': 'log'}
# what only a server, Perl, the source or build tree (CERTDIR: the generated certs/) or the clock gives: a case
# naming one is left out
UNSUPPORTED = re.compile(r'%(?:[A-Z0-9]+(?:-MTLS)?PORT|HTTPUNIXPATH|SOCKSUNIXPATH|PERL|CURL|DATE|RESOLVE|SCP_PWD|'
                         r'SFTP_PWD|SRCDIR|CERTDIR|LIBTESTS|SSH[A-Z0-9]+|FTPTIME2|H2CVER|includetext |include |days\[|'
                         r'alternatives\[|sha256b64file|strippemfile)')
CAUSE = re.compile(r'^.*(FAILED|Assertion|assertion|error|unhandled exception|unimplemented|abort\(\)|'
                   r'curl: \(\d+\)).*$', re.M)


# ---- runtests.pl's test file reader and preprocessor ----

def split_lines(text):
    """lines as Perl's <F> gives them: each with its \\n (nothing else ends a line)"""
    return [l for l in re.split(r'(?<=\n)', text) if l]


def getpart(lines, section, part):
    """getpart.pm's getpart: the lines inside <section><part ...> ... </part> (the first section only)"""
    out, inside = [], 0
    rs, rse = re.compile(r' *<%s' % section), re.compile(r' *</%s' % section)
    rp, rpe = re.compile(r' *<%s[ >]' % part), re.compile(r' *</%s[ >]' % part)
    for l in lines:
        if not inside and rs.match(l):
            inside = 1
        elif inside >= 1 and rp.match(l):
            if inside > 1:
                out.append(l)
            inside += 1
        elif inside >= 2 and rpe.match(l):
            if inside > 2:
                out.append(l)
            inside -= 1
        elif inside >= 1 and rse.match(l):
            return out
        elif inside >= 2:
            out.append(l)
    return out


def getpartattr(lines, section, part):
    inside = 0
    for l in lines:
        if not inside and re.match(r' *<%s' % section, l):
            inside = 1
        m = re.match(r' *<%s ([^>]*)' % part, l) if inside == 1 else None
        if m:
            return {k: v[1:-1] for k, v in re.findall(r' *([^=]*?)= *("[^"]*"|\'[^\']*\')', m.group(1))}
        if inside == 1 and re.match(r' *</%s>' % section, l):
            break
    return {}


def partexists(lines, section, part):
    inside = 0
    for l in lines:
        if not inside and re.match(r' *<%s' % section, l):
            inside = 1
        elif inside and re.match(r' *<%s[ >]' % part, l):
            return True
        elif inside and re.match(r' *</%s' % section, l):
            return False
    return False


def unhex(d):
    return re.sub(r'%([0-9A-Fa-f]{2})', lambda m: chr(int(m.group(1), 16)), d)


def subst(s, num, extra):
    """servers.pm's subvariables (FIXED, TESTNUMBER and EXTRA; %PWD and %FILE_PWD stay), testutil.pm's subchars and
    subfuncs (b64, hex, repeat)"""
    import base64
    vals = dict(FIXED, TESTNUMBER=str(num), **extra)
    s = re.sub('%%(%s)' % '|'.join(sorted(map(re.escape, vals), key=len, reverse=True)), lambda m: vals[m.group(1)], s)
    for k, v in (('%SP', ' '), ('%TAB', '\t'), ('%CR', '\r'), ('%LT', '<'), ('%GT', '>'), ('%AMP', '&')):
        s = s.replace(k, v)
    s = re.sub(r'%b64\[(.*?)\]b64%',
               lambda m: base64.b64encode(unhex(m.group(1)).encode('latin-1')).decode('ascii'), s)
    s = re.sub(r'%hex\[(.*?)\]hex%', lambda m: unhex(m.group(1)), s)
    return re.sub(r'%repeat\[(\d+) x (.*?)\]%', lambda m: unhex(m.group(2)) * int(unhex(m.group(1))), s)


def prepro(lines, num, feat, extra):
    """runner.pm's prepro: %if [!]FEATURE / %else / %endif, then subst on each line shown; None on a bad nesting"""
    out, show, pshow, altshow = [], True, [], []
    for s in lines:
        m = re.match(r' *%if ([A-Za-z0-9!_-]*)', s)
        if m:
            cond, rev = m.group(1), False
            if cond.startswith('!'):
                cond, rev = cond[1:], True
            rev ^= bool(feat.get(cond))
            pshow.append(show)
            altshow.append(not rev if show else False)
            show = show and rev
        elif re.match(r' *%else', s):
            if not altshow:
                return None
            show = altshow[-1]
        elif re.match(r' *%endif', s):
            if not pshow:
                return None
            show = pshow.pop()
            altshow.pop()
        elif show:
            out.append(subst(s, num, extra))
    return out


def crlf(lines):
    return [re.sub(r'\r*\n', '\r\n', l, count=1) for l in lines]


def crlf_headers(lines):
    """testutil.pm's subnewlines(0): CRLF on what looks like a protocol header line and the blank line after one"""
    out, prev = [], False
    for l in lines:
        if (re.match(r'HTTP/(1.1|1.0|2|3) ([1-5]|9)[^\r]*\Z', l) or
                re.match(r'(GET|HEAD|POST|PUT|DELETE|CONNECT) \S+ HTTP/\d+(\.\d+)?', l) or
                re.match(r'(SETUP|GET_PARAMETER|OPTIONS|ANNOUNCE|DESCRIBE) \S+ RTSP/\d+(\.\d+)?', l) or
                (re.match(r'[a-z0-9_-]+: [^\r]*\Z', l, re.I) and not re.match(r'curl: \(\d+\) ', l))):
            l, prev = re.sub(r'\r*\n', '\r\n', l, count=1), True
        else:
            l, prev = '\r\n' if l == '\n' and prev else l, False
        out.append(l)
    return out


def chomp(lines):
    return lines[:-1] + [lines[-1][:-1] if lines[-1].endswith('\n') else lines[-1]] if lines else lines


# ---- features (runtests.pl's checksystemfeatures, for what a native Windows build can show) ----

def features_of(version, curlinfo, manual):
    """curl --disable --version, curlinfo, curl --disable --manual -> ({feature: True}, curl version, the
    'curl ...' line)"""
    feat, ver, first = {}, '', ''
    for l in curlinfo.splitlines():
        m = re.match(r'([^:]*): ([ONF]*)', l)
        if m and m.group(2) == 'ON':
            feat[m.group(1)] = True
    for l in version.splitlines():
        l = l.rstrip('\r')
        m = re.match(r'curl ([^ ]*)', l)
        if m:
            first, ver = l, m.group(1)
            cur, _, lib = l.partition('libcurl')
            lib = 'libcurl' + lib
            if re.search(r'win32|Windows|windows|mingw(32|64)', cur):
                feat['win32'] = True
            if not re.search(r'cygwin|msys', cur, re.I):
                feat['blank-env'] = True
            for pat, names in ((r'\sschannel\b', ('Schannel', 'SSLpinning')), (r'\sopenssl\b', ('OpenSSL', 'SSLpinning')),
                               (r'\sgnutls\b', ('GnuTLS', 'SSLpinning')), (r'\swolfssl\b', ('wolfssl', 'SSLpinning')),
                               (r'\smbedTLS\b', ('mbedtls', 'SSLpinning')), (r'\srustls-ffi\b', ('rustls',))):
                if re.search(pat, lib, re.I):
                    feat.update(dict.fromkeys(names, True))
                    break
            for pat, name in (('WinIDN', 'WinIDN'), ('AppleIDN', 'AppleIDN'), ('libidn2', 'libidn2')):
                if pat in lib:
                    feat[name] = True
            if re.search('ares', lib, re.I):
                feat['c-ares'] = True
            if re.search('nghttp2', lib, re.I):
                feat['h2c'] = True
        elif re.match(r'Protocols: ', l, re.I):
            protos = l.split(':', 1)[1].lower().split()
            protos += [p + s for p in protos for s in ('-ipv6', '-unix')] + ['http-proxy', 'https-mtls', 'none']
            feat.update(dict.fromkeys(protos, True))
        elif re.match(r'Features: ', l, re.I):
            f = l.split(':', 1)[1]
            for name, pat, flags in (('TrackMemory', r'\bDebug', 0), ('Debug', r'\bDebug', 0), ('SSL', 'SSL', re.I),
                                     ('MultiSSL', 'MultiSSL', re.I), ('CAcert', 'CAcert', re.I),
                                     ('Largefile', 'Largefile', re.I), ('IDN', 'IDN', re.I), ('IPv6', 'IPv6', re.I),
                                     ('UnixSockets', 'UnixSockets', re.I), ('libz', 'libz', re.I),
                                     ('brotli', 'brotli', re.I), ('zstd', 'zstd', re.I), ('SSPI', 'SSPI', re.I),
                                     ('GSS-API', 'GSS-API', re.I), ('Kerberos', 'Kerberos', re.I),
                                     ('SPNEGO', 'SPNEGO', re.I), ('PSL', 'PSL', re.I), ('alt-svc', 'alt-svc', re.I),
                                     ('HSTS', 'HSTS', re.I), ('asyn-rr', 'asyn-rr', 0), ('http/2', 'HTTP2', 0),
                                     ('http/3', 'HTTP3', 0), ('HTTPS-proxy', 'HTTPS-proxy', 0),
                                     ('SSLS-EXPORT', 'SSLS-EXPORT', 0), ('Unicode', 'Unicode', re.I),
                                     ('threadsafe', 'threadsafe', re.I), ('HTTPSRR', 'HTTPSRR', 0), ('ECH', 'ECH', 0)):
                if re.search(pat, f, flags):
                    feat[name] = True
            if re.search('AsynchDNS', f, re.I) and (not feat.get('c-ares') or feat.get('asyn-rr')):
                feat['threaded-resolver'] = True
                feat.pop('c-ares', None)
            for name, proto in (('http/2', 'http/2'), ('http/3', 'http/3'), ('HTTPS-proxy', 'https-proxy')):
                if feat.get(name):
                    feat[proto] = True
    if not first:
        raise ValueError('curl --version: no "curl ..." line')
    if manual.strip() and 'built-in manual was disabled at build-time' not in manual.splitlines()[0]:
        feat['manual'] = True
    # unittest: runtests.pl's own; local-http: HOSTIP is 127.0.0.1. Not set: python, nghttpx (servers),
    # codeset-utf8 (runtests.pl asks its own Perl's setlocale; the cases that need it are left out)
    feat.update({'unittest': True, 'local-http': True})
    if feat.get('SSL') or feat.get('Kerberos') or feat.get('SPNEGO'):
        feat['crypto'] = True
    return {k: True for k in feat if feat[k]}, ver, first


# ---- the cases ----

def disabled_tests(text, feat):
    lines = prepro(split_lines(text), 0, feat, {}) or []
    return {int(l.strip()) for l in lines if re.fullmatch(r'\d+', l.strip())}


def make_case(num, text, feat, extra):
    """test NUM's text -> (case dict, None) or (None, why it is left out)"""
    lines = prepro(split_lines(text), num, feat, extra)
    if lines is None:
        return None, 'bad %if'
    g = lambda s, p: getpart(lines, s, p)
    for f in (re.sub(r'\s', '', l) for l in g('client', 'features')):
        if f and (bool(feat.get(f[1:])) if f.startswith('!') else not feat.get(f)):
            return None, 'features'
    kw = {l.strip() for l in g('info', 'keywords')}
    if kw & {'flaky', 'timing-dependent'}:
        return None, 'flaky'
    if ''.join(g('client', 'server')).split() not in ([], ['none'], ['file']):
        return None, 'server'
    if ''.join(g('client', 'precheck')).strip():
        return None, 'precheck'
    cattr = getpartattr(lines, 'client', 'command')
    if cattr.get('type') in ('perl', 'shell'):
        return None, 'perl'
    opt = cattr.get('option', '')
    cmd = ' '.join(g('client', 'command')).replace('\n', '') or '-'
    if re.search(r'[$`]', cmd):
        return None, 'shell'
    lx = shlex.shlex(cmd, posix=True, punctuation_chars=True)
    lx.whitespace_split = True
    try:
        if any(t and set(t) <= set('();<>|&') for t in lx):
            return None, 'shell'
        words = shlex.split(cmd)
    except ValueError:
        return None, 'shell'
    tool = ''.join(g('client', 'tool')).strip()
    if tool or kw & {'unittest', 'tunittest', 'libtest'}:
        if not tool:
            tool = ('unit%d' if 'unittest' in kw else 'lib%d' if 'libtest' in kw else 'tool%d') % num
        kind = 'lib' if tool.startswith(('lib', 'cli_')) else 'tunit' if tool.startswith('tool') else \
            'unit' if tool.startswith('unit') else None
        if not kind:
            return None, 'tool'
        args = [tool] + words
    else:   # runner.pm: curl -q [--output] [--include] --trace-ascii log/traceN --trace-time <command>
        kind, args = 'curl', [] if 'no-q' in opt else ['-q']
        if 'no-output' not in opt and (not partexists(lines, 'verify', 'stdout') or 'force-output' in opt):
            args += ['--output', 'log/curl%d.out' % num]
        if 'no-include' not in opt:
            args.append('--include')
        args += ['--trace' if 'binary-trace' in opt else '--trace-ascii', 'log/trace%d' % num, '--trace-time'] + words
    files = []
    for sfx in ('', '1', '2', '3', '4'):
        body, attr = g('client', 'file' + sfx), getpartattr(lines, 'client', 'file' + sfx)
        if not body and not attr.get('name'):
            continue
        try:    # a UTF-8 name is a Unicode file name, as runtests.pl's Perl writes it on Windows
            name = re.sub(r'^%PWD/', '', attr.get('name', '')).encode('latin-1').decode('utf-8')
        except UnicodeError:
            return None, 'encoding'
        if not re.fullmatch(r'[^\x00-\x1f<>:"\\|?*/]+(?:/[^\x00-\x1f<>:"\\|?*/]+)*', name) or \
                {'.', '..'} & set(name.split('/')):
            return None, 'path'
        if attr.get('nonewline'):
            body = chomp(body)
        files.append([name, ''.join(crlf(body) if attr.get('crlf') else body)])
    stdin = g('client', 'stdin')
    if stdin:
        sattr = getpartattr(lines, 'client', 'stdin')
        stdin = chomp(stdin) if sattr.get('nonewline') else stdin
        stdin = ''.join(crlf(stdin) if sattr.get('crlf') else stdin)
    env = {}
    for s in g('client', 'setenv'):
        m = re.match(r'([^=]*)(.*)', s.rstrip('\n'))
        if not s.startswith('#') and m.group(1):
            env[m.group(1)] = m.group(2)[1:] if m.group(2).startswith('=') else None
    err = ''.join(g('verify', 'errorcode')).strip() or '0'
    if not re.fullmatch(r'\d+', err):
        return None, 'errorcode'
    stdout, text = None, False
    if partexists(lines, 'verify', 'stdout'):    # runtests.pl's singletest_check: mode="text", nonewline, crlf
        vattr = getpartattr(lines, 'verify', 'stdout')
        out = g('verify', 'stdout')
        if not vattr.get('loadfile') and not g('verify', 'stripfile'):
            if out:
                out[0] = re.sub(r'^%EMPTY[\r\n]*', '', out[0])
            out = chomp(out) if vattr.get('nonewline') else out
            out = crlf_headers(out) if vattr.get('crlf') == 'headers' else crlf(out) if vattr.get('crlf') else out
            stdout, text = ''.join(out), vattr.get('mode') == 'text'
    try:
        args = [a.encode('latin-1').decode('utf-8') for a in args]
        env = {k.encode('latin-1').decode('utf-8'): v if v is None else v.encode('latin-1').decode('utf-8')
               for k, v in env.items()}
    except UnicodeError:
        return None, 'encoding'
    case = {'name': '%s%d' % (kind, num), 'exe': EXES[kind], 'args': args, 'files': files,
            'stdin': stdin or None, 'env': env, 'memdebug': 'no-memdebug' not in opt, 'errorcode': int(err),
            'stdout': stdout, 'stdout_text': text}
    used = json.dumps([args, files, stdin, env, stdout])
    m = UNSUPPORTED.search(used)
    if m:
        return None, 'needs ' + m.group(0).rstrip(' [')
    return case, None


def build_cases(datadir, feat, extra):
    """-> (cases sorted by name, {why: [test numbers]})"""
    with open(os.path.join(datadir, 'DISABLED'), encoding='latin-1') as f:
        disabled = disabled_tests(f.read(), feat)
    cases, left = [], {}
    for fn in sorted(os.listdir(datadir), key=lambda n: (len(n), n)):
        if not re.fullmatch(r'test\d+', fn):
            continue
        num = int(fn[4:])
        if num in disabled:
            case, why = None, 'DISABLED'
        else:
            with open(os.path.join(datadir, fn), encoding='latin-1', newline='') as f:
                case, why = make_case(num, f.read(), feat, extra)
        if case:
            cases.append(case)
        else:
            left.setdefault(why, []).append(num)
    return sorted(cases, key=lambda c: c['name']), left


# ---- running one case (Windows or Titania) ----

def native_pwd(path, titania=False):
    """runtests.pl's $pwd for a native Windows curl: the working directory with '/' (Titania's Z: is the host's /)"""
    return 'Z:' + path if titania else os.path.abspath(path).replace('\\', '/')


def resolve(s, pwd):
    return s.replace('%FILE_PWD', pwd if pwd.startswith('/') else '/' + pwd).replace('%PWD', pwd)


def case_env(case, pwd):
    """runner.pm's environment for the case: {NAME: value or None (unset)}"""
    num = re.sub(r'\D', '', case['name'])
    env = {k: None for p in ('ftp', 'http', 'ftps', 'https', 'no', 'all') for k in (p + '_proxy', p.upper() + '_PROXY')}
    env.update({'SSL_CERT_DIR': None, 'SSL_CERT_PATH': None, 'CURL_CA_BUNDLE': None, 'CURL_ENTROPY': None,
                'CURL_MEMDEBUG': 'log/memdump' if case['memdebug'] else None, 'CURL_FORCETIME': '1',
                'CURL_GLOBAL_INIT': '1', 'HOME': pwd, 'CURL_HOME': pwd, 'XDG_CONFIG_HOME': pwd, 'COLUMNS': '79',
                'CURL_TESTNUM': num})
    env.update({k: v if v is None else resolve(v, pwd) for k, v in case['env'].items()})
    return env


def prepare(wd, case, pwd):
    """the case's files under WD (fresh) -> (args, stdin file or None, stdout file, stderr file)"""
    os.makedirs(os.path.join(wd, 'log'), exist_ok=True)
    for name, body in case['files']:
        p = os.path.join(wd, *resolve(name, pwd).split('/'))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f:
            f.write(resolve(body, pwd).encode('latin-1', 'replace'))
    sin = None
    if case['stdin'] is not None:
        sin = os.path.join(wd, 'log', 'stdin-for-' + case['name'])
        with open(sin, 'wb') as f:
            f.write(case['stdin'].encode('latin-1', 'replace'))
    return ([resolve(a, pwd) for a in case['args']], sin, os.path.join(wd, 'log', 'stdout'),
            os.path.join(wd, 'log', 'stderr'))


def kill(p):
    if os.name == 'nt':     # the test and any child it started
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:                   # own session: killing bwrap (--die-with-parent) ends its PID namespace
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(cmd, cwd, sin, sout, serr, timeout, env=None):
    """-> (exit code, timed out); stdin/stdout/stderr are files (a child left behind holding one cannot block us)"""
    with open(sout, 'wb') as o, open(serr, 'wb') as e, open(sin or os.devnull, 'rb') as i:
        p = subprocess.Popen(cmd, cwd=cwd, env=env, stdin=i, stdout=o, stderr=e, start_new_session=os.name != 'nt')
        try:
            return p.wait(timeout), False
        except subprocess.TimeoutExpired:
            kill(p)
            return p.wait(), True


def read(path, n=1 << 20):
    try:
        with open(path, 'rb') as f:
            return f.read(n).decode('latin-1')
    except OSError:
        return ''


def status_of(case, code, timed_out, stdout, pwd):
    """-> (STATUS, why); stdout compares byte for byte, CRLF as LF for mode="text" (runtests.pl's normalize_text)"""
    if timed_out:
        return 'TIMEOUT', 'timeout'
    if code != case['errorcode']:
        return 'FAIL', 'exit %s, expected %d' % (code, case['errorcode'])
    want = case['stdout'] if case['stdout'] is None else resolve(case['stdout'], pwd)
    if case['stdout_text'] and want is not None:
        stdout, want = stdout.replace('\r\n', '\n'), want.replace('\r\n', '\n')
    if want is not None and stdout != want:
        return 'FAIL', 'stdout differs'
    return 'PASS', ''


def detail(why, stderr, stdout):
    m = CAUSE.search(stderr) or CAUSE.search(stdout)
    return (why + (': ' + m.group(0).strip() if m else ''))[:200]


def write_log(path, cmd, code, timed_out, case, stdout, stderr):
    with open(path, 'w', encoding='utf-8', errors='replace', newline='\n') as f:
        f.write('$ %s\nexit %s%s (expected %d)\n--- stdout ---\n%s\n--- stderr ---\n%s\n'
                % (subprocess.list2cmdline(cmd), code, ' (timeout)' if timed_out else '', case['errorcode'],
                   stdout[:65536], stderr[:65536]))
        if case['stdout'] is not None:
            f.write('--- expected stdout ---\n%s\n' % case['stdout'])


def rmtree(path):
    """shutil.rmtree for what a crashed or killed test left: 0555 dirs and read-only files (on Windows the
    read-only attribute) are made writable on the first error; symlinks are removed, never followed (a prefix's
    dosdevices link to /)"""
    def writable(p):
        if not os.path.islink(p):
            os.chmod(p, 0o700 if os.path.isdir(p) else 0o600)

    def retry(fn, p, _):
        if not os.path.lexists(p):
            return
        if p != path:       # unlinking needs a writable parent; never touch the parent of PATH itself
            writable(os.path.dirname(p))
        writable(p)
        if os.path.isdir(p) and not os.path.islink(p):     # unlistable or not empty: all of it, then again
            for root, dirs, files in os.walk(p):    # top-down: a dir is made listable before os.walk enters it
                for x in dirs + files:
                    writable(os.path.join(root, x))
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


def write_tsv(path, header, rows):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# %s\n' % header)
        for r in sorted(rows, key=lambda r: r[0]):
            f.write('\t'.join(map(str, r[:3])) + '\n')
    os.replace(tmp, path)   # all or nothing: a killed run leaves no partial TSV for publish


def load(path):
    """-> (header, {test: (STATUS, exit code)})"""
    header, rows = '', {}
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.rstrip('\n')
            if line.startswith('#'):
                header = header or line[1:].strip()
            elif line:
                t, s, c = line.split('\t')[:3]
                if s not in STATUSES or not re.fullmatch(NAME, t):     # t names a log file
                    raise ValueError('%s: bad row %r' % (path, line))
                rows[t] = (s, c)
    return header, rows


def load_cases(bindir):
    with open(os.path.join(bindir, 'cases.json'), encoding='utf-8') as f:
        doc = json.load(f)
    for c in doc['cases']:
        if not re.fullmatch(NAME, c['name']) or c['exe'] not in EXES.values():
            raise ValueError('cases.json: bad case %r' % c['name'])
    return doc


def summary(rows):
    return ', '.join('%d %s' % (sum(r[1] == s for r in rows), s) for s in STATUSES)


# ---- Windows (CI) ----

def cmd_cases(a):
    bindir = os.path.abspath(a.bindir)

    def out(*cmd):
        r = subprocess.run([os.path.join(bindir, cmd[0])] + list(cmd[1:]), cwd=bindir, capture_output=True,
                           timeout=60)
        return r.stdout.decode('utf-8', 'replace') + r.stderr.decode('utf-8', 'replace')
    version = out('curl.exe', '--disable', '--version')
    feat, ver, first = features_of(version, out('curlinfo.exe'), out('curl.exe', '--disable', '--manual'))
    cases, left = build_cases(os.path.join(a.srcdir, 'tests', 'data'), feat,
                              {'VERSION': ver, 'VERNUM': re.match(r'[0-9.]*', ver).group(0)})
    doc = {'curl': first, 'features': sorted(feat), 'left_out': {k: left[k] for k in sorted(left)}, 'cases': cases}
    with open(os.path.join(bindir, 'cases.json'), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write('\n')
    print('%s\n%d cases (%s); left out: %s' % (first, len(cases), ', '.join(
        '%d %s' % (sum(c['exe'] == e for c in cases), e) for e in sorted(EXES.values())),
        ', '.join('%d %s' % (len(left[k]), k) for k in sorted(left))))
    if not cases:
        sys.exit('no cases')


def cmd_windows(a):
    bindir = os.path.abspath(a.bindir)
    doc = load_cases(bindir)
    logs = os.path.abspath(a.logs)
    os.makedirs(logs, exist_ok=True)
    work = os.path.join(os.environ.get('RUNNER_TEMP') or tempfile.gettempdir(), 'cuwork')

    def one(case):
        start = time.time()
        wd = fresh_workdir(work, case['name'])
        pwd = native_pwd(wd)
        args, sin, sout, serr = prepare(wd, case, pwd)
        env = dict(os.environ)
        for k, v in case_env(case, pwd).items():
            for e in [e for e in env if e.upper() == k.upper()]:    # Windows names are case-insensitive
                del env[e]
            if v is not None:
                env[k] = v
        cmd = [os.path.join(bindir, case['exe'])] + args
        code, timed_out = run(cmd, wd, sin, sout, serr, a.timeout, env)
        stdout, stderr = read(sout), read(serr)
        st, why = status_of(case, code, timed_out, stdout, pwd)
        write_log(os.path.join(logs, case['name'] + '.txt'), cmd, code, timed_out, case, stdout, stderr)
        try:
            rmtree(wd)
        except OSError as e:    # a file still held open: only disk space
            print('cleanup: %s' % e, flush=True)
        if st != 'PASS':
            print('%-7s %s (%.1fs): %s' % (st, case['name'], time.time() - start, detail(why, stderr, stdout)),
                  flush=True)
        return case['name'], st, code

    print('%s: %d cases' % (doc['curl'], len(doc['cases'])), flush=True)
    with ThreadPoolExecutor(a.jobs) as pool:
        rows = list(pool.map(one, doc['cases']))
    write_tsv(a.out, 'curl %s on Windows %s: %s' % (os.path.basename(bindir), platform.version(), doc['curl']), rows)
    print('%s: %s' % (a.out, summary(rows)))


# ---- Titania replay ----

def sandbox(bwrap, homes, titania, slot, bindir, cwd, exe, args, genv):
    """the bwrap command for one titania run of EXE in CWD (relative to BOX); SLOT, the worker's directory, is its
    HOME, XDG_RUNTIME_DIR and prefix parent, seen as BOX (short: Titania's sockets must fit sun_path); BINDIR is
    read-only at BOX/bin; GENV is the Windows program's environment, as TITANIA_WINENV_<NAME>"""
    from gen.wtest.run import TITANIA_ENV
    env = {**TITANIA_ENV, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': BOX, 'XDG_RUNTIME_DIR': BOX,
           'TITANIA_PREFIX': BOX + '/pfx', 'TMPDIR': BOX + '/tmp', 'TITANIA_VCREDIST': '0',
           'PIPEWIRE_REMOTE': 'titania-no-such-server', 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/nonexistent'}
    env.update({'TITANIA_WINENV_' + k: v for k, v in genv.items() if v is not None})
    tdir = os.path.dirname(titania)
    # --clearenv: no WAYLAND_DISPLAY or session bus; --tmpfs /run hides their sockets (a read-only bind still
    # connects); the homes go behind a tmpfs, only Titania's directory and the worker's slot come back;
    # --unshare-net: bwrap sets up lo in the new namespace, nothing leaves the box
    cmd = [bwrap, '--ro-bind', '/', '/', '--dev', '/dev', '--tmpfs', '/dev/shm', '--proc', '/proc', '--tmpfs', '/tmp',
           '--tmpfs', '/run']
    for h in homes:
        cmd += ['--tmpfs', h]
    cmd += ['--ro-bind', tdir, tdir, '--bind', slot, BOX, '--ro-bind', bindir, BOX + '/bin', '--unshare-pid',
            '--unshare-ipc', '--unshare-net', '--die-with-parent', '--new-session', '--chdir', BOX + '/' + cwd,
            '--clearenv', '--unsetenv', 'WAYLAND_DISPLAY']
    for k, v in sorted(env.items()):
        cmd += ['--setenv', k, v]
    return cmd + ['--', titania, BOX + '/bin/' + exe] + args


def report(arch, header, oracle, rows, logdir):
    stats = {}
    for n, st, *_ in rows:
        stats[(oracle[n][0], st)] = stats.get((oracle[n][0], st), 0) + 1
    same = sum(v for (w, t), v in stats.items() if w == t)
    out = ['# curl %s: Titania vs Windows' % arch, '',
           'Oracle: %s. %d tests run, %d with the same status, %d differ.' % (header, len(rows), same, len(rows) - same),
           '', '| Windows \\\\ Titania | ' + ' | '.join(STATUSES) + ' |', '|---' * (len(STATUSES) + 1) + '|']
    for w in STATUSES:
        out.append('| %s | %s |' % (w, ' | '.join(str(stats.get((w, t), '')) for t in STATUSES)))
    sections = [('Windows PASS, Titania not', lambda w, t: w == 'PASS' and t != 'PASS'),
                ('Titania PASS, Windows not', lambda w, t: w != 'PASS' and t == 'PASS'),
                ('Other status changes', lambda w, t: w != t and 'PASS' not in (w, t))]
    for title, pick in sections:
        sel = [r for r in rows if pick(oracle[r[0]][0], r[1])]
        if not sel:
            continue
        out += ['', '## %s (%d)' % (title, len(sel))]
        groups = {}
        for r in sel:   # by program: unit, tunit, lib, curl
            groups.setdefault(re.match(r'[a-z]+', r[0]).group(0), []).append(r)
        for g in sorted(groups, key=lambda g: (-len(groups[g]), g)):
            out += ['', '### %s (%d)' % (g, len(groups[g]))]
            for n, st, code, secs, why in sorted(groups[g]):
                w = oracle[n]
                out.append('- `%s`: %s exit %s (Windows %s exit %s), %.1fs: %s ([log](%s/%s.txt))'
                           % (n, st, code, w[0], w[1], secs, why.replace('|', '\\|'), logdir, n))
    return '\n'.join(out) + '\n'


def replay_arch(a, arch, bwrap, scope, homes):
    tsv = os.path.join(a.results, 'curl', 'curl_win26100_%s.tsv' % arch)
    bindir = os.path.realpath(os.path.join(a.results, 'curl', 'bin', arch))
    titania = os.path.realpath(getattr(a, 'titania_' + arch) or os.path.join(ROOT, TITANIA[arch]))
    for p in (tsv, os.path.join(bindir, 'cases.json'), titania):
        if not os.path.isfile(p):
            print('%s: skipped, no %s' % (arch, p), flush=True)
            return
    header, oracle = load(tsv)
    cases = [c for c in load_cases(bindir)['cases'] if c['name'] in oracle and (not a.only or re.search(a.only, c['name']))]
    out = os.path.abspath(a.out)
    logs = os.path.join(out, 'logs', arch)
    os.makedirs(logs, exist_ok=True)
    slots = queue.Queue()
    for i in range(a.jobs):     # our own directory, rebuilt each run (rmtree does not follow the prefix's symlinks)
        slot = os.path.join(out, 'work', '%s-w%d' % (arch, i))
        rmtree(slot)
        for d in ('pfx', 'tmp', 'run', 'bin'):
            os.makedirs(os.path.join(slot, d))
        slots.put(slot)

    def warm(slot):     # creates the worker's prefix outside any test's timeout
        log = os.path.join(logs, '_warm_%s.txt' % os.path.basename(slot))
        r = run(scope + sandbox(bwrap, homes, titania, slot, bindir, 'run', 'curlinfo.exe', [], {}), slot, None,
                log, log + '.err', 300)
        if r != (0, False):
            print('%s: curlinfo.exe under Titania: exit %s%s' % (os.path.basename(slot), r[0],
                                                                 ' (timeout)' if r[1] else ''), flush=True)

    def one(case):
        slot = slots.get()
        try:
            wd = fresh_workdir(os.path.join(slot, 'run'), case['name'])
            pwd = native_pwd(BOX + '/run/' + case['name'], titania=True)
            args, sin, sout, serr = prepare(wd, case, pwd)
            start = time.time()
            cmd = scope + sandbox(bwrap, homes, titania, slot, bindir, 'run/' + case['name'], case['exe'], args,
                                  case_env(case, pwd))
            code, timed_out = run(cmd, wd, sin, sout, serr, a.timeout)
            secs = time.time() - start
            stdout, stderr = read(sout), read(serr)
            st, why = status_of(case, code, timed_out, stdout, pwd)
            write_log(os.path.join(logs, case['name'] + '.txt'), [case['exe']] + args, code, timed_out, case,
                      stdout, stderr)
            rmtree(wd)
            return case['name'], st, code, secs, detail(why, stderr, stdout) if st != 'PASS' else ''
        finally:
            slots.put(slot)

    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(warm, list(slots.queue)))     # every prefix exists before any test takes a slot
        rows = list(pool.map(one, cases))
    write_tsv(os.path.join(out, 'titania_curl_%s.tsv' % arch), 'curl %s under %s' % (arch, titania), rows)
    md = os.path.join(out, 'diff_curl_%s.md' % arch)
    with open(md, 'w', encoding='utf-8') as f:
        f.write(report(arch, header, oracle, rows, 'logs/' + arch))
    print('%s: %s (%s)' % (arch, md, summary(rows)), flush=True)


def cmd_replay(a):
    sys.path.insert(0, ROOT)
    from gen.wtest.run import require_bwrap, scope_prefix, _real_homes
    bwrap = require_bwrap()
    scope = scope_prefix()
    for arch in a.arch:
        replay_arch(a, arch, bwrap, scope, _real_homes())


# ---- selftest ----

VERSION_OUT = ('curl 8.24.0 (x86_64-pc-win32) libcurl/8.24.0 Schannel WinIDN\r\nRelease-Date: 2026-11-05\r\n'
               'Protocols: dict file ftp ftps gopher gophers http https imap imaps ipfs ipns ldap ldaps mqtt mqtts '
               'pop3 pop3s rtsp smb smbs smtp smtps telnet tftp ws wss\r\n'
               'Features: alt-svc AsynchDNS Debug HSTS HTTPS-proxy IDN IPv6 Kerberos Largefile NTLM SPNEGO SSL SSPI '
               'threadsafe TrackMemory Unicode UnixSockets\r\n')
CURLINFO_OUT = 'cookies: ON\r\nDoH: ON\r\nproxy: ON\r\nwakeup: ON\r\ngetrlimit: OFF\r\nnetrc: ON\r\n'
TEST_TEXT = '''<?xml version="1.0" encoding="US-ASCII"?>
<testcase>
<info>
<keywords>
FILE
</keywords>
</info>
<client>
<server>
file
</server>
<features>
file
!getrlimit
</features>
<setenv>
LC_ALL=C.UTF-8
# comment
CURL_GONE
</setenv>
<file name="%LOGDIR/in%TESTNUMBER.txt" crlf="yes">
a%TABb
%if Schannel
schannel%SPline
%else
other
%endif
</file>
<stdin nonewline="yes">
%hex[%41%42]hex%
</stdin>
<command option="no-include">
file://localhost%FILE_PWD/%LOGDIR/in%TESTNUMBER.txt "a b" -K - --connect-to ::%HOSTIP:%NOLISTENPORT
</command>
</client>
<verify>
<stdout nonewline="yes">
%b64[%00]b64% %repeat[2 x ab]%
</stdout>
<errorcode>
0
</errorcode>
</verify>
</testcase>
'''


def cmd_selftest(_):
    import ntpath
    feat, ver, first = features_of(VERSION_OUT, CURLINFO_OUT, 'curl - transfer a URL\r\n')
    assert ver == '8.24.0' and first.startswith('curl 8.24.0 (x86_64-pc-win32)'), (ver, first)
    for f in ('win32', 'Schannel', 'SSLpinning', 'WinIDN', 'IDN', 'SSPI', 'Kerberos', 'Debug', 'TrackMemory', 'SSL',
              'crypto', 'threaded-resolver', 'Unicode', 'https', 'file', 'http-ipv6', 'none', 'cookies', 'DoH',
              'manual', 'unittest', 'HTTPS-proxy', 'https-proxy', 'blank-env'):
        assert feat.get(f), f
    for f in ('getrlimit', 'OpenSSL', 'libz', 'c-ares', 'codeset-utf8', 'http/2', 'MultiSSL'):
        assert not feat.get(f), f
    assert not features_of(VERSION_OUT, '', 'curl: built-in manual was disabled at build-time\n')[0].get('manual')
    try:
        features_of('garbage\n', '', '')
        assert False, 'features_of accepted no curl line'
    except ValueError:
        pass
    # getpart.pm semantics: first section only, part content without its tags, nested same-named parts kept
    x = split_lines('<a>\n<p>\n1\n</p>\n<q x="y" z=\'w\'>\n2\n</q>\n</a>\n<a>\n<p>\nlater\n</p>\n</a>\n')
    assert getpart(x, 'a', 'p') == ['1\n'] and getpart(x, 'a', 'q') == ['2\n'] and getpart(x, 'a', 'r') == []
    assert getpartattr(x, 'a', 'q') == {'x': 'y', 'z': 'w'} and getpartattr(x, 'a', 'p') == {}
    assert partexists(x, 'a', 'q') and not partexists(x, 'a', 'r') and split_lines('a\r\nb\x0cc') == ['a\r\n', 'b\x0cc']
    # prepro: nesting, %else after a hidden %if stays hidden, bad nesting
    p = prepro(split_lines('%if Schannel\n%if !win32\nA\n%else\nB\n%endif\n%else\nC\n%endif\n%if nope\n%if win32\n'
                           'D\n%else\nE\n%endif\n%endif\n'), 1, feat, {})
    assert p == ['B\n'], p
    assert prepro(['%endif\n'], 1, feat, {}) is None and prepro(['%else\n'], 1, feat, {}) is None
    assert subst('%HOST6IP %HOSTIP %CLIENT6IP-NB %CLIENT6IP %LOGDIR/%TESTNUMBER %PWD %FILE_PWD %SP%TAB%GTA', 7, {}) == \
        '[::1] 127.0.0.1 ::1 [::1] log/7 %PWD %FILE_PWD  \t>A'
    assert subst('%b64[%00ab]b64%|%hex[%41%0a]hex%|%repeat[3 x a%41]%|%VERSION', 1, {'VERSION': '8'}) == \
        'AGFi|A\n|aAaAaA|8'
    assert crlf(['a\n', 'b\r\r\n', 'c']) == ['a\r\n', 'b\r\n', 'c'] and chomp(['a\n', 'b\n']) == ['a\n', 'b']
    assert crlf_headers(['HTTP/1.1 200 OK\n', 'Content-Type: x\n', '\n', 'body: no\n', 'curl: (6) x\n', '\n',
                         'GET / HTTP/1.1\n', 'text\n', '\n']) == \
        ['HTTP/1.1 200 OK\r\n', 'Content-Type: x\r\n', '\r\n', 'body: no\r\n', 'curl: (6) x\n', '\n',
         'GET / HTTP/1.1\r\n', 'text\n', '\n']
    for attr, want, text in (('mode="text"', 'AA== abab\n', True), ('crlf="yes"', 'AA== abab\r\n', False),
                             ('crlf="headers" nonewline="yes"', 'AA== abab', False)):
        got = make_case(9, TEST_TEXT.replace('<stdout nonewline="yes">', '<stdout %s>' % attr), feat, {})[0]
        assert (got['stdout'], got['stdout_text']) == (want, text), (attr, got['stdout'])
    assert disabled_tests('# x\n1\n%if Schannel\n2\n%endif\n%if libidn2\n3\n%endif\n', feat) == {1, 2}
    # a curl case: files (crlf, %if), stdin (nonewline, %hex), setenv, option no-include, stdout (%b64, %repeat)
    c, why = make_case(9, TEST_TEXT, feat, {})
    assert why is None, why
    assert c['name'] == 'curl9' and c['exe'] == 'curl.exe' and c['errorcode'] == 0 and c['memdebug'], c
    assert c['args'] == ['-q', '--trace-ascii', 'log/trace9', '--trace-time', 'file://localhost%FILE_PWD/log/in9.txt',
                         'a b', '-K', '-', '--connect-to', '::127.0.0.1:47'], c['args']
    assert c['files'] == [['log/in9.txt', 'a\tb\r\nschannel line\r\n']] and c['stdin'] == 'AB', c
    assert c['env'] == {'LC_ALL': 'C.UTF-8', 'CURL_GONE': None} and c['stdout'] == 'AA== abab', c
    t = TEST_TEXT.replace('<stdout nonewline="yes">\n%b64[%00]b64% %repeat[2 x ab]%\n</stdout>\n', '')
    assert make_case(9, t, feat, {})[0]['args'][:3] == ['-q', '--output', 'log/curl9.out']
    assert make_case(9, t.replace('no-include', 'force-output no-q'), feat, {})[0]['args'][:4] == \
        ['--output', 'log/curl9.out', '--include', '--trace-ascii']
    # units / tunits / libtests: tool from the keywords or <tool>, "-" without a command
    u = make_case(1300, '<testcase>\n<info>\n<keywords>\nunittest\n</keywords>\n</info>\n<client>\n<features>\n'
                        'unittest\n</features>\n</client>\n</testcase>\n', feat, {})[0]
    assert (u['name'], u['exe'], u['args'], u['stdout']) == ('unit1300', 'units.exe', ['unit1300', '-'], None), u
    lib = '<testcase>\n<info>\n<keywords>\nlibtest\n</keywords>\n</info>\n<client>\n%s<command>\n%%LOGDIR/x\n' \
          '</command>\n</client>\n<verify>\n<stdout>\nsuccess\n</stdout>\n<errorcode>\n3\n</errorcode>\n</verify>\n' \
          '</testcase>\n'
    lc = make_case(1560, lib % '', feat, {})[0]
    assert (lc['name'], lc['exe'], lc['args'], lc['errorcode'], lc['stdout']) == \
        ('lib1560', 'libtests.exe', ['lib1560', 'log/x'], 3, 'success\n'), lc
    assert make_case(1, lib % '<tool>\ncli_h2\n</tool>\n', feat, {})[0]['args'][0] == 'cli_h2'
    assert make_case(1, lib.replace('libtest', 'tunittest') % '', feat, {})[0]['args'][0] == 'tool1'
    assert make_case(1, lib % '<tool>\nserver/sws\n</tool>\n', feat, {}) == (None, 'tool')
    # left out, and why
    for old, new, why in (('file\n</server>', 'http\n</server>', 'server'), ('!getrlimit', 'getrlimit', 'features'),
                          ('!getrlimit', '!Schannel', 'features'), ('FILE\n', 'FILE\nflaky\n', 'flaky'),
                          ('<command option="no-include">', '<command type="perl">', 'perl'),
                          ('</features>', '</features>\n<precheck>\nx\n</precheck>', 'precheck'),
                          ('"a b"', '"a b" > out', 'shell'), ('"a b"', 'a|b', 'shell'), ('"a b"', '$HOME', 'shell'),
                          ('"a b"', '"unclosed', 'shell'), ('%NOLISTENPORT', '%HTTPPORT', 'needs %HTTPPORT'),
                          ('"a b"', '%CERTDIR/certs/x.pem', 'needs %CERTDIR'),
                          ('"a b"', '%SRCDIR/x', 'needs %SRCDIR'), ('a%TABb', '%PERL', 'needs %PERL'),
                          ('%LOGDIR/in%TESTNUMBER.txt"', '../x"', 'path'), ('%LOGDIR/in%TESTNUMBER.txt"', '/x"', 'path'),
                          ('0\n</errorcode>', 'x\n</errorcode>', 'errorcode'), ('%if Schannel\n', '%endif\n', 'bad %if')):
        got = make_case(9, TEST_TEXT.replace(old, new), feat, {})
        assert TEST_TEXT.replace(old, new) != TEST_TEXT and got == (None, why), (old, new, got)
    assert make_case(9, TEST_TEXT.replace('"a b"', '"r\xc3\xa4ksm\xc3\xb6rg\xc3\xa5s.se"'), feat, {})[0]['args'][5] == \
        'r\u00e4ksm\u00f6rg\u00e5s.se'      # UTF-8 test bytes -> one Unicode argument
    assert make_case(9, TEST_TEXT.replace('"a b"', '"\xff"'), feat, {}) == (None, 'encoding')
    assert make_case(9, TEST_TEXT.replace('in%TESTNUMBER.txt" crlf', '%hex[%E3%83%86]hex%%TESTNUMBER.txt" crlf'), feat,
                     {})[0]['files'][0][0] == 'log/\u30c69.txt'    # a UTF-8 file name: one Unicode name
    for name, why in (('%LOGDIR/%hex[%ff]hex%', 'encoding'), ('log/./x', 'path'), ('log//x', 'path'), ('a:b', 'path')):
        assert make_case(9, TEST_TEXT.replace('%LOGDIR/in%TESTNUMBER.txt" crlf', name + '" crlf'), feat, {}) == \
            (None, why), name
    assert make_case(9, TEST_TEXT.replace('<stdout nonewline="yes">', '<stdout loadfile="x">'), feat, {})[0]['stdout'] \
        is None
    # runtime: %PWD / %FILE_PWD, env, status
    assert resolve('%FILE_PWD|%PWD', 'D:/a/w') == '/D:/a/w|D:/a/w' and resolve('%FILE_PWD', '/x') == '/x'
    assert native_pwd('/tmp/cu/run/curl9', titania=True) == 'Z:/tmp/cu/run/curl9'
    env = case_env(c, 'D:/w')
    assert env['HOME'] == env['CURL_HOME'] == 'D:/w' and env['CURL_TESTNUM'] == '9' and env['http_proxy'] is None
    assert env['CURL_MEMDEBUG'] == 'log/memdump' and env['CURL_GONE'] is None and env['LC_ALL'] == 'C.UTF-8'
    assert case_env(dict(c, memdebug=False), 'D:/w')['CURL_MEMDEBUG'] is None
    assert status_of(c, 0, False, 'AA== abab', 'p') == ('PASS', '')
    assert status_of(c, 0, False, 'AA==\r abab', 'p') == ('FAIL', 'stdout differs')     # byte for byte
    assert status_of(dict(c, stdout='a\nb\r\n', stdout_text=True), 0, False, 'a\r\nb\n', 'p')[0] == 'PASS'
    assert status_of(dict(c, stdout='a\nb\n', stdout_text=True), 0, False, 'a\r\r\nb\n', 'p')[0] == 'FAIL'
    assert status_of(c, 0, False, 'AA== abab\n', 'p') == ('FAIL', 'stdout differs')
    assert status_of(c, 7, False, 'AA== abab', 'p') == ('FAIL', 'exit 7, expected 0')
    assert status_of(c, 0, True, '', 'p') == ('TIMEOUT', 'timeout')
    assert status_of(dict(c, stdout='%PWD\n'), 0, False, 'Z:/x\n', 'Z:/x')[0] == 'PASS'
    assert status_of(dict(c, stdout=None), 0, False, 'anything', 'p')[0] == 'PASS'
    assert detail('exit 1, expected 0', 'x\nunit1300.c:12 Assertion \'a\' FAILED\n', '') == \
        "exit 1, expected 0: unit1300.c:12 Assertion 'a' FAILED"
    assert detail('stdout differs', '', 'curl: (6) Could not resolve host\n') == \
        'stdout differs: curl: (6) Could not resolve host'
    # regression (#124): every path is built with os.path.join, so Windows (ntpath) gets '\' throughout
    saved = os.path
    try:
        os.path = ntpath
        made = []
        real_open, real_makedirs = open, os.makedirs
        import builtins
        builtins.open = lambda p, *x, **k: made.append(p) or real_open(os.devnull, 'wb')
        os.makedirs = lambda p, exist_ok=False: made.append(p)
        args, sin, sout, serr = prepare('C:\\w\\curl9', c, 'C:/w/curl9')
        assert made == ['C:\\w\\curl9\\log', 'C:\\w\\curl9\\log', 'C:\\w\\curl9\\log\\in9.txt',
                        'C:\\w\\curl9\\log\\stdin-for-curl9'], made
        assert (sin, sout, serr) == ('C:\\w\\curl9\\log\\stdin-for-curl9', 'C:\\w\\curl9\\log\\stdout',
                                     'C:\\w\\curl9\\log\\stderr'), (sin, sout, serr)
        assert args[4] == 'file://localhost/C:/w/curl9/log/in9.txt', args
        assert native_pwd('C:\\w\\curl9') == 'C:/w/curl9'
    finally:
        os.path = saved
        builtins.open, os.makedirs = real_open, real_makedirs
    assert os.path is saved and open is real_open
    for good in ('unit1300', 'tunit1394', 'lib1560', 'curl1'):
        assert re.fullmatch(NAME, good), good
    for evil in ('test1', '../x', 'lib', 'curl1/..', 'lib1 2', 'Unit1'):
        assert not re.fullmatch(NAME, evil), evil
    oracle = {'unit1': ('PASS', '0'), 'unit2': ('PASS', '0'), 'lib3': ('FAIL', '1'), 'curl4': ('PASS', '0')}
    rows = [('unit1', 'PASS', 0, 0.1, ''), ('unit2', 'FAIL', 1, 0.2, 'why|x'), ('lib3', 'PASS', 0, 0.1, ''),
            ('curl4', 'TIMEOUT', 0, 60.0, 'timeout')]
    md = report('x64', 'h', oracle, rows, 'logs/x64')
    assert md.startswith('# curl x64: Titania vs Windows') and '1 with the same status, 3 differ' in md
    assert '## Windows PASS, Titania not (2)' in md and '### unit (1)' in md and 'why\\|x' in md
    assert '(logs/x64/unit2.txt)' in md and '## Titania PASS, Windows not (1)' in md and '### lib (1)' in md
    with tempfile.TemporaryDirectory() as d:
        a = os.path.join(d, 't.tsv')
        write_tsv(a, 'hdr', [(t, s, c) for t, s, c, *_ in rows])
        with open(a, encoding='utf-8') as f:
            assert [l.split('\t')[0] for l in f.read().splitlines()[1:]] == sorted(oracle)     # sorted rows
        assert load(a) == ('hdr', {t: (s, str(c)) for t, s, c, *_ in rows})
        with open(a, 'a', encoding='utf-8') as f:
            f.write('../evil\tPASS\t0\n')
        try:
            load(a)
            assert False, 'load accepted a path as a test name'
        except ValueError:
            pass
        # build_cases: DISABLED, sorted cases, reasons; cases.json round trip
        dd = os.path.join(d, 'data')
        os.makedirs(dd)
        for n, body in ((9, TEST_TEXT), (12, TEST_TEXT), (1300, TEST_TEXT.replace('file\n</server>', 'http\n</server>'))):
            with open(os.path.join(dd, 'test%d' % n), 'w', encoding='latin-1', newline='') as f:
                f.write(body)
        with open(os.path.join(dd, 'DISABLED'), 'w') as f:
            f.write('# x\n12\n')
        open(os.path.join(dd, 'Makefile.am'), 'w').close()
        cases, left = build_cases(dd, feat, {})
        assert [x['name'] for x in cases] == ['curl9'] and left == {'DISABLED': [12], 'server': [1300]}, left
        with open(os.path.join(d, 'cases.json'), 'w', encoding='utf-8') as f:
            json.dump({'curl': first, 'cases': cases}, f)
        assert load_cases(d)['cases'] == cases
        # a real run of one case: python itself stands in for the program (files, stdin, env and cwd reach it)
        py = dict(c, args=['-c', 'import os,sys;print(open(os.path.join("log","in9.txt")).read().strip(),'
                                 'sys.stdin.read(),os.environ["CURL_TESTNUM"],os.environ["CURL_HOME"]==sys.argv[1],'
                                 'os.path.basename(os.getcwd()));sys.exit(3)', '%PWD'], errorcode=3, stdout=None)
        wd = fresh_workdir(d, 'w')
        args, sin, sout, serr = prepare(wd, py, native_pwd(wd))
        env = dict(os.environ, **{k: v for k, v in case_env(py, native_pwd(wd)).items() if v is not None})
        code, timed_out = run([sys.executable] + args, wd, sin, sout, serr, 60, env)
        assert (code, timed_out) == (3, False) and read(sout).split() == ['a', 'b', 'schannel', 'line', 'AB', '9',
                                                                          'True', 'w'], read(sout) + read(serr)
        assert status_of(py, code, timed_out, read(sout), 'p') == ('PASS', '')
        # what a killed test leaves: a 0555 dir holding a 0444 file, an unlistable dir, a link out of the tree
        k = os.path.join(d, 'k')
        os.makedirs(os.path.join(k, 'ro', 'objects'))
        os.makedirs(os.path.join(k, 'none', 'x'))
        os.makedirs(os.path.join(d, 'keep'))
        open(os.path.join(k, 'ro', 'objects', 'f'), 'w').close()
        open(os.path.join(d, 'keep', 'g'), 'w').close()
        os.chmod(os.path.join(k, 'ro', 'objects', 'f'), 0o444)
        for x in ('ro/objects', 'ro', 'none'):
            os.chmod(os.path.join(k, *x.split('/')), 0o555 if x != 'none' else 0)
        if os.name != 'nt':
            os.symlink(os.path.join(d, 'keep'), os.path.join(k, 'link'))
        rmtree(k)
        rmtree(k)       # gone: no error
        assert not os.path.lexists(k) and os.path.isfile(os.path.join(d, 'keep', 'g'))
        assert fresh_workdir(d, 'k') == k and os.listdir(k) == []
    if os.path.isfile(os.path.join(ROOT, 'gen', 'wtest', 'run.py')):     # a full checkout (CI has tools/win_probe)
        sys.path.insert(0, ROOT)
        cmd = sandbox('bwrap', ['/home/u'], '/r/build/titania', '/o/w', '/r/bin', 'run/curl9', 'curl.exe', ['-V'],
                      {'HOME': 'Z:/tmp/cu/run/curl9', 'GONE': None})
        assert cmd[cmd.index('--tmpfs', cmd.index('/run')) + 1] == '/home/u' and '--unshare-net' in cmd
        assert cmd[-3:] == ['/r/build/titania', BOX + '/bin/curl.exe', '-V'] and '--clearenv' in cmd
        assert cmd[cmd.index('TITANIA_WINENV_HOME') + 1] == 'Z:/tmp/cu/run/curl9' and 'TITANIA_WINENV_GONE' not in cmd
        assert cmd[cmd.index('HOME') + 1] == BOX and cmd[cmd.index('TITANIA_VCREDIST') + 1] == '0'
        assert cmd[cmd.index('--chdir') + 1] == BOX + '/run/curl9' and cmd[cmd.index('--bind') + 1] == '/o/w'
        assert cmd[cmd.index('/r/bin') + 1] == BOX + '/bin' and cmd[cmd.index('/r/bin') - 1] == '--ro-bind'
        wf = os.path.join(ROOT, '.github', 'workflows', 'win-probe-curl.yml')
        with open(wf, encoding='utf-8') as f:
            y = f.read()
        assert '-DENABLE_DEBUG=ON' in y and '-DCMAKE_C_FLAGS_RELEASE=/O2 /Ob2' in y and '/DNDEBUG' not in y.split('cmake -S cu', 1)[1].split('\n          if', 1)[0], wf
    print('selftest ok')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('cases')
    c.add_argument('srcdir', help='the curl source tree')
    c.add_argument('bindir', help='holds curl.exe, curlinfo.exe, units.exe, tunits.exe, libtests.exe')
    c.set_defaults(fn=cmd_cases)
    w = sub.add_parser('windows')
    w.add_argument('bindir', help='holds the binaries and cases.json')
    w.add_argument('--out', required=True)
    w.add_argument('--logs', default='logs')
    w.add_argument('-j', '--jobs', type=int, default=4)
    w.add_argument('--timeout', type=float, default=60, help='seconds per test')
    w.set_defaults(fn=cmd_windows)
    r = sub.add_parser('replay')
    r.add_argument('results', help='a fetched win-probe-results tree')
    r.add_argument('--arch', nargs='+', choices=sorted(TITANIA), default=sorted(TITANIA))
    r.add_argument('--titania-x64', help='default build/titania')
    r.add_argument('--titania-x86', help='default build32/titania')
    r.add_argument('-j', '--jobs', type=int, default=4)
    r.add_argument('--timeout', type=float, default=60, help='seconds per test')
    r.add_argument('--out', default=os.path.expanduser('~/.cache/titania-agents/curl-replay'))
    r.add_argument('--only', help='regex: the tests to run')
    r.set_defaults(fn=cmd_replay)
    sub.add_parser('selftest').set_defaults(fn=cmd_selftest)
    a = ap.parse_args()
    if getattr(a, 'jobs', 1) < 1:
        ap.error('--jobs must be at least 1')
    a.fn(a)


if __name__ == '__main__':
    main()

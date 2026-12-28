"""Runs inside the pinned CPython (Blueprint #17): replay_cpython.py copies it beside python.exe, so Windows and
Titania run the same file. Line-buffered results go to OUT, never stdout (tests print there too).

  python.exe -B -m cpython_runner list OUT NAME...
      every test NAME loads (unittest's loadTestsFromName, so load_tests is honoured): "module<TAB>Class<TAB>method"
      lines; exit 1 (after writing the rest) if a NAME fails to load or a test is not a plain module.Class.method
      TestCase
  python.exe -B -m cpython_runner run OUT MODULE CLASS METHOD...
      those methods of MODULE.CLASS in one process, with MODULE's own module and class fixtures:
      "R<TAB>module.Class.method<TAB>STATUS<TAB>detail" per test as it ends, "C<TAB>STATUS<TAB>fixture<TAB>detail" for a
      failed or skipped setUpModule/setUpClass/tearDownClass/tearDownModule, "D" once all ran (no "D": a crash)
"""
import importlib, re, sys, traceback, unittest

RANK = {'PASS': 0, 'SKIP': 1, 'FAIL': 2, 'ERROR': 3}
ID = re.compile(r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+')


def setup():
    """what regrtest's setup_tests does for a plain run"""
    import faulthandler
    from test import support
    support.verbose = 0
    # regrtest -u subprocess: no network, urlfetch, cpu, walltime, largefile or console tests (unset: all on)
    support.use_resources = {'subprocess': None}
    support.suppress_msvcrt_asserts(False)     # SetErrorMode: a crash ends the process, no WER dialog waits
    faulthandler.enable(all_threads=True)


def flat(suite):
    for t in suite:
        if isinstance(t, unittest.TestSuite):
            yield from flat(t)
        else:
            yield t


def clean(s):
    return ' '.join(str(s).split())[:120] or '-'


def why(err):
    """an exception's type, and its Windows/errno code: deterministic (messages hold temp paths and addresses)"""
    e = err[1]
    s = type(e).__name__
    if isinstance(e, OSError):
        if getattr(e, 'winerror', None):
            s += ' [WinError %d]' % e.winerror
        elif e.errno:
            s += ' [Errno %d]' % e.errno
    return s


class Result(unittest.TestResult):
    def __init__(self, out):
        super().__init__()
        self.out, self.st = out, {}

    def put(self, test, st, detail):
        if isinstance(test, unittest.suite._ErrorHolder):    # description: "setUpClass (module.Class)"
            self.out.write('C\t%s\t%s\t%s\n' % (st, test.description.split(' ')[0], clean(detail)))
            return
        if isinstance(test, unittest.case._SubTest):     # a skipped subtest: unittest calls no addSuccess either
            test = test.test_case
        old = self.st.get(test.id())
        if old is None or RANK[st] > RANK[old[0]]:
            self.st[test.id()] = (st, clean(detail))

    def stopTest(self, test):
        super().stopTest(test)
        st, detail = self.st.pop(test.id(), None) or ('ERROR', 'no result')
        self.out.write('R\t%s\t%s\t%s\n' % (test.id(), st, detail))

    def addSuccess(self, test):
        self.put(test, 'PASS', '-')

    def addFailure(self, test, err):
        self.put(test, 'FAIL', why(err))

    def addError(self, test, err):
        self.put(test, 'ERROR', why(err))

    def addSkip(self, test, reason):
        self.put(test, 'SKIP', reason)

    def addExpectedFailure(self, test, err):
        self.put(test, 'PASS', 'expected failure')

    def addUnexpectedSuccess(self, test):
        self.put(test, 'FAIL', 'unexpected success')

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.put(subtest, 'FAIL' if issubclass(err[0], test.failureException) else 'ERROR', why(err))


def cmd_list(out, names):
    setup()
    loader, rows, bad = unittest.TestLoader(), set(), []
    for name in names:
        try:
            tests = list(flat(loader.loadTestsFromName(name)))
        except BaseException:   # a module-level SkipTest too: the name's tests are lost, the others still listed
            bad.append('%s: %s' % (name, traceback.format_exc()))
            continue
        for t in tests:
            c = type(t)
            if c.__module__ == 'doctest':    # no module.Class.method (test_ctypes.test_objects: refcount internals)
                continue
            if not isinstance(t, unittest.TestCase) or c.__module__ == 'unittest.loader' or \
                    t.id() != '%s.%s.%s' % (c.__module__, c.__qualname__, t._testMethodName) or not ID.fullmatch(t.id()):
                bad.append('%s: not a module.Class.method test: %r' % (name, t.id()))
            else:
                rows.add((c.__module__, c.__qualname__, t._testMethodName))
    with open(out, 'w', encoding='utf-8') as f:
        f.writelines('%s\t%s\t%s\n' % r for r in sorted(rows))
    if bad or loader.errors:
        sys.exit('\n'.join(bad + loader.errors))


def cmd_run(out, module, cls, methods):
    with open(out, 'w', encoding='utf-8', buffering=1) as f:     # line by line: what a crash leaves stays
        try:
            setup()
            tests = [t for t in flat(unittest.TestLoader().loadTestsFromModule(importlib.import_module(module)))
                     if type(t).__module__ == module and type(t).__qualname__ == cls and t._testMethodName in methods]
        except BaseException:
            f.write('C\tERROR\timport\t%s\n' % clean(why(sys.exc_info())))
            raise
        unittest.TestSuite(tests).run(Result(f))
        f.write('D\n')


def main():
    if len(sys.argv) >= 4 and sys.argv[1] == 'list':
        cmd_list(sys.argv[2], sys.argv[3:])
    elif len(sys.argv) >= 6 and sys.argv[1] == 'run':
        cmd_run(sys.argv[2], sys.argv[3], sys.argv[4], set(sys.argv[5:]))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main()

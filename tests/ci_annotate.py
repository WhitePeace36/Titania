#!/usr/bin/env python3
"""GitHub Actions annotations from a test runner log (tests/run_tests.sh output, e.g. build/test-logs/run.log).

  ci_annotate.py LOG ARCH --part N   ::error lines for failures 10N..10N+9, each with the test's last 25 output
                                     lines (GitHub keeps 10 errors per step:
                                     .github/workflows/tests.yml runs parts 0-3 as separate steps)
  ci_annotate.py LOG ARCH --summary  one ::error naming the failures past the 40th, the ::notice
                                     "ARCH: N passed, F failed, S skipped" and exit status 1 if any failed
"""
import re
import sys

PER_STEP = 10
CONTEXT = 25
PARTS = 4


def esc(s, prop=False):
    s = s.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
    return s.replace(':', '%3A').replace(',', '%2C') if prop else s


def reason(rc, lines):
    body = [l.strip() for l in lines if l.strip() and not l.strip().startswith('log: ')]
    if rc == '124':
        return 'timed out (120 s)' + (': ' + body[-1] if body else '')
    pick = None
    for l in body:
        if re.search(r'FAIL|fail|error|Error|ERROR|assert|Segmentation|signal|crash|unexpected|expected|mismatch|not found', l):
            pick = l
            break
    pick = pick or (body[-1] if body else 'no output')
    return pick if rc is None else '%s (rc=%s)' % (pick, rc)


def parse(path):
    fails, summary, cur = [], None, None
    with open(path, errors='replace') as f:
        for line in f:
            line = line.rstrip('\n')
            m = re.match(r'^  FAIL  (.*)$', line)
            if m:
                text = m.group(1)
                rc = None
                r = re.search(r' \(rc=(\d+)\)$', text)
                if r:
                    rc, text = r.group(1), text[:r.start()]
                cur = [text, rc, []]
                fails.append(cur)
                continue
            if cur is not None and line.startswith('        '):
                cur[2].append(line)
                continue
            cur = None
            m = re.match(r'^== (\d+) passed, (\d+) failed, (\d+) skipped', line)
            if m:
                summary = tuple(int(x) for x in m.groups())
    return fails, summary


def main():
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    log, arch, mode = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        fails, summary = parse(log)
    except OSError as e:
        fails, summary = [], None
        if mode == '--summary':
            print('::error title=%s::%s' % (esc(arch + ': no test log', True), esc(str(e))))
    if mode == '--part':
        n = int(sys.argv[4])
        for name, rc, lines in fails[n * PER_STEP:(n + 1) * PER_STEP]:
            title = '%s: %s' % (arch, name.split(' (')[0][:120])
            body = [l.strip() for l in lines if not l.strip().startswith('log: ')]
            ctx = '\n'.join(body[-CONTEXT:])[-3000:]   # the test's last output lines
            print('::error title=%s::%s' % (esc(title, True), esc(name.split(' (')[0][:120] + ' -- ' + reason(rc, lines)[:500]
                                                                 + ('\n' + ctx if ctx else ''))))
        return 0
    rest = fails[PARTS * PER_STEP:]
    if rest:
        print('::error title=%s::%s' % (esc('%s: %d more failures' % (arch, len(rest)), True),
                                        esc('; '.join(n.split(' (')[0][:80] for n, _, _ in rest)[:4000])))
    if summary is None:
        print('::error title=%s::%s' % (esc(arch + ': incomplete run', True),
                                        esc('the runner printed no "== N passed" line (crashed or timed out)')))
        print('::notice title=%s::%s' % (esc(arch, True), esc('%s: run incomplete, %d failed so far' % (arch, len(fails)))))
        return 1
    p, f, s = summary
    print('::notice title=%s::%s' % (esc(arch, True), esc('%s: %d passed, %d failed, %d skipped' % (arch, p, f, s))))
    return 1 if f or fails else 0


if __name__ == '__main__':
    sys.exit(main())

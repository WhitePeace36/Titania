#!/usr/bin/env python3
"""Parallel test executor for tests/run_tests.sh (TITANIA_TEST_JOBS > 1).

Reads NUL-delimited job files from --queue (each: group, name, marker, [rc=N] [skip=marker] argv...; .NAME.env beside it: the
runner's environment when the test was queued, `env -0`).
Jobs with an empty group run concurrently in up to --jobs workers. Jobs sharing a
non-empty group run sequentially on one worker (groups prefixed with "pfx:" also
share one private TITANIA_PREFIX across the group). Each isolated context gets its
own TITANIA_PREFIX, TMPDIR, XDG_RUNTIME_DIR, XDG_DATA/CONFIG/STATE_HOME and PID namespace (PIDNS;
XDG_CACHE_HOME stays shared, as in serial mode: the image cache),
and its scratch directories are removed when it ends.

An entry ends within LONG seconds; tests/long_entries.txt names the older ones that still take longer (it only gets shorter). Any
other one is a FAIL. What counts is the time without the waiting for a processor (unloaded()), so a loaded computer changes little.
Not measured: what does not come through this queue. That is everything with TITANIA_TEST_JOBS=1 (the default of run_tests.sh, also in
GitHub's CI), and with more jobs the entries that run_tests.sh runs inline (par_serial_begin blocks, run_dxvk, remote_test).
"""
import argparse
import concurrent.futures
import ctypes
import json
import os
import re
import resource
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback

REGEX_META = set('.*^$\\[')


def rmtree_force(path):
    if path and os.path.exists(path) and subprocess.run(['rm', '-rf', '--', path], stderr=subprocess.DEVNULL).returncode:
        # directories a test left without permissions (chmod -R follows only a link it is given: prefixes link to the user's files)
        subprocess.run(['sh', '-c', '[ -L "$1" ] || chmod -R u+rwX -- "$1"; rm -rf -- "$1"', 'sh', path], stderr=subprocess.DEVNULL)


# Each test runs in a PID namespace of its own (bwrap; mounts and files stay the host's). Unless bwrap is setuid
# that is also a user namespace: root-owned files show as nobody (65534), setuid bits and file capabilities do
# nothing (NoNewPrivs). A test that depends on root ownership, setuid or capabilities belongs in run_serial
# (the serial tail runs unwrapped). Titania names its
# /dev/shm session tables (HWNDs, atoms, WNF, WinEvents: xwindow.cpp tt_session_shm_name) per PID namespace,
# so concurrent tests never see each other's windows while a test's own processes still share them. Tables
# of namespaces that are gone are swept by the next Titania process in the first namespace (the serial tail).
PIDNS = ['bwrap', '--dev-bind', '/', '/', '--proc', '/proc', '--unshare-pid', '--die-with-parent']
# The ids 3 to 5 are used up first: Titania started as process 4 (Windows' System) runs the program in a child, and a test that stops
# or limits the process it started would reach only the one that stands for it (src/process.cpp leave_system_pid).
SKIP_PID_4 = ['sh', '-c', '(:); (:); (:); exec "$@"', 'sh']


def pidns_works():
    try:
        return subprocess.run(PIDNS + ['--', 'true'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def make_ctx(work_dir, rt_root, ctx_id, template):
    base = os.path.join(work_dir, f'u{ctx_id}')
    pfx = os.path.join(base, 'pfx')
    xdg = os.path.join(base, 'xdg')
    data = os.path.join(xdg, 'data')
    config = os.path.join(xdg, 'config')
    state = os.path.join(xdg, 'state')
    run = os.path.join(rt_root, f'r{ctx_id}')
    tmp = os.path.join(rt_root, f't{ctx_id}')   # short too: tests bind sockets in mktemp -d dirs
    for d in (data, config, state):
        os.makedirs(d, exist_ok=True)
    if template:   # a made prefix, as the serial one is after its first test (a new one costs ~0.5 s per start)
        subprocess.run(['cp', '-a', '--reflink=auto', '--', template, pfx], check=True)   # not shutil: half the time, and the other threads go on
    else:
        os.makedirs(pfx, exist_ok=True)
    os.makedirs(run, mode=0o700, exist_ok=True)
    os.makedirs(tmp, mode=0o700, exist_ok=True)
    os.chmod(run, 0o700)
    return {
        'base': base,
        'run': run,
        'env': {
            'TITANIA_PREFIX': pfx,
            'TITANIA_TEST_TEMPLATE': template,   # for old_prefix (tests/in_sandbox.sh)
            'TMPDIR': tmp,
            'XDG_RUNTIME_DIR': run,
            'XDG_DATA_HOME': data,
            'XDG_CONFIG_HOME': config,
            'XDG_STATE_HOME': state,
        },
    }


def destroy_ctx(ctx):
    for d in (ctx['base'], ctx['run'], ctx['env']['TMPDIR']):
        rmtree_force(d)


def reset_child_signals():
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGQUIT, signal.SIG_DFL)
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)


def match_marker(out_bytes, marker_str):
    if not marker_str:
        return True
    if not any(ch in REGEX_META for ch in marker_str):
        return os.fsencode(marker_str) in out_bytes
    r = subprocess.run(
        ['grep', '-q', '--', marker_str],
        input=out_bytes,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return r.returncode == 0


FAIL_LINE = re.compile(rb'^(?:[ \t]*\[?|.*:[ \t]+)FAIL(?![A-Za-z0-9_-]).*', re.M)


def judge(rc, want, marker, skip_marker, out, limit, timed_out):
    """run_tests.sh's judge(): (why, skip_why), both empty for a pass."""
    fl = FAIL_LINE.search(out)
    if timed_out or rc == 124:
        return f'timeout: not ended after {limit} s', ''
    if rc == 137:
        return 'killed by SIGKILL (a timeout that SIGTERM did not end, or from outside)', ''
    if str(rc) != want:
        try:
            sig = f'killed by {signal.Signals(rc - 128).name}, ' if 128 < rc < 160 else ''
        except ValueError:
            sig = ''
        return f'{sig}exit code {rc}, expected {want}', ''
    if fl:
        return 'a check failed: ' + fl[0].decode(errors='replace'), ''
    if skip_marker:
        for ln in out.split(b'\n'):
            if match_marker(ln, skip_marker):
                return '', ln.decode(errors='replace').rstrip('\r')
    return ('' if match_marker(out, marker) else f'no "{marker}" in the output'), ''


def options(argv):
    """The rc=N and skip=marker words run() takes before the command: (command, expected code, skip marker)."""
    want, skip_marker, i = '0', '', 0
    while i < len(argv) and argv[i].startswith(('rc=', 'skip=')):
        k, v = argv[i].split('=', 1)
        want, skip_marker = (v, skip_marker) if k == 'rc' else (want, v)
        i += 1
    return argv[i:], want, skip_marker


LONG = 5.0


def queued(pid):
    """{thread: (ns on a processor, ns waiting for one)} of the process and its descendants that live now. Not tt-kuser, the clock of
    each Titania process: it wakes each ms and waits a little each time, more in all than the test, and nobody waits for it (bug: a test
    that slept 8 s on a busy computer counted as 3 s)."""
    seen, todo = {}, [pid]
    while todo:
        p = todo.pop()
        try:
            for t in os.listdir(f'/proc/{p}/task'):
                with open(f'/proc/{p}/task/{t}/schedstat') as f, open(f'/proc/{p}/task/{t}/comm', 'rb') as name:
                    if name.read() != b'tt-kuser\n':   # bytes: a name is cut after 15, also inside a character
                        seen[t] = [int(x) for x in f.read().split()[:2]]
                with open(f'/proc/{p}/task/{t}/children') as f:
                    todo += f.read().split()
        except OSError:   # it has just ended
            pass
    return seen


def unloaded(wall, cpu, threads):
    """How long an entry of WALL and CPU seconds takes when its threads (queued()) never wait for a processor: without their waiting.
    Threads side by side wait at the same time, so it is not less than if it had computed all the while."""
    run, wait = (sum(t[i] for t in threads.values()) for i in (0, 1))
    slower = 1 + wait / run if run else 1
    return max(wall / slower, wall - cpu * (slower - 1))


def children_cpu():
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    return ru.ru_utime + ru.ru_stime


def long_entries():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'long_entries.txt'), encoding='utf-8') as f:
        return {ln.rstrip('\n') for ln in f if ln.strip() and ln[0] != '#'}


def short_name(name):
    return name.split(' (', 1)[0]


def nul_fields(path):
    with open(path, 'rb') as f:
        parts = f.read().split(b'\0')
    if parts and parts[-1] == b'':
        parts = parts[:-1]
    return [os.fsdecode(p) for p in parts]


def load_env(path):
    # the runner's exported variables when run() queued the test (pw_private_start exports later ones)
    try:
        return dict(kv.split('=', 1) for kv in nul_fields(path) if '=' in kv)
    except OSError:
        return None


def load_jobs(queue_dir):
    """Returns (jobs, bad): bad lists the names of job files without a command (a FAIL, as in serial mode)."""
    files = sorted(f for f in os.listdir(queue_dir) if not f.startswith('.'))
    jobs, bad = [], []
    for seq, fn in enumerate(files):
        parts = nul_fields(os.path.join(queue_dir, fn))
        if not options(parts[3:])[0]:
            bad.append(parts[1] if len(parts) > 1 else fn)
            continue
        group, name, marker = parts[:3]
        env = load_env(os.path.join(queue_dir, f'.{fn}.env'))
        jobs.append((seq, group, name, marker, parts[3:], env))
    return jobs, bad


def build_units(jobs, parallel):
    units = []
    group_map = {}
    for job in jobs:
        seq, group = job[:2]
        if not group:
            units.append((seq, '', [job]))
        else:
            if group not in group_map:
                u = (seq, group, [])
                group_map[group] = u
                units.append(u)
            group_map[group][2].append(job)
    if parallel:
        # Schedule multi-test groups first (longest-first) to avoid straggler tails.
        units.sort(key=lambda u: (0 if len(u[2]) > 1 else 1, -len(u[2]), u[0]))
    return units


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--jobs', type=int, default=1)
    ap.add_argument('--queue', required=True)
    ap.add_argument('--cwd', required=True)
    ap.add_argument('--work', required=True)
    ap.add_argument('--nlog', type=int, default=0)
    ap.add_argument('--logs', default='')
    ap.add_argument('--counts', required=True)
    ap.add_argument('--timeout', type=int, default=120)
    ap.add_argument('--template', default='')
    ap.add_argument('--times', default='')   # a line per entry is added: unloaded, wall and CPU seconds, name
    ap.add_argument('--rt', default='')   # a short dir for the runtime/temp dirs, the caller's (removed by it)
    args = ap.parse_args()

    jobs_list, bad_jobs = load_jobs(args.queue)
    if not jobs_list and not bad_jobs:
        with open(args.counts, 'w') as f:
            f.write(f'0 0 {args.nlog}\n')
        return 0

    os.makedirs(args.work, exist_ok=True)
    # Keep XDG_RUNTIME_DIR and TMPDIR short so AF_UNIX sun_path (108 bytes) never overflows.
    rt_temp = None
    if args.rt:
        rt_root = args.rt
    elif len(args.work) <= 36:
        rt_root = args.work
    else:
        rt_temp = tempfile.mkdtemp(prefix='tt-rt-', dir='/tmp')
        os.chmod(rt_temp, 0o700)
        rt_root = rt_temp

    wrap = []
    if args.jobs > 1:
        if pidns_works():
            wrap = PIDNS
            ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)   # PR_SET_CHILD_SUBREAPER: run_one gets each namespace's first process
        else:
            print('  NOTE: no PID namespace (bwrap --unshare-pid failed): running serially', flush=True)
            args.jobs = 1
    units = build_units(jobs_list, parallel=(args.jobs > 1))
    base_env = os.environ.copy()

    print_lock = threading.Lock()
    proc_lock = threading.RLock()   # re-entered by on_signal when it interrupts the main thread (--jobs 1)
    active_pgids = set()
    stop_event = threading.Event()
    ctx_counter = [0]
    stats = {'pass': 0, 'fail': 0, 'nlog': args.nlog}
    skipped, long_ones, fast, known = [], [], [], long_entries()

    def next_ctx_id():
        with proc_lock:
            ctx_counter[0] += 1
            return ctx_counter[0]

    def kill_active():
        with proc_lock:
            pgids = list(active_pgids)
        for pg in pgids:
            try:
                os.killpg(pg, signal.SIGTERM)
            except OSError:
                pass
        for pg in pgids:
            try:
                os.killpg(pg, signal.SIGKILL)
            except OSError:
                pass

    def on_signal(signum, _frame):
        stop_event.set()
        kill_active()

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    def run_one(job, ctx):
        if stop_event.is_set():
            return
        _seq, _group, name, marker, argv, job_env = job
        argv, want, skip_marker = options(argv)
        timed_out = False
        env = dict(job_env if job_env is not None else base_env)
        env.update(ctx['env'])
        proc = None
        rc = 1
        out_bytes = b''
        threads, init = {}, 0
        info = os.pipe() if wrap else ()
        cpu = 0 if wrap else children_cpu()
        start = time.monotonic()
        try:
            proc = subprocess.Popen(
                wrap + (['--info-fd', str(info[1]), '--'] + SKIP_PID_4 if wrap else []) + argv,
                pass_fds=info[1:],
                cwd=args.cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                preexec_fn=reset_child_signals,
            )
            if wrap:
                os.close(info[1])
                info = info[:1]
            with proc_lock:
                active_pgids.add(proc.pid)
                if stop_event.is_set():
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except OSError:
                        pass
            if wrap:
                with open(info[0], closefd=False) as f:
                    init = json.loads(f.read() or '{}').get('child-pid', 0)
            try:
                while True:
                    left = max(0, start + args.timeout - time.monotonic())
                    try:
                        out_bytes, _ = proc.communicate(timeout=min(left, 0.5))
                        break
                    except subprocess.TimeoutExpired:
                        if not left:
                            raise
                        threads.update(queued(init or proc.pid))
                rc = proc.returncode if proc.returncode >= 0 else 128 - proc.returncode   # a signal, as sh reports it
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    out_bytes, _ = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    out_bytes = b''
                rc = 124
                timed_out = True
            wall = time.monotonic() - start
            if init and not timed_out:   # the namespace's first process: all of it has ended, and its CPU time
                ru = os.wait4(init, 0)[2]
                cpu = ru.ru_utime + ru.ru_stime
            if not wrap:   # no namespace to end with it: its leftovers would outlive the prefix destroy_ctx removes
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
        except OSError as e:
            out_bytes = f'{argv[0]}: {e}\n'.encode('utf-8', errors='replace')
            rc = 127
        finally:
            for fd in info:
                os.close(fd)
            if proc is not None:
                with proc_lock:
                    active_pgids.discard(proc.pid)

        if stop_event.is_set():
            return

        # Match POSIX sh $(...) behaviour: strip NUL bytes and trailing newlines for formatting.
        out_clean = out_bytes.replace(b'\x00', b'')
        why, skip_why = judge(rc, want, marker, skip_marker, out_clean, args.timeout, timed_out)
        report(name, why, rc, out_clean, skip_why)
        if skip_why:
            return
        if not wrap:
            cpu = children_cpu() - cpu
        took = unloaded(wall, cpu, threads)
        with print_lock:
            if args.times:
                with open(args.times, 'a', encoding='utf-8', errors='replace') as f:
                    f.write(f'{took:.2f}\t{wall:.2f}\t{cpu:.2f}\t{name}\n')
            if why:
                return
            if took > LONG:
                long_ones.append((took, wall, cpu, name))
            elif took < LONG * 0.8 and short_name(name) in known:
                fast.append(f'{short_name(name)} ({took:.1f} s)')

    def report_long():
        """The entries over LONG; one that is not a known one fails. And the known ones that are not long any more."""
        if stop_event.is_set():
            return
        if fast:
            print('== in tests/long_entries.txt but fast here (fast in both builds: take them out): ' + ', '.join(sorted(fast)), flush=True)
        if not long_ones:
            return
        print(f'== over {LONG:g} s without the waiting for a processor (wall, CPU time):', flush=True)
        for took, wall, cpu, name in sorted(long_ones, reverse=True):
            print(f'     {took:5.1f} s ({wall:.1f}, {cpu:.1f})  {short_name(name)}', flush=True)
            if short_name(name) not in known:
                stats['fail'] += 1
                print(f'  FAIL  {name}: an entry ends within {LONG:g} s: make it wait for events, or split it', flush=True)

    def report(name, why, rc, out_clean, skip_why=''):
        text = out_clean.decode('utf-8', errors='replace')
        # Match run_tests.sh: printf '%s\n' "$out" drops trailing empty lines from $() then adds one \n.
        trimmed = text.rstrip('\n')
        lines = trimmed.split('\n') if trimmed else []

        with print_lock:
            log_path = ''
            if args.logs:
                stats['nlog'] += 1
                slug = re.sub(r'[^A-Za-z0-9._-]', '_', name.split(' (', 1)[0])[:40]
                log_path = os.path.join(args.logs, f"{stats['nlog']:03d}-{slug}.log")
                try:
                    with open(log_path, 'wb') as lf:
                        lf.write(out_clean.rstrip(b'\n') + b'\n')
                except OSError as e:
                    lines.append(f'par_run.py: log {log_path}: {e}')
                    log_path = ''
            if skip_why:
                skipped.append(f'{name}: {skip_why}')
                sys.stdout.write(f'  SKIP  {name} ({skip_why})\n')
            elif not why:
                stats['pass'] += 1
                buf = [f'  PASS  {name}\n']
                for ln in lines:
                    if 'no verdict' in ln:
                        buf.append(f'        NOTE: {ln}\n')
                sys.stdout.write(''.join(buf))
            else:
                stats['fail'] += 1
                buf = [f'  FAIL  {name} (rc={rc}): {why}\n']
                tail_n = 40 if args.logs else 15
                for ln in lines[-tail_n:]:
                    buf.append(f'        {ln}\n')
                if log_path:
                    buf.append(f'        log: {log_path}\n')
                sys.stdout.write(''.join(buf))
            sys.stdout.flush()

    def run_unit(unit):
        _seq, group, ujobs = unit
        done = 0
        try:
            if group.startswith('pfx:'):
                ctx = make_ctx(args.work, rt_root, next_ctx_id(), args.template)
                try:
                    for job in ujobs:
                        if stop_event.is_set():
                            break
                        run_one(job, ctx)
                        done += 1
                finally:
                    destroy_ctx(ctx)
            else:
                for job in ujobs:
                    if stop_event.is_set():
                        break
                    ctx = make_ctx(args.work, rt_root, next_ctx_id(), args.template)
                    try:
                        run_one(job, ctx)
                    finally:
                        destroy_ctx(ctx)
                    done += 1
        except Exception:   # a runner error (copytree, ENOSPC, ...) fails the tests it left unrun, never drops them
            if stop_event.is_set():
                return
            tb = traceback.format_exc().encode()
            for job in ujobs[done:]:
                report(job[2], 'the runner failed', 'par_run.py', tb)

    try:
        for name in bad_jobs:
            report(name, 'no command', 'par_run.py', b'par_run.py: job file without a command\n')
        workers = max(1, args.jobs)
        if workers == 1:
            for u in units:
                if stop_event.is_set():
                    break
                run_unit(u)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(run_unit, u) for u in units]
                for f in futs:
                    f.result()
        report_long()
    finally:
        kill_active()
        if rt_temp:
            rmtree_force(rt_temp)
        with open(args.counts, 'w') as f:   # also after an exception: the shell adds what was counted
            f.write(''.join([f"{stats['pass']} {stats['fail']} {stats['nlog']}\n"] + [s + '\n' for s in skipped]))
    return 130 if stop_event.is_set() else 0


if __name__ == '__main__':
    sys.exit(main())

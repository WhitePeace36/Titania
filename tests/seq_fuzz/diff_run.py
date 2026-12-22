#!/usr/bin/env python3
"""
Differential Runner & Step Shrinker for Phase 7.2 Stateful Sequence Fuzzers.

Modes:
  1. Self-determinism check:
       diff_run.py --exe build/tests/test_p7f1_seq_fuzz_core_1440.exe \
                   --runner build/titania --bwrap --check-determinism --seeds 8 --steps 32
  2. Capture baseline trace (e.g., on real Windows 11 10.0.26100 or x86_64):
       diff_run.py --exe test_p7f1_seq_fuzz_core_1440.exe --save-baseline win11.tsv
  3. Differential compare against baseline (+ optional automatic step shrinker):
       diff_run.py --exe build/tests/test_p7f1_seq_fuzz_core_1440.exe \
                   --runner build/titania --bwrap --baseline win11.tsv --shrink
  4. Offline trace compare:
       diff_run.py --compare trace_a.tsv trace_b.tsv
"""

import argparse
import json
import os
import shlex
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

TraceRecord = Tuple[str, int, int, str, int, int, str]


def parse_trace_lines(text: str) -> List[TraceRecord]:
    records: List[TraceRecord] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("DIFF\t"):
            parts = line.split("\t")
            if len(parts) < 8:
                parts.extend([""] * (8 - len(parts)))
            records.append((
                parts[1],
                int(parts[2]),
                int(parts[3]),
                parts[4],
                int(parts[5]),
                int(parts[6]),
                parts[7],
            ))
        elif line.startswith("{") and '"pool"' in line:
            obj = json.loads(line)
            records.append((
                str(obj["pool"]),
                int(obj["seed"]),
                int(obj["step"]),
                str(obj["op"]),
                int(obj["ret"]),
                int(obj["gle"]),
                str(obj.get("extra", "")),
            ))
    return records


def build_cmd(args: argparse.Namespace, extra_exe_args: List[str]) -> List[str]:
    cmd: List[str] = []
    if args.bwrap:
        cmd.extend([
            "bwrap",
            "--ro-bind", "/", "/",
            "--dev", "/dev",
            "--proc", "/proc",
            "--tmpfs", "/tmp",
            "--tmpfs", "/dev/shm",
            "--tmpfs", "/run/user/1000",
            "--unshare-net",
            "--chdir", "/tmp",
            "--setenv", "PIPEWIRE_REMOTE", "titania-no-such-server",
            "--setenv", "WAYLAND_DISPLAY", "titania-none-diff",
            "--setenv", "TITANIA_VCREDIST", "0",
            "--setenv", "TITANIA_PREFIX", "/tmp/pfx",
            "--setenv", "TITANIA_STRICT", "1",
        ])
    if args.runner:
        cmd.append(os.path.abspath(args.runner))
    cmd.append(os.path.abspath(args.exe))
    cmd.extend(extra_exe_args)
    return cmd


def run_fuzzer(args: argparse.Namespace, extra_exe_args: List[str]) -> Tuple[int, str, str]:
    cmd = build_cmd(args, extra_exe_args)
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=args.timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
        err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode(errors="replace")
        return 124, out, err + f"\n[diff_run] TIMEOUT after {args.timeout}s"


def diff_traces(
    lhs: List[TraceRecord], rhs: List[TraceRecord]
) -> Optional[Tuple[int, Optional[TraceRecord], Optional[TraceRecord]]]:
    n = min(len(lhs), len(rhs))
    for i in range(n):
        if lhs[i] != rhs[i]:
            return (i, lhs[i], rhs[i])
    if len(lhs) != len(rhs):
        return (n, lhs[n] if n < len(lhs) else None, rhs[n] if n < len(rhs) else None)
    return None


def shrink_failure(
    args: argparse.Namespace,
    pool: str,
    seed: int,
    max_steps: int,
    baseline_map: Optional[Dict[Tuple[str, int], List[TraceRecord]]] = None,
) -> int:
    """Binary search smallest --steps in [1, max_steps] that still fails or diverges."""
    lo, hi = 1, max(1, max_steps)
    best = hi

    def fails_at(steps: int) -> bool:
        ex_args = ["--pool", pool, "--seed", str(seed), "--steps", str(steps)]
        if baseline_map is not None:
            ex_args.append("--diff-log")
        rc, out, _ = run_fuzzer(args, ex_args)
        if rc != 0:
            return True
        if baseline_map is not None:
            got = parse_trace_lines(out)
            want = baseline_map.get((pool, seed), [])[: len(got)]
            if diff_traces(want, got) is not None:
                return True
        return False

    while lo <= hi:
        mid = (lo + hi) // 2
        if fails_at(mid):
            best = mid
            hi = mid - 1
        else:
            lo = mid + 1
    return best


def main() -> int:
    ap = argparse.ArgumentParser(description="Differential runner for Titania stateful sequence fuzzers")
    ap.add_argument("--exe", help="Path to fuzzer .exe")
    ap.add_argument("--runner", help="Optional runtime binary (e.g. build/titania)")
    ap.add_argument("--bwrap", action="store_true", help="Run inside isolated bwrap sandbox")
    ap.add_argument("--pool", default="all", help="Pool filter (default: all)")
    ap.add_argument("--seed", type=int, default=None, help="Single seed")
    ap.add_argument("--seed-start", type=int, default=1, help="First seed")
    ap.add_argument("--seeds", type=int, default=16, help="Number of seeds")
    ap.add_argument("--steps", type=int, default=32, help="Steps per seed")
    ap.add_argument("--timeout", type=int, default=120, help="Per-run timeout in seconds")
    ap.add_argument("--check-determinism", action="store_true", help="Run twice and assert identical diff traces")
    ap.add_argument("--save-baseline", help="Write --diff-log output to file")
    ap.add_argument("--baseline", help="Compare run against baseline trace file")
    ap.add_argument("--compare", nargs=2, metavar=("TRACE_A", "TRACE_B"), help="Compare two saved traces offline")
    ap.add_argument("--shrink", action="store_true", help="Binary-search smallest failing step prefix")
    args = ap.parse_args()

    if args.compare:
        with open(args.compare[0], "r", encoding="utf-8") as f:
            lhs = parse_trace_lines(f.read())
        with open(args.compare[1], "r", encoding="utf-8") as f:
            rhs = parse_trace_lines(f.read())
        d = diff_traces(lhs, rhs)
        if d is None:
            print(f"DIFF_COMPARE OK: {len(lhs)} records identical")
            return 0
        idx, a, b = d
        print(f"DIFF_COMPARE MISMATCH at record {idx}:\n  A: {a}\n  B: {b}", file=sys.stderr)
        return 1

    if not args.exe:
        ap.error("--exe is required unless --compare is used")

    base_args = ["--pool", args.pool, "--steps", str(args.steps), "--diff-log"]
    if args.seed is not None:
        base_args.extend(["--seed", str(args.seed)])
    else:
        base_args.extend(["--seed-start", str(args.seed_start), "--seeds", str(args.seeds)])

    rc1, out1, err1 = run_fuzzer(args, base_args)
    if rc1 != 0:
        print(f"RUN 1 FAILED (rc={rc1}):\n{err1}", file=sys.stderr)
        if args.shrink and args.seed is not None:
            min_steps = shrink_failure(args, args.pool, args.seed, args.steps)
            print(f"SHRUNK REPRO: --pool {args.pool} --seed {args.seed} --steps {min_steps}", file=sys.stderr)
        return 1

    recs1 = parse_trace_lines(out1)
    if not recs1:
        print(f"ERROR: no DIFF trace records produced!\nstdout={out1[:400]}\nstderr={err1[:400]}", file=sys.stderr)
        return 1

    if args.save_baseline:
        with open(args.save_baseline, "w", encoding="utf-8") as f:
            for line in out1.splitlines():
                if line.startswith("DIFF\t") or (line.startswith("{") and '"pool"' in line):
                    f.write(line + "\n")
        print(f"SAVED BASELINE: {len(recs1)} records -> {args.save_baseline}")

    if args.check_determinism:
        rc2, out2, err2 = run_fuzzer(args, base_args)
        if rc2 != 0:
            print(f"RUN 2 FAILED (rc={rc2}):\n{err2}", file=sys.stderr)
            return 1
        recs2 = parse_trace_lines(out2)
        d = diff_traces(recs1, recs2)
        if d is not None:
            idx, a, b = d
            print(f"DETERMINISM MISMATCH at record {idx}:\n  run1: {a}\n  run2: {b}", file=sys.stderr)
            return 1
        print(f"DETERMINISM OK: {len(recs1)} records identical across 2 runs")

    if args.baseline:
        with open(args.baseline, "r", encoding="utf-8") as f:
            base_recs = parse_trace_lines(f.read())
        d = diff_traces(base_recs, recs1)
        if d is None:
            print(f"BASELINE MATCH OK: {len(recs1)} records identical to {args.baseline}")
            return 0
        idx, want, got = d
        print(f"BASELINE DIVERGENCE at record {idx}:\n  baseline: {want}\n  actual:   {got}", file=sys.stderr)
        if args.shrink and (want or got):
            rec = got or want
            assert rec is not None
            pool, seed, step = rec[0], rec[1], rec[2]
            bmap: Dict[Tuple[str, int], List[TraceRecord]] = {}
            for r in base_recs:
                bmap.setdefault((r[0], r[1]), []).append(r)
            min_steps = shrink_failure(args, pool, seed, step + 1, bmap)
            repro = build_cmd(args, ["--pool", pool, "--seed", str(seed), "--steps", str(min_steps), "--diff-log"])
            print(f"SHRUNK DIVERGENCE: pool={pool} seed={seed} min_steps={min_steps}", file=sys.stderr)
            print("REPRO CMD:", " ".join(shlex.quote(c) for c in repro), file=sys.stderr)
        return 1

    if not args.save_baseline and not args.check_determinism:
        print(f"DIFF_RUN OK: {len(recs1)} trace records")
    return 0


if __name__ == "__main__":
    sys.exit(main())

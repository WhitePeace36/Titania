# Titania: rules for AI coding sessions

Wayland-native Windows compatibility runtime for x86-64 Linux (no X11/XWayland, no wineserver). Before changing
a subsystem, read the relevant sections of `docs/arch/<subsystem>.md` (`grep -n '^#'` lists them; the top
comment of a `src/` file says what it holds). Testing detail: `docs/arch/testing.md`. Agents: also `.claude/AGENT-RULES.md`.

## Design priorities
- Performance first: the goal is to beat Wine/Proton and ideally Windows. Keep hot paths (syscalls, waits,
  locks, timers, memory, graphics/audio thunks) lean; measure before and after a change that touches one
  (`docs/BENCHMARKS.md`). Zero cost for features that are off (debug traces: one flag check).
- Stability: a crash or hang in the runtime is worse than a missing feature. Handle every error path, never
  trust program input (pointers, sizes, handles), no races or lock-order inversions, no leaks over long
  sessions; fail like Windows (error code) instead of crashing.
- Serviceability: code a later maintainer can understand, diagnose and change. Small focused functions and
  files, clear names, a short comment on why (Windows behaviour, a trade-off, a bug it guards), failures
  that say what went wrong (`TITANIA_DEBUG` traces, honest error codes), no hidden global coupling.
- Survives updates: games, anti-cheats, Steam/Proton runtimes, DXVK/VKD3D, Mesa, compositors and kernels
  change. Implement Windows' documented or observed behaviour, not what one version of one program happens
  to need; no hard-coded versions, byte patterns, addresses or file layouts of third-party code; detect
  features at run time and fall back cleanly; keep host interfaces behind one small layer each.

## Reading (token budget)
- Never read a whole file in `src/`, `tests/`, or `docs/missing/` (or `run_tests.sh`, `Makefile`, `README.md`):
  `grep -n`, then ~150 lines around the hit (for `docs/missing/`, read `docs/missing/README.md`, then grep a group;
  refresh `docs/missing/` with `gen/missing/update.sh` periodically when substantial changes accumulate). Scope searches
  to a directory, count first, pipe through `| head -50`.
- Generated files (`*.inc`, `src/authroot_*.h`, `third_party/`, `deps/`): grep only, never read.

## Language: C++20 subset (`docs/LANGUAGE.md`)
- `-fno-exceptions -fno-rtti`. Every export is `WINAPI` (`ms_abi`), listed in `TT_EXPORTS(...)`.
- Function-local statics: compute in the initialiser, never assign later. Signal handlers and what they call:
  no allocation, locks, STL or dynamically initialised statics.
- Hot paths: no STL in lock or thunk paths; route rare SysV slow paths out of `ms_abi` functions through small
  `noinline` trampolines (xmm6-15 spills).
- COM interfaces Titania calls on app objects must not be in an anonymous namespace.
- Alignment (ABI, stack, buffers):
  - Stack & SIMD: Windows callers (inline hooks, packers, i386 code) do not guarantee 16-byte stack alignment.
    C/C++ builds use `-mincoming-stack-boundary=3` (x64) / `=2` (i386); any hand-written assembly (`*.S`, `__asm__`)
    that calls C/host code or uses `movaps`/`movdqa`/`fxsave`/`fxrstor` must align the stack (`andq $-16, %rsp` /
    `andl $-16, %esp`), and never call host `.so` functions directly from PE code without an aligned frame.
  - Caller buffers: never assume alignment on caller-supplied pointers or packed PE/wire structs — use `memcpy`,
    unaligned loads/stores, or an aligned bounce buffer for `fxsave`/`fxrstor` (except hardware-required 16-byte
    atomics like `SLIST_HEADER`).
  - Struct ABI (i386 vs x64): Windows i386 aligns 64-bit fields (`INT64`/`UINT64`/`double`) to 8 bytes while Linux
    i386 SysV aligns them to 4 — mark them `alignas(8)` (or `#pragma pack` where Windows packs) and pin sizes/offsets
    with `static_assert` for both architectures.

## Threads
- Threads without a TEB never call TEB-touching functions (`SetLastError` etc.).
- Kernel objects: change waiter-visible state only under the object lock (`tt_event_set`, or `tt_obj_lock` /
  change / `tt_obj_wake_locked` / `tt_obj_unlock`).

## Verification
- Standard workflow: analyze -> gather context -> implement -> review real code (however fits the circumstances; skip
  test review unless needed) -> fix findings -> write tests -> check targeted tests pass (reorder or repeat as needed).
- Run only the tests your change affects: iterate with `make check-affected`; before landing also
  `make check32-affected`. Never the full suite (no plain `make check`/`check32`), also not when `tests/affected.py`
  says FULL: then take `tests/affected.py --files` of the changed source files without the wide header and run that
  set via `TITANIA_TEST_ONLY`. A file that falls to FULL without reason gets a line in `tests/affected.map`. Never trust a binary from
  before a failed build. Isolate potentially destructive tests (and Titania runs) in `bwrap`.
- Every API you add or change: tests for success, failure (return value and error code) and misuse. Bugs need no
  proof first: think the cause through, fix it, then test that the wrong behaviour is gone; if it is, the fix
  is good (no before-run without the fix). The test stays as the bug's regression test.
  New test programs go into `TESTS` (Makefile) and `tests/run_tests.sh`.
- **Fix every verified bug & add a regression test (MANDATORY):** Every verified bug found (live games, conformance,
  oracles, code reviews, sibling scans, or audits — not only hidden bugs) must be fixed (never left unfixed) and pinned
  with a focused regression test (`Makefile` single-line `TESTS :=`, `tests/run_tests.sh`, `tests/affected.map`) testing
  the exact fix and edge cases so it can never regress.
- Static guardrails & Windows oracle: run `python3 -I tools/audit_guardrails.py --strict` (0 new violations; 10
  tracked baseline allowlist items) before landing, and verify Win32/NT/COM/DirectX contract parity against the
  live Windows 11 `10.0.26100` Oracle & Sweep Pack suites (`tests/win_oracle/run_oracle.py --arch both`, plus the
  24 Sweep Packs / 47,602 live Win11 probes tracked in `docs/ROADMAP.md`).
- Review real code changes before landing; push directly once ready (no mandatory batch verify) and note anything unverified.

## Rules
- Windows behaviour is the target; Wine is a reference, never copy its bugs. Real implementations, no fakes.
- Wayland and PipeWire only. Direct3D via DXVK/VKD3D-Proton or Titania's own code, never wined3d.
- Git: no `Claude-Session` line or session URL in commit messages; push verified work directly to `main` and `master` (same hash, ff-only) once ready.

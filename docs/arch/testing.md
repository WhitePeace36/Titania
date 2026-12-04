# Testing and verification (detail; the rules are in CLAUDE.md)

## Unit tests per API function
- At least one successful and one failing case per function, more wherever it has several error
  paths, flags, modes or edge cases worth pinning down (buffer sizes, wrap-around, A/W variants,
  32/64-bit differences). Put them in the subsystem's test program (`tests/<subsystem>.c`), grouped
  per function. This applies to new functions and to existing ones you change.
- Failing case: a call whose expected result is an error (invalid handle/parameter, too-small
  buffer, missing object, ...); check the return value *and* `GetLastError()`/NTSTATUS/HRESULT
  against the documented or Windows-observed value. Successful case: the return value and every output.
- Every bug found gets a regression test that reproduces exactly the input, state or sequence that
  was wrong, passes with the fix (no run without the fix needed: the bug needs no proof first), and names the bug in a comment next to the check (also for bugs
  found while working on something else).
- Misuse: for every function you add or change, list the incorrect or unusual ways a program can call
  it and test each: NULL or dangling pointers, zero/too-small/huge sizes and counts, integer overflow
  in size math, invalid or wrong-type handles, closed or freed objects, contradictory or unknown
  flags, calls in the wrong order or state (before init, after close, twice), A/W and 32/64-bit
  differences, reentrancy and calls from callbacks, concurrent calls from several threads or
  processes, partial failure halfway through. Each test checks what Windows does (return value,
  error code, untouched outputs), never just "does not crash".
- Every new subsystem gets a mingw test in `tests/`, added to `TESTS` in the Makefile and to
  `tests/run_tests.sh`. Write tests against the real SDK headers (they catch vtable/GUID mistakes);
  check HRESULT values against the SDK headers.
- `tests/audio.c` calls the C++ COM objects through mingw's C `lpVtbl` macros. Run new CRT-facing
  tests with `TITANIA_STRICT=1` so unimplemented imports abort (modern mingw-w64 defaults to the UCRT:
  DXVK/VKD3D-Proton import `api-ms-win-crt-*` functions such as `__intrinsic_setjmp`, `wctype`).

## Self-review
Read your whole diff (`git diff <base>`) as a reviewer would: correctness against Windows
behaviour, error paths and cleanup, locking and thread safety, leaks, hot-path performance and
changed behaviour for existing callers. Fix what you find (with a test) and say in the report what
the review covered and what is still unverified.

## Wine parity tools
`gen/wine_gap.py WINE/dlls --summary` lists the Wine exports the builtins do not resolve (it asks
`build/titania --resolve`); `gen/import_census.py DIRS` counts which imports real PE files use;
`gen/import_gaps.py LABEL=DIR ...` does the whole census (docs/IMPORT_GAPS.md).
`tools/ccaudit.py build32/titania WINE/i386-windows [DLL...]` compares the bytes each i386 export pops (cdecl vs
stdcall, argument count) with Wine's i386 DLLs; mismatches and per-DLL counts, exit 1 on a mismatch. The i386
checks (`make check32`, `check32-affected`) run it as `check-cc` after their tests (`check32-affected`: full selections only; a mismatch fails the check after the run) with `WINE_I386` (default: the
system Wine's i386-windows); skipped without Wine i386 DLLs or when they are stripped (distribution packages): point
`WINE_I386` at a Wine or Proton build's `lib/wine/i386-windows`.

## Full run on a machine with a GPU
`TITANIA_TEST_WESTON=1 TITANIA_DLL_PATH=/path/to/dxvk/x64[:/path/to/vkd3d-proton/x64] make check`
- DXVK 3.2 has a submission-timeout race (fixed upstream in 736e80b): use `make deps`' DXVK.
- The runner prefers Weston's GL renderer: hardware Vulkan drivers need `linux-dmabuf` to present,
  which pixman Weston lacks (`TITANIA_WESTON_RENDERER=pixman` forces it).
- DXVK's `Present` returns S_OK even when nothing is presented. D3D tests must check pacing and the
  runner checks DXVK's log for presenter errors; keep both checks when adding tests.
- `TITANIA_TEST_KWIN=1` runs the Wayland tests on `kwin_wayland --virtual`. On the test VM that
  backend sometimes composites at ~20 fps and never sends `wp_presentation` feedback (native `vkcube`
  too), which hangs `VK_KHR_present_wait` users (VKD3D-Proton). Compare with a native client before
  blaming Titania; restart KWin; Weston (GL) is the reference.
- Titania hangs can't be debugged with gdb (`ptrace_scope=1`, and the runtime uses SIGTRAP).
  `kill -ABRT` + `coredumpctl info <pid>` gives host stacks of all threads.
- CI (`.github/workflows/tests.yml`, pushes to main): `make check`/`check32` in an Arch container (headless
  Weston, lavapipe, private PipeWire); `TITANIA_CI=1` skips what `tests/ci_skip.list` names (one reason
  each); failures are `::error` annotations, the counts a `::notice` (`tests/ci_annotate.py`).

## Benchmarks
`docs/BENCHMARKS.md` has the Titania-vs-Wine method and numbers; re-measure after changing hot
paths. Benchmarks need nice 0 (`sudo renice -n 0 -p $$` on the test VM) and alternated runs.

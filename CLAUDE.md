# Titania: rules for AI coding sessions

Titania is a Wayland-native Windows compatibility runtime for x86-64 Linux (no X11, no
XWayland, no wineserver). Before any change read `docs/LANGUAGE.md` and `docs/arch/README.md`;
before changing a subsystem, read its file in `docs/arch/` (below). `README.md` is for users.

## Design doc per source file (`docs/arch/` <- `src/`)
- `process.md`: process, ntdll_thread, ntdll_vm, kernel32*, seh*, codepage
- `loader.md`: loader, ntdll_ldr, actctx, ordinals
- `sync.md`: sync, shobj, kuser (clocks)
- `window.md`: user32*, messages, nonclient, display, clipboard, imm, oledrag, xwindow, xembed
- `wayland.md`: wayland, wlhints, vblank, Makefile protocol list
- `graphics.md`: vulkan*, opengl, d3d10, ddraw, d2d1*, gdi*, pace, seh32 (32-bit)
- `crt.md`: msvcrt*, crt_*, vcruntime, msvcp*, redist, mscoree
- `registry.md`: registry, msi_*, cab* (Windows Installer)
- `setupapi.md`: setupapi_inf, advpack, regsvr32
- `net.md`: ws2_32
- `com-audio.md`: include/com.h, com_runtime, marshal, orpc, audio*, xaudio2*, dsound, winmm_*, midi_synth
- `gamepads.md`: xinput, wgi, winmm_joy, dinput*, joystick, hid
- `identity.md`: fingerprint (machine identity: what WMI, SMBIOS, the registry, volume serials and the version
  report, and the rule that a derivation never changes)
- No arch file, read the comment at the top of: hbroker (handle broker), msi_api,
  crypto*, crypt32, mfplat/mf*, wic*, iocp, uring, threadpool, proton, steam, anticheat.
- A commit that finishes a roadmap item also updates `docs/arch/status.md`, `README.md` (What
  works) and, for imports, `docs/IMPORT_GAPS.md`.

## Git
- Never put a `Claude-Session` line or a session URL in commit messages.
- Do not commit or push without the maintainer's go-ahead, unless the task explicitly asks for it.

## Language: C++20 subset (rules also in `docs/LANGUAGE.md`)
- Every export is `WINAPI` (`ms_abi`).
- COM interfaces are C++ abstract classes with `WINAPI` virtual methods, single inheritance,
  no virtual destructor. Extra interfaces are tear-off objects, never multiple inheritance.
  See `include/com.h`. Register classes with `tt::Com<>` and `TT_COM_CLASS`.
- Use the helpers in `include/titania.h`: `tt::ScopedLock`, `tt::Ref` (kernel objects),
  `tt::U8`/`tt::U16` (string conversion).
- Function-local statics are thread-safe (guards: `src/cxa_guard.cpp`). Compute a cached value in its
  initialiser (`static const T v = make();`), never assign it later. No dynamically initialised static in
  signal handlers or what they call (`constinit`/constant data or init at startup), and none in an `ms_abi`
  hot path that has no other SysV call (the guard's slow path costs the xmm6-15 spill there; a looked-up
  builtin there: `tt_cached_builtin`).

## Exports and loader
- `TT_EXPORTS("dll", tag, TT_X(fn), ...)`. Ordinal-only exports are named `"#N"`.
- Libraries in the same group share tables; see `builtin_group` and `builtin_only` in
  `src/loader.cpp`. All `api-ms-win-crt-*` sets map to the msvcrt group.

## Threads
- Native threads (pthreads without a TEB) must never call Windows-facing functions that touch
  the TEB (`SetLastError` etc.). Kernel objects have per-object locks (no global lock). To
  signal an event from one: `tt_event_set(o)` (`tt_event_reset(o)` to clear it). Any other
  state change that may satisfy waiters: `tt_obj_lock(o)`, change the state,
  `tt_obj_wake_locked(o)`, `tt_obj_unlock(o)` (shared objects: `tt_shobj_lock` around the state
  change, see `include/titania.h`). Never write `tt_evs(o)->signaled` etc. without the object lock.

## ms_abi performance
- An `ms_abi` function that may call SysV code spills xmm6–15 in its prologue. Route rare slow
  paths through small `noinline` trampolines (docs/arch/process.md).

## Verification
- Verify with `make check-affected` (rebuilds, runs only the tests your change reaches; `check32-affected` likewise);
  full `make check` is the coordinator's. Never trust an old binary after a failed build. Open a failing test's
  full log (path printed) only when its tail is not enough.
- Parse compiler output with `LC_ALL=C`.
- **Every API function gets unit tests: at least one successful case and at least one failing
  case**, more wherever the function has several error paths, flags, modes or edge cases worth
  pinning down (buffer sizes, wrap-around, A/W variants, 32/64-bit differences).
  - Failing case: a call whose expected result is an error (invalid handle/parameter, too-small
    buffer, missing object, ...); check the return value *and* `GetLastError()`/NTSTATUS/HRESULT
    against the documented or Windows-observed value.
  - Successful case: check the return value and every output.
  - This applies to new functions and to existing ones you change. Put the tests in the
    subsystem's test program (`tests/<subsystem>.c`), grouped per function.
  - **Every bug found gets a regression test** that reproduces exactly the behaviour that was
    wrong (the input, state or sequence that triggered it), written so it fails without the fix.
    This holds for bugs found while working on something else, too. Name the bug in a comment
    next to the check so it is clear what it guards.
  - **Think through how each function can be used wrongly, and test it.** For every function you
    add or change, list the incorrect or unusual ways a program can call it, then write a unit
    test for each one: NULL or dangling pointers, zero/too-small/huge sizes and counts, integer
    overflow in size math, invalid or wrong-type handles, closed or already-freed objects,
    contradictory or unknown flags, calls in the wrong order or state (before init, after close,
    twice), A/W and 32/64-bit differences, reentrancy and calls from callbacks, concurrent calls
    from several threads or processes, and partial failure halfway through. Each test checks what
    Windows does (return value, `GetLastError()`/NTSTATUS/HRESULT, untouched outputs) — never
    just "does not crash".
- **Review your own changes before delivering.** Read your whole diff (`git diff <base>`) as a
  reviewer would: correctness against Windows behaviour, error paths and cleanup, locking and
  thread safety, resource leaks, performance of hot paths, and changed behaviour for existing
  callers. Fix what you find (with a test), and say in your report what the review covered and
  what is still unverified.
- Real implementations, not fakes: when Titania (or Wine) only has a stub that returns success
  or canned data and a real implementation is possible on Linux, write the real one.
- Direct3D goes through DXVK, VKD3D(-Proton) or Titania's own code; never wined3d.
- Every new subsystem gets a mingw test in `tests/`, added to `TESTS` in the Makefile and to
  `tests/run_tests.sh`.
- Wine parity: `gen/wine_gap.py WINE/dlls --summary` lists the Wine exports the builtins do not
  resolve (it asks `build/titania --resolve`); `gen/import_census.py DIRS` counts which imports
  real PE files use, to rank what to implement next; `gen/import_gaps.py LABEL=DIR ...` does the whole
  census (missing and stubbed imports per program and bitness, docs/IMPORT_GAPS.md). Write tests against the real SDK headers (they catch vtable/GUID
  mistakes); check HRESULT values against the SDK headers.
- Full run on a machine with a GPU:
  `TITANIA_TEST_WESTON=1 TITANIA_DLL_PATH=/path/to/dxvk/x64[:/path/to/vkd3d-proton/x64] make check`
  - DXVK 3.2 has a submission-timeout race (fixed upstream in 736e80b): use `make deps`' DXVK.
  - The runner prefers Weston's GL renderer: hardware Vulkan drivers need `linux-dmabuf` to
    present, which pixman Weston lacks (`TITANIA_WESTON_RENDERER=pixman` forces it).
  - DXVK's `Present` returns S_OK even when nothing is presented. D3D tests must check pacing
    and the runner checks DXVK's log for presenter errors; keep both checks when adding tests.
  - `TITANIA_TEST_KWIN=1` runs the Wayland tests on `kwin_wayland --virtual`. On the test VM
    that backend sometimes composites at ~20 fps and never sends `wp_presentation` feedback
    (native `vkcube` too), which hangs `VK_KHR_present_wait` users (VKD3D-Proton). Compare with
    a native client before blaming Titania; restart KWin; Weston (GL) is the reference.
  - Titania hangs can't be debugged with gdb (`ptrace_scope=1`, and the runtime uses SIGTRAP).
    `kill -ABRT` + `coredumpctl info <pid>` gives host stacks of all threads.
- Say explicitly when something can only be verified on hardware you don't have.

## Games and benchmarks
- `docs/BENCHMARKS.md` has the Titania-vs-Wine method and numbers; re-measure after changing hot
  paths. Benchmarks need nice 0 (`sudo renice -n 0 -p $$` on the test VM) and alternated runs.
- Unimplemented imports return 0. For HRESULT functions that is S_OK with an unset out pointer:
  give COM/HRESULT factories an honest E_NOTIMPL stub in `src/hresult_stubs.cpp`.
- Memory the app frees with LocalFree (CommandLineToArgvW, FormatMessage, PathAlloc*) must come
  from `tt_local_alloc`.

## Wayland and KDE
- Titania is Wayland and PipeWire only: never add X11, XWayland, GLX, PulseAudio or ALSA code paths.
- Standard Wayland protocols first. KDE-specific protocols only when nothing standard exists,
  and always optional (today only `kde_output_order_v1`).

## Known gotchas
- COM interfaces that Titania *calls* on objects from apps or native DLLs (DXGI, app callbacks)
  must not be declared in an anonymous namespace: with internal linkage and no implementation in
  the file, GCC devirtualises the call to `__cxa_pure_virtual` ("pure virtual method called").
- Predefined `HKEY`s arrive sign-extended from 64-bit code (`0xFFFFFFFF80000002`).
- `tests/audio.c` calls our C++ COM objects through mingw's C `lpVtbl` macros.
- Modern mingw-w64 defaults to the UCRT: native DLLs (DXVK, VKD3D-Proton) import
  `api-ms-win-crt-*` functions such as `__intrinsic_setjmp`, `wctype`, `iswctype`. Run new
  CRT-facing tests with `TITANIA_STRICT=1` so unimplemented imports abort.
- Wide ctype (`isw*`) is Unicode on Windows independent of the locale; case mapping
  (`tow*`) in the "C" locale is ASCII-only.

## Reading code
- Find a function with `grep -n`, then read ~100 lines around it; read a whole file only when the task is
  about the whole file. Very large: `src/user32.cpp`, `ws2_32.cpp`, `security.cpp`, `process.cpp`, `dsound.cpp`.
  `make compile-commands` writes `compile_commands.json` for clangd.
- Generated or vendored, never read (`.claude/settings.json` denies them): `build*/codepage_tables.inc`
  (gen/gen_codepages.py), `build*/vk_thunks.inc` (gen/gen_vulkan.py, gen_vulkan32.py), `build*/gl_thunks.inc`
  (gen/gen_opengl.py), `src/stub_args.inc` (gen/gen_stub_args.py), `src/icu_exports.inc` (gen/gen_icu.py),
  `src/authroot_*.h` (gen/gen_authroot.py), `third_party/`, `deps/`; grep them instead.

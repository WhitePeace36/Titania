# Titania agent rules

Workflow
- Standard flow: analyze problem/requirement -> gather enough info -> implement -> independent code review by a
  brand-new read-only reviewer agent (never the implementing worker, started fresh with zero bias from the worker's
  conversation history; skip test review unless needed) -> fix findings -> re-review -> write tests -> verify affected
  tests pass. Reorder or repeat steps as fits the task.
- Isolation: git worktrees off current `origin/main` are the default for parallel work (unless another approach fits
  better). Use CLAUDE.md and `.claude/` from your workspace; keep notes in `~/.cache/titania-agents/<topic>/PROGRESS.md`.
- Concurrency & models: max 4 concurrent CPU-heavy coding/build/test workers (`gemini-4-neon-high` default, strict
  floor — optionally `claude-opus-5-5-high` only for some coding workers when quota is available; never Hydrogen/Flash/Flash Lite); review and analysis agents (`gemini-4-neon-high`) do not count
  toward the 4-worker cap. Fill free worker slots from the in-repo implementation roadmap (`docs/missing/`, P1 first);
  refresh it with `gen/missing/update.sh` periodically when substantial changes accumulate (not after every single task).
- Build: only the coordinator builds, x64 and i386 together, about every 2 hours, with all ready branches (maintainer,
  2026-12-10). Implementation agents do not build; compiling a single changed file as a check is fine, linking is not.
- Who tests: every agent must run the tests its change affects, with a binary that contains the change (the
  coordinator hands it over after the build), only those, and must fix every issue that comes up (maintainer, 2026-12-10).
- Tests: only the affected ones (`make check-affected QUIET=1` or `make check QUIET=1 TITANIA_TEST_ONLY='<regex>'`),
  sandboxed in `bwrap` for any potentially destructive tests (and any Titania run). Edge cases: exact end of
  buffers/streams, struct sizes/ABI, NULL/invalid args, extreme values, i386.
  **Fix every verified bug & add a regression test (MANDATORY):** Every verified bug found (live games, conformance,
  oracles, code reviews, sibling scans, or audits — not only hidden bugs) must be fixed (never left unfixed) and pinned
  with a focused regression test (`Makefile` single-line `TESTS :=`, `tests/run_tests.sh`, `tests/affected.map`) testing
  the exact fix and edge cases so it can never regress.
- Landing: small clean commits, linear history via rebase/cherry-pick (no merge commits on `main`/`master`), never bare
  `git stash`, no `reset --soft` squash. Push directly to `main` and `master` (same hash, ff-only via `titania-push`) as
  soon as ready — no mandatory batch verify before landing. Delete `build32` when finished; remove finished
  worktrees/branches after landing.

Tokens
- Find code with `python3 -I ~/Projects/titania-patches/tools/sym.py NAME` (`--toc FILE`, `--callers NAME`); read only that range.
- Big files (over ~300 lines or ~20 KB: source, logs, docs/missing lists, reviews, handoff) are never read whole: grep,
  or read a narrow range found with sym.py / `grep -n`. Final reports state whether this was kept.
- Build/test output to a file, then grep it. Long runs: run in background; no sleep/poll or unbounded wait loops.

Safety
- Isolate potentially destructive tests and Titania runs in `bwrap` (Z: maps the host `/`). Scratch only in `~/.cache/titania-agents/<topic>/`.
- Never touch `wayland-1`, the user's session bus, the default prefix, or real `$HOME`. Private compositor/dbus per run,
  killed by recorded PID. Always `PIPEWIRE_REMOTE=titania-no-such-server`.
- No waits on `pgrep` (it matches your own shell). Verify PIDs with `pgrep -af` before any kill.
- Never change settings, permission files or sandbox rules. `cp`/`mv`/`rm` are aliased -i: use `command cp -f`.
- Anti-cheat: never patch, bypass or fake it; live runs only in the sandbox harness.

Known load flakes (rerun alone before judging): sync timer precision, kernelext tick, dsound, sockext DNS, process CPU time.

Mandatory Regression Guardrails & Pre-Landing Checklist
- Mechanical checks before landing: run `python3 -I tools/audit_guardrails.py --obj build` (or `make audit-guardrails`; add `--strict` to view tracked burn-down baseline items in `tools/guardrails_baseline.json`) and `build/titania --check-exports`. For i386/ABI or export/forwarder/ordinal changes, also run `tools/audit_abi.py` and `tools/audit_exports.py` (`--section ord` checks missing ordinal mappings statically without needing a build).
- Additional mechanical runtime-safety guardrails enforced by `tools/audit_guardrails.py` (checks 11–18): never take `const GUID &`/`REFIID`/`REFGUID`/`REFCLSID` directly in `TT_EXPORTS` `WINAPI` functions (accept `const GUID *`) or dereference/compare `riid` directly in custom `QueryInterface` overrides without `tt_refiid_ptr(riid)`; never write fake-success stubs that unconditionally zero `*out = nullptr` and return `S_OK`/`TRUE`; guard pointer parameters before dereferencing in `TT_EXPORTS` `WINAPI` functions; pair `GlobalLock`/`tt_global_lock` dereferences/`memcpy` with `GlobalSize`/`tt_global_size`; drop locks (`ScopedLock`/`pthread_mutex_lock`) before calling COM `->Release()`/`->AddRef()`; never call host glibc `towlower`/`towupper` outside CRT/NLS/codepage files (use `tt_upcase16_hot`/`tt_downcase16_hot`); pair `memfd_create`/`shm_open` + `ftruncate` with `tt_fd_fill`/`posix_fallocate` (no tmpfs-full `SIGBUS`); and never place 2+ consecutive declarations after braceless `#ifdef __cplusplus / extern "C" / #endif` (use `extern "C" { ... }`).
- Hot `WINAPI` paths (`src/sync.cpp`, `src/rtl_sync.cpp`, `src/user32_*`, `src/vulkan.cpp`): zero SysV calls on fast paths (prevents XMM6–15 spills), `__attribute__((no_stack_protector))` (`TT_NOSP` in `sync.cpp`) on leaf fast paths (zero `__stack_chk_fail`), zero-syscall `tt_peek_*`/`tt_probe_*` instead of `tt_mem_readable`/`tt_mem_writable`, no `tt_builtin_lookup`/`tt_cached_builtin`/`LoadLibrary` or heap allocations (`new`, local `std::vector`, `std::function`) on fast paths (or XAudio2 DSP audio-thread paths), no unconditional `futex_wake`/`pthread_cond_broadcast` without sleeper/waiter gating, and lazy `clock_gettime`.
- Syscalls (`Nt*`/`Zw*`): always probe user input/output pointers (`tt_probe_read_*`/`tt_probe_write_*`), validate handles before probing optional timeouts, enforce handle access rights, preserve `STATUS_OBJECT_TYPE_MISMATCH` on pseudo-handles, pair every `Nt*` with `Zw*`, and never register accidental `nullptr` entries in `TT_EXPORTS` outside explicit tombstones.
- Untrusted/binary parsers (GDI/DIB/EMF/WIC/MSI/PE/DNS/cursoricon/ASN.1/OLE): checked arithmetic (`tt::checked_mul`/`tt::checked_add`/`tt::ByteReader` or `__builtin_*_overflow`), explicit bounds checks before every `memcpy`/`malloc`, and never use `sizeof(A) == sizeof(B)` inside `if`/`if constexpr` to discriminate distinct structs (use `std::is_same_v`).
- i386 inline-asm guest callback invokers: always annotate `[[gnu::noinline, gnu::noipa]]` and include `"memory"` in the clobber list so GCC IPA-modref cannot dead-store TLS/frame pointers across guest execution.
- Clocks & condvars: never pair `CLOCK_MONOTONIC` with `pthread_cond_timedwait` — Titania's `tt_cond_wait` ignores `pthread_condattr_setclock` and always waits on `CLOCK_REALTIME`; always use `pthread_cond_clockwait(..., CLOCK_MONOTONIC, ...)`.
- Raw `WNDPROC` checks: never compare `WNDPROC` pointers directly against builtin `tt_def*proc*` without thunk unwrapping (use `runtime_takes_unicode` / thunk-unwrapping helper).
- Linux thread scheduling / priorities: never alter Linux thread scheduling (`setpriority`, `sched_setscheduler`, `SYS_ioprio_set`, `rtkit`/Realtime portal `MakeThreadRealtime*`/`MakeThreadHighPriority*`) from Windows program priority APIs (`SetThreadPriority`, `SetPriorityClass`, `NtSetInformation*`, `avrt`/MMCSS) — record and report Windows priority state for API parity only, leaving host Linux nice/scheduling entirely to the user's scheduler (`ananicy-cpp`, `scx_elara`, etc.).
- Whole-codebase sibling scan (mandatory & automatic): whenever fixing ANY systemic bug class, Windows-parity defect, or performance/latency bottleneck (e.g., `Nt*` handle-vs-probe precedence, `OVERLAPPED::Internal` stuck-`STATUS_PENDING`/futex wakes, reactor `epoll_ctl` churn & self-wakeups, `cmsg`/`setsockopt` mismatches, Wayland WSI lock inversions/concurrent commits/scanout blockers, missing `tt_spawn_claim_exit` exit-code truncation, VM/host-ELF/`MEM_FREE` leaks, synthetic PE EAT/shared-group collisions, API-set/`image_dlls` gaps, WMI/WQL/crypto `pbBuf == NULL` size queries, GCC IPA devirtualization of anonymous-namespace COM interfaces), proactively scan the entire relevant codebase immediately (without waiting to be asked) using read-only scanner agent(s) and fix all sibling instances together rather than patching only the single call site.

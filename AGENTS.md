# Titania: Project Rules

Wayland-native Windows 11 (`10.0.26100`) compatibility runtime for x86-64/i386 Linux (Wayland + PipeWire only — no X11/XWayland, no wineserver, no wined3d).

Docs: subsystem architecture in `docs/arch/<subsystem>.md` (`grep -n '^#'` lists sections), language subset in `docs/LANGUAGE.md`, benchmarks in `docs/BENCHMARKS.md`, testing in `docs/arch/testing.md`, and canonical shared helpers in `docs/HELPERS.md`.

## Core Priorities
- **Windows 11 is the target:** Wine is reference-only — never copy its bugs. When burning down Wine conformance tests, always verify against `tests/conformance/windows-26100-*.tsv` (`python3 -I gen/conformance/conformance.py classify <arch>`): fix only real Windows 11 (`10.0.26100`) `BUG`/`BUG-P0`/`BAIL` gaps, never chase `WINDRIFT` (where Win11 itself fails the test), and never introduce `WINEISM`s. Real implementations, no fakes; Direct3D via DXVK/VKD3D-Proton or Titania's own code.
- **Guest structs & `BOOL`/`BOOLEAN` parity:** Read live guest structs (`PEB`, `TEB`, `KUSER_SHARED_DATA`, `LDR_DATA_TABLE_ENTRY`, etc.) directly as the single source of truth — never keep a host-side shadow variable that diverges when guest code writes canaries into guest memory, never booleanize (`!= 0`), mask, or sign-extend (`int8_t`) fields whose Windows 11 APIs return the raw zero-extended byte/value (e.g., `IsDebuggerPresent()` reads `*(volatile uint8_t *)(peb + PEB_BeingDebugged)`), and always verify exact Win11 return-value parity (`0`/`1` vs raw byte vs bitflags) for `BOOL`/`BOOLEAN` exports.
- **Performance & zero-cost logging:** Logging and diagnostics MUST NOT affect runtime performance in any way when disabled (`TITANIA_DEBUG=0`/unset): gate all tracing behind a single predicted-not-taken `__builtin_expect(tt_debug, 0)` check, do zero string conversion/probing/allocations/syscalls before checking `tt_debug`, and keep trace helpers `noinline, cold` so hot `WINAPI` paths suffer zero XMM6–15 spills or cold-section jumps. Never crash or hang on bad guest input — fail with the Windows error code, no races/lock inversions/leaks.
- **Fast syscall dispatch:** **NEVER** make `TITANIA_NATIVE_STUBS` the default (SUD `SIGSYS` traps on every ntdll syscall are too slow; keep Titania's fast user-space dispatch as the default).
- **Wine/Proton exports:** `wine_*` / `__wine_*` exports in `ntdll.dll` MUST stay globally exported (matching Wine/Proton for DXVK, VKD3D-Proton, `lsteamclient`, and Proton-aware anti-cheats) — **NEVER** hide/gate them and **NEVER** ask or propose to hide them.
- **Serviceability & longevity:** Small focused code, brief "why" comments, no hard-coded third-party versions/patterns/addresses; detect features at runtime.
- **Unify & share helpers in `src/util/`:** Before writing any reusable parser, converter, codec, or safety helper (e.g. UTF-8/UTF-16 conversion, endian/hex/GUID/URL/PE/time helpers), check `docs/HELPERS.md` and reuse it. Whenever you implement *new* functionality that could be shared across the codebase, put it directly into a small header under `src/util/` from the start (never `include/titania.h` unless truly global), document it in `docs/HELPERS.md`, and reuse/migrate any existing callers across the repo instead of keeping it local to one `.cpp` file.
- **Host Linux scheduling:** Never alter Linux thread priority/scheduling (`setpriority`, `sched_setscheduler`, `SYS_ioprio_set`, `rtkit`) from Windows priority APIs — record/report Windows state only.

## Reading Large Repo Files
- Never read whole large files (`src/`, `tests/`, `docs/missing/`, `run_tests.sh`, `Makefile`, `README.md`): `grep -n`, then read ~150 lines around hits (`| head -50`). Generated/vendored files (`*.inc`, `src/authroot_*.h`, `third_party/`, `deps/`): grep only.

## Language, ABI & Threading (`docs/LANGUAGE.md`)
- C++20 with `-fno-exceptions -fno-rtti`; exports are `WINAPI` (`ms_abi`) in `TT_EXPORTS(...)`.
- Function-local statics: compute in initializer only. Signal handlers: no allocations, locks, STL, or dynamic statics.
- Never put COM interfaces Titania calls on guest objects in an anonymous namespace (GCC IPA devirtualization).
- **Alignment & ABI:**
  - C/C++ builds use `-mincoming-stack-boundary=3` (x64) / `=2` (i386). Hand-written asm (`*.S`, `__asm__`) calling C/host code or using `movaps`/`movdqa`/`fxsave`/`fxrstor` must align `%rsp`/`%esp` to 16 bytes.
  - Never assume alignment on guest/wire pointers — use `memcpy` or an aligned bounce buffer (except 16B atomics like `SLIST_HEADER`).
  - Windows i386 aligns 64-bit fields to 8 bytes (Linux SysV uses 4): mark `alignas(8)` (or `#pragma pack`) and pin with dual-arch `static_assert`.
  - i386 inline-asm guest callback invokers need `[[gnu::noinline, gnu::noipa]]` + `"memory"` clobber.
- **Threads & locks:** TEB-less threads never call TEB-touching APIs. Mutate waiter-visible kernel object state only under the object lock. Always use `pthread_cond_clockwait(..., CLOCK_MONOTONIC, ...)` (never `pthread_cond_timedwait` with `CLOCK_MONOTONIC`). Unwrap thunks before comparing `WNDPROC` pointers against `tt_def*proc*`.

## Guardrails & Sandbox Safety
- Run `python3 -I tools/audit_guardrails.py --obj build --strict` (0 new violations) and dual-arch `titania --check-exports` (plus `audit_abi.py`/`audit_exports.py` on ABI/ordinal edits).
- **Enforced rules:** Accept `const GUID *` (never `REFIID`/`REFGUID` by ref) in `TT_EXPORTS`; use `tt_refiid_ptr(riid)` in custom `QueryInterface`; guard pointer params; pair `GlobalLock` with `GlobalSize`; drop locks before COM `AddRef`/`Release`; no fake-success `*out = nullptr` stubs; no glibc `towlower`/`towupper` outside CRT/NLS; pair `memfd_create`/`shm_open`+`ftruncate` with `tt_fd_fill`/`posix_fallocate`; wrap `extern "C" { ... }` blocks with braces.
- **Hot `WINAPI` paths (`sync.cpp`, `rtl_sync.cpp`, `user32_*`, `vulkan.cpp`):** Zero SysV calls on fast paths (`noinline` slow-path trampolines, 0 XMM6–15 spills), `TT_NOSP` on leaf fast paths (0 `__stack_chk_fail`), zero-syscall `tt_peek_*`/`tt_probe_*`, no STL/`LoadLibrary`/heap allocs on fast or XAudio2 DSP paths, no ungated futex/cond wakes, lazy `clock_gettime`.
- **Syscalls (`Nt*`/`Zw*`):** Probe guest pointers, validate handles before optional timeouts, enforce access rights, preserve `STATUS_OBJECT_TYPE_MISMATCH` on pseudo-handles, pair `Nt*`/`Zw*`, no accidental `nullptr` in `TT_EXPORTS`.
- **Binary parsers:** Checked arithmetic (`tt::checked_mul`/`checked_add`/`tt::ByteReader`), explicit bounds before `memcpy`/`malloc`, never use `sizeof(A) == sizeof(B)` to distinguish structs (`std::is_same_v`).
- **Sandbox & anti-cheat:** Run Titania inside `bwrap` (`Z:` maps `/`) with `PIPEWIRE_REMOTE=titania-no-such-server`. Never touch `wayland-1`, session D-Bus, default prefix, or real `$HOME`. Never patch, bypass, or fake anti-cheat.

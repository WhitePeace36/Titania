#!/usr/bin/env python3
"""Mechanical regression guardrails for Titania.

Fast (<2s), stdlib-only checks preventing systemic bug classes from silently
recurring across new code:

  1. xmm-spills-and-canary:
       Disassembles compiled x86_64 hot-path object files (sync.o, rtl_sync.o,
       iocp.o, kernel32.o, user32_rawinput.o, user32_input.o, user32_msg.o) via
       `objdump -dr -C` and enforces 0 XMM6-15 spills and 0 `__stack_chk_fail`
       calls in designated hot WINAPI fast-path symbols.
  2. cond-monotonic-timedwait:
       Flags `pthread_cond_timedwait` paired with a `CLOCK_MONOTONIC` deadline
       (Titania's `tt_cond_wait` ignores `pthread_condattr_setclock` and always
       uses `CLOCK_REALTIME`; use `pthread_cond_clockwait(..., CLOCK_MONOTONIC, ...)`).
  3. hot-process-vm-probe:
       Flags `tt_mem_readable`/`tt_mem_writable` (`process_vm_readv`/`writev`)
       in hot sync/wait/input/message/vulkan files (use zero-syscall `tt_peek_*`
       / `tt_probe_*`).
  4. inline-asm-call-clobbers:
       Flags extended inline `__asm__` blocks containing `call` instructions
       that lack a `"memory"` clobber or lack `noinline`+`noipa` on the
       enclosing wrapper function (i386 GCC IPA-modref dead-store hazard).
  5. raw-wndproc-compare:
       Flags raw `==`/`!=` pointer comparisons against builtin `tt_def*proc*`
       / `tt_Def*Proc*` without thunk unwrapping.
  6. sizeof-type-discrim:
       Flags `sizeof(A) == sizeof(B)` / `sizeof(A) != sizeof(B)` inside `if` /
       `if constexpr` (use `std::is_same_v` for distinct struct discrimination).
  7. hot-path-alloc-or-lookup:
       Flags `tt_cached_builtin` / `LoadLibrary` / `tt_load_library` in hot
       `sync.cpp`/`rtl_sync.cpp`/`vulkan.cpp` and heap allocations (`new`,
       local `std::vector<...>`, `std::function<...>`) in `sync.cpp` fast paths
       and XAudio2 DSP audio-thread functions.
  8. export-table-null-and-loader:
       Flags accidental `nullptr`/`NULL`/`0` function pointers in `TT_EXPORTS`
       tables outside explicitly allowlisted tombstones, and verifies
       `src/loader_builtin.cpp` retains `Zw*` alias synthesis and duplicate
       export checks.
  9. no-win-linux-sched:
       Flags Linux scheduling/priority mutations (`setpriority`,
       `sched_setscheduler`, `SYS_ioprio_set`, `MakeThreadRealtime*`,
       `MakeThreadHighPriority*`) in Windows priority/MMCSS API files
       (`src/process_thread.cpp`, `src/avrt.cpp`, `src/ntdll.cpp`,
       `src/kernel32.cpp`) so Windows apps never fight host Linux schedulers.
 10. anon-ns-com-interface:
       Flags guest-visible COM/WinRT interfaces or concrete classes declaring
       COM vtable slots inside anonymous namespaces (`namespace { ... }`) or
       inside function bodies (both have internal linkage), which GCC `-O2`
       IPA devirtualization can unconditionally devirtualize and crash on
       guest-implemented COM objects.
 11. refguid-null-ub:
       Flags `TT_EXPORTS`-registered `WINAPI` functions taking `const GUID &` /
       `REFIID` / `REFGUID` / `REFCLSID` directly instead of `const GUID *`
       (GCC optimizes away NULL checks on C++ references as UB), and flags
       custom `QueryInterface(const GUID &riid, ...)` overrides that compare or
       dereference `riid` directly without `tt_refiid_ptr(riid)`.
 12. fake-ok-null-out:
       Flags COM methods / `WINAPI` functions whose entire body unconditionally
       zeroes an output pointer (`*out = nullptr` / `*pp = NULL`) and returns
       `S_OK` / `TRUE` without ever producing a non-NULL value.
 13. unchecked-winapi-deref:
       Flags `TT_EXPORTS`-registered `WINAPI` functions (outside CRT) that
       dereference a pointer parameter (`*p`, `p->`, `strlen(p)`, `wcslen(p)`,
       `memcpy(..., p, ...)`, `strcmp(p, ...)`, etc.) before any NULL/probe
       guard on that parameter.
 14. globallock-bounds:
       Flags `GlobalLock`/`tt_GlobalLock`/`tt_global_lock` followed by `memcpy`
       or typed struct dereference (`*(T *)`, `p->`) in the same function when
       `GlobalSize`/`tt_GlobalSize`/`tt_global_size` is never called.
 15. com-release-under-lock:
       Flags COM `->Release()` or `->AddRef()` calls inside a `tt::ScopedLock`
       scope or between `pthread_mutex_lock` and `pthread_mutex_unlock`
       (lock-held re-entrancy / deadlock hazard).
 16. host-ctype-locale:
       Flags host glibc `towlower`/`towupper` calls in `src/` outside CRT and
       NLS/codepage implementation files (use `tt_upcase16_hot` /
       `tt_downcase16_hot` for Windows UTF-16 case folding).
 17. ftruncate-mmap-sigbus:
       Flags `memfd_create`/`shm_open` paired with `ftruncate` in the same
       function without `tt_fd_fill` or `posix_fallocate` (tmpfs-full SIGBUS).
 18. extern-c-braceless-trap:
       Flags `#ifdef __cplusplus` / `extern "C"` / `#endif` without `{` when
       followed by 2+ consecutive function declarations (subsequent
       declarations silently lose `extern "C"` linkage).
 19. xthread-wndproc-deadlock:
       Flags blocking `send_message`/`tt_SendMessageW/A` with notification
       messages (`WM_CAPTURECHANGED`, `WM_KILLFOCUS`, `WM_SETFOCUS`, etc.),
       direct `call_wndproc` outside owner-thread dispatchers without an
       owner-thread check, and blocking `send_message`/`call_wndproc` while
       holding a lock.
 20. com-outparam-stale-on-fail:
       Flags `Create*`/`Open*`/`Get*`/`QueryInterface`/`vkAllocate*` APIs/COM
       methods taking a `**out` or Vulkan handle out-param that return an error
       after validating `out` without zeroing `*out` first.
 21. unprobed-nt-outparam:
       Flags `tt_Nt*`/`tt_Zw*` functions that directly write to a user-mode
       pointer parameter without prior `tt_mem_writable`/`tt_probe_write*`/
       `tt_poke_*`/`tt_seh_guard`.
 22. overlapped-pending-leak:
       Flags async I/O writes to `ov->Internal` (completion status) ordered
       before `ov->InternalHigh`, or non-atomic plain `ov->Internal = ...`
       completion stores.
 23. errno-after-cleanup:
       Flags direct reads of `errno` after clobbering cleanup/logging calls
       (`close`, `free`, `munmap`, `unlink`, `TT_TRACE`, `tt_log`, `snprintf`)
       in the same straight-line branch without saving `errno` first.
 24. bare-new-oom-abort:
       Flags throwing `new Type` / `new Type[...]` (without `(std::nothrow)`
       or placement `(ptr)`) inside `WINAPI` / COM methods (`-fno-exceptions`
       aborts on OOM).
 25. guest-peb-trust:
       Flags OS-level query functions (`NtQueryInformationThread`/
       `NtQuerySystemInformation`/`NtQueryInformationProcess`, `debugapi.cpp`,
       `kernel32_ext.cpp`) reading guest-writable `->ldr->EntryPoint` /
       `tt_module_entry` / `ImageBaseAddress` as authoritative kernel state.
 26. comptr-assign-under-lock:
       Flags `tt::ComPtr<...>` variables declared inside a lock scope (so
       `~ComPtr()` runs before unlock) or assigned / `.reset()` / `.attach()`ed
       while holding `ScopedLock` or `pthread_mutex_lock`.
 27. fd-cloexec-leak:
       Flags `open`/`openat`/`socket`/`socketpair`/`pipe`/`accept`/`dup`/
       `epoll_create*`/`eventfd`/`timerfd_create`/`memfd_create` calls missing
       `*_CLOEXEC` (excluding stdio `dup2`, immediate `F_SETFD`/`FD_CLOEXEC`,
       and post-fork child setup in `src/spawn.cpp`).
 28. unbounded-guest-cstr:
       Flags `TT_EXPORTS`-registered `WINAPI` functions (outside CRT) calling
       raw `strlen`/`wcslen`/`strcmp`/`strcpy`/`wcscmp`/`wcscpy` directly on a
       guest string parameter without prior `tt_safe_*strnlen`/`tt_mem_readable`/
       `tt_probe_read*`/`tt_seh_guard`.
 29. pseudo-handle-raw-lookup:
       Flags `tt_Nt*`/`tt_Zw*`/`WINAPI` functions passing a process/thread/token
       `HANDLE` parameter into raw handle-table lookup (`tt_handle_get`/
       `tt::handle`/`tt_nt_ref(..., TT_OBJ_THREAD, ...)` etc.) before checking
       Windows pseudo-handles (`-1`, `-2`, `-4`/`-5`/`-6`).
 30. size-query-null-buf-reject:
       Flags query/get `WINAPI`/COM functions taking both a buffer pointer and a
       size-in/out pointer that unconditionally reject `!buf` on entry without
       allowing a NULL-buffer size query via `pcb`.
 31. cmsg-or-setsockopt-mismatch:
       Flags unaligned `*(T *)CMSG_DATA(...)`/`reinterpret_cast<...>(CMSG_DATA)`
       dereferences (use `memcpy`) and `setsockopt`/`getsockopt` passing mismatched
       `BOOL`/`DWORD`/1-byte sizes to `SO_RCVTIMEO`/`SO_SNDTIMEO`/`SO_LINGER`/
       `IP_TTL`/`IP_MULTICAST_TTL`/`IP_MULTICAST_LOOP`.
 32. guest-va-u32-truncation:
       Flags narrowing guest virtual addresses (`(DWORD)(uintptr_t)ptr`,
       `(uint32_t)(uintptr_t)addr`, etc.) outside 32-bit `#ifdef` guards and
       non-truncating masks/shifts/handle-ID/logging idioms.
 33. missing-winapi-on-export:
       Flags `TT_EXPORTS` functions (outside `cdecl` CRT DLLs and explicit
       `CDECL`/varargs exports) and virtual COM/WinRT interface methods (except
       destructors) missing `WINAPI`/`__stdcall`/`STDMETHODCALLTYPE`.
 34. wchar-t-on-linux:
       Flags `wchar_t`, `L"..."`/`L'...'` wide literals, and glibc `wcs*`/
       `swprintf` calls in `src/` (Linux `wchar_t` is 4 bytes vs 2-byte `WCHAR`).
 35. long-in-win32-struct:
       Flags raw host `long`/`unsigned long` fields (not `long long`/`LONG`/
       `ULONG`) inside `#pragma pack` or Win32/NT/COM ABI structs.
 36. unhandled-eintr-syscall:
       Flags blocking Linux syscalls (`read`/`write`/`pread`/`pwrite`/`poll`/
       `ppoll`/`epoll_wait`/`accept4`/`recvmsg`/`sendmsg`/`waitpid`/`flock`/
       `sem_wait`) lacking an `EINTR` retry/handling path.
 37. signal-handler-unsafe-call:
       Flags async-signal-unsafe calls (`malloc`/`calloc`/`realloc`/`free`/
       `new`/`delete`/`pthread_mutex_lock`/`ScopedLock`/`fprintf`/`printf`/
       `std::string`/`push_back`) inside `sa_handler`/`sa_sigaction` handlers.
 38. static-com-global-dtor:
       Flags static or file/namespace-scope `tt::ComPtr<...>` (or STL containers
       holding `ComPtr<...>`) whose `__cxa_atexit` destructors call COM
       `Release()` during process teardown.
 39. loader-lock-hazard:
       Reuses `_iter_under_lock` to flag blocking waits (`WaitForSingleObject`,
       `WaitForMultipleObjects`, `pthread_join`, `tt_futex_wait`) or recursive
       `LoadLibrary`/`tt_load_library` calls while holding `tt_loader_lock`.
 40. curl-thread-share:
       Flags `CURL_LOCK_DATA_COOKIE`/`CONNECT`/`HSTS`: libcurl does not support
       sharing these between concurrent threads, whatever the lock callbacks do.
 41. unwind-entry-outlives-undo:
       Flags a class with a `tt_unwind_entry`/`tt::CallEntry` member that gives
       back in the body of its own destructor: the entry is still listed there, and
       a thread that was ended stops in the unlock and gives back a second time.
       Give back in the destructor of a base or an earlier member, or drop the
       entry (`pop()`, `unlock()`) under the lock.
       Not seen: an entry declared before the member that holds the lock, a pop()
       after the unlock, a std::optional entry, an entry in a base class, entries
       pushed to tt_unwind_locks by hand.
 42. vk32-rep-string-op:
       Disassembles the i386 `vulkan.o` (`<obj>32/`) and flags `rep movs`/`rep stos` in the
       32-bit Vulkan converter (`vk32_*`): 30 cycles for a member of 4 bytes, and an
       instruction count sees one instruction.
 43. test-hook-number-twice:
       Flags a number of a test hook (`tt_Titania*`, `if (op == 52) return ...;`) that is
       asked for again after the branch that has already returned for it: two branches of
       work took the same free number, and the second meaning is never reached.
       (Twice in a `switch` does not compile.)
 44. hot-clock-path:
       The clock functions of kernel32.o, x86_64 and i386 (`<obj>32`): those of
       the time stamp counter read it (`rdtsc`), none calls libgcc's 64-bit
       division (`__udivdi3` & co, 40 to 90 instructions each on i386). In
       kuser.o what every clock reads (`tt_kuser_mapped`) shares no cache line
       with what the updater writes at every tick.
 45. pid-tid-syscall:
       Flags `getpid()`/`gettid()`/`SYS_gettid` in the window, atom and input
       files, which games call every frame (use `tt_self_pid()` and
       `tt_current()->tid`).
 46. log-only-work:
       Flags a local whose first value costs something on every call (a call, a counter, a
       cleared array) although only log lines read it, the arguments of TT_TRACE or code behind
       tt_debug, tt_trace_syscalls, tt_syscall_record, tt_frame_trace or tt_trace_gate: logging
       that is off costs nothing. Work it out behind the switch.
       Not seen: arguments that the compiler keeps over a call for the line behind it (test
       the switch first, src/util/traced.h), sums kept in a struct, a switch of its own.
 47. split-return-address:
       A function that asks for its caller (`__builtin_return_address`, also through a macro)
       and that GCC has split behind its early returns (symbol `name.part.N`, x86_64 or i386):
       the split part takes Titania itself for the caller. Mark it `__attribute__((noipa))`,
       or read the address in its first statement.
       Not seen: tt::KernelCallback, which wants the return address of its own frame.
 48. shared-layout:
       A cross-process shared-memory / wire / lock-scheme layout in SHARED_LAYOUTS whose
       declaration text (structs, enums, constants, or lock-slot functions) changed while its
       version number (name, magic, scheme constant) did not.
       Not seen: a field reused under its old name (rename it), text protocols, unlisted layouts.
 49. comdat-peek-table:
       Scans every compiled ELF object in `--obj` and `<obj>32` (x86_64 and i386) and enforces
       0 relocations from `tt_peek_table` into COMDAT (`GRP_COMDAT`) sections. Relocations from
       non-COMDAT `tt_peek_table` into discarded COMDAT sections fail linking or resolve to 0;
       move `tt_peek*`/`tt_poke*` to a non-COMDAT helper or use `tt_probe_peek_copy`/`tt_probe_poke_copy`.
 50. raw-syscall-insn:
       Scans compiled ELF `.o` executable sections in `--obj` / `<obj>32` for raw `syscall`,
       `sysenter`, or `int $0x80` instructions outside the explicit SUD/test/fatal-crash allowlist
       (`syscall.o`, `tt_TitaniaStackCallTest`, `tt_TitaniaRegionTest`, `build32/seh32.o:tt_sig_last_words`).
 51. unwind-peek-always-inline:
       Enforces `always_inline` on constructors/destructors inheriting `tt_unwind_entry`,
       `UnwindUndo`-style RAII helpers calling `__builtin_frame_address(0)`, and header inline
       functions emitting `.pushsection tt_peek_table`.
 52. try-vec-grow-const:
       Flags `tt::try_vec_grow(v, <small integer literal>)` where `v` is not provably empty,
       freshly cleared, overwritten by `.assign()`, or size-capped (`try_vec_grow` takes total
       desired capacity, not a delta).

Usage:
  python3 -I tools/audit_guardrails.py [--obj build] [--strict]
  python3 -I tools/audit_guardrails.py --self-test
  python3 -I tools/audit_guardrails.py --layouts     (print out-of-date SHARED_LAYOUTS lines)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# Finding representation
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    check: str
    path: str          # repo-relative path (or object file path)
    line: int          # 0 for ELF/object checks
    key: str           # stable baseline key (e.g. symbol or function name)
    message: str
    baselined: bool = False
    baseline_note: str = ""


# ---------------------------------------------------------------------------
# Check 1 configuration: hot x86_64 WINAPI symbols (0 XMM6-15 spills, 0 canary)
# ---------------------------------------------------------------------------

# Enforced hot symbols that MUST have 0 XMM6-15 spills and 0 __stack_chk_fail.
# Keys are object file basenames under --obj; values are canonical demangled
# function names (without parameter list; bare name after `::` also matches).
XMM_ENFORCED: Dict[str, Tuple[str, ...]] = {
    "sync.o": (
        "tt_WaitOnAddress",
        "tt_RtlWaitOnAddress",
        "tt_WakeByAddressSingle",
        "tt_WakeByAddressAll",
        "tt_AcquireSRWLockExclusive",
        "tt_ReleaseSRWLockExclusive",
        "tt_AcquireSRWLockShared",
        "tt_ReleaseSRWLockShared",
        "tt_TryAcquireSRWLockExclusive",
        "tt_TryAcquireSRWLockShared",
        "tt_InitializeSRWLock",
        "tt_EnterCriticalSection",
        "tt_LeaveCriticalSection",
        "tt_TryEnterCriticalSection",
        "tt_InitializeCriticalSection",
        "tt_InitializeCriticalSectionAndSpinCount",
        "tt_SetCriticalSectionSpinCount",
        "tt_RtlIsCriticalSectionLocked",
        "tt_RtlIsCriticalSectionLockedByThread",
        "tt_SetEvent",
        "tt_ResetEvent",
        "tt_ReleaseMutex",
        "tt_ReleaseSemaphore",
        "tt_Sleep",
        "tt_SleepEx",
        "tt_DeleteCriticalSection",
        "tt_WaitForSingleObject",
        "tt_WaitForSingleObjectEx",
        "wait_core",
        "tt_WaitForMultipleObjects",
        "tt_WaitForMultipleObjectsEx",
        "tt_SleepConditionVariableSRW",
        "tt_SleepConditionVariableCS",
        "tt_RtlSleepConditionVariableSRW",
        "tt_RtlSleepConditionVariableCS",
        "cold_wake_address_single",
        "cold_wake_address_all",
        "cs_enter_slow",
        "srw_acquire_excl_slow",
        "srw_acquire_shared_slow",
        "tt_InitializeCriticalSectionEx",   # H9A-12
        "tt_GetHandleInformation",          # H9A-12-REST
        "tt_CancelWaitableTimer",           # H9A-12-REST
        "timer_cancel_ms",                  # H9A-12-REST
        "tt_DuplicateHandle",               # H13K-1
        "tt_InitializeConditionVariable",
        "tt_InitOnceInitialize",
    ),
    "rtl_sync.o": (
        "tt_RtlInitBarrier",
        "tt_RtlBarrier",
        "tt_EnterSynchronizationBarrier",
        "tt_InitializeSynchronizationBarrier",
        "tt_DeleteSynchronizationBarrier",
        "tt_RtlQueryUnbiasedInterruptTime",
        "tt_RtlGetSystemTimePrecise",
        "tt_RtlFlsGetValue",
        "tt_RtlFlsSetValue",
        "tt_RtlFlsAlloc",
        "tt_RtlFlsFree",
        "tt_RtlRunOnceBeginInitialize",
        "tt_RtlRunOnceExecuteOnce",
        "tt_RtlRunOnceComplete",
        "tt_RtlInitializeCriticalSectionEx",
        "tt_RtlInitializeCriticalSectionAndSpinCount",
        "tt_ReinitializeCriticalSection",
        "tt_RtlInitializeResource",
        "tt_RtlAcquireResourceShared",
        "tt_RtlAcquireResourceExclusive",
        "tt_RtlReleaseResource",
        "tt_RtlConvertExclusiveToShared",
        "tt_RtlConvertSharedToExclusive",
    ),
    "iocp.o": (
        "tt_GetOverlappedResult",
        "tt_GetOverlappedResultEx",
        "tt_NtSetIoCompletionEx",
        "tt_NtQueryIoCompletion",   # H9P-4
    ),
    "ntdll_obj.o": (
        "tt_NtWaitForAlertByThreadId",
        "tt_NtWaitForKeyedEvent",           # H9A-12-REST
        "tt_NtReleaseKeyedEvent",           # H9A-12-REST
        "keyed_op",                         # H9A-12-REST
    ),
    "ntdll_proc_rtl.o": (   # H9A-12
        "tt_RtlGetSuiteMask",
        "tt_RtlGetActiveConsoleId",
        "tt_RtlSetThreadSubProcessTag",
        "tt_RtlEncodeRemotePointer",        # H9A-12-REST
        "tt_RtlDecodeRemotePointer",        # H9A-12-REST
    ),
    "ntdll_vm.o": (                         # H13K-12
        "tt_NtAllocateVirtualMemory",
        "tt_NtAllocateVirtualMemoryEx",
        "tt_VirtualAlloc2",
        "tt_VirtualAlloc2FromApp",
    ),
    "ws2_32_sock.o": (
        "tt_WSAGetOverlappedResult",
    ),
    "seh.o": (
        "tt_RtlVirtualUnwind2",
        "tt___C_specific_handler",          # H9A-12-REST
        "crt___C_specific_handler",         # H9A-12-REST
        "c_specific_handler",               # H9A-12-REST
    ),
    "cxx_eh64.o": (                         # H9A-12-REST
        "tt_cxx_check_marks",
    ),
    "kernel32.o": (
        "tt_qpc_fast_100ns",
        "tt_QueryPerformanceCounter",
        "tt_QueryPerformanceFrequency",
        "tt_NtQueryPerformanceCounter",
        "tt_GetTickCount",
        "tt_GetTickCount64",
        "tt_timeGetTime",
        "tt_GetSystemTimeAsFileTime",
        "tt_NtQuerySystemTime",
        "tt_QueryInterruptTime",
        "tt_QueryUnbiasedInterruptTime",
        "tt_GetSystemTime",
        "tt_GetLocalTime",
    ),
    "kernel32_heap.o": (   # HeapAlloc.. and ntdll's RtlAllocateHeap.. (the same functions)
        "tt_HeapAlloc",
        "tt_HeapFree",
        "tt_HeapReAlloc",
        "tt_HeapSize",
    ),
    "kernel32_vm.o": (              # H13K-12
        "tt_k32::tt_VirtualAlloc",
        "tt_VirtualAllocEx",
        "tt_k32::tt_VirtualFree",
        "tt_VirtualFreeEx",
        "tt_VirtualProtect",
        "tt_VirtualProtectEx",
        "tt_virtual_commit_fast_ms",
        "region_set_single_locked",
    ),
    "nls.o": (                      # H13E-18
        "tt_GetUserDefaultLCID",
        "tt_GetSystemDefaultLCID",
        "tt_GetUserDefaultLangID",
        "tt_GetSystemDefaultLangID",
        "tt_GetThreadLocale",
        "tt_SetThreadLocale",
        "tt_thread_acp",
        "tt_GetStringTypeW",
        "tt_GetStringTypeExW",
    ),
    "user32_geom.o": (
        "tt_GetWindowRect",
        "tt_ClientToScreen",
        "tt_ScreenToClient",
        "tt_MapWindowPoints",
    ),
    "user32_misc.o": (
        "tt_GetPropA",
        "tt_SetPropA",
        "tt_GetLastInputInfo",      # H9A-13
    ),
    "user32_input.o": (
        "tt_GetKeyState",
        "tt_GetAsyncKeyState",
        "tt_GetCursorPos",
        "tt_GetPhysicalCursorPos",  # H9P-4 / H9A-13
        "tt_GetClipCursor",
        "tt_SetCursor",             # H32-PERF-04
        "tt_user32::tt_SetCursorPos",  # H32-PERF-04
        "tt_ClipCursor",            # H32-PERF-04
    ),
    "user32_msg.o": (
        "tt_MsgWaitForMultipleObjects",
        "tt_MsgWaitForMultipleObjectsEx",
        "tt_user32::tt_PeekMessageW",
        "tt_PeekMessageA",
        "tt_GetInputState",
        "tt_IsGUIThread",           # H9A-13
    ),
    "user32_window.o": (            # H9A-13
        "tt_IsChild",
        "tt_GetAncestor",
        "win_get_ms",
    ),
    "xinput.o": (                   # H9A-13
        "tt_XInputGetCapabilities",
        "tt_XInputGetKeystroke",    # H13A-9
    ),
    "audio.o": (                    # H10M-7
        "AudioClient::GetCurrentPadding",
        "AudioClient::get_buffer",
        "AudioClient::release_buffer",
        "RenderClient::GetBuffer",
        "RenderClient::ReleaseBuffer",
        "CaptureClient::GetBuffer",
        "CaptureClient::ReleaseBuffer",
        "CaptureClient::GetNextPacketSize",
        "Clock::GetPosition",
        "Clock::GetFrequency",
        "Clock::GetCharacteristics",
        "Clock2::GetDevicePosition",
        "AudioClient::position",
        "AudioClient::heard_frames",
        "MockAudioStream::heard",
        "SpatialAudioStream::EndUpdatingAudioObjects",  # H13A-10
        "spatial_static_pos",                           # H13A-10
    ),
    "audio_pw.o": (                 # H10M-7
        "PwStream::heard",
        "PwStream::writable",
        "PwStream::wake",
        "PwStream::buffered_frames",
    ),
    "dsound.o": (                   # H10M-7
        "tt_ds::Buffer::GetCaps",
        "tt_ds::Buffer::GetCurrentPosition",
        "tt_ds::Buffer::GetFrequency",
        "tt_ds::Buffer::GetPan",
        "tt_ds::Buffer::GetStatus",
        "tt_ds::Buffer::GetVolume",
        "tt_ds::Buffer::Lock",
        "tt_ds::Buffer::Play",
        "tt_ds::Buffer::Restore",
        "tt_ds::Buffer::SetCurrentPosition",
        "tt_ds::Buffer::SetFrequency",
        "tt_ds::Buffer::SetPan",
        "tt_ds::Buffer::SetVolume",
        "tt_ds::Buffer::Stop",
        "tt_ds::Buffer::Unlock",
        "tt_ds::Buffer::play_cursor_locked",
        "tt_ds::Buffer::stop_locked",
        "tt_ds::Device::lag",
    ),
    "dsound_ds.o": (                # H13A-10
        "tt_ds::Listener3D::CommitDeferredSettings",
        "tt_ds::Listener3D::SetAllParameters",
        "tt_ds::Listener3D::SetDistanceFactor",
        "tt_ds::Listener3D::SetDopplerFactor",
        "tt_ds::Listener3D::SetOrientation",
        "tt_ds::Listener3D::SetPosition",
        "tt_ds::Listener3D::SetRolloffFactor",
        "tt_ds::Listener3D::SetVelocity",
        "tt_ds::Buffer3D::SetAllParameters",
        "tt_ds::Buffer3D::SetConeAngles",
        "tt_ds::Buffer3D::SetConeOrientation",
        "tt_ds::Buffer3D::SetConeOutsideVolume",
        "tt_ds::Buffer3D::SetMaxDistance",
        "tt_ds::Buffer3D::SetMinDistance",
        "tt_ds::Buffer3D::SetMode",
        "tt_ds::Buffer3D::SetPosition",
        "tt_ds::Buffer3D::SetVelocity",
    ),
    "dsound_fx.o": (                # H13X-14
        "tt_ds::DmoObject::GetInputStatus",
        "tt_ds::DmoParams::GetParam",
        "tt_ds::DmoParams::SetParam",
        "tt_ds::FxObj<tt_ds::CompressorCore, tt_ds::DSFXCompressor>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::CompressorCore, tt_ds::DSFXCompressor>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::DistortionCore, tt_ds::DSFXDistortion>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::DistortionCore, tt_ds::DSFXDistortion>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::EchoCore, tt_ds::DSFXEcho>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::EchoCore, tt_ds::DSFXEcho>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::GargleCore, tt_ds::DSFXGargle>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::GargleCore, tt_ds::DSFXGargle>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<false>, tt_ds::DSFXChorus>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<false>, tt_ds::DSFXChorus>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<true>, tt_ds::DSFXChorus>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<true>, tt_ds::DSFXChorus>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::ParamEqCore, tt_ds::DSFXParamEq>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::ParamEqCore, tt_ds::DSFXParamEq>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::WavesCore, tt_ds::DSFXWavesReverb>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::WavesCore, tt_ds::DSFXWavesReverb>::SetAllParameters",
        "tt_ds::I3DL2Obj::GetAllParameters",
        "tt_ds::I3DL2Obj::GetPreset",
        "tt_ds::I3DL2Obj::GetQuality",
        "tt_ds::I3DL2Obj::SetAllParameters",
        "tt_ds::I3DL2Obj::SetPreset",
        "tt_ds::I3DL2Obj::SetQuality",
    ),
    "xaudio2_voice.o": (            # H11G-7
        "tt_xa2::SourceVoice::GetState",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::Discontinuity",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::GetFrequencyRatio",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::SetFrequencyRatio",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::SubmitSourceBuffer",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::Stop",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::Start",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::ExitLoop",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetOutputMatrix",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetOutputMatrix",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetOutputMatrix",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetOutputMatrix",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetOutputMatrix",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetOutputMatrix",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetVolume",
    ),
    "xaudio2_fx.o": (               # H13A-2 / H13A-15
        "tt_xa2::VolumeMeter::Process",
        "tt_xa2::Reverb::Process",
        "tt_xa2::FxXapo<tt_xa2::FXEq, tt_xa2::FXEQ_PARAMETERS>::Process",
        "tt_xa2::FxXapo<tt_xa2::FXEcho, tt_xa2::FXECHO_PARAMETERS>::Process",
        "tt_xa2::FxXapo<tt_xa2::FXLimiter, tt_xa2::FXMASTERINGLIMITER_PARAMETERS>::Process",
        "tt_xa2::FxXapo<tt_xa2::FXReverbFx, tt_xa2::FXREVERB_PARAMETERS>::Process",
    ),
    "xaudio2_hrtf.o": (             # H13A-8
        "tt_xa2::HrtfApo::Process",
    ),
    "rtworkq.o": (                  # H13M-14
        "tt_RtwqGetPlatform",
        "tt_RtwqCreateAsyncResult",
        "tt_RtwqPutWorkItem",
        "tt_RtwqInvokeCallback",
        "tt_RtwqLockWorkQueue",
        "tt_RtwqUnlockWorkQueue",
        "tt_rtworkq::AsyncResult::AddRef",
        "tt_rtworkq::AsyncResult::Release",
        "tt_rtworkq::AsyncResult::GetStatus",
        "tt_rtworkq::AsyncResult::SetStatus",
        "tt_rtworkq::AsyncResult::GetStateNoAddRef",
    ),
    "d3dkmt.o": (                   # H11G-7
        "tt_D3DKMTGetScanLine",
        "tt_D3DKMTQueryAdapterInfo",
        "tt_D3DKMTWaitForVerticalBlankEvent",
        "tt_D3DKMTWaitForVerticalBlankEvent2",
        "tt_D3DKMTSignalSynchronizationObjectFromCpu",
        "tt_D3DKMTWaitForSynchronizationObjectFromCpu",
    ),
    "fiber.o": (                    # H33-PERF-03
        "tt_SwitchToFiber",
    ),
    "vblank.o": (                   # H11G-7
        "tt_vblank_scanline_ms",
    ),
    "ddraw.o": (                    # H13X-13
        "SurfIface::AddRef",
        "SurfIface::Release",
        "SurfIface::Lock",
        "SurfIface::Unlock",
        "SurfIface::Blt",
        "SurfIface::BltFast",
        "do_blt",
        "SurfIface::GetSurfaceDesc",
        "SurfIface::GetCaps",
        "SurfIface::GetPixelFormat",
        "SurfIface::GetFlipStatus",
        "SurfIface::GetBltStatus",
        "SurfIface::ReleaseDC",
        "Tex1Iface::AddRef",
        "Tex1Iface::Release",
        "Tex2Iface::AddRef",
        "Tex2Iface::Release",
        "Palette::AddRef",
        "Palette::Release",
        "Palette::GetCaps",
        "Device7::AddRef",
        "Device7::Release",
        "Device7::BeginScene",
        "Device7::EndScene",
        "Device7::SetViewport",
        "Device7::GetViewport",
        "Device7::SetMaterial",
        "Device7::GetMaterial",
        "Device7::SetTexture",
        "Device7::GetTexture",
        "tt_AcquireDDThreadLock",
        "tt_ReleaseDDThreadLock",
        "tt_DDInternalLock",
        "tt_DDInternalUnlock",
    ),
    "amd_ags.o": (                  # H13X-14
        "tt_ags_is_old",
        "tt_ags_depth_entry",
        "tt_ags_depth_new",
        "tt_ags_depth_old",
        "tt_ags_uavbegin_entry",
        "tt_ags_uavbegin_new",
        "tt_ags_uavbegin_old",
        "tt_ags_uavend_entry",
        "tt_ags_uavend_new",
        "tt_ags_uavend_old",
        "tt_ags_mdi_entry",
        "tt_ags_mdi_new",
        "tt_ags_mdi_old",
        "tt_ags_mdii_entry",
        "tt_ags_mdii_new",
        "tt_ags_mdii_old",
        "tt_ags_mdic_entry",
        "tt_ags_mdic_new",
        "tt_ags_mdic_old",
        "tt_ags_mdiic_entry",
        "tt_ags_mdiic_new",
        "tt_ags_mdiic_old",
    ),
    "hid.o": (                      # H10M-7
        "tt_HidP_GetCaps",
        "tt_HidP_GetButtonCaps",
        "tt_HidP_GetSpecificButtonCaps",
        "tt_HidP_GetValueCaps",
        "tt_HidP_GetSpecificValueCaps",
        "tt_HidP_GetLinkCollectionNodes",
        "tt_HidP_GetUsageValue",
        "tt_HidP_GetScaledUsageValue",
        "tt_HidP_GetUsageValueArray",
        "tt_HidP_SetUsageValue",
        "tt_HidP_SetScaledUsageValue",
        "tt_HidP_SetUsageValueArray",
        "tt_HidP_GetUsages",
        "tt_HidP_GetUsagesEx",
        "tt_HidP_SetUsages",
        "tt_HidP_UnsetUsages",
        "tt_HidP_GetButtonArray",
        "tt_HidP_SetButtonArray",
        "tt_HidP_GetVersionInternal",
        "tt_HidP_MaxUsageListLength",
        "tt_HidP_MaxDataListLength",
        "tt_HidP_InitializeReportForID",
        "tt_HidP_GetData",
        "tt_HidP_SetData",
        "tt_HidP_UsageListDifference",
        "tt_HidP_GetExtendedAttributes",
        "tt_HidP_TranslateUsagesToI8042ScanCodes",
        "tt_HidP_TranslateUsageAndPagesToI8042ScanCodes",
        "pp_valid",
        "get_bits",
        "put_bits",
        "copy_bits",
        "set_button",
        "translate_usage",
        "insert_codes",
    ),
    "vcruntime.o": (                # H9A-13
        "tt___std_type_info_compare",
        "tt_rt_dynamic_cast_m",
        "tt_rt_typeid_m",
        "tt_rt_cast_to_void_m",
    ),
    "gdi.o": (                      # H9A-13
        "gdi_lock_ms",
        "gdi_unlock_ms",
        "gdi_shared_try_enter_ms",
        "gdi_shared_leave_ms",
    ),
    "gdi_dc.o": (                   # H9A-13
        "dc_fast_publish",
        "tt_SetTextAlign",
        "tt_SetStretchBltMode",
        "tt_GetViewportExtEx",
    ),
    "gdi_region.o": (               # H9A-13
        "tt_WindowFromDC",
    ),
    "gdi_text.o": (                 # H9A-13
        "tt_GetTextMetricsW",
        "get_text_metrics_w",
        "realized_at",
        "is_raster_bitmap_face",
    ),
    "user32_rawinput.o": (
        "tt_GetRawInputBuffer",
        "tt_GetRawInputData",
    ),
    "etw.o": (                      # H12T-20, H82-PRF-06
        "tt_TraceEvent",
        "tt_EventActivityIdControl",
    ),
    "msvcrt.o": (
        "tt_memcmp",
        "tt_memchr",
        "tt_m_floor",
        "tt_m_floorf",
        "tt_m_ceil",
        "tt_m_ceilf",
        "tt_m_trunc",
        "tt_m_truncf",
        "tt_m_round",
        "tt_m_roundf",
        "tt_m_nearbyint",
        "tt_m_nearbyintf",
        "tt_m_rint",
        "tt_m_rintf",
        "ucrt_m_floor",
        "ucrt_m_floorf",
        "ucrt_m_ceil",
        "ucrt_m_ceilf",
        "ucrt_m_fabs",
        "tt_m_sqrt",
        "tt_m_sqrtf",
        "tt_m_fabs",
        "tt_m_fabsf",
        "tt_m_copysign",
        "tt_m_copysignf",
        "tt_m_fmin",
        "tt_m_fminf",
        "tt_m_fmax",
        "tt_m_fmaxf",
    ),
    "msvcrt_fenv.o": (              # H13E-17
        "int tt__controlfp_s<(crt_dll)0>",
        "int tt__controlfp_s<(crt_dll)1>",
        "int tt__controlfp_s<(crt_dll)2>",
        "tt__clearfp",
        "tt__control87",
        "tt__controlfp",
        "tt__fpreset",
        "tt__set_controlfp",
        "tt__statusfp",
        "tt_feclearexcept",
        "tt_fegetround",
        "tt_fesetround",
        "tt_fetestexcept",
        "ucrt_fegetenv",
        "ucrt_fegetexceptflag",
        "ucrt_feholdexcept",
        "ucrt_fesetenv",
        "ucrt_fesetexceptflag",
        "ucrt_feupdateenv",
    ),
    "msvcrt_str.o": (
        "tt_strlen",
        "tt_strnlen",
        "tt_strchr",
        "tt_strrchr",
        "tt_strcmp",
        "tt_strncmp",
        "tt_crt_wcslen",
        "tt_wcsnlen",
        "tt_wcscmp",
        "tt_wcsncmp",
        "tt_wcschr",
        "tt_wcsrchr",
        "tt__wcsicmp",
        "tt__wcsnicmp",
        "ucrt_strncmp",
        # H13E-19
        "end_atoi",
        "end_atoi64",
        "end_strtol",
        "end_strtoul",
        "int tt__stricmp<(crt_dll)0, false>",
        "int tt__stricmp<(crt_dll)0, true>",
        "int tt__stricmp<(crt_dll)1, false>",
        "int tt__stricmp<(crt_dll)2, true>",
        "int tt__stricmp_l<(crt_dll)0, false>",
        "int tt__stricmp_l<(crt_dll)0, true>",
        "int tt__strnicmp<(crt_dll)0, false>",
        "int tt__strnicmp<(crt_dll)0, true>",
        "int tt__strnicmp<(crt_dll)1, false>",
        "int tt__strnicmp<(crt_dll)2, true>",
        "int tt__strnicmp_l<(crt_dll)0, false>",
        "int tt__strnicmp_l<(crt_dll)0, true>",
        "long strtoi64_<(crt_dll)0>",
        "long strtoi64_<(crt_dll)1>",
        "long strtoi64_<(crt_dll)2>",
        "msvcrt_strtol",
        "msvcrt_strtoul",
        "tt__atoi64",
        "tt_crt::tt__strtoi64",
        "tt_crt::tt__strtoui64",
        "tt_crt::tt__wcstoi64",
        "tt_crt::tt__wcstoui64",
        "tt_crt::tt_atoll",
        "tt_crt::tt_strtol",
        "tt_crt::tt_strtoul",
        "tt_crt::tt_wcstol",
        "tt_crt::tt_wcstoul",
        "tt_crt::ucrt_atoi",
        "tt_crt::ucrt_strtoul",
        "tt_crt::ucrt_strtoul_l",
        "tt_crt::ucrt_strtoull",
        "tt_crt::ucrt_strtoull_l",
        "tt_strtoll",
        "tt_strtoull",
        "unsigned long strtoui64_<(crt_dll)1>",
        "unsigned long strtoui64_<(crt_dll)2>",
        "int tolower_<false>",
        "int tolower_<true>",
        "int toupper_<false>",
        "int toupper_<true>",
        "int isalpha_<false>",
        "int isalpha_<true>",
        "int isdigit_<false>",
        "int isdigit_<true>",
        "int isalnum_<false>",
        "int isalnum_<true>",
        "int isspace_<false>",
        "int isspace_<true>",
        "int isupper_<false>",
        "int isupper_<true>",
        "int islower_<false>",
        "int islower_<true>",
        "int isxdigit_<false>",
        "int isxdigit_<true>",
        "int ispunct_<false>",
        "int ispunct_<true>",
        "int isprint_<false>",
        "int isprint_<true>",
        "int isgraph_<false>",
        "int isgraph_<true>",
        "int iscntrl_<false>",
        "int iscntrl_<true>",
        "int isblank_<false>",
        "int isblank_<true>",
        "int isctype_<false>",
        "int isctype_<true>",
        "int ispunct_l_<false>",
        "int ispunct_l_<true>",
        "int isblank_l_<false>",
        "int isblank_l_<true>",
        "int isctype_l_<false>",
        "int isctype_l_<true>",
        "tt_crt::tt_isalpha",
        "tt_crt::tt_isdigit",
        "tt_crt::tt_isalnum",
        "tt_crt::tt_isspace",
        "tt_crt::tt_isupper",
        "tt_crt::tt_islower",
        "tt_crt::tt_isxdigit",
        "tt_crt::tt_isprint",
        "tt_crt::tt_isgraph",
        "tt_crt::tt_iscntrl",
        "int wcsicmp_<(crt_dll)0>",
        "int wcsicmp_<(crt_dll)1>",
        "int wcsicmp_<(crt_dll)2>",
        "tt__tolower",
        "tt__toupper",
        "tt_abs",
        "tt_labs",
        "tt_llabs",
        "tt__abs64",
        "tt_div",
        "tt_ldiv",
        "tt_srand",
        "tt_rand",
        "tt_iswascii",
        "tt___isascii",
        "tt_wmemset",
        "tt_wcspbrk",
        "tt_wcsspn",
        "tt_wcscspn",
        "tt___p__pctype",
        "tt___p__pwctype",
        "tt___pwctype_func",
        "tt_iswspace",
        "tt_iswdigit",
        "tt_iswalpha",
        "tt_crt::tt_iswalnum",
        "tt_iswupper",
        "tt_iswlower",
        "tt_iswxdigit",
        "tt_iswpunct",
        "tt_iswprint",
        "tt_crt::tt_iswgraph",
        "tt_iswcntrl",
        "tt_iswblank",
        "tt__iswblank_l",
        "tt___iswcsym",
        "tt___iswcsymf",
        "tt_crt::tt_iswctype",
        "tt_is_wctype",
    ),
    "crt_locale.o": (
        "unsigned short towlower_<false>",
        "unsigned short towlower_<true>",
        "unsigned short towupper_<false>",
        "unsigned short towupper_<true>",
        "unsigned short towlower_l_<false>",
        "unsigned short towlower_l_<true>",
        "unsigned short towupper_l_<false>",
        "unsigned short towupper_l_<true>",
        "unsigned int setlc_active_func_<false>",
        "unsigned int setlc_active_func_<true>",
        "unsigned int* unguarded_readlc_active_add_func_<false>",
        "unsigned int* unguarded_readlc_active_add_func_<true>",
    ),
    "msvcrt_extra.o": (
        "int tolower_l_<false>",
        "int tolower_l_<true>",
        "int toupper_l_<false>",
        "int toupper_l_<true>",
    ),
    "ntdll_crt.o": (
        "tt_iswctype",
        "tt_iswalpha",
        "tt_iswalnum",
        "tt_iswgraph",
        "tt_iswprint",
        "tt_iswdigit",
        "tt_iswlower",
        "tt_iswspace",
        "tt_iswxdigit",
        "tt_isalnum",
        "tt_isalpha",
        "tt_iscntrl",
        "tt_isdigit",
        "tt_isgraph",
        "tt_islower",
        "tt_isprint",
        "tt_ispunct",
        "tt_isspace",
        "tt_isupper",
        "tt_isxdigit",
        "tt_tolower",
        "tt_toupper",
        "tt_towlower",
        "tt_towupper",
        "tt__wcsicmp",
        "tt__wcsnicmp",
        "tt__wcslwr",
        "tt__wcsupr",
        "tt__wcslwr_s",
        "tt__wcsupr_s",
        "tt__memicmp",
        "tt__strnicmp",
        "tt__stricmp",
        "tt__strcmpi",
        "tt__strlwr",
        "tt__strupr",
        "tt__strnset_s",
        "tt__strset_s",
        "tt__wcsnset_s",
        "tt__wcsset_s",
    ),
}

# Of these, the ones that must look at 16 bytes at a time (util/page_scan.h): their code has a pmovmskb. One character
# per step cost 4 to 5 times the instructions (HOT-5).
VECTOR_ENFORCED: Dict[str, Tuple[str, ...]] = {
    "msvcrt.o": ("tt_memcmp", "tt_memchr"),
    "msvcrt_str.o": (
        "tt_strlen",
        "tt_strnlen",
        "tt_strchr",
        "tt_strrchr",
        "tt_strcmp",
        "tt_strncmp",
        "tt_crt_wcslen",
        "tt_wcsnlen",
        "tt_wcscmp",
        "tt_wcsncmp",
        "tt_wcschr",
        "tt_wcsrchr",
        "tt__wcsicmp",
        "tt__wcsnicmp",
        "ucrt_strncmp",
    ),
}
# check 1 goes through XMM_ENFORCED: a name that is only here would pass unseen
assert all(set(names) <= set(XMM_ENFORCED.get(obj, ())) for obj, names in VECTOR_ENFORCED.items()), "VECTOR_ENFORCED has names XMM_ENFORCED does not"

# Hot WINAPI/CDECL exports that must NOT emit an unconditional `and $-16, %rsp` stack-realignment
# prologue before the first branch/return (prevents missing TT_LEAF() and cold-call rejoin regressions).
NO_REALIGN_ENFORCED: Dict[str, Tuple[str, ...]] = {
    "sync.o": (
        "tt_WaitOnAddress", "tt_RtlWaitOnAddress", "tt_WakeByAddressSingle", "tt_WakeByAddressAll",
        "tt_AcquireSRWLockExclusive", "tt_ReleaseSRWLockExclusive", "tt_AcquireSRWLockShared", "tt_ReleaseSRWLockShared",
        "tt_TryAcquireSRWLockExclusive", "tt_TryAcquireSRWLockShared", "tt_InitializeSRWLock",
        "tt_EnterCriticalSection", "tt_LeaveCriticalSection", "tt_TryEnterCriticalSection",
        "tt_InitializeCriticalSection", "tt_InitializeCriticalSectionAndSpinCount", "tt_InitializeCriticalSectionEx",
        "tt_SetCriticalSectionSpinCount", "tt_RtlIsCriticalSectionLocked", "tt_RtlIsCriticalSectionLockedByThread",
        "tt_Sleep", "tt_SleepEx", "tt_DeleteCriticalSection",
        "tt_InitializeConditionVariable", "tt_InitOnceInitialize",
    ),
    "rtl_sync.o": (
        "tt_RtlBarrier", "tt_DeleteSynchronizationBarrier", "tt_RtlRunOnceBeginInitialize",
        "tt_RtlInitializeResource", "tt_RtlAcquireResourceShared", "tt_RtlAcquireResourceExclusive",
        "tt_RtlReleaseResource", "tt_RtlConvertExclusiveToShared", "tt_RtlConvertSharedToExclusive",
    ),
    "iocp.o": ("tt_NtSetIoCompletionEx", "tt_NtQueryIoCompletion"),
    "ntdll_obj.o": ("tt_NtWaitForAlertByThreadId",),
    "ntdll_proc_rtl.o": ("tt_RtlGetSuiteMask", "tt_RtlGetActiveConsoleId", "tt_RtlEncodeRemotePointer", "tt_RtlDecodeRemotePointer"),
    "cxx_eh64.o": ("tt_cxx_check_marks",),
    "kernel32.o": (
        "tt_NtQueryPerformanceCounter", "tt_GetSystemTimeAsFileTime", "tt_NtQuerySystemTime",
        "tt_QueryInterruptTime", "tt_QueryUnbiasedInterruptTime", "tt_GetSystemTime", "tt_GetLocalTime",
    ),
    "kernel32_heap.o": ("tt_HeapAlloc", "tt_HeapFree", "tt_HeapSize"),
    "nls.o": ("tt_GetUserDefaultLCID", "tt_GetSystemDefaultLCID", "tt_GetUserDefaultLangID", "tt_GetSystemDefaultLangID", "tt_SetThreadLocale"),
    "user32_input.o": ("tt_GetKeyState", "tt_GetAsyncKeyState", "tt_GetCursorPos", "tt_GetPhysicalCursorPos", "tt_GetClipCursor"),
    "user32_msg.o": ("tt_GetInputState", "tt_IsGUIThread"),
    "xinput.o": ("tt_XInputGetCapabilities", "tt_XInputGetKeystroke"),
    "audio.o": (
        "AudioClient::GetCurrentPadding", "AudioClient::get_buffer", "CaptureClient::GetBuffer",
        "CaptureClient::GetNextPacketSize", "Clock::GetPosition", "Clock2::GetDevicePosition",
    ),
    "audio_pw.o": ("PwStream::wake",),
    "dsound.o": (
        "tt_ds::Buffer::GetCaps", "tt_ds::Buffer::GetFrequency", "tt_ds::Buffer::GetPan",
        "tt_ds::Buffer::GetStatus", "tt_ds::Buffer::GetVolume", "tt_ds::Buffer::SetCurrentPosition",
        "tt_ds::Buffer::SetFrequency", "tt_ds::Buffer::SetPan", "tt_ds::Buffer::SetVolume",
        "tt_ds::Buffer::play_cursor_locked", "tt_ds::Buffer::stop_locked",
    ),
    "dsound_ds.o": (
        "tt_ds::Listener3D::SetAllParameters", "tt_ds::Listener3D::SetDistanceFactor",
        "tt_ds::Listener3D::SetDopplerFactor", "tt_ds::Listener3D::SetRolloffFactor", "tt_ds::Listener3D::SetVelocity",
        "tt_ds::Buffer3D::SetAllParameters", "tt_ds::Buffer3D::SetConeAngles", "tt_ds::Buffer3D::SetConeOrientation",
        "tt_ds::Buffer3D::SetConeOutsideVolume", "tt_ds::Buffer3D::SetMaxDistance", "tt_ds::Buffer3D::SetMinDistance",
        "tt_ds::Buffer3D::SetMode", "tt_ds::Buffer3D::SetVelocity",
    ),
    "dsound_fx.o": (
        "tt_ds::DmoParams::GetParam",
        "tt_ds::FxObj<tt_ds::CompressorCore, tt_ds::DSFXCompressor>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::CompressorCore, tt_ds::DSFXCompressor>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::DistortionCore, tt_ds::DSFXDistortion>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::DistortionCore, tt_ds::DSFXDistortion>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::EchoCore, tt_ds::DSFXEcho>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::EchoCore, tt_ds::DSFXEcho>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::GargleCore, tt_ds::DSFXGargle>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::GargleCore, tt_ds::DSFXGargle>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<false>, tt_ds::DSFXChorus>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<false>, tt_ds::DSFXChorus>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<true>, tt_ds::DSFXChorus>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::ModCore<true>, tt_ds::DSFXChorus>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::ParamEqCore, tt_ds::DSFXParamEq>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::ParamEqCore, tt_ds::DSFXParamEq>::SetAllParameters",
        "tt_ds::FxObj<tt_ds::WavesCore, tt_ds::DSFXWavesReverb>::GetAllParameters",
        "tt_ds::FxObj<tt_ds::WavesCore, tt_ds::DSFXWavesReverb>::SetAllParameters",
        "tt_ds::I3DL2Obj::GetAllParameters", "tt_ds::I3DL2Obj::GetPreset",
        "tt_ds::I3DL2Obj::SetAllParameters", "tt_ds::I3DL2Obj::SetPreset",
    ),
    "xaudio2_voice.o": (
        "tt_xa2::SourceVoice::GetState",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::GetFrequencyRatio",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::SubmitSourceBuffer",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::Stop",
        "tt_xa2::SourceVoiceT<tt_xa2::IXAudio2SourceVoice>::Start",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::GetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SourceVoice>::SetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::GetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2SubmixVoice>::SetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetChannelVolumes",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetOutputFilterParameters",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::GetVolume",
        "tt_xa2::VoiceImpl<tt_xa2::IXAudio2MasteringVoice>::SetVolume",
    ),
    "rtworkq.o": (
        "tt_RtwqCreateAsyncResult", "tt_RtwqPutWorkItem", "tt_RtwqInvokeCallback",
        "tt_RtwqLockWorkQueue", "tt_RtwqUnlockWorkQueue", "tt_rtworkq::AsyncResult::Release",
    ),
    "d3dkmt.o": (
        "tt_D3DKMTGetScanLine", "tt_D3DKMTQueryAdapterInfo", "tt_D3DKMTWaitForVerticalBlankEvent",
        "tt_D3DKMTWaitForVerticalBlankEvent2", "tt_D3DKMTSignalSynchronizationObjectFromCpu",
        "tt_D3DKMTWaitForSynchronizationObjectFromCpu",
    ),
    "ddraw.o": (
        "SurfIface::Release", "SurfIface::GetSurfaceDesc", "SurfIface::GetCaps", "SurfIface::GetPixelFormat",
        "SurfIface::GetFlipStatus", "Tex1Iface::Release", "Tex2Iface::Release", "Palette::Release", "Palette::GetCaps",
        "Device7::Release", "Device7::BeginScene", "Device7::SetViewport", "Device7::GetViewport",
        "Device7::SetMaterial", "Device7::GetMaterial", "Device7::SetTexture", "Device7::GetTexture",
        "tt_AcquireDDThreadLock", "tt_ReleaseDDThreadLock",
    ),
    "amd_ags.o": (
        "tt_ags_is_old", "tt_ags_depth_entry", "tt_ags_uavbegin_entry", "tt_ags_uavend_entry",
        "tt_ags_mdi_entry", "tt_ags_mdii_entry", "tt_ags_mdic_entry", "tt_ags_mdiic_entry",
    ),
    "hid.o": ("pp_valid", "get_bits"),
    "vcruntime.o": ("tt_rt_dynamic_cast_m", "tt_rt_cast_to_void_m"),
    "gdi.o": ("gdi_lock_ms", "gdi_unlock_ms", "gdi_shared_try_enter_ms"),
    "gdi_dc.o": ("dc_fast_publish",),
    "gdi_text.o": ("get_text_metrics_w", "realized_at"),
    "user32_rawinput.o": ("tt_GetRawInputBuffer",),
    "etw.o": ("tt_TraceEvent",),
    "fiber.o": ("tt_SwitchToFiber",),
    "msvcrt.o": (
        "tt_memcmp", "tt_memchr",
        "tt_m_floor", "tt_m_floorf", "tt_m_ceil", "tt_m_ceilf", "tt_m_trunc", "tt_m_truncf",
        "tt_m_round", "tt_m_roundf", "tt_m_nearbyint", "tt_m_nearbyintf", "tt_m_rint", "tt_m_rintf",
        "ucrt_m_floor", "ucrt_m_floorf", "ucrt_m_ceil", "ucrt_m_ceilf",
        "tt_m_sqrt", "tt_m_sqrtf", "tt_m_fabs", "tt_m_fabsf", "tt_m_copysign", "tt_m_copysignf",
        "tt_m_fmin", "tt_m_fminf", "tt_m_fmax", "tt_m_fmaxf",
    ),
    "msvcrt_fenv.o": (
        "tt__clearfp", "tt__fpreset", "tt__statusfp", "tt_feclearexcept", "tt_fegetround",
        "tt_fesetround", "tt_fetestexcept", "ucrt_fegetenv",
        "ucrt_fegetexceptflag", "ucrt_feholdexcept", "ucrt_fesetenv", "ucrt_fesetexceptflag",
    ),
    "msvcrt_str.o": (
        "tt_strlen", "tt_strnlen", "tt_strchr", "tt_strrchr", "tt_strcmp", "tt_strncmp",
        "tt_crt_wcslen", "tt_wcsnlen", "tt_wcscmp", "tt_wcsncmp", "tt_wcschr", "tt_wcsrchr",
        "tt__wcsicmp", "tt__wcsnicmp", "ucrt_strncmp", "tt__atoi64",
        "int tt__stricmp<(crt_dll)0, false>", "int tt__stricmp<(crt_dll)0, true>",
        "int tt__stricmp<(crt_dll)1, false>", "int tt__stricmp<(crt_dll)2, true>",
        "int tt__stricmp_l<(crt_dll)0, false>", "int tt__stricmp_l<(crt_dll)0, true>",
        "int tt__strnicmp<(crt_dll)0, false>", "int tt__strnicmp<(crt_dll)0, true>",
        "int tt__strnicmp<(crt_dll)1, false>", "int tt__strnicmp<(crt_dll)2, true>",
        "int tt__strnicmp_l<(crt_dll)0, false>", "int tt__strnicmp_l<(crt_dll)0, true>",
        "int tolower_<false>", "int tolower_<true>", "int toupper_<false>", "int toupper_<true>",
        "int isalpha_<false>", "int isalpha_<true>", "int isdigit_<false>", "int isdigit_<true>",
        "int isalnum_<false>", "int isalnum_<true>", "int isspace_<false>", "int isspace_<true>",
        "int isupper_<false>", "int isupper_<true>", "int islower_<false>", "int islower_<true>",
        "int isxdigit_<false>", "int isxdigit_<true>", "int ispunct_<false>", "int ispunct_<true>",
        "int isprint_<false>", "int isprint_<true>", "int isgraph_<false>", "int isgraph_<true>",
        "int iscntrl_<false>", "int iscntrl_<true>", "int isblank_<false>", "int isblank_<true>",
        "int isctype_<false>", "int isctype_<true>",
        "int ispunct_l_<false>", "int ispunct_l_<true>", "int isblank_l_<false>", "int isblank_l_<true>",
        "int isctype_l_<false>", "int isctype_l_<true>",
        "tt_crt::tt_isalpha", "tt_crt::tt_isdigit", "tt_crt::tt_isalnum", "tt_crt::tt_isspace",
        "tt_crt::tt_isupper", "tt_crt::tt_islower", "tt_crt::tt_isxdigit",
        "tt_crt::tt_isprint", "tt_crt::tt_isgraph", "tt_crt::tt_iscntrl",
        "int wcsicmp_<(crt_dll)0>", "int wcsicmp_<(crt_dll)1>", "int wcsicmp_<(crt_dll)2>",
        "tt__tolower", "tt__toupper", "tt_abs", "tt_labs", "tt_llabs", "tt__abs64", "tt_div", "tt_ldiv",
        "tt_srand", "tt_rand", "tt_iswascii", "tt___isascii", "tt_wmemset", "tt_wcspbrk", "tt_wcsspn", "tt_wcscspn",
        "tt___p__pctype", "tt___p__pwctype", "tt___pwctype_func",
        "tt_iswspace", "tt_iswdigit", "tt_iswalpha", "tt_crt::tt_iswalnum", "tt_iswupper", "tt_iswlower",
        "tt_iswxdigit", "tt_iswpunct", "tt_iswprint", "tt_crt::tt_iswgraph", "tt_iswcntrl",
        "tt_iswblank", "tt__iswblank_l", "tt___iswcsym", "tt___iswcsymf", "tt_crt::tt_iswctype", "tt_is_wctype",
    ),
    "crt_locale.o": (
        "unsigned short towlower_<false>", "unsigned short towlower_<true>",
        "unsigned short towupper_<false>", "unsigned short towupper_<true>",
        "unsigned short towlower_l_<false>", "unsigned short towlower_l_<true>",
        "unsigned short towupper_l_<false>", "unsigned short towupper_l_<true>",
        "unsigned int setlc_active_func_<false>", "unsigned int setlc_active_func_<true>",
        "unsigned int* unguarded_readlc_active_add_func_<false>",
        "unsigned int* unguarded_readlc_active_add_func_<true>",
    ),
    "msvcrt_extra.o": (
        "int tolower_l_<false>", "int tolower_l_<true>", "int toupper_l_<false>", "int toupper_l_<true>",
    ),
    "ntdll_crt.o": (
        "tt_iswctype", "tt_iswalpha", "tt_iswalnum", "tt_iswgraph", "tt_iswprint",
        "tt_iswdigit", "tt_iswlower", "tt_iswspace", "tt_iswxdigit",
        "tt_isalnum", "tt_isalpha", "tt_iscntrl", "tt_isdigit", "tt_isgraph",
        "tt_islower", "tt_isprint", "tt_ispunct", "tt_isspace", "tt_isupper", "tt_isxdigit",
        "tt_tolower", "tt_toupper", "tt_towlower", "tt_towupper",
        "tt__wcsicmp", "tt__wcsnicmp", "tt__wcslwr", "tt__wcsupr", "tt__wcslwr_s", "tt__wcsupr_s",
        "tt__memicmp", "tt__strnicmp", "tt__stricmp", "tt__strcmpi", "tt__strlwr", "tt__strupr",
        "tt__strnset_s", "tt__strset_s", "tt__wcsnset_s", "tt__wcsset_s",
    ),
}
assert all(set(names) <= set(XMM_ENFORCED.get(obj, ())) for obj, names in NO_REALIGN_ENFORCED.items()), "NO_REALIGN_ENFORCED has names XMM_ENFORCED does not"

# Known pending hot-path symbols that currently spill XMM6-15 or emit a stack
# canary on main. Reported under --strict; move each symbol into XMM_ENFORCED
# as soon as its optimization lands.
XMM_PENDING_BASELINE: Dict[Tuple[str, str], str] = {}


# ---------------------------------------------------------------------------
# Tight, explicit baseline allowlist for known pending items on main
# Keyed by (check_id, relpath, stable_key) -> reason
# ---------------------------------------------------------------------------

SOURCE_BASELINE: Dict[Tuple[str, str, str], str] = {
    # Check 4: Inline asm with `call`
    ("inline-asm-call-clobbers", "include/titania.h", "TT_COLD_CALL"):
        "Verified-safe macro: TT_COLD_FN callee has noinline/cold/used and full caller-saved + memory clobbers",
    ("inline-asm-call-clobbers", "src/vcruntime.cpp", "peek_word"):
        "Verified-safe helper: calls pure-asm tt_peek_word (not guest/C++ code) with explicit memory clobber; intentionally inline to avoid XMM6-15 spills",
    # Check 20: Verified Windows/Wine parity sites where *out MUST remain untouched on E_INVALIDARG
    ("com-outparam-stale-on-fail", "src/audio.cpp", "MMDevice::OpenPropertyStore:out"):
        "Verified Windows/Wine parity: IMMDevice::OpenPropertyStore leaves *ppProperties untouched on invalid stgmAccess (E_INVALIDARG)",
    ("com-outparam-stale-on-fail", "src/dshow_classes.cpp", "AMTimelineImpl::CreateEmptyNode:obj"):
        "Verified Windows/Wine parity: IAMTimeline::CreateEmptyNode leaves *ppObj untouched on an invalid type (E_INVALIDARG; qedit timeline.c)",
    ("com-outparam-stale-on-fail", "src/fusion.cpp", "tt_CreateAssemblyNameObject:ppAssemblyNameObj"):
        "Verified Windows/Wine parity: CreateAssemblyNameObject leaves *ppAssemblyNameObj untouched on E_INVALIDARG (fusion Wine conformance)",
    ("com-outparam-stale-on-fail", "src/fusion.cpp", "tt_CreateAssemblyEnum:pEnum"):
        "Verified Windows/Wine parity: CreateAssemblyEnum leaves *pEnum untouched on E_INVALIDARG (fusion Wine conformance)",
    ("com-outparam-stale-on-fail", "src/p4_com_classes.cpp", "DxDiagContainerObj::GetChildContainer:ppInstance"):
        "Verified Windows/Wine parity: IDxDiagContainer::GetChildContainer leaves *ppInstance untouched on E_INVALIDARG",
    ("com-outparam-stale-on-fail", "src/urlmon.cpp", "tt_CreateAsyncBindCtxEx:ppBC"):
        "Verified Windows/Wine parity: CreateAsyncBindCtxEx leaves *ppBC untouched on E_INVALIDARG (urlmon Wine conformance)",
    ("com-outparam-stale-on-fail", "src/urlmon.cpp", "tt_CreateAsyncBindCtx:ppBC"):
        "Verified Windows/Wine parity: CreateAsyncBindCtx leaves *ppBC untouched on E_INVALIDARG (urlmon Wine conformance)",
    ("com-outparam-stale-on-fail", "src/comdlg.cpp", "DialogBase::GetResult:si"):
        "Verified Windows/Wine parity: IFileDialog::GetResult leaves *ppsi untouched on E_UNEXPECTED before Show (comdlg32 itemdlg.c:616,620)",
    # Check 13: Windows 26100 raises an access violation for a bad result pointer, NULL too (recorded: win-26100-q1440 RUN18 CQ 6;
    # wtest classified.tsv, RtlEncodeRemotePointer); test_fix_kernel_exports_1440 and wave_971 check it
    ("unchecked-winapi-deref", "src/kernel32.cpp", "tt_QueryPerformanceCounter"): "recorded: raises C0000005",
    ("unchecked-winapi-deref", "src/kernel32.cpp", "tt_QueryPerformanceFrequency"): "recorded: raises C0000005",
    ("unchecked-winapi-deref", "src/ntdll_proc_rtl.cpp", "tt_RtlEncodeRemotePointer"): "recorded: raises C0000005",
    ("unchecked-winapi-deref", "src/ntdll_proc_rtl.cpp", "tt_RtlDecodeRemotePointer"): "recorded: raises C0000005",
    # Check 46: the call does what the function is for, only its result is just logged
    ("log-only-work", "src/loader.cpp", "manual_builtin_resolve:r"):
        "builtin_view_fill resolves the slot (fn); only its return value is for the log",
    ("log-only-work", "src/services.cpp", "failure_watch::act:ok"):
        "start_service restarts the service; only whether it worked is for the log",
    ("log-only-work", "src/opengl.cpp", "create_ctx:err"):
        "eglGetError is asked only after a failure, before eglBindAPI replaces the error",
}

# Verified intentional nullptr tombstones in TT_EXPORTS (hiding msvcrt exports from ucrtbase)
EXPORT_TOMBSTONE_ALLOWLIST: Set[Tuple[str, str, str]] = {
    ("src/msvcrt.cpp", "ucrtbase", "__crtCompareStringA"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtLCMapStringA"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtCompareStringW"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtLCMapStringW"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtGetLocaleInfoW"),
    ("src/msvcrt.cpp", "ucrtbase", "__crtGetStringTypeW"),
    # i386-only or msvcrt.dll-only (Wine ucrtbase.spec)
    ("src/msvcrt.cpp", "ucrtbase", "_longjmpex"),
    ("src/msvcrt.cpp", "ucrtbase", "_set_SSE2_enable"),
    ("src/msvcrt.cpp", "ucrtbase", "__p__timezone"),
    ("src/msvcrt.cpp", "ucrtbase", "__p__daylight"),
    ("src/msvcrt.cpp", "ucrtbase", "__p__dstbias"),
    # header-inline in the UCRT, no export (Windows 26100 golden p13.crt.export.*)
    ("src/msvcrt_printf.cpp", "ucrtbase", "_snprintf_s"),
    ("src/msvcrt_printf.cpp", "ucrtbase", "_snwprintf_s"),
    # msvcrt.dll-only (Win11 26100 export tables, win-26100-q1440 run1 and run13 q1440_exports_{x64,x86}.tsv)
    ("src/msvcrt.cpp", "ucrtbase", "_fmode"),
}


# ---------------------------------------------------------------------------
# Text & C/C++ parsing helpers (fast, comment-preserving line numbers)
# ---------------------------------------------------------------------------

_COMMENT_OR_STR_RE = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
    re.DOTALL,
)


def strip_comments_preserve_lines(text: str) -> str:
    """Replace C/C++ comments with spaces while preserving newlines and string literals."""
    def _repl(m: re.Match) -> str:
        s = m.group(0)
        c0 = s[0]
        if c0 == "/":
            if s[1] == "/" or "\n" not in s:
                return " " * len(s)
            return "\n".join(" " * len(p) for p in s.split("\n"))
        return s
    return _COMMENT_OR_STR_RE.sub(_repl, text)


def strip_string_literals_preserve_lines(code: str) -> str:
    """Replace contents inside C/C++ string & char literals with spaces (preserving quotes and newlines)."""
    def _repl(m: re.Match) -> str:
        s = m.group(0)
        if s[0] == "/":
            return s
        q = s[0]
        if "\n" not in s:
            return q + " " * (len(s) - 2) + q
        return q + "\n".join(" " * len(p) for p in s[1:-1].split("\n")) + q
    return _COMMENT_OR_STR_RE.sub(_repl, code)


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


_FUNC_HEADER_RE = re.compile(
    r'^\s*(?:(?:static|inline|extern(?:\s+"[ C]")?|virtual|constexpr|WINAPI|TT_NOSP|'
    r'__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)|\[\[[^\]]*\]\])\s+)*'
    r'(?:[\w:*&<>]+\s+)+[*&]*([A-Za-z_~][\w:~]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:override\s*)?(?:final\s*)?(?:noexcept\s*)?\{',
    re.MULTILINE,
)


def find_enclosing_function(code: str, pos: int) -> Tuple[str, int]:
    """Best-effort lookup of (enclosing_func_name, func_header_start_pos) for `pos`."""
    # Check if inside a #define macro continuation block first
    line_start = code.rfind("\n", 0, pos) + 1
    scan_start = max(0, line_start - 2000)
    lines_before = code[scan_start:pos].splitlines(keepends=True)
    if lines_before:
        # Walk backwards through backslash-continued lines
        idx = len(lines_before) - 1
        while idx > 0 and lines_before[idx - 1].rstrip().endswith("\\"):
            idx -= 1
        m_mac = re.match(r"^\s*#\s*define\s+([A-Za-z_]\w*)", lines_before[idx])
        if m_mac:
            macro_pos = scan_start + sum(len(l) for l in lines_before[:idx])
            return m_mac.group(1), macro_pos

    # Walk backwards to find the nearest top-level / class-level function opening brace
    # whose brace depth wraps `pos`.
    # Fast brace-depth scan from file start up to `pos` is cheap (<1ms per file)
    # when we only record candidates at brace depth 0 or 1 (namespace/class).
    best_name = "<global>"
    best_start = 0
    for m in _FUNC_HEADER_RE.finditer(code, 0, pos + 1):
        name = m.group(1)
        if name in ("if", "for", "while", "switch", "catch", "sizeof", "alignof", "decltype"):
            continue
        # Verify the opening '{' at m.end()-1 has not been closed before `pos`
        brace_pos = m.end() - 1
        depth = 1
        i = brace_pos + 1
        n = min(pos, len(code))
        in_str = ""
        esc = False
        while i < n and depth > 0:
            ch = code[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == in_str:
                    in_str = ""
            else:
                if ch == '"' or ch == "'":
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        if depth > 0:
            best_name = name
            best_start = m.start()
    return best_name, best_start


def extract_function_bodies(code: str, target_names: Set[str]) -> List[Tuple[str, int, str]]:
    """Return [(func_name, start_line, body_text)] for matching functions in `code`."""
    out = []
    for m in _FUNC_HEADER_RE.finditer(code):
        raw_name = m.group(1)
        bare_name = raw_name.split("::")[-1]
        if raw_name not in target_names and bare_name not in target_names:
            continue
        brace_pos = m.end() - 1
        depth = 1
        i = brace_pos + 1
        n = len(code)
        in_str = ""
        esc = False
        while i < n and depth > 0:
            ch = code[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == in_str:
                    in_str = ""
            else:
                if ch == '"' or ch == "'":
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        out.append((raw_name, _line_no(code, m.start()), code[brace_pos:i]))
    return out


def collect_source_files(root: str) -> List[Tuple[str, str]]:
    """Return sorted list of (relpath, abspath) for src/*.{cpp,h,inc} and include/*.h."""
    patterns = [
        os.path.join(root, "src", "*.cpp"),
        os.path.join(root, "src", "*.h"),
        os.path.join(root, "src", "util", "*.h"),
        os.path.join(root, "src", "*.inc"),
        os.path.join(root, "include", "*.h"),
    ]
    files = []
    for pat in patterns:
        for absp in sorted(glob.glob(pat)):
            rel = os.path.relpath(absp, root).replace(os.sep, "/")
            files.append((rel, absp))
    return files


# ---------------------------------------------------------------------------
# Check 1: XMM6-15 spills & stack canaries in compiled x86_64 .o files
# ---------------------------------------------------------------------------

_XMM_SPILL_RE = re.compile(r"\b(?:v?movaps|v?movups|v?movdqa|v?movdqu)\b.*%xmm(?:[6-9]|1[0-5])\b")
_STACK_REALIGN_RE = re.compile(r"\band\s+\$(?:0xfffffffffffffff0|-0x10|-16),\s*%rsp\b")
_INSN_MNEMONIC_RE = re.compile(r"^\s*[0-9a-f]+:\s+(?:(?:rep[a-z]*|lock|cs|ds|es|fs|gs|ss|notrack|bnd|data16|rex\S*)\s+)*([a-z][a-z0-9]*)")
_OBJ_HDR_RE = re.compile(r"^[0-9a-f]+ <(.+)>:$")
_CLONE_SUFFIX_RE = re.compile(r"(?:\[clone [^\]]+\]|\.(?:cold|part|isra|constprop)\b)")


def _is_elf64_x86_64(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            hdr = f.read(20)
        if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
            return False
        ei_class = hdr[4]
        e_machine = struct.unpack_from("<H", hdr, 18)[0]
        return ei_class == 2 and e_machine == 62  # ELFCLASS64, EM_X86_64
    except OSError:
        return False


def _is_elf32_i386(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            hdr = f.read(20)
        if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
            return False
        ei_class = hdr[4]
        e_machine = struct.unpack_from("<H", hdr, 18)[0]
        return ei_class == 1 and e_machine == 3  # ELFCLASS32, EM_386
    except OSError:
        return False


def _obj_dirs(obj_dir: str) -> Tuple[List[str], Optional[str]]:
    """Return existing build dirs to scan ([norm] or [norm, norm+'32']) and optional missing 32-bit dir."""
    norm = os.path.normpath(obj_dir)
    dirs = [norm]
    missing_32: Optional[str] = None
    if not os.path.basename(norm).endswith("32"):
        d32 = norm + "32"
        if os.path.isdir(d32):
            dirs.append(d32)
        else:
            missing_32 = d32
    return dirs, missing_32


def _canonical_sym_name(demangled: str) -> str:
    # Strip leading `(anonymous namespace)::` and ignore `(...)` inside `<...>` template args
    # (e.g. `int tt__controlfp_s<(crt_dll)0>(...)`) so we cut at the parameter list `(`.
    s = demangled.strip()
    if s.startswith("(anonymous namespace)::"):
        s = s[len("(anonymous namespace)::"):]
    depth = 0
    for i, ch in enumerate(s):
        if ch == "<":
            depth += 1
        elif ch == ">" and depth > 0:
            depth -= 1
        elif ch == "(" and depth == 0:
            return s[:i].strip()
    return s


def check_xmm_and_canary(obj_dir: str, explicit_obj: bool, allow_missing: bool = False) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    notes: List[str] = []

    if not os.path.isdir(obj_dir):
        if explicit_obj:
            findings.append(Finding(
                check="xmm-spills-and-canary",
                path=obj_dir,
                line=0,
                key="missing-obj-dir",
                message=f"--obj directory does not exist: {obj_dir}",
            ))
        return findings, notes

    objdump = shutil.which("objdump")
    if not objdump:
        findings.append(Finding(
            check="xmm-spills-and-canary",
            path=obj_dir,
            line=0,
            key="missing-objdump",
            message="objdump not found in PATH",
        ))
        return findings, notes

    all_objs = sorted(set(XMM_ENFORCED.keys()) | {o for o, _ in XMM_PENDING_BASELINE.keys()})
    env = dict(os.environ, LC_ALL="C")
    disassembled_objs = 0
    skipped_i386 = 0

    for obj_name in all_objs:
        obj_path = os.path.join(obj_dir, obj_name)
        if not os.path.isfile(obj_path):
            if explicit_obj:
                notes.append(f"xmm-spills-and-canary: skipped missing {obj_path}")
            continue
        if not _is_elf64_x86_64(obj_path):
            if _is_elf32_i386(obj_path):
                skipped_i386 += 1
            notes.append(f"xmm-spills-and-canary: skipped non-x86_64 object {obj_path}")
            continue

        proc = subprocess.run(
            [objdump, "-dr", "-C", "--no-show-raw-insn", obj_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            env=env,
            check=False,
        )
        if proc.returncode != 0:
            findings.append(Finding(
                check="xmm-spills-and-canary",
                path=obj_path,
                line=0,
                key=f"{obj_name}:objdump-failed",
                message=f"objdump failed on {obj_path}: {proc.stderr.strip()}",
            ))
            continue
        disassembled_objs += 1

        # Parse .text functions -> (xmm_spill_count, has_stack_chk, has_pmovmskb, uncond_realign)
        # Also track standalone TT_COLD_FN functions in .text.unlikely (excluding .cold fragments)
        sym_stats: Dict[str, Tuple[int, bool, bool, bool]] = {}
        cold_sym_stats: Dict[str, Tuple[int, bool, bool, bool]] = {}
        cur_sym: Optional[str] = None
        cur_sec = ""
        spills = 0
        has_chk = False
        has_vec = False
        seen_branch = False
        uncond_realign = False

        def _flush():
            if cur_sym is None or cur_sym.startswith(".L"):
                return
            is_hot_sec = cur_sec == ".text" or (cur_sec.startswith(".text.") and ".unlikely" not in cur_sec and ".cold" not in cur_sec)
            if is_hot_sec:
                if _CLONE_SUFFIX_RE.search(cur_sym):
                    return
                canon = _canonical_sym_name(cur_sym)
                prev = sym_stats.get(canon)
                sym_stats[canon] = (spills, has_chk, has_vec, uncond_realign) if prev is None else (max(prev[0], spills), prev[1] or has_chk, prev[2] and has_vec, prev[3] or uncond_realign)
            elif cur_sec == ".text.unlikely" or cur_sec.startswith(".text.unlikely."):
                if ".cold" in cur_sym or ".part" in cur_sym:
                    return
                canon = _canonical_sym_name(cur_sym)
                prev = cold_sym_stats.get(canon)
                cold_sym_stats[canon] = (spills, has_chk, has_vec, uncond_realign) if prev is None else (max(prev[0], spills), prev[1] or has_chk, prev[2] and has_vec, prev[3] or uncond_realign)

        for line in proc.stdout.splitlines():
            if line.startswith("Disassembly of section "):
                _flush()
                cur_sym = None
                cur_sec = line.split()[-1].rstrip(":")
                continue
            m = _OBJ_HDR_RE.match(line)
            if m:
                _flush()
                cur_sym = m.group(1)
                spills = 0
                has_chk = False
                has_vec = False
                seen_branch = False
                uncond_realign = False
                continue
            if cur_sym is None:
                continue
            if _XMM_SPILL_RE.search(line):
                spills += 1
            if "__stack_chk_fail" in line:
                has_chk = True
            if "pmovmskb" in line:
                has_vec = True
            mi = _INSN_MNEMONIC_RE.match(line)
            if mi:
                if not seen_branch and _STACK_REALIGN_RE.search(line):
                    uncond_realign = True
                mn = mi.group(1)
                if mn.startswith("j") or mn.startswith("ret"):
                    seen_branch = True
        _flush()

        def _lookup(target: str) -> Optional[Tuple[int, bool, bool, bool]]:
            for tbl in (sym_stats, cold_sym_stats):
                if target in tbl:
                    return tbl[target]
                # Fallback: match bare name after namespace if unique
                matches = [v for k, v in tbl.items() if k.split("::")[-1] == target]
                if len(matches) == 1:
                    return matches[0]
            return None

        rel_obj = os.path.join(os.path.basename(os.path.normpath(obj_dir)), obj_name)

        # 1. Enforced symbols
        for sym in XMM_ENFORCED.get(obj_name, ()):
            st = _lookup(sym)
            if st is None:
                if not allow_missing:
                    findings.append(Finding(
                        check="xmm-spills-and-canary",
                        path=rel_obj,
                        line=0,
                        key=f"{obj_name}:{sym}:missing",
                        message=f"enforced hot symbol `{sym}` not found in `{rel_obj}` (renamed, moved, or cloned?)",
                    ))
                continue
            n_spills, chk, vec, realign = st
            if not vec and sym in VECTOR_ENFORCED.get(obj_name, ()):
                findings.append(Finding(
                    check="xmm-spills-and-canary",
                    path=rel_obj,
                    line=0,
                    key=f"{obj_name}:{sym}:vector",
                    message=f"hot WINAPI symbol `{sym}` goes one character at a time (no pmovmskb)",
                ))
            if realign and sym in NO_REALIGN_ENFORCED.get(obj_name, ()):
                findings.append(Finding(
                    check="xmm-spills-and-canary",
                    path=rel_obj,
                    line=0,
                    key=f"{obj_name}:{sym}:realign",
                    message=f"hot WINAPI symbol `{sym}` unconditionally realigns stack at entry (and $-16, %rsp before first branch)",
                ))
            if n_spills > 0 or chk:
                parts = []
                if n_spills > 0:
                    parts.append(f"{n_spills} XMM6-15 spill(s)")
                if chk:
                    parts.append("__stack_chk_fail canary")
                findings.append(Finding(
                    check="xmm-spills-and-canary",
                    path=rel_obj,
                    line=0,
                    key=f"{obj_name}:{sym}",
                    message=f"hot WINAPI symbol `{sym}` regressed: {', '.join(parts)} (must be 0)",
                ))

        # 2. Pending baseline symbols
        for (b_obj, sym), note in XMM_PENDING_BASELINE.items():
            if b_obj != obj_name:
                continue
            st = _lookup(sym)
            if st is None:
                if not allow_missing:
                    notes.append(f"xmm-spills-and-canary: pending baseline symbol `{obj_name}:{sym}` not found in `{rel_obj}` (moved or renamed?)")
                continue
            n_spills, chk, _, _ = st
            if n_spills > 0 or chk:
                parts = []
                if n_spills > 0:
                    parts.append(f"{n_spills} XMM6-15 spill(s)")
                if chk:
                    parts.append("__stack_chk_fail canary")
                findings.append(Finding(
                    check="xmm-spills-and-canary",
                    path=rel_obj,
                    line=0,
                    key=f"{obj_name}:{sym}",
                    message=f"pending hot symbol `{sym}` has {', '.join(parts)}",
                    baselined=True,
                    baseline_note=note,
                ))
            else:
                notes.append(f"xmm-spills-and-canary: `{obj_name}:{sym}` now has 0 spills & 0 canary (ready to promote from baseline to XMM_ENFORCED!)")

    if explicit_obj and disassembled_objs == 0 and not any(f.key.endswith(":objdump-failed") for f in findings):
        if skipped_i386 > 0:
            notes.append(f"xmm-spills-and-canary: skipped i386-only object dir `{obj_dir}` ({skipped_i386} ELF32 objects)")
        else:
            findings.append(Finding(
                check="xmm-spills-and-canary",
                path=obj_dir,
                line=0,
                key="no-x86_64-objs",
                message=f"--obj `{obj_dir}` contained 0 valid x86_64 .o files to inspect",
            ))
    return findings, notes


# ---------------------------------------------------------------------------
# Check 42: string instructions in the 32-bit Vulkan converter
# ---------------------------------------------------------------------------

# the functions that convert; every other `vk32_*` function is looked at too
VK32_CONVERTERS = ("vk32_in_d", "vk32_conv_in", "vk32_conv_out", "vk32_conv_to_win")
_REP_RE = re.compile(r"\brep[nz]* (?:movs|stos)")


def check_vk32_rep(obj_dir: str) -> Tuple[List[Finding], List[str]]:
    check = "vk32-rep-string-op"
    norm = os.path.normpath(obj_dir)
    direct = os.path.join(norm, "vulkan.o")
    if os.path.isfile(direct) and _is_elf32_i386(direct):
        path = direct
    else:
        path = os.path.join(norm + "32", "vulkan.o")
    objdump = shutil.which("objdump")
    if not os.path.isfile(path) or not objdump:
        return [], [f"{check}: skipped, no {path if objdump else 'objdump'}"]
    proc = subprocess.run([objdump, "-d", "-C", "--no-show-raw-insn", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, errors="replace", env=dict(os.environ, LC_ALL="C"), check=False)
    if proc.returncode != 0:
        return [Finding(check, path, 0, "objdump-failed", f"objdump failed on {path}: {proc.stderr.strip()}")], []
    found: Dict[str, int] = {}
    sym = ""
    for line in proc.stdout.splitlines():
        m = _OBJ_HDR_RE.match(line)
        if m:   # a local label (.L12) does not end the function
            if not m.group(1).startswith(".L"):
                sym = _canonical_sym_name(m.group(1))
                if sym.startswith("vk32_"):
                    found.setdefault(sym, 0)
        elif sym in found and _REP_RE.search(line):
            found[sym] += 1
    out = [Finding(check, path, 0, f"{f}:missing", f"`{f}` not found in `{path}` (renamed or inlined?)") for f in VK32_CONVERTERS if f not in found]
    out += [Finding(check, path, 0, f, f"`{f}` has {n} `rep movs`/`rep stos` (use vk32_copy/vk32_clear)") for f, n in sorted(found.items()) if n]
    return out, []


# ---------------------------------------------------------------------------
# Check 49: 0 COMDAT tt_peek_table relocations repo-wide (x86_64 & i386)
# ---------------------------------------------------------------------------

def _scan_comdat_peek_table_obj(path: str) -> Dict[str, int]:
    """Return {comdat_section_name: reloc_count} for any tt_peek_table reloc targeting a GRP_COMDAT section."""
    try:
        with open(path, "rb") as f:
            hdr = f.read(64)
            if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
                return {}
            ei_class = hdr[4]
            if ei_class == 2:  # ELF64
                if len(hdr) < 64:
                    return {}
                e_shoff = struct.unpack_from("<Q", hdr, 40)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", hdr, 58)
            elif ei_class == 1:  # ELF32
                e_shoff = struct.unpack_from("<I", hdr, 32)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", hdr, 46)
            else:
                return {}
            if e_shoff == 0 or e_shentsize == 0:
                return {}
            if e_shnum == 0:
                f.seek(e_shoff)
                sh0 = f.read(e_shentsize)
                if len(sh0) < e_shentsize:
                    return {}
                e_shnum = struct.unpack_from("<Q", sh0, 32)[0] if ei_class == 2 else struct.unpack_from("<I", sh0, 20)[0]
                if e_shnum == 0:
                    return {}
            f.seek(e_shoff)
            sh_raw = f.read(e_shnum * e_shentsize)
            if len(sh_raw) < e_shnum * e_shentsize:
                return {}
            secs = []
            if ei_class == 2:
                for i in range(e_shnum):
                    sh_name, sh_type, _, _, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = struct.unpack_from(
                        "<IIQQQQIIQQ", sh_raw, i * e_shentsize
                    )
                    secs.append((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_info, sh_entsize))
            else:
                for i in range(e_shnum):
                    sh_name, sh_type, _, _, sh_offset, sh_size, sh_link, sh_info, _, sh_entsize = struct.unpack_from(
                        "<IIIIIIIIII", sh_raw, i * e_shentsize
                    )
                    secs.append((sh_name, sh_type, sh_offset, sh_size, sh_link, sh_info, sh_entsize))
            if e_shstrndx == 0xFFFF:
                e_shstrndx = secs[0][4]
            if e_shstrndx >= len(secs):
                return {}
            _, _, shstr_off, shstr_sz, _, _, _ = secs[e_shstrndx]
            f.seek(shstr_off)
            shstr = f.read(shstr_sz)

            def sec_name(idx: int) -> str:
                if idx >= len(secs):
                    return ""
                off = secs[idx][0]
                end = shstr.find(b"\x00", off)
                return shstr[off:end].decode("ascii", "replace") if end >= 0 else ""

            peek_rel_secs = []
            for idx, s in enumerate(secs):
                if s[1] in (4, 9):  # SHT_RELA, SHT_REL
                    target_idx = s[5]
                    if sec_name(target_idx) == "tt_peek_table" or sec_name(idx) in (".rela.tt_peek_table", ".rel.tt_peek_table"):
                        peek_rel_secs.append(s)
            if not peek_rel_secs:
                return {}

            comdat_secs: Set[int] = set()
            shndx_by_symtab: Dict[int, bytes] = {}
            for s in secs:
                if s[1] == 17:  # SHT_GROUP
                    f.seek(s[2])
                    gdata = f.read(s[3])
                    if len(gdata) >= 4 and (struct.unpack_from("<I", gdata, 0)[0] & 1):  # GRP_COMDAT
                        cnt = (len(gdata) - 4) // 4
                        if cnt > 0:
                            comdat_secs.update(struct.unpack_from(f"<{cnt}I", gdata, 4))
                elif s[1] == 18:  # SHT_SYMTAB_SHNDX
                    f.seek(s[2])
                    shndx_by_symtab[s[4]] = f.read(s[3])
            if not comdat_secs:
                return {}

            bad: Dict[str, int] = {}
            for rs in peek_rel_secs:
                symtab_idx = rs[4]
                if symtab_idx >= len(secs):
                    continue
                st = secs[symtab_idx]
                f.seek(st[2])
                sym_raw = f.read(st[3])
                sym_entsz = st[6] or (24 if ei_class == 2 else 16)
                xshndx = shndx_by_symtab.get(symtab_idx)

                f.seek(rs[2])
                rel_raw = f.read(rs[3])
                is_rela = rs[1] == 4
                rent = rs[6] or ((24 if is_rela else 16) if ei_class == 2 else (12 if is_rela else 8))
                nrel = len(rel_raw) // rent
                for ri in range(nrel):
                    ro = ri * rent
                    if ei_class == 2:
                        sym_idx = struct.unpack_from("<Q", rel_raw, ro + 8)[0] >> 32
                        so = sym_idx * sym_entsz
                        if so + 8 > len(sym_raw):
                            continue
                        st_shndx = struct.unpack_from("<H", sym_raw, so + 6)[0]
                    else:
                        sym_idx = struct.unpack_from("<I", rel_raw, ro + 4)[0] >> 8
                        so = sym_idx * sym_entsz
                        if so + 16 > len(sym_raw):
                            continue
                        st_shndx = struct.unpack_from("<H", sym_raw, so + 14)[0]
                    if st_shndx == 0xFFFF and xshndx is not None and (sym_idx + 1) * 4 <= len(xshndx):
                        st_shndx = struct.unpack_from("<I", xshndx, sym_idx * 4)[0]
                    if st_shndx in comdat_secs:
                        sname = sec_name(st_shndx) or f"sec#{st_shndx}"
                        bad[sname] = bad.get(sname, 0) + 1
            return bad
    except OSError:
        return {}


def check_comdat_peek_table(obj_dir: str) -> Tuple[List[Finding], List[str]]:
    check = "comdat-peek-table"
    findings: List[Finding] = []
    notes: List[str] = []
    dirs, missing_32 = _obj_dirs(obj_dir)
    if missing_32:
        notes.append(f"{check}: skipped missing {missing_32}")
    for d in dirs:
        if not os.path.isdir(d):
            continue
        dlabel = os.path.basename(d)
        for obj_path in sorted(glob.glob(os.path.join(d, "*.o"))):
            bad = _scan_comdat_peek_table_obj(obj_path)
            if bad:
                rel = os.path.join(dlabel, os.path.basename(obj_path))
                for sname, cnt in sorted(bad.items()):
                    findings.append(Finding(
                        check=check,
                        path=rel,
                        line=0,
                        key=f"{rel}:{sname}",
                        message=(
                            f"COMDAT section `{sname}` has {cnt} `tt_peek_table` relocation(s) "
                            "(move `tt_peek*`/`tt_poke*` to a non-COMDAT helper or use `tt_probe_peek_copy`/`tt_probe_poke_copy`)"
                        ),
                    ))
    return findings, notes


# ---------------------------------------------------------------------------
# Check 50: Raw syscall / sysenter / int $0x80 instruction ban in .o files
# ---------------------------------------------------------------------------

_RAW_SYSCALL_INSN_RE = re.compile(
    r"^\s*[0-9a-f]+:\s+(?:(?:rep[a-z]*|lock|cs|ds|es|fs|gs|ss|notrack|bnd|"
    r"data16|data32|addr16|addr32|xacquire|xrelease|rex\S*)\s+)*"
    r"(syscall|sysenter|int\s+\$0x80)\b"
)


def _scan_raw_syscall_sections(path: str) -> Tuple[int, List[str]]:
    """Return (ei_class, exec_section_names) containing raw syscall/sysenter/int80 byte opcodes."""
    try:
        with open(path, "rb") as f:
            hdr = f.read(64)
            if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
                return 0, []
            ei_class = hdr[4]
            if ei_class == 2:
                if len(hdr) < 64:
                    return 0, []
                e_shoff = struct.unpack_from("<Q", hdr, 40)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", hdr, 58)
            elif ei_class == 1:
                e_shoff = struct.unpack_from("<I", hdr, 32)[0]
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", hdr, 46)
            else:
                return 0, []
            if not e_shoff or not e_shentsize:
                return ei_class, []
            if e_shnum == 0:
                f.seek(e_shoff)
                sh0 = f.read(e_shentsize)
                if len(sh0) < e_shentsize:
                    return ei_class, []
                e_shnum = struct.unpack_from("<Q", sh0, 32)[0] if ei_class == 2 else struct.unpack_from("<I", sh0, 20)[0]
                if not e_shnum:
                    return ei_class, []
            f.seek(e_shoff)
            sh_raw = f.read(e_shnum * e_shentsize)
            if len(sh_raw) < e_shnum * e_shentsize:
                return ei_class, []
            parsed = []
            for i in range(e_shnum):
                if ei_class == 2:
                    sh_name, sh_type, sh_flags, _, sh_off, sh_sz, sh_link = struct.unpack_from(
                        "<IIQQQQI", sh_raw, i * e_shentsize
                    )
                else:
                    sh_name, sh_type, sh_flags, _, sh_off, sh_sz, sh_link = struct.unpack_from(
                        "<IIIIIII", sh_raw, i * e_shentsize
                    )
                parsed.append((sh_name, sh_type, sh_flags, sh_off, sh_sz, sh_link))
            if e_shstrndx == 0xFFFF:
                e_shstrndx = parsed[0][5]
            if e_shstrndx >= len(parsed):
                return ei_class, []
            _, _, _, soff, ssz, _ = parsed[e_shstrndx]
            f.seek(soff)
            shstr = f.read(ssz)
            secs: List[str] = []
            for sh_name, sh_type, sh_flags, sh_off, sh_sz, _ in parsed:
                if sh_type == 1 and (sh_flags & 4) and sh_sz > 0:  # SHT_PROGBITS & SHF_EXECINSTR
                    f.seek(sh_off)
                    data = f.read(sh_sz)
                    if b"\x0f\x05" in data or b"\x0f\x34" in data or b"\xcd\x80" in data:
                        end = shstr.find(b"\x00", sh_name)
                        if end > sh_name:
                            secs.append(shstr[sh_name:end].decode("ascii", "replace"))
            return ei_class, list(dict.fromkeys(secs))
    except OSError:
        return 0, []


def _is_raw_syscall_allowed(obj_base: str, ei_class: int, demangled: str) -> bool:
    if obj_base == "syscall.o":
        return True
    canon = _canonical_sym_name(demangled)
    if obj_base == "process.o" and canon == "tt_TitaniaStackCallTest":
        return True
    if obj_base == "process_suspend.o" and canon == "tt_TitaniaRegionTest":
        return True
    if obj_base == "seh32.o" and ei_class == 1 and canon == "tt_sig_last_words":
        return True
    return False


def check_raw_syscall_insn(obj_dir: str) -> Tuple[List[Finding], List[str]]:
    check = "raw-syscall-insn"
    findings: List[Finding] = []
    notes: List[str] = []
    objdump = shutil.which("objdump")
    if not objdump:
        return findings, [f"{check}: skipped, no objdump"]
    dirs, missing_32 = _obj_dirs(obj_dir)
    if missing_32:
        notes.append(f"{check}: skipped missing {missing_32}")

    env = dict(os.environ, LC_ALL="C")
    cands: List[Tuple[str, str, str, int, List[str]]] = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        dlabel = os.path.basename(d)
        for obj_path in sorted(glob.glob(os.path.join(d, "*.o"))):
            obj_base = os.path.basename(obj_path)
            if obj_base == "syscall.o":
                continue
            ei_class, secs = _scan_raw_syscall_sections(obj_path)
            if secs:
                cands.append((dlabel, obj_base, obj_path, ei_class, secs))

    if not cands:
        return findings, notes

    def _scan_one(item: Tuple[str, str, str, int, List[str]]) -> List[Tuple[str, str, int, str, str]]:
        dlabel, obj_base, obj_path, ei_class, secs = item
        cmd = [objdump, "-d", "--no-show-raw-insn"]
        for s in dict.fromkeys(secs):
            cmd.extend(["-j", s])
        cmd.append(obj_path)
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace", env=env, check=False)
        if proc.returncode != 0:
            return [(dlabel, obj_base, ei_class, "__objdump_failed__", proc.stderr.strip())]
        cur_fn = ""
        hits: List[Tuple[str, str, int, str, str]] = []
        for line in proc.stdout.splitlines():
            if line.startswith("Disassembly of section "):
                cur_fn = ""
            elif line and line[0] != " ":
                m = _OBJ_HDR_RE.match(line)
                if m and not m.group(1).startswith(".L"):
                    cur_fn = m.group(1)
            elif "syscall" in line or "sysenter" in line or "0x80" in line:
                im = _RAW_SYSCALL_INSN_RE.match(line)
                if im:
                    hits.append((dlabel, obj_base, ei_class, cur_fn, " ".join(im.group(1).split())))
        return hits

    raw_hits: List[Tuple[str, str, int, str, str]] = []
    workers = min(8, os.cpu_count() or 4, len(cands))
    if workers > 1:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for r in ex.map(_scan_one, cands):
                raw_hits.extend(r)
    else:
        for item in cands:
            raw_hits.extend(_scan_one(item))

    if not raw_hits:
        return findings, notes

    mangled = sorted({h[3] for h in raw_hits if h[3].startswith("_Z")})
    dem_map: Dict[str, str] = {}
    cppfilt = shutil.which("c++filt")
    if mangled and cppfilt:
        out = subprocess.run(
            [cppfilt], input="\n".join(mangled) + "\n",
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace", check=False,
        ).stdout.splitlines()
        for src_s, dem_s in zip(mangled, out):
            dem_map[src_s] = dem_s

    seen_keys: Set[Tuple[str, str, str]] = set()
    for dlabel, obj_base, ei_class, fn_sym, insn in raw_hits:
        rel = os.path.join(dlabel, obj_base)
        if fn_sym == "__objdump_failed__":
            findings.append(Finding(
                check=check,
                path=rel,
                line=0,
                key=f"{rel}:objdump-failed",
                message=f"objdump failed on `{rel}`: {insn}",
            ))
            continue
        dem = dem_map.get(fn_sym, fn_sym)
        if _is_raw_syscall_allowed(obj_base, ei_class, dem):
            continue
        canon = _canonical_sym_name(dem) or "<unknown>"
        k = (rel, canon, insn)
        if k in seen_keys:
            continue
        seen_keys.add(k)
        findings.append(Finding(
            check=check,
            path=rel,
            line=0,
            key=f"{rel}:{canon}:{insn}",
            message=(
                f"raw `{insn}` instruction in `{canon}` bypasses SUD / libc wrapper "
                "(route through libc or SUD-exempt `syscall.o`)"
            ),
        ))
    return findings, notes


# ---------------------------------------------------------------------------
# Check 47: a function that asks for its caller is not split, both arches
# ---------------------------------------------------------------------------

_RA_FIRST_RE = re.compile(r"[^;]*\b(?:__builtin_return_address|TT_REG_CALL)\b[^;]*;")
_RA_MACRO_RE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)((?:.*\\\n)*.*)", re.M)
_PART_SYM_RE = re.compile(r"(\w+)(?:\(.*\)(?: const)?)? \[clone \.part\.\d+\]$", re.M)
_ALWAYS_INLINE_HDR_RE = re.compile(r"\b(?:always_inline|TT_AI)\b")


def check_split_return_address(obj_dir: Optional[str], files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    asks = {"__builtin_return_address"}
    seen = 0
    while seen != len(asks):   # (a macro of a macro)
        seen = len(asks)
        word = re.compile(r"\b(?:%s)\b" % "|".join(sorted(asks)))
        for rel, _ in files:
            if any(a in cache.raw(rel) for a in asks):   # (plain text first: the regex over all files took 4.6 s)
                asks |= {m.group(1) for m in _RA_MACRO_RE.finditer(cache.stripped_no_strings(rel)) if word.search(m.group(2))}
    nm = shutil.which("nm") if obj_dir is not None else None
    obj_dirs = _obj_dirs(obj_dir)[0] if obj_dir is not None else []
    findings: List[Finding] = []
    for rel, _ in files:
        if not any(a in cache.raw(rel) for a in asks):
            continue
        code = cache.stripped_no_strings(rel)
        if not rel.endswith(".cpp"):
            # Header / .inc helpers using __builtin_return_address must be always_inline (else an out-of-line copy reports Titania as caller)
            seen_hdr_lines: Set[int] = set()
            for f in cache.functions(rel):
                if not word.search(code, f.body_start, f.body_end):
                    continue
                if _ALWAYS_INLINE_HDR_RE.search(f.hdr):
                    continue
                if "noipa" in f.hdr and _RA_FIRST_RE.match(code, f.body_start + 1):
                    continue
                qual = _qualify_func_name(code, f)
                seen_hdr_lines.add(f.start_line)
                findings.append(Finding(
                    "split-return-address", rel, f.start_line, f"hdr:{qual}",
                    f"header helper `{qual}` asks for its caller without `always_inline` (may emit out-of-line and return Titania's frame)",
                ))
            # Also inspect bare return-type-less constructors/dtors in headers (incl. member initializer lists, e.g. KernelCallback())
            for cm in _ANON_CLASS_RE.finditer(code):
                cname = cm.group(1)
                bopen = cm.end() - 1
                bclose = _extract_balanced_braces(code, bopen)
                cbody = code[bopen:bclose]
                if not word.search(cbody):
                    continue
                flat = _flatten_class_top_level(cbody)
                for km in re.finditer(rf"(~?)\b{re.escape(cname)}\s*\(", flat):
                    p_end = _extract_balanced_parens(flat, km.end() - 1)
                    bm = re.search(r"\{", cbody[p_end:])
                    if not bm or ";" in cbody[p_end:p_end + bm.start()]:
                        continue
                    kopen = p_end + bm.start()
                    kclose = _extract_balanced_braces(cbody, kopen)
                    # Check both member-initializer list (p_end..kopen) and ctor body (kopen..kclose)
                    if not word.search(cbody, p_end, kclose):
                        continue
                    pre_k = flat[flat.rfind(";", 0, km.start()) + 1:km.start()]
                    if _ALWAYS_INLINE_HDR_RE.search(pre_k):
                        continue
                    if "noipa" in pre_k and _RA_FIRST_RE.match(cbody, kopen + 1):
                        continue
                    ln = _line_no(code, bopen + km.start())
                    if ln in seen_hdr_lines:
                        continue
                    seen_hdr_lines.add(ln)
                    mname = f"~{cname}" if km.group(1) else cname
                    findings.append(Finding(
                        "split-return-address", rel, ln, f"hdr:{cname}::{mname}",
                        f"header ctor/dtor `{cname}::{mname}` asks for its caller without `always_inline` (may emit out-of-line and return Titania's frame)",
                    ))
            continue
        if not nm:
            continue
        fns = [f for f in cache.functions(rel) if word.search(code, f.body_start, f.body_end)
               and not _RA_FIRST_RE.match(code, f.body_start + 1)]
        for d in obj_dirs:
            path = os.path.join(d, os.path.basename(rel)[:-4] + ".o")
            if not fns or not os.path.isfile(path):
                continue
            syms = subprocess.run([nm, "-C", path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace", check=False).stdout
            split = set(_PART_SYM_RE.findall(syms))
            for f in fns:
                if f.name.split("::")[-1] in split:
                    findings.append(Finding("split-return-address", rel, f.start_line, f"{os.path.basename(d)}:{f.name}",
                                            f"`{f.name}` asks for its caller and is split in `{path}`: mark it noipa"))
    return findings


# ---------------------------------------------------------------------------
# Check 51: always_inline on tt_unwind_entry RAII wrappers & header tt_peek_table helpers
# ---------------------------------------------------------------------------

_C51_UNWIND_BASE_RE = re.compile(
    r"\b(?:struct|class)\s+([A-Za-z_]\w*)(?:\s+final)?\s*:\s*[^{;]*\b(?:tt_unwind_entry|(?:tt::)?CallEntry|EngineEntry)\b[^{;]*\{"
)
_C51_FRAME_UNWIND_RE = re.compile(r"\b(?:tt_unwind_locks|tt_undos|rec_)\b")


def check_unwind_peek_always_inline(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        has_unwind = ("tt_unwind_entry" in raw or "CallEntry" in raw or "EngineEntry" in raw)
        has_frame = "__builtin_frame_address" in raw
        has_peek = (rel.endswith((".h", ".inc")) and "tt_peek_table" in raw)
        if not (has_unwind or has_frame or has_peek):
            continue
        no_str = cache.stripped_no_strings(rel)

        # (a) Subclasses of tt_unwind_entry must mark user-defined ctors/dtors always_inline
        if has_unwind:
            for cm in _C51_UNWIND_BASE_RE.finditer(no_str):
                cname = cm.group(1)
                bopen = cm.end() - 1
                bclose = _extract_balanced_braces(no_str, bopen)
                cbody = no_str[bopen:bclose]
                flat = _flatten_class_top_level(cbody)
                ctor_dtor_re = re.compile(rf"(~?)\b{re.escape(cname)}\s*\(")
                for mm in ctor_dtor_re.finditer(flat):
                    p_end = _extract_balanced_parens(flat, mm.end() - 1)
                    params = flat[mm.end():p_end - 1]
                    # Skip copy/move ctors (e.g., = delete) and defaulted/deleted declarations
                    tail = flat[p_end:flat.find(";", p_end) if ";" in flat[p_end:] else len(flat)]
                    if re.search(r"=\s*(?:default|delete)\b", tail):
                        continue
                    if not mm.group(1) and re.search(rf"\b{re.escape(cname)}\s*&", params):
                        continue
                    # Must actually be a ctor/dtor (not a type in a member decl)
                    pre = flat[flat.rfind(";", 0, mm.start()) + 1:mm.start()]
                    if re.search(r"\b(?:using|typedef|return|sizeof|alignof|decltype|friend)\b", pre):
                        continue
                    # Check declaration prefix bounded by prior `;` / depth-2 `{` (never bleed from prior sibling member)
                    if _ALWAYS_INLINE_HDR_RE.search(pre):
                        continue
                    kind = "dtor" if mm.group(1) else "ctor"
                    findings.append(Finding(
                        check="unwind-peek-always-inline",
                        path=rel,
                        line=_line_no(no_str, bopen + mm.start()),
                        key=f"{cname}:{kind}",
                        message=(
                            f"`{cname}` inherits `tt_unwind_entry` but its {kind} lacks `always_inline` "
                            "(an out-of-line ctor records its own dead frame address in `tt_unwind_locks`)"
                        ),
                    ))
                    break

        # (b) UnwindUndo-style helpers calling __builtin_frame_address(0) into unwind tables must be always_inline
        if has_frame:
            is_hdr = rel.endswith((".h", ".inc"))
            seen_b_lines: Set[int] = set()
            for fn in cache.functions(rel):
                body = no_str[fn.body_start:fn.body_end]
                if "__builtin_frame_address" not in body:
                    continue
                if not _C51_FRAME_UNWIND_RE.search(body):
                    continue
                if _ALWAYS_INLINE_HDR_RE.search(fn.hdr) or "noinline" in fn.hdr:
                    continue
                qual = _qualify_func_name(no_str, fn)
                if not is_hdr and "::" not in qual:
                    continue
                seen_b_lines.add(fn.start_line)
                findings.append(Finding(
                    check="unwind-peek-always-inline",
                    path=rel,
                    line=fn.start_line,
                    key=f"{qual}:frame_addr",
                    message=(
                        f"`{qual}` records `__builtin_frame_address(0)` in unwind state without `always_inline` "
                        "(an out-of-line call records its own dead stack frame)"
                    ),
                ))
            # Also catch bare return-type-less constructors in headers AND .cpp structs (e.g. `Foo() { ... __builtin_frame_address(0) ... }`)
            for cm in _ANON_CLASS_RE.finditer(no_str):
                cname = cm.group(1)
                bopen = cm.end() - 1
                bclose = _extract_balanced_braces(no_str, bopen)
                cbody = no_str[bopen:bclose]
                if "__builtin_frame_address" not in cbody or not _C51_FRAME_UNWIND_RE.search(cbody):
                    continue
                flat = _flatten_class_top_level(cbody)
                for km in re.finditer(rf"(~?)\b{re.escape(cname)}\s*\(", flat):
                    p_end = _extract_balanced_parens(flat, km.end() - 1)
                    bm = re.search(r"\{", cbody[p_end:])
                    if not bm or ";" in cbody[p_end:p_end + bm.start()]:
                        continue
                    kopen = p_end + bm.start()
                    kclose = _extract_balanced_braces(cbody, kopen)
                    kspan = cbody[p_end:kclose]
                    if "__builtin_frame_address" not in kspan or not _C51_FRAME_UNWIND_RE.search(kspan):
                        continue
                    pre_k = flat[flat.rfind(";", 0, km.start()) + 1:km.start()]
                    if _ALWAYS_INLINE_HDR_RE.search(pre_k) or "noinline" in pre_k:
                        continue
                    ln = _line_no(no_str, bopen + km.start())
                    if ln in seen_b_lines:
                        continue
                    seen_b_lines.add(ln)
                    mname = f"~{cname}" if km.group(1) else cname
                    findings.append(Finding(
                        check="unwind-peek-always-inline",
                        path=rel,
                        line=ln,
                        key=f"{cname}::{mname}:frame_addr",
                        message=(
                            f"`{cname}::{mname}` records `__builtin_frame_address(0)` in unwind state without `always_inline` "
                            "(an out-of-line ctor records its own dead stack frame)"
                        ),
                    ))

        # (c) Header inline functions emitting .pushsection tt_peek_table must be always_inline (unless noinline)
        if has_peek:
            stripped = cache.stripped(rel)
            for fn in cache.functions(rel):
                body = stripped[fn.body_start:fn.body_end]
                if ".pushsection tt_peek_table" not in body:
                    continue
                if _ALWAYS_INLINE_HDR_RE.search(fn.hdr) or "noinline" in fn.hdr:
                    continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="unwind-peek-always-inline",
                    path=rel,
                    line=fn.start_line,
                    key=f"{qual}:peek_table",
                    message=(
                        f"header helper `{qual}` emits `.pushsection tt_peek_table` without `always_inline` "
                        "(add `__attribute__((always_inline))` or move out-of-line into a `.cpp`)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 52: try_vec_grow(v, <const>) delta-vs-total capacity bug
# ---------------------------------------------------------------------------

_C52_GROW_CONST_RE = re.compile(r"\btry_vec_grow\s*\(\s*([^,]+?)\s*,\s*(\d+)[uUlL]*\s*\)")


def _c52_vec_access_re(vec: str) -> re.Pattern:
    """Match member access on `vec` (`v.` or `p->` when vec is `*p`)."""
    v = vec.strip()
    if v.startswith("*"):
        inner = v[1:].strip()
        if inner.startswith("(") and inner.endswith(")"):
            inner = inner[1:-1].strip()
        return re.compile(rf"(?:{re.escape(v)}\s*\.|{re.escape(inner)}\s*->)")
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(v)}\s*\.")


def _c52_in_enclosing_loop(body: str, decl_pos: int, call_pos: int, include_lambda: bool = False) -> bool:
    """True if a `for`/`while`/`do` loop (or lambda when include_lambda) starts between decl_pos and call_pos and encloses call_pos."""
    # Walk braces backward from call_pos to find opening braces enclosing call_pos
    depth = 0
    i = call_pos - 1
    while i > decl_pos:
        ch = body[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                pre = body[max(decl_pos, i - 200):i]
                if re.search(r"\b(?:for|while)\s*\([^{}]*\)\s*$|\bdo\s*$", pre):
                    return True
                if include_lambda and re.search(
                    r"(?<!\[)\[(?!\[)[^;{}]*\]\s*(?:<[^;{}]*>\s*)?(?:\([^;{}]*\)\s*)?"
                    r"(?:(?:mutable|constexpr|consteval|noexcept(?:\s*\([^)]*\))?)\s*)*"
                    r"(?:->\s*[A-Za-z_][\w:*&<>,\s]*)?\s*$",
                    pre,
                ):
                    return True
                # Keep walking outward to outer enclosing blocks
            else:
                depth -= 1
        i -= 1
    return False


def _c52_dominates_block(body: str, start: int, end: int, call_pos: int) -> bool:
    """True if statement at [start, end) is in the same/enclosing block of call_pos (not a closed branch/lambda/paren or braceless if/for/while)."""
    depth = 0
    f_pdepth = 0
    for ch in body[start:call_pos]:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
        elif ch == "(":
            f_pdepth += 1
        elif ch == ")":
            f_pdepth -= 1
            if f_pdepth < 0:
                return False
    pdepth = 0
    i = start - 1
    while i >= 0:
        ch = body[i]
        if ch == ")":
            pdepth += 1
        elif ch == "(":
            if pdepth == 0:
                return False
            pdepth -= 1
        elif pdepth == 0 and ch in ";{}":
            break
        i -= 1
    stmt_pre = re.sub(r"^(?:\s*(?:case\b[^:;{}]*|default|[A-Za-z_]\w*)\s*:(?!:))+", "", body[i + 1:start])
    if re.search(r"&&|\|\||\?", stmt_pre):
        return False
    if re.match(r"^\s*(?:else\b|(?:if|for|while)\s*\()", stmt_pre) and ";" in body[end:call_pos]:
        return False
    return True


def check_try_vec_grow_const(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        if "try_vec_grow" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if "try_vec_grow" not in body:
                continue
            for m in _C52_GROW_CONST_RE.finditer(body):
                vec = m.group(1).strip()
                val = int(m.group(2))
                if val == 0:
                    continue
                pos = m.start()
                acc = _c52_vec_access_re(vec)
                pre = body[:pos]
                after = body[m.end():m.end() + 360]

                # 1. Immediately preceded by .clear() or followed by .clear() BEFORE any push_back/emplace_back/insert
                if re.search(acc.pattern + r"\s*clear\s*\(\s*\)", pre[-260:]):
                    continue
                clr_m = re.search(acc.pattern + r"\s*clear\s*\(\s*\)", after)
                if clr_m:
                    mut_m = re.search(acc.pattern + r"\s*(?:push_back|emplace_back|insert)\s*\(", after)
                    if mut_m is None or clr_m.start() < mut_m.start():
                        continue
                # 2. Indexed element `arr[i]` of a freshly cleared+resized outer vector
                idx_m = re.match(r"^([A-Za-z_][\w.>-]*)\s*\[[^\]]+\]$", vec)
                if idx_m:
                    base_acc = _c52_vec_access_re(idx_m.group(1))
                    if re.search(base_acc.pattern + r"\s*clear\s*\(\s*\)", pre[-320:]):
                        continue
                # 3. Immediately followed by .assign(N, ...) or .resize(N, ...) replacing all contents
                if re.search(acc.pattern + rf"\s*(?:assign|resize)\s*\(\s*{val}[uUlL]*\b", after[:160]):
                    continue
                if re.search(acc.pattern + r"\s*assign\s*\(", after[:140]):
                    continue
                # 4. Guarded by positive .empty() check (never `!v.empty()`) right before try_vec_grow
                emp_m = re.search(r"(!\s*|\bnot\s+)?" + acc.pattern + r"\s*empty\s*\(\s*\)", pre[-180:])
                if emp_m and not emp_m.group(1):
                    continue
                # 5. Guarded by upper-bound size cap (e.g. `if (v.size() >= 10u) return;` before `try_vec_grow(v, 10u)`)
                cap_m = re.search(acc.pattern + r"\s*size\s*\(\s*\)\s*(>=|<=|<)\s*(\d+)[uUlL]*", pre)
                if cap_m:
                    cap_op, cap_n = cap_m.group(1), int(cap_m.group(2))
                    if (cap_op in (">=", "<") and cap_n <= val) or (cap_op == "<=" and cap_n < val):
                        continue

                # 6. Freshly declared local vector / BoxVec / new std::vector / local value struct with no prior mutation & not across a loop
                v_clean = vec.lstrip("*").strip()
                base_ident = v_clean.split(".")[0].split("->")[0].split("[")[0]
                decl_re = re.compile(
                    rf"(?:\bstd::vector\s*<[^;{{}}]+>\s*(?:[A-Za-z_]\w*\s*,\s*)*\b{re.escape(base_ident)}\b|"
                    rf"\b(?:tt::)?BoxVec\s*<[^;{{}}]+>\s+\b{re.escape(base_ident)}\b|"
                    rf"\b{re.escape(base_ident)}\s*=\s*new\s*(?:\(\s*std::nothrow\s*\)\s*)?std::vector\b|"
                    rf"\bauto\s*&\s*{re.escape(base_ident)}\s*=\s*\*\s*([A-Za-z_]\w*))"
                )
                dm = None
                for cand in decl_re.finditer(pre):
                    ref_ptr = cand.group(1)
                    if ref_ptr:
                        # Only accept `auto &v = *p` when `p` was freshly allocated via `new ... std::vector`
                        if not re.search(rf"\b{re.escape(ref_ptr)}\s*=\s*new\s*(?:\(\s*std::nothrow\s*\)\s*)?std::vector\b", pre[:cand.start()]):
                            continue
                    dm = cand
                if dm is None and "." in v_clean and "->" not in v_clean:
                    # Freshly default-constructed local struct owning a vector member (e.g. `LoadedFace lf; try_vec_grow(lf.vidx, 3)`)
                    struct_decl_re = re.compile(
                        rf"(?:^|[;{{}}])\s*(?:struct\s+)?(?!(?:return|else|delete|goto|case|using|typedef|throw|new|if|for|while|switch|do|static|extern|break|continue|const)\b)"
                        rf"[A-Z][A-Za-z0-9_:<>]*\s+{re.escape(base_ident)}\s*(?:=\s*\{{\s*\}}|\{{\s*\}})?;"
                    )
                    for cand in struct_decl_re.finditer(pre):
                        dm = cand
                owner_prefixes: List[str] = []
                if dm is None and "->" in v_clean:
                    # Freshly allocated pointer/smart-pointer owner (e.g. `res.expr.reset(new ...)`, `p = std::make_unique<T>()`, `p = new T()`)
                    owner = v_clean.rsplit("->", 1)[0].strip()
                    if owner:
                        owner_esc = re.escape(owner)
                        owner_prefixes = [p for p in ([owner[:ms.start()].strip() for ms in re.finditer(r"\.|->", owner)] + [owner]) if p]
                        owner_alloc_re = re.compile(
                            rf"(?:(?<![A-Za-z0-9_>.]){owner_esc}\s*"
                            rf"(?:\.\s*reset\s*\(\s*new\b|=\s*(?:new\b|std::make_(?:unique|shared)\s*<))|"
                            rf"\bstd::(?:unique|shared)_ptr\s*<[^;{{}}]+>\s*{owner_esc}\s*\(\s*new\b)"
                        )
                        for cand in owner_alloc_re.finditer(pre):
                            if _c52_dominates_block(body, cand.start(), cand.end(), pos):
                                dm = cand
                if dm is not None:
                    between = body[dm.end():pos]
                    prior_mut = bool(re.search(acc.pattern + r"\s*(?:push_back|emplace_back|insert|resize|assign|swap)\s*\(", between))
                    if not prior_mut and owner_prefixes:
                        pfx_alt = "|".join(re.escape(p) for p in owner_prefixes)
                        prior_mut = bool(re.search(
                            rf"(?<![A-Za-z0-9_>.])(?:(?:{pfx_alt})\s*(?:(?:\.|->)\s*(?:reset|swap)\s*\(|=(?!=))|{re.escape(v_clean)}\s*=(?!=))"
                            rf"|\bswap\s*\([^;{{}}]*?(?<![A-Za-z0-9_>.])(?:{pfx_alt}|{re.escape(v_clean)})(?=\s*[,)])"
                            rf"|\b(?:case\b[^:;{{}}]*:|default\s*:)",
                            between,
                        ))
                    if not prior_mut and not _c52_in_enclosing_loop(body, dm.start(), pos, include_lambda=True):
                        continue

                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="try-vec-grow-const",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + 1 + pos),
                    key=f"{qual}:{vec}",
                    message=(
                        f"in `{qual}`: `try_vec_grow({vec}, {val})` passes a constant capacity on a potentially non-empty vector "
                        f"(`try_vec_grow` takes total capacity, not a delta — pass `{vec}.size() + {val}` or clear first)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 44: the clocks read thousands of times per frame, both arches
# ---------------------------------------------------------------------------

CLOCK_TSC_FUNCTIONS = ("tt_qpc_fast_100ns", "tt_awake_fast_100ns", "tt_QueryPerformanceCounter", "tt_NtQueryPerformanceCounter",
                       "tt_GetTickCount", "tt_GetTickCount64", "tt_timeGetTime")
CLOCK_PAGE_FUNCTIONS = ("tt_GetSystemTime", "tt_GetLocalTime", "tt_GetSystemTimeAsFileTime", "tt_FileTimeToSystemTime")
CLOCK_EXTRA_NODIV: Dict[str, Tuple[str, ...]] = {   # H9A-4: hot clocks outside kernel32.o (0 libgcc 64-bit div on i386)
    "misc.o": ("tt_winmm_timeGetTime",),
    "winmm_timer.o": ("tt_timeGetSystemTime",),
    "user32.o": ("tt_user32::msg_time",),
    "session.o": ("tt_QueryUnbiasedInterruptTimePrecise",),
}
CLOCK_TICK_WRITTEN = ("ticking", "update_lock", "it_last")
_LIBGCC_DIV_RE = re.compile(r"\b__u?(?:div|mod|divmod)[dt]i[34]\b")


def check_hot_clock_path(obj_dir: str, allow_missing: bool = False) -> List[Finding]:
    findings: List[Finding] = []
    if not shutil.which("objdump"):
        return findings

    def dump(path: str, *opts: str) -> List[str]:
        return subprocess.run(["objdump", "-C", *opts, path], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                              errors="replace", env=dict(os.environ, LC_ALL="C"), check=False).stdout.splitlines()

    for d in _obj_dirs(obj_dir)[0]:
        def bad(obj: str, key: str, message: str) -> None:
            rel = os.path.join(os.path.basename(os.path.normpath(d)), obj)
            findings.append(Finding(check="hot-clock-path", path=rel, line=0, key=f"{rel}:{key}", message=message))

        path = os.path.join(d, "kernel32.o")
        if os.path.isfile(path):
            body: Dict[str, str] = {}
            cur = ""
            for line in dump(path, "-dr", "--no-show-raw-insn"):
                m = _OBJ_HDR_RE.match(line)
                if m:
                    cur = _canonical_sym_name(m.group(1))
                elif cur in CLOCK_TSC_FUNCTIONS or cur in CLOCK_PAGE_FUNCTIONS:
                    body[cur] = body.get(cur, "") + line + "\n"
            for fn, text in list(body.items()):   # of two functions with the same code one calls the other
                for m in re.finditer(r"\b(?:call|jmp)\s+[0-9a-f]+ <([^+>]+)>", text):
                    body[fn] += body.get(_canonical_sym_name(m.group(1)), "")
            for fn in CLOCK_TSC_FUNCTIONS + CLOCK_PAGE_FUNCTIONS:
                if fn not in body:
                    if not allow_missing:
                        bad("kernel32.o", f"{fn}:missing", f"clock function `{fn}` not found (renamed or moved?)")
                    continue
                if fn in CLOCK_TSC_FUNCTIONS and "rdtsc" not in body[fn]:
                    bad("kernel32.o", f"{fn}:rdtsc", f"`{fn}` never reads the time stamp counter: every call takes the slow clock")
                if _LIBGCC_DIV_RE.search(body[fn]):
                    bad("kernel32.o", f"{fn}:division", f"`{fn}` calls libgcc's 64-bit division (tt_div64_32, util/muldiv64.h)")
        for extra_obj, extra_fns in CLOCK_EXTRA_NODIV.items():
            epath = os.path.join(d, extra_obj)
            if not os.path.isfile(epath):
                continue
            ebody: Dict[str, str] = {}
            cur = ""
            for line in dump(epath, "-dr", "--no-show-raw-insn"):
                m = _OBJ_HDR_RE.match(line)
                if m:
                    cur = _canonical_sym_name(m.group(1))
                elif cur in extra_fns:
                    ebody[cur] = ebody.get(cur, "") + line + "\n"
            for fn in extra_fns:
                if fn not in ebody:
                    if not allow_missing:
                        bad(extra_obj, f"{fn}:missing", f"clock function `{fn}` not found in `{extra_obj}`")
                    continue
                if _LIBGCC_DIV_RE.search(ebody[fn]):
                    bad(extra_obj, f"{fn}:division", f"`{fn}` calls libgcc's 64-bit division (tt_div64_32, util/muldiv64.h)")
        path = os.path.join(d, "kuser.o")
        if os.path.isfile(path):
            syms: Dict[str, Tuple[str, int, int]] = {}   # the name -> section, address, size
            for line in dump(path, "-t"):
                m = re.match(r"([0-9a-f]+) .{7} (\S+)\s+([0-9a-f]+)\s+(?:\.hidden )?(.+)$", line)
                if m:
                    syms[m.group(4).split("::")[-1]] = (m.group(2), int(m.group(1), 16), int(m.group(3), 16))
            flag = syms.get("tt_kuser_mapped")
            for name in CLOCK_TICK_WRITTEN:
                w = syms.get(name)
                if flag and w and w[0] == flag[0] and w[1] // 64 <= flag[1] // 64 <= (w[1] + max(w[2], 1) - 1) // 64:
                    bad("kuser.o", name, f"`{name}`, written at every tick, shares a cache line with `tt_kuser_mapped`, read by every clock")
    return findings


# ---------------------------------------------------------------------------
# Check 45: system calls for the process and thread id in per-frame files
# ---------------------------------------------------------------------------

_PID_FILES_RE = re.compile(r"src/(?:atom|xwindow|user32\w*)\.cpp$")
_PID_SYSCALL_RE = re.compile(r"\b(getpid\s*\(|gettid\s*\(|SYS_gettid\b)")


def check_pid_tid_syscall(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not _PID_FILES_RE.search(rel):
            continue
        code = cache.stripped_no_strings(rel)
        for m in _PID_SYSCALL_RE.finditer(code):
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="pid-tid-syscall",
                path=rel,
                line=_line_no(code, m.start()),
                key=f"{enclosing}:{m.group(1).rstrip('( ')}",
                message=f"in `{enclosing}`: a system call for an id the process knows (`tt_self_pid()`, `tt_current()->tid`)",
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 2: pthread_cond_timedwait vs CLOCK_MONOTONIC mismatch
# ---------------------------------------------------------------------------

_COND_TIMEDWAIT_RE = re.compile(r"\bpthread_cond_timedwait\s*\(")
_SETCLOCK_MONO_RE = re.compile(r"\bpthread_condattr_setclock\s*\([^)]*CLOCK_MONOTONIC")


def _split_top_level_args(arg_text: str) -> List[str]:
    """Split a C argument list on top-level commas only."""
    args: List[str] = []
    cur: List[str] = []
    depth = 0
    in_str = ""
    esc = False
    for ch in arg_text:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = ""
        else:
            if ch in ('"', "'"):
                in_str = ch
                cur.append(ch)
            elif ch in "([{":
                depth += 1
                cur.append(ch)
            elif ch in ")]}":
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


@dataclass
class _FuncDef:
    name: str
    params: str
    hdr: str
    start_pos: int
    start_line: int
    body_start: int  # index of opening '{'
    body_end: int    # index right after matching '}'


_SKIP_FUNC_NAMES = frozenset((
    "if", "for", "while", "switch", "catch", "sizeof", "alignof", "decltype",
))

_FUNC_DEF_RE = re.compile(
    r'^[ \t]*(?:(?:extern[ \t]+"[ C]"|__attribute__[ \t]*\(\((?:[^()]|\([^()]*\))*\)\)|'
    r'\[\[[^\]]*\]\]|[\w:*&<>]+)(?:[ \t]+(?:\n[ \t]*)?|\n[ \t]*))+[*&]*([A-Za-z_~][\w:~]*)[ \t]*\(([^;{}]*)\)'
    r'(?:[ \t]*(?:const|override|final|noexcept))*\s*\{',
    re.MULTILINE,
)

_ENCLOSING_CLASS_RE = re.compile(
    r'\b(?:struct|class)\s+([A-Za-z_][\w:]*)(?:\s+final)?(?:\s*:[^{;]*)?$'
)


def _enclosing_class_name(no_str: str, pos: int) -> str:
    """Best-effort innermost enclosing struct/class name for `pos` in comment/string-stripped code."""
    depth = 0
    cur = pos
    while cur > 0:
        open_i = no_str.rfind("{", 0, cur)
        if open_i < 0:
            return ""
        close_i = no_str.rfind("}", open_i + 1, cur)
        if close_i >= 0:
            depth += 1
            cur = close_i
        else:
            if depth == 0:
                hdr = no_str[max(0, open_i - 240):open_i]
                cut = max(hdr.rfind(";"), hdr.rfind("{"), hdr.rfind("}"))
                if cut >= 0:
                    hdr = hdr[cut + 1:]
                m = _ENCLOSING_CLASS_RE.search(hdr.strip())
                if m:
                    return m.group(1)
            else:
                depth -= 1
            cur = open_i
    return ""


def _qualify_func_name(no_str: str, fn: _FuncDef) -> str:
    """Return `ClassName::Method` for inline class methods, else `fn.name`."""
    if "::" in fn.name:
        return fn.name
    cls = _enclosing_class_name(no_str, fn.start_pos)
    return f"{cls}::{fn.name}" if cls else fn.name


def strip_comments_and_strings_preserve_lines(text: str) -> str:
    """Single-pass comment + string/char literal stripper preserving newlines."""
    def _repl(m: re.Match) -> str:
        s = m.group(0)
        c0 = s[0]
        if c0 == "/":
            if s[1] == "/" or "\n" not in s:
                return " " * len(s)
            return "\n".join(" " * len(p) for p in s.split("\n"))
        if "\n" not in s:
            return c0 + " " * (len(s) - 2) + c0
        return c0 + "\n".join(" " * len(p) for p in s[1:-1].split("\n")) + c0
    return _COMMENT_OR_STR_RE.sub(_repl, text)


class CodeCache:
    """Lazy raw, comment-stripped, string-stripped, export, and function cache."""

    def __init__(self, files: Sequence[Tuple[str, str]]):
        self._files = list(files)
        self._absp = dict(files)
        self._raw: Dict[str, str] = {}
        self._stripped: Dict[str, str] = {}
        self._no_strings: Dict[str, str] = {}
        self._funcs: Dict[str, List[_FuncDef]] = {}
        self._tt_export_blocks: Optional[List[Tuple[str, str, int, str]]] = None
        self._exported_syms: Optional[Set[str]] = None

    def raw(self, rel: str) -> str:
        s = self._raw.get(rel)
        if s is None:
            with open(self._absp[rel], encoding="utf-8", errors="replace") as fh:
                s = fh.read()
            self._raw[rel] = s
        return s

    def stripped(self, rel: str) -> str:
        s = self._stripped.get(rel)
        if s is None:
            s = strip_comments_preserve_lines(self.raw(rel))
            self._stripped[rel] = s
        return s

    def stripped_no_strings(self, rel: str) -> str:
        s = self._no_strings.get(rel)
        if s is None:
            st = self._stripped.get(rel)
            if st is not None:
                s = strip_string_literals_preserve_lines(st)
            else:
                s = strip_comments_and_strings_preserve_lines(self.raw(rel))
            self._no_strings[rel] = s
        return s

    def functions(self, rel: str) -> List[_FuncDef]:
        fns = self._funcs.get(rel)
        if fns is None:
            no_str = self.stripped_no_strings(rel)
            fns = []
            cur_pos = 0
            cur_line = 1
            for m in _FUNC_DEF_RE.finditer(no_str):
                name = m.group(1)
                if name in _SKIP_FUNC_NAMES:
                    continue
                pos = m.start()
                cur_line += no_str.count("\n", cur_pos, pos)
                cur_pos = pos
                brace_pos = m.end() - 1
                end_pos = _extract_balanced_braces(no_str, brace_pos)
                fns.append(_FuncDef(
                    name=name,
                    params=m.group(2),
                    hdr=m.group(0),
                    start_pos=pos,
                    start_line=cur_line,
                    body_start=brace_pos,
                    body_end=end_pos,
                ))
            self._funcs[rel] = fns
        return fns

    def tt_export_blocks(self) -> List[Tuple[str, str, int, str]]:
        """Return [(rel, dll_lower, start_pos, comment_stripped_block)] for all TT_EXPORTS blocks."""
        if self._tt_export_blocks is None:
            blocks: List[Tuple[str, str, int, str]] = []
            for rel, _ in self._files:
                if not rel.startswith("src/"):
                    continue
                raw = self.raw(rel)
                if "TT_EXPORTS" not in raw:
                    continue
                src_text = self.stripped(rel)
                macros: Optional[Dict[str, str]] = None
                for m in _TT_EXPORTS_START_RE.finditer(src_text):
                    if m.group(1):
                        dll = m.group(1).lower()
                    else:
                        if macros is None:
                            macros = dict(re.findall(r'#\s*define\s+(\w+)\s+"([^"]+)"', src_text))
                        dll = macros.get(m.group(2), "").lower()
                    if dll.endswith(".dll"):
                        dll = dll[:-4]
                    open_p = src_text.find("(", m.start())
                    end_p = _extract_balanced_parens(src_text, open_p)
                    blk = src_text[m.start():end_p]
                    blocks.append((rel, dll, m.start(), blk))
            self._tt_export_blocks = blocks
        return self._tt_export_blocks

    def exported_symbols(self) -> Set[str]:
        if self._exported_syms is None:
            syms: Set[str] = set()
            xre = re.compile(
                r'\bTT_X(?:NT)?\(\s*([A-Za-z_]\w*)\s*\)|'
                r'\{\s*"[^"]+"\s*,\s*(?:\(\s*void\s*\*\s*\)\s*)?&?\s*([A-Za-z_][\w:]*)\s*\}'
            )
            for _, _, _, blk in self.tt_export_blocks():
                for xm in xre.finditer(blk):
                    sym = ("tt_" + xm.group(1)) if xm.group(1) else xm.group(2)
                    if sym not in ("nullptr", "NULL"):
                        syms.add(sym)
                        syms.add(sym.split("::")[-1])
            self._exported_syms = syms
        return self._exported_syms


def check_cond_monotonic(files: Sequence[Tuple[str, str]], cache: CodeCache) -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if rel == "include/titania.h":
            continue  # macro definition `#define pthread_cond_timedwait(c, m, t) tt_cond_wait(c, m, t)`
        if "pthread_cond_timedwait" not in cache.raw(rel):
            continue
        code = cache.stripped(rel)
        if "pthread_cond_timedwait" not in code:
            continue
        file_has_setclock_mono = bool(_SETCLOCK_MONO_RE.search(code))
        for m in _COND_TIMEDWAIT_RE.finditer(code):
            line = _line_no(code, m.start())
            # Skip #define lines
            lstart = code.rfind("\n", 0, m.start()) + 1
            if re.match(r"^\s*#\s*define\b", code[lstart:m.start()]):
                continue
            func_name, func_start = find_enclosing_function(code, m.start())
            # Inspect the enclosing function up to the timedwait call (capped to ~2000 chars back)
            win_start = max(func_start, m.start() - 2000)
            window = code[win_start:m.start()]
            # Extract exact call argument list using balanced parenthesis matching
            call_end = _extract_balanced_parens(code, m.end() - 1)
            inner_args = code[m.end():max(m.end(), call_end - 1)]
            args = _split_top_level_args(inner_args)
            ts_var = ""
            if len(args) >= 3:
                vm = re.search(r"([A-Za-z_]\w*)\s*$", args[2])
                if vm:
                    ts_var = vm.group(1)

            mono_hit = False
            rt_hit = False
            if ts_var:
                mono_hit = bool(re.search(rf"clock_gettime\s*\(\s*CLOCK_MONOTONIC\s*,\s*&?\s*{re.escape(ts_var)}\b", window))
                rt_hit = bool(re.search(rf"clock_gettime\s*\(\s*CLOCK_REALTIME\s*,\s*&?\s*{re.escape(ts_var)}\b", window))
            if not mono_hit and not rt_hit:
                # Fallback: check whether CLOCK_MONOTONIC appears in the local window without CLOCK_REALTIME
                mono_hit = "CLOCK_MONOTONIC" in window and "CLOCK_REALTIME" not in window
                rt_hit = "CLOCK_REALTIME" in window

            if mono_hit or (file_has_setclock_mono and not rt_hit):
                findings.append(Finding(
                    check="cond-monotonic-timedwait",
                    path=rel,
                    line=line,
                    key=func_name,
                    message=(
                        f"in `{func_name}`: `pthread_cond_timedwait` paired with `CLOCK_MONOTONIC` "
                        "(Titania's `tt_cond_wait` ignores condattr clock and waits on `CLOCK_REALTIME`; "
                        "use `pthread_cond_clockwait(..., CLOCK_MONOTONIC, ...)`)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 3: Expensive tt_mem_readable / tt_mem_writable in hot files
# ---------------------------------------------------------------------------

HOT_PROBE_FILES = {
    "src/sync.cpp",
    "src/rtl_sync.cpp",
    "src/user32_rawinput.cpp",
    "src/user32_msg.cpp",
    "src/user32_input.cpp",
    "src/vulkan.cpp",
}
_MEM_PROBE_RE = re.compile(r"\b(tt_mem_readable|tt_mem_writable)\s*\(")


def check_hot_process_vm_probe(files: Sequence[Tuple[str, str]], cache: CodeCache) -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if rel not in HOT_PROBE_FILES:
            continue
        raw = cache.raw(rel)
        if "tt_mem_readable" not in raw and "tt_mem_writable" not in raw:
            continue
        code = cache.stripped(rel)
        for m in _MEM_PROBE_RE.finditer(code):
            fn_called = m.group(1)
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="hot-process-vm-probe",
                path=rel,
                line=line,
                key=f"{enclosing}:{fn_called}",
                message=f"in `{enclosing}`: `{fn_called}` uses process_vm_readv/writev syscall in hot file (use zero-syscall `tt_peek_*`/`tt_probe_*`)",
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 4: Inline __asm__ blocks with `call` missing "memory" or noinline/noipa
# ---------------------------------------------------------------------------

_ASM_START_RE = re.compile(r"\b(?:__asm__|__asm|asm)\s*(?:(?:__volatile__|__volatile|volatile|inline)\s*)*\(")
_ASM_CALL_RE = re.compile(r"\bcall[lq]?\b")
_ASM_ESC_WS_RE = re.compile(r"\\[ntr]")
_ASM_TOPLEVEL_DIRECTIVE_RE = re.compile(r'"\s*\.(?:text|pushsection|globl|macro|section)\b')


def _extract_balanced_parens(text: str, open_idx: int) -> int:
    """Given index of '(', return index right after matching ')'."""
    i = open_idx + 1
    n = len(text)
    depth = 1
    in_str = ""
    esc = False
    while i < n and depth > 0:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = ""
        else:
            if ch == '"' or ch == "'":
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
        i += 1
    return i


def check_inline_asm_call(files: Sequence[Tuple[str, str]], cache: CodeCache) -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        if "asm" not in raw or "call" not in raw:
            continue
        code = cache.stripped(rel)
        for m in _ASM_START_RE.finditer(code):
            end = _extract_balanced_parens(code, m.end() - 1)
            block = code[m.start():end]
            # Extended inline asm inside a function has an unquoted ':' separator
            no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', block)
            if ":" not in no_str:
                continue
            if _ASM_TOPLEVEL_DIRECTIVE_RE.search(block):
                continue
            # Walk carefully to find first unquoted ':' separating asm template from operands/clobbers
            in_str = False
            esc = False
            tmpl_end = len(block)
            for idx, ch in enumerate(block):
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                else:
                    if ch == '"':
                        in_str = True
                    elif ch == ":":
                        tmpl_end = idx
                        break
            template_part = block[:tmpl_end]
            clobber_part = block[tmpl_end:]
            # Normalize C escape sequences (\n, \t, \r) so "\n\tcall" has a word boundary before `call`
            norm_template = _ASM_ESC_WS_RE.sub(" ", template_part)
            if not _ASM_CALL_RE.search(norm_template):
                continue

            line = _line_no(code, m.start())
            enclosing, func_start = find_enclosing_function(code, m.start())
            is_macro = bool(re.match(r"^\s*#\s*define\b", code[func_start:func_start + 32]))
            if is_macro:
                hdr_text = code[func_start:m.start()]
            else:
                # Inspect function header & preceding attribute lines up to '{' without crossing a prior `}` or `;`
                prev_brace = code.rfind("}", 0, func_start)
                prev_semi = code.rfind(";", 0, func_start)
                hdr_floor = max(prev_brace, prev_semi) + 1
                hdr_start = max(hdr_floor, func_start - 400)
                brace_pos = code.find("{", func_start, m.start())
                hdr_end = brace_pos if brace_pos >= 0 else m.start()
                hdr_text = code[hdr_start:hdr_end]
            has_mem = bool(re.search(r'"\s*memory\s*"', clobber_part))
            has_noinline = "noinline" in hdr_text
            has_noipa = "noipa" in hdr_text

            missing = []
            if not has_mem:
                missing.append('"memory" clobber')
            if not has_noinline:
                missing.append("noinline")
            if not has_noipa:
                missing.append("noipa")
            if missing:
                findings.append(Finding(
                    check="inline-asm-call-clobbers",
                    path=rel,
                    line=line,
                    key=enclosing,
                    message=(
                        f"in `{enclosing}`: inline asm `call` missing {', '.join(missing)} "
                        "(add `[[gnu::noinline, gnu::noipa]]` and `\"memory\"` clobber to prevent GCC IPA-modref misoptimization)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 5: Raw WNDPROC pointer equality against builtin tt_def*proc*
# ---------------------------------------------------------------------------

_DEFPROC_CMP_RE = re.compile(
    r"(?:==|!=)\s*(?:\(\s*(?:const\s+)?(?:void\s*\*|WNDPROC)\s*\)\s*)?"
    r"\b(tt_(?:def(?:window|dlg|mdichild)proc_[aw]|Def(?:Window|Dlg|MDIChild)Proc[AW]))\b"
    r"|\b(tt_(?:def(?:window|dlg|mdichild)proc_[aw]|Def(?:Window|Dlg|MDIChild)Proc[AW]))\b\s*(?:==|!=)"
)


def check_raw_wndproc_compare(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if "tt_def" not in raw and "tt_Def" not in raw:
            continue
        code = cache.stripped(rel)
        for m in _DEFPROC_CMP_RE.finditer(code):
            sym = m.group(1) or m.group(2)
            line = _line_no(code, m.start())
            enclosing, func_start = find_enclosing_function(code, m.start())
            # Exempt the thunk-aware classifier itself (user32_xlate.cpp:runtime_takes_unicode)
            # which explicitly falls through to base_defprocs thunk lookup.
            if rel == "src/user32_xlate.cpp" and enclosing.endswith("runtime_takes_unicode"):
                func_slice = code[func_start:min(len(code), m.start() + 1500)]
                if "base_defprocs" in func_slice:
                    continue
            findings.append(Finding(
                check="raw-wndproc-compare",
                path=rel,
                line=line,
                key=f"{enclosing}:{sym}",
                message=f"in `{enclosing}`: raw pointer comparison against `{sym}` without thunk unwrapping",
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 6: sizeof(A) == sizeof(B) type discrimination inside if / if constexpr
# ---------------------------------------------------------------------------

_SIZEOF_EQ_SIZEOF_RE = re.compile(
    r"\bsizeof\s*\(\s*([^)]+?)\s*\)\s*(==|!=)\s*sizeof\s*\(\s*([^)]+?)\s*\)"
)
_IF_PREFIX_RE = re.compile(r"\bif(?:\s+constexpr)?\s*\([^;{}]*$")


_SIZEOF_FAST_RE = re.compile(r"(?:==|!=)\s*sizeof\b")


def check_sizeof_type_discrim(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        if "sizeof" not in raw:
            continue
        # Fast pre-scan before stripping comments
        if not _SIZEOF_FAST_RE.search(raw) or not _SIZEOF_EQ_SIZEOF_RE.search(raw):
            continue
        code = cache.stripped(rel)
        for m in _SIZEOF_EQ_SIZEOF_RE.finditer(code):
            prefix = code[max(0, m.start() - 160):m.start()]
            if not _IF_PREFIX_RE.search(prefix):
                continue
            lhs, op, rhs = m.group(1).strip(), m.group(2), m.group(3).strip()
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="sizeof-type-discrim",
                path=rel,
                line=line,
                key=f"{enclosing}:{lhs}{op}{rhs}",
                message=(
                    f"in `{enclosing}`: `sizeof({lhs}) {op} sizeof({rhs})` in `if`/`if constexpr` "
                    "(distinct structs can share identical sizes — use `std::is_same_v<A, B>`)"
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 7: Hot-path lookups (tt_builtin_lookup / tt_cached_builtin / LoadLibrary) & allocations
# ---------------------------------------------------------------------------

HOT_LOOKUP_FILES = {
    "src/sync.cpp",
    "src/rtl_sync.cpp",
    "src/vulkan.cpp",
}
_HOT_LOOKUP_RE = re.compile(r"\b(tt_builtin_lookup|tt_cached_builtin|LoadLibrary[AW]?|LoadLibraryEx[AW]?|tt_load_library)\s*\(")

# Functions whose bodies must NOT heap-allocate via `new`, local `std::vector<...>`, or `std::function<...>`
NO_ALLOC_FUNCTIONS: Dict[str, Set[str]] = {
    "src/sync.cpp": {
        "tt_WaitOnAddress", "tt_RtlWaitOnAddress", "tt_WakeByAddressSingle", "tt_WakeByAddressAll",
        "tt_AcquireSRWLockExclusive", "tt_ReleaseSRWLockExclusive",
        "tt_AcquireSRWLockShared", "tt_ReleaseSRWLockShared",
        "tt_TryAcquireSRWLockExclusive", "tt_TryAcquireSRWLockShared", "tt_InitializeSRWLock",
        "tt_EnterCriticalSection", "tt_LeaveCriticalSection", "tt_TryEnterCriticalSection",
        "tt_InitializeCriticalSection", "tt_InitializeCriticalSectionAndSpinCount",
        "tt_WaitForSingleObject", "tt_WaitForSingleObjectEx",
        "tt_WaitForMultipleObjects", "tt_WaitForMultipleObjectsEx",
        "wait_core", "tt_SleepConditionVariableSRW", "tt_SleepConditionVariableCS",
        "tt_SetEvent", "tt_ResetEvent", "tt_ReleaseMutex", "tt_ReleaseSemaphore",
    },
    "src/xaudio2.cpp": {
        "adpcm_decode", "run_filter", "Engine::apply_fx", "Engine::mix_to_sends_unlocked",
        "Engine::process_source", "Engine::process_mix", "Engine::process_pass",
    },
    "src/xaudio2_fx.cpp": {
        "Process",
    },
    "src/xaudio2_hrtf.cpp": {
        "Process",
    },
}

# Match heap-allocating `new` (not placement `new (`), `std::function<`, or non-pointer/non-ref local `std::vector<T> name`
_HEAP_NEW_RE = re.compile(r"\bnew\s+(?!\()[A-Za-z_:]")
_STD_FUNCTION_RE = re.compile(r"\bstd::function\s*<")
_LOCAL_VECTOR_RE = re.compile(r"\bstd::vector\s*<[^;{}()<>]+>\s+(?![*&])[A-Za-z_]\w*")


def check_hot_path_alloc_or_lookup(
    files: Sequence[Tuple[str, str]],
    cache: "CodeCache",
    allow_missing: bool = False,
) -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        in_lookup = rel in HOT_LOOKUP_FILES
        targets = NO_ALLOC_FUNCTIONS.get(rel)
        if not in_lookup and not targets:
            continue
        code = cache.stripped(rel)

        # (7a) tt_cached_builtin / LoadLibrary in hot sync / rtl_sync / vulkan files
        if in_lookup:
            for m in _HOT_LOOKUP_RE.finditer(code):
                sym = m.group(1)
                line = _line_no(code, m.start())
                enclosing, _ = find_enclosing_function(code, m.start())
                findings.append(Finding(
                    check="hot-path-alloc-or-lookup",
                    path=rel,
                    line=line,
                    key=f"{enclosing}:{sym}",
                    message=f"in `{enclosing}`: `{sym}` called in hot file `{rel}`",
                ))

        # (7b) Heap allocations in sync.cpp fast paths & XAudio2 DSP audio-thread functions
        if targets:
            code_nostr = cache.stripped_no_strings(rel)
            matched_targets: Set[str] = set()
            for fname, start_line, body in extract_function_bodies(code_nostr, targets):
                if fname in targets:
                    matched_targets.add(fname)
                bare = fname.split("::")[-1]
                if bare in targets:
                    matched_targets.add(bare)
                for pat, label in (
                    (_HEAP_NEW_RE, "operator new"),
                    (_STD_FUNCTION_RE, "std::function"),
                    (_LOCAL_VECTOR_RE, "local std::vector"),
                ):
                    for m in pat.finditer(body):
                        rel_line = start_line + body.count("\n", 0, m.start())
                        findings.append(Finding(
                            check="hot-path-alloc-or-lookup",
                            path=rel,
                            line=rel_line,
                            key=f"{fname}:{label}",
                            message=f"in hot/DSP function `{fname}`: `{label}` allocates on fast/audio path",
                        ))
            if not allow_missing:
                for missing_t in sorted(targets - matched_targets):
                    findings.append(Finding(
                        check="hot-path-alloc-or-lookup",
                        path=rel,
                        line=0,
                        key=f"{missing_t}:missing",
                        message=f"enforced no-alloc target `{missing_t}` not found in `{rel}` (renamed or removed?)",
                    ))
    return findings


# ---------------------------------------------------------------------------
# Check 8: Export table nullptr tombstones & loader_builtin.cpp invariants
# ---------------------------------------------------------------------------

_TT_EXPORTS_START_RE = re.compile(r'\bTT_EXPORTS\s*\(\s*(?:"([^"]+)"|([A-Za-z_]\w*))\s*,')
_NULL_EXPORT_RE = re.compile(r'\{\s*"([^"]+)"\s*,\s*(?:nullptr|NULL|\(\s*void\s*\*\s*\)\s*0|0)\s*\}')


def check_exports_and_loader(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []

    for rel, _ in files:
        if rel == "src/loader_builtin.cpp":
            code = cache.stripped(rel)
            if "tt_check_exports" not in code:
                findings.append(Finding(
                    check="export-table-null-and-loader",
                    path=rel,
                    line=1,
                    key="missing-tt_check_exports",
                    message="src/loader_builtin.cpp missing `tt_check_exports` duplicate-export guard",
                ))
            if "ntdll_has_zw_alias" not in code and 'strncmp(func, "Zw", 2)' not in code:
                findings.append(Finding(
                    check="export-table-null-and-loader",
                    path=rel,
                    line=1,
                    key="missing-zw-synthesis",
                    message="src/loader_builtin.cpp missing ntdll `Zw*` -> `Nt*` alias synthesis",
                ))

    for rel, dll, start_pos, blk in cache.tt_export_blocks():
        if "nullptr" not in blk and "NULL" not in blk and "0" not in blk:
            continue
        src_text = cache.raw(rel)
        for nm in _NULL_EXPORT_RE.finditer(blk):
            exp_name = nm.group(1)
            if (rel, dll, exp_name) in EXPORT_TOMBSTONE_ALLOWLIST:
                continue
            line = _line_no(src_text, start_pos + nm.start())
            findings.append(Finding(
                check="export-table-null-and-loader",
                path=rel,
                line=line,
                key=f"{dll}!{exp_name}",
                message=(
                    f"null function pointer in TT_EXPORTS({dll!r}): `{exp_name}` "
                    "(only explicitly allowlisted tombstones may register nullptr)"
                ),
            ))

    return findings


# ---------------------------------------------------------------------------
# Check 9: No Linux scheduling/priority mutations in Windows priority/MMCSS APIs
# ---------------------------------------------------------------------------

WIN_SCHED_FILES = {
    "src/process_thread.cpp",
    "src/avrt.cpp",
    "src/ntdll.cpp",
    "src/kernel32.cpp",
}
_LINUX_SCHED_SYM_RE = re.compile(
    r"\b(setpriority|sched_setscheduler|sched_setparam|pthread_setschedparam|SYS_ioprio_set|SYS_sched_setattr)\b|"
    r"(?<!\.)(?<!->)\b(nice)\s*\("
)
_RTKIT_METHOD_RE = re.compile(r'"(MakeThreadRealtime(?:WithPID)?|MakeThreadHighPriority(?:WithPID)?)"')


def check_no_win_linux_sched(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if rel not in WIN_SCHED_FILES:
            continue
        raw = cache.raw(rel)
        if not (
            "setpriority" in raw
            or "sched_setscheduler" in raw
            or "sched_setparam" in raw
            or "pthread_setschedparam" in raw
            or "SYS_ioprio_set" in raw
            or "SYS_sched_setattr" in raw
            or "nice(" in raw
            or "MakeThreadRealtime" in raw
            or "MakeThreadHighPriority" in raw
        ):
            continue
        code = cache.stripped(rel)
        nostr = cache.stripped_no_strings(rel)
        for m in _LINUX_SCHED_SYM_RE.finditer(nostr):
            sym = m.group(1) or m.group(2)
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="no-win-linux-sched",
                path=rel,
                line=line,
                key=f"{enclosing}:{sym}",
                message=(
                    f"in `{enclosing}`: `{sym}` alters Linux thread scheduling from a Windows priority/MMCSS API "
                    "(record Windows state only; leave Linux nice/scheduling to host OS / ananicy-cpp / scx_elara)"
                ),
            ))
        for m in _RTKIT_METHOD_RE.finditer(code):
            method = m.group(1)
            line = _line_no(code, m.start())
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="no-win-linux-sched",
                path=rel,
                line=line,
                key=f"{enclosing}:{method}",
                message=(
                    f"in `{enclosing}`: rtkit/portal method `{method}` alters Linux thread scheduling from a Windows priority/MMCSS API "
                    "(record Windows state only; leave Linux nice/scheduling to host OS / ananicy-cpp / scx_elara)"
                ),
            ))
    return findings


_CURL_THREAD_SHARE_RE = re.compile(r"\bCURL_LOCK_DATA_(COOKIE|CONNECT|HSTS)\b")


def check_curl_thread_share(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    """CURLSHOPT_SHARE(3): cookies, connections and HSTS may not be shared between concurrent threads, locks or not."""
    findings: List[Finding] = []
    for rel, _ in files:
        if "CURL_LOCK_DATA_" not in cache.raw(rel):
            continue
        code = cache.stripped(rel)
        for m in _CURL_THREAD_SHARE_RE.finditer(code):
            enclosing, _ = find_enclosing_function(code, m.start())
            findings.append(Finding(
                check="curl-thread-share",
                path=rel,
                line=_line_no(code, m.start()),
                key=f"{enclosing}:{m.group(1)}",
                message=f"in `{enclosing}`: libcurl does not support sharing {m.group(0)} between threads (crashes in 8.11-8.15)",
            ))
    return findings


_UNWIND_MEMBER_RE = re.compile(r"\b(?:tt_unwind_entry|(?:tt::)?CallEntry)\s+(\w+)\s*[\[,;{=]")
# giving back twice is harmless there
_UNWIND_TWICE_OK = {
    ("src/d2d1_effect.cpp", "EffectCycleGuard"),   # cuts a stack back to a fixed depth
    ("src/util/call_refs.h", "CallRefs"),          # its entry does nothing on an ended thread
}


def check_unwind_entry_outlives_undo(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    """An ended thread runs what is listed in tt_unwind_locks when it leaves its no-suspend region."""
    findings: List[Finding] = []
    for rel, _ in files:
        if "tt_unwind_entry" not in cache.raw(rel) and "CallEntry" not in cache.raw(rel):
            continue
        code = cache.stripped_no_strings(rel)
        for cm in _ANON_CLASS_RE.finditer(code):
            name, body = cm.group(1), code[cm.end() - 1:_extract_balanced_braces(code, cm.end() - 1)]
            members = _UNWIND_MEMBER_RE.findall(_flatten_class_top_level(body))
            if not members or (rel, name) in _UNWIND_TWICE_OK:
                continue
            dtor = re.compile(r"~" + name + r"\s*\(\s*\)\s*(?:noexcept\s*)?\{")
            text, base = body, cm.end() - 1
            dm = dtor.search(text)
            if not dm:   # defined outside of the class
                text, base = code, 0
                dm = re.compile(name + r"\s*::\s*" + dtor.pattern).search(text)
            if not dm:
                continue
            what = text[dm.end():_extract_balanced_braces(text, dm.end() - 1) - 1].strip()
            if what and not any(re.search(r"\b" + m + r"\s*\.\s*(?:pop|unlock)\s*\(", what) for m in members):
                findings.append(Finding(
                    check="unwind-entry-outlives-undo",
                    path=rel,
                    line=_line_no(code, base + dm.start()),
                    key=name,
                    message=f"`~{name}` gives back while `{members[0]}` is still listed: an ended thread gives back twice",
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 10: Anonymous-namespace COM / WinRT interfaces (GCC IPA devirt hazard)
# ---------------------------------------------------------------------------

_ANON_NS_RE = re.compile(r"\bnamespace\s*\{")
_HOOK_IF_RE = re.compile(r"\bif\s*\(")


def check_test_hook_number_twice(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    """A merge keeps both sides' `if (op == N) return ...;`: it compiles, and the later one is dead."""
    findings: List[Finding] = []
    for rel, _ in files:
        if "tt_Titania" not in cache.raw(rel):
            continue
        code = cache.stripped_no_strings(rel)
        for fm in re.finditer(r"\btt_Titania\w+(?=\s*\()", code):
            sig = _extract_balanced_parens(code, code.index("(", fm.end()))
            bm = re.compile(r"\s*\{").match(code, sig)
            if not bm:   # a declaration, a call or an export row
                continue
            end = _extract_balanced_braces(code, bm.end() - 1)
            for param in re.findall(r"\b(?:int|UINT|DWORD|ULONG|LONG|unsigned)\s+(\w+)\s*(?=[,)])", code[fm.end():sig]):
                number = re.compile(r"\b" + param + r"\s*==\s*(0[xX][0-9a-fA-F]+|\d+)")
                taken: Dict[int, int] = {}   # number -> line of the branch that returns for it
                pos = bm.end()
                while True:
                    im = _HOOK_IF_RE.search(code, pos, end)
                    upto = im.start() if im else end
                    for nm in number.finditer(code, pos, upto):   # (in no condition of its own: `d = op == 1 ? a : b`)
                        _hook_number_again(findings, rel, code, fm.group(0), nm, taken)
                    if not im:
                        break
                    stop = _extract_balanced_parens(code, im.end() - 1)
                    asked = list(number.finditer(code, im.end(), stop))
                    for nm in asked:
                        _hook_number_again(findings, rel, code, fm.group(0), nm, taken)
                    body = re.compile(r"\s*(\{)?").match(code, stop)
                    if body.group(1):
                        after = _extract_balanced_braces(code, body.end() - 1)
                        returns = re.search(r"\breturn\b[^;]*;\s*\}$", code[body.end() - 1:after])
                    else:
                        after = code.index(";", stop) + 1
                        returns = re.match(r"return\b", code[body.end():])
                    if asked and returns and "&&" not in code[im.end():stop]:
                        for nm in asked:
                            taken.setdefault(int(nm.group(1), 0), _line_no(code, nm.start()))
                        pos = after
                    else:
                        pos = stop
    return findings


def _hook_number_again(findings: List[Finding], rel: str, code: str, func: str, nm: re.Match, taken: Dict[int, int]) -> None:
    n = int(nm.group(1), 0)
    if n in taken:
        findings.append(Finding(
            check="test-hook-number-twice",
            path=rel,
            line=_line_no(code, nm.start()),
            key=f"{func}:{n:#x}" if n > 0xFFFF else f"{func}:{n}",
            message=f"`{func}` has returned for number {nm.group(1)} at line {taken[n]}: this one is never reached, take a free number",
        ))


_ANON_CLASS_RE = re.compile(
    r"\b(?:struct|class)\s+(?:(?:(?:alignas|__attribute__)\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)|\[\[[^\]]*\]\])\s*)*"
    r"([A-Za-z_]\w*)(?:\s+final)?\s*(?::\s*([^{;]*))?\{")
_VIRT_DECL_RE = re.compile(r"\bvirtual\b")
_WINAPI_CALLCONV_RE = re.compile(r"\b(?:WINAPI|__stdcall|STDMETHODCALLTYPE)\b")
_OVERRIDE_KW_RE = re.compile(r"\boverride\b")
_COM_DIRECT_BASE_RE = re.compile(r"\b(?:tt::)?(?:IUnknown|IInspectable|IDispatch|IActivationFactory)\b")
_TT_COM_WRAPPER_RE = re.compile(r"\b(?:tt::)?Com\s*<[^>]*>")


_BRACE_RE = re.compile(r"[{}]")


def _extract_balanced_braces(text: str, open_idx: int) -> int:
    """Given index of '{' in comment/string-stripped code, return index right after matching '}'."""
    close_pos = text.find("}", open_idx + 1)
    if close_pos < 0:
        return len(text)
    next_open = text.find("{", open_idx + 1, close_pos)
    if next_open < 0:
        return close_pos + 1
    depth = 1
    for m in _BRACE_RE.finditer(text, next_open):
        if m.group(0) == "{":
            depth += 1
        else:
            depth -= 1
            if depth == 0:
                return m.end()
    return len(text)


def _flatten_class_top_level(class_body: str) -> str:
    """Keep only depth-1 member declarations of a `{ ... }` class body, preserving exact offsets and newlines."""
    out: List[str] = []
    depth = 0
    for ch in class_body:
        if ch == "{":
            depth += 1
            out.append(";" if depth == 2 else " ")
        elif ch == "}":
            depth -= 1
            out.append(" ")
        elif depth == 1 or ch == "\n":
            out.append(ch)
        else:
            out.append(" ")
    return "".join(out)


def _scan_internal_linkage_com_classes(
    code: str, scope_open: int, scope_body: str, scope_label: str, rel: str
) -> List[Finding]:
    """Scan a brace-delimited internal-linkage scope (anonymous namespace or function body) for COM interfaces."""
    classes: List[Tuple[str, str, int, str]] = []
    cpos = 1
    while cpos < len(scope_body):
        cm = _ANON_CLASS_RE.search(scope_body, cpos)
        if not cm:
            break
        cname = cm.group(1)
        bases = cm.group(2) or ""
        bopen = cm.end() - 1
        bclose = _extract_balanced_braces(scope_body, bopen)
        top_s = _flatten_class_top_level(scope_body[bopen:bclose])
        line = _line_no(code, scope_open + cm.start())
        classes.append((cname, bases, line, top_s))
        cpos = cm.end()

    if not classes:
        return []

    flagged: Dict[str, Tuple[int, str]] = {}
    for cname, bases, line, top_s in classes:
        decls = top_s.split(";")
        has_non_ovr_winapi_virt = False
        has_non_ovr_any_virt = False
        for d in decls:
            if not _VIRT_DECL_RE.search(d):
                continue
            if _OVERRIDE_KW_RE.search(d):
                continue
            # Ignore virtual destructors (~Name)
            if re.search(r"~\s*" + re.escape(cname) + r"\b", d):
                continue
            has_non_ovr_any_virt = True
            if _WINAPI_CALLCONV_RE.search(d):
                has_non_ovr_winapi_virt = True
                break
        bases_no_com = _TT_COM_WRAPPER_RE.sub("", bases)
        has_direct_com_base = bool(_COM_DIRECT_BASE_RE.search(bases_no_com))
        if has_non_ovr_winapi_virt:
            flagged[cname] = (
                line,
                f"COM/WinRT interface `{cname}` declares `virtual ... WINAPI` inside {scope_label} "
                "(move to a named external-linkage namespace to prevent GCC `-O2` IPA devirtualization)",
            )
        elif has_direct_com_base and has_non_ovr_any_virt:
            flagged[cname] = (
                line,
                f"COM/WinRT interface `{cname}` derives from IUnknown/IDispatch/IInspectable and declares `virtual` methods inside {scope_label} "
                "(move to a named external-linkage namespace to prevent GCC `-O2` IPA devirtualization)",
            )

    # Transitive check: empty derived interfaces inheriting from a flagged internal-linkage COM interface
    changed = True
    while changed:
        changed = False
        for cname, bases, line, _ in classes:
            if cname in flagged or not bases:
                continue
            for parent in list(flagged.keys()):
                if re.search(rf"\b{re.escape(parent)}\b", bases):
                    flagged[cname] = (
                        line,
                        f"COM/WinRT interface `{cname}` derives from {scope_label} COM interface `{parent}` "
                        "(move both to a named external-linkage namespace)",
                    )
                    changed = True
                    break

    return [
        Finding(
            check="anon-ns-com-interface",
            path=rel,
            line=line,
            key=cname,
            message=msg,
        )
        for cname, (line, msg) in flagged.items()
    ]


def check_anon_ns_com_interface(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        raw = cache.raw(rel)
        if "struct" not in raw and "class" not in raw:
            continue
        if (
            "virtual" not in raw
            and "IUnknown" not in raw
            and "IInspectable" not in raw
            and "IDispatch" not in raw
            and "IActivationFactory" not in raw
        ):
            continue
        code = cache.stripped_no_strings(rel)
        anon_spans: List[Tuple[int, int]] = []
        if "namespace" in raw:
            pos_ns = 0
            while True:
                nm = _ANON_NS_RE.search(code, pos_ns)
                if not nm:
                    break
                ns_open = nm.end() - 1
                ns_end = _extract_balanced_braces(code, ns_open)
                anon_spans.append((ns_open, ns_end))
                pos_ns = ns_end
                findings.extend(
                    _scan_internal_linkage_com_classes(
                        code, ns_open, code[ns_open:ns_end], "anonymous namespace", rel
                    )
                )

        # Also check function-local struct/class declarations (same internal-linkage IPA devirt hazard)
        for fn in cache.functions(rel):
            if any(lo <= fn.body_start < hi for lo, hi in anon_spans):
                continue
            fn_body = code[fn.body_start:fn.body_end]
            if "struct" not in fn_body and "class" not in fn_body:
                continue
            if "virtual" not in fn_body:
                continue
            findings.extend(
                _scan_internal_linkage_com_classes(
                    code, fn.body_start, fn_body, f"function `{fn.name}`", rel
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Check 11: REFGUID/const GUID & NULL UB in TT_EXPORTS WINAPI & QueryInterface
# ---------------------------------------------------------------------------

_REFGUID_PARAM_RE = re.compile(
    r'\b(?:REFIID|REFGUID|REFCLSID)\b|'
    r'\b(?:const\s+)?(?:(?:::\s*)?(?:GUID|IID|CLSID))\s*(?:const\s*)?&'
)
_REFGUID_PNAME_RE = re.compile(
    r'(?:\b(?:REFIID|REFGUID|REFCLSID)\b|'
    r'\b(?:const\s+)?(?:(?:::\s*)?(?:GUID|IID|CLSID))\s*(?:const\s*)?&)\s*([A-Za-z_]\w*)'
)
_EXPORT_WINAPI_RE = re.compile(r'\b(?:WINAPI|__stdcall|APIENTRY|STDAPI|STDAPICALLTYPE)\b')


@lru_cache(maxsize=512)
def _qi_direct_re(pname: str) -> re.Pattern:
    return re.compile(
        rf'(?:'
        rf'(?<!\.)(?<!->)\b{pname}\s*(?:==|!=)|'
        rf'(?:==|!=)\s*{pname}\b|'
        rf'\b(?:IsEqualGUID|IsEqualIID|IsEqualCLSID|InlineIsEqualGUID|memcmp)\s*\([^;{{}}]*\b{pname}\b|'
        rf'(?<!\.)(?<!->)\b{pname}\s*\.\s*Data[1-4]\b'
        rf')'
    )


def check_refguid_null_ub(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    exp_syms = cache.exported_symbols()

    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if "GUID" not in raw and "IID" not in raw and "CLSID" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            if not _REFGUID_PARAM_RE.search(fn.params):
                continue
            bare = fn.name.split("::")[-1]
            # 11a: TT_EXPORTS-registered WINAPI function taking REFGUID/const GUID &
            if (fn.name in exp_syms or bare in exp_syms) and _EXPORT_WINAPI_RE.search(fn.hdr):
                m_ref = _REFGUID_PARAM_RE.search(fn.params)
                ref_ty = " ".join(m_ref.group(0).split()) if m_ref else "const GUID &"
                findings.append(Finding(
                    check="refguid-null-ub",
                    path=rel,
                    line=fn.start_line,
                    key=f"export:{fn.name}",
                    message=(
                        f"TT_EXPORTS WINAPI `{fn.name}` takes `{ref_ty}` by C++ reference "
                        "(GCC optimizes away NULL checks as UB; accept `const GUID *` instead)"
                    ),
                ))
            # 11b: custom QueryInterface(const GUID &riid, ...) directly comparing/dereferencing riid
            if bare == "QueryInterface":
                pm = _REFGUID_PNAME_RE.search(fn.params)
                if not pm:
                    continue
                pname = pm.group(1)
                body = no_str[fn.body_start:fn.body_end]
                if "tt_refiid_ptr" in body or pname not in body:
                    continue
                if _qi_direct_re(pname).search(body):
                    qual = _qualify_func_name(no_str, fn)
                    findings.append(Finding(
                        check="refguid-null-ub",
                        path=rel,
                        line=fn.start_line,
                        key=f"qi:{qual}",
                        message=(
                            f"custom `QueryInterface` `{qual}` compares/dereferences `{pname}` "
                            f"directly without `tt_refiid_ptr({pname})` (NULL guest riid is UB under GCC -O2)"
                        ),
                    ))
    return findings


# ---------------------------------------------------------------------------
# Check 12: Fake-success stubs returning S_OK/TRUE with unconditional *out = NULL
# ---------------------------------------------------------------------------

_FAKE_OK_WINAPI_RE = re.compile(r'\b(?:WINAPI|__stdcall|STDMETHODCALLTYPE|APIENTRY|STDAPI|STDAPICALLTYPE)\b')
_FAKE_OK_RET_RE = re.compile(r'\breturn\s+(?:S_OK|TRUE)\s*;')
_FAKE_OK_WORK_RE = re.compile(
    r'\b(?:for|while|switch|do|new|delete)\b|->|\+\+|--|[+\-*/%&|^]=|<<=|>>='
)
_FAKE_OK_CALL_RE = re.compile(r'\b([A-Za-z_]\w*)\s*\(')
_FAKE_OK_ASSIGN_RE = re.compile(
    r'(?:^|[;{}])\s*(?:if\s*\([^;{}]*\)\s*)?(\*?\s*[A-Za-z_]\w*(?:\[\d+\])?)\s*=(?!=)\s*([^;]+);'
)
_FAKE_OK_ALL_EQ_RE = re.compile(r'(?<![=!<>+\-*/&|^])=(?!=)')
_FAKE_OK_ALLOWED_CALLS = frozenset((
    "if", "else", "sizeof", "alignof", "decltype", "return", "void",
    "static_cast", "reinterpret_cast", "const_cast",
    "tt_mem_writable", "tt_mem_readable",
    "tt_probe_write", "tt_probe_read",
    "tt_probe_write_u32", "tt_probe_write_u64", "tt_probe_write_ptr",
    "probe_write", "probe_out_ptr", "safe_write_range", "safe_write",
    "tt_set_last_error", "SetLastError",
    "TT_TRACE", "tt_trace", "TT_LOG", "tt_log",
))


def check_fake_ok_null_out(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if ("S_OK" not in raw and "TRUE" not in raw) or ("nullptr" not in raw and "NULL" not in raw):
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            if "*" not in fn.params or not _FAKE_OK_WINAPI_RE.search(fn.hdr):
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if len(body) > 450:
                continue
            if not _FAKE_OK_RET_RE.search(body):
                continue
            if _FAKE_OK_WORK_RE.search(body):
                continue
            if any(cm.group(1) not in _FAKE_OK_ALLOWED_CALLS for cm in _FAKE_OK_CALL_RE.finditer(body)):
                continue
            assigns = list(_FAKE_OK_ASSIGN_RE.finditer(body))
            all_eq = len(_FAKE_OK_ALL_EQ_RE.findall(body))
            if not assigns or len(assigns) != all_eq:
                continue
            null_out_param = ""
            non_zero = False
            for am in assigns:
                lhs = am.group(1).strip()
                rhs = am.group(2).strip()
                if rhs not in ("nullptr", "NULL", "0", "FALSE", "false", "{}"):
                    non_zero = True
                    break
                pm = re.match(r'^\*\s*([A-Za-z_]\w*)$', lhs)
                if pm and rhs in ("nullptr", "NULL") and re.search(
                    rf'\*\s*(?:const\s+|restrict\s+|__restrict\s+)*{pm.group(1)}\b', fn.params
                ):
                    null_out_param = pm.group(1)
            if null_out_param and not non_zero:
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="fake-ok-null-out",
                    path=rel,
                    line=fn.start_line,
                    key=qual,
                    message=(
                        f"fake-success stub `{qual}` unconditionally zeroes `*{null_out_param}` "
                        "and returns `S_OK`/`TRUE` without producing a non-NULL value"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 13: Unchecked pointer dereference in TT_EXPORTS WINAPI functions
# ---------------------------------------------------------------------------

_PTR_TYPEDEF_RE = (
    r'\b(?:const\s+)?(?:'
    r'LP(?:C?(?:STR|WSTR|TSTR|OLESTR|VOID|BYTE|CHAR|WCHAR|CH|WCH|WORD|DWORD|BOOL|INT|UINT|LONG|ULONG|'
    r'RECT|POINT|SIZE|MSG|GUID|CLSID|IID|HANDLE|HWND|HMODULE|SYSTEMTIME|FILETIME|OVERLAPPED|'
    r'SECURITY_ATTRIBUTES|CRITICAL_SECTION|STARTUPINFO[AW]?|PROCESS_INFORMATION|'
    r'WNDCLASS(?:EX)?[AW]?|LOGFONT[AW]?|TEXTMETRIC[AW]?|BITMAPINFO(?:HEADER)?|WAVEFORMATEX|'
    r'PAINTSTRUCT|MEMORYSTATUS(?:EX)?|SYSTEM_INFO|LARGE_INTEGER|ULARGE_INTEGER|'
    r'WIN32_FIND_DATA[AW]?|OSVERSIONINFO[AW]?|BY_HANDLE_FILE_INFORMATION|DCB|COMMTIMEOUTS|'
    r'WSADATA|SOCKADDR|HOSTENT|OFSTRUCT|DEVMODE[AW]?|VARIANT|PROPVARIANT|STGMEDIUM|FORMATETC|'
    r'STATSTG|SAFEARRAY|UNKNOWN|DISPATCH|SIZE_T|THREAD_START_ROUTINE))'
    r'|P(?:C?(?:VOID|BYTE|CHAR|UCHAR|WCHAR|STR|WSTR|TSTR|WORD|DWORD|BOOL|INT|UINT|LONG|ULONG|'
    r'LONGLONG|ULONGLONG|DWORD_PTR|UINT_PTR|SIZE_T|HANDLE|HWND|HMODULE|RECT|POINT|SIZE|MSG|'
    r'GUID|CLSID|IID|LARGE_INTEGER|ULARGE_INTEGER|UNICODE_STRING|ANSI_STRING|'
    r'OBJECT_ATTRIBUTES|IO_STATUS_BLOCK|CLIENT_ID|CONTEXT|EXCEPTION_RECORD|'
    r'RTL_CRITICAL_SECTION|SID|ACL|SECURITY_DESCRIPTOR))'
    r')_?\b'
)
_PTR_PARAM_RE = re.compile(
    rf'(?:\*|{_PTR_TYPEDEF_RE})\s*(?:const\s+|restrict\s+|__restrict\s+)*([A-Za-z_]\w*)\s*(?:,|$)'
)
_CRT_DEREF_SKIP_PREFIXES = ("msvcrt", "vcruntime", "crt_")
_SIZEOF_PREFIX_RE = re.compile(r'\b(?:sizeof|alignof|decltype)\s*\(\s*$')
_UNARY_STAR_KW_RE = re.compile(r'\b(?:return|else|do|delete|throw|co_return|case)$')


_ANY_DEREF_RE = re.compile(
    r'(?<![A-Za-z0-9_)\]])\*\s*([A-Za-z_]\w*)\b|'
    r'\*\s*\([^;{}()]+\*\s*\)\s*([A-Za-z_]\w*)\b|'
    r'(?<!\.)(?<!->)\b([A-Za-z_]\w*)\s*->|'
    r'\b(strlen|wcslen|strcmp|strncmp|stricmp|strcasecmp|_stricmp|'
    r'wcscmp|wcsncmp|strcpy|wcscpy|strcat|wcscat|memcpy|memmove|memcmp|memset)\s*\('
)
_TWO_ARG_DEREF_FUNCS = frozenset((
    "strcmp", "strncmp", "stricmp", "strcasecmp", "_stricmp",
    "wcscmp", "wcsncmp", "strcpy", "wcscpy", "strcat", "wcscat",
    "memcpy", "memmove", "memcmp",
))
_IDENT_ONLY_RE = re.compile(r'^\s*(?:\([^;{}()]*\*\s*\)\s*)*([A-Za-z_]\w*)\s*$')


_GUARD_COND_CALL_START_RE = re.compile(
    r'\b(?:if|while|for|tt_probe_\w+|tt_peek_\w+|tt_safe_\w+|tt_mem_readable|tt_mem_writable|'
    r'probe_\w+|safe_\w+|TT_PROBE_\w+)\s*\('
)
_GUARD_EXPR_ID_RE = re.compile(
    r'(?<!\.)(?<!->)\b([A-Za-z_]\w*)\s*(?:!=|==)\s*(?:nullptr|NULL|0)\b|'
    r'\b(?:nullptr|NULL|0)\s*(?:!=|==)\s*([A-Za-z_]\w*)\b|'
    r'(?:!\s*)?(?<!\.)(?<!->)\b([A-Za-z_]\w*)\s*(?:\?|&&|\|\|)|'
    r'(?<!\.)(?<!->)\b([A-Za-z_]\w*)\s*=(?!=)'
)
_BARE_IDENT_RE = re.compile(r'(?<!\.)(?<!->)\b([A-Za-z_]\w*)\b')


def _is_param_guarded(pre: str, pn: str) -> bool:
    """Return True if pointer parameter `pn` has a NULL/probe/branch/reassignment guard in `pre`."""
    if pn not in pre:
        return False
    for m in _GUARD_COND_CALL_START_RE.finditer(pre):
        open_idx = m.end() - 1
        end_idx = _extract_balanced_parens(pre, open_idx)
        grp = pre[m.end():end_idx - 1] if (end_idx > m.end() and pre[end_idx - 1] == ")") else pre[m.end():end_idx]
        if pn in grp and any(im.group(1) == pn for im in _BARE_IDENT_RE.finditer(grp)):
            return True
    for m in _GUARD_EXPR_ID_RE.finditer(pre):
        if pn in m.groups():
            return True
    return False


def check_unchecked_winapi_deref(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    exp_syms = cache.exported_symbols()

    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        base = os.path.basename(rel)
        if base.startswith(_CRT_DEREF_SKIP_PREFIXES):
            continue
        raw = cache.raw(rel)
        if "WINAPI" not in raw and "__stdcall" not in raw and "STDAPI" not in raw and "APIENTRY" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if (fn.name not in exp_syms and bare not in exp_syms) or not _EXPORT_WINAPI_RE.search(fn.hdr):
                continue
            if "*" not in fn.params and "P" not in fn.params:
                continue
            pnames = [pm.group(1) for pm in _PTR_PARAM_RE.finditer(fn.params)]
            if not pnames:
                continue
            pset = set(pnames)
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            first_deref: Dict[str, Tuple[int, str]] = {}
            for dm in _ANY_DEREF_RE.finditer(body):
                g1, g2, g3, g4 = dm.groups()
                if g1 is not None:
                    if g1 not in pset or g1 in first_deref:
                        continue
                    pre = body[:dm.start()]
                    if _SIZEOF_PREFIX_RE.search(pre):
                        continue
                    sp = pre.rstrip()
                    if sp and (sp[-1].isalnum() or sp[-1] in "_)]") and not _UNARY_STAR_KW_RE.search(sp):
                        continue
                    first_deref[g1] = (dm.start(), dm.group(0).strip())
                elif g2 is not None:
                    if g2 not in pset or g2 in first_deref:
                        continue
                    pre = body[:dm.start()]
                    if _SIZEOF_PREFIX_RE.search(pre):
                        continue
                    first_deref[g2] = (dm.start(), dm.group(0).strip())
                elif g3 is not None:
                    if g3 not in pset or g3 in first_deref:
                        continue
                    first_deref[g3] = (dm.start(), dm.group(0).strip())
                elif g4 is not None:
                    call_end = _extract_balanced_parens(body, dm.end() - 1)
                    inner = body[dm.end():call_end - 1] if call_end > dm.end() else ""
                    args = _split_top_level_args(inner)
                    check_args = args[:2] if g4 in _TWO_ARG_DEREF_FUNCS else args[:1]
                    for arg in check_args:
                        am = _IDENT_ONLY_RE.match(arg)
                        if am:
                            pn = am.group(1)
                            if pn in pset and pn not in first_deref:
                                first_deref[pn] = (dm.start(), f"{g4}({pn}")
                if len(first_deref) == len(pset):
                    break
            if not first_deref:
                continue
            for pn in pnames:
                hit = first_deref.get(pn)
                if not hit:
                    continue
                pos, expr = hit
                if _is_param_guarded(body[:pos], pn):
                    continue
                line = fn.start_line + no_str.count("\n", fn.start_pos, fn.body_start + 1 + pos)
                findings.append(Finding(
                    check="unchecked-winapi-deref",
                    path=rel,
                    line=line,
                    key=fn.name,
                    message=(
                        f"exported WINAPI `{fn.name}` dereferences pointer parameter `{pn}` "
                        f"(`{expr}`) before any NULL/probe guard"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 14: GlobalLock dereference/memcpy without GlobalSize bounds check
# ---------------------------------------------------------------------------

_GLOBALLOCK_RE = re.compile(r'\b(?:(?:tt_)?GlobalLock|(?:tt_)?global_lock)\s*\(')
_GLOBALSIZE_RE = re.compile(r'\b(?:(?:tt_)?GlobalSize|(?:tt_)?global_size)\b')
_GLOBALALLOC_RE = re.compile(r'\b(?:(?:tt_)?Global(?:Re)?Alloc|(?:tt_)?global_(?:re)?alloc)\s*\(')
_GLOBALLOCK_MEMFN_RE = re.compile(
    r'\b(?:memcpy|memmove|memcmp|memset|strcpy|wcscpy|strlen|wcslen)\s*\('
)
_GLOBALLOCK_ASSIGN_RE = re.compile(
    r'(?:^|[;{},(])\s*(?:[\w:*&<> \t]+?\s+)?[*&]*([A-Za-z_]\w*)\s*=(?!=)\s*([^;]+);'
)
_CAST_PREFIX_RE = re.compile(
    r'^(?:\s*(?:\([^;{}()]+\)|(?:static_cast|reinterpret_cast|const_cast)\s*<[^>]+>\s*\()\s*)*'
)


def _globallock_var_derefed(body: str, gm: re.Match) -> bool:
    """Return True if the pointer returned by `gm` (GlobalLock) is dereferenced or passed to mem/str ops."""
    pre = body[:gm.start()]
    cut = max(pre.rfind(";"), pre.rfind("{"), pre.rfind("}"))
    stmt_pre = pre[cut + 1:]
    eqs = list(re.finditer(r'(?<![=!<>])=(?!=)', stmt_pre))
    locked_var = ""
    if eqs:
        lhs_m = re.search(r'\b([A-Za-z_]\w*)\s*$', stmt_pre[:eqs[-1].start()])
        if lhs_m:
            locked_var = lhs_m.group(1)

    if not locked_var:
        call_end = _extract_balanced_parens(body, gm.end() - 1)
        after = body[call_end:].lstrip()
        while after.startswith(")"):
            after = after[1:].lstrip()
        if after.startswith("->") or after.startswith("["):
            return True
        if _GLOBALLOCK_MEMFN_RE.search(stmt_pre) or re.search(
            r'(?<![A-Za-z0-9_)\]])\*\s*(?:\([^;{}()]+\*\s*\)\s*)?$', stmt_pre.rstrip()
        ):
            return True
        return False

    tail = body[gm.end():]
    tracked: Set[str] = {locked_var}
    for am in _GLOBALLOCK_ASSIGN_RE.finditer(tail):
        dst_var, rhs = am.group(1), am.group(2).strip()
        stripped_rhs = _CAST_PREFIX_RE.sub("", rhs).lstrip("(").strip()
        vm = re.match(r'^([A-Za-z_]\w*)\b', stripped_rhs)
        if vm and vm.group(1) in tracked:
            after = stripped_rhs[vm.end():].lstrip()
            if not after.startswith("("):
                tracked.add(dst_var)

    vpat = "|".join(re.escape(v) for v in tracked)
    if re.search(rf'(?<!\.)(?<!->)\b(?:{vpat})\s*(?:->|\[)', tail):
        return True
    if re.search(
        rf'(?:\([^;{{}}()]*\*\s*\)\s*(?:{vpat})\s*\)|'
        rf'(?:static_cast|reinterpret_cast|const_cast)\s*<[^>]+>\s*\(\s*(?:{vpat})\s*\))\s*(?:->|\[)',
        tail,
    ):
        return True
    for dm in re.finditer(
        rf'(?<![A-Za-z0-9_)\]])\*\s*(?:\([^;{{}}()]+\*\s*\)\s*)?(?:{vpat})\b',
        tail,
    ):
        dpre = tail[:dm.start()]
        if _SIZEOF_PREFIX_RE.search(dpre):
            continue
        dsp = dpre.rstrip()
        if dsp and (dsp[-1].isalnum() or dsp[-1] in "_)]") and not _UNARY_STAR_KW_RE.search(dsp):
            continue
        return True
    v_ident_re = re.compile(rf'(?<!\.)(?<!->)\b(?:{vpat})\b')
    for mm in _GLOBALLOCK_MEMFN_RE.finditer(tail):
        cend = _extract_balanced_parens(tail, mm.end() - 1)
        inner = tail[mm.end():cend - 1] if cend > mm.end() else ""
        if v_ident_re.search(inner):
            return True
    return False


def check_globallock_bounds(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        if rel == "src/kernel32_heap.cpp":
            continue
        raw = cache.raw(rel)
        if "GlobalLock" not in raw and "global_lock" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if _GLOBALSIZE_RE.search(body) or _GLOBALALLOC_RE.search(body):
                continue
            for gm in _GLOBALLOCK_RE.finditer(body):
                if _globallock_var_derefed(body, gm):
                    qual = _qualify_func_name(no_str, fn)
                    line = _line_no(no_str, fn.body_start + 1 + gm.start())
                    findings.append(Finding(
                        check="globallock-bounds",
                        path=rel,
                        line=line,
                        key=qual,
                        message=(
                            f"in `{qual}`: `GlobalLock` followed by `memcpy`/struct dereference "
                            "without checking `GlobalSize` in the same function (heap OOB risk)"
                        ),
                    ))
                    break
    return findings


# ---------------------------------------------------------------------------
# Check 15: COM ->Release() / ->AddRef() called while holding a lock
# ---------------------------------------------------------------------------

_LOCK_FAST_RE = re.compile(
    r'\b(?:(?:tt::)?(?:Sysv)?Scoped(?:Lock|RdLock|WrLock)\b|'
    r'pthread_mutex_lock\s*\(|pthread_rwlock_(?:rd|wr)lock\s*\(|'
    r'(?:tt::)?tt_rwlock_(?:rd|wr)lock_(?:ns|sysv)\s*\()'
)
_LOCK_SUBCLASS_RE = re.compile(
    r'\b(?:struct|class)\s+([A-Za-z_]\w*)(?:\s+final)?\s*:\s*[^{;]*\b(?:tt::)?(?:Sysv)?Scoped(?:Lock|RdLock|WrLock)\b'
)
_COM_REF_FAST_RE = re.compile(r'->\s*(?:Release|AddRef)\s*\(\s*\)')
_LOCK_BASE_PREFIX = (
    r'\{|\}|'
    r'\b(?:tt::)?(?:Sysv)?Scoped(?:Lock|RdLock|WrLock)\s+([A-Za-z_]\w*)\s*(?=[({])|'
    r'\b([A-Za-z_]\w*)\s*\.\s*(unlock|lock)\s*\(\s*\)|'
    r'\b(?:pthread_mutex_|pthread_rwlock_|(?:tt::)?tt_rwlock_)(lock|rdlock|wrlock|unlock)(?:_ns|_sysv)?\s*\(|'
)


def _lock_tok_re(payload_pat: str, extra_lock_classes: Tuple[str, ...] = ()) -> re.Pattern:
    if not extra_lock_classes:
        return re.compile(_LOCK_BASE_PREFIX + payload_pat)
    cls_pat = r'(?:(?:tt::)?(?:Sysv)?Scoped(?:Lock|RdLock|WrLock)|' + "|".join(re.escape(c) for c in extra_lock_classes) + r')'
    return re.compile(
        r'\{|\}|'
        rf'\b{cls_pat}\s+([A-Za-z_]\w*)\s*(?=[({{;])|'
        r'\b([A-Za-z_]\w*)\s*\.\s*(unlock|lock)\s*\(\s*\)|'
        r'\b(?:pthread_mutex_|pthread_rwlock_|(?:tt::)?tt_rwlock_)(lock|rdlock|wrlock|unlock)(?:_ns|_sysv)?\s*\(|'
        + payload_pat
    )


def _file_lock_subclasses(no_str: str) -> Tuple[str, ...]:
    if "ScopedLock" not in no_str and "ScopedRdLock" not in no_str and "ScopedWrLock" not in no_str:
        return ()
    return tuple(sorted({m.group(1) for m in _LOCK_SUBCLASS_RE.finditer(no_str)}))


def _has_any_lock_fast(body: str, extra_lock_classes: Tuple[str, ...] = ()) -> bool:
    if _LOCK_FAST_RE.search(body):
        return True
    return any(re.search(rf'\b{re.escape(c)}\s+[A-Za-z_]\w*\s*[({{;]', body) for c in extra_lock_classes)


_LOCK_REF_PAYLOAD = r'([A-Za-z_]\w*(?:\s*\[[^\]]*\])?)\s*->\s*(Release|AddRef)\s*\(\s*\)'
_LOCK_REF_TOK_RE = _lock_tok_re(_LOCK_REF_PAYLOAD)


def _iter_under_lock(body: str, tok_re: re.Pattern):
    """Yield token matches where group(5) fires while holding a ScopedLock/rwlock or mutex."""
    depth = 0
    # Each entry: [decl_depth, var_name, unlocked_at_depth_or_None]
    scoped: List[List[object]] = []
    # Stack of [lock_depth, mutex_arg, unlocked_at_depth_or_None] for nested mutex/rwlock lock/unlock
    mutex_locks: List[List[object]] = []
    for tm in tok_re.finditer(body):
        tok = tm.group(0)
        if tok == "{":
            depth += 1
        elif tok == "}":
            scoped = [s for s in scoped if int(s[0]) < depth]
            for s in scoped:
                if s[2] is not None and int(s[2]) >= depth:
                    s[2] = None
            kept: List[List[object]] = []
            for ml in mutex_locks:
                ld = int(ml[0])
                ud = int(ml[2]) if ml[2] is not None else None
                if ud is not None and ud >= depth:
                    if ld < ud:
                        ml[2] = None
                        kept.append(ml)
                    # else locked and unlocked within this closing block: drop
                else:
                    kept.append(ml)
            mutex_locks = kept
            depth -= 1
        elif tm.group(1):
            scoped.append([depth, tm.group(1), None])
        elif tm.group(2):
            vname, op = tm.group(2), tm.group(3)
            for s in reversed(scoped):
                if s[1] == vname:
                    s[2] = depth if op == "unlock" else None
                    break
        elif tm.group(4):
            rp = body.find(")", tm.end())
            marg = re.sub(r"\s+", "", body[tm.end():rp]) if rp >= tm.end() else ""
            if tm.group(4) in ("lock", "rdlock", "wrlock"):
                found = False
                for ml in reversed(mutex_locks):
                    if ml[1] == marg:
                        ml[2] = None
                        found = True
                        break
                if not found:
                    mutex_locks.append([depth, marg, None])
            else:
                idx_hit = -1
                for idx_ml in range(len(mutex_locks) - 1, -1, -1):
                    if mutex_locks[idx_ml][1] == marg and mutex_locks[idx_ml][2] is None:
                        idx_hit = idx_ml
                        break
                if idx_hit < 0:
                    for idx_ml in range(len(mutex_locks) - 1, -1, -1):
                        if mutex_locks[idx_ml][2] is None:
                            idx_hit = idx_ml
                            break
                if idx_hit >= 0:
                    if int(mutex_locks[idx_hit][0]) >= depth:
                        mutex_locks.pop(idx_hit)
                    else:
                        mutex_locks[idx_hit][2] = depth
        else:
            mutex_held = any(ml[2] is None for ml in mutex_locks)
            if mutex_held or any(s[2] is None for s in scoped):
                yield tm


def check_com_release_under_lock(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if not (
            ("ScopedLock" in raw or "ScopedRdLock" in raw or "ScopedWrLock" in raw
             or "pthread_mutex_lock" in raw or "pthread_rwlock_" in raw or "tt_rwlock_" in raw)
            and ("Release" in raw or "AddRef" in raw)
        ):
            continue
        no_str = cache.stripped_no_strings(rel)
        subs = _file_lock_subclasses(no_str)
        tok_re = _LOCK_REF_TOK_RE if not subs else _lock_tok_re(_LOCK_REF_PAYLOAD, subs)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start:fn.body_end]
            if not (_has_any_lock_fast(body, subs) and _COM_REF_FAST_RE.search(body)):
                continue
            for tm in _iter_under_lock(body, tok_re):
                obj, meth = tm.group(5), tm.group(6)
                if obj == "this" and meth == "AddRef":
                    continue
                qual = _qualify_func_name(no_str, fn)
                line = _line_no(no_str, fn.body_start + tm.start())
                findings.append(Finding(
                    check="com-release-under-lock",
                    path=rel,
                    line=line,
                    key=qual,
                    message=(
                        f"in `{qual}`: COM `{obj}->{meth}()` called while holding lock "
                        "(drop lock before Release/AddRef to prevent re-entrancy deadlocks)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 16: Host glibc towlower/towupper outside CRT/NLS/codepage files
# ---------------------------------------------------------------------------

_HOST_CTYPE_RE = re.compile(r'\b(towlower|towupper)\s*\(')


def _is_crt_or_locale_file(rel: str) -> bool:
    base = os.path.basename(rel)
    return (
        base.startswith("msvcrt_")
        or base == "msvcrt.cpp"
        or base.startswith("crt_")
        or base == "nls.cpp"
        or base.startswith("codepage")
    )


def check_host_ctype_locale(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.startswith("src/") or _is_crt_or_locale_file(rel):
            continue
        raw = cache.raw(rel)
        if "towlower" not in raw and "towupper" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        seen_in_file: Set[Tuple[str, str]] = set()
        for m in _HOST_CTYPE_RE.finditer(no_str):
            sym = m.group(1)
            fn, _ = find_enclosing_function(no_str, m.start())
            if (fn, sym) in seen_in_file:
                continue
            seen_in_file.add((fn, sym))
            findings.append(Finding(
                check="host-ctype-locale",
                path=rel,
                line=_line_no(no_str, m.start()),
                key=f"{fn}:{sym}",
                message=(
                    f"in `{fn}`: host glibc `{sym}()` depends on host LC_CTYPE locale "
                    "(use `tt_upcase16_hot` / `tt_downcase16_hot` for Windows UTF-16 case folding)"
                ),
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 17: memfd_create/shm_open + ftruncate without tt_fd_fill/posix_fallocate
# ---------------------------------------------------------------------------

_SHM_CREATE_RE = re.compile(r'\b(?:memfd_create|shm_open)\s*\(')
_FTRUNCATE_RE = re.compile(r'\bftruncate\s*\(')
_FD_FILL_RE = re.compile(r'\b(?:tt_fd_fill|posix_fallocate)\s*\(')


def check_ftruncate_mmap_sigbus(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if ("memfd_create" not in raw and "shm_open" not in raw) or "ftruncate" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if _SHM_CREATE_RE.search(body) and _FTRUNCATE_RE.search(body) and not _FD_FILL_RE.search(body):
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="ftruncate-mmap-sigbus",
                    path=rel,
                    line=fn.start_line,
                    key=qual,
                    message=(
                        f"in `{qual}`: `memfd_create`/`shm_open` paired with `ftruncate` without "
                        "`tt_fd_fill`/`posix_fallocate` (can SIGBUS when tmpfs is full)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 18: Braceless `#ifdef __cplusplus / extern "C" / #endif` trap
# ---------------------------------------------------------------------------

_EXTERN_C_BRACELESS_RE = re.compile(
    r'#\s*(?:ifdef\s+__cplusplus|if\s+defined\s*\(\s*__cplusplus\s*\))\s*\n'
    r'\s*extern\s+"C"\s*\n'
    r'\s*#\s*endif\b[^\n]*\n'
)
_DECL_NAME_RE = re.compile(
    r'([A-Za-z_]\w*)\s*\((?:[^()]|\([^()]*\))*\)\s*(?:__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)\s*)*;\s*$'
)


def check_extern_c_braceless_trap(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".h", ".hpp", ".inc", ".cpp")):
            continue
        raw = cache.raw(rel)
        if 'extern "C"' not in raw:
            continue
        code = cache.stripped(rel)
        for m in _EXTERN_C_BRACELESS_RE.finditer(code):
            tail = code[m.end():]
            decls: List[str] = []
            buf = ""
            for line in tail.splitlines():
                s = line.strip()
                if not s:
                    if decls or buf:
                        break
                    continue
                if s.startswith("#") or "{" in s or "}" in s:
                    break
                if not buf and (
                    re.match(r'^(?:typedef|using|namespace|template)\b', s)
                    or (re.match(r'^(?:struct|class|enum|union)\b', s) and "(" not in s)
                ):
                    break
                buf = (buf + " " + s).strip()
                if ";" in buf:
                    parts = buf.split(";")
                    buf = parts[-1].strip()
                    broke = False
                    for part in parts[:-1]:
                        p = part.strip()
                        if not p:
                            continue
                        dm = _DECL_NAME_RE.search(p + ";")
                        if dm:
                            decls.append(dm.group(1))
                        else:
                            broke = True
                            break
                    if broke:
                        break
            if len(decls) >= 2:
                findings.append(Finding(
                    check="extern-c-braceless-trap",
                    path=rel,
                    line=_line_no(code, m.start()),
                    key=decls[1],
                    message=(
                        f'braceless `#ifdef __cplusplus / extern "C" / #endif` followed by '
                        f'{len(decls)} consecutive declarations (`{decls[0]}`, `{decls[1]}`, ...): '
                        f'`{decls[1]}` silently loses `extern "C"` linkage (use `extern "C" {{ ... }}`)'
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 19: Cross-thread WndProc deadlock hazards (send_message / call_wndproc)
# ---------------------------------------------------------------------------

_C19_NOTIFY_SYMS = frozenset((
    "WM_CAPTURECHANGED", "WM_KILLFOCUS", "WM_SETFOCUS", "WM_IME_SETCONTEXT",
    "WM_PARENTNOTIFY", "WM_ACTIVATEAPP", "WM_NCACTIVATE", "WM_CHILDACTIVATE",
))
_C19_NOTIFY_NUMS = frozenset((
    0x0215,  # WM_CAPTURECHANGED
    0x0008,  # WM_KILLFOCUS
    0x0007,  # WM_SETFOCUS
    0x0281,  # WM_IME_SETCONTEXT
    0x0210,  # WM_PARENTNOTIFY
    0x001C,  # WM_ACTIVATEAPP
    0x0086,  # WM_NCACTIVATE
    0x0022,  # WM_CHILDACTIVATE
))
_C19_SEND_CALL_RE = re.compile(r'\b(send_message|tt_SendMessageW|tt_SendMessageA)\s*\(')
_C19_CALL_WNDPROC_RE = re.compile(r'\bcall_wndproc\s*\(')
_C19_SEND_WRAPPER_RE = re.compile(r'^(?:tt_)?(?:SendMessage|send_message|deliver_sent)')
_C19_OWNER_DISPATCHERS = frozenset((
    "dispatch_message", "deliver_sent", "send_message", "send_message_ex",
    "send_message_from", "process_sent", "call_wndproc", "call_wndproc_hooked",
    "create_window", "tt_DispatchMessageW", "tt_DispatchMessageA",
    "tt_CallWindowProcW", "tt_CallWindowProcA",
))
_C19_OWNER_GUARD_RE = re.compile(
    r'->\s*thread\s*[!=]=|[!=]=\s*\w+->\s*thread\b|\btt_ensure_thread\s*\(|'
    r'\bsame_input_queue\s*\(|->\s*tid\s*[!=]=|\bcurrent_tid\s*\(|\btt_thread_id\s*\('
)
_C19_LOCK_CALL_PAYLOAD = r'\b(send_message|tt_SendMessageW|tt_SendMessageA|call_wndproc)\s*\('
_C19_LOCK_CALL_TOK_RE = _lock_tok_re(_C19_LOCK_CALL_PAYLOAD)
_C19_INT_LIT_RE = re.compile(r'^(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*$')


def _c19_is_notify_msg_arg(arg: str) -> Optional[str]:
    tok = arg.strip()
    if tok in _C19_NOTIFY_SYMS:
        return tok
    if _C19_INT_LIT_RE.match(tok):
        val = int(tok.rstrip("uUlL"), 0)
        if val in _C19_NOTIFY_NUMS:
            return tok
    return None


def _c19_is_ui_file(rel: str) -> bool:
    base = os.path.basename(rel)
    return base.startswith("user32") or base in ("clipboard.cpp", "imm.cpp")


def check_xthread_wndproc_deadlock(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        has_send = ("send_message" in raw or "tt_SendMessageW" in raw or "tt_SendMessageA" in raw)
        has_cw = "call_wndproc" in raw
        if not (has_send or has_cw):
            continue
        is_ui = _c19_is_ui_file(rel)
        has_lock = (
            "ScopedLock" in raw or "ScopedRdLock" in raw or "ScopedWrLock" in raw
            or "pthread_mutex_lock" in raw or "pthread_rwlock_" in raw or "tt_rwlock_" in raw
        )
        if not is_ui and not has_lock:
            continue
        no_str = cache.stripped_no_strings(rel)
        subs = _file_lock_subclasses(no_str) if has_lock else ()
        c19_tok_re = _C19_LOCK_CALL_TOK_RE if not subs else _lock_tok_re(_C19_LOCK_CALL_PAYLOAD, subs)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start:fn.body_end]
            bare = fn.name.split("::")[-1]
            qual = _qualify_func_name(no_str, fn)

            # (a) Blocking send_message / tt_SendMessageW/A with notification messages
            if is_ui and has_send and not _C19_SEND_WRAPPER_RE.match(bare):
                for sm in _C19_SEND_CALL_RE.finditer(body):
                    end_p = _extract_balanced_parens(body, sm.end() - 1)
                    inner = body[sm.end():end_p - 1] if end_p > sm.end() else ""
                    args = _split_top_level_args(inner)
                    if len(args) >= 2:
                        msg_tok = _c19_is_notify_msg_arg(args[1])
                        if msg_tok:
                            pre = body[max(0, sm.start() - 240):sm.start()]
                            if not _C19_OWNER_GUARD_RE.search(pre):
                                findings.append(Finding(
                                    check="xthread-wndproc-deadlock",
                                    path=rel,
                                    line=_line_no(no_str, fn.body_start + sm.start()),
                                    key=f"{qual}:notify",
                                    message=(
                                        f"in `{qual}`: blocking `{sm.group(1)}(..., {msg_tok}, ...)` "
                                        "with notification message (use `send_notify` / `SendNotifyMessage` to avoid cross-thread deadlock)"
                                    ),
                                ))
                                break

            # (b) Direct call_wndproc outside owner-thread dispatchers without owner-thread check
            if is_ui and has_cw and bare not in _C19_OWNER_DISPATCHERS:
                cm = _C19_CALL_WNDPROC_RE.search(body)
                if cm and not _C19_OWNER_GUARD_RE.search(body):
                    findings.append(Finding(
                        check="xthread-wndproc-deadlock",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + cm.start()),
                        key=f"{qual}:call_wndproc",
                        message=(
                            f"in `{qual}`: direct `call_wndproc()` outside owner-thread dispatcher "
                            "without owner-thread check (`w->thread == tt_ensure_thread()`, `same_input_queue`)"
                        ),
                    ))

            # (c) Blocking send_message / tt_SendMessage* / call_wndproc while holding a lock
            if has_lock and _has_any_lock_fast(body, subs) and (_C19_SEND_CALL_RE.search(body) or _C19_CALL_WNDPROC_RE.search(body)):
                for tm in _iter_under_lock(body, c19_tok_re):
                    findings.append(Finding(
                        check="xthread-wndproc-deadlock",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + tm.start()),
                        key=f"{qual}:under_lock",
                        message=(
                            f"in `{qual}`: blocking `{tm.group(5)}()` called while holding lock "
                            "(drop lock before calling into WndProc to prevent cross-thread deadlock)"
                        ),
                    ))
                    break
    return findings


# ---------------------------------------------------------------------------
# Check 20: COM / WINAPI / Vulkan out-param left stale on error return
# ---------------------------------------------------------------------------

_C20_FUNC_NAME_RE = re.compile(
    r'^(?:QueryInterface|(?:tt_)?(?:Create|Open|Get|vkAllocate|vkCreate)[A-Z_]\w*)$'
)
_C20_WINAPI_OR_COM_RE = re.compile(
    r'\b(?:WINAPI|__stdcall|STDAPI|APIENTRY|STDMETHODIMP|override)\b|\b(?:HRESULT|VkResult)\b'
)
_C20_VK_HANDLE_TYPES = (
    r'Vk(?:DeviceMemory|Buffer|Image|ImageView|Sampler|Pipeline|PipelineLayout|'
    r'DescriptorSet|DescriptorSetLayout|DescriptorPool|CommandPool|CommandBuffer|'
    r'Framebuffer|RenderPass|Fence|Semaphore|Event|QueryPool|ShaderModule|'
    r'SwapchainKHR|SurfaceKHR|Device|Instance|BufferView|PipelineCache)'
)
_C20_OUT_PARAM_RE = re.compile(
    rf'(?:(?<!const\s)\*\s*\*\s*(?:const\s+|restrict\s+|__restrict\s+)*([A-Za-z_]\w*)'
    rf'|(?<!const\s)\b{_C20_VK_HANDLE_TYPES}\s*\*\s*(?:const\s+|restrict\s+|__restrict\s+)*([A-Za-z_]\w*))'
    r'\s*(?:,|$)'
)
_C20_ERR_RET_RE = re.compile(
    r'\breturn\s+('
    r'E_[A-Z0-9_]+|CLASS_E_[A-Z0-9_]+|CO_E_[A-Z0-9_]+|REGDB_E_[A-Z0-9_]+|'
    r'MK_E_[A-Z0-9_]+|DISP_E_[A-Z0-9_]+|STG_E_[A-Z0-9_]+|TYPE_E_[A-Z0-9_]+|'
    r'RPC_E_[A-Z0-9_]+|VFW_E_[A-Z0-9_]+|MF_E_[A-Z0-9_]+|DXGI_ERROR_[A-Z0-9_]+|'
    r'D3DERR_[A-Z0-9_]+|DB_E_[A-Z0-9_]+|SPERR_[A-Z0-9_]+|INET_E_[A-Z0-9_]+|'
    r'CRYPT_E_[A-Z0-9_]+|TRUST_E_[A-Z0-9_]+|SEC_E_[A-Z0-9_]+|NTE_[A-Z0-9_]+|'
    r'RO_E_[A-Z0-9_]+|WER_E_[A-Z0-9_]+|WS_E_[A-Z0-9_]+|AUDCLNT_E_[A-Z0-9_]+|'
    r'VK_ERROR_[A-Z0-9_]+|FALSE\b|HRESULT_FROM_WIN32\s*\(|'
    r'\(\s*HRESULT\s*\)\s*0x8[0-9a-fA-F]+|0x8[0-9a-fA-F]{7}[uUlL]*|'
    r'-\s*[1-9]\d*'
    r')'
)


_C20_SKIP_NAMES = frozenset(("GetIDsOfNames",))
_C20_IN_ARRAY_PARAM_RE = re.compile(r'^(?:rgsz|rgp|rg|ppNames|argv|envp|in_|pIn)')


@lru_cache(maxsize=512)
def _c20_zero_re(pn: str) -> re.Pattern:
    return re.compile(
        rf'(?<!\w)\*\s*{pn}\s*=(?!=)\s*(?:nullptr|NULL|0|VK_NULL_HANDLE|\{{\s*\}}|\([^;]*\)\s*(?:nullptr|NULL|0))|'
        rf'\bmemset\s*\(\s*{pn}\s*,\s*0\b|'
        rf'\b(?:wr_ptr|tt_poke_ptr|tt_poke)\s*\(\s*{pn}\s*,\s*(?:nullptr|NULL|0|VK_NULL_HANDLE|\([^;()]*\)\s*(?:nullptr|NULL|0))\b|'
        rf'\btt_poke_zero\s*\(\s*{pn}\b|'
        rf'\b(?:probe_qi_args|safe_qi_single|qi_probe|probe_out_ptr|zero_out|tt_zero_out)\s*\([^;{{}}]*\b{pn}\b'
    )


@lru_cache(maxsize=512)
def _c20_out_guard_re(pn: str) -> re.Pattern:
    return re.compile(
        rf'\bif\s*\(\s*(?:!\s*{pn}\b|{pn}\s*==\s*(?:nullptr|NULL|0)|(?:{pn}\s*&&\s*)?!\s*tt_mem_writable\s*\(\s*{pn}\b|'
        rf'(?:{pn}\s*&&\s*)?!\s*tt_probe_write\w*\s*\(\s*{pn}\b)|'
        rf'\btt_mem_writable\s*\(\s*{pn}\b|\btt_probe_write\w*\s*\(\s*{pn}\b'
    )


_C20_ENTRY_RET_RE = re.compile(r'\s*return\s+E_POINTER\s*;')
_C20_ENTRY_COND_RE = re.compile(
    r'tt_mem_writable|tt_probe_write|tt_mem_readable|tt_probe_read|'
    r'==\s*(?:nullptr|NULL|0)|!\s*[A-Za-z_]\w*'
)
_C20_ASSIGN_VAR_RE_TMPL = r'(?<!\w)\*\s*{pn}\s*=(?!=)\s*([A-Za-z_]\w*)(?:\s*\.\s*get\s*\(\s*\))?\s*;'


def _c20_skip_entry_probes(body: str, pos: int) -> int:
    """Advance past contiguous `if (<null/probe check>) return E_POINTER/E_INVALIDARG;` statements."""
    n = len(body)
    while pos < n:
        i = pos
        while i < n and body[i].isspace():
            i += 1
        if not body.startswith("if", i) or (i + 2 < n and (body[i + 2].isalnum() or body[i + 2] == "_")):
            break
        p_open = body.find("(", i + 2)
        if p_open < 0 or body[i + 2:p_open].strip():
            break
        p_end = _extract_balanced_parens(body, p_open)
        cond = body[p_open + 1:p_end - 1]
        if not _C20_ENTRY_COND_RE.search(cond):
            break
        rm = _C20_ENTRY_RET_RE.match(body, p_end)
        if not rm:
            break
        pos = rm.end()
    return pos


def check_com_outparam_stale_on_fail(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    exp_syms = cache.exported_symbols()
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if "**" not in raw and "Vk" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if bare in _C20_SKIP_NAMES or not _C20_FUNC_NAME_RE.match(bare):
                continue
            is_exp = (fn.name in exp_syms or bare in exp_syms)
            if not is_exp and not _C20_WINAPI_OR_COM_RE.search(fn.hdr):
                continue
            if "*" not in fn.params:
                continue
            out_params: List[str] = []
            for pm in _C20_OUT_PARAM_RE.finditer(fn.params):
                seg_start = fn.params.rfind(",", 0, pm.start()) + 1
                seg = fn.params[seg_start:pm.start()]
                if re.search(r'\bconst\b|\bLPC?OLE?STR\b', seg):
                    continue
                pn = pm.group(1) or pm.group(2)
                if pn and not _C20_IN_ARRAY_PARAM_RE.match(pn):
                    out_params.append(pn)
            if not out_params:
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if not _C20_ERR_RET_RE.search(body):
                continue
            for pn in out_params:
                if pn not in body:
                    continue
                gm = _c20_out_guard_re(pn).search(body)
                if not gm:
                    continue
                after_guard_pos = gm.end()
                if body[gm.start():gm.start() + 2] == "if":
                    cond_end = _extract_balanced_parens(body, body.find("(", gm.start()))
                    rest_i = cond_end
                    while rest_i < len(body) and body[rest_i].isspace():
                        rest_i += 1
                    if rest_i < len(body) and body[rest_i] == "{":
                        after_guard_pos = _extract_balanced_braces(body, rest_i)
                    else:
                        semi = body.find(";", rest_i)
                        after_guard_pos = semi + 1 if semi >= 0 else cond_end
                else:
                    semi = body.find(";", gm.end())
                    after_guard_pos = semi + 1 if semi >= 0 else gm.end()

                after_guard_pos = _c20_skip_entry_probes(body, after_guard_pos)

                tail = body[after_guard_pos:]
                zm = _c20_zero_re(pn).search(body)
                if zm and zm.start() <= after_guard_pos:
                    continue
                zero_pos = (zm.start() - after_guard_pos) if zm else len(tail)
                em = _C20_ERR_RET_RE.search(tail[:zero_pos])
                if em:
                    pre_err = tail[max(0, em.start() - 160):em.start()]
                    # Skip if the error return is another direct validity check on `pn` itself
                    if re.search(rf'(?:!\s*{pn}\b|{pn}\s*==\s*(?:nullptr|NULL|0)|tt_mem_writable\s*\(\s*{pn}\b|tt_probe_write\w*\s*\(\s*{pn}\b)', pre_err):
                        continue
                    # Skip if `*pn = v` (or `v.get()`) immediately precedes `if (!v) return E_...;` (so *pn is already NULL)
                    am = re.search(_C20_ASSIGN_VAR_RE_TMPL.format(pn=re.escape(pn)), pre_err)
                    if am and re.search(rf'\bif\s*\(\s*!\s*{re.escape(am.group(1))}\b', pre_err[am.end():]):
                        continue
                    qual = _qualify_func_name(no_str, fn)
                    line = _line_no(no_str, fn.body_start + 1 + after_guard_pos + em.start())
                    findings.append(Finding(
                        check="com-outparam-stale-on-fail",
                        path=rel,
                        line=line,
                        key=f"{qual}:{pn}",
                        message=(
                            f"in `{qual}`: returns error `{em.group(1).strip()}` after validating out-param `{pn}` "
                            f"without zeroing `*{pn}` first (stale out-param on failure)"
                        ),
                    ))
                    break
    return findings


# ---------------------------------------------------------------------------
# Check 21: Unprobed user-mode out-param writes in tt_Nt* / tt_Zw*
# ---------------------------------------------------------------------------

_C21_NT_FN_RE = re.compile(r'^tt_(?:Nt|Zw)[A-Z]\w*$')
_C21_OUT_PTR_PARAM_RE = re.compile(
    r'(?:\*|\bP(?:VOID|BYTE|CHAR|UCHAR|WCHAR|WORD|DWORD|BOOL|INT|UINT|LONG|ULONG|'
    r'LONGLONG|ULONGLONG|DWORD_PTR|UINT_PTR|SIZE_T|HANDLE|LARGE_INTEGER|ULARGE_INTEGER|'
    r'UNICODE_STRING|ANSI_STRING|IO_STATUS_BLOCK|CLIENT_ID|CONTEXT|SID|ACL|SECURITY_DESCRIPTOR)_?\b)'
    r'\s*(?:const\s+|restrict\s+|__restrict\s+)*([A-Za-z_]\w*)\s*(?:,|$)'
)
_C21_PROBE_CALL_RE = re.compile(
    r'\b(?:tt_mem_writable|tt_poke_(?!copy(?:_raw)?\b)\w+|tt_poke|tt_seh_guard|tt_copy_to_user\w*|'
    r'[A-Za-z0-9_]*probe_(?:w|wr|write\w*|out\w*|opt_retlen))\s*\('
)
_C21_LOCAL_WR_DEF_RE = re.compile(r'\bbool\s+wr\s*\([^{;]*\)\s*\{[^}]*tt_probe_write')
_C21_LOCAL_WR_CALL_RE = re.compile(r'(?<!\.)(?<!->)\bwr\s*\(')
_C21_MEMWRITE_RE = re.compile(r'\b(memcpy|memmove|memset|tt_poke_copy_raw)\s*\(')
_C21_DIRECT_W_RE = re.compile(
    r'(?<![A-Za-z0-9_)\]])\*\s*(?:\([^;{}()]+\*\s*\)\s*)?([A-Za-z_]\w*)\s*=(?!=)|'
    r'(?<!\.)(?<!->)\b([A-Za-z_]\w*)\s*->\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*=(?!=)|'
    r'(?<!\.)(?<!->)\b([A-Za-z_]\w*)\s*\[[^\]]+\]\s*=(?!=)'
)


def _c21_is_write_probed(pre: str, pn: str, has_wr_helper: bool = False) -> bool:
    if "tt_seh_guard" in pre:
        return True
    if pn not in pre:
        return False
    for m in _C21_PROBE_CALL_RE.finditer(pre):
        end_p = _extract_balanced_parens(pre, m.end() - 1)
        grp = pre[m.end():end_p - 1] if end_p > m.end() else pre[m.end():]
        if pn in grp and any(im.group(1) == pn for im in _BARE_IDENT_RE.finditer(grp)):
            return True
    if has_wr_helper:
        for m in _C21_LOCAL_WR_CALL_RE.finditer(pre):
            end_p = _extract_balanced_parens(pre, m.end() - 1)
            grp = pre[m.end():end_p - 1] if end_p > m.end() else pre[m.end():]
            if pn in grp and any(im.group(1) == pn for im in _BARE_IDENT_RE.finditer(grp)):
                return True
    return False


def check_unprobed_nt_outparam(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if "tt_Nt" not in raw and "tt_Zw" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        has_wr_helper = bool(_C21_LOCAL_WR_DEF_RE.search(no_str))
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if not _C21_NT_FN_RE.match(bare):
                continue
            if "*" not in fn.params and "P" not in fn.params:
                continue
            out_params: List[str] = []
            for seg in _split_top_level_args(fn.params):
                s = seg.strip()
                if not s:
                    continue
                if re.match(r'^const\b', s) and s.count("*") == 1:
                    continue
                pm = _C21_OUT_PTR_PARAM_RE.search(s)
                if pm:
                    pn = pm.group(1)
                    if pn not in out_params:
                        out_params.append(pn)
            if not out_params:
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            pset = set(out_params)
            write_hits: Dict[str, Tuple[int, str]] = {}
            for wm in _C21_DIRECT_W_RE.finditer(body):
                pn = wm.group(1) or wm.group(2) or wm.group(3)
                if pn in pset and pn not in write_hits:
                    write_hits[pn] = (wm.start(), wm.group(0).strip())
            for mm in _C21_MEMWRITE_RE.finditer(body):
                end_p = _extract_balanced_parens(body, mm.end() - 1)
                inner = body[mm.end():end_p - 1] if end_p > mm.end() else ""
                args = _split_top_level_args(inner)
                if args:
                    am = _IDENT_ONLY_RE.match(args[0])
                    if am:
                        pn = am.group(1)
                        if pn in pset and (pn not in write_hits or mm.start() < write_hits[pn][0]):
                            write_hits[pn] = (mm.start(), f"{mm.group(1)}({pn}, ...)")
            for pn in out_params:
                hit = write_hits.get(pn)
                if not hit:
                    continue
                pos, expr = hit
                if _c21_is_write_probed(body[:pos], pn, has_wr_helper):
                    continue
                line = _line_no(no_str, fn.body_start + 1 + pos)
                findings.append(Finding(
                    check="unprobed-nt-outparam",
                    path=rel,
                    line=line,
                    key=f"{fn.name}:{pn}",
                    message=(
                        f"in `{fn.name}`: writes to user-mode out-param `{pn}` (`{expr}`) "
                        "without prior `tt_mem_writable`/`tt_probe_write*`/`tt_poke_*`/`tt_seh_guard`"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 22: OVERLAPPED->Internal ordering & non-atomic completion stores
# ---------------------------------------------------------------------------

_C22_PENDING_VAL_RE = re.compile(
    r'\b(?:0x0*103|259|ST_PENDING_?|S_PENDING|STATUS_PENDING|WSAEINPROGRESS|WSA_IO_PENDING)\b'
)
_C22_INTERNAL_STORE_RE = re.compile(
    r'__atomic_store_n\s*\(\s*&\s*([A-Za-z_][\w.>-]*)\s*->\s*Internal\s*,\s*([^,]+),|'
    r'([A-Za-z_][\w.>-]*)\s*->\s*Internal\s*=(?!=)\s*([^;]+);'
)
_C22_INTERNAL_HIGH_RE = re.compile(
    r'(?:__atomic_store_n\s*\(\s*&\s*)?([A-Za-z_][\w.>-]*)\s*->\s*InternalHigh\s*(?:=(?!=)|,)'
)


def check_overlapped_pending_leak(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if "->Internal" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if "->Internal" not in body:
                continue
            qual = _qualify_func_name(no_str, fn)
            for sm in _C22_INTERNAL_STORE_RE.finditer(body):
                is_atomic = sm.group(1) is not None
                obj = (sm.group(1) or sm.group(3)).strip()
                val = (sm.group(2) or sm.group(4)).strip()
                if _C22_PENDING_VAL_RE.search(val):
                    continue
                if not is_atomic:
                    findings.append(Finding(
                        check="overlapped-pending-leak",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + 1 + sm.start()),
                        key=f"{qual}:nonatomic",
                        message=(
                            f"in `{qual}`: non-atomic plain `{obj}->Internal = {val}` completion store "
                            f"(use `__atomic_store_n(&{obj}->Internal, ..., __ATOMIC_RELEASE)` or `tt_ov_complete`)"
                        ),
                    ))
                    break
                after = body[sm.end():]
                cut = len(after)
                for ch in ("}", "{"):
                    idx = after.find(ch)
                    if 0 <= idx < cut:
                        cut = idx
                window = after[:min(cut, 240)]
                hm = _C22_INTERNAL_HIGH_RE.search(window)
                if hm and hm.group(1).strip() == obj:
                    if not _C22_PENDING_VAL_RE.search(window[:hm.start()]):
                        findings.append(Finding(
                            check="overlapped-pending-leak",
                            path=rel,
                            line=_line_no(no_str, fn.body_start + 1 + sm.start()),
                            key=f"{qual}:order",
                            message=(
                                f"in `{qual}`: writes `{obj}->Internal` completion status BEFORE `{obj}->InternalHigh` "
                                "(write `InternalHigh` first so lock-free readers never see stale byte count)"
                            ),
                        ))
                        break
    return findings


# ---------------------------------------------------------------------------
# Check 23: Direct errno read after clobbering cleanup/logging call
# ---------------------------------------------------------------------------

_C23_CLOBBER_CALLS = frozenset((
    "close", "free", "munmap", "unlink", "TT_TRACE", "tt_log", "snprintf",
))
_C23_PRIMARY_SYS_CALLS = frozenset(("close", "unlink", "munmap"))
_C23_ERRNO_RE = re.compile(r'(?<!\.)(?<!->)\berrno\b')
_C23_TOK_RE = re.compile(
    r'\b(else|case|default)\b|'
    r'\b(return|break|continue|goto)\b|'
    r';|\}|'
    r'(?<!\.)(?<!->)\b(errno)\b(\s*=(?!=))?|'
    r'(?<!\.)(?<!->)\b([A-Za-z_]\w*)\s*\('
)
_C23_BENIGN_CALLS = frozenset((
    "if", "while", "for", "switch", "sizeof", "alignof", "static_cast",
    "reinterpret_cast", "const_cast", "decltype", "__builtin_expect",
    "__atomic_load_n", "__atomic_store_n", "strerror",
))


def check_errno_after_cleanup(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if "errno" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if "errno" not in body or not any(c in body for c in _C23_CLOBBER_CALLS):
                continue
            last_clobber: Optional[str] = None
            last_clobber_in_loop = False
            exit_stmt = False
            skip_until = -1
            for tm in _C23_TOK_RE.finditer(body):
                if tm.start() < skip_until:
                    continue
                tok = tm.group(0)
                if tok == ";":
                    if exit_stmt:
                        last_clobber = None
                        last_clobber_in_loop = False
                        exit_stmt = False
                elif tok == "}":
                    if last_clobber_in_loop or exit_stmt:
                        last_clobber = None
                        last_clobber_in_loop = False
                        exit_stmt = False
                elif tm.group(1):  # else / case / default
                    last_clobber = None
                    last_clobber_in_loop = False
                    exit_stmt = False
                elif tm.group(2):  # return / break / continue / goto (clears at `;` so `return errno;` is still caught!)
                    exit_stmt = True
                elif tm.group(3):  # errno
                    if tm.group(4):  # errno = ...
                        last_clobber = None
                        last_clobber_in_loop = False
                    elif last_clobber is not None:
                        qual = _qualify_func_name(no_str, fn)
                        findings.append(Finding(
                            check="errno-after-cleanup",
                            path=rel,
                            line=_line_no(no_str, fn.body_start + 1 + tm.start()),
                            key=f"{qual}:{last_clobber}",
                            message=(
                                f"in `{qual}`: reads `errno` directly after `{last_clobber}()` "
                                "(save `int e = errno;` before cleanup/logging)"
                            ),
                        ))
                        break
                elif tm.group(5):  # call
                    cname = tm.group(5)
                    if cname in ("for", "while"):
                        last_clobber_in_loop = True
                    elif cname in _C23_CLOBBER_CALLS:
                        end_p = _extract_balanced_parens(body, tm.end() - 1)
                        inner = body[tm.end():end_p - 1] if end_p > tm.end() else ""
                        if cname in _C23_PRIMARY_SYS_CALLS:
                            pre_c = body[:tm.start()].rstrip()
                            if pre_c and pre_c[-1] not in ("{", "}", ";", ")"):
                                last_clobber = None
                                continue
                        if _C23_ERRNO_RE.search(inner) and last_clobber is not None:
                            qual = _qualify_func_name(no_str, fn)
                            findings.append(Finding(
                                check="errno-after-cleanup",
                                path=rel,
                                line=_line_no(no_str, fn.body_start + 1 + tm.start()),
                                key=f"{qual}:{last_clobber}",
                                message=(
                                    f"in `{qual}`: reads `errno` in `{cname}()` after prior `{last_clobber}()` "
                                    "(save `int e = errno;` before cleanup/logging)"
                                ),
                            ))
                            break
                        last_clobber = cname
                        skip_until = end_p
                    elif cname not in _C23_BENIGN_CALLS:
                        last_clobber = None
                        last_clobber_in_loop = False
    return findings


# ---------------------------------------------------------------------------
# Check 24: Bare throwing `new` inside WINAPI / COM methods (-fno-exceptions)
# ---------------------------------------------------------------------------

_C24_BARE_NEW_RE = re.compile(
    r'(?<!\.)(?<!->)(?<!\boperator\s)\bnew\s+(?!\()(?:\bconst\s+)?(?:[A-Za-z_][\w:]*)'
)
_C24_WINAPI_COM_HDR_RE = re.compile(
    r'\b(?:WINAPI|__stdcall|STDAPI|APIENTRY|STDMETHODIMP)\b|'
    r'\b(?:HRESULT|ULONG)\b[^{};]*\boverride\b'
)


_C24_STATIC_LAMBDA_RE = re.compile(r'\bstatic\s+[^{};]*=\s*\[[^\]]*\]')
_C24_LAZY_GLOBAL_RE = re.compile(r'^if\s*\(\s*!\s*g_\w+\s*\)\s*g_\w+\s*=\s*new\b')


def check_bare_new_oom_abort(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    exp_syms = cache.exported_symbols()
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if "new " not in raw and "new\t" not in raw and "new\n" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            is_winapi_com = (
                fn.name in exp_syms
                or bare in exp_syms
                or bool(_C24_WINAPI_COM_HDR_RE.search(fn.hdr))
            )
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if "new" not in body:
                continue
            for nm in _C24_BARE_NEW_RE.finditer(body):
                pre = body[max(0, nm.start() - 16):nm.start()].rstrip()
                if pre.endswith("operator"):
                    continue
                if not is_winapi_com:
                    ls = body.rfind("\n", 0, nm.start()) + 1
                    le = body.find("\n", nm.end())
                    line_txt = body[ls:len(body) if le < 0 else le].strip()
                    # Exempt one-time leaked-at-exit singleton factories (recommended by Check 38)
                    if line_txt.startswith("static ") or _C24_LAZY_GLOBAL_RE.match(line_txt):
                        continue
                    if _C24_STATIC_LAMBDA_RE.search(body[max(0, nm.start() - 200):nm.start()]):
                        continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="bare-new-oom-abort",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + 1 + nm.start()),
                    key=qual,
                    message=(
                        f"in `{qual}`: throwing `{nm.group(0).strip()}` "
                        "(Titania compiles with `-fno-exceptions`; use `new (std::nothrow)` and handle OOM)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 25: OS-level queries trusting guest-writable PEB->Ldr / ImageBaseAddress
# ---------------------------------------------------------------------------

_C25_NTDLL_QUERY_RE = re.compile(
    r'(?:Nt|Zw)Query(?:InformationThread|SystemInformation|InformationProcess)|'
    r'nt_query_(?:info_thread|system_info|sys_info|sysinfo|info_process)',
    re.IGNORECASE,
)
_C25_TRUST_READ_RE = re.compile(
    r'->\s*ldr\s*->\s*EntryPoint\b|'
    r'\btt_module_entry\s*\(|'
    r'(?:peb|PEB)\s*->\s*ImageBaseAddress\b|'
    r'\bPEB_ImageBaseAddress\b'
)
_C25_PSAPI_ALLOW = frozenset((
    "tt_GetModuleInformation", "tt_K32GetModuleInformation", "GetModuleInformation", "K32GetModuleInformation",
))


def check_guest_peb_trust(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        base = os.path.basename(rel)
        is_ntdll = base.startswith("ntdll")
        is_os_aux = base in ("debugapi.cpp", "kernel32_ext.cpp")
        if not (is_ntdll or is_os_aux):
            continue
        raw = cache.raw(rel)
        if ("EntryPoint" not in raw and "tt_module_entry" not in raw and "ImageBaseAddress" not in raw):
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if is_ntdll and not _C25_NTDLL_QUERY_RE.search(bare):
                continue
            if is_os_aux and bare in _C25_PSAPI_ALLOW:
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            for tm in _C25_TRUST_READ_RE.finditer(body):
                line_start = body.rfind("\n", 0, tm.start()) + 1
                line_end = body.find("\n", tm.end())
                line_text = body[line_start:len(body) if line_end < 0 else line_end]
                if "offsetof" in line_text or "static_assert" in line_text:
                    continue
                if "TT_TRACE" in line_text or "tt_log" in line_text or "tt_peek_" in line_text:
                    continue
                if re.search(r'ImageBaseAddress\s*\)?\s*=(?!=)', line_text):
                    continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="guest-peb-trust",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + 1 + tm.start()),
                    key=qual,
                    message=(
                        f"in `{qual}`: OS-level query reads guest-writable `{tm.group(0).strip()}` "
                        "as authoritative kernel state (use immutable `m->entry` / `t->win32_start` / `m->base`)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 26: tt::ComPtr<...> declared/assigned/reset/attached under a lock
# ---------------------------------------------------------------------------

_C26_COMPTR_DECL_RE = re.compile(
    r'\b(?:tt::)?ComPtr\s*<[^;{}<>]+>\s+([A-Za-z_]\w*)\b'
)
_C26_LOCK_COMPTR_PAYLOAD = (
    r'(\b(?:tt::)?ComPtr\s*<[^;{}<>]+>\s+([A-Za-z_]\w*)\b|'
    r'\b(?:(?:this|owner_)\s*->\s*)?([A-Za-z_]\w*)\s*(?:\.\s*(reset|attach)\s*\(|=(?!=)\s*([^;{}]+)))'
)
_C26_LOCK_COMPTR_TOK_RE = _lock_tok_re(_C26_LOCK_COMPTR_PAYLOAD)
_C26_LOCAL_RAW_DECL_RE = re.compile(
    r'(?:^|[;{}])\s*(?:const\s+)?[A-Za-z_][\w:]*\s*\*+\s*([A-Za-z_]\w*)\b'
)
_C26_STD_MOVE_RE = re.compile(r'^\s*std::move\s*\(')


def check_comptr_assign_under_lock(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if not (
            ("ScopedLock" in raw or "ScopedRdLock" in raw or "ScopedWrLock" in raw
             or "pthread_mutex_lock" in raw or "pthread_rwlock_" in raw or "tt_rwlock_" in raw)
            and "ComPtr" in raw
        ):
            continue
        no_str = cache.stripped_no_strings(rel)
        subs = _file_lock_subclasses(no_str)
        c26_tok_re = _C26_LOCK_COMPTR_TOK_RE if not subs else _lock_tok_re(_C26_LOCK_COMPTR_PAYLOAD, subs)
        # Collect member-like ComPtr field names declared in this file
        file_comptr_members: Set[str] = set()
        for dm in _C26_COMPTR_DECL_RE.finditer(no_str):
            nm = dm.group(1)
            # Member fields in Titania end with `_` or start with `m_` or are declared at class scope
            if nm.endswith("_") or nm.startswith("m_"):
                file_comptr_members.add(nm)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start:fn.body_end]
            if not _has_any_lock_fast(body, subs):
                continue
            local_comptrs = {m.group(1) for m in _C26_COMPTR_DECL_RE.finditer(body)}
            if not local_comptrs and not file_comptr_members:
                continue
            local_raws = {m.group(1) for m in _C26_LOCAL_RAW_DECL_RE.finditer(body)}
            member_comptrs = file_comptr_members - local_raws
            if not local_comptrs and not any(m in body for m in member_comptrs):
                continue
            known = local_comptrs | member_comptrs
            # Track local ComPtrs declared BEFORE any lock so `drop = std::move(member_)` is recognized as deferred release
            empty_defer_locals: Set[str] = set()
            for dm in _C26_COMPTR_DECL_RE.finditer(body):
                v = dm.group(1)
                # Empty default-init `tt::ComPtr<T> v;`
                after = body[dm.end():dm.end() + 4].lstrip()
                if after.startswith(";"):
                    empty_defer_locals.add(v)
            for tm in _iter_under_lock(body, c26_tok_re):
                decl_var = tm.group(6)
                if decl_var:
                    qual = _qualify_func_name(no_str, fn)
                    findings.append(Finding(
                        check="comptr-assign-under-lock",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + tm.start()),
                        key=f"{qual}:{decl_var}",
                        message=(
                            f"in `{qual}`: `ComPtr` `{decl_var}` declared inside lock scope "
                            "(destructor runs `Release()` while lock is still held; declare outside lock)"
                        ),
                    ))
                    break
                var = tm.group(7)
                if not var or var not in known:
                    continue
                meth = tm.group(8)
                rhs = tm.group(9)
                if meth:
                    op_desc = f"{var}.{meth}()"
                else:
                    # Allow canonical deferred-release move into an empty local ComPtr declared outside lock
                    if var in empty_defer_locals and var not in member_comptrs and rhs and _C26_STD_MOVE_RE.match(rhs):
                        continue
                    op_desc = f"{var} = ..."
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="comptr-assign-under-lock",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + tm.start()),
                    key=f"{qual}:{var}",
                    message=(
                        f"in `{qual}`: `ComPtr` `{op_desc}` executed while holding lock "
                        "(may invoke COM `AddRef`/`Release` under lock; swap/move out and release after unlocking)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 27: File descriptor creation missing *_CLOEXEC
# ---------------------------------------------------------------------------

_C27_CALL_RE = re.compile(
    r'\b(open|openat|tt_open_eintr|tt_openat_eintr|socket|socketpair|pipe|pipe2|accept|accept4|'
    r'dup|dup3|epoll_create|epoll_create1|eventfd|timerfd_create|memfd_create|'
    r'inotify_init|inotify_init1|signalfd|fcntl|syscall)\s*\('
)
_C27_REQ_FLAG = {
    "open": (1, "O_CLOEXEC"),
    "openat": (2, "O_CLOEXEC"),
    "tt_open_eintr": (1, "O_CLOEXEC"),
    "tt_openat_eintr": (2, "O_CLOEXEC"),
    "socket": (1, "SOCK_CLOEXEC"),
    "socketpair": (1, "SOCK_CLOEXEC"),
    "pipe2": (1, "O_CLOEXEC"),
    "accept4": (3, "SOCK_CLOEXEC"),
    "dup3": (2, "O_CLOEXEC"),
    "epoll_create1": (0, "EPOLL_CLOEXEC"),
    "eventfd": (1, "EFD_CLOEXEC"),
    "timerfd_create": (1, "TFD_CLOEXEC"),
    "memfd_create": (1, "MFD_CLOEXEC"),
    "inotify_init1": (0, "IN_CLOEXEC"),
    "signalfd": (2, "SFD_CLOEXEC"),
}
_C27_NO_FLAG_ALTERNATIVE = {
    "pipe": "pipe2(..., O_CLOEXEC)",
    "accept": "accept4(..., SOCK_CLOEXEC)",
    "dup": "fcntl(fd, F_DUPFD_CLOEXEC, 0)",
    "epoll_create": "epoll_create1(EPOLL_CLOEXEC)",
    "inotify_init": "inotify_init1(IN_CLOEXEC)",
}
# Raw syscall(SYS_...) FD creators -> (arg_idx_after_sysno_or_None, req_flag_or_alt)
# Note: SYS_pidfd_open unconditionally sets O_CLOEXEC in the Linux kernel.
_C27_RAW_SYS_REQ = {
    "SYS_open": (2, "O_CLOEXEC"),
    "SYS_openat": (3, "O_CLOEXEC"),
    "SYS_openat2": (3, "O_CLOEXEC"),
    "SYS_memfd_create": (2, "MFD_CLOEXEC"),
    "SYS_userfaultfd": (1, "O_CLOEXEC"),
    "SYS_perf_event_open": (5, "PERF_FLAG_FD_CLOEXEC"),
    "SYS_socket": (2, "SOCK_CLOEXEC"),
    "SYS_socketpair": (2, "SOCK_CLOEXEC"),
    "SYS_pipe2": (2, "O_CLOEXEC"),
    "SYS_accept4": (4, "SOCK_CLOEXEC"),
    "SYS_dup3": (3, "O_CLOEXEC"),
    "SYS_epoll_create1": (1, "EPOLL_CLOEXEC"),
    "SYS_eventfd2": (2, "EFD_CLOEXEC"),
    "SYS_timerfd_create": (2, "TFD_CLOEXEC"),
    "SYS_inotify_init1": (1, "IN_CLOEXEC"),
    "SYS_signalfd4": (4, "SFD_CLOEXEC"),
}
_C27_RAW_SYS_NO_FLAG = {
    "SYS_pipe": "pipe2(..., O_CLOEXEC)",
    "SYS_accept": "accept4(..., SOCK_CLOEXEC)",
    "SYS_dup": "fcntl(fd, F_DUPFD_CLOEXEC, 0)",
    "SYS_epoll_create": "epoll_create1(EPOLL_CLOEXEC)",
    "SYS_eventfd": "eventfd(..., EFD_CLOEXEC)",
    "SYS_inotify_init": "inotify_init1(IN_CLOEXEC)",
    "SYS_signalfd": "signalfd(..., SFD_CLOEXEC)",
}
_C27_NUMERIC_CLOEXEC = {
    "O_CLOEXEC": re.compile(r'\b(?:0x0*80000|02000000)[uUlL]*\b'),
    "SOCK_CLOEXEC": re.compile(r'\b(?:0x0*80000|02000000)[uUlL]*\b'),
    "MFD_CLOEXEC": re.compile(r'\b(?:1|0x0*1)[uUlL]*\b'),
    "PERF_FLAG_FD_CLOEXEC": re.compile(r'\b(?:8|0x0*8)[uUlL]*\b'),
}
_C27_FCNTL_CLOEXEC_RE = re.compile(r'\bfcntl\s*\([^;]*F_SETFD[^;]*FD_CLOEXEC')
_C27_POST_FORK_EXEC_RE = re.compile(r'\b(?:execve|execv|execvp|execl)\s*\(')
_C27_CLASS_QUAL_RE = re.compile(r'[A-Za-z0-9_]\s*::\s*$')


_C27_FAST_WORDS = (
    "open(", "openat(", "tt_open_eintr(", "tt_openat_eintr(", "socket(", "socketpair(",
    "pipe(", "pipe2(", "accept(", "accept4(", "dup(", "dup3(",
    "epoll_create(", "epoll_create1(", "eventfd(", "timerfd_create(", "memfd_create(",
    "inotify_init(", "inotify_init1(", "signalfd(", "F_DUPFD", "syscall(",
)


def _c27_flag_has_cloexec(flag_arg: str, req_flag: str, body: str, call_start: int) -> bool:
    if req_flag in flag_arg:
        return True
    num_re = _C27_NUMERIC_CLOEXEC.get(req_flag)
    if num_re and num_re.search(flag_arg):
        return True
    if req_flag == "O_CLOEXEC" and "UFFD_CLOEXEC" in flag_arg:
        return True
    flag_ids = [im.group(1) for im in _BARE_IDENT_RE.finditer(flag_arg) if not im.group(1).isupper()]
    if flag_ids and req_flag in body:
        if any(re.search(rf'\b{re.escape(vid)}\b[^{{}};]*\b{req_flag}\b', body[:call_start]) for vid in flag_ids):
            return True
        if any(re.search(rf'\[[^\]]*\]\s*\([^)]*\b{re.escape(vid)}\b', body[:call_start]) for vid in flag_ids):
            return True
    return False


def check_fd_cloexec_leak(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if not any(w in raw for w in _C27_FAST_WORDS):
            continue
        no_str = cache.stripped_no_strings(rel)
        if not _C27_CALL_RE.search(no_str):
            continue
        is_spawn = (rel == "src/spawn.cpp")
        local_fn_names = {f.name.split("::")[-1] for f in cache.functions(rel)}
        for fn in cache.functions(rel):
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if not _C27_CALL_RE.search(body):
                continue
            if is_spawn and _C27_POST_FORK_EXEC_RE.search(body):
                continue
            param_names: Set[str] = set()
            for seg in _split_top_level_args(fn.params):
                pm = re.search(r'([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=[^,]*)?$', seg.strip())
                if pm:
                    param_names.add(pm.group(1))
            for cm in _C27_CALL_RE.finditer(body):
                pre_c = body[max(0, cm.start() - 2):cm.start()]
                if pre_c.endswith(".") or pre_c == "->":
                    continue
                if _C27_CLASS_QUAL_RE.search(body[max(0, cm.start() - 32):cm.start()]):
                    continue
                cname = cm.group(1)
                pre_tok = body[max(0, cm.start() - 4):cm.start()].rstrip()
                if not pre_tok.endswith("::"):
                    if cname in local_fn_names or cname in param_names:
                        continue
                    if re.search(
                        rf'(?:^|[;{{}}])\s*(?:const\s+|static\s+)?(?:auto\b|[A-Za-z_][\w:<>]*\s*\*?\s*(?:\([^)]*\*\s*)?)\s*\b{cname}\b\s*(?:\)|=(?!=))',
                        body[:cm.start()],
                    ):
                        continue
                end_p = _extract_balanced_parens(body, cm.end() - 1)
                inner = body[cm.end():end_p - 1] if end_p > cm.end() else ""
                args = _split_top_level_args(inner)
                after = body[end_p:end_p + 240]

                if cname == "fcntl":
                    if len(args) >= 2 and re.search(r'\bF_DUPFD\b', args[1]) and not _C27_FCNTL_CLOEXEC_RE.search(after):
                        qual = _qualify_func_name(no_str, fn)
                        findings.append(Finding(
                            check="fd-cloexec-leak",
                            path=rel,
                            line=_line_no(no_str, fn.body_start + 1 + cm.start()),
                            key=f"{qual}:F_DUPFD",
                            message=(
                                f"in `{qual}`: `fcntl(..., F_DUPFD, ...)` leaks fd across exec without CLOEXEC "
                                "(use `F_DUPFD_CLOEXEC`)"
                            ),
                        ))
                        break
                    continue

                if cname == "syscall":
                    if not args:
                        continue
                    sysno = args[0].strip()
                    if sysno in _C27_RAW_SYS_NO_FLAG:
                        if _C27_FCNTL_CLOEXEC_RE.search(after):
                            continue
                        qual = _qualify_func_name(no_str, fn)
                        findings.append(Finding(
                            check="fd-cloexec-leak",
                            path=rel,
                            line=_line_no(no_str, fn.body_start + 1 + cm.start()),
                            key=f"{qual}:{sysno}",
                            message=(
                                f"in `{qual}`: `syscall({sysno}, ...)` leaks fd across exec without CLOEXEC "
                                f"(use `{_C27_RAW_SYS_NO_FLAG[sysno]}`)"
                            ),
                        ))
                        break
                    if sysno not in _C27_RAW_SYS_REQ:
                        continue
                    arg_idx, req_flag = _C27_RAW_SYS_REQ[sysno]
                    if len(args) <= arg_idx or _C27_FCNTL_CLOEXEC_RE.search(after):
                        continue
                    flag_arg = args[arg_idx]
                    if flag_arg.strip() in param_names:
                        continue
                    if _c27_flag_has_cloexec(flag_arg, req_flag, body, cm.start()):
                        continue
                    qual = _qualify_func_name(no_str, fn)
                    findings.append(Finding(
                        check="fd-cloexec-leak",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + 1 + cm.start()),
                        key=f"{qual}:{sysno}",
                        message=(
                            f"in `{qual}`: `syscall({sysno}, ...)` missing `{req_flag}` (fd leaks across child exec)"
                        ),
                    ))
                    break

                if cname in ("open", "tt_open_eintr") and len(args) not in (2, 3):
                    continue
                if cname in ("openat", "tt_openat_eintr") and len(args) not in (3, 4):
                    continue
                if cname in ("socket", "accept", "dup3", "signalfd") and len(args) != 3:
                    continue
                if cname in ("socketpair", "accept4") and len(args) != 4:
                    continue
                if cname in ("pipe", "dup", "epoll_create", "epoll_create1", "inotify_init1") and len(args) != 1:
                    continue
                if cname == "inotify_init" and not (len(args) == 0 or (len(args) == 1 and args[0] == "")):
                    continue
                if cname in ("pipe2", "eventfd", "timerfd_create", "memfd_create") and len(args) != 2:
                    continue

                if _C27_FCNTL_CLOEXEC_RE.search(after):
                    continue

                if cname in _C27_NO_FLAG_ALTERNATIVE:
                    qual = _qualify_func_name(no_str, fn)
                    findings.append(Finding(
                        check="fd-cloexec-leak",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + 1 + cm.start()),
                        key=f"{qual}:{cname}",
                        message=(
                            f"in `{qual}`: `{cname}()` leaks fd across exec without CLOEXEC "
                            f"(use `{_C27_NO_FLAG_ALTERNATIVE[cname]}`)"
                        ),
                    ))
                    break

                arg_idx, req_flag = _C27_REQ_FLAG[cname]
                flag_arg = args[arg_idx]
                # Forwarding wrappers (e.g. tt_open_eintr(path, flags, mode)) pass caller's flags through
                if flag_arg.strip() in param_names:
                    continue
                if _c27_flag_has_cloexec(flag_arg, req_flag, body, cm.start()):
                    continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="fd-cloexec-leak",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + 1 + cm.start()),
                    key=f"{qual}:{cname}",
                    message=(
                        f"in `{qual}`: `{cname}()` missing `{req_flag}` (fd leaks across child exec)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 28: Unbounded raw C-string functions on guest string params in WINAPI
# ---------------------------------------------------------------------------

_C28_CRT_SKIP_PREFIXES = ("crt", "msvcrt", "ucrt", "vcruntime")
_C28_STR_PARAM_RE = re.compile(
    r'(?:\b(?:const\s+)?(?:char|WCHAR|wchar_t|OLECHAR|CHAR|TCHAR)\s*\*'
    r'|\b(?:LPC?STR|LPC?WSTR|LPC?OLESTR|LPC?TSTR|PC?STR|PC?WSTR|BSTR)\b)'
    r'\s*(?:const\s+|restrict\s+|__restrict\s+)*([A-Za-z_]\w*)\s*(?:,|$)'
)
_C28_RAW_STR_CALL_RE = re.compile(r'\b(strlen|wcslen|strcmp|strcpy|wcscmp|wcscpy)\s*\(')
_C28_FAST_WORDS = ("strlen(", "wcslen(", "strcmp(", "strcpy(", "wcscmp(", "wcscpy(")
_C28_SAFE_STR_GUARD_RE = re.compile(
    r'\b(?:tt_safe_[cw]?strnlen|tt_mem_readable|tt_probe_read\w*|tt_probe_(?:c|w)?str\w*|'
    r'tt_seh_guard|tt_peek_\w+|tt_copy_str\w*|probe_rd\w*|probe_read\w*|probe_str\w*|w32_probe_r\w*)\s*\('
)


def _c28_is_str_probed(pre: str, pn: str) -> bool:
    if "tt_seh_guard" in pre:
        return True
    if pn not in pre:
        return False
    for m in _C28_SAFE_STR_GUARD_RE.finditer(pre):
        end_p = _extract_balanced_parens(pre, m.end() - 1)
        grp = pre[m.end():end_p - 1] if end_p > m.end() else pre[m.end():]
        if pn in grp and any(im.group(1) == pn for im in _BARE_IDENT_RE.finditer(grp)):
            return True
    return False


def check_unbounded_guest_cstr(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    exp_syms = cache.exported_symbols()
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        base = os.path.basename(rel)
        if base.startswith(_C28_CRT_SKIP_PREFIXES):
            continue
        raw = cache.raw(rel)
        if not any(w in raw for w in _C28_FAST_WORDS):
            continue
        if "WINAPI" not in raw and "__stdcall" not in raw and "STDAPI" not in raw and "APIENTRY" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if (fn.name not in exp_syms and bare not in exp_syms) or not _EXPORT_WINAPI_RE.search(fn.hdr):
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if not any(w in body for w in _C28_FAST_WORDS):
                continue
            str_params: List[str] = []
            for seg in _split_top_level_args(fn.params):
                s = seg.strip()
                if "**" in s:
                    continue
                pm = _C28_STR_PARAM_RE.search(s)
                if pm:
                    str_params.append(pm.group(1))
            if not str_params:
                continue
            pset = set(str_params)
            for cm in _C28_RAW_STR_CALL_RE.finditer(body):
                pre_c = body[max(0, cm.start() - 2):cm.start()]
                if pre_c.endswith(".") or pre_c == "->":
                    continue
                cname = cm.group(1)
                end_p = _extract_balanced_parens(body, cm.end() - 1)
                inner = body[cm.end():end_p - 1] if end_p > cm.end() else ""
                args = _split_top_level_args(inner)
                check_args = args[:1] if cname in ("strlen", "wcslen") else args[:2]
                hit_pn = None
                for arg in check_args:
                    am = _IDENT_ONLY_RE.match(arg)
                    if am and am.group(1) in pset:
                        hit_pn = am.group(1)
                        break
                if hit_pn and not _c28_is_str_probed(body[:cm.start()], hit_pn):
                    findings.append(Finding(
                        check="unbounded-guest-cstr",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + 1 + cm.start()),
                        key=f"{fn.name}:{hit_pn}",
                        message=(
                            f"exported WINAPI `{fn.name}` calls unbounded `{cname}({hit_pn}, ...)` "
                            "on guest string parameter without prior `tt_safe_*strnlen`/`tt_mem_readable`/`tt_probe_read*`/`tt_seh_guard`"
                        ),
                    ))
                    break
    return findings


# ---------------------------------------------------------------------------
# Check 29: Raw handle-table lookup before checking Windows pseudo-handles
# ---------------------------------------------------------------------------

_C29_HANDLE_PARAM_RE = re.compile(r'\bHANDLE\s+([A-Za-z_]\w*)\s*(?:,|$)')
_C29_RAW_LOOKUP_RE = re.compile(r'\b(tt_handle_get|tt::handle|tt_nt_ref)\s*\(')
_C29_PSEUDO_CHECK_RE = re.compile(
    r'\b(?:tt_is_pseudo_handle|tt_is_pseudo_token|NtCurrentProcess|NtCurrentThread|'
    r'GetCurrentProcess|GetCurrentThread|is_current_process|is_current_thread|'
    r'tt_vm_target|tt_process_self|is_self)\b|'
    r'(?:==|!=)\s*(?:\([^;{}()]*\)\s*)*-\s*[12456]\b|'
    r'0x[fF]{8,16}'
)
_C29_PROC_TOK_NAME_RE = re.compile(r'(?:Process|Token|Proc|Tok)', re.IGNORECASE)
_C29_TOK_NAME_RE = re.compile(r'(?:Token|Tok)', re.IGNORECASE)


_C29_FAST_WORDS = ("tt_handle_get(", "tt::handle(", "tt_nt_ref(")


def check_pseudo_handle_raw_lookup(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    exp_syms = cache.exported_symbols()
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if not any(w in raw for w in _C29_FAST_WORDS):
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            is_nt_or_api = (
                bare.startswith(("tt_Nt", "tt_Zw"))
                or fn.name in exp_syms
                or bare in exp_syms
            )
            if not is_nt_or_api or "HANDLE" not in fn.params:
                continue
            h_params = [pm.group(1) for pm in _C29_HANDLE_PARAM_RE.finditer(fn.params)]
            if not h_params:
                continue
            hset = set(h_params)
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if not _C29_RAW_LOOKUP_RE.search(body):
                continue
            for lm in _C29_RAW_LOOKUP_RE.finditer(body):
                lfn = lm.group(1)
                end_p = _extract_balanced_parens(body, lm.end() - 1)
                inner = body[lm.end():end_p - 1] if end_p > lm.end() else ""
                args = _split_top_level_args(inner)
                if not args:
                    continue
                am = _IDENT_ONLY_RE.match(args[0])
                if not am or am.group(1) not in hset:
                    continue
                hp = am.group(1)
                obj_type = args[1].strip() if len(args) >= 2 else ""
                # Determine if this lookup targets Process / Thread / Token (and whether lfn already handles it)
                needs_pseudo = False
                want_kind = ""
                if lfn == "tt_nt_ref":
                    if obj_type == "TT_OBJ_CUSTOM" and _C29_TOK_NAME_RE.search(hp):
                        needs_pseudo = True
                        want_kind = "token (-4/-5/-6)"
                elif lfn in ("tt_handle_get", "tt::handle"):
                    if obj_type == "TT_OBJ_PROCESS":
                        needs_pseudo = True
                        want_kind = "process (-1)"
                    elif obj_type in ("", "0", "TT_OBJ_CUSTOM") and _C29_PROC_TOK_NAME_RE.search(hp):
                        needs_pseudo = True
                        want_kind = "process (-1) / token (-4..-6)"
                if not needs_pseudo:
                    continue
                pre = body[:lm.start()]
                if _C29_PSEUDO_CHECK_RE.search(pre) or re.search(rf'\b{re.escape(hp)}\s*\)*\s*<\s*0\b', pre):
                    continue
                findings.append(Finding(
                    check="pseudo-handle-raw-lookup",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + 1 + lm.start()),
                    key=f"{fn.name}:{hp}",
                    message=(
                        f"in `{fn.name}`: passes HANDLE `{hp}` to `{lfn}()` for {want_kind} "
                        "before checking Windows pseudo-handles (`-1`/`-2`/`-4..-6`)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 30: Size-query WINAPI/COM functions unconditionally rejecting !buf
# ---------------------------------------------------------------------------

_C30_QUERY_NAME_RE = re.compile(
    r'^(?:tt_)?(?:Get|Query|Enum|Read|Export|Lookup|CertGet|CryptGet|BCryptGet|NCryptGet|Wmi|RegQuery|RegGet|NtQuery|ZwQuery)'
)
_C30_BUF_PARAM_RE = re.compile(
    r'(?:\*|\b(?:LPVOID|PVOID|LPBYTE|PBYTE|LPSTR|LPWSTR|LPCH|LPWCH|LPTSTR)\b)\s*(?:const\s+|restrict\s+|__restrict\s+)*'
    r'(buf|pbBuf|pbData|pData|lpBuffer|lpData|pBuffer|pvData|pvBuffer|pOut|pbOut|pbOutput|pOutput|out_buf|lpOutBuffer)\s*(?:,|$)'
)
_C30_SIZE_PARAM_RE = re.compile(
    r'(?:\*|\b(?:LPDWORD|PDWORD|PULONG|PSIZE_T|PUINT|PINT|LPINT|LPUINT)\b)\s*(?:const\s+|restrict\s+|__restrict\s+)*'
    r'(pcbData|lpcbData|pdwSize|pcbSize|pcbBuf|pcbOutput|pcbResult|pcbNeeded|pcbReturned|'
    r'lpdwBufferLength|lpdwSize|pcch|lpcch|pulSize|pSize|pnSize|out_len|ret_len|pcbLen)\s*(?:,|$)'
)
_C30_REJECT_RET_RE = re.compile(
    r'\b(?:ERROR_INVALID_PARAMETER|E_INVALIDARG|E_POINTER|FALSE|ST_INVALID_PARAMETER|0xC000000D)\b'
)
_C30_IF_START_RE = re.compile(r'\bif\s*\(')


def check_size_query_null_buf_reject(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    exp_syms = cache.exported_symbols()
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if not ("WINAPI" in raw or "__stdcall" in raw or "STDAPI" in raw or "HRESULT" in raw):
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if not _C30_QUERY_NAME_RE.match(bare):
                continue
            is_api = (fn.name in exp_syms or bare in exp_syms or bool(_C24_WINAPI_COM_HDR_RE.search(fn.hdr)))
            if not is_api:
                continue
            bm = _C30_BUF_PARAM_RE.search(fn.params)
            sm = _C30_SIZE_PARAM_RE.search(fn.params)
            if not bm or not sm:
                continue
            bseg_start = fn.params.rfind(",", 0, bm.start()) + 1
            if re.search(r'\bconst\b', fn.params[bseg_start:bm.start()]):
                continue
            buf_p, sz_p = bm.group(1), sm.group(1)
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            head = body[:260]
            null_buf_re = re.compile(rf'(?:!\s*{re.escape(buf_p)}\b|{re.escape(buf_p)}\s*==\s*(?:nullptr|NULL|0))')
            for im in _C30_IF_START_RE.finditer(head):
                cond_end = _extract_balanced_parens(body, im.end() - 1)
                cond = body[im.end():cond_end - 1] if cond_end > im.end() else ""
                nbm = null_buf_re.search(cond)
                if not nbm:
                    continue
                if re.search(rf'{null_buf_re.pattern}\s*&&|&&\s*{null_buf_re.pattern}', cond):
                    continue
                after_if = body[cond_end:cond_end + 180]
                rest_i = 0
                while rest_i < len(after_if) and after_if[rest_i].isspace():
                    rest_i += 1
                if rest_i < len(after_if) and after_if[rest_i] == "{":
                    end_b = _extract_balanced_braces(after_if, rest_i)
                    then_blk = after_if[rest_i:end_b]
                else:
                    semi = after_if.find(";", rest_i)
                    then_blk = after_if[rest_i:semi + 1] if semi >= 0 else after_if
                if "return" in then_blk and _C30_REJECT_RET_RE.search(then_blk) and sz_p not in then_blk:
                    qual = _qualify_func_name(no_str, fn)
                    findings.append(Finding(
                        check="size-query-null-buf-reject",
                        path=rel,
                        line=_line_no(no_str, fn.body_start + 1 + im.start()),
                        key=f"{qual}:{buf_p}",
                        message=(
                            f"in `{qual}`: entry guard rejects `!{buf_p}` without allowing NULL-buffer size query via `{sz_p}`"
                        ),
                    ))
                    break
    return findings


# ---------------------------------------------------------------------------
# Check 31: Unaligned CMSG_DATA deref & setsockopt/getsockopt type mismatches
# ---------------------------------------------------------------------------

_C31_CMSG_CAST_RE = re.compile(
    r'\*\s*\(\s*(?!\s*(?:const\s+)?(?:unsigned\s+char|char|uint8_t|BYTE|void)\s*\*)[^;{}()]+\*\s*\)\s*CMSG_DATA\s*\(|'
    r'\breinterpret_cast\s*<\s*(?!\s*(?:const\s+)?(?:unsigned\s+char|char|uint8_t|BYTE|void)\s*\*)[^>]+>\s*\(\s*CMSG_DATA\s*\('
)
_C31_SOCKOPT_RE = re.compile(r'(?<!\.)(?<!->)\b(setsockopt|getsockopt)\s*\(')
_C31_TIMEVAL_BAD_LEN_RE = re.compile(r'\bsizeof\s*\(\s*(?:BOOL|DWORD|int|uint32_t|ULONG|LONG)\s*\)|\b4[uUlL]?\b')
_C31_BYTE_BAD_LEN_RE = re.compile(r'\bsizeof\s*\(\s*(?:BYTE|uint8_t|unsigned\s+char|char|BOOLEAN|bool)\s*\)|\b1[uUlL]?\b')
_C31_TIMEVAL_OPTS = frozenset(("SO_RCVTIMEO", "SO_SNDTIMEO", "SO_LINGER"))
_C31_INT_OPTS = frozenset((
    "IPV6_MULTICAST_HOPS", "IPV6_MULTICAST_LOOP", "IPV6_UNICAST_HOPS",
    "SO_REUSEADDR", "SO_KEEPALIVE", "SO_BROADCAST", "TCP_NODELAY",
))


def check_cmsg_or_setsockopt_mismatch(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        has_cmsg = "CMSG_DATA" in raw
        has_sockopt = ("setsockopt" in raw or "getsockopt" in raw)
        if not (has_cmsg or has_sockopt):
            continue
        no_str = cache.stripped_no_strings(rel)
        if has_cmsg:
            for cm in _C31_CMSG_CAST_RE.finditer(no_str):
                enclosing, _ = find_enclosing_function(no_str, cm.start())
                findings.append(Finding(
                    check="cmsg-or-setsockopt-mismatch",
                    path=rel,
                    line=_line_no(no_str, cm.start()),
                    key=f"{enclosing}:cmsg",
                    message=(
                        f"in `{enclosing}`: unaligned typed dereference/cast of `CMSG_DATA(...)` "
                        "(use `memcpy` to/from an aligned local)"
                    ),
                ))
        if has_sockopt:
            for fn in cache.functions(rel):
                body = no_str[fn.body_start + 1:fn.body_end - 1]
                if not _C31_SOCKOPT_RE.search(body):
                    continue
                for sm in _C31_SOCKOPT_RE.finditer(body):
                    sfn = sm.group(1)
                    end_p = _extract_balanced_parens(body, sm.end() - 1)
                    inner = body[sm.end():end_p - 1] if end_p > sm.end() else ""
                    args = _split_top_level_args(inner)
                    if len(args) != 5:
                        continue
                    opt = args[2].strip()
                    val_arg = args[3].strip()
                    len_arg = args[4].strip()
                    qual = _qualify_func_name(no_str, fn)
                    if opt in _C31_TIMEVAL_OPTS:
                        # Check len_arg directly OR the type of `&var` in val_arg
                        bad = bool(_C31_TIMEVAL_BAD_LEN_RE.search(len_arg))
                        if not bad:
                            vm = re.search(r'&\s*([A-Za-z_]\w*)\b', val_arg)
                            if vm and re.search(
                                rf'\b(?:BOOL|DWORD|int|uint32_t|ULONG|LONG)\s+{re.escape(vm.group(1))}\b',
                                body[:sm.start()],
                            ):
                                bad = True
                        if bad:
                            expect_t = "struct linger" if opt == "SO_LINGER" else "struct timeval"
                            findings.append(Finding(
                                check="cmsg-or-setsockopt-mismatch",
                                path=rel,
                                line=_line_no(no_str, fn.body_start + 1 + sm.start()),
                                key=f"{qual}:{opt}",
                                message=(
                                    f"in `{qual}`: `{sfn}(..., {opt}, ...)` passes scalar BOOL/DWORD/int "
                                    f"instead of Linux `{expect_t}`"
                                ),
                            ))
                            break
                    elif opt in _C31_INT_OPTS:
                        bad = bool(_C31_BYTE_BAD_LEN_RE.search(len_arg))
                        if not bad:
                            vm = re.search(r'&\s*([A-Za-z_]\w*)\b', val_arg)
                            if vm and re.search(
                                rf'\b(?:BYTE|uint8_t|unsigned\s+char|char|BOOLEAN|bool)\s+{re.escape(vm.group(1))}\b',
                                body[:sm.start()],
                            ):
                                bad = True
                        if bad:
                            findings.append(Finding(
                                check="cmsg-or-setsockopt-mismatch",
                                path=rel,
                                line=_line_no(no_str, fn.body_start + 1 + sm.start()),
                                key=f"{qual}:{opt}",
                                message=(
                                    f"in `{qual}`: `{sfn}(..., {opt}, ...)` passes 1-byte/char/bool "
                                    "instead of Linux `int`"
                                ),
                            ))
                            break
    return findings


# ---------------------------------------------------------------------------
# Check 32: Guest virtual address truncated to 32-bit DWORD/uint32_t on x64
# ---------------------------------------------------------------------------

_C32_TRUNC_RE = re.compile(
    r'\(\s*(?:DWORD|uint32_t|ULONG|UINT32)\s*\)\s*\(\s*(?:uintptr_t|ULONG_PTR)\s*\)\s*([A-Za-z_][\w.>-]*)|'
    r'\bstatic_cast\s*<\s*(?:DWORD|uint32_t|ULONG|UINT32)\s*>\s*\(\s*reinterpret_cast\s*<\s*(?:uintptr_t|ULONG_PTR)\s*>\s*\(\s*([A-Za-z_][\w.>-]*)\s*\)\s*\)'
)
_C32_PP_RE = re.compile(r'^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b(.*)$')
_C32_32BIT_COND_RE = re.compile(r'__i386__|!\s*defined\s*\(\s*__x86_64__\s*\)|!\s*TT_64|TT_32')
_C32_SAFE_EXPR_RE = re.compile(
    r'&\s*0x[0-9a-fA-F]+|>>\s*\d+|\^|\b(?:LODWORD|HIDWORD|LOWORD|HIWORD|PtrToUlong|HandleToULong|TT_TRACE|tt_log|snprintf|printf|fprintf)\b|'
    r'sizeof\s*\(\s*void\s*\*\s*\)\s*==\s*4|!\s*TT_64'
)
_C32_HANDLE_OR_ID_RE = re.compile(
    r'(?:pid|tid|hwnd|hkey|handle|id|sock|fd|key|atom|resid|ordinal|resource|index|idx|port|cookie|token|hash|'
    r'UniqueProcess|UniqueThread|OwningThread|hwndInsertAfter|hkl|hobj|hdc|hmenu|hicon|hcursor|hbr|hpen|hfont|hrgn|hbmp|hpal|hacc|himc|hdwp|hdesk|hwinsta|hmon|session|ord_or_name)$',
    re.IGNORECASE,
)
_C32_FAST_WORDS = ("uintptr_t)", "ULONG_PTR)", "uintptr_t>", "ULONG_PTR>")
_C32_NON_VA_TYPE_RE = re.compile(
    r'\b(?:HANDLE|HWND|HKL|HGDIOBJ|HDC|HMENU|HKEY|HICON|HCURSOR|HBRUSH|HPEN|HFONT|HRGN|HBITMAP|HPALETTE|HIMC|HDWP|HDESK|HWINSTA|HMONITOR|LPARAM|WPARAM|SOCKET)\b'
)
_C32_LOCAL_HANDLE_DECL_RE = re.compile(
    r'\b(?:HANDLE|HWND|HKL|HGDIOBJ|HDC|HMENU|HKEY|HICON|HCURSOR|HBRUSH|HPEN|HFONT|HRGN|HBITMAP|HPALETTE|HIMC|HDWP|HDESK|HWINSTA|HMONITOR|LPARAM|WPARAM|SOCKET)\s+([A-Za-z_]\w*)\b'
)
_C32_INTRESOURCE_RE = re.compile(r'\bIS_INTRESOURCE\b|0x[fF]{4}[uUlL]*\b|0x10000[uUlL]*\b|65536[uUlL]*\b')
_C32_OPAQUE_USERDATA_LEAVES = frozenset((
    "h", "hp", "ht", "hwnd", "hk", "hs", "arg", "e", "ctx", "old", "eff",
))


def _c32_32bit_lines(raw: str) -> Set[int]:
    """Return 1-based line numbers guarded by a 32-bit-only preprocessor branch."""
    guarded: Set[int] = set()
    # stack entries: (is_32bit_branch, in_else_of_x64_branch)
    stack: List[Tuple[bool, bool]] = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        m = _C32_PP_RE.match(line)
        if m:
            kw, rest = m.group(1), m.group(2)
            if kw == "ifndef":
                stack.append(("__x86_64__" in rest, False))
            elif kw == "ifdef":
                stack.append(("__i386__" in rest, "__x86_64__" in rest))
            elif kw == "if":
                is32 = bool(_C32_32BIT_COND_RE.search(rest))
                is64 = ("defined(__x86_64__)" in rest or "TT_64" in rest) and not is32
                stack.append((is32, is64))
            elif kw == "else":
                if stack:
                    was32, was64 = stack.pop()
                    stack.append((was64, False))
            elif kw == "elif":
                if stack:
                    stack.pop()
                    is32 = bool(_C32_32BIT_COND_RE.search(rest))
                    stack.append((is32, False))
            elif kw == "endif":
                if stack:
                    stack.pop()
            continue
        if any(s[0] for s in stack):
            guarded.add(lineno)
    return guarded


def check_guest_va_u32_truncation(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h")) or not rel.startswith(("src/", "include/")):
            continue
        raw = cache.raw(rel)
        if not any(w in raw for w in _C32_FAST_WORDS):
            continue
        no_str = cache.stripped_no_strings(rel)
        if not _C32_TRUNC_RE.search(no_str):
            continue
        lines32 = _c32_32bit_lines(raw)
        is_ui = os.path.basename(rel).startswith(("user32", "xembed", "xwindow", "wayland"))
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if bare == "Hash":
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if not any(w in body for w in _C32_FAST_WORDS) or not _C32_TRUNC_RE.search(body):
                continue
            handle_vars: Set[str] = set()
            for seg in _split_top_level_args(fn.params):
                if _C32_NON_VA_TYPE_RE.search(seg):
                    pm = re.search(r'([A-Za-z_]\w*)\s*$', seg.strip())
                    if pm:
                        handle_vars.add(pm.group(1))
            for hm in _C32_LOCAL_HANDLE_DECL_RE.finditer(body):
                handle_vars.add(hm.group(1))
            for tm in _C32_TRUNC_RE.finditer(body):
                if body[tm.end():tm.end() + 8].lstrip().startswith(("(", "<")):
                    continue
                expr = (tm.group(1) or tm.group(2) or "").strip()
                abs_pos = fn.body_start + 1 + tm.start()
                line = _line_no(no_str, abs_pos)
                if line in lines32:
                    continue
                ls = body.rfind("\n", 0, tm.start()) + 1
                le = body.find("\n", tm.end())
                line_text = body[ls:len(body) if le < 0 else le]
                if _C32_SAFE_EXPR_RE.search(line_text):
                    continue
                if expr.endswith(".custom.data") or "->custom.data" in expr or "u.custom.data" in expr:
                    continue
                leaf = expr.split("->")[-1].split(".")[-1]
                if leaf in handle_vars or leaf in _C32_OPAQUE_USERDATA_LEAVES or _C32_HANDLE_OR_ID_RE.search(leaf):
                    continue
                if is_ui and leaf in ("parent", "owner", "child", "win", "w"):
                    continue
                ctx_pre = body[max(0, ls - 240):le if le >= 0 else len(body)]
                if _C32_INTRESOURCE_RE.search(ctx_pre):
                    continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="guest-va-u32-truncation",
                    path=rel,
                    line=line,
                    key=f"{qual}:{leaf}",
                    message=(
                        f"in `{qual}`: narrows pointer/VA `{expr}` via `{tm.group(0).strip()}` "
                        "(truncates 64-bit guest addresses on x86_64)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 33: Missing WINAPI / __stdcall on TT_EXPORTS & COM virtual methods
# ---------------------------------------------------------------------------

_C33_CDECL_DLL_PREFIXES = (
    "msvcrt", "ucrtbase", "vcruntime", "api-ms-win-crt-", "msvcp", "msvcirt",
    "msvcr", "concrt", "vcomp", "winsqlite3", "libcurl", "zlib", "crtdll",
)
_C33_CALLCONV_OK_RE = re.compile(
    r'\b(?:WINAPI|__stdcall|STDMETHODCALLTYPE|STDAPI|APIENTRY|STDMETHODIMP|CDECL|__cdecl|ms_abi|'
    r'[A-Z0-9_]*FASTCALL|[A-Z0-9_]*THISCALL|fastcall|thiscall)\b'
)
_C33_COM_BASE_RE = re.compile(
    r'\b(?:(?:tt::)?IUnknown|(?:tt::)?IDispatch|(?:tt::)?IInspectable|(?:tt::)?IActivationFactory)\b'
)
_C33_CLASS_HDR_RE = re.compile(r'\b(?:struct|class)\s+([A-Za-z_]\w*)(?:\s+final)?\s*:\s*([^{;]+)\{')
_C33_VIRT_DECL_LINE_RE = re.compile(r'\bvirtual\b([^;{}]*)\(')


def _c33_is_cdecl_dll(dll: str) -> bool:
    return dll.startswith(_C33_CDECL_DLL_PREFIXES)


def check_missing_winapi_on_export(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    # Build map of symbol -> set of DLLs exporting it
    sym_dlls: Dict[str, Set[str]] = {}
    file_sym_dlls: Dict[Tuple[str, str], Set[str]] = {}
    xre = re.compile(
        r'\bTT_X(?:NT)?\(\s*([A-Za-z_]\w*)\s*\)|'
        r'\{\s*"[^"]+"\s*,\s*(?:\(\s*void\s*\*\s*\)\s*)?&?\s*([A-Za-z_][\w:]*)\s*\}'
    )
    for exp_rel, dll, _, blk in cache.tt_export_blocks():
        for xm in xre.finditer(blk):
            sym = ("tt_" + xm.group(1)) if xm.group(1) else xm.group(2)
            if sym in ("nullptr", "NULL"):
                continue
            sym_dlls.setdefault(sym, set()).add(dll)
            file_sym_dlls.setdefault((exp_rel, sym), set()).add(dll)
            bare = sym.split("::")[-1]
            if bare != sym:
                sym_dlls.setdefault(bare, set()).add(dll)
                file_sym_dlls.setdefault((exp_rel, bare), set()).add(dll)

    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        no_str = cache.stripped_no_strings(rel)

        # (a) Exported functions in non-cdecl DLLs missing calling convention
        if rel.endswith(".cpp"):
            for fn in cache.functions(rel):
                bare = fn.name.split("::")[-1]
                is_static = bool(re.search(r'\bstatic\b', fn.hdr))
                if is_static:
                    # Internal-linkage `static` functions can only be exported from the same TU
                    dlls = file_sym_dlls.get((rel, fn.name)) or file_sym_dlls.get((rel, bare))
                else:
                    dlls = sym_dlls.get(fn.name) or sym_dlls.get(bare)
                if not dlls:
                    continue
                if all(_c33_is_cdecl_dll(d) for d in dlls):
                    continue
                if "..." in fn.params:
                    continue
                if _C33_CALLCONV_OK_RE.search(fn.hdr):
                    continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="missing-winapi-on-export",
                    path=rel,
                    line=fn.start_line,
                    key=f"{qual}:export",
                    message=(
                        f"exported function `{qual}` (in `{sorted(dlls)[0]}`) is missing `WINAPI` / `__stdcall` "
                        "(SysV ABI mismatch crashes guest callers on x86_64/i386)"
                    ),
                ))

        # (b) Virtual methods in COM/WinRT structs missing WINAPI / STDMETHODCALLTYPE
        if "virtual" in raw and _C33_COM_BASE_RE.search(raw):
            for cm in _C33_CLASS_HDR_RE.finditer(no_str):
                cname, bases = cm.group(1), cm.group(2)
                if not _C33_COM_BASE_RE.search(bases):
                    continue
                end_b = _extract_balanced_braces(no_str, cm.end() - 1)
                cbody = no_str[cm.end() - 1:end_b]
                flat = _flatten_class_top_level(cbody)
                for vm in _C33_VIRT_DECL_LINE_RE.finditer(flat):
                    sig = vm.group(1)
                    if "~" in sig:
                        continue
                    if _C33_CALLCONV_OK_RE.search(sig):
                        continue
                    nm = re.search(r'([A-Za-z_]\w*)\s*$', sig)
                    mname = nm.group(1) if nm else "?"
                    p_end = _extract_balanced_parens(flat, vm.end() - 1)
                    if "..." in flat[vm.end():p_end]:
                        continue
                    line = _line_no(no_str, cm.end() - 1 + vm.start())
                    findings.append(Finding(
                        check="missing-winapi-on-export",
                        path=rel,
                        line=line,
                        key=f"{cname}::{mname}:com_virtual",
                        message=(
                            f"COM/WinRT virtual method `{cname}::{mname}` is missing `WINAPI` / `STDMETHODCALLTYPE` "
                            "(vtable slot uses SysV ABI instead of Windows ms_abi/stdcall)"
                        ),
                    ))
                    break
    return findings


# ---------------------------------------------------------------------------
# Check 34: Linux 4-byte wchar_t / L"..." / glibc wcs* calls in src/
# ---------------------------------------------------------------------------

_C34_WCHAR_T_RE = re.compile(r'\bwchar_t\b')
_C34_WCS_CALL_RE = re.compile(r'\b(wcslen|wcscmp|wcsncmp|wcscpy|wcsncpy|wcschr|wcsrchr|wcsstr|swprintf)\s*\(')
# Single-pass literal tokenizer so normal char literal `'L'` is consumed whole and never split into `L'...'`
_C34_LIT_TOK_RE = re.compile(
    r'(?<![A-Za-z0-9_])(L)(?:"[^"\\\n]*(?:\\.[^"\\\n]*)*"|\'[^\'\\\n]*(?:\\.[^\'\\\n]*)*\')|'
    r'"[^"\\\n]*(?:\\.[^"\\\n]*)*"|\'[^\'\\\n]*(?:\\.[^\'\\\n]*)*\''
)
_C34_FAST_WORDS = ("wchar_t", "wcslen(", "wcscmp(", "wcsncmp(", "wcscpy(", "wcsncpy(", "wcschr(", "wcsrchr(", "wcsstr(", "swprintf(", 'L"', "L'")


def _c34_win32_lines(raw: str) -> Set[int]:
    """Return 1-based line numbers inside `#ifdef _WIN32` / `#if defined(_WIN32)` blocks."""
    guarded: Set[int] = set()
    stack: List[bool] = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        m = _C32_PP_RE.match(line)
        if m:
            kw, rest = m.group(1), m.group(2)
            if kw in ("ifdef", "if"):
                stack.append("_WIN32" in rest and "!" not in rest)
            elif kw == "ifndef":
                stack.append(False)
            elif kw == "else":
                if stack:
                    stack[-1] = False
            elif kw == "elif":
                if stack:
                    stack[-1] = "_WIN32" in rest and "!" not in rest
            elif kw == "endif":
                if stack:
                    stack.pop()
            continue
        if any(stack):
            guarded.add(lineno)
    return guarded


def check_wchar_t_on_linux(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if not any(w in raw for w in _C34_FAST_WORDS):
            continue
        win32_lines = _c34_win32_lines(raw) if "_WIN32" in raw else set()
        no_str = cache.stripped_no_strings(rel)
        reported_lines: Set[int] = set()

        if "wchar_t" in no_str:
            for m in _C34_WCHAR_T_RE.finditer(no_str):
                ln = _line_no(no_str, m.start())
                if ln in win32_lines or ln in reported_lines:
                    continue
                enclosing, _ = find_enclosing_function(no_str, m.start())
                reported_lines.add(ln)
                findings.append(Finding(
                    check="wchar-t-on-linux",
                    path=rel,
                    line=ln,
                    key=f"{enclosing}:wchar_t",
                    message=f"in `{enclosing}`: uses Linux 4-byte `wchar_t` (use 2-byte `WCHAR` / `char16_t`)",
                ))

        for m in _C34_WCS_CALL_RE.finditer(no_str):
            pre_c = no_str[max(0, m.start() - 2):m.start()]
            if pre_c.endswith(".") or pre_c == "->":
                continue
            ln = _line_no(no_str, m.start())
            if ln in win32_lines or ln in reported_lines:
                continue
            enclosing, _ = find_enclosing_function(no_str, m.start())
            reported_lines.add(ln)
            findings.append(Finding(
                check="wchar-t-on-linux",
                path=rel,
                line=ln,
                key=f"{enclosing}:{m.group(1)}",
                message=f"in `{enclosing}`: calls glibc 4-byte `{m.group(1)}()` on Windows 2-byte `WCHAR` (use `tt_wcs*` / UTF-16 helpers)",
            ))

        if 'L"' in raw or "L'" in raw:
            stripped = cache.stripped(rel)
            for m in _C34_LIT_TOK_RE.finditer(stripped):
                if not m.group(1):
                    continue
                ln = _line_no(stripped, m.start())
                if ln in win32_lines or ln in reported_lines:
                    continue
                enclosing, _ = find_enclosing_function(no_str, m.start())
                reported_lines.add(ln)
                findings.append(Finding(
                    check="wchar-t-on-linux",
                    path=rel,
                    line=ln,
                    key=f"{enclosing}:wide_lit",
                    message=f"in `{enclosing}`: uses Linux 4-byte wide literal `L\"...\"`/`L'...'` (use UTF-16 `u\"...\"`/`u'...'`)",
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 35: Raw host `long` / `unsigned long` inside Win32 / packed structs
# ---------------------------------------------------------------------------

_C35_STRUCT_HDR_RE = re.compile(r'\b(?:struct|union)\s+([A-Za-z_]\w*)?(?:\s+__attribute__\s*\(\([^)]*\)\))?\s*(?::[^{;]+)?\{')
_C35_WIN32_FIELD_RE = re.compile(
    r'\b(?:DWORD|WORD|BYTE|WCHAR|HANDLE|HWND|GUID|HRESULT|LARGE_INTEGER|ULARGE_INTEGER|'
    r'UNICODE_STRING|ULONG|LONG|ULONG_PTR|LONG_PTR|PVOID|LPVOID|BSTR|VARIANT|CLSID|IID|NTSTATUS|UINT32|UINT16)\b'
)
_C35_HOST_LONG_FIELD_RE = re.compile(
    r'(?:^|[;{}])\s*(?:const\s+|volatile\s+)?(?:unsigned\s+|signed\s+)?long\b(?!\s+(?:long|double)\b)\s+[*\s]*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?::\s*\d+\s*)?(?:=[^;]+)?;'
)


def _c35_packed_lines(raw: str) -> Set[int]:
    """Return 1-based line numbers inside `#pragma pack(push, ...)` blocks."""
    packed: Set[int] = set()
    depth = 0
    for lineno, line in enumerate(raw.splitlines(), 1):
        if "#pragma" in line and "pack" in line:
            if "push" in line:
                depth += 1
            elif "pop" in line:
                depth = max(0, depth - 1)
            continue
        if depth > 0:
            packed.add(lineno)
    return packed


_C35_HOST_INTERNAL_RE = re.compile(
    r'\b(?:std::|pthread_|tt::|tt_object|tt_thread|CURL|wl_|VkInstance|VkDevice)\b'
)


def check_long_in_win32_struct(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h")) or not rel.startswith(("src/", "include/")):
            continue
        raw = cache.raw(rel)
        if "long" not in raw or ("struct" not in raw and "union" not in raw):
            continue
        no_str = cache.stripped_no_strings(rel)
        packed_lines = _c35_packed_lines(raw) if "pack" in raw else set()
        for sm in _C35_STRUCT_HDR_RE.finditer(no_str):
            end_b = _extract_balanced_braces(no_str, sm.end() - 1)
            sbody = no_str[sm.end() - 1:end_b]
            if "long" not in sbody:
                continue
            start_line = _line_no(no_str, sm.start())
            is_packed = (start_line in packed_lines) or ("packed" in sm.group(0))
            if not is_packed:
                if _C35_HOST_INTERNAL_RE.search(sbody) or not _C35_WIN32_FIELD_RE.search(sbody):
                    continue
            flat = _flatten_class_top_level(sbody)
            lm = _C35_HOST_LONG_FIELD_RE.search(flat)
            if lm:
                sname = sm.group(1) or "<anon>"
                fname = lm.group(1)
                line = _line_no(no_str, sm.end() - 1 + lm.start(1))
                findings.append(Finding(
                    check="long-in-win32-struct",
                    path=rel,
                    line=line,
                    key=f"{sname}:{fname}",
                    message=(
                        f"in struct `{sname}`: field `{fname}` uses host `long`/`unsigned long` "
                        "(8 bytes on Linux x86_64 vs 4 bytes on Windows LLP64; use `LONG`/`ULONG`/`int32_t`/`uint32_t`)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 36: Blocking Linux syscalls missing EINTR handling
# ---------------------------------------------------------------------------

_C36_SYSCALL_RE = re.compile(
    r'\b(read|write|pread|pwrite|poll|ppoll|epoll_wait|epoll_pwait|epoll_pwait2|'
    r'accept|accept4|recv|recvfrom|recvmsg|send|sendto|sendmsg|connect|select|pselect|'
    r'readv|writev|preadv|pwritev|waitpid|wait4|waitid|flock|sem_wait|sem_timedwait|'
    r'nanosleep|clock_nanosleep|syscall)\s*\('
)
_C36_FAST_WORDS = (
    "read(", "write(", "pread(", "pwrite(", "poll(", "ppoll(",
    "epoll_wait(", "epoll_pwait(", "epoll_pwait2(", "accept(", "accept4(",
    "recv(", "recvfrom(", "recvmsg(", "send(", "sendto(", "sendmsg(",
    "connect(", "select(", "pselect(", "readv(", "writev(", "preadv(", "pwritev(",
    "waitpid(", "wait4(", "waitid(", "flock(", "sem_wait(", "sem_timedwait(",
    "nanosleep(", "clock_nanosleep(", "syscall(",
)
_C36_RAW_SYS_BLOCKING = frozenset((
    "SYS_read", "SYS_write", "SYS_pread64", "SYS_pwrite64", "SYS_poll", "SYS_ppoll",
    "SYS_epoll_wait", "SYS_epoll_pwait", "SYS_epoll_pwait2", "SYS_accept", "SYS_accept4",
    "SYS_recvfrom", "SYS_recvmsg", "SYS_sendto", "SYS_sendmsg", "SYS_connect",
    "SYS_select", "SYS_pselect6", "SYS_readv", "SYS_writev", "SYS_preadv", "SYS_pwritev",
    "SYS_wait4", "SYS_waitid", "SYS_flock", "SYS_nanosleep", "SYS_clock_nanosleep",
    "SYS_openat", "SYS_openat2",
))
_C36_DEBUG_FN_RE = re.compile(r'(?:log|dump|trace|crash|handler|abort|panic|print|relay|dbg|test)', re.IGNORECASE)
_C36_WIN_MSG_RE = re.compile(
    r'\b(?:WM_|HDM_|LVM_|TBM_|TVM_|TCM_|TTM_|TB_|SB_|SBM_|UDM_|EM_|PSM_|MCM_|CB_|LB_|BM_|DTM_|PBM_|CBEM_|RB_|PGM_|IPM_|HKM_|ACM_|BCM_|ECM_|CCM_|NM_|MM_)'
)
_C36_EVFD_U64_RE = re.compile(r'\buint64_t\s+\w+\s*(?:=\s*1)?\s*;')


def check_unhandled_eintr_syscall(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if not any(w in raw for w in _C36_FAST_WORDS):
            continue
        no_str = cache.stripped_no_strings(rel)
        has_ui_send = ('"ui.h"' in raw or rel == "src/ui.h")
        local_fn_names = {f.name.split("::")[-1] for f in cache.functions(rel)}
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if _C36_DEBUG_FN_RE.search(bare):
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            if not any(w in body for w in _C36_FAST_WORDS):
                continue
            param_names: Set[str] = set()
            for seg in _split_top_level_args(fn.params):
                pm = re.search(r'([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=[^,]*)?$', seg.strip())
                if pm:
                    param_names.add(pm.group(1))
            for cm in _C36_SYSCALL_RE.finditer(body):
                pre_c = body[max(0, cm.start() - 2):cm.start()]
                if pre_c.endswith(".") or pre_c == "->":
                    continue
                if _C27_CLASS_QUAL_RE.search(body[max(0, cm.start() - 32):cm.start()]):
                    continue
                cname = cm.group(1)
                pre_tok = body[max(0, cm.start() - 4):cm.start()].rstrip()
                if not pre_tok.endswith("::"):
                    if cname in local_fn_names or cname in param_names:
                        continue
                    if re.search(
                        rf'(?:^|[;{{}}])\s*(?:const\s+|static\s+)?(?:auto\b|[A-Za-z_][\w:<>]*\s*\*?\s*(?:\([^)]*\*\s*)?)\s*\b{cname}\b\s*(?:\)|=(?!=))',
                        body[:cm.start()],
                    ):
                        continue
                end_p = _extract_balanced_parens(body, cm.end() - 1)
                inner = body[cm.end():end_p - 1] if end_p > cm.end() else ""
                args = _split_top_level_args(inner)

                label = cname
                if cname == "syscall":
                    if not args or args[0].strip() not in _C36_RAW_SYS_BLOCKING:
                        continue
                    label = args[0].strip()
                else:
                    # Verify POSIX arity to avoid C++ helper collisions
                    arity_ok = (
                        (cname in ("read", "write", "poll", "recvmsg", "sendmsg", "waitpid", "accept", "connect", "readv", "writev") and len(args) == 3)
                        or (cname in ("pread", "pwrite", "ppoll", "epoll_wait", "accept4", "recv", "send", "preadv", "pwritev", "wait4", "waitid", "clock_nanosleep") and len(args) == 4)
                        or (cname in ("epoll_pwait", "select") and len(args) == 5)
                        or (cname in ("recvfrom", "sendto", "pselect", "epoll_pwait2") and len(args) == 6)
                        or (cname in ("flock", "nanosleep", "sem_timedwait") and len(args) == 2)
                        or (cname == "sem_wait" and len(args) == 1)
                    )
                    if not arity_ok:
                        continue
                    # Skip Win32 UI helper `send(hwnd, WM_..., wp, lp)` only when ui.h is included or Win32 msg constant is passed
                    if cname == "send" and (has_ui_send or _C36_WIN_MSG_RE.search(args[1])):
                        continue
                    # Exempt non-blocking calls & stdio debug writes
                    if cname == "write" and args[0].strip() in ("1", "2", "STDOUT_FILENO", "STDERR_FILENO"):
                        continue
                    if cname in ("recvmsg", "sendmsg") and "MSG_DONTWAIT" in args[2]:
                        continue
                    if cname in ("recv", "recvfrom", "send", "sendto") and "MSG_DONTWAIT" in args[3]:
                        continue
                    if cname in ("waitpid", "wait4") and "WNOHANG" in args[2]:
                        continue
                    if cname == "waitid" and "WNOHANG" in args[3]:
                        continue
                    if cname == "flock" and ("LOCK_NB" in args[1] or "LOCK_UN" in args[1]):
                        continue
                    if cname in ("read", "write"):
                        if re.search(r'\b\w*(?:wake|evfd|efd|notify_fd|sig_fd)\w*\b', args[0], re.IGNORECASE):
                            continue
                        pre_win = body[max(0, cm.start() - 260):cm.start()]
                        if "wake_fd" in pre_win or (_C36_EVFD_U64_RE.search(pre_win) and ("POLLIN" in pre_win or "sizeof" in args[2] or args[2].strip() == "8")):
                            continue
                    if cname == "poll" and (args[-1].strip() == "0" or args[0].strip() in ("NULL", "nullptr", "0")):
                        continue
                    if cname == "epoll_wait" and args[-1].strip() == "0":
                        continue
                    if cname in ("epoll_pwait", "epoll_pwait2") and args[3].strip() == "0":
                        continue
                    if cname == "connect" and "SOCK_DGRAM" in body[:cm.start()]:
                        continue
                    if cname in ("accept", "accept4") and "POLLIN" in body[max(0, cm.start() - 160):cm.start()] and "continue" in body[end_p:end_p + 180]:
                        continue
                    # Short spin-backoff nanosleep(&ts, nullptr) inside a retry loop wakes early harmlessly;
                    # flag nanosleep with non-NULL rem OR standalone non-loop nanosleep / clock_nanosleep
                    if cname == "nanosleep":
                        rem_arg = args[1].strip()
                        if rem_arg in ("NULL", "nullptr", "0") and _c52_in_enclosing_loop(body, 0, cm.start()):
                            continue
                        if rem_arg in ("NULL", "nullptr", "0") and (
                            re.search(r'(?:backoff|spin|sleep|pause|late)', bare, re.IGNORECASE)
                            or re.search(r'\bnap\b', args[0])
                        ):
                            continue
                    if cname == "clock_nanosleep":
                        rem_arg = args[3].strip()
                        if rem_arg in ("NULL", "nullptr", "0") and "TIMER_ABSTIME" not in args[1] and _c52_in_enclosing_loop(body, 0, cm.start()):
                            continue

                # Per-call EINTR check (after this call, never from an unrelated earlier EINTR loop)
                local_win = body[cm.start():min(len(body), end_p + 600)]
                if "EINTR" in local_win:
                    continue
                # Prior-context NONBLOCK check (only for fd/socket I/O calls, not poll/wait/flock/sem/sleep)
                if cname in ("read", "write", "recv", "recvfrom", "recvmsg", "send", "sendto", "sendmsg", "accept", "accept4", "connect"):
                    pre_nb = body[:end_p]
                    if "SOCK_NONBLOCK" in pre_nb or "O_NONBLOCK" in pre_nb or "EFD_NONBLOCK" in pre_nb:
                        continue
                # Exempt tiny passthrough wrappers that return the raw syscall result directly to caller
                if re.match(r'^\s*return\s*$', body[:cm.start()]):
                    continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="unhandled-eintr-syscall",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + 1 + cm.start()),
                    key=f"{qual}:{label}",
                    message=(
                        f"in `{qual}`: blocking `{label}()` has no `EINTR` retry/handling "
                        "(Titania's SIG_SUSPEND/SIG_IOWAKE signals can interrupt syscalls)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 37: Async-signal-unsafe calls inside sa_handler / sa_sigaction handlers
# ---------------------------------------------------------------------------

_C37_REG_RE = re.compile(r'\.\s*sa_(?:handler|sigaction)\s*=\s*(?:(?:\([^)]*\)\s*)?&?\s*([A-Za-z_]\w*)|(\[[^\]]*\]\s*\([^)]*\)\s*\{))')
_C37_SIGNAL_CALL_RE = re.compile(r'(?<!\.)(?<!->)\bsignal\s*\(')
_C37_SKIP_HANDLERS = frozenset(("SIG_DFL", "SIG_IGN", "SIG_ERR", "NULL", "nullptr", "h", "prev", "old", "fn", "cb"))
_C37_UNSAFE_RE = re.compile(
    r'\b(malloc|calloc|realloc|free|pthread_mutex_lock|fprintf|printf)\s*\(|'
    r'\b(std::string|(?:Sysv)?ScopedLock|SysvScoped(?:Rd|Wr)Lock)\b|'
    r'(?:\.|->)\s*(push_back|emplace_back)\s*\(|'
    r'(?<!\.)(?<!->)\b(new|delete)(?:\s*\[\s*\])?\s+(?!\()'
)


def _c37_scan_handler_body(body: str, rel: str, no_str: str, base_off: int, hname: str) -> Optional[Finding]:
    for um in _C37_UNSAFE_RE.finditer(body):
        tok = um.group(1) or um.group(2) or um.group(3) or um.group(4)
        return Finding(
            check="signal-handler-unsafe-call",
            path=rel,
            line=_line_no(no_str, base_off + um.start()),
            key=f"{hname}:{tok}",
            message=(
                f"in signal handler `{hname}`: async-signal-unsafe `{tok}` called inside signal handler "
                "(can deadlock heap/stdio/mutexes; defer to a watcher thread or use raw `write(2, ...)`)"
            ),
        )
    return None


def check_signal_handler_unsafe_call(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    # Pass 1: collect all registered signal handlers across all TUs (sa_handler, sa_sigaction, signal())
    named_handlers: Set[str] = set()
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if "sa_handler" not in raw and "sa_sigaction" not in raw and "signal(" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        for rm in _C37_REG_RE.finditer(no_str):
            if rm.group(1):
                hname = rm.group(1)
                if hname not in _C37_SKIP_HANDLERS:
                    named_handlers.add(hname)
            elif rm.group(2):
                brace = rm.end() - 1
                end_b = _extract_balanced_braces(no_str, brace)
                lbody = no_str[brace + 1:end_b - 1]
                enclosing, _ = find_enclosing_function(no_str, rm.start())
                f = _c37_scan_handler_body(lbody, rel, no_str, brace + 1, f"{enclosing}:<lambda>")
                if f:
                    findings.append(f)
        if "signal(" in raw:
            for sm in _C37_SIGNAL_CALL_RE.finditer(no_str):
                if _C27_CLASS_QUAL_RE.search(no_str[max(0, sm.start() - 32):sm.start()]):
                    continue
                end_p = _extract_balanced_parens(no_str, sm.end() - 1)
                inner = no_str[sm.end():end_p - 1] if end_p > sm.end() else ""
                args = _split_top_level_args(inner)
                if len(args) != 2:
                    continue
                hm = re.match(r'^(?:\([^)]*\)\s*)?&?\s*([A-Za-z_]\w*)$', args[1].strip())
                if hm and hm.group(1) not in _C37_SKIP_HANDLERS:
                    named_handlers.add(hm.group(1))

    if not named_handlers:
        return findings

    # Pass 2: resolve registered handlers across ALL files (supports cross-TU registrations)
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if not any(h in raw for h in named_handlers):
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            bare = fn.name.split("::")[-1]
            if bare not in named_handlers:
                continue
            body = no_str[fn.body_start + 1:fn.body_end - 1]
            f = _c37_scan_handler_body(body, rel, no_str, fn.body_start + 1, bare)
            if f:
                findings.append(f)
    return findings


# ---------------------------------------------------------------------------
# Check 38: Static / file-scope tt::ComPtr<...> global destructors
# ---------------------------------------------------------------------------

_C38_STATIC_COMPTR_RE = re.compile(
    r'\bstatic\s+(?:const\s+)?(?:(?:tt::)?ComPtr\s*<[^;{}<>]+>|'
    r'std::(?:vector|unordered_map|map|list|deque|set)\s*<[^;{}]*?(?:tt::)?ComPtr\s*<[^;{}<>]+>[^;{}]*?>)'
    r'\s+([A-Za-z_]\w*)\s*(?=[;={])'
)
_C38_GLOBAL_COMPTR_RE = re.compile(
    r'^[ \t]*(?:(?:tt::)?ComPtr\s*<[^;{}<>]+>|'
    r'std::(?:vector|unordered_map|map|list|deque|set)\s*<[^;{}]*?(?:tt::)?ComPtr\s*<[^;{}<>]+>[^;{}]*?>)'
    r'\s+([A-Za-z_]\w*)\s*(?=[;={])',
    re.MULTILINE,
)
_C38_CLS_HDR_RE = re.compile(
    r'\b(?:struct|class|union)\s+(?:[A-Za-z_]\w*\s+)?(?:final\s+)?(?::[^{;]+)?\{'
)


def check_static_com_global_dtor(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith((".cpp", ".h", ".inc")):
            continue
        raw = cache.raw(rel)
        if "ComPtr" not in raw:
            continue
        no_str = cache.stripped_no_strings(rel)
        seen_lines: Set[int] = set()
        for m in _C38_STATIC_COMPTR_RE.finditer(no_str):
            var = m.group(1)
            ln = _line_no(no_str, m.start())
            seen_lines.add(ln)
            findings.append(Finding(
                check="static-com-global-dtor",
                path=rel,
                line=ln,
                key=var,
                message=(
                    f"`static` COM smart pointer `{var}` runs `Release()` in `__cxa_atexit` during teardown "
                    "(use a raw pointer or heap-allocated singleton leaked at exit)"
                ),
            ))
        # Also catch non-static file/namespace-scope ComPtr globals (outside functions and struct/class bodies)
        if _C38_GLOBAL_COMPTR_RE.search(no_str):
            fn_spans = [(f.body_start, f.body_end) for f in cache.functions(rel)]
            cls_spans = []
            for cm in _C38_CLS_HDR_RE.finditer(no_str):
                cls_spans.append((cm.end() - 1, _extract_balanced_braces(no_str, cm.end() - 1)))
            for m in _C38_GLOBAL_COMPTR_RE.finditer(no_str):
                ln = _line_no(no_str, m.start())
                if ln in seen_lines:
                    continue
                pos = m.start()
                if any(a <= pos < b for a, b in fn_spans) or any(a <= pos < b for a, b in cls_spans):
                    continue
                var = m.group(1)
                seen_lines.add(ln)
                findings.append(Finding(
                    check="static-com-global-dtor",
                    path=rel,
                    line=ln,
                    key=var,
                    message=(
                        f"global/namespace-scope COM smart pointer `{var}` runs `Release()` in `__cxa_atexit` during teardown "
                        "(use a raw pointer or heap-allocated singleton leaked at exit)"
                    ),
                ))
    return findings


# ---------------------------------------------------------------------------
# Check 39: Blocking waits or recursive LoadLibrary while holding loader_lock
# ---------------------------------------------------------------------------

_C39_LOADER_LOCK_FAST_RE = re.compile(
    r'\b(?:(?:tt::)?(?:Sysv)?Scoped(?:Lock|RdLock|WrLock)\s+[A-Za-z_]\w*\s*[({]\s*(?:tt_)?loader_lock\b|'
    r'(?:pthread_mutex_lock|pthread_rwlock_(?:rd|wr)lock|(?:tt::)?tt_rwlock_(?:rd|wr)lock_(?:ns|sysv))\s*\(\s*&\s*(?:tt_)?loader_lock\b)'
)
_C39_HAZARD_FAST_RE = re.compile(
    r'\b(?:(?:tt_)?WaitForSingleObject(?:Ex)?|(?:tt_)?WaitForMultipleObjects(?:Ex)?|'
    r'pthread_join|tt_futex_wait|(?:tt_)?LoadLibrary(?:Ex)?[AW]?|tt_load_library)\s*\('
)
_C39_LOADER_LOCK_TOK_RE = re.compile(
    r'\{|\}|'
    r'\b(?:tt::)?(?:Sysv)?Scoped(?:Lock|RdLock|WrLock)\s+([A-Za-z_]\w*)\s*(?=[({]\s*(?:tt_)?loader_lock\b)|'
    r'\b([A-Za-z_]\w*)\s*\.\s*(unlock|lock)\s*\(\s*\)|'
    r'\b(?:pthread_mutex_|pthread_rwlock_|(?:tt::)?tt_rwlock_)(lock|rdlock|wrlock|unlock)(?:_ns|_sysv)?\s*\(\s*&\s*(?:tt_)?loader_lock\b|'
    r'\b((?:tt_)?WaitForSingleObject(?:Ex)?|(?:tt_)?WaitForMultipleObjects(?:Ex)?|'
    r'pthread_join|tt_futex_wait|(?:tt_)?LoadLibrary(?:Ex)?[AW]?|tt_load_library)\s*\('
)


def check_loader_lock_hazard(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    findings: List[Finding] = []
    for rel, _ in files:
        if not rel.endswith(".cpp") or not rel.startswith("src/"):
            continue
        raw = cache.raw(rel)
        if "loader_lock" not in raw:
            continue
        if not _C39_HAZARD_FAST_RE.search(raw):
            continue
        no_str = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            body = no_str[fn.body_start:fn.body_end]
            if not (_C39_LOADER_LOCK_FAST_RE.search(body) and _C39_HAZARD_FAST_RE.search(body)):
                continue
            for tm in _iter_under_lock(body, _C39_LOADER_LOCK_TOK_RE):
                call = tm.group(5)
                # src/loader.cpp's own recursive loader entrypoints intentionally call tt_load_library under tt_loader_lock
                if rel == "src/loader.cpp" and call == "tt_load_library":
                    continue
                qual = _qualify_func_name(no_str, fn)
                findings.append(Finding(
                    check="loader-lock-hazard",
                    path=rel,
                    line=_line_no(no_str, fn.body_start + tm.start()),
                    key=f"{qual}:{call}",
                    message=(
                        f"in `{qual}`: `{call}()` called while holding `loader_lock` "
                        "(blocking wait or recursive DLL load under loader lock can deadlock)"
                    ),
                ))
                break
    return findings


# ---------------------------------------------------------------------------
# Check 46: Work that is done only for a log
# ---------------------------------------------------------------------------

_LOG_SWITCHES = frozenset(("tt_debug", "tt_trace_syscalls", "tt_syscall_record", "tt_frame_trace", "tt_trace_gate", "tt_frame_late_active"))
_LOG_WORDS = ("TT_TRACE", *_LOG_SWITCHES)
_LOG_ATOM_RE = re.compile(r"^(\w+)\s*(?:(?:>=|>)\s*\d+|!=\s*0)?$")
_LOG_OFF_RE = re.compile(r"^(\w+)\s*(?:<=?\s*\d+|==\s*0)$")
_LOG_DECL_RE = re.compile(
    r"(?<=[;{}])\s*((?:const\s+|struct\s+|volatile\s+)*(?!(?:return|else|delete|goto|case|using|typedef|throw|new|if|for|while|switch|do|static|extern|break|continue)\b)"
    r"[A-Za-z_][\w:]*(?:<[^;{}()=]*>)?(?:\s+(?:const|long|int|char))*(?:\s*[*&]+\s*(?:const\s+)?|\s+))(?=\w+\s*[=\[({])")
# cheap, or a type name: no work to speak of. dlerror: also clears the error of the call before
_LOG_NO_WORK_RE = re.compile(
    r"^(?:sizeof|alignof|decltype|defined|if|while|for|switch|return|__builtin_\w+|__atomic_load_n|load|min|max|get|c_str|data|dlerror|"
    r"u?int(?:\d+_t|ptr_t)?|s?size_t|char|long|short|unsigned|float|double|bool|[A-Z][A-Z0-9_]*)$")
_LOG_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*(?:<[\w:*&, ]*>\s*)?\(")
_LOG_PROTO_RE = re.compile(r"^\s*(?!(?:return|else|co_return|throw|delete|new|case|goto)\b)[A-Za-z_][\w:\s*&<>,]*[\s*&]$")
# trace_xxx(), traced_xxx(), log_xxx(), cold: called while logging only
_LOG_TRACER_RE = re.compile(r"\bcold\b.*?\b(?:traced?|log)_\w+\s*\(", re.DOTALL)


def _split_top(text: str, op: str) -> List[str]:
    """Split an expression at a two-character operator outside all brackets."""
    out, depth, last, i = [], 0, 0, 0
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(op, i):
            out.append(text[last:i])
            i += 2
            last = i
            continue
        i += 1
    out.append(text[last:])
    return out


def _log_unwrap(expr: str) -> str:
    """Take the parentheses and __builtin_expect around an expression away."""
    while True:
        expr = expr.strip()
        m = re.match(r"__builtin_expect\s*\(", expr)
        if m and _extract_balanced_parens(expr, m.end() - 1) == len(expr):
            expr = _split_top_level_args(expr[m.end():-1])[0]
        elif expr.startswith("(") and _extract_balanced_parens(expr, 0) == len(expr):
            expr = expr[1:-1]
        else:
            return expr


def _log_on(expr: str, aliases: Set[str]) -> bool:
    """True if the expression can only be true while logging."""
    expr = _log_unwrap(expr)
    parts = _split_top(expr, "||")
    if len(parts) > 1:
        return all(_log_on(p, aliases) for p in parts)
    parts = _split_top(expr, "&&")
    if len(parts) > 1:
        return any(_log_on(p, aliases) for p in parts)
    m = _LOG_ATOM_RE.match(expr)
    return bool(m) and (m.group(1) in _LOG_SWITCHES or m.group(1) in aliases)


def _log_off(expr: str, aliases: Set[str]) -> bool:
    """True if the expression is always true without logging (what follows `if (...) return;` runs only while logging)."""
    expr = _log_unwrap(expr)
    parts = _split_top(expr, "||")
    if len(parts) > 1:
        return any(_log_off(p, aliases) for p in parts)
    parts = _split_top(expr, "&&")
    if len(parts) > 1:
        return all(_log_off(p, aliases) for p in parts)
    if expr.startswith("!"):
        return _log_on(expr[1:], aliases)
    m = _LOG_OFF_RE.match(expr)
    return bool(m) and m.group(1) in _LOG_SWITCHES


def _stmt_end(text: str, pos: int) -> int:
    """The index right after the statement that starts at pos."""
    n = len(text)
    while pos < n and text[pos].isspace():
        pos += 1
    if pos < n and text[pos] == "{":
        return _extract_balanced_braces(text, pos)
    m = re.compile(r"(if|for|while|switch)\s*(?:constexpr\s*)?\(").match(text, pos)
    if m:
        end = _stmt_end(text, _extract_balanced_parens(text, m.end() - 1))
        e = re.compile(r"\s*else\b").match(text, end) if m.group(1) == "if" else None
        return _stmt_end(text, e.end()) if e else end
    depth = 0
    while pos < n:
        ch = text[pos]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return pos
        elif ch == ";" and depth == 0:
            return pos + 1
        pos += 1
    return n


def _block_end(text: str, pos: int) -> int:
    """The index of the brace that closes the block around pos."""
    depth = 0
    for m in _BRACE_RE.finditer(text, pos):
        depth += 1 if m.group(0) == "{" else -1
        if depth < 0:
            return m.start()
    return len(text)


class _LogRegions:
    """The parts of one function that run only while logging."""

    def __init__(self, body: str, macros: Set[str]):
        self.body = body
        self.aliases: Set[str] = set()
        for m in re.finditer(r"\bbool\s+(\w+)\s*=\s*([^;]*);", body):
            if _log_on(m.group(2), self.aliases):
                self.aliases.add(m.group(1))
        spans: List[Tuple[int, int]] = []
        for m in re.finditer(r"\b(\w+)\s*\(", body):
            word, open_p = m.group(1), m.end() - 1
            if word in macros:
                spans.append((open_p, _extract_balanced_parens(body, open_p)))
            elif word == "if":
                end_p = _extract_balanced_parens(body, open_p)
                cond = body[open_p + 1:end_p - 1]
                end = _stmt_end(body, end_p)
                if _log_on(cond, self.aliases):
                    spans.append((open_p + 1 + self._from(cond), end))
                elif _log_off(cond, self.aliases) and re.match(r"[\s{]*(?:return|continue|break|goto)\b", body[end_p:end]):
                    spans.append((end, _block_end(body, end)))
        words = "|".join(sorted(_LOG_SWITCHES | self.aliases))
        for m in re.finditer(r"\b(?:%s)\b(?:\s*(?:>=|>|!=)\s*\d+)?[\s)]*(?:,\s*[01]\s*\)[\s)]*)?\?" % words, body):
            i, depth = m.end(), 0
            while i < len(body) and not (depth == 0 and (body[i] == ";" or (body[i] == ":" and body[i + 1:i + 2] != ":" and body[i - 1] != ":"))):
                depth += (body[i] in "([{") - (body[i] in ")]}")
                if depth < 0:
                    break
                i += 1
            spans.append((m.end(), i))
        self.spans = spans

    def _from(self, cond: str) -> int:
        """Where a condition starts to be asked only while logging: behind its first part about a switch."""
        inner = _log_unwrap(cond)
        at = max(0, cond.find(inner))
        if len(_split_top(inner, "||")) > 1:
            return at
        for p in _split_top(inner, "&&"):
            at += len(p) + 2
            if _log_on(p, self.aliases):
                return min(at, len(cond))
        return at

    def has(self, pos: int) -> bool:
        return any(a <= pos < b for a, b in self.spans)


def _log_works(expr: str) -> bool:
    if expr.lstrip().startswith("["):
        return False   # a lambda: does nothing until it is called
    return any(not _LOG_NO_WORK_RE.match(m.group(1)) for m in _LOG_CALL_RE.finditer(expr))


def check_log_only_work(files: Sequence[Tuple[str, str]], cache: "CodeCache") -> List[Finding]:
    """A local whose first value costs something (a call, a counter, a cleared array) and that only log lines read."""
    findings: List[Finding] = []
    macros_of: Dict[str, Set[str]] = {}
    regions: Dict[Tuple[str, int], _LogRegions] = {}

    def macros(rel: str) -> Set[str]:
        if rel not in macros_of:
            names = {"TT_TRACE"}
            for m in re.finditer(r"#\s*define\s+(\w+)\([^)\n]*\)((?:[^\n]*\\\n)*[^\n]*)", cache.stripped_no_strings(rel)):
                if "TT_TRACE(" in m.group(2) or re.match(r"\s*(?:do\s*\{\s*)?if\s*\((?:__builtin_expect\()?tt_debug\b(?!\s*\|\|)", m.group(2)):
                    names.add(m.group(1))
            macros_of[rel] = names
        return macros_of[rel]

    def regions_of(rel: str, fn: _FuncDef) -> _LogRegions:
        key = (rel, fn.body_start)
        if key not in regions:
            regions[key] = _LogRegions(cache.stripped_no_strings(rel)[fn.body_start:fn.body_end], macros(rel))
        return regions[key]

    def only_logs(name: str, seen: Set[str]) -> bool:
        """Is every use of this function in a log region, or in a function for which that is true?"""
        if name in seen:
            return True
        seen.add(name)
        found = False
        word = re.compile(r"\b%s\b" % re.escape(name))
        for rel, _ in files:
            if name not in cache.raw(rel):
                continue
            code = cache.stripped_no_strings(rel)
            for m in word.finditer(code):
                line = code[max(code.rfind(c, 0, m.start()) for c in ";{}\n") + 1:m.start()]
                after = code[m.end():m.end() + 1]
                if after == "(" and _LOG_PROTO_RE.match(re.sub(r"__attribute__\s*\(\(.*?\)\)|extern\s+\S+", " ", line)) and "=" not in line:
                    continue   # the definition or a declaration
                fn = next((f for f in cache.functions(rel) if f.body_start < m.start() < f.body_end), None)
                if fn is None:
                    if code.rfind("#", 0, m.start()) > code.rfind("\n", 0, m.start()):
                        continue   # a macro: its uses are looked at where they are
                    return False   # a table, an export
                at = m.start() - fn.body_start
                if not regions_of(rel, fn).has(at) and not re.search(r"\bTT_TRACED\s*\(\s*[\w:]+\s*,\s*$", code[:m.start()][-120:]) and not only_logs(fn.name, seen):
                    return False
                found = True
        return found

    for rel, _ in files:
        if not any(w in cache.raw(rel) for w in _LOG_WORDS):
            continue
        code = cache.stripped_no_strings(rel)
        for fn in cache.functions(rel):
            body = code[fn.body_start:fn.body_end]
            if not any(w in body for w in _LOG_WORDS) or _LOG_TRACER_RE.search(fn.hdr):
                continue
            log = regions_of(rel, fn)
            hits: List[Tuple[str, int]] = []
            for dm in _LOG_DECL_RE.finditer(body):
                if log.has(dm.end()):
                    continue
                end = _stmt_end(body, dm.end())
                scope = _block_end(body, end)
                for decl in _split_top_level_args(body[dm.end():end - 1]):
                    m = re.match(r"[*&\s]*(\w+)\s*(\[[^\]]*\])?\s*(?:=\s*)?(.*)$", decl, re.DOTALL)
                    if not m or not m.group(3):
                        continue
                    name, init = m.group(1), m.group(3).strip()
                    if not (m.group(2) and re.match(r'(?:\{[\s0]*\}|"\s*")$', init)) and not (_log_works(init) and not _log_on(init, log.aliases)):
                        continue
                    if re.match(r".*?\?", init, re.DOTALL) and _log_on(init.split("?", 1)[0], log.aliases):
                        continue   # tt_debug ? work() : 0
                    uses = [u.start() for u in re.finditer(r"(?<![\w.])(?<!->)(?<!::)%s\b" % re.escape(name), body[end:scope])]
                    if uses and all(log.has(end + u) for u in uses):
                        hits.append((name, dm.start()))
            if hits and not only_logs(fn.name, set()):
                for name, at in hits:
                    line = _line_no(code, fn.body_start + at + len(body[at:]) - len(body[at:].lstrip()))
                    findings.append(Finding(
                        check="log-only-work", path=rel, line=line, key=f"{_qualify_func_name(code, fn)}:{name}",
                        message=f"in `{fn.name}`: `{name}` is worked out on every call, but only log lines read it: move it behind the switch"))
    return findings


# ---------------------------------------------------------------------------
# Baseline matching & runner
# ---------------------------------------------------------------------------

def load_baseline_file(root: str) -> Dict[Tuple[str, str, str], str]:
    """Load optional `tools/guardrails_baseline.json` tracked burn-down baseline."""
    path = os.path.join(root, "tools", "guardrails_baseline.json")
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    out: Dict[Tuple[str, str, str], str] = {}
    for chk, by_path in data.items():
        if chk.startswith("_") or not isinstance(by_path, dict):
            continue
        for rel, keys in by_path.items():
            for key in keys:
                out[(chk, rel, key)] = "tracked pre-existing burn-down baseline"
    return out


def apply_source_baseline(
    findings: List[Finding],
    extra_baseline: Optional[Dict[Tuple[str, str, str], str]] = None,
) -> Tuple[List[Finding], List[Finding], List[Tuple[str, str, str]]]:
    """Partition findings into (violations, baselined_hits, unused_baseline_keys)."""
    merged: Dict[Tuple[str, str, str], str] = dict(SOURCE_BASELINE)
    if extra_baseline:
        merged.update(extra_baseline)

    used_keys: Set[Tuple[str, str, str]] = set()
    violations: List[Finding] = []
    baselined: List[Finding] = []

    for f in findings:
        if f.baselined:
            baselined.append(f)
            continue
        bkey = (f.check, f.path, f.key)
        if bkey in merged:
            f.baselined = True
            f.baseline_note = merged[bkey]
            used_keys.add(bkey)
            baselined.append(f)
        else:
            violations.append(f)

    stale = sorted(k for k in merged.keys() if k not in used_keys)
    return violations, baselined, stale


# ---------------------------------------------------------------------------
# Check 48: shared-layout (cross-process struct/enum/lock-scheme hash guard)
# ---------------------------------------------------------------------------

# Format: "what | file | number ("name", CONST=val, or -) | declarations (NAME* prefix; functions) | hash"
SHARED_LAYOUTS: Tuple[str, ...] = (
    'window table | src/xwindow.cpp | "hwnd2" | xw_slot PENDING INITIALIZING RESERVED_DESKTOP TT_XWIN_MAX | 04779b528858',
    'names of the session tables | src/xwindow.cpp | - | tt_session_shm_name | 91c7566a3783',
    'WinEvent hooks | src/xwindow.cpp | "winevent2" | wev_slot WEV_SLOTS | 4a7f07aefb86',
    'window messages between processes | include/xwindow.h | - | tt_xm_hdr XM_* XC_* XMF_* XMQ_* | 1766c36c80c6',
    'embedded windows and frames of others | include/xwindow.h | - | tt_xwin_info tt_xp_msg tt_xp_formats XP_* XPP_* XPF_* XPB_* XE_* | f6f99b4a74a8',
    'atoms | src/atom.cpp | "atoms" | shared_file shared_bucket name_hash GLOBAL_ATOM_FIRST USER_ATOM_FIRST TOKEN_BASE WORD_* TABLE_INIT | e52705b1ae1e',
    'display modes | src/user32_display.cpp | "disp2" | disp_shm_table | 8ec7d7633c5a',
    'input state | src/user32_input.cpp | "u32input5" | shm_input_state | d9ab419886e0',
    'clipboard | src/clipboard.cpp | CLIP_SHM_NAME="clipboard2" | ShmClipHdr ShmClipItem SHM_* CLIP_SHM_F_* CLIP_SHM_MAGIC | 64f4a100aee0',
    'cursors | src/cursoricon.cpp | SHM_CUR_MAGIC=0x54544332u | shm_cursor_table shm_cursor_slot shm_proc_slot shm_cursor_blob_hdr | 4219ce6db2d9',
    'WNF | src/wnf.cpp | MAGIC=0x326e7754u | page | cd02952e1f79',
    'console block | src/console_session.h | TT_CONSOLE_SHM_MAGIC=0x434F4E54u | tt_console_shm TT_TTY_* | f86fe13cc17d',
    'process list page | src/proclist.cpp | PAGE_MAGIC=0x32545054 | tt_proc_page | 896d45b6e9de',
    'settings page of a process | src/proc_page.h | TT_PROC_PAGE_VERSION=2 | tt_proc_page | 8cb4f92213bc',
    'events, mutexes, semaphores, timers | src/shobj.cpp | PAGE_MAGIC=0x35425354 | tt_shared_page PAGE_SIZE_ TT_PAGE_WAITERS | 23e12753e899',
    'named sections | src/shobj.cpp | FSEC_MAGIC=0x31534654 | fsec_page FSEC_MODE PROT_XATTR | 56d32b35d4d3',
    'security descriptors of objects | src/util/sd_tail.h | - | tt_sd_tail_at TT_SHOBJ_SD_* TT_SD_TAIL_OFF TT_SD_XATTR | 0c11a1835621',
    'start page of a child | src/spawn.cpp | SPAWN_MAGIC=0x54545350 | tt_spawn_shared tt_spawn_times tt_inherit_entry TT_SPAWN_* TT_MAIN_* SPAWN_CLASS_SHIFT | d9bf3556b220',
    'start page, STARTUPINFO | src/spawn.cpp | SPAWN_STARTUP_MAGIC=0x54545349u | tt_spawn_startup_ext tt_spawn_startup_footer TT_SCON_* | 2afa2d16d981',
    'token of a child | src/security_access.cpp | TOK_BLOB_MAGIC=0x324B5454 | tok_blob TB_* | b5ce7be62ab3',
    'jobs, file | src/spawn.cpp | JOB_SHM_MAGIC=0x544A4F42u | job_shm | 51da2370b56d',
    'jobs, messages | src/spawn.cpp | JOB_WIRE_MAGIC=0x31424F4Au | job_wire_state JOB_IN JOB_SERVE_* | 941cda8f23b0',
    'handle broker | src/hbroker.cpp | - | hb_msg hb_tt hb_apc hb_vm hb_vm_map tt_vm_region tt_rthread_info HB_* TTX_* TT_VM_* VM_TOKEN JOB_LIFELINE addr_of | b9b799329ba6',
    'debugger channel | src/debugapi.cpp | - | dbg_msg DBGM_* HD_* | 097c6d6db22a',
    'named pipes | src/pipe.cpp | NS_MAGIC=0x54504E38 | ns_page S_FREE SQOS_* rioc_msg PIPE_SD_OFF_ | 91906423747f',
    'RPC | src/rpc_rt.cpp | - | T_HELLO Hello ReqHdr RepHdr | 93803709c592',
    'COM servers of other processes | src/orpc.cpp | - | M_CALL Hdr | 8f2024645bb3',
    'share modes, delete pending, image marks | src/share.cpp | SHARE_SCHEME=2 | share_hint HINT_MAGIC B_GUARD B_ACC B_DENY OBJ_DEV LNK_DEV PEND_NORMAL LOCK_FILES open_lock_file lock_place | 413bc33aa03f',
    'byte-range locks, page | src/file_lock.cpp | - | hint_counter | a9a16930abd7',
    'D3DKMT fences | src/d3dkmt.cpp | KMT_FS_MAGIC=0x53464B54u | kmt_fence_shm | a39b4193fd55',
    'D3DKMT mutexes | src/d3dkmt.cpp | KMT_KM_SHM_MAGIC=0x4D4B544Bu | kmt_mutex_shm KMT_KM_* | 9b7980c87198',
    'D3DKMT global handles | src/d3dkmt.cpp | KMT_REG_MAGIC=0x52544D4Bu | kmt_reg_entry | da0b5e6e4229',
    'D3DKMT objects handed over | src/d3dkmt.cpp | KMT_BUNDLE_MAGIC=0x4B4D5442u | kmt_wire_hdr KMT_BF_* | 8a5cb7f12187',
    'registry, second line of a new log | src/registry.cpp | - | FileId Before before_text parse_before stamp | 293909d254b4',
    'cache files | src/util/cache_file.h | - | tt_cache_head TT_CACHE_MAGIC | 15a3ebba2bd0',
    'time zones, behind the counters of registry.gen | src/registry.cpp | - | tt_zone_page TT_ZONE_PAGE_AT | 4649013a92b0',
    'programs of a prefix, bytes of prefix-live.lock | src/process_env.cpp | "%s/prefix-live.lock" | live_byte tt_prefix_live_session0 tt_prefix_live_try prefix_live_session0 | 501a3613eab2',
    'last input of the session | src/user32.cpp | "/titania-%u-input" | input_clock_ms raise_word | 734478429894',
)

_LAYOUT_BLOCK_RE = re.compile(
    r"^(?:(?:typedef|static|inline|constexpr|const)\s+)*(struct|class|union|enum(?:\s+(?:class|struct))?)\b([^;{}()=<>]*)\{",
    re.M,
)
_LAYOUT_CONST_RE = re.compile(r"^(?:(?:static|inline|extern)\s+)*(?:constexpr|const)\b[^;{}()]*?=[^;]*;", re.M)
_LAYOUT_DEFINE_RE = re.compile(r"^#[ \t]*define[ \t]+(\w+)\b(?!\()(?:[^\n]*\\\n)*[^\n]*", re.M)
_LAYOUT_TOKEN_RE = re.compile(r'"(?:\\.|[^"\\])*"|\w+|[^\w\s]')


def _layout_index(code: str) -> Dict[str, List[str]]:
    """name -> declarations starting a line: structs, enums (also by enumerator), constants, macros."""
    index: Dict[str, List[str]] = {}
    for m in _LAYOUT_BLOCK_RE.finditer(code):
        text = code[m.start():_extract_balanced_braces(code, m.end() - 1)]
        names = re.findall(r"\w+", re.sub(r"\balignas\s*\([^)]*\)", "", m.group(2).split(":")[0]))[-1:]
        if m.group(1).startswith("enum"):
            names += re.findall(r"[{,]\s*(\w+)", text)
        for name in names:
            index.setdefault(name, []).append(text)
    for m in _LAYOUT_CONST_RE.finditer(code):
        for name in re.findall(r"(\w+)\s*(?:\[[^\]]*\]\s*)*=(?!=)", m.group(0)):
            index.setdefault(name, []).append(m.group(0))
    for m in _LAYOUT_DEFINE_RE.finditer(code):
        index.setdefault(m.group(1), []).append(m.group(0))
    return index


def _layout_function(code: str, name: str) -> List[str]:
    return [
        code[m.start():_extract_balanced_braces(code, m.end() - 1)]
        for m in re.finditer(r"^[^\s;{}#=][^\n;{}#=]*\b" + re.escape(name) + r"\s*\([^;{}]*\)\s*\{", code, re.M)
    ]


def shared_layouts(
    files: Sequence[Tuple[str, str]],
    cache: "CodeCache",
    entries: Sequence[str] = SHARED_LAYOUTS,
) -> List[Tuple[int, str, str, str]]:
    """Return (index, current_entry, expected_entry, error_or_empty) for each shared layout."""
    known = {rel for rel, _ in files}
    index: Dict[str, Dict[str, List[str]]] = {}
    headers: Dict[str, List[str]] = {}
    for rel, _ in files:
        if rel.endswith(".h") and not rel.startswith("src/authroot_"):
            for name, texts in _layout_index(cache.stripped(rel)).items():
                headers.setdefault(name, []).extend(texts)
    out: List[Tuple[int, str, str, str]] = []
    for no, line in enumerate(entries, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        part = [p.strip() for p in line.split("|")]
        if len(part) != 5 or part[1] not in known:
            out.append((no, line, line, "wants 'what | file | number | names | hash', and the file must exist"))
            continue
        what, rel, number, names, _ = part
        code = cache.stripped(rel)
        own = index.setdefault(rel, _layout_index(code))

        new_number, wrong = number, ""
        if number.startswith('"'):
            found = re.search('"' + re.escape(number.strip('"').rstrip("0123456789")) + r'\d*"', code)
            new_number = found.group(0) if found else ""
        elif number != "-":
            const = number.split("=", 1)[0]
            decl = (own.get(const) or headers.get(const) or [""])[0]
            found = re.search(r"\b" + re.escape(const) + r"\b(?:\s*\[\])?\s*=?\s*([^,;\s]+)", decl)
            new_number = f"{const}={found.group(1)}" if found else ""
        if not new_number:
            wrong, new_number = f"{number} is not in {rel} any more", number

        texts: Set[str] = set()
        seen: Set[str] = {number.split("=", 1)[0]}
        todo: List[str] = []
        for name in names.split():
            found_names = (
                [n for n in {*own, *headers} if n.startswith(name[:-1])]
                if name.endswith("*")
                else ([name] if own.get(name) or headers.get(name) or _layout_function(code, name) else [])
            )
            todo += found_names
            if not found_names:
                wrong = f"{name} is neither in {rel} nor in a header any more"
        first = set(todo)
        while todo:
            name = todo.pop()
            if name in seen:
                continue
            seen.add(name)
            for text in own.get(name) or headers.get(name) or (_layout_function(code, name) if name in first else ()):
                tokens = _LAYOUT_TOKEN_RE.findall(text)
                texts.add(" ".join(tokens))
                todo.extend(
                    t for t, behind in zip(tokens, tokens[1:] + [""])
                    if t not in seen and (t[0].isalpha() or t[0] == "_")
                    and not (t[0].islower() and behind in (";", ",", "[", "="))
                )
        digest = hashlib.sha256("\n".join(sorted(texts)).encode()).hexdigest()[:12]
        new = f"{what} | {rel} | {new_number} | {names} | {digest}"
        if not wrong and " | ".join(part) != new:
            if new_number != number:
                wrong = f"has the new number {new_number}: update SHARED_LAYOUTS in tools/audit_guardrails.py"
            elif number == "-":
                wrong = (
                    "changed and has no version number: an older running Titania process keeps the old layout. "
                    "Add a version/magic/name number or confirm compatibility"
                )
            else:
                wrong = (
                    f"changed, its number {number} did not: an older running Titania process would read it shifted. "
                    "Bump the number or confirm backward-compatible layout"
                )
        out.append((no, line, new, wrong))
    return out


def check_shared_layouts(
    files: Sequence[Tuple[str, str]],
    cache: "CodeCache",
    entries: Sequence[str] = SHARED_LAYOUTS,
    allow_missing: bool = False,
) -> List[Finding]:
    if allow_missing and not any(rel == "src/share.cpp" for rel, _ in files):
        return []
    return [
        Finding(
            "shared-layout",
            "tools/audit_guardrails.py",
            no,
            new.split(" |", 1)[0],
            f"{new.split(' |', 1)[0]}: {wrong}. Run 'python3 -I tools/audit_guardrails.py --layouts' for the updated entry",
        )
        for no, _, new, wrong in shared_layouts(files, cache, entries)
        if wrong
    ]


def run_audit(
    root: str,
    obj_dir: Optional[str],
    explicit_obj: bool,
    apply_baseline: bool = True,
    allow_missing_targets: bool = False,
) -> Tuple[List[Finding], List[Finding], List[Tuple[str, str, str]], List[str]]:
    files = collect_source_files(root)
    cache = CodeCache(files)

    all_findings: List[Finding] = []
    notes: List[str] = []

    if obj_dir is not None:
        xmm_findings, xmm_notes = check_xmm_and_canary(obj_dir, explicit_obj)
        all_findings.extend(xmm_findings)
        notes.extend(xmm_notes)
        rep_findings, rep_notes = check_vk32_rep(obj_dir)
        all_findings.extend(rep_findings)
        notes.extend(rep_notes)
        all_findings.extend(check_hot_clock_path(obj_dir))
        comdat_findings, comdat_notes = check_comdat_peek_table(obj_dir)
        all_findings.extend(comdat_findings)
        notes.extend(comdat_notes)
        rawsys_findings, rawsys_notes = check_raw_syscall_insn(obj_dir)
        all_findings.extend(rawsys_findings)
        notes.extend(rawsys_notes)

    all_findings.extend(check_split_return_address(obj_dir, files, cache))
    all_findings.extend(check_unwind_peek_always_inline(files, cache))
    all_findings.extend(check_try_vec_grow_const(files, cache))

    all_findings.extend(check_cond_monotonic(files, cache))
    all_findings.extend(check_hot_process_vm_probe(files, cache))
    all_findings.extend(check_inline_asm_call(files, cache))
    all_findings.extend(check_raw_wndproc_compare(files, cache))
    all_findings.extend(check_sizeof_type_discrim(files, cache))
    all_findings.extend(check_hot_path_alloc_or_lookup(files, cache, allow_missing=allow_missing_targets))
    all_findings.extend(check_exports_and_loader(files, cache))
    all_findings.extend(check_no_win_linux_sched(files, cache))
    all_findings.extend(check_curl_thread_share(files, cache))
    all_findings.extend(check_unwind_entry_outlives_undo(files, cache))
    all_findings.extend(check_test_hook_number_twice(files, cache))
    all_findings.extend(check_pid_tid_syscall(files, cache))
    all_findings.extend(check_anon_ns_com_interface(files, cache))
    all_findings.extend(check_refguid_null_ub(files, cache))
    all_findings.extend(check_fake_ok_null_out(files, cache))
    all_findings.extend(check_unchecked_winapi_deref(files, cache))
    all_findings.extend(check_globallock_bounds(files, cache))
    all_findings.extend(check_com_release_under_lock(files, cache))
    all_findings.extend(check_host_ctype_locale(files, cache))
    all_findings.extend(check_ftruncate_mmap_sigbus(files, cache))
    all_findings.extend(check_extern_c_braceless_trap(files, cache))
    all_findings.extend(check_xthread_wndproc_deadlock(files, cache))
    all_findings.extend(check_com_outparam_stale_on_fail(files, cache))
    all_findings.extend(check_unprobed_nt_outparam(files, cache))
    all_findings.extend(check_overlapped_pending_leak(files, cache))
    all_findings.extend(check_errno_after_cleanup(files, cache))
    all_findings.extend(check_bare_new_oom_abort(files, cache))
    all_findings.extend(check_guest_peb_trust(files, cache))
    all_findings.extend(check_comptr_assign_under_lock(files, cache))
    all_findings.extend(check_fd_cloexec_leak(files, cache))
    all_findings.extend(check_unbounded_guest_cstr(files, cache))
    all_findings.extend(check_pseudo_handle_raw_lookup(files, cache))
    all_findings.extend(check_size_query_null_buf_reject(files, cache))
    all_findings.extend(check_cmsg_or_setsockopt_mismatch(files, cache))
    all_findings.extend(check_guest_va_u32_truncation(files, cache))
    all_findings.extend(check_missing_winapi_on_export(files, cache))
    all_findings.extend(check_wchar_t_on_linux(files, cache))
    all_findings.extend(check_long_in_win32_struct(files, cache))
    all_findings.extend(check_unhandled_eintr_syscall(files, cache))
    all_findings.extend(check_signal_handler_unsafe_call(files, cache))
    all_findings.extend(check_static_com_global_dtor(files, cache))
    all_findings.extend(check_loader_lock_hazard(files, cache))
    all_findings.extend(check_log_only_work(files, cache))
    all_findings.extend(check_shared_layouts(files, cache, allow_missing=allow_missing_targets))

    if apply_baseline:
        extra = load_baseline_file(root)
        violations, baselined, stale = apply_source_baseline(all_findings, extra)
    else:
        violations = all_findings
        baselined = []
        stale = []
    return violations, baselined, stale, notes


# ---------------------------------------------------------------------------
# Built-in self-test (proves every check catches real violations & passes clean code)
# ---------------------------------------------------------------------------

def _write(base: str, rel: str, content: str) -> None:
    p = os.path.join(base, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        f.write(content)


def run_self_test() -> int:
    print("Running tools/audit_guardrails.py --self-test ...")
    failures: List[str] = []

    def expect(cond: bool, desc: str) -> None:
        if cond:
            print(f"  [PASS] {desc}")
        else:
            print(f"  [FAIL] {desc}")
            failures.append(desc)

    with tempfile.TemporaryDirectory(prefix="titania_guardrails_test_") as tmp:
        # 1. Clean tree: must produce 0 findings across all static checks
        clean_root = os.path.join(tmp, "clean")
        _write(clean_root, "src/loader_builtin.cpp",
               'int tt_check_exports(void) { return 0; }\n'
               'void *lookup(const char *func) { if (!strncmp(func, "Zw", 2)) return nullptr; return nullptr; }\n')
        _write(clean_root, "src/good_cond.cpp",
               'void good_wait(pthread_cond_t *c, pthread_mutex_t *m) {\n'
               '    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);\n'
               '    pthread_cond_clockwait(c, m, CLOCK_MONOTONIC, &ts);\n'
               '}\n'
               'void good_rt_with_mono_elapsed(pthread_cond_t *c, pthread_mutex_t *m) {\n'
               '    struct timespec t0, dl; clock_gettime(CLOCK_MONOTONIC, &t0);\n'
               '    clock_gettime(CLOCK_REALTIME, &dl);\n'
               '    if (pthread_cond_timedwait(c, m, &dl) == ETIMEDOUT) return;\n'
               '}\n')
        _write(clean_root, "src/sync.cpp",
               'static WINAPI BOOL tt_WaitOnAddress(volatile void *a, void *c, SIZE_T s, DWORD ms) {\n'
               '    uint32_t v; if (!tt_peek_u32(a, &v)) return FALSE;\n'
               '    return TRUE;\n'
               '}\n')
        _write(clean_root, "src/good_asm.cpp",
               '[[gnu::noinline, gnu::noipa]] void good_cb(void *p) {\n'
               '    __asm__ volatile("pushl 4(%0)\\n\\tcall *(%0)" :: "D"(p) : "eax", "ecx", "edx", "memory", "cc");\n'
               '}\n')
        _write(clean_root, "src/user32_xlate.cpp",
               'bool tt_user32::runtime_takes_unicode(const void *p) {\n'
               '    if (p == tt_defdlgproc_w) return true;\n'
               '    return p == base_defprocs.wide[0];\n'
               '}\n')
        _write(clean_root, "src/cursoricon.cpp",
               'template <class E> void parse(E *e) {\n'
               '    if constexpr (std::is_same_v<E, grpcursorentry>) { (void)e; }\n'
               '}\n')
        _write(clean_root, "src/xaudio2.cpp",
               'void Engine::process_pass(float *out, UINT32 frames) {\n'
               '    std::vector<float> *mbuf = v ? &v->a : &v->b;\n'
               '    tt_log("xaudio2: new voice ready\\n");\n'
               '    (void)out; (void)frames; (void)mbuf;\n'
               '}\n'
               'std::vector<float> *Engine::process_mix(Voice *v) {\n'
               '    std::vector<float> *buf = &v->in; return buf;\n'
               '}\n')
        _write(clean_root, "src/good_exports.cpp",
               'TT_EXPORTS("kernel32", good_tab, TT_X(Foo), { "Bar", (void *)tt_Bar })\n')
        _write(clean_root, "src/process_thread.cpp",
               '/* Do not call setpriority or sched_setscheduler here */\n'
               'static void apply_thread(int prio) { (void)prio; }\n')
        _write(clean_root, "src/good_com.cpp",
               'namespace tt_good_com {\n'
               'struct IGoodCom : tt::IUnknown {\n'
               '    virtual HRESULT WINAPI Ping() = 0;\n'
               '};\n'
               '}\n'
               'namespace {\n'
               'struct InternalJob {\n'
               '    virtual ~InternalJob() = default;\n'
               '    virtual void run() = 0;\n'
               '};\n'
               'struct GoodImpl final : tt_good_com::IGoodCom {\n'
               '    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override {\n'
               '        const GUID *p = tt_refiid_ptr(riid);\n'
               '        if (!p || !out) return E_POINTER;\n'
               '        if (*p == IID_IUnknown) { AddRef(); *out = this; return S_OK; }\n'
               '        *out = nullptr; return E_NOINTERFACE;\n'
               '    }\n'
               '    HRESULT WINAPI Ping() override { return 0; }\n'
               '};\n'
               '}\n')
        # Clean tests for checks 11..18
        _write(clean_root, "src/good_guardrails_new.cpp",
               'static WINAPI HRESULT tt_GoodGuidFn(const GUID *iid, void **out) {\n'
               '    if (!iid || !out) return E_POINTER;\n'
               '    *out = new (std::nothrow) int(1);\n'
               '    return S_OK;\n'
               '}\n'
               'static WINAPI HRESULT tt_GoodStubNotImpl(void **out) {\n'
               '    if (!out) return E_POINTER;\n'
               '    *out = nullptr;\n'
               '    return E_NOTIMPL;\n'
               '}\n'
               'struct GoodMutatingStream {\n'
               '    int m_count;\n'
               '    unsigned m_flags;\n'
               '    HRESULT WINAPI ResetAndZero(void **out) {\n'
               '        if (!out) return E_POINTER;\n'
               '        m_count++;\n'
               '        m_flags |= 1;\n'
               '        *out = nullptr;\n'
               '        return S_OK;\n'
               '    }\n'
               '};\n'
               'static WINAPI int tt_GoodDerefFn(const char *s, int *out, LPCWSTR ws) {\n'
               '    if (!s || !out || !ws || !tt_mem_readable(s, 1) || !tt_mem_readable(ws, 2)) return 0;\n'
               '    *out = (int)strlen(s) + (int)tt_wcslen(ws);\n'
               '    return 1;\n'
               '}\n'
               'static void good_globallock(void *h) {\n'
               '    size_t sz = GlobalSize(h);\n'
               '    if (sz < 16) return;\n'
               '    void *p = GlobalLock(h);\n'
               '    if (p) { char buf[16]; memcpy(buf, p, 16); }\n'
               '}\n'
               'static void *good_globalalloc_producer(const void *src, size_t n) {\n'
               '    void *h = GlobalAlloc(0x42, n);\n'
               '    if (!h) return nullptr;\n'
               '    void *p = GlobalLock(h);\n'
               '    if (p) memcpy(p, src, n);\n'
               '    GlobalUnlock(h);\n'
               '    return h;\n'
               '}\n'
               'static void good_globallock_unrelated_arrow(void *h, struct Med *med) {\n'
               '    void *p = GlobalLock(h);\n'
               '    if (!p) return;\n'
               '    med->tymed = 1;\n'
               '    pass_ptr(p);\n'
               '    GlobalUnlock(h);\n'
               '}\n'
               'static void good_unlock_release(pthread_mutex_t *mu, tt::IUnknown *u, int cond) {\n'
               '    tt::IUnknown *drop = nullptr;\n'
               '    { tt::ScopedLock lk(*mu); drop = u; }\n'
               '    if (drop) drop->Release();\n'
               '    tt::ScopedLock lk2(*mu);\n'
               '    lk2.unlock();\n'
               '    if (u) u->Release();\n'
               '    if (cond) {\n'
               '        pthread_mutex_lock(mu);\n'
               '        drop = u;\n'
               '        pthread_mutex_unlock(mu);\n'
               '    }\n'
               '    if (drop) drop->Release();\n'
               '}\n'
               'static void good_case(uint16_t c) { (void)tt_downcase16_hot(c); }\n'
               'static void good_fn_local_override(void) {\n'
               '    struct LocalImpl final : tt::Com<LocalImpl, IGoodCom> {\n'
               '        HRESULT WINAPI Bar() override { return S_OK; }\n'
               '    };\n'
               '    (void)sizeof(LocalImpl);\n'
               '}\n'
               'static int good_shm(size_t sz) {\n'
               '    int fd = memfd_create("ok", MFD_CLOEXEC);\n'
               '    if (fd >= 0 && !tt_fd_fill(fd, sz)) { close(fd); return -1; }\n'
               '    return fd;\n'
               '}\n'
               'TT_EXPORTS("kernel32", good_new_tab, /* ok :) */ TT_X(GoodGuidFn), TT_X(GoodStubNotImpl), TT_X(GoodDerefFn))\n')
        _write(clean_root, "src/msvcrt_str.cpp",
               'static uint16_t crt_lower(uint16_t c) { return (uint16_t)towlower(c); }\n')
        _write(clean_root, "include/good_extern_c.h",
               '#ifdef __cplusplus\nextern "C" {\n#endif\n'
               'bool fn_one(int a);\n'
               'bool fn_two(int b);\n'
               '#ifdef __cplusplus\n}\n#endif\n'
               '#ifdef __cplusplus\nextern "C"\n#endif\n'
               'bool single_decl_ok(int x);\n\n'
               'bool after_blank_line_ok(int y);\n'
               '#ifdef __cplusplus\nextern "C"\n#endif\n'
               'int var_breaks_run; void after_var_1(void); void after_var_2(void);\n')
        # Clean negative tests for Checks 19-25
        _write(clean_root, "src/user32_clean19.cpp",
               'static void good_notify(HWND h) { send_notify(h, WM_CAPTURECHANGED, 0, 0); }\n'
               'static void good_destroy_clip(HWND h) { send_message(h, WM_DESTROYCLIPBOARD, 0, 0); send_message(h, 0x0307, 0, 0); }\n'
               'static LRESULT tt_SendMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { return send_message(h, WM_KILLFOCUS, w, l); }\n'
               'static void good_owner_cw(tt_window *w) { if (w->thread == tt_ensure_thread()) call_wndproc(w, 0x0005, 0, 0); }\n'
               'static void dispatch_message(tt_window *w) { call_wndproc(w, 0x0005, 0, 0); }\n'
               'static void good_drop_lock_send(pthread_mutex_t *mu, HWND h) {\n'
               '    { tt::ScopedLock lk(*mu); }\n'
               '    send_message(h, 0x0001, 0, 0);\n'
               '}\n')
        _write(clean_root, "src/good_c20_c24.cpp",
               'struct GoodOutObj {\n'
               '    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) {\n'
               '        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;\n'
               '        *out = nullptr;\n'
               '        const GUID *piid = tt_refiid_ptr(iid);\n'
               '        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;\n'
               '        return E_NOINTERFACE;\n'
               '    }\n'
               '    HRESULT WINAPI CreateWithWrPtr(int ok, void **out) {\n'
               '        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;\n'
               '        wr_ptr(out, nullptr);\n'
               '        if (!ok) return E_INVALIDARG;\n'
               '        wr_ptr(out, this);\n'
               '        return S_OK;\n'
               '    }\n'
               '    HRESULT WINAPI GetWithPoke(int ok, void **out) {\n'
               '        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_INVALIDARG;\n'
               '        if (!ok) return E_FAIL;\n'
               '        if (!tt_poke(out, (void *)this)) return E_POINTER;\n'
               '        return S_OK;\n'
               '    }\n'
               '    HRESULT WINAPI GetWithPokeZero(DWORD *ctx, void **pv) {\n'
               '        if (pv && (!tt_mem_writable(pv, sizeof(*pv)) || !tt_poke_zero(pv, sizeof(*pv)))) return E_POINTER;\n'
               '        DWORD c = 0;\n'
               '        if (ctx && !tt_poke_copy(ctx, &c, sizeof(c))) return E_POINTER;\n'
               '        return S_OK;\n'
               '    }\n'
               '    HRESULT WINAPI GetWithProbeOut(int ok, void **out) {\n'
               '        if (!probe_out_ptr((void **)out)) return E_POINTER;\n'
               '        if (!ok) return E_INVALIDARG;\n'
               '        *out = this;\n'
               '        return S_OK;\n'
               '    }\n'
               '    HRESULT WINAPI CreateThing(int ok, void **out) {\n'
               '        if (!out) return E_POINTER;\n'
               '        *out = nullptr;\n'
               '        if (!ok) return E_INVALIDARG;\n'
               '        void *p = new (std::nothrow) int(1);\n'
               '        if (!p) return E_OUTOFMEMORY;\n'
               '        char buf[16]; new (buf) int(2);\n'
               '        *out = p;\n'
               '        return S_OK;\n'
               '    }\n'
               '    HRESULT WINAPI GetMulti(void **a, DWORD *b, int ok) {\n'
               '        if (a && !tt_mem_writable(a, sizeof(*a))) return E_POINTER;\n'
               '        if (b && !tt_mem_writable(b, sizeof(*b))) return E_POINTER;\n'
               '        if (a) *a = nullptr;\n'
               '        if (!ok) return E_FAIL;\n'
               '        if (a) *a = this;\n'
               '        return S_OK;\n'
               '    }\n'
               '};\n'
               'static WINAPI VkResult tt_vkAllocateMemory(void *dev, VkDeviceMemory *mem, int ok) {\n'
               '    if (!mem) return VK_ERROR_INITIALIZATION_FAILED;\n'
               '    *mem = VK_NULL_HANDLE;\n'
               '    if (!ok) return VK_ERROR_OUT_OF_DEVICE_MEMORY;\n'
               '    return 0;\n'
               '}\n'
               'static int good_errno_saved(const char *p, int fd) {\n'
               '    int r = mkdir(p, 0755);\n'
               '    int saved_errno = errno;\n'
               '    close(fd);\n'
               '    tt_log("err=%d win=%u\\n", saved_errno, tt_errno_to_win(saved_errno));\n'
               '    return r ? saved_errno : 0;\n'
               '}\n'
               'static int good_errno_primary_unlink(const char *p) {\n'
               '    if (unlink(p) != 0) return errno;\n'
               '    return 0;\n'
               '}\n'
               'static int good_errno_after_new_syscall(int fd, const char *p) {\n'
               '    close(fd);\n'
               '    int fd2 = open(p, O_RDONLY | O_CLOEXEC);\n'
               '    if (fd2 < 0) return errno;\n'
               '    return fd2;\n'
               '}\n')
        _write(clean_root, "src/ntdll_clean21_25.cpp",
               'static WINAPI NTSTATUS tt_NtGoodQuery(ULONG *ret_len, void *buf, ULONG len) {\n'
               '    NTSTATUS st = 0;\n'
               '    if (ret_len && !tt_probe_write_val(ret_len, &st)) return st;\n'
               '    if (buf && !tt_mem_writable(buf, len)) return 0xC0000005;\n'
               '    if (ret_len) *ret_len = 4;\n'
               '    if (buf && len >= 4) memcpy(buf, &len, 4);\n'
               '    return 0;\n'
               '}\n'
               'static NTSTATUS nt_query_info_thread_impl(tt_thread *t, void *b) {\n'
               '    void *sa = t->win32_start;\n'
               '    void *dbg_ep = nullptr;\n'
               '    if (t->ldr) tt_peek_ptr(&t->ldr->EntryPoint, &dbg_ep);\n'
               '    TT_TRACE("ep=%p\\n", dbg_ep);\n'
               '    memcpy(b, &sa, sizeof sa);\n'
               '    return 0;\n'
               '}\n')
        _write(clean_root, "src/kernel32_ext.cpp",
               'static WINAPI BOOL tt_GetModuleInformation(HANDLE hp, HMODULE hm, MODULEINFO *mi, DWORD cb) {\n'
               '    if (!mi || !tt_mem_writable(mi, sizeof *mi)) return FALSE;\n'
               '    mi->EntryPoint = tt_module_entry(tt_main_module);\n'
               '    return TRUE;\n'
               '}\n')
        _write(clean_root, "src/file.cpp",
               'static void good_ov_complete(OVERLAPPED *ov, ULONG_PTR n, NTSTATUS st) {\n'
               '    ov->Internal = 0x103;\n'
               '    ov->InternalHigh = n;\n'
               '    __atomic_store_n(&ov->Internal, (ULONG_PTR)st, __ATOMIC_RELEASE);\n'
               '}\n')
        # Clean negative tests for Checks 26-32
        _write(clean_root, "src/good_c26_c32.cpp",
               'struct GoodComPtrHost {\n'
               '    pthread_mutex_t mu_;\n'
               '    tt::ComPtr<tt::IUnknown> item_;\n'
               '    void clear_safe() {\n'
               '        tt::ComPtr<tt::IUnknown> drop;\n'
               '        { tt::ScopedLock lk(mu_); drop = std::move(item_); }\n'
               '    }\n'
               '};\n'
               'static int good_fds(const char *p, int fd) {\n'
               '    int a = open(p, O_RDONLY | O_CLOEXEC);\n'
               '    int b = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);\n'
               '    int fds[2]; pipe2(fds, O_CLOEXEC);\n'
               '    int c = accept4(b, 0, 0, SOCK_CLOEXEC | SOCK_NONBLOCK);\n'
               '    int d = fcntl(fd, F_DUPFD_CLOEXEC, 0);\n'
               '    int e = epoll_create1(EPOLL_CLOEXEC);\n'
               '    int f = eventfd(0, EFD_CLOEXEC);\n'
               '    int g = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);\n'
               '    int h = memfd_create("ok", MFD_CLOEXEC);\n'
               '    int i = open(p, O_RDONLY); fcntl(i, F_SETFD, FD_CLOEXEC);\n'
               '    return a + b + c + d + e + f + g + h + i;\n'
               '}\n'
               'static void good_local_open_fnptr(void) {\n'
               '    auto open = get_open_proc();\n'
               '    open(1, 0, 2);\n'
               '}\n'
               'static void good_param_dup(Callable dup, int x) { dup(x); }\n'
               'static WINAPI int tt_GoodSafeStrApi(LPCSTR s) {\n'
               '    if (!s || !tt_mem_readable(s, 1)) return 0;\n'
               '    return (int)strlen(s);\n'
               '}\n'
               'static WINAPI BOOL tt_GoodPseudoProc(HANDLE hp) {\n'
               '    if (hp != (HANDLE)(LONG_PTR)-1) {\n'
               '        tt::Ref r = tt::handle(hp, TT_OBJ_PROCESS);\n'
               '        if (!r) return FALSE;\n'
               '    }\n'
               '    return TRUE;\n'
               '}\n'
               'static WINAPI BOOL tt_GoodSizeQuery(BYTE *pbData, DWORD *pcbData) {\n'
               '    if (!pcbData) return FALSE;\n'
               '    if (!pbData) { *pcbData = 16; return TRUE; }\n'
               '    return TRUE;\n'
               '}\n'
               'static WINAPI BOOL tt_SetSomething(BYTE *pbData, DWORD *pcbData) {\n'
               '    if (!pbData || !pcbData) return FALSE;\n'
               '    return TRUE;\n'
               '}\n'
               'static void good_sockopt_cmsg(int fd, struct cmsghdr *c) {\n'
               '    int rfd = -1; memcpy(&rfd, CMSG_DATA(c), sizeof rfd);\n'
               '    struct timeval tv = {1, 0}; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);\n'
               '    struct linger lg = {1, 0}; setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);\n'
               '    unsigned char mttl = 1; setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &mttl, sizeof mttl);\n'
               '    int hops = 1; setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof hops);\n'
               '}\n'
               'static DWORD good_va_casts(void *ptr, HWND hwnd, void *inval) {\n'
               '    DWORD low = (DWORD)((uintptr_t)ptr & 0xFFFFFFFFu);\n'
               '    DWORD hi = (DWORD)((uintptr_t)ptr >> 32);\n'
               '    DWORD hw = (DWORD)(uintptr_t)hwnd;\n'
               '    DWORD xr = (DWORD)((uintptr_t)ptr ^ 0x1234);\n'
               '    DWORD ord = ((uintptr_t)inval < 0x10000u) ? (DWORD)(uintptr_t)inval : 0;\n'
               '    DWORD callr = (DWORD)(uintptr_t)get_dpi_ctx(hwnd);\n'
               '#ifndef __x86_64__\n'
               '    DWORD a32 = (DWORD)(uintptr_t)ptr;\n'
               '    low += a32;\n'
               '#endif\n'
               '    return low + hi + hw + xr + ord + callr;\n'
               '}\n'
               'TT_EXPORTS("kernel32", good_c26_tab, TT_X(GoodSafeStrApi), TT_X(GoodPseudoProc), TT_X(GoodSizeQuery), TT_X(SetSomething))\n')
        # Clean negative tests for Checks 33-39
        _write(clean_root, "src/good_c33_c39.cpp",
               'namespace good33 {\n'
               'struct IGoodAbi : tt::IUnknown {\n'
               '    virtual ~IGoodAbi() = default;\n'
               '    virtual HRESULT WINAPI DoWork(int x) = 0;\n'
               '};\n'
               '}\n'
               'static int good_varargs_export(char *buf, const char *fmt, ...) { (void)buf; (void)fmt; return 0; }\n'
               'static int crt_only_export(int x) { return x; }\n'
               'static void good_fourcc_and_utf16(void) {\n'
               '    DWORD fcc = make_fourcc(\'L\', \'I\', \'S\', \'T\');\n'
               '    const char16_t *s = u"hello";\n'
               '    (void)fcc; (void)s;\n'
               '}\n'
               '#pragma pack(push, 1)\n'
               'struct GoodPackedWin32 { DWORD a; LONG b; long long c; };\n'
               '#pragma pack(pop)\n'
               'static ssize_t good_read_eintr(int fd, void *buf, size_t n) {\n'
               '    ssize_t r;\n'
               '    do { r = read(fd, buf, n); } while (r < 0 && errno == EINTR);\n'
               '    return r;\n'
               '}\n'
               'static void good_nonblock_and_stderr(int wake_fd, int fd) {\n'
               '    if (write(2, "ok\\n", 3) < 0) {}\n'
               '    uint64_t one = 1; if (write(wake_fd, &one, 8) < 0) {}\n'
               '    flock(fd, LOCK_UN);\n'
               '    waitpid(-1, nullptr, WNOHANG);\n'
               '}\n'
               'static void good_sig_handler(int sig) {\n'
               '    (void)sig;\n'
               '    if (write(2, "sig\\n", 4) < 0) {}\n'
               '}\n'
               'static void install_good_sig(void) {\n'
               '    struct sigaction sa = {};\n'
               '    sa.sa_handler = good_sig_handler;\n'
               '}\n'
               'struct GoodMemberComPtr final : tt::Com<GoodMemberComPtr, good33::IGoodAbi> {\n'
               '    tt::ComPtr<tt::IUnknown> member_;\n'
               '};\n'
               'static void good_loader_drop_lock(HANDLE h) {\n'
               '    { tt::ScopedLock l(tt_loader_lock); }\n'
               '    WaitForSingleObject(h, 100);\n'
               '}\n'
               'static __attribute__((noinline, cold)) void trace_good46(int st) { char c[96] = ""; TT_TRACE("%s %d", c, st); }\n'
               'static void good46_helper(int n) { char *s = dup_name(n); TT_TRACE("%s", s); free(s); }\n'
               'static int good_c46(object *o, int n) {\n'
               '    int used = count_of(o);\n'
               '    uint64_t t0 = tt_debug ? clock_now() : 0;\n'
               '    bool dbg = __builtin_expect(tt_debug >= 2, 0) && ready(o);\n'
               '    int plain = n, len = (int)sizeof(object);\n'
               '    if (dbg) { char b[80] = ""; fmt_name(o, b); TT_TRACE("%s %d", b, len); }\n'
               '    if (__builtin_expect(tt_debug && n, 0)) good46_helper(plain);\n'
               '    TT_TRACE("took %d", (int)(clock_now() - t0));\n'
               '    return used;\n'
               '}\n'
               'static void good_c46_early(object *o) {\n'
               '    if (!__builtin_expect(tt_debug, 0) || !o) return;\n'
               '    char *s = dup_name(o->n);\n'
               '    TT_TRACE("%s", s);\n'
               '}\n'
               'TT_EXPORTS("user32", good_c33_u32, { "wsprintfA", (void *)good_varargs_export })\n'
               'TT_EXPORTS("msvcrt", good_c33_crt, { "crt_only_export", (void *)crt_only_export })\n')

        v, _, _, _ = run_audit(clean_root, None, False, apply_baseline=False, allow_missing_targets=True)
        expect(len(v) == 0, f"clean synthetic tree (incl. M4 string literal & H3 dual-clock RT wait) has 0 findings (got {len(v)}: {[f.check for f in v]})")

        # 2. Violation per static check (checks 2..8 + H1/H2/H3/M2/M3/L3/L4 regressions)
        bad_root = os.path.join(tmp, "bad")
        _write(bad_root, "src/loader_builtin.cpp",
               'int tt_check_exports(void) { return 0; }\n'
               'void *lookup(const char *func) { if (!strncmp(func, "Zw", 2)) return nullptr; return nullptr; }\n')
        # Check 2 violation (H3: greedy capture on `if (pthread_cond_timedwait(...) == ETIMEDOUT)` + both clocks in function)
        _write(bad_root, "src/bad_cond.cpp",
               'void bad_wait(pthread_cond_t *c, pthread_mutex_t *m) {\n'
               '    struct timespec wall, ts; clock_gettime(CLOCK_REALTIME, &wall);\n'
               '    clock_gettime(CLOCK_MONOTONIC, &ts);\n'
               '    if (pthread_cond_timedwait(c, m, &ts) == ETIMEDOUT) return;\n'
               '}\n')
        # Check 3 violation
        _write(bad_root, "src/user32_msg.cpp",
               'void bad_msg(void *p) { if (!tt_mem_writable(p, 16)) return; }\n')
        # Check 4 violation (H1: \n\tcall inside single string literal; M3: __volatile__ + preceding noinline/noipa function must not leak)
        _write(bad_root, "src/bad_asm.cpp",
               '[[gnu::noinline, gnu::noipa]] void prev_ok() {}\n'
               'void bad_cb(void *p) {\n'
               '    __asm__ __volatile__("pushl 4(%0)\\n\\tcall *(%0)\\n\\t" :: "D"(p) : "eax", "ecx", "edx", "cc");\n'
               '}\n')
        # Check 5 violation
        _write(bad_root, "src/bad_wndproc.cpp",
               'bool bad_cmp(const void *p) { return p == tt_defdlgproc_w; }\n')
        # Check 6 violations (both if constexpr == and L3 no-space if(... != ...))
        _write(bad_root, "src/bad_sizeof.cpp",
               'template <class E> void bad_tmpl() {\n'
               '    if constexpr (sizeof(E) == sizeof(grpcursorentry)) {}\n'
               '    if(sizeof(E) != sizeof(grpiconentry)) {}\n'
               '}\n')
        # Check 7a + 7b violations (L4 tt_builtin_lookup + H2 pointer-returning Engine::process_mix)
        _write(bad_root, "src/sync.cpp",
               'static WINAPI BOOL tt_WaitOnAddress(volatile void *a, void *c, SIZE_T s, DWORD ms) {\n'
               '    static void *slot; auto fn = tt_cached_builtin(&slot, "kernel32", "Foo");\n'
               '    auto fn2 = tt_builtin_lookup("kernel32", "Bar");\n'
               '    std::vector<int> tmp(4);\n'
               '    return fn != nullptr && fn2 != nullptr && !tmp.empty();\n'
               '}\n')
        _write(bad_root, "src/xaudio2.cpp",
               'void Engine::process_pass(float *out, UINT32 frames) {\n'
               '    int *p = new int[4]; (void)p; (void)out; (void)frames;\n'
               '}\n'
               'std::vector<float> *Engine::process_mix(Voice *v) {\n'
               '    std::vector<float> scratch(64); (void)v; return nullptr;\n'
               '}\n')
        # Check 8 violations (both nullptr, M2 `(void *)0`, and unmatched `)` inside comment in TT_EXPORTS)
        _write(bad_root, "src/bad_exports.cpp",
               'TT_EXPORTS("kernel32", bad_tab, /* note :) */ { "OopsNull", nullptr })\n')
        _write(bad_root, "src/bad_exports_zero.cpp",
               'TT_EXPORTS("kernel32", bad_tab2, // 1) legacy comment\n'
               '    { "OopsZero", (void *)0 })\n')
        # Check 40 violations (the DNS cache may be shared)
        _write(bad_root, "src/atom.cpp",
               'static bool bad_owner(unsigned pid) { return pid == (unsigned)getpid(); }\n'
               'static long bad_tid(void) { return syscall(SYS_gettid); }\n'
               'static bool good_owner(unsigned pid) { return pid == tt_self_pid(); }   /* not getpid() */\n')
        _write(bad_root, "src/bad_curl_share.cpp",
               'static void bad_share(CURLSH *sh) {\n'
               '    curl_share_setopt(sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_COOKIE);\n'
               '    curl_share_setopt(sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);\n'
               '    curl_share_setopt(sh, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);\n'
               '}\n')
        # Check 41 violations (Pops, Held/Base and First take the entry off first)
        _write(bad_root, "src/bad_unwind_entry.cpp",
               'struct Body { int s; tt_unwind_entry on_unwind; ~Body() { leave(s); } };\n'
               'class Outside { tt_unwind_entry e_; public: ~Outside(); };\n'
               'Outside::~Outside() { leave(1); }\n'
               'struct Call { tt::CallEntry entry; ~Call() { tt::ScopedLock l(m); n--; } };\n'
               'struct Pops { tt::CallEntry entry; ~Pops() { tt::ScopedLock l(m); n--; entry.pop(); } };\n'
               'struct Held { int s; ~Held() { leave(s); } };\n'
               'struct Base : Held { tt_unwind_entry on_unwind; Base() : on_unwind(nullptr, drop) {} };\n'
               'struct First { struct Hold { ~Hold() { leave(1); } } hold; tt_unwind_entry on_unwind; };\n'
               'struct Two { tt::CallEntry a, b; ~Two() { leave(1); } };\n'
               'struct Array { tt_unwind_entry e[2]; ~Array() { leave(1); } };\n'
               'struct alignas(16) Aligned { tt_unwind_entry e; ~Aligned() { leave(1); } };\n'
               'class __attribute__((aligned(16))) Attr final { tt_unwind_entry e; ~Attr() { leave(1); } };\n'
               'struct [[gnu::packed]] Bracket { tt_unwind_entry e; ~Bracket() { leave(1); } };\n')
        # Check 43 violations (tt_TitaniaGoodTest has every number once)
        _write(bad_root, "src/bad_hook_number.cpp",
               'static WINAPI LONGLONG tt_TitaniaBadTest(int op, DWORD arg)\n{\n'
               '    if (op == 4 || op == 5) { DWORD n = op == 4 ? arg : 0; return n; }\n'
               '    if (op == 17 && arg <= 1) return 0;\n'
               '    if (op == 17) return 1;\n'
               '    if (op == 52) return one(arg);\n'
               '    if (op == 6) { two(arg); }\n'
               '    if (op == 0x34) return two(arg);\n'
               '    if (arg) { if (op == 5) return 2; }\n'
               '    return op == 6 ? 3 : -1;\n}\n'
               'static WINAPI DWORD tt_TitaniaBadGuardTest(void (WINAPI *cb)(void *), void *arg, DWORD only)\n{\n'
               '    if (only == 0x7E570008) return away(arg);\n'
               '    if (only >= 0x7E570002) { t.held = only == 0x7E570008; return 0; }\n'
               '    return 0;\n}\n'
               'WINAPI int tt_TitaniaGoodTest(int op);\n'
               'static WINAPI int tt_TitaniaGoodTest(int op)\n{\n'
               '    if (op == 1) { if (!ready) return -1; return 1; }\n'
               '    if (op == 2) return tt_TitaniaGoodTest(1);\n'
               '    return -1;\n}\n')
        # Check 9 violations (Linux scheduling mutations in process_thread.cpp / avrt.cpp)
        _write(bad_root, "src/process_thread.cpp",
               'static void bad_prio(int tid) {\n'
               '    setpriority(0, tid, 0);\n'
               '    syscall(SYS_ioprio_set, 1, tid, 0);\n'
               '}\n')
        _write(bad_root, "src/avrt.cpp",
               'static void bad_mmcss(int tid) {\n'
               '    sched_setscheduler(tid, 0, nullptr);\n'
               '    const char *m = "MakeThreadRealtime";\n'
               '    (void)m;\n'
               '}\n')
        # Check 10 violations (anon-ns COM interface, final COM class, transitive derived interface, and function-local COM interface)
        _write(bad_root, "src/bad_com.cpp",
               'namespace {\n'
               'struct IBadCom : tt::IUnknown {\n'
               '    virtual HRESULT WINAPI Foo() = 0;\n'
               '};\n'
               'struct IBadDerived : IBadCom {};\n'
               'struct BadFinal final : tt::Com<BadFinal, tt::IUnknown> {\n'
               '    virtual HRESULT WINAPI Next() { return 0; }\n'
               '};\n'
               '}\n'
               'static void bad_fn_local_com(void) {\n'
               '    struct ILocalBadCom : tt::IUnknown {\n'
               '        virtual HRESULT WINAPI CallGuest() = 0;\n'
               '    };\n'
               '    (void)sizeof(ILocalBadCom *);\n'
               '}\n')
        # Check 11 violations (TT_EXPORTS WINAPI taking REFIID/const GUID &, and custom QI without tt_refiid_ptr)
        _write(bad_root, "src/bad_refguid.cpp",
               'static WINAPI HRESULT tt_BadGuidExport(const GUID &iid, void **out) {\n'
               '    if (!out) return E_POINTER; *out = nullptr; return E_NOINTERFACE;\n'
               '}\n'
               'struct BadQiObj {\n'
               '    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) override {\n'
               '        if (!out) return E_POINTER;\n'
               '        if (riid == IID_IUnknown) { *out = this; return S_OK; }\n'
               '        *out = nullptr; return E_NOINTERFACE;\n'
               '    }\n'
               '};\n'
               'TT_EXPORTS("ole32", bad_guid_tab, TT_X(BadGuidExport))\n')
        # Check 12 violations (fake-success stub unconditionally zeroing *out and returning S_OK, incl. L3 `void **const`)
        _write(bad_root, "src/bad_fake_ok.cpp",
               'struct BadStream {\n'
               '    HRESULT WINAPI GetFilter(void **ppFilter) {\n'
               '        if (!ppFilter) return E_POINTER;\n'
               '        *ppFilter = nullptr;\n'
               '        return S_OK;\n'
               '    }\n'
               '    HRESULT WINAPI GetConstFilter(void **const ppOut) {\n'
               '        if (!ppOut) return E_POINTER;\n'
               '        *ppOut = nullptr;\n'
               '        return S_OK;\n'
               '    }\n'
               '};\n')
        # Check 13 violations (unchecked pointer derefs: strlen, arrow, H3 return *p / else *p / memset(sizeof) / braceless if, L2 typedef/APIENTRY, L4 multi-line header)
        _write(bad_root, "src/bad_deref.cpp",
               'static WINAPI int tt_BadStrlenApi(const char *name) {\n'
               '    return (int)strlen(name);\n'
               '}\n'
               'static WINAPI int tt_BadArrowApi(struct Foo *f) {\n'
               '    return f->val;\n'
               '}\n'
               'static WINAPI int tt_BadReturnStarApi(int *p) {\n'
               '    return *p;\n'
               '}\n'
               'static WINAPI int tt_BadElseStarApi(int flag, int *p) {\n'
               '    if (flag) return 0;\n'
               '    else *p = 1;\n'
               '    return 1;\n'
               '}\n'
               'static WINAPI int tt_BadMemsetSizeofApi(struct Foo *out) {\n'
               '    memset(out, 0, sizeof(*out));\n'
               '    return 1;\n'
               '}\n'
               'static WINAPI int tt_BadMemcpySizeofApi(struct Foo *out) {\n'
               '    struct Foo tmp{};\n'
               '    memcpy(out, &tmp, sizeof(tmp));\n'
               '    return 1;\n'
               '}\n'
               'static WINAPI int tt_BadBracelessIfApi(int x, struct Foo *p) {\n'
               '    if (x) log_ptr(p);\n'
               '    return p->v;\n'
               '}\n'
               'static WINAPI int tt_BadTypedefPtrApi(LPCWSTR ws) {\n'
               '    return (int)wcslen(ws);\n'
               '}\n'
               'static WINAPI int\n'
               'tt_BadMultiLineHdrApi(int *p) {\n'
               '    return *p;\n'
               '}\n'
               'TT_EXPORTS("ws2_32", bad_deref_tab, TT_X(BadStrlenApi), TT_X(BadArrowApi), '
               'TT_X(BadReturnStarApi), TT_X(BadElseStarApi), TT_X(BadMemsetSizeofApi), '
               'TT_X(BadMemcpySizeofApi), TT_X(BadBracelessIfApi), TT_X(BadTypedefPtrApi), '
               'TT_X(BadMultiLineHdrApi))\n')
        _write(bad_root, "src/bad_apientry.cpp",
               'static int APIENTRY tt_BadApiEntryFn(LPDWORD out) {\n'
               '    *out = 42;\n'
               '    return 1;\n'
               '}\n'
               'TT_EXPORTS("kernel32", bad_ae_tab, TT_X(BadApiEntryFn))\n')
        # Check 14 violations (GlobalLock followed by memcpy or cast-alias deref without GlobalSize)
        _write(bad_root, "src/bad_globallock.cpp",
               'static void bad_read_hglobal(void *h, void *dst) {\n'
               '    void *p = GlobalLock(h);\n'
               '    if (p) memcpy(dst, p, 32);\n'
               '}\n'
               'static int bad_alias_hglobal(void *h) {\n'
               '    void *p = GlobalLock(h);\n'
               '    if (!p) return 0;\n'
               '    struct Foo *f = (struct Foo *)p;\n'
               '    return f->val;\n'
               '}\n')
        # Check 15 violations (ScopedLock Release, pthread_mutex_lock AddRef, and H1 early-exit unlock restores outer lock)
        _write(bad_root, "src/bad_lock_com.cpp",
               'struct BadLockHost {\n'
               '    void drop_item(pthread_mutex_t *mu, tt::IUnknown *u) {\n'
               '        tt::ScopedLock lk(*mu);\n'
               '        if (u) u->Release();\n'
               '    }\n'
               '    void grab_item(pthread_mutex_t *mu, tt::IUnknown *u) {\n'
               '        pthread_mutex_lock(mu);\n'
               '        if (u) u->AddRef();\n'
               '        pthread_mutex_unlock(mu);\n'
               '    }\n'
               '    void early_exit_still_locked(pthread_mutex_t *mu, tt::IUnknown *u, int err) {\n'
               '        pthread_mutex_lock(mu);\n'
               '        if (err) { pthread_mutex_unlock(mu); return; }\n'
               '        if (u) u->Release();\n'
               '        pthread_mutex_unlock(mu);\n'
               '    }\n'
               '};\n')
        # Check 16 violation (host glibc towlower outside CRT/NLS/codepage)
        _write(bad_root, "src/bad_ctype.cpp",
               'static uint16_t bad_fold(uint16_t c) { return (uint16_t)towlower(c); }\n')
        # Check 17 violation (memfd_create + ftruncate without tt_fd_fill/posix_fallocate)
        _write(bad_root, "src/bad_shm.cpp",
               'static int bad_memfd(size_t sz) {\n'
               '    int fd = memfd_create("bad", 0);\n'
               '    if (fd >= 0) ftruncate(fd, sz);\n'
               '    return fd;\n'
               '}\n')
        # Check 18 violations (consecutive decls, M1 fn-ptr param, M1 same-line decls, M1 trailing unfinished decl)
        _write(bad_root, "include/bad_extern_c.h",
               '#ifdef __cplusplus\n'
               'extern "C"\n'
               '#endif\n'
               'bool tt_inserted_decl(int fd, size_t sz);\n'
               'bool tt_peek_word_lost(const size_t *addr, size_t *out);\n\n'
               '#ifdef __cplusplus\n'
               'extern "C"\n'
               '#endif\n'
               'void fn_with_cb(void (*cb)(int));\n'
               'void fn_after_cb_lost(int x);\n\n'
               '#ifdef __cplusplus\n'
               'extern "C"\n'
               '#endif\n'
               'void same_line_a(void); void same_line_b(\n'
               '    int y);\n')
        # Check 19 violations: (a) blocking send_message notify (sym + hex), (b) direct call_wndproc, (c) under lock
        _write(bad_root, "src/user32_bad19.cpp",
               'static void bad_notify_sym(HWND h) { send_message(h, WM_KILLFOCUS, 0, 0); }\n'
               'static void bad_notify_hex(HWND h) { send_message(h, 0x0215, 0, 0); }\n'
               'static void bad_direct_cw(tt_window *w) { call_wndproc(w, 0x0005, 0, 0); }\n'
               'static void bad_under_lock(pthread_mutex_t *mu, HWND h) {\n'
               '    tt::ScopedLock lk(*mu);\n'
               '    send_message(h, 0x0001, 0, 0);\n'
               '}\n')
        # Check 20 & Check 24 violations
        _write(bad_root, "src/bad_c20_c24.cpp",
               'struct BadOutObj {\n'
               '    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) {\n'
               '        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;\n'
               '        const GUID *piid = tt_refiid_ptr(iid);\n'
               '        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;\n'
               '        *out = nullptr;\n'
               '        return E_NOINTERFACE;\n'
               '    }\n'
               '    HRESULT WINAPI CreateItem(int ok, void **out) {\n'
               '        if (!out) return E_POINTER;\n'
               '        if (!ok) return E_INVALIDARG;\n'
               '        *out = new int(42);\n'
               '        return S_OK;\n'
               '    }\n'
               '    HRESULT WINAPI GetNonZeroPoke(int ok, void **out) {\n'
               '        if (!out) return E_POINTER;\n'
               '        if (ok) { if (!tt_poke(out, (void *)this)) return E_POINTER; return S_OK; }\n'
               '        return E_FAIL;\n'
               '    }\n'
               '};\n'
               'static WINAPI VkResult tt_vkAllocateMemory(void *dev, VkDeviceMemory *mem, int ok) {\n'
               '    if (!mem) return VK_ERROR_INITIALIZATION_FAILED;\n'
               '    if (!ok) return VK_ERROR_OUT_OF_DEVICE_MEMORY;\n'
               '    *mem = VK_NULL_HANDLE;\n'
               '    return 0;\n'
               '}\n')
        # Check 21 & Check 25 violations
        _write(bad_root, "src/ntdll_bad21_25.cpp",
               'static WINAPI NTSTATUS tt_NtBadWriteStar(ULONG *ret_len) {\n'
               '    if (ret_len) *ret_len = 4;\n'
               '    return 0;\n'
               '}\n'
               'static WINAPI NTSTATUS tt_NtBadWriteMemcpy(void *buf, ULONG len) {\n'
               '    int v = 1;\n'
               '    if (buf && len >= 4) memcpy(buf, &v, 4);\n'
               '    return 0;\n'
               '}\n'
               'static NTSTATUS nt_query_info_thread_impl(tt_thread *t, void *b) {\n'
               '    void *sa = tt_module_entry(tt_main_module);\n'
               '    memcpy(b, &sa, sizeof sa);\n'
               '    return 0;\n'
               '}\n'
               'static NTSTATUS nt_query_sysinfo(void *b) {\n'
               '    void *ep = tt_main_module->ldr->EntryPoint;\n'
               '    memcpy(b, &ep, sizeof ep);\n'
               '    return 0;\n'
               '}\n')
        _write(bad_root, "src/debugapi.cpp",
               'static void bad_dbg_proc(void *peb) {\n'
               '    void *base = peb->ImageBaseAddress;\n'
               '    (void)base;\n'
               '}\n')
        # Check 22 violations (non-atomic completion store + Internal before InternalHigh)
        _write(bad_root, "src/iocp.cpp",
               'static void bad_ov_nonatomic(OVERLAPPED *ov, ULONG_PTR n) {\n'
               '    ov->InternalHigh = n;\n'
               '    ov->Internal = 0;\n'
               '}\n'
               'static void bad_ov_order(OVERLAPPED *ov, ULONG_PTR n) {\n'
               '    __atomic_store_n(&ov->Internal, (ULONG_PTR)0, __ATOMIC_RELEASE);\n'
               '    ov->InternalHigh = n;\n'
               '}\n')
        # Check 23 violations (errno after free/close/unlink)
        _write(bad_root, "src/bad_c23.cpp",
               'static int bad_errno_free(char *u) {\n'
               '    int r = mkdir(u, 0755);\n'
               '    free(u);\n'
               '    return r ? errno : 0;\n'
               '}\n'
               'static int bad_errno_close_log(int fd) {\n'
               '    if (bind(fd, 0, 0) < 0) { close(fd); tt_log("fail: %d\\n", errno); return -1; }\n'
               '    return 0;\n'
               '}\n'
               'static int bad_errno_unlink(const char *a, const char *b) {\n'
               '    if (rename(a, b) < 0) { unlink(a); return errno; }\n'
               '    return 0;\n'
               '}\n')
        # Checks 26-32 violations
        _write(bad_root, "src/bad_c26_c32.cpp",
               'struct BadComPtrHost {\n'
               '    pthread_mutex_t mu_;\n'
               '    tt::ComPtr<tt::IUnknown> item_;\n'
               '    void bad_reset() {\n'
               '        tt::ScopedLock lk(mu_);\n'
               '        if (int x = get()) { item_.reset(); }\n'
               '    }\n'
               '    void bad_decl_in_lock(tt::IUnknown *u) {\n'
               '        tt::ScopedLock lk(mu_);\n'
               '        tt::ComPtr<tt::IUnknown> local(u);\n'
               '        (void)local;\n'
               '    }\n'
               '};\n'
               'static int bad_open_cloexec(const char *p) { return open(p, O_RDONLY); }\n'
               'static int bad_dup_cloexec(int fd) { return dup(fd); }\n'
               'static int bad_socket_cloexec(void) { return socket(AF_UNIX, SOCK_STREAM, 0); }\n'
               'static WINAPI int tt_BadRawCstrApi(LPCSTR s) {\n'
               '    if (!s) return 0;\n'
               '    return (int)strlen(s);\n'
               '}\n'
               'static WINAPI BOOL tt_BadPseudoProc(HANDLE hp, int len) {\n'
               '    if (len < 0) return FALSE;\n'
               '    tt::Ref r = tt::handle(hp, TT_OBJ_PROCESS);\n'
               '    return r ? TRUE : FALSE;\n'
               '}\n'
               'static WINAPI BOOL tt_GetBadSizeQuery(BYTE *pbData, DWORD *pcbData) {\n'
               '    if (!pbData || !pcbData) return FALSE;\n'
               '    *pcbData = 16;\n'
               '    return TRUE;\n'
               '}\n'
               'static WINAPI HRESULT tt_GetBadSizeTypedef(LPVOID lpBuffer, LPDWORD lpdwSize) {\n'
               '    if (!lpBuffer || !lpdwSize) return HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER);\n'
               '    *lpdwSize = 16;\n'
               '    return S_OK;\n'
               '}\n'
               'static void bad_cmsg_deref(struct cmsghdr *c) {\n'
               '    int fd = *(int *)CMSG_DATA(c);\n'
               '    (void)fd;\n'
               '}\n'
               'static void bad_sockopt_tv(int fd) {\n'
               '    DWORD ms = 1000;\n'
               '    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &ms, sizeof(DWORD));\n'
               '}\n'
               'static void bad_sockopt_hops(int fd) {\n'
               '    BYTE hops = 1;\n'
               '    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(BYTE));\n'
               '}\n'
               'static DWORD bad_va_trunc(void *p) {\n'
               '    return (DWORD)(uintptr_t)p;\n'
               '}\n'
               'TT_EXPORTS("kernel32", bad_c26_tab, TT_X(BadRawCstrApi), TT_X(BadPseudoProc), TT_X(GetBadSizeQuery), TT_X(GetBadSizeTypedef))\n')
        # Checks 33-39 violations (incl. multi-line nested blocks to verify exact line numbers)
        _write(bad_root, "src/bad_c33_c39.cpp",
               'namespace bad33 {\n'                         # L1
               'struct IBadAbi : tt::IUnknown {\n'           # L2
               '    void helper() {\n'                       # L3
               '        int a = 1;\n'                        # L4
               '        (void)a;\n'                          # L5
               '    }\n'                                     # L6
               '    virtual HRESULT MissingWinapi(int x) = 0;\n'  # L7
               '};\n'                                        # L8
               '}\n'                                         # L9
               'static BOOL tt_MissingWinapiExport(int x) { return x != 0; }\n'  # L10
               'static void bad_wchar_fn(void) {\n'          # L11
               '    const wchar_t *p = nullptr;\n'           # L12
               '    const void *lit = L"bad";\n'             # L13
               '    size_t n = wcslen(p);\n'                 # L14
               '    (void)lit; (void)n;\n'                   # L15
               '}\n'                                         # L16
               '#pragma pack(push, 1)\n'                     # L17
               'struct BadPackedLong {\n'                    # L18
               '    DWORD a;\n'                              # L19
               '    unsigned long bad_field;\n'              # L20
               '};\n'                                        # L21
               '#pragma pack(pop)\n'                         # L22
               'struct BadWin32Long {\n'                     # L23
               '    struct Nested {\n'                       # L24
               '        int x;\n'                            # L25
               '    } n;\n'                                  # L26
               '    HANDLE h;\n'                             # L27
               '    long bad_long;\n'                        # L28
               '};\n'                                        # L29
               'static int bad_eintr_poll(struct pollfd *pfd) {\n'
               '    int r = poll(pfd, 1, 1000);\n'
               '    return r < 0 ? -1 : r;\n'
               '}\n'
               'static void bad_sig_handler(int sig) {\n'
               '    void *p = malloc(16);\n'
               '    (void)sig; (void)p;\n'
               '}\n'
               'static void bad_sig_scoped_lock(int sig) {\n'
               '    tt::ScopedLock l(mu);\n'
               '    (void)sig;\n'
               '}\n'
               'static void install_bad_sig(void) {\n'
               '    struct sigaction sa = {};\n'
               '    sa.sa_handler = bad_sig_handler;\n'
               '    sa.sa_handler = bad_sig_scoped_lock;\n'
               '}\n'
               'static tt::ComPtr<tt::IUnknown> g_bad_static_comptr;\n'
               'tt::ComPtr<tt::IUnknown> g_bad_global_comptr;\n'
               'static void bad_loader_wait(HANDLE h) {\n'
               '    tt::ScopedLock l(tt_loader_lock);\n'
               '    WaitForSingleObject(h, 1000);\n'
               '}\n'
               'static void bad_loader_braced_lock(HANDLE h) {\n'
               '    tt::ScopedLock l{tt_loader_lock};\n'
               '    WaitForSingleObject(h, 1000);\n'
               '}\n'
               'static void bad_loader_recurse(const char *dll) {\n'
               '    pthread_mutex_lock(&tt_loader_lock);\n'
               '    LoadLibraryA(dll);\n'
               '    pthread_mutex_unlock(&tt_loader_lock);\n'
               '}\n'
               'static int bad_c46(object *o, int st) {\n'
               '    char head[8] = {};\n'
               '    unsigned n = __atomic_add_fetch(&calls, 1, __ATOMIC_RELAXED);\n'
               '    tt::Malloc<char> path(o->file ? path_dup(o) : nullptr);\n'
               '    size_t files = o->files.size(), kept = o->files.size();\n'
               '    if (tt_debug >= 2 && st) { fmt_head(head); tt_log("%s %u", head, n); }\n'
               '    TT_TRACE("%s: %zu", path.get(), files);\n'
               '    return st + (int)kept;\n'
               '}\n'
               'TT_EXPORTS("kernel32", bad_c33_tab, TT_X(MissingWinapiExport))\n')

        bv, _, _, _ = run_audit(bad_root, None, False, apply_baseline=False, allow_missing_targets=True)
        by_check: Dict[str, List[Finding]] = {}
        for f in bv:
            by_check.setdefault(f.check, []).append(f)

        expect(len(by_check.get("cond-monotonic-timedwait", [])) == 1, "check 2 (H3) catches CLOCK_MONOTONIC + if (pthread_cond_timedwait(...) == ETIMEDOUT) even with CLOCK_REALTIME in same func")
        expect(len(by_check.get("hot-process-vm-probe", [])) == 1, "check 3 catches tt_mem_writable in hot user32_msg.cpp")
        c4 = by_check.get("inline-asm-call-clobbers", [])
        expect(
            len(c4) == 1
            and '"memory" clobber' in c4[0].message
            and "noinline" in c4[0].message
            and "noipa" in c4[0].message,
            f"check 4 (H1+M3) catches \\n\\tcall + __volatile__ without inheriting prior func's noinline/noipa (got: {[f.message for f in c4]})",
        )
        expect(len(by_check.get("raw-wndproc-compare", [])) == 1, "check 5 catches raw WNDPROC == tt_defdlgproc_w")
        c6 = by_check.get("sizeof-type-discrim", [])
        expect(
            len(c6) == 2
            and any("==" in f.message for f in c6)
            and any("!=" in f.message for f in c6),
            f"check 6 (L3) catches both `if constexpr (sizeof == sizeof)` and `if(sizeof != sizeof)` with accurate op (got {len(c6)})",
        )
        c7 = by_check.get("hot-path-alloc-or-lookup", [])
        expect(
            any("tt_cached_builtin" in f.message for f in c7)
            and any("tt_builtin_lookup" in f.message for f in c7)
            and any("local std::vector" in f.message and "tt_WaitOnAddress" in f.message for f in c7)
            and any("operator new" in f.message and "Engine::process_pass" in f.message for f in c7)
            and any("local std::vector" in f.message and "Engine::process_mix" in f.message for f in c7),
            f"check 7 (H2+L4) catches tt_cached_builtin, tt_builtin_lookup, sync.cpp vector, process_pass new, and pointer-returning Engine::process_mix vector (got {[f.message for f in c7]})",
        )
        c8 = by_check.get("export-table-null-and-loader", [])
        expect(
            len(c8) == 2
            and any("OopsNull" in f.message for f in c8)
            and any("OopsZero" in f.message for f in c8),
            f"check 8 (M2) catches both nullptr and `(void *)0` in TT_EXPORTS (got {len(c8)})",
        )
        c9 = by_check.get("no-win-linux-sched", [])
        expect(
            len(c9) == 4
            and any("setpriority" in f.message for f in c9)
            and any("SYS_ioprio_set" in f.message for f in c9)
            and any("sched_setscheduler" in f.message for f in c9)
            and any("MakeThreadRealtime" in f.message for f in c9),
            f"check 9 catches setpriority, SYS_ioprio_set, sched_setscheduler, and MakeThreadRealtime (got {len(c9)})",
        )
        c40 = by_check.get("curl-thread-share", [])
        expect(
            [f.line for f in c40] == [2, 3],
            f"check 40 catches cookies and connections shared through CURLSH, not DNS (got {[f.message for f in c40]})",
        )
        c41 = by_check.get("unwind-entry-outlives-undo", [])
        expect(
            [(f.key, f.line) for f in c41] == [
                ("Body", 1), ("Outside", 3), ("Call", 4), ("Two", 9), ("Array", 10), ("Aligned", 11), ("Attr", 12), ("Bracket", 13)],
            f"check 41 catches a destructor that gives back while its unwind entry is listed (got {[(f.key, f.line) for f in c41]})",
        )
        c43 = by_check.get("test-hook-number-twice", [])
        expect(
            [(f.key, f.line) for f in c43] == [
                ("tt_TitaniaBadTest:52", 8), ("tt_TitaniaBadTest:5", 9), ("tt_TitaniaBadGuardTest:0x7e570008", 15)],
            f"check 43 catches a test hook number that stands for two things (got {[(f.key, f.line) for f in c43]})",
        )
        c45 = by_check.get("pid-tid-syscall", [])
        expect(
            [f.key for f in c45] == ["bad_owner:getpid", "bad_tid:SYS_gettid"],
            f"check 45 catches getpid and SYS_gettid in a per-frame file, not tt_self_pid (got {[f.key for f in c45]})",
        )
        c10 = by_check.get("anon-ns-com-interface", [])
        expect(
            len(c10) == 4
            and any("IBadCom" in f.message for f in c10)
            and any("IBadDerived" in f.message for f in c10)
            and any("BadFinal" in f.message for f in c10)
            and any("ILocalBadCom" in f.message for f in c10),
            f"check 10 catches anon-ns COM interface, transitive derived interface, final COM class, and function-local COM interface (got {[f.message for f in c10]})",
        )
        c11 = by_check.get("refguid-null-ub", [])
        expect(
            len(c11) == 2
            and any("tt_BadGuidExport" in f.message for f in c11)
            and any("BadQiObj::QueryInterface" in f.message for f in c11),
            f"check 11 catches TT_EXPORTS WINAPI const GUID& and custom QueryInterface without tt_refiid_ptr (got {[f.message for f in c11]})",
        )
        c12 = by_check.get("fake-ok-null-out", [])
        expect(
            len(c12) == 2
            and any("BadStream::GetFilter" in f.message for f in c12)
            and any("BadStream::GetConstFilter" in f.message for f in c12),
            f"check 12 (L3) catches fake-OK *out=nullptr stubs incl. void **const (got {[f.message for f in c12]})",
        )
        c13 = by_check.get("unchecked-winapi-deref", [])
        c13_keys = {f.key for f in c13}
        expected_c13 = {
            "tt_BadStrlenApi", "tt_BadArrowApi", "tt_BadReturnStarApi",
            "tt_BadElseStarApi", "tt_BadMemsetSizeofApi", "tt_BadMemcpySizeofApi",
            "tt_BadBracelessIfApi", "tt_BadTypedefPtrApi", "tt_BadMultiLineHdrApi",
            "tt_BadApiEntryFn",
        }
        expect(
            c13_keys == expected_c13,
            f"check 13 (H3+L2+L4) catches all unchecked deref patterns (expected {sorted(expected_c13)}, got {sorted(c13_keys)})",
        )
        c14 = by_check.get("globallock-bounds", [])
        expect(
            len(c14) == 2
            and any("bad_read_hglobal" in f.message for f in c14)
            and any("bad_alias_hglobal" in f.message for f in c14),
            f"check 14 (H2) catches GlobalLock + memcpy and alias deref without GlobalSize (got {[f.message for f in c14]})",
        )
        c15 = by_check.get("com-release-under-lock", [])
        expect(
            len(c15) == 3
            and any("drop_item" in f.message and "Release" in f.message for f in c15)
            and any("grab_item" in f.message and "AddRef" in f.message for f in c15)
            and any("early_exit_still_locked" in f.message and "Release" in f.message for f in c15),
            f"check 15 (H1) catches COM Release/AddRef under ScopedLock, pthread_mutex_lock, and post-early-exit unlock (got {[f.message for f in c15]})",
        )
        c16 = by_check.get("host-ctype-locale", [])
        expect(
            len(c16) == 1 and "towlower" in c16[0].message,
            f"check 16 catches host glibc towlower outside CRT/NLS/codepage (got {[f.message for f in c16]})",
        )
        c17 = by_check.get("ftruncate-mmap-sigbus", [])
        expect(
            len(c17) == 1 and "bad_memfd" in c17[0].message,
            f"check 17 catches memfd_create + ftruncate without tt_fd_fill/posix_fallocate (got {[f.message for f in c17]})",
        )
        c18 = by_check.get("extern-c-braceless-trap", [])
        c18_keys = {f.key for f in c18}
        expect(
            c18_keys == {"tt_peek_word_lost", "fn_after_cb_lost", "same_line_b"},
            f"check 18 (M1) catches consecutive, fn-ptr param, and split same-line decls (got {sorted(c18_keys)})",
        )
        c19 = by_check.get("xthread-wndproc-deadlock", [])
        c19_keys = {f.key for f in c19}
        expect(
            c19_keys == {
                "bad_notify_sym:notify", "bad_notify_hex:notify",
                "bad_direct_cw:call_wndproc", "bad_under_lock:under_lock",
            },
            f"check 19 catches notify sym/hex, direct call_wndproc, and locked send_message (got {sorted(c19_keys)})",
        )
        c20 = by_check.get("com-outparam-stale-on-fail", [])
        c20_keys = {f.key for f in c20}
        expect(
            c20_keys == {
                "BadOutObj::QueryInterface:out", "BadOutObj::CreateItem:out",
                "BadOutObj::GetNonZeroPoke:out", "tt_vkAllocateMemory:mem",
            },
            f"check 20 catches stale out-param on error return in QI/Create/vkAllocate (got {sorted(c20_keys)})",
        )
        c21 = by_check.get("unprobed-nt-outparam", [])
        c21_keys = {f.key for f in c21}
        expect(
            c21_keys == {"tt_NtBadWriteStar:ret_len", "tt_NtBadWriteMemcpy:buf"},
            f"check 21 catches unprobed *out and memcpy writes in tt_Nt* (got {sorted(c21_keys)})",
        )
        c22 = by_check.get("overlapped-pending-leak", [])
        c22_keys = {f.key for f in c22}
        expect(
            c22_keys == {"bad_ov_nonatomic:nonatomic", "bad_ov_order:order"},
            f"check 22 catches non-atomic ov->Internal store and Internal-before-InternalHigh order (got {sorted(c22_keys)})",
        )
        c23 = by_check.get("errno-after-cleanup", [])
        c23_keys = {f.key for f in c23}
        expect(
            c23_keys == {"bad_errno_free:free", "bad_errno_close_log:close", "bad_errno_unlink:unlink"},
            f"check 23 catches errno read after free/close/unlink (got {sorted(c23_keys)})",
        )
        c24 = by_check.get("bare-new-oom-abort", [])
        c24_keys = {f.key for f in c24}
        expect(
            c24_keys == {"BadOutObj::CreateItem", "Engine::process_pass"},
            f"check 24 catches bare throwing new in WINAPI/COM methods and helpers (got {sorted(c24_keys)})",
        )
        c25 = by_check.get("guest-peb-trust", [])
        c25_keys = {f.key for f in c25}
        expect(
            c25_keys == {"nt_query_info_thread_impl", "nt_query_sysinfo", "bad_dbg_proc"},
            f"check 25 catches tt_module_entry, ->ldr->EntryPoint, and peb->ImageBaseAddress in OS queries (got {sorted(c25_keys)})",
        )
        c26 = by_check.get("comptr-assign-under-lock", [])
        c26_keys = {f.key for f in c26}
        expect(
            c26_keys == {"BadComPtrHost::bad_reset:item_", "BadComPtrHost::bad_decl_in_lock:local"},
            f"check 26 catches ComPtr .reset() and local ComPtr declaration under lock (got {sorted(c26_keys)})",
        )
        c27 = by_check.get("fd-cloexec-leak", [])
        c27_keys = {f.key for f in c27}
        expect(
            c27_keys == {"bad_open_cloexec:open", "bad_dup_cloexec:dup", "bad_socket_cloexec:socket", "bad_memfd:memfd_create"},
            f"check 27 catches open/dup/socket/memfd_create missing *_CLOEXEC (got {sorted(c27_keys)})",
        )
        c28 = by_check.get("unbounded-guest-cstr", [])
        c28_keys = {f.key for f in c28}
        expect(
            c28_keys == {"tt_BadRawCstrApi:s", "tt_BadStrlenApi:name", "tt_BadTypedefPtrApi:ws"},
            f"check 28 catches unbounded strlen/wcslen on guest string params in WINAPI (got {sorted(c28_keys)})",
        )
        c29 = by_check.get("pseudo-handle-raw-lookup", [])
        c29_keys = {f.key for f in c29}
        expect(
            c29_keys == {"tt_BadPseudoProc:hp"},
            f"check 29 catches raw tt::handle(TT_OBJ_PROCESS) without -1 pseudo-handle check (got {sorted(c29_keys)})",
        )
        c30 = by_check.get("size-query-null-buf-reject", [])
        c30_keys = {f.key for f in c30}
        expect(
            c30_keys == {"tt_GetBadSizeQuery:pbData", "tt_GetBadSizeTypedef:lpBuffer"},
            f"check 30 catches query WINAPI rejecting !buf (incl. LPVOID/LPDWORD + HRESULT_FROM_WIN32) (got {sorted(c30_keys)})",
        )
        c31 = by_check.get("cmsg-or-setsockopt-mismatch", [])
        c31_keys = {f.key for f in c31}
        expect(
            c31_keys == {"bad_cmsg_deref:cmsg", "bad_sockopt_tv:SO_RCVTIMEO", "bad_sockopt_hops:IPV6_MULTICAST_HOPS"},
            f"check 31 catches unaligned CMSG_DATA deref and setsockopt SO_RCVTIMEO/IPV6_MULTICAST_HOPS mismatches (got {sorted(c31_keys)})",
        )
        c32 = by_check.get("guest-va-u32-truncation", [])
        c32_keys = {f.key for f in c32}
        expect(
            c32_keys == {"bad_va_trunc:p"},
            f"check 32 catches narrowing (DWORD)(uintptr_t)p outside 32-bit guard (got {sorted(c32_keys)})",
        )
        c33 = by_check.get("missing-winapi-on-export", [])
        c33_map = {f.key: f.line for f in c33}
        expect(
            c33_map.get("tt_MissingWinapiExport:export") == 10
            and c33_map.get("IBadAbi::MissingWinapi:com_virtual") == 7,
            f"check 33 catches missing WINAPI on TT_EXPORTS and COM virtual method with exact line after nested block (got {c33_map})",
        )
        c34 = by_check.get("wchar-t-on-linux", [])
        c34_keys = {f.key for f in c34}
        expect(
            {"bad_wchar_fn:wchar_t", "bad_wchar_fn:wcslen", "bad_wchar_fn:wide_lit"}.issubset(c34_keys),
            f"check 34 catches wchar_t, glibc wcslen, and L\"...\" wide literal (got {sorted(c34_keys)})",
        )
        c35 = by_check.get("long-in-win32-struct", [])
        c35_map = {f.key: f.line for f in c35}
        expect(
            c35_map == {"BadPackedLong:bad_field": 20, "BadWin32Long:bad_long": 28},
            f"check 35 catches host long/unsigned long in packed and Win32 structs with exact line numbers (got {c35_map})",
        )
        c36 = by_check.get("unhandled-eintr-syscall", [])
        c36_keys = {f.key for f in c36}
        expect(
            c36_keys == {"bad_eintr_poll:poll"},
            f"check 36 catches blocking poll() without EINTR retry (got {sorted(c36_keys)})",
        )
        c37 = by_check.get("signal-handler-unsafe-call", [])
        c37_keys = {f.key for f in c37}
        expect(
            c37_keys == {"bad_sig_handler:malloc", "bad_sig_scoped_lock:ScopedLock"},
            f"check 37 catches async-signal-unsafe malloc() and ScopedLock inside sa_handler (got {sorted(c37_keys)})",
        )
        c38 = by_check.get("static-com-global-dtor", [])
        c38_keys = {f.key for f in c38}
        expect(
            c38_keys == {"g_bad_static_comptr", "g_bad_global_comptr"},
            f"check 38 catches static and global-scope ComPtr destructors (got {sorted(c38_keys)})",
        )
        c39 = by_check.get("loader-lock-hazard", [])
        c39_keys = {f.key for f in c39}
        expect(
            c39_keys == {
                "bad_loader_wait:WaitForSingleObject",
                "bad_loader_braced_lock:WaitForSingleObject",
                "bad_loader_recurse:LoadLibraryA",
            },
            f"check 39 catches WaitForSingleObject (paren + braced ScopedLock) and LoadLibraryA under tt_loader_lock (got {sorted(c39_keys)})",
        )
        c46_keys = {f.key for f in by_check.get("log-only-work", [])}
        expect(
            c46_keys == {"bad_c46:head", "bad_c46:n", "bad_c46:path", "bad_c46:files"},
            f"check 46 catches a cleared array, a counter, a copied string and a size that only log lines read (got {sorted(c46_keys)})",
        )

        # 2b. L1: Baseline loading/matching self-test (exact match, line-shift stability, new violation, stale entry)
        base_root = os.path.join(tmp, "baseline_test")
        _write(base_root, "src/loader_builtin.cpp",
               'int tt_check_exports(void) { return 0; }\n'
               'void *lookup(const char *func) { if (!strncmp(func, "Zw", 2)) return nullptr; return nullptr; }\n')
        _write(base_root, "src/base_case.cpp",
               'static void fn_baselined(void *h, void *dst) {\n'
               '    void *p = GlobalLock(h);\n'
               '    if (p) memcpy(dst, p, 16);\n'
               '}\n'
               'static void fn_new(void *h, void *dst) {\n'
               '    void *p = GlobalLock(h);\n'
               '    if (p) memcpy(dst, p, 16);\n'
               '}\n')
        _write(base_root, "tools/guardrails_baseline.json", json.dumps({
            "globallock-bounds": {
                "src/base_case.cpp": ["fn_baselined", "fn_stale_gone"],
            },
        }))
        bv1, bb1, bs1, _ = run_audit(base_root, None, False, apply_baseline=True, allow_missing_targets=True)
        expect(
            len(bv1) == 1 and bv1[0].key == "fn_new"
            and len(bb1) == 1 and bb1[0].key == "fn_baselined"
            and ("globallock-bounds", "src/base_case.cpp", "fn_stale_gone") in bs1
            and ("globallock-bounds", "src/base_case.cpp", "fn_baselined") not in bs1,
            f"L1 baseline matching separates baselined, new violation, and stale entry (v={[f.key for f in bv1]}, b={[f.key for f in bb1]})",
        )
        # Shift fn_baselined down by 10 lines and remove fn_new -> 0 violations, still 1 baselined
        _write(base_root, "src/base_case.cpp",
               "\n" * 10 +
               'static void fn_baselined(void *h, void *dst) {\n'
               '    void *p = GlobalLock(h);\n'
               '    if (p) memcpy(dst, p, 16);\n'
               '}\n')
        bv2, bb2, bs2, _ = run_audit(base_root, None, False, apply_baseline=True, allow_missing_targets=True)
        expect(
            len(bv2) == 0 and len(bb2) == 1 and bb2[0].key == "fn_baselined"
            and ("globallock-bounds", "src/base_case.cpp", "fn_stale_gone") in bs2,
            f"L1 baseline key survives line shifts with 0 new violations (v={[f.key for f in bv2]}, b={[f.key for f in bb2]})",
        )

        # Unit check for L1 canonical symbol normalization & H2 nested __attribute__
        expect(_canonical_sym_name("(anonymous namespace)::wait_core(int)") == "wait_core", "L1 _canonical_sym_name strips (anonymous namespace)::")
        nested_code = '__attribute__((regparm(2), noinline)) void *helper_fn(int x) {\n    return 0;\n}\n'
        expect(find_enclosing_function(nested_code, nested_code.index("return"))[0] == "helper_fn", "H2 _FUNC_HEADER_RE matches pointer return + nested __attribute__((regparm(2)))")

        # 3. Check 1 (ELF/objdump XMM6-15 spill + stack canary + L1 missing enforced symbol detection) using gcc if available
        gcc = shutil.which("g++") or shutil.which("gcc")
        if gcc and shutil.which("objdump"):
            obj_dir = os.path.join(tmp, "obj")
            os.makedirs(obj_dir, exist_ok=True)
            # Compile a synthetic sync.o with a clean ms_abi leaf AND a regressing ms_abi symbol
            # that calls an external SysV function (forcing XMM6-15 spills) and has a stack array (forcing stack canary).
            src_c = os.path.join(tmp, "syn_sync.cpp")
            obj_o = os.path.join(obj_dir, "sync.o")
            with open(src_c, "w", encoding="utf-8") as f:
                f.write(
                    'extern "C" void ext_sysv_fn(char *buf);\n'
                    'extern "C" __attribute__((ms_abi, no_stack_protector)) int tt_WakeByAddressSingle(void *p) {\n'
                    '    return p != 0;\n'
                    '}\n'
                    'extern "C" __attribute__((ms_abi)) int tt_WaitOnAddress(void *p) {\n'
                    '    char buf[64];\n'
                    '    ext_sysv_fn(buf);\n'
                    '    return buf[0] + (p != 0);\n'
                    '}\n'
                )
            p = subprocess.run(
                [gcc, "-O2", "-fstack-protector-strong", "-c", src_c, "-o", obj_o],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            if p.returncode == 0:
                xmm_f, _ = check_xmm_and_canary(obj_dir, explicit_obj=True, allow_missing=True)
                expect(
                    len(xmm_f) == 1
                    and xmm_f[0].key == "sync.o:tt_WaitOnAddress"
                    and "XMM6-15 spill" in xmm_f[0].message
                    and "__stack_chk_fail" in xmm_f[0].message,
                    f"check 1 catches XMM6-15 spills + __stack_chk_fail in tt_WaitOnAddress while passing clean tt_WakeByAddressSingle (got: {[x.message for x in xmm_f]})",
                )
                xmm_strict, _ = check_xmm_and_canary(obj_dir, explicit_obj=True, allow_missing=False)
                expect(
                    any(x.key.endswith(":missing") for x in xmm_strict),
                    "check 1 (L1) reports missing XMM_ENFORCED symbols when allow_missing=False",
                )
            else:
                print(f"  [SKIP] check 1 synthetic compile failed: {p.stderr.strip()}")
            # The same for the vector rule: tt_memcmp looks at 16 bytes at a time, tt_memchr at one.
            vec_dir = os.path.join(tmp, "obj_vec")
            os.makedirs(vec_dir, exist_ok=True)
            src_c = os.path.join(tmp, "syn_vec.cpp")
            with open(src_c, "w", encoding="utf-8") as f:
                f.write(
                    '#include <emmintrin.h>\n'
                    'extern "C" __attribute__((ms_abi)) int tt_memcmp(const void *a, const void *b, unsigned long long) {\n'
                    '    return _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)a), _mm_loadu_si128((const __m128i *)b)));\n'
                    '}\n'
                    'extern "C" __attribute__((ms_abi)) const char *tt_memchr(const char *p, int c, unsigned long long n) {\n'
                    '    for (; n; n--, p++) if (*p == (char)c) return p;\n'
                    '    return 0;\n'
                    '}\n'
                )
            p = subprocess.run(
                [gcc, "-O2", "-c", src_c, "-o", os.path.join(vec_dir, "msvcrt.o")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            if p.returncode == 0:
                vec_f, _ = check_xmm_and_canary(vec_dir, explicit_obj=True, allow_missing=True)
                expect(
                    [x.key for x in vec_f] == ["msvcrt.o:tt_memchr:vector"],
                    f"check 1 catches a VECTOR_ENFORCED symbol without pmovmskb (got: {[x.key for x in vec_f]})",
                )
            else:
                print(f"  [SKIP] check 1 vector compile failed: {p.stderr.strip()}")

            # NO_REALIGN_ENFORCED: catches unconditional `and $-16, %rsp` before first branch while passing leaves and shrink-wrapped fast paths.
            ra_dir = os.path.join(tmp, "obj_realign")
            os.makedirs(ra_dir, exist_ok=True)
            src_ra = os.path.join(tmp, "syn_realign.cpp")
            with open(src_ra, "w", encoding="utf-8") as f:
                f.write(
                    'extern "C" __attribute__((ms_abi, noinline, cold)) void ext_cold_ms(void *p);\n'
                    'extern "C" __attribute__((ms_abi, no_stack_protector)) int tt_InitializeCriticalSection(void *p) {\n'
                    '    return p != 0;\n'
                    '}\n'
                    'extern "C" __attribute__((ms_abi, no_stack_protector)) void tt_ReleaseSRWLockExclusive(void *p) {\n'
                    '    if (__builtin_expect(p != 0, 1)) return;\n'
                    '    ext_cold_ms(p);\n'
                    '}\n'
                )
            p = subprocess.run(
                [gcc, "-O2", "-mincoming-stack-boundary=3", "-c", src_ra, "-o", os.path.join(ra_dir, "sync.o")],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            if p.returncode == 0:
                ra_f, _ = check_xmm_and_canary(ra_dir, explicit_obj=True, allow_missing=True)
                expect(
                    [x.key for x in ra_f] == ["sync.o:tt_InitializeCriticalSection:realign"],
                    f"check 1 catches unconditional entry stack-realign while passing shrink-wrapped fast path (got: {[x.key for x in ra_f]})",
                )
            else:
                print(f"  [SKIP] check 1 realign compile failed: {p.stderr.strip()}")

            expect(
                _canonical_sym_name("int tt__controlfp_s<(crt_dll)0>(unsigned int*, unsigned int, unsigned int)")
                == "int tt__controlfp_s<(crt_dll)0>"
                and _canonical_sym_name("(anonymous namespace)::SurfIface::Lock(RECT*)") == "SurfIface::Lock",
                "check 1 _canonical_sym_name preserves template cast args and strips anonymous namespace",
            )

            # Check 44: one clock with libgcc's division and without rdtsc, one as it should be; the updater's lock on the flag's line
            clk_dir = os.path.join(tmp, "clk")
            os.makedirs(clk_dir, exist_ok=True)
            for name, src in (("kernel32", 'extern "C" unsigned long long __udivdi3(unsigned long long, unsigned long long);\n'
                                           'extern unsigned long long now(void);\n'
                                           'unsigned tt_GetTickCount(void) { return (unsigned)__udivdi3(now(), 10000); }\n'
                                           'unsigned tt_timeGetTime(void) { return (unsigned)__builtin_ia32_rdtsc(); }\n'),
                              ("kuser", 'struct alignas(64) line { bool tt_kuser_mapped; };\n'
                                        '__asm__(".bss\\n.balign 64\\n.globl tt_kuser_mapped\\ntt_kuser_mapped: .zero 8\\n.size tt_kuser_mapped,1\\n"\n'
                                        '        "update_lock: .zero 40\\n.size update_lock,40\\n.balign 64\\nticking: .zero 64\\n.size ticking,64\\n.text");\n')):
                _write(clk_dir, name + ".cpp", src)
                subprocess.run([gcc, "-O2", "-c", os.path.join(clk_dir, name + ".cpp"), "-o", os.path.join(clk_dir, name + ".o")],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
            c44 = sorted(f.key for f in check_hot_clock_path(clk_dir, allow_missing=True))
            expect(
                c44 == ["clk/kernel32.o:tt_GetTickCount:division", "clk/kernel32.o:tt_GetTickCount:rdtsc", "clk/kuser.o:update_lock"],
                f"check 44 catches a clock without rdtsc, libgcc's division and a lock on the flag's cache line (got: {c44})",
            )

            # Check 49: COMDAT tt_peek_table relocation enforcement (passes non-COMDAT .text, catches COMDAT template)
            c49_dir = os.path.join(tmp, "comdat49")
            os.makedirs(c49_dir, exist_ok=True)
            _write(c49_dir, "syn_c49.cpp",
                   'static __attribute__((noinline, used)) int ok_noncomdat(volatile int *p) {\n'
                   '    int v;\n'
                   '    __asm__ goto("1: mov (%1), %0\\n"\n'
                   '                 ".pushsection tt_peek_table,\\"aR\\"\\n.balign 4\\n.long 1b - .\\n.long %l[fault] - .\\n.popsection\\n"\n'
                   '                 : "=r"(v) : "r"(p) : "memory" : fault);\n'
                   '    return v;\n'
                   'fault:\n'
                   '    return -1;\n'
                   '}\n'
                   'template <typename T> __attribute__((noinline)) T bad_comdat_fn(volatile T *p) {\n'
                   '    T v;\n'
                   '    __asm__ goto("1: mov (%1), %0\\n"\n'
                   '                 ".pushsection tt_peek_table,\\"aR\\"\\n.balign 4\\n.long 1b - .\\n.long %l[fault] - .\\n.popsection\\n"\n'
                   '                 : "=r"(v) : "r"(p) : "memory" : fault);\n'
                   '    return v;\n'
                   'fault:\n'
                   '    return 0;\n'
                   '}\n'
                   'int use_c49(volatile int *p) { return ok_noncomdat(p) + bad_comdat_fn<int>(p); }\n')
            p49 = subprocess.run([gcc, "-O2", "-c", os.path.join(c49_dir, "syn_c49.cpp"), "-o", os.path.join(c49_dir, "syn_c49.o")],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
            if p49.returncode == 0:
                c49_f, _ = check_comdat_peek_table(c49_dir)
                expect(
                    len(c49_f) == 1 and "bad_comdat_fn" in c49_f[0].key and "ok_noncomdat" not in c49_f[0].key,
                    f"check 49 catches COMDAT template tt_peek_table reloc while passing non-COMDAT .text (got: {[f.key for f in c49_f]})",
                )
            else:
                print(f"  [SKIP] check 49 synthetic compile failed: {p49.stderr.strip()}")
        else:
            print("  [SKIP] checks 1 and 44: synthetic ELF test (gcc/objdump unavailable)")

        # 3b. Check 42: string instructions in the i386 converter, also behind a local label, and only there
        as32 = shutil.which("as")
        if as32 and shutil.which("objdump"):
            os.makedirs(os.path.join(tmp, "obj32"), exist_ok=True)
            src_s = os.path.join(tmp, "syn_vk32.s")
            _write(tmp, "syn_vk32.s", "vk32_in_d:\n ret\nvk32_conv_in:\n nop\n.Llater:\n rep movsb\n ret\n"
                   "vk32_conv_out:\n rep stosl\n ret\nother:\n rep movsl\n ret\n")
            p = subprocess.run([as32, "--32", "--keep-locals", src_s, "-o", os.path.join(tmp, "obj32", "vulkan.o")],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
            keys = [f.key for f in check_vk32_rep(os.path.join(tmp, "obj"))[0]] if p.returncode == 0 else [p.stderr.strip()]
            expect(keys == ["vk32_conv_to_win:missing", "vk32_conv_in", "vk32_conv_out"], f"check 42 finds rep movs/stos in vk32_* and a missing converter (got: {keys})")
        else:
            print("  [SKIP] check 42 (as/objdump unavailable)")

        # 3c. Check 47: a split function that asks for its caller behind an early return, not one that asks first or is not split
        if as32 and shutil.which("nm"):
            ra_root = os.path.join(tmp, "ra")
            _write(ra_root, "src/syn_ra.cpp", "#define ASK(x) \\\n    note(x, __builtin_return_address(0))\n"
                   "static int tt_Late(int a)\n{\n    if (a) return 1;\n    return use(__builtin_return_address(0));\n}\n"
                   "static int tt_Macro(int a)\n{\n    if (a) return 1;\n    ASK(a);\n    return 0;\n}\n"
                   "static int tt_First(int a)\n{\n    const void *ra = __builtin_return_address(0);\n    if (a) return 1;\n    return use(ra);\n}\n"
                   "static int tt_Whole(int a)\n{\n    if (a) return 1;\n    return use(__builtin_return_address(0));\n}\n")
            _write(ra_root, "syn_ra.s", "_ZL7tt_Latei.part.0:\n_ZL8tt_Macroi.part.0:\n_ZL8tt_Firsti.part.0:\n_ZL8tt_Wholei:\n ret\n")
            os.makedirs(os.path.join(ra_root, "obj32"), exist_ok=True)
            subprocess.run([as32, "--32", os.path.join(ra_root, "syn_ra.s"), "-o", os.path.join(ra_root, "obj32", "syn_ra.o")], check=False)
            ra_files = collect_source_files(ra_root)
            keys = [f.key for f in check_split_return_address(os.path.join(ra_root, "obj"), ra_files, CodeCache(ra_files))]
            expect(keys == ["obj32:tt_Late", "obj32:tt_Macro"], f"check 47 finds split functions that ask for their caller late (got: {keys})")

        # 3d. Check 48: shared-layout catches unbumped struct/enum/constant/function changes & passes whitespace/comment moves
        lay_root = os.path.join(tmp, "layouts")
        lay_src = (
            'constexpr uint32_t PAGE_MAGIC = 0x31u;\n'
            'enum { SLOTS = 8 };\n'
            'enum { OP_A = 1, OP_B };\n'
            'struct slot { uint32_t pid, tag; };\n'
            'struct page {\n'
            '    uint32_t magic, pad;   /* nothing */\n'
            '    slot s[SLOTS];\n'
            '};\n'
            'int place(int i) {\n'
            '    return i * 16;\n'
            '}\n'
        )
        lay_entries = [
            'page | src/a.cpp | PAGE_MAGIC=0x31u | page | 0',
            'table | src/a.cpp | "tab2" | slot | 0',
            'locks | src/a.cpp | - | place OP_* | 0',
        ]

        def run_lay(text: str, listed: Sequence[str], header: str = "") -> List[Tuple[int, str, str, str]]:
            _write(lay_root, "src/a.cpp", text + 'void f() {\n    open("tab2");\n}\n' if '"tab' not in text else text)
            _write(lay_root, "src/a.h", header)
            lay_files = collect_source_files(lay_root)
            return shared_layouts(lay_files, CodeCache(lay_files), listed)

        lay_good = [new for _, _, new, _ in run_lay(lay_src, lay_entries)]

        def lay_wrong(text: str, header: str = "") -> Dict[str, str]:
            return {new.split(" |", 1)[0]: why for _, _, new, why in run_lay(text, lay_good, header) if why}

        slot_def = "struct slot { uint32_t pid, tag; };\n"
        expect(not lay_wrong(lay_src), f"check 48 passes listed shared layouts (got: {lay_wrong(lay_src)})")
        same_forms = [
            lay_src.replace("/* nothing */", "// other words").replace("magic, pad;", "magic,\n        pad;"),
            lay_src.replace(slot_def, "") + slot_def,
        ]
        expect(
            not any(lay_wrong(t) for t in same_forms) and not lay_wrong(lay_src.replace(slot_def, ""), slot_def),
            "check 48 ignores comments, whitespace, and declarations moved into headers",
        )
        for desc, mod, expected_names in (
            ("a new field", lay_src.replace("magic, pad;", "magic, pad, more;"), {"page"}),
            ("a renamed field of the same size", lay_src.replace("pad;", "count;"), {"page"}),
            ("a nested struct change", lay_src.replace("pid, tag;", "tag, pid;"), {"page", "table"}),
            ("an array-size constant", lay_src.replace("SLOTS = 8", "SLOTS = 9"), {"page"}),
            ("a listed function and wildcard enum", lay_src.replace("i * 16", "i * 32").replace("OP_B }", "OP_B, OP_C }"), {"locks"}),
        ):
            got = lay_wrong(mod)
            expect(set(got) == expected_names and all("changed" in w for w in got.values()),
                   f"check 48 catches {desc} (got: {got})")
        got = lay_wrong(lay_src.replace("magic, pad;", "magic, pad, more;").replace("0x31u", "0x32u"))
        expect(list(got) == ["page"] and "new number PAGE_MAGIC=0x32u" in got["page"],
               f"check 48 requires updating a bumped version constant (got: {got})")
        got = lay_wrong(lay_src + 'void f() {\n    open("tab3");\n}\n')
        expect(list(got) == ["table"] and 'new number "tab3"' in got["table"],
               f"check 48 detects a bumped string table name (got: {got})")
        got = lay_wrong(lay_src.replace("int place(", "int position("))
        expect(list(got) == ["locks"] and "place is neither" in got["locks"],
               f"check 48 reports missing listed declarations (got: {got})")

        # 4. Regression tests for Wave 665 tool fixes (#2, #7, #8, #9, #10, #11)
        reg_root = os.path.join(tmp, "reg665")
        # (#2) extern "C" functions must be visible to CodeCache.functions() and Checks 10-39
        _write(reg_root, "src/reg_extern_c.cpp",
               'extern "C" HRESULT WINAPI tt_ExtCRefGuid(const GUID &iid) {\n'
               '    return iid.Data1 == 0 ? S_OK : E_FAIL;\n'
               '}\n'
               'TT_EXPORTS("regextc", regextc_tab, TT_X(ExtCRefGuid))\n')
        # (#7) Engine::mix_to_sends_unlocked enforced + missing NO_ALLOC_FUNCTIONS target reported
        _write(reg_root, "src/xaudio2.cpp",
               'void Engine::mix_to_sends_unlocked(Voice *v) {\n'
               '    int *p = new int;\n'
               '    (void)v; (void)p;\n'
               '}\n')
        # (#8) #define macro offset does not inherit prior #define attributes; Check 4 slices up to '{'
        _write(reg_root, "include/reg_asm.h",
               '#define PRIOR_FN __attribute__((noinline))\n'
               '#define MY_CALL(fn) ({ \\\n'
               '    __asm__ volatile("call *%0" :: "r"(fn) : "memory"); })\n'
               'static void body_bleed_fn(void *fn) {\n'
               '    int noinline_var = 0, noipa_var = 0; (void)noinline_var; (void)noipa_var;\n'
               '    __asm__ volatile("call *%0" :: "r"(fn) : "memory");\n'
               '}\n')
        # (#9) nested pthread_mutex_lock/unlock keeps outer lock held
        _write(reg_root, "src/reg_nested_lock.cpp",
               'static void nested_lock_rel(pthread_mutex_t *m1, pthread_mutex_t *m2, tt::IUnknown *u) {\n'
               '    pthread_mutex_lock(m1);\n'
               '    { pthread_mutex_lock(m2); pthread_mutex_unlock(m2); }\n'
               '    u->Release();\n'
               '    pthread_mutex_unlock(m1);\n'
               '}\n')
        # (#10) Check 18 catches braceless extern "C" before struct/enum-returning prototypes
        _write(reg_root, "include/reg_extc_struct.h",
               '#ifdef __cplusplus\nextern "C"\n#endif\n'
               'struct Foo *make_foo(int a);\n'
               'struct Foo *make_bar(int b);\n')
        reg_files = collect_source_files(reg_root)
        reg_cache = CodeCache(reg_files)
        r_c11 = check_refguid_null_ub(reg_files, reg_cache)
        expect(
            any(f.path == "src/reg_extern_c.cpp" and "tt_ExtCRefGuid" in f.key for f in r_c11),
            f"regression #2: extern \"C\" function visible to Check 11 (got: {[f.key for f in r_c11]})",
        )
        r_c7 = check_hot_path_alloc_or_lookup(reg_files, reg_cache, allow_missing=False)
        expect(
            any(f.key == "Engine::mix_to_sends_unlocked:operator new" for f in r_c7)
            and any(f.key == "adpcm_decode:missing" for f in r_c7),
            f"regression #7: mix_to_sends_unlocked checked & missing NO_ALLOC targets reported (got: {[f.key for f in r_c7]})",
        )
        r_c4 = check_inline_asm_call(reg_files, reg_cache)
        c4_mac = [f for f in r_c4 if f.key == "MY_CALL"]
        c4_fn = [f for f in r_c4 if f.key == "body_bleed_fn"]
        expect(
            len(c4_mac) == 1 and "noinline" in c4_mac[0].message and "noipa" in c4_mac[0].message
            and len(c4_fn) == 1 and "noinline" in c4_fn[0].message and "noipa" in c4_fn[0].message,
            f"regression #8: macro offset & Check 4 header-only scan (got: {[(f.key, f.message) for f in r_c4]})",
        )
        r_c15 = check_com_release_under_lock(reg_files, reg_cache)
        expect(
            any(f.path == "src/reg_nested_lock.cpp" and "nested_lock_rel" in f.key for f in r_c15),
            f"regression #9: nested pthread_mutex_lock/unlock preserves outer lock (got: {[f.key for f in r_c15]})",
        )
        r_c18 = check_extern_c_braceless_trap(reg_files, reg_cache)
        expect(
            any(f.path == "include/reg_extc_struct.h" and f.key == "make_bar" for f in r_c18),
            f"regression #10: Check 18 catches struct-returning prototypes after braceless extern \"C\" (got: {[f.key for f in r_c18]})",
        )
        empty_obj = os.path.join(tmp, "empty_obj")
        os.makedirs(empty_obj, exist_ok=True)
        r_c1_empty, _ = check_xmm_and_canary(empty_obj, explicit_obj=True)
        expect(
            any(f.key == "no-x86_64-objs" for f in r_c1_empty),
            f"regression #11: explicit --obj with 0 x86_64 .o emits Finding (got: {[f.key for f in r_c1_empty]})",
        )

        # 5. Regression tests for H40-BLD-06, H40-BLD-07, H40-BLD-08, H38-BLD-08
        h40_root = os.path.join(tmp, "h40")
        # H40-BLD-06: Check 47 header __builtin_return_address + Check 51 unwind/peek always_inline
        _write(h40_root, "src/util/h40_bad.h",
               'static inline const void *bad_hdr_ra(void) { return __builtin_return_address(0); }\n'
               'static inline __attribute__((always_inline)) const void *good_hdr_ra(void) { return __builtin_return_address(0); }\n'
               'static inline bool bad_peek_hdr(const void *p) {\n'
               '    int v;\n'
               '    __asm__ goto("1: mov (%1), %0\\n.pushsection tt_peek_table,\\"aR\\"\\n.popsection\\n" : "=r"(v) : "r"(p) :: fault);\n'
               '    return v != 0;\n'
               'fault: return false;\n'
               '}\n'
               'static inline __attribute__((always_inline)) bool good_peek_hdr(const void *p) {\n'
               '    int v;\n'
               '    __asm__ goto("1: mov (%1), %0\\n.pushsection tt_peek_table,\\"aR\\"\\n.popsection\\n" : "=r"(v) : "r"(p) :: fault);\n'
               '    return v != 0;\n'
               'fault: return false;\n'
               '}\n'
               'struct BadUnwindGuard : tt_unwind_entry {\n'
               '    explicit BadUnwindGuard(void *p) : tt_unwind_entry(p, nullptr) {}\n'
               '};\n'
               'struct BadUnwindDtor : tt_unwind_entry {\n'
               '    __attribute__((always_inline)) explicit BadUnwindDtor(void *p) : tt_unwind_entry(p, nullptr) {}\n'
               '    ~BadUnwindDtor() { tt_unwind_locks.n = at; }\n'
               '};\n'
               'struct GoodUnwindGuard : tt_unwind_entry {\n'
               '    __attribute__((always_inline)) explicit GoodUnwindGuard(void *p) : tt_unwind_entry(p, nullptr) {}\n'
               '    __attribute__((always_inline)) ~GoodUnwindGuard() = default;\n'
               '};\n'
               'struct BadFrameUndo {\n'
               '    BadFrameUndo() { tt_undos.top->frame = (uintptr_t)__builtin_frame_address(0); }\n'
               '};\n'
               'struct BadBareRaCtor {\n'
               '    BadBareRaCtor() : r(__builtin_return_address(0)) {}\n'
               '    const void *r;\n'
               '};\n'
               'struct GoodBareRaCtor {\n'
               '    __attribute__((always_inline)) GoodBareRaCtor() : r(__builtin_return_address(0)) {}\n'
               '    const void *r;\n'
               '};\n')
        # H40-BLD-07: Check 52 try_vec_grow(v, const), Check 21 tt_poke_copy*, Check 24 helper/header bare new
        _write(h40_root, "src/h40_vec_nt.cpp",
               'struct BadCppFrameUndo {\n'
               '    BadCppFrameUndo() { tt_undos.top->frame = (uintptr_t)__builtin_frame_address(0); }\n'
               '};\n'
               'static void bad_grow_param(std::vector<int> &v, int x) {\n'
               '    if (tt::try_vec_grow(v, 1)) v.push_back(x);\n'
               '}\n'
               'static void bad_grow_loop(int n) {\n'
               '    std::vector<int> v;\n'
               '    for (int i = 0; i < n; i++) { if (tt::try_vec_grow(v, 1)) v.push_back(i); }\n'
               '}\n'
               'static void bad_grow_ref_alias(std::vector<int> *p, int x) {\n'
               '    auto &v = *p;\n'
               '    if (tt::try_vec_grow(v, 1)) v.push_back(x);\n'
               '}\n'
               'static void bad_grow_not_empty(std::vector<int> &v, int x) {\n'
               '    if (!v.empty() && tt::try_vec_grow(v, 1)) v.push_back(x);\n'
               '}\n'
               'static void bad_grow_gt(std::vector<int> &v, int x) {\n'
               '    if (v.size() > 1 && tt::try_vec_grow(v, 2)) v.push_back(x);\n'
               '}\n'
               'static void bad_grow_clear_after_push(std::vector<int> &v, int x) {\n'
               '    if (tt::try_vec_grow(v, 1)) { v.push_back(x); v.clear(); }\n'
               '}\n'
               'static void good_grow_fresh_struct(int n) {\n'
               '    for (int i = 0; i < n; i++) {\n'
               '        LoadedFace lf;\n'
               '        if (tt::try_vec_grow(lf.vidx, 3)) lf.vidx.push_back(i);\n'
               '    }\n'
               '}\n'
               'static void good_grow_fresh(int x) {\n'
               '    std::vector<int> v;\n'
               '    if (tt::try_vec_grow(v, 1)) v.push_back(x);\n'
               '}\n'
               'static void good_grow_cleared(std::vector<int> &v, int x) {\n'
               '    v.clear();\n'
               '    if (tt::try_vec_grow(v, 1)) v.push_back(x);\n'
               '}\n'
               'static void good_grow_size(std::vector<int> &v, int x) {\n'
               '    if (tt::try_vec_grow(v, v.size() + 1)) v.push_back(x);\n'
               '}\n'
               'static void good_grow_reset_new(AqsWrap &res, int x) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    res.hr = 0;\n'
               '    if (!res.expr || !tt::try_vec_grow(res.expr->nodes, 1)) return;\n'
               '    res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void good_grow_make_unique(int x) {\n'
               '    auto p = std::make_unique<AqsObj>();\n'
               '    if (tt::try_vec_grow(p->nodes, 1)) p->nodes.push_back(x);\n'
               '}\n'
               'static void good_grow_assign_new(AqsObj *p, int x) {\n'
               '    p = new (std::nothrow) AqsObj();\n'
               '    if (p && tt::try_vec_grow(p->nodes, 1)) p->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_then_mut(AqsWrap &res, int x) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    if (!res.expr) return;\n'
               '    res.expr->nodes.push_back(x);\n'
               '    if (tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_in_branch(AqsWrap &res, bool c, int x) {\n'
               '    if (c) { res.expr.reset(new (std::nothrow) AqsObj()); }\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_braceless_if(AqsWrap &res, bool c, int x) {\n'
               '    if (c) res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_braceless_for(AqsWrap &res, int n, int x) {\n'
               '    for (int i = 0; i < n; i++) res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_if_init(AqsWrap &res, int x) {\n'
               '    if (bool c = x > 0; c) res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_if_lambda_cond(AqsWrap &res, int x) {\n'
               '    if ([&]{ return x > 0; }()) res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_for_inc(AqsObj *p, int n, int x) {\n'
               '    for (int i = 0; i < n; p = new (std::nothrow) AqsObj(), i++) {}\n'
               '    if (p && tt::try_vec_grow(p->nodes, 1)) p->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_case_braceless_if(AqsWrap &res, int k, bool c, int x) {\n'
               '    switch (k) {\n'
               '    case 1: if (c) res.expr.reset(new (std::nothrow) AqsObj());\n'
               '        if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '        break;\n'
               '    }\n'
               '}\n'
               'static void bad_grow_reset_reassigned(AqsWrap &res, AqsObj *old_p, int x) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    res.expr.reset(old_p);\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_parent_reassign(AqsWrap &res, AqsWrap &other, int x) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    res = other;\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_owner_swap(AqsWrap &res, std::unique_ptr<AqsObj> &other, int x) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    res.expr.swap(other);\n'
               '    if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_vec_swap(AqsWrap &res, std::vector<int> &other, int x) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    if (!res.expr) return;\n'
               '    res.expr->nodes.swap(other);\n'
               '    if (tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x);\n'
               '}\n'
               'static void bad_grow_reset_outer_lambda(AqsWrap &res, int x) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    auto push = [&]() { if (res.expr && tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(x); };\n'
               '    push(); push();\n'
               '}\n'
               'static void bad_grow_reset_loop(AqsWrap &res, int n) {\n'
               '    res.expr.reset(new (std::nothrow) AqsObj());\n'
               '    if (!res.expr) return;\n'
               '    for (int i = 0; i < n; i++) { if (tt::try_vec_grow(res.expr->nodes, 1)) res.expr->nodes.push_back(i); }\n'
               '}\n'
               'static WINAPI NTSTATUS tt_NtBadPokeCopyProbe(ULONG *out, ULONG *raw_dst) {\n'
               '    ULONG z = 0;\n'
               '    tt_poke_copy(out, &z, sizeof z);\n'
               '    *out = 1;\n'
               '    return 0;\n'
               '}\n'
               'static WINAPI NTSTATUS tt_NtBadPokeRaw(void *dst) {\n'
               '    ULONG z = 0;\n'
               '    tt_poke_copy_raw(dst, &z, sizeof z);\n'
               '    return 0;\n'
               '}\n'
               'static void *bad_helper_new(void) { return new int(7); }\n'
               'static int &good_singleton_new(void) { static int *s = new int(1); return *s; }\n')
        # H40-BLD-08 & H38-BLD-08: Check 9, 11, 15 (rwlock+subclass), 27, 33, 36, 37
        _write(h40_root, "src/process_thread.cpp",
               'static void bad_sched_more(void) {\n'
               '    syscall(SYS_sched_setattr, 0, nullptr, 0);\n'
               '    sched_setparam(0, nullptr);\n'
               '    pthread_setschedparam(0, 0, nullptr);\n'
               '    nice(5);\n'
               '}\n')
        _write(h40_root, "include/h40_com.h",
               'struct IBadHdrAbi : tt::IUnknown {\n'
               '    virtual HRESULT BadHdrMethod(int x) = 0;\n'
               '};\n'
               'struct BadHdrQi {\n'
               '    HRESULT WINAPI QueryInterface(const GUID &riid, void **out) {\n'
               '        if (riid == IID_IUnknown) { *out = this; return S_OK; }\n'
               '        return E_NOINTERFACE;\n'
               '    }\n'
               '};\n'
               'static int bad_hdr_open(const char *p) { return tt_open_eintr(p, O_RDONLY); }\n'
               'static ssize_t bad_hdr_read(int fd, void *b, size_t n) { ssize_t r = read(fd, b, n); return r; }\n')
        _write(h40_root, "src/h40_locks_fds_eintr.cpp",
               'struct CustomLock : tt::ScopedLock { CustomLock() : tt::ScopedLock(g_mu) {} };\n'
               'static void bad_rwlock_rel(pthread_rwlock_t *rw, tt::IUnknown *u) {\n'
               '    pthread_rwlock_rdlock(rw);\n'
               '    u->Release();\n'
               '    pthread_rwlock_unlock(rw);\n'
               '}\n'
               'static void bad_sublock_rel(tt::IUnknown *u) {\n'
               '    CustomLock l;\n'
               '    u->Release();\n'
               '}\n'
               'static int bad_c27_raw_openat(int d, const char *p) { return (int)syscall(SYS_openat, d, p, O_RDONLY); }\n'
               'static int bad_c27_signalfd4(void *m) { return (int)syscall(SYS_signalfd4, -1, m, 8, 0); }\n'
               'static int good_c27_signalfd4(void *m) { return (int)syscall(SYS_signalfd4, -1, m, 8, SFD_CLOEXEC); }\n'
               'static int bad_c27_dupfd(int fd) { return fcntl(fd, F_DUPFD, 0); }\n'
               'static int bad_c27_pipe2(int fds[2]) { return pipe2(fds, 0); }\n'
               'static int bad_c36_per_call(int fd1, int fd2, char *b) {\n'
               '    ssize_t r; do { r = read(fd1, b, 4); } while (r < 0 && errno == EINTR);\n'
               '    struct timespec ts = {1, 0}, rem = {};\n'
               '    (void)nanosleep(&ts, &rem);\n'
               '    return (int)r + (int)fd2;\n'
               '}\n'
               'static int bad_c36_posix_send(int fd, const void *b, size_t n) {\n'
               '    ssize_t r = send(fd, b, n, 0);\n'
               '    return (int)r;\n'
               '}\n'
               'static int bad_c36_raw_sys(int fd, char *b) {\n'
               '    return (int)syscall(SYS_read, fd, b, 4);\n'
               '}\n'
               'static void bad_c36_lambda_wait(void) {\n'
               '    auto fn = [&]() { struct timespec ts = {1, 0}; (void)nanosleep(&ts, nullptr); };\n'
               '    fn();\n'
               '}\n'
               'static void bad_xtu_sig_install(void) { signal(SIGINT, bad_xtu_handler); }\n')
        _write(h40_root, "src/h40_sig_def.cpp",
               'void bad_xtu_handler(int sig) { void *p = malloc(8); (void)sig; (void)p; }\n')
        h40_files = collect_source_files(h40_root)
        h40_cache = CodeCache(h40_files)

        r47 = {f.key for f in check_split_return_address(None, h40_files, h40_cache)}
        expect(
            r47 == {"hdr:bad_hdr_ra", "hdr:BadBareRaCtor::BadBareRaCtor"},
            f"H40-BLD-06 Check 47 catches header fn & bare ctor __builtin_return_address without always_inline (got {sorted(r47)})",
        )

        r51 = {f.key for f in check_unwind_peek_always_inline(h40_files, h40_cache)}
        expect(
            r51 == {
                "BadUnwindGuard:ctor", "BadUnwindDtor:dtor",
                "BadFrameUndo::BadFrameUndo:frame_addr", "BadCppFrameUndo::BadCppFrameUndo:frame_addr",
                "bad_peek_hdr:peek_table",
            },
            f"H40-BLD-06 Check 51 catches unwind ctor/dtor (no lookback bleed), hdr/cpp frame_address ctor, and header tt_peek_table (got {sorted(r51)})",
        )

        r52 = {f.key for f in check_try_vec_grow_const(h40_files, h40_cache)}
        expect(
            r52 == {
                "bad_grow_param:v", "bad_grow_loop:v", "bad_grow_ref_alias:v",
                "bad_grow_not_empty:v", "bad_grow_gt:v", "bad_grow_clear_after_push:v",
                "bad_grow_reset_then_mut:res.expr->nodes",
                "bad_grow_reset_in_branch:res.expr->nodes",
                "bad_grow_reset_braceless_if:res.expr->nodes",
                "bad_grow_reset_braceless_for:res.expr->nodes",
                "bad_grow_reset_if_init:res.expr->nodes",
                "bad_grow_reset_if_lambda_cond:res.expr->nodes",
                "bad_grow_reset_for_inc:p->nodes",
                "bad_grow_reset_case_braceless_if:res.expr->nodes",
                "bad_grow_reset_reassigned:res.expr->nodes",
                "bad_grow_reset_parent_reassign:res.expr->nodes",
                "bad_grow_reset_owner_swap:res.expr->nodes",
                "bad_grow_reset_vec_swap:res.expr->nodes",
                "bad_grow_reset_outer_lambda:res.expr->nodes",
                "bad_grow_reset_loop:res.expr->nodes",
            },
            f"H40-BLD-07 Check 52 catches non-empty/loop/alias/!empty/>/late-clear/reset+mut/branch/for/if-init/case/reassign/swap/lambda while passing fresh owner/struct/local/cleared/size+1 (got {sorted(r52)})",
        )

        r21 = {f.key for f in check_unprobed_nt_outparam(h40_files, h40_cache)}
        expect(
            r21 == {"tt_NtBadPokeCopyProbe:out", "tt_NtBadPokeRaw:dst"},
            f"H40-BLD-07 Check 21 rejects tt_poke_copy as probe and flags unprobed tt_poke_copy_raw (got {sorted(r21)})",
        )

        r24 = {f.key for f in check_bare_new_oom_abort(h40_files, h40_cache)}
        expect(
            r24 == {"bad_helper_new"},
            f"H40-BLD-07 Check 24 catches bare new in static helper while passing static singleton (got {sorted(r24)})",
        )

        r9 = {f.key for f in check_no_win_linux_sched(h40_files, h40_cache)}
        expect(
            r9 == {"bad_sched_more:SYS_sched_setattr", "bad_sched_more:sched_setparam", "bad_sched_more:pthread_setschedparam", "bad_sched_more:nice"},
            f"H40-BLD-08 Check 9 catches SYS_sched_setattr, sched_setparam, pthread_setschedparam, nice (got {sorted(r9)})",
        )

        r11 = {f.key for f in check_refguid_null_ub(h40_files, h40_cache)}
        expect(r11 == {"qi:BadHdrQi::QueryInterface"}, f"H38-BLD-08 Check 11 covers include/*.h (got {sorted(r11)})")

        r33 = {f.key for f in check_missing_winapi_on_export(h40_files, h40_cache)}
        expect(r33 == {"IBadHdrAbi::BadHdrMethod:com_virtual"}, f"H38-BLD-08 Check 33 covers include/*.h (got {sorted(r33)})")

        r15 = {f.key for f in check_com_release_under_lock(h40_files, h40_cache)}
        expect(
            r15 == {"bad_rwlock_rel", "bad_sublock_rel"},
            f"H40-BLD-08 Check 15 tracks pthread_rwlock_rdlock and zero-arg ScopedLock subclasses (got {sorted(r15)})",
        )

        r27 = {f.key for f in check_fd_cloexec_leak(h40_files, h40_cache)}
        expect(
            r27 == {"bad_hdr_open:tt_open_eintr", "bad_c27_raw_openat:SYS_openat", "bad_c27_signalfd4:SYS_signalfd4", "bad_c27_dupfd:F_DUPFD", "bad_c27_pipe2:pipe2"},
            f"H38/H40-BLD-08 Check 27 catches header tt_open_eintr, raw SYS_openat, SYS_signalfd4 arg4, F_DUPFD, and pipe2 (got {sorted(r27)})",
        )

        r36 = {f.key for f in check_unhandled_eintr_syscall(h40_files, h40_cache)}
        expect(
            {"bad_hdr_read:read", "bad_c36_per_call:nanosleep", "bad_c36_posix_send:send", "bad_c36_raw_sys:SYS_read", "bad_c36_lambda_wait:nanosleep"}.issubset(r36),
            f"H40-BLD-08 Check 36 catches header read, per-call/lambda nanosleep, POSIX send(), and raw SYS_read (got {sorted(r36)})",
        )

        r37 = {f.key for f in check_signal_handler_unsafe_call(h40_files, h40_cache)}
        expect(
            r37 == {"bad_xtu_handler:malloc"},
            f"H38-BLD-08 Check 37 catches cross-TU signal() handler calling malloc (got {sorted(r37)})",
        )

        # H40-BLD-06: Check 50 raw syscall / int $0x80 .o ban (passes exact allowlist, catches addr32 prefix & sibling name)
        if as32 and shutil.which("objdump"):
            rs_dir = os.path.join(tmp, "rawsys")
            os.makedirs(rs_dir, exist_ok=True)
            _write(tmp, "rs_bad.s", ".globl bad_raw_fn\nbad_raw_fn:\n .byte 0x67, 0x0f, 0x05\n ret\n")
            _write(tmp, "rs_ok_sys.s", ".globl tt_sud_host_syscall\ntt_sud_host_syscall:\n syscall\n ret\n")
            _write(tmp, "rs_ok_proc.s", ".globl tt_TitaniaStackCallTest\ntt_TitaniaStackCallTest:\n syscall\n ret\n"
                                        ".globl tt_TitaniaStackCallTestHelper\ntt_TitaniaStackCallTestHelper:\n syscall\n ret\n")
            _write(tmp, "rs_ok_seh32.s", ".globl tt_sig_last_words\ntt_sig_last_words:\n int $0x80\n ret\n")
            _write(tmp, "rs_bad32.s", ".globl bad_raw32_fn\nbad_raw32_fn:\n .byte 0x67, 0xcd, 0x80\n ret\n")
            subprocess.run([as32, "--64", os.path.join(tmp, "rs_bad.s"), "-o", os.path.join(rs_dir, "rogue.o")], check=False)
            subprocess.run([as32, "--64", os.path.join(tmp, "rs_ok_sys.s"), "-o", os.path.join(rs_dir, "syscall.o")], check=False)
            subprocess.run([as32, "--64", os.path.join(tmp, "rs_ok_proc.s"), "-o", os.path.join(rs_dir, "process.o")], check=False)
            rs32_dir = rs_dir + "32"
            os.makedirs(rs32_dir, exist_ok=True)
            subprocess.run([as32, "--32", os.path.join(tmp, "rs_ok_seh32.s"), "-o", os.path.join(rs32_dir, "seh32.o")], check=False)
            subprocess.run([as32, "--32", os.path.join(tmp, "rs_bad32.s"), "-o", os.path.join(rs32_dir, "rogue32.o")], check=False)
            r50_f, _ = check_raw_syscall_insn(rs_dir)
            r50_keys = {f.key for f in r50_f}
            expect(
                r50_keys == {
                    "rawsys/rogue.o:bad_raw_fn:syscall",
                    "rawsys/process.o:tt_TitaniaStackCallTestHelper:syscall",
                    "rawsys32/rogue32.o:bad_raw32_fn:int $0x80",
                },
                f"H40-BLD-06 Check 50 catches addr32-prefixed syscall/int80 & sibling name while passing exact allowlist (got {sorted(r50_keys)})",
            )

    if failures:
        print(f"SELF-TEST FAILED ({len(failures)} failure(s))")
        return 1
    print("SELF-TEST PASSED (all guardrail checks verified)")
    return 0


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Titania mechanical regression guardrails.")
    ap.add_argument("--root", default=None, help="Repository root (default: parent of tools/)")
    ap.add_argument("--obj", default=None, help="Build directory with x86_64 .o files (auto-detects build/ if build/sync.o exists)")
    ap.add_argument("--no-obj", action="store_true", help="Skip ELF/disassembly checks even if build/sync.o exists")
    ap.add_argument("--strict", action="store_true", help="Also display known baseline-allowlisted items and stale-baseline hints")
    ap.add_argument("--self-test", action="store_true", help="Run synthetic unit self-tests in /tmp and exit")
    ap.add_argument("--layouts", action="store_true", help="Print out-of-date SHARED_LAYOUTS entries with updated numbers/hashes")
    args = ap.parse_args(argv)

    if args.self_test:
        return run_self_test()

    t0 = time.monotonic()
    root = os.path.abspath(args.root) if args.root else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    if args.layouts:
        files = collect_source_files(root)
        for _, _, new, wrong in shared_layouts(files, CodeCache(files)):
            if wrong:
                print(new)
        return 0

    obj_dir: Optional[str] = None
    explicit_obj = False
    if not args.no_obj:
        if args.obj:
            obj_dir = args.obj if os.path.isabs(args.obj) else os.path.join(root, args.obj)
            explicit_obj = True
        else:
            auto = os.path.join(root, "build")
            if os.path.isfile(os.path.join(auto, "sync.o")):
                obj_dir = auto

    violations, baselined, stale, notes = run_audit(root, obj_dir, explicit_obj, apply_baseline=True)
    elapsed = time.monotonic() - t0

    if violations:
        print(f"FAIL: {len(violations)} new guardrail violation(s) found ({elapsed:.2f}s):")
        for f in violations:
            loc = f"{f.path}:{f.line}" if f.line else f.path
            print(f"  [{f.check}] {loc}: {f.message}")
    else:
        obj_label = os.path.relpath(obj_dir, root) if obj_dir else "none (static only)"
        print(
            f"OK: 0 new guardrail violations "
            f"({len(baselined)} tracked baseline item(s), obj={obj_label}, {elapsed:.2f}s)"
        )

    if args.strict:
        if baselined:
            by_chk: Dict[str, int] = {}
            for f in baselined:
                by_chk[f.check] = by_chk.get(f.check, 0) + 1
            print(f"\nBaseline-allowlisted summary ({len(baselined)} total):")
            for chk, cnt in sorted(by_chk.items()):
                print(f"  {chk}: {cnt}")
            print(f"\nBaseline-allowlisted items ({len(baselined)}):")
            for f in baselined:
                loc = f"{f.path}:{f.line}" if f.line else f.path
                note = f" -- {f.baseline_note}" if f.baseline_note else ""
                print(f"  [BASELINE {f.check}] {loc}: {f.message}{note}")
        if stale:
            print(f"\nStale source baseline entries ready to remove ({len(stale)}):")
            for chk, path, key in stale:
                print(f"  [STALE] ({chk}, {path}, {key})")
        if notes:
            print("\nNotes:")
            for n in notes:
                print(f"  - {n}")

    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())

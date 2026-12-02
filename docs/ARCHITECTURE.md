# Titania architecture

Titania is a clean-slate Windows compatibility runtime for **x86-64 Linux** that targets
**Wayland only**. It loads Windows PE executables in-process and implements the Win32/NT
API surface as host code with the Microsoft x64 calling convention. Direct3D is provided by
**DXVK** (D3D9–11) and **VKD3D-Proton** (D3D12) as unmodified Windows DLLs, through a
generated `vulkan-1.dll` bridge that presents directly on Wayland surfaces.

This document describes how it works today, why it was built that way, and what is missing.
The runtime is written in a C++20 subset (no exceptions or RTTI across the Windows ABI); the
reasoning is in [LANGUAGE.md](LANGUAGE.md).

## 1. Goals and non-goals

**Goals**
- Run games that use D3D9–12 or Vulkan with as little runtime overhead as possible.
- First-class Wayland: no X11, no XWayland, zero-copy presentation, standard protocols.
- Use standard or staging Wayland protocols everywhere; compositor-specific (KDE) code only
  where no standard exists, and always optional.
- Keep the code small enough that one person can understand a subsystem in an afternoon.

**Non-goals (for now)**
- 32-bit Windows binaries (see roadmap: WoW64-style thunking).
- Being a drop-in Wine replacement for arbitrary desktop applications (GDI rendering,
  general COM servers, printing, shell integration). Builtin COM classes exist only where
  games need them (MMDevAPI today).
- Kernel-level anti-cheat. It cannot work in a user-space compatibility layer. The user-space
  route the vendors built for Proton (Easy Anti-Cheat and BattlEye bridges from the Steam-installed
  runtimes, enabled per title by its developer) is experimental behind `TITANIA_ANTICHEAT=1`:
  [ANTICHEAT.md](ANTICHEAT.md).

## 2. Process model

```
            Windows PE code (game.exe, d3d11.dll from DXVK, msvcp140.dll, ...)
                │  Microsoft x64 ABI, TEB at %gs
   ┌────────────┴─────────────────────────────────────────────────────────┐
   │ Titania builtins (C++, ms_abi): ntdll/kernel32 msvcrt/ucrt user32/gdi32 │
   │   vulkan-1  advapi32 (registry)  ws2_32  ole32+MMDevAPI  xinput  ...   │
   └────────────┬───────────────────────┬────────────────────┬────────────┘
                │ futex/mmap/sockets/evdev│ libwayland-client   │ libvulkan   │ libpulse
            Linux kernel             Wayland compositor     Mesa/NVIDIA   PipeWire/PulseAudio
```

- **One process, no server.** Wine routes many operations through `wineserver` (window
  state, handles, sync objects, the registry). Titania keeps all of that in-process. The
  costs and the plan for cross-process features are covered in §15.
- **TEB/PEB.** Each thread that runs PE code gets a 8 KiB TEB with the real Windows x64
  offsets (`gs:[0x30]` self, `gs:[0x58]` TLS array, `gs:[0x60]` PEB, `gs:[0x68]` last error,
  TLS slots at `0x1480`). `GS` is free on x86-64 Linux (glibc uses `FS`), so it is set with
  `arch_prctl(ARCH_SET_GS)` and never switched again. PE code and Titania code share the
  thread, so a Win32 call is a plain function call with no context switch.
- **Threads** are pthreads with a TEB, an alternate signal stack and generous stacks (8 MiB
  minimum). Host code like shader compilers in Vulkan drivers runs on these stacks too.
  Host threads that call into PE code (driver debug callbacks) get a TEB on demand.
- **Process end** as on Windows: the main thread may `ExitThread` while others run; the process
  ends with the last program thread (threads whose start routine lies in a PE module; Titania's
  own service threads do not count) as `ExitProcess` with its exit code. `ExitProcess` (and a
  return from the entry point) takes the loader lock, stops the other threads (SuspendThread's
  mechanism; for the program they are terminated: their handles are signalled with the process
  exit code and their mutexes abandoned, so detach code that joins a thread returns), runs the
  caller's FLS callbacks and then TLS callbacks and
  `DllMain(DLL_PROCESS_DETACH, lpReserved != NULL)` in reverse initialisation order; a 5 s alarm
  ends the process if that blocks (its message goes to TITANIA_LOG or a non-blocking stderr, so a
  full pipe cannot delay it). `TerminateProcess` on the own process ends it at once.
- **Stopping a thread** (`SuspendThread`, `TerminateThread`, `ExitProcess`) never happens inside one of
  Titania's own locks or one of libc's, as Windows stops a thread only on its way out of the kernel.
  - *Titania's locks*: a per-thread counter marks *no-suspend regions*; the stop signal's handler leaves a
    thread in a region alone and the thread stops itself when it leaves it. Every pthread mutex of the
    runtime is such a region (`titania.h` redirects `pthread_mutex_lock` & co.; uncontended cost: one
    increment and one decrement of a thread-local), so are module-list reads, the atom tables' and
    completion ports' locks, opening named objects, `pthread_create`, `dlopen` and `malloc_trim`. Not
    regions: recursive mutexes other than the loader lock, the unwinder's function tables, the registry,
    the console and the CRT's stream table (their holders call into the program), and `std::mutex`. A thread that waits for a
    region lock sleeps in the kernel holding nothing and is stopped right there. Condition variables are
    Titania's own (`tt_cond_wait`, futexes; `pthread_cond_*` are redirected): the wait releases its mutex,
    so an idle worker is outside every region, stops like any sleeping thread and takes context calls.
    Calls into the program made under a region lock (`DllMain`, TLS callbacks, loader notifications) are
    `tt::AppCall`: there the thread can be stopped, lock held, as on Windows. The program's exception
    handlers run with the counter at zero.
  - *libc's locks* (malloc arenas, stdio's stream list, the dynamic linker, time zones) are not counted:
    the handler does not stop a thread whose PC is inside libc, ld.so, libstdc++ or libgcc_s. It answers
    "busy" and the suspender signals again 30 us later. A system call is a stop point all the same (a
    thread doing I/O always shows up on the instruction after one), except the calls malloc makes under
    its arena locks (mmap, munmap, mremap, brk, madvise, mprotect). The heap pays nothing for this.
  - A thread that stays in a region for more than 250 ms after it has seen the request (blocking I/O under
    a lock) is left to stop itself when it comes out: it runs none of the program's code until then.
    `GetThreadContext`/`SetThreadContext` wait for the real stop. `ExitProcess` signals all threads
    first and waits afterwards, so those 250 ms are spent once, not once per thread.
  `TerminateThread` on a thread that has not reached its start routine does not stop it at all
  (`START_KILLED`): to the program it has ended when the call returns, but the thread itself runs on
  to the check before its start routine, so `DLL_THREAD_ATTACH`/TLS callbacks already under way finish
  *after* `TerminateThread` returned (the alternative, parking it inside the loader lock, blocked every
  later thread start). A callback that blocks for good there still holds the loader lock.
- **Address space of 32-bit programs**: without `IMAGE_FILE_LARGE_ADDRESS_AWARE` the upper 2 GiB of the
  process are reserved before anything is mapped for the program (`tt_address_space_init`), so the
  kernel places every mapping (heaps, stacks, images, views, driver buffers) below 0x7FFF0000;
  large-address-aware programs (and `PROTON_FORCE_LARGE_ADDRESS_AWARE`) get all 4 GiB.
- **Address space of 64-bit programs** (`kernel32.cpp`, `tt_address_space_init`): Windows places memory
  bottom-up, so data of a 64-bit program lies low (below 4 GiB, or from a random start at 1-2 TB when the
  executable is linked `/HIGHENTROPYVA`); only `MEM_TOP_DOWN` memory and relocated images lie at the top.
  Linux places mappings top-down from 128 TB, and programs that keep pointers in 43 bits (the address
  space of Windows 7) crash on such addresses. At start every free range in [64 KiB, 6 TB) and
  [8 TB, 128 TB) is therefore reserved (`PROT_NONE`). These *pools* are handed out only by the runtime's
  allocator (`vm_map_locked`; `tt_vm_map`/`tt_vm_unmap` for the loader and file views), from its own list
  of free ranges and with `MAP_FIXED` over the reservation; freed memory becomes reservation again. What
  stays free, **[6 TB, 8 TB)**, is where the kernel puts everything it places itself: glibc's malloc (the
  Windows heap), host libraries and drivers, thread stacks, TEBs. Rules that follow:
  - memory a program sees at an address it chose, or that should lie where Windows puts it, comes from
    `tt_vm_map`, never from `mmap(addr, ..., MAP_FIXED_NOREPLACE)`: the address is reserved, `mmap` fails;
  - a free address is free in the runtime's list; `/proc/self/maps` shows the reservation as a mapping
    (`VirtualQuery` answers pool addresses from the region table and the pools);
  - the heap glibc started after the executable (above 8 TB) is used up at start and a block from above
    8 TB is never handed out by `HeapAlloc`/`malloc` (`heap_low_retry`);
  - `TITANIA_VM_LAYOUT=legacy` turns the pools off (the kernel places everything, as before), as does an
    `RLIMIT_AS` (reservations count against it); `TITANIA_ASLR=0` turns the random start off;
  - the layout is verified, not assumed: after the reservations one `mmap` without an address must land in
    the window. Where it does not (the kernel's bottom-up layout: `setarch -L`, `vm.legacy_va_layout=1`;
    valgrind, qemu-user: their address space ends below the window) every reservation is given back and
    the process runs in the legacy layout, with one log line;
  - a released range is mapped afresh (`MAP_FIXED`), which is what makes "a free range is untouched
    `PROT_NONE`" true (an allocation there only changes the protection). If the kernel refuses
    (`vm.max_map_count`), anonymous memory is dropped and closed in place instead; a range for which that
    is not possible (a view, an image) is never handed out again;
  - glibc's main arena cannot grow by `brk` any more (the reservation follows the old heap): it becomes
    non-contiguous (1 MiB `mmap` steps, one failing `brk` per step) and no longer trims its top by itself.
    Only the initial thread and threads sharing arena 0 are affected; `malloc_trim` (`HeapCompact`) still
    returns the pages.
  32-bit processes have no pools (the kernel places top-down below the limit above).
- **Guard pages and the end of a stack**: `PAGE_GUARD` pages have no host access; the fault handlers ask
  `tt_vm_fault` (kernel32.cpp) before anything else. It lifts the guard of the page and the program gets
  `STATUS_GUARD_PAGE_VIOLATION` once. A fault-safe read of the runtime (`tt_peek_word`, the `tt_peek_table`
  reads) that hits a guard page fails *and* has used the guard up, like a probe by the Windows kernel;
  `IsBadReadPtr` does the same; a plain access from the runtime's own code is retried and goes through
  (Windows would raise the exception inside the system DLL). System calls made on a guard page fail with
  `EFAULT` and leave the guard in place (Windows: the call fails and the guard is gone). `PAGE_GUARD` on
  memory without a region (a heap block, a thread or fiber stack: `VirtualProtect` on host memory) is kept
  in a small table (`host_guard`) with the same one-shot behaviour; with the table full the guard bit is
  dropped, a page is never left without access. The last 64 KiB
  of a thread stack (below `StackLimit`) are a zone without access: the first touch from the program's
  code opens it and raises `STATUS_STACK_OVERFLOW`, the handlers run in the zone, `_resetstkoflw` closes it
  again. When the runtime's own code touches the zone first (an API called at each level of a recursion),
  only the pages it needs are opened, and the fault handler replaces the call's return address into the
  program (found by a CFI walk of the host frames) with an address that cannot be executed: the fault at
  the return is delivered as the `STATUS_STACK_OVERFLOW`, at the real return address with the call's
  results. Consequences for other code: signal handlers that may interrupt program code run on the
  thread's signal stack (`SA_ONSTACK`; the suspend, stack-dump and `SIGXCPU` handlers do), because there
  may be no room for a signal frame above the zone; nothing may write below a thread's stack pointer
  assuming the 64 KiB under `StackLimit` are writable; the zone is opened again when the thread ends
  (glibc reuses the stack).

### Calling-convention bridging

All exports are `__attribute__((ms_abi))`. Two details matter for performance:

1. `xmm6–xmm15` are callee-saved on Windows and clobbered on SysV. An `ms_abi` function that
   *might* call a SysV function makes GCC spill all ten registers in its prologue, even on
   paths that never make the call. Titania routes rare slow-path calls (futex waits/wakes)
   through tiny `ms_abi` `noinline` trampolines, so hot paths (CRITICAL_SECTION, SRWLOCK,
   condition variables) carry no spills. That cut uncontended lock cost by about 30%.
2. Vulkan thunks must preserve those registers because the driver is SysV, which costs a
   few ns per call. See §8 for the plan to remove the loader trampoline hop.

**Code pages** (`src/codepage.cpp`, `gen/gen_codepages.py`). Text is UTF-8 inside Titania (host
paths, the environment, internal helpers); "A" functions take and return it in the process's ANSI
code page, which follows the system locale as on Windows (`TITANIA_LOCALE`, else `LC_ALL`/`LC_CTYPE`/
`LANG`: `ja-JP` gives 932, `de-DE` 1252 with OEM 850, Unicode-only locales UTF-8; a manifest's
`activeCodePage` UTF-8 and `TITANIA_ACP` override it). The A entry points convert at the boundary
with `tt::AU`/`tt::UA` (strings handed on as UTF-8) and `tt::A16`/`tt::A8` (strings handed to a W
function); all of them are free when the ANSI code page is UTF-8. The tables come from Microsoft's
best-fit data at build time: decoding tables plus best-fit differences (about 270 KiB); the
Unicode-to-code-page direction is built on first use per code page. Terminal I/O of console
programs is converted from/to the console code pages.

## 3. Loader

`src/loader.cpp` maps PE32+ images (preferred base, else relocated at 64 KiB granularity),
resolves imports, applies section protections, and handles:

- **Static TLS** (`IMAGE_TLS_DIRECTORY`, `ThreadLocalStoragePointer`) including modules
  loaded after threads already exist, and TLS callbacks (mingw relies on them).
- **Exports** with binary search, ordinals and forwarders (`NTDLL.RtlAllocateHeap`); a forwarder
  target is loaded and initialised once as a dependency of the forwarding DLL and released with it.
- **API sets** (`api-ms-win-core-*`, `api-ms-win-crt-*`) resolve to builtin groups.
- **Builtin vs native.** System DLLs are always builtin. Others (`d3d11`, `dxgi`, `d3d12`,
  `msvcp140`, ...) are loaded as native PE files from the game directory, `TITANIA_DLL_PATH`
  or the prefix's `system32` when present. This is how DXVK and VKD3D-Proton plug in. 32-bit
  processes search the prefix's `SysWOW64` instead and get `SysWOW64\x.dll` for
  `C:\windows\system32\x.dll` (WOW64's redirection; Microsoft's x86 runtime lives there).
  The file system redirects the same way (`tt_win_to_unix`): in a 32-bit process
  `C:\windows\system32` is `SysWOW64` except `catroot`, `catroot2`, `driverstore`, `drivers\etc`,
  `logfiles` and `spool`, `C:\windows\Sysnative` is the real `system32`, and
  `Wow64DisableWow64FsRedirection`/`Revert`/`Enable` switch it per thread (64-bit processes are not
  WOW64: the calls fail with `ERROR_INVALID_FUNCTION`, as on Windows). Drive-absolute, `\\?\`, `\\.\`,
  NT, root-relative (`\windows\system32`) and relative paths are redirected: a 32-bit process keeps
  the Windows string of its current directory (`GetCurrentDirectory` says `C:\windows\system32` after
  `SetCurrentDirectory` to it), and a relative name the current directory completes into
  `C:\windows\...` resolves as that full path, with the thread's redirection state at that moment.
  Unix paths, `Z:\<prefix>\drive_c\...` and Titania's own prefix code are not redirected. A prefix
  from before redirection is migrated once (marker `wow64-migrated`): files of `system32` that
  `SysWOW64` lacks (any case) and that are not 64-bit images are copied there with their
  subdirectories, never moved or deleted; links, special files, exempt directories and files over
  256 MB are left alone.
  `TITANIA_DLLOVERRIDES` (WINEDLLOVERRIDES syntax, `msvcp140*,vcruntime140=b;d3d11=n`) forces the
  builtin (`b`) over any native copy or allows only the native one (`n`); system DLLs stay builtin.
- **Unimplemented imports** resolve to generated per-symbol stubs that log once and return 0
  with `ERROR_CALL_NOT_IMPLEMENTED`, so a missing API never crashes the loader.
  `TITANIA_STRICT=1` aborts instead, and `GetProcAddress` returns NULL for unknown names
  so feature detection works.
- **PEB->Ldr lists** and resource lookup (`FindResource*`) for code that walks them.
- **Image cache.** Most PE files use a 0x200 file alignment, so sections cannot be mapped from
  the file directly. Images of 1 MiB and more are laid out once, as in memory, in
  `$XDG_CACHE_HOME/titania/images` and mapped `MAP_PRIVATE` from there: pages arrive lazily from
  the page cache, relocations and writes copy only the pages they touch, and processes share
  the clean pages (Windows also pages images in lazily). Entries are keyed by path, inode, size
  and mtime and trimmed to 4 GiB; `TITANIA_IMAGE_CACHE=0` copies sections as before.
- **Image headers from the file.** Whatever the sections come from, an image's header pages are a
  private mapping of the image file itself (written once at load, so later changes of the file do
  not show through), as Windows backs an image by its file and Wine maps the headers from it:
  `/proc/self/maps` names the file at the image base (EOS Easy Anti-Cheat's Linux module finds the
  process's executable there). Not when a section starts inside those pages, not from a `noexec`
  mount (such a mapping could never become executable for `VirtualProtect`), and not for .NET
  IL-only images (built in memory).
- **Module list locking.** Loading, unloading and DllMain run under the (recursive) loader lock.
  Lookups (`GetModuleHandle`, `GetModuleFileName`, `RtlPcToFileHeader`, the SEH unwinder) walk the
  list without it, in read sections that never block (two epoch-flipped reader counters,
  `include/titania.h`), as Windows' lookups take LdrpModuleDatatableLock rather than the loader
  lock; FreeLibrary frees a module struct only after the read sections that might see it end.
  `TITANIA_LOADER_POISON=1` poisons freed structs instead (tests/unload.c).
- **Builtin lookups** (GetProcAddress, import binding) go through a lock-free memo of the final
  answer per `dll!name`; ordinals only resolve in their own DLL's tables.
- **Builtin images.** A builtin module is a small fake image (MZ/PE headers). The 32-bit ntdll,
  kernel32 and kernelbase also carry an export directory with the names GetProcAddress resolves
  for them through the export tables (kernel32 without the kernelbase-only names, ntdll with its
  C-runtime subset, kernelbase with the shlwapi names; not the ordinal-only exports, and ordinals are
  positions that GetProcAddress does not resolve), for code that walks a base DLL's export table
  itself (Microsoft's Layer for Unicode decides "NT or 9x" by looking `LdrUnloadDll` up in ntdll's;
  packers look up `LoadLibraryA`). It is built on first access: its pages are reserved no-access and
  the first read faults into the builder (VirtualQuery, VirtualProtect, IsBadReadPtr and
  ReadProcessMemory build it first), so a process that never reads it pays nothing. The builder runs
  in the fault handler: no malloc (mmap scratch), it cannot be suspended halfway, other first readers
  sleep on a futex. Every builtin image is `MEM_IMAGE` memory of its module; the base DLLs' header has
  a `.rdata` section over the directory. On x86-64 an RVA cannot reach the builtin functions, so each
  name's RVA is a 16-byte thunk (`jmp [rip+2]`) in a `.text` section of the image that jumps to the
  function. **Known limit (review 88 M3):** on x86-64 the directory and GetProcAddress/imports disagree
  for every name (thunk vs. function; the thunk jumps to the same function). Integrity checks of the
  form "IAT entry == export-table address" see every import as hooked, and a hook patched into the
  export-table address is bypassed by imports. Making GetProcAddress and imports return the thunks
  would put an extra indirect jump on every call into the base DLLs, so it is not done.
  Wine-internal names (`wine_*`, `__wine_*`, `wglWine*`) are resolved but never listed.
- **Side-by-side assemblies** (`src/actctx.cpp`). A manifest's `dependentAssembly` entries bind
  DLL names to assemblies. An activation context (the program's `RT_MANIFEST` 1 or
  `<exe>.manifest`, a DLL's resource 2, `CreateActCtx`) resolves each dependency: the newest
  publisher policy `WinSxS\Manifests\<arch>_policy.<major>.<minor>.<name>_<token>_<version>_*`
  redirects the version (`bindingRedirect`), then the shared assembly
  `WinSxS\Manifests\<arch>_<name>_<token>_<version>_<lang>_<hash>.manifest` with its files in
  `WinSxS\<the same name>\` is taken (matched by identity; the hash is not computed), else a
  private assembly next to the program (`<name>.manifest` or `<name>\<name>.manifest`).
  `tt_load_library` asks `tt_sxs_find_dll` before its ordinary search, with the importing
  module's own manifest first, then the thread's active context, then the program's; only the
  `<file>` names of a resolved assembly's manifest are redirected, and without a manifest the
  name is searched as always (`msvcr90` then is the builtin). `FindActCtxSectionString` answers
  for the DLL redirection section, which Microsoft's msvcr80/msvcr90 check when they initialise
  (R6034 otherwise). A process has one module per name: two versions of an assembly side by side
  are not supported. The assemblies come from `msi.dll`'s `MsiPublishAssemblies` (§10) or from
  the program's own directory.

## 4. Structured exception handling (`src/seh.cpp`, `src/seh_asm.S`)

A complete x64 SEH implementation:

- `RtlLookupFunctionEntry` over `.pdata`, chained/indirect entries, and dynamic function
  tables (`RtlAddFunctionTable`, `RtlInstallFunctionTableCallback`, growable tables for JITs).
- `RtlVirtualUnwind` interprets UNWIND_INFO (prolog-offset aware, frame registers,
  `SAVE_XMM128`, machine frames).
- Two-phase dispatch: `RaiseException` → language handlers (`__C_specific_handler`,
  `__gxx_personality_seh0`, ...) → `RtlUnwindEx` with target, collided and nested unwinds.
  libgcc's C++ exceptions (cleanup landing pads, `_Unwind_Resume`) and MSVC-style
  `__try/__except/__finally` both work.
- **Titania frames have no `.pdata`.** When a stack walk reaches host code, it resumes from
  the context saved by the innermost active dispatcher: the raise point in phase 1, the frame
  being unwound for a collided unwind. That is the effect Windows gets by unwinding through
  `RtlDispatchException`/`RtlpExecuteHandlerForUnwind`. One subtlety: handlers may pass the
  dispatcher's context record back as `RtlUnwindEx` scratch space, so the dispatcher keeps a
  private copy.
- **Hardware faults** (`SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP`) in PE code become SEH
  exceptions. The handler runs on the alternate stack, builds `EXCEPTION_RECORD`+`CONTEXT`
  on the faulting thread's stack, and redirects the thread into the dispatcher. Faults in
  host code keep their default behaviour so crashes in Titania or drivers still core-dump.

Limitation: an exception thrown from a WndProc called by `DispatchMessage` cannot unwind
*through* `DispatchMessage` to a handler further up. Fixing it means teaching the unwinder
to step host frames with their DWARF CFI (roadmap).

## 5. Synchronization (`src/sync.cpp`)

- **User-mode primitives** (CRITICAL_SECTION, SRWLOCK, CONDITION_VARIABLE, WaitOnAddress,
  InitOnce, SLists) are futex code on the caller's memory, as on Windows. There is no global
  lock and no server. Condition variables and WaitOnAddress spin like the kernel-object waits
  below before they sleep, and count their sleepers so a wake while the partner still spins
  skips the futex syscall (an SRW + condition-variable ping-pong is 0.2 µs instead of 12 µs).
- **Kernel objects** (events, mutexes with recursion and abandonment, semaphores, waitable
  timers, threads, processes) have **per-object locks**: a 3-state futex word in each object
  guards its state and its FIFO list of waiters. Calls on different objects never share a lock
  or a cache line (objects and thread blocks are 64-byte aligned), so they scale with threads.
  - *Waiting.* A thread puts a wait entry (on its stack) on each object's list and sleeps on
    its own futex wake word. The fast paths do not queue: `WaitForSingleObject` on a signaled
    or clearly unsignaled object is one lock or none (~7 ns).
  - *Signalling hands objects over* like the NT dispatcher: `SetEvent`, `ReleaseSemaphore`,
    `ReleaseMutex` and thread/process exit walk the waiters oldest first, claim each one's wait
    block with a CAS, consume the object for it (auto-reset, count, ownership) and wake it. An
    auto-reset event or a semaphore unit wakes exactly one thread, `PulseEvent` releases exactly
    the threads waiting at that moment, and a woken thread never finds its object stolen. The
    same CAS decides between an object, a timeout, an APC and message-queue input, so exactly
    one outcome wins.
  - *Wait-all* takes the locks of all its objects in address order, checks and consumes them
    together (all or none). A signaller holds only its own object's lock and trylocks the
    others; when a trylock fails it wakes the waiter to retry under its own ordered locking, so
    no thread ever blocks on a lock out of order.
  - *Mutexes* sit on their owner thread's list and are abandoned when it exits: waiters get
    `WAIT_ABANDONED` at once.
  - *Waitable timers* are their own object type, served by one native timer thread (a list
    sorted by due time, an absolute-deadline futex sleep): cancel, re-arm, periodic (drift-free)
    and completion routines (an APC to the arming thread) are exact; closing the last handle of
    an armed timer stops it.
  - *SignalObjectAndWait* locks both objects and queues the waiter before the signal becomes
    visible, so a `PulseEvent` provoked by the signal always reaches it.
  - *Spinning before sleeping* (beyond Windows): a waiter about to sleep first watches its wait
    block for up to 20 µs (`TITANIA_WAIT_SPIN_US`, 0 disables). When the object comes within
    that window (thread ping-pong, job queues, a short hand-off chain on a mutex) neither side
    pays a context switch and the signaller skips the futex wake: an event round trip between
    two threads is 0.3 µs instead of 11 µs. Adaptive per thread: after 4 fruitless spins in a
    row it only probes every 16th wait, so long waits (idle workers) cost ~1 µs each.
  - Everything is plain futex code: native threads without a TEB (audio, input, the process
    monitor, the shared-object relay) signal objects with `tt_event_set` or
    `tt_obj_lock`/`tt_obj_wake_locked`/`tt_obj_unlock`. The per-thread wake word also serves
    message queues, so `MsgWaitForMultipleObjects` is exact rather than polled.
  - Objects shared with other processes (§15) keep their state in a page under a
    process-shared lock taken after the local object lock; a relay thread runs the same wake
    logic for changes made elsewhere.
- **ntsync backend (optional, not built).** Linux ≥ 6.14 ships `/dev/ntsync`, which implements NT
  semantics in the kernel (Wine 11 uses it). It would replace the futex fast paths with an
  ioctl per call (a syscall where Titania now needs none), so it only pays for cross-process
  objects; the per-object locks above already remove the global lock it was meant to remove.

### Clocks

Which host clock serves which Windows clock (`include/titania.h`, `src/kuser.cpp`):

| Windows clock | Host clock | Counts host suspend |
|---|---|---|
| GetTickCount(64), timeGetTime (kernel32 and winmm), timeGetSystemTime, message times (`GetMessageTime`, `MSG.time`), DirectInput time stamps | CLOCK_BOOTTIME (vDSO), 1 ms | yes, as on Windows |
| QueryInterruptTime(Precise), `KUSER_SHARED_DATA` InterruptTime/TickCount | CLOCK_BOOTTIME (page: as of the updater's last tick) | yes, as on Windows |
| QueryUnbiasedInterruptTime(Precise), RtlQueryUnbiasedInterruptTime | CLOCK_MONOTONIC | no, as on Windows |
| `KUSER_SHARED_DATA` InterruptTimeBias | CLOCK_BOOTTIME - CLOCK_MONOTONIC | it *is* the suspended time |
| QueryPerformanceCounter, Nt/RtlQueryPerformanceCounter (10 MHz), and every QPC value an API hands out: `DWM_TIMING_INFO` qpcVBlank/qpcCompose, `VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR` timestamps, IAudioClock/IAudioCaptureClient QPC positions, MFGetSystemTime and the presentation clock's system time, Windows.Gaming.Input reading time stamps | CLOCK_BOOTTIME (vDSO), 100 ns | yes, as on Windows |
| relative waits, `Sleep`, relative waitable timers, `timeSetEvent` periods | CLOCK_MONOTONIC | no, as Windows 8+ timeouts |
| GetSystemTime*, absolute waitable timers | CLOCK_REALTIME | wall clock |

After a suspend of N seconds GetTickCount, the interrupt time and QPC have all advanced by N s
(they are one clock: GetTickCount64 read between two QPC readings is never outside them), the
unbiased interrupt time has not, and `InterruptTime - InterruptTimeBias` equals it again. A frame
loop that spans a suspend sees one long frame from every clock, as on Windows. Wine reads
CLOCK_MONOTONIC(_RAW) for all of them and leaves InterruptTimeBias at 0.

**QPC and the host's CLOCK_MONOTONIC.** The compositor (`wp_presentation` feedback,
commit-timing targets), the Vulkan drivers (`VK_KHR_calibrated_timestamps`,
`VK_EXT_present_timing`), futex and `clock_nanosleep` deadlines all count on CLOCK_MONOTONIC.
Titania therefore keeps everything *internal* on CLOCK_MONOTONIC (the vblank grid of §8, its
waiters, wait and timer deadlines, the audio engine's period thread, frame pacing) and converts
only where a program sees a QPC value, by adding `tt_suspend_bias_ns()` (`include/titania.h`):
CLOCK_BOOTTIME - CLOCK_MONOTONIC (no Windows API implemented here takes an absolute QPC time; one
that does subtracts it).
The kernel keeps that difference constant between two suspends, so it is measured once and cached:
converted time stamps differ by exactly what the originals did, and two calibrations of a driver
clock against QPC agree to the tick. The measurement intersects several
BOOTTIME-between-two-MONOTONIC readings (a few ns wide with vDSO clocks) and takes the lower end,
rounded down to QPC's 100 ns tick: a converted time is never ahead of what QPC reads at that
instant (at most a tick behind), sub-tick positions on a grid survive, and a host that never
suspended converts with exactly 0.
Every conversion checks the cache against one reading of both clocks (the CLOCK_MONOTONIC reading
it already has and one vDSO call for CLOCK_BOOTTIME, ~20 ns): a suspend lasts milliseconds, so a
disagreement of more than 0.5 ms is a resume and measures again. The first conversion after a
resume is right, on whatever thread, and the check does not care what a clock read costs (with
hpet or acpi_pm as clocksource, what the kernel falls back to when it marks the TSC unstable,
often at a resume, every read is a system call). The `KUSER_SHARED_DATA` updater runs the same
check at every tick for the page's InterruptTimeBias. An earlier design let the updater publish
the value and conversions only load it; that saved the clock read but left conversions wrong by
the whole suspend until the updater's next tick, and DXVK keeps a calibration made in that window
for a second (it recalibrates in the first frame after every resume). What follows:

- A resume moves QPC but not the vblank grid: `DwmFlush` and `D3DKMTWaitForVerticalBlankEvent`
  keep their cadence, `cRefresh` does not jump (the display was off), and qpcVBlank lands on QPC's
  new values with the first query after the resume.
- Calibrated timestamps: the driver's CLOCK_MONOTONIC value plus the bias, divided by 100. Present
  timing is calibrated against QPC through the same call, so DXVK's and VKD3D-Proton's frame
  statistics stay on QPC after a suspend.
- Media Foundation: MFGetSystemTime and the system time source are QPC and leap with a resume. A
  media session whose topology has an audio renderer plays by that renderer's time source instead
  (as on Windows, where the streaming audio renderer is the presentation clock's time source): it
  advances on the audio device's time base (CLOCK_MONOTONIC here; it does not follow the device
  position sample by sample), which stands still during a suspend, so playback continues where it
  stopped. A session without audio runs on the system time source and skips the suspended time.
- The CRT's `clock()` is QPC since its first call (the UCRT's is QPC since the CRT started,
  msvcrt.dll's the system time since the process started; both count suspend).
- Code that needs a QPC value *now* reads `tt_qpc_100ns()`; code that needs a deadline or an
  interval reads CLOCK_MONOTONIC and never mixes the two.

`TITANIA_TEST_SUSPEND_OFFSET_MS=N` (or `N@T`: the gap appears T ms after the start) simulates a
suspend of N ms and 51 ns for the tests; `-N` puts CLOCK_BOOTTIME N ms behind CLOCK_MONOTONIC, as a
time namespace can (the difference keeps its sign in conversions; only the page's unsigned
InterruptTimeBias is clamped to 0) (`TITANIA_TEST_SLOW_CLOCK_US=N`: the bias' clock reads take
N us, as with hpet; `TITANIA_TEST_NO_TICK_UPDATER=1`: no updater thread); `TITANIA_TICK_START_MS` shifts the interrupt time (tick wrap tests).

## 6. Window manager on Wayland (`src/user32.cpp`, `src/wayland.cpp`)

- **Threading.** One Wayland connection with a dedicated event thread. Listeners translate
  events into Win32 messages posted to the owning thread's queue, so WndProcs only run on
  their own thread. Requests are sent from any thread (libwayland is thread-safe for that).
- **Mapping.** Every top-level `HWND` becomes an `xdg_toplevel` when first shown (hidden
  helper windows never create surfaces). Its own `wl_surface` carries a 1×1 black buffer
  stretched by `wp_viewport`. The client area used by Vulkan is a **desynchronized
  `wl_subsurface`**, so DXVK/VKD3D-Proton swapchains present straight through Mesa's WSI:
  no blit, no copy, no extra compositor pass.
- **Decorations.** `WS_CAPTION` windows request server-side decorations (xdg-decoration);
  borderless and popup windows request none. Non-client metrics stay consistent with
  `AdjustWindowRect`, so apps that size windows from their client area get exactly that
  client size.
- **Fullscreen** follows Windows' own heuristic. A borderless window that covers a monitor
  becomes `xdg_toplevel.set_fullscreen(output)`. DXGI/DXVK exclusive fullscreen ends up
  here too.
- **Display-mode emulation.** `ChangeDisplaySettings` never touches the real output (Wayland
  clients can't, and it is what makes Alt-Tab and multi-monitor painful on X11). The app
  sees its requested mode everywhere (`EnumDisplaySettings`, `GetMonitorInfo`,
  `SM_CXSCREEN`, swapchain extent). The compositor scales the Vulkan subsurface to the
  output with `wp_viewport` on the GPU, aspect-preserving with letterboxing by default
  (`TITANIA_SCALING=stretch|integer`). Pointer coordinates map back through the letterbox.
  This is Proton's "fshack" built from a standard protocol.
- **DPI.** DPI-unaware apps get logical sizes and the compositor scales them. DPI-aware apps
  (`SetProcessDpiAware*`) get physical sizes; the same viewport mechanism downsamples a
  physical-resolution swapchain to the logical surface, so they render sharp. Only the API
  decides this: an awareness declared only in the manifest is reported (awareness contexts) but
  the process keeps logical units and 96 DPI, until per-context DPI coordinate virtualisation
  exists.
- **Input.** xkbcommon keymaps (`src/kbdlayout.cpp`): each group of the compositor's keymap
  is a Windows layout (HKL/KLID from the xkb layout code, `de` -> `04070407`/`"00000407"`),
  virtual keys follow the Windows layout (letters from the keysym, the OEM keys of KBDGR/KBDSG/
  KBDFR), and characters come from the keymap like a Windows layout table: AltGr is Ctrl+Alt
  (a left Ctrl press before the right Alt, `WM_KEYDOWN`, not `WM_SYSKEYDOWN`), dead keys send
  `WM_DEADCHAR` and compose with the next character. `ToUnicode(Ex)`, `ToAscii(Ex)`,
  `MapVirtualKey(Ex)`, `VkKeyScan(Ex)` and `LoadKeyboardLayout` use the same tables; without a
  compositor the keymap comes from `XKB_DEFAULT_*`. Scancodes are exact. Generic and left/right
  modifier states, `WM_SYSKEY*` for Alt, Caps/Num Lock from the compositor's locked modifiers,
  and key repeat from `wl_keyboard.repeat_info` via a timerfd are all handled. The pointer uses `axis_value120` (1:1 with `WHEEL_DELTA`).
  **Raw input** (`WM_INPUT`) comes from `zwp_relative_pointer` unaccelerated deltas. Registrations
  are kept per usage (`GetRegisteredRawInputDevices`), each with its own target; `RIDEV_NOLEGACY`
  drops the legacy mouse/keyboard messages, `RIDEV_DEVNOTIFY` posts `WM_INPUT_DEVICE_CHANGE`
  arrivals and (controllers) later arrivals/removals, `RIDEV_PAGEONLY`/`RIDEV_EXCLUDE` select usages, and without the foreground only
  `RIDEV_(EX)INPUTSINK` registrations get input (`RIM_INPUTSINK`); the foreground is the compositor's
  keyboard focus. A `WM_INPUT` gets its ring entry only once it is queued; on a full queue relative
  moves are added to the newest queued move. `GetRawInputBuffer` takes the
  thread's `WM_INPUT` messages out of its queue as 64-bit blocks (also for 32-bit processes, which
  are WOW64 ones); `HRAWINPUT`s carry a sequence number, so a taken or overwritten one is invalid.
  **Mouse-look:** Wayland clients can't warp the pointer, so when an app hides the cursor
  and clips or warps it, Titania takes a `zwp_locked_pointer` and runs a virtual cursor
  driven by relative motion. `GetCursorPos`/`SetCursorPos` stay consistent.
  `ClipCursor` with a visible cursor uses `zwp_confined_pointer`. Mouse-move coalescing
  matches Windows.
- **Monitors.** `wl_output` + `xdg_output` (logical position/size). The primary monitor is
  normalized to virtual-desktop origin (0,0), as Windows guarantees.
- **Non-client area** (`src/nonclient.cpp`, `src/scrollbar.cpp`, `src/menu.cpp`). The compositor
  draws a toplevel's caption and borders; its Wayland surface shows the rest of the window, so the
  menu bar, the client edge and the scroll bars are drawn by Titania into the surface around the
  client area (GDI surfaces, pointer coordinates and the Vulkan subsurface's offset follow; a window
  without them is unchanged). Child windows get their whole frame from user32. WM_NCCALCSIZE is
  honoured; mouse input goes to the deepest child under the pointer and is hit-tested
  (WM_NCHITTEST) by the receiving thread, which turns non-client hits into WM_NC* messages.
  Scroll bars and menus track in modal loops as on Windows. Popup menus (class `#32768`) and
  tooltips (`tooltips_class32`) owned by a shown window are `xdg_popup`s of the owner's surface:
  placed at the position user32 computed (anchor = the window's corner, relative to the parent
  surface), slid or flipped by the compositor to stay on screen (the window rectangle follows its
  `configure`, stale configures after a reposition are ignored), menus grab the pointer and keyboard
  (nested menus are children of the topmost grabbing popup; `popup_done` becomes WM_CANCELMODE),
  tooltips get an empty input region. The keyboard focus that moves to our own grabbing popup does
  not deactivate the owner. Without a Wayland surface (headless) or with `TITANIA_XDG_POPUP=0` they
  are drawn into the owner's surface instead, clipped to it, and user32 repaints what such an overlay
  uncovers.
- **Mouse messages** follow Windows' order after WM_NCHITTEST: double clicks (CS_DBLCLKS, every
  non-client area), WM_PARENTNOTIFY, WM_MOUSEACTIVATE (MA_* activate the toplevel and may eat the
  click), WM_SETCURSOR before every message (DefWindowProc asks the parent, then sets the class or
  sizing cursor; only cursor changes reach `wp_cursor_shape`/the cursor surface).
- **Painting** follows Windows' update regions: InvalidateRect/Rgn and RedrawWindow add to a window's
  region (children without WS_CLIPCHILDREN, or with RDW_ALLCHILDREN, get the part over them),
  ValidateRect/Rgn and BeginPaint take from it, and BeginPaint clips its DC to it: WM_ERASEBKGND (sent
  only when an erase was asked for) and the paint touch nothing else, a second BeginPaint in the same
  WM_PAINT gets an empty region. Window DCs are clipped like Windows' (ancestors' client areas,
  DCX_CLIPCHILDREN/DCX_CLIPSIBLINGS from the style). WM_PAINT goes to the parent before its children;
  RDW_UPDATENOW/ERASENOW and UpdateWindow paint synchronously.
- **Finished frames only.** DWM composes what windows have finished drawing; Titania gets the same by
  batching presentation: while a thread retrieves WM_PAINTs one after the other (until none of its
  windows needs painting or the queue is empty) and during RDW_UPDATENOW/UpdateWindow, window DCs
  released are not presented one by one; their damage collects per toplevel and is committed once at
  the end. A parent erased and drawn over its children is never on screen before they paint again
  (4Classic's launcher flickered all over at each progress step). A single paint is presented at the
  next message retrieval, a batch running longer than a frame presents anyway. Damage stays as small as
  the paint (BeginPaint's clip) and adds up over frames held back while the compositor holds every buffer.
- **Moving and sizing** toplevels is the compositor's job (`xdg_toplevel.move/resize`, with the serial
  of the button press still held). WM_NCLBUTTONDOWN on HTCAPTION or a sizing border (a real hit test,
  or an application sending it from WM_LBUTTONDOWN to drag a borderless window) becomes WM_SYSCOMMAND
  SC_MOVE / SC_SIZE + WMSZ_*; DefWindowProc runs a modal loop around the compositor's drag:
  WM_ENTERSIZEMOVE, the capture (WM_CAPTURECHANGED), painting and other messages go on, mouse input is
  dropped, until the pointer comes back (`wl_pointer.enter` after the leave, a button event if the
  compositor refused, or for a resize the first configure without the resizing state: the pointer may
  end outside the window); then WM_CAPTURECHANGED, WM_EXITSIZEMOVE, VK_LBUTTON up and no WM_LBUTTONUP, as on
  Windows. Applications that drag by hand (SetCapture, SetWindowPos with a new position on every mouse
  move while the left button is down) cannot move anything on Wayland: their first such SetWindowPos
  starts the compositor's move instead, and when it ends the capture window gets the WM_LBUTTONUP it
  would have seen. The window position the application sees does not change (Wayland reports none), so
  GetWindowRect, ScreenToClient and mouse coordinates stay consistent with each other.
- **Clipboard** (`src/clipboard.cpp`, `wl_data_device` in `src/wayland.cpp`): the Windows clipboard is the
  Wayland selection. Our formats are offered as MIME types (UTF-8 text with LF, `image/png` and
  `image/bmp` for DIBs and bitmaps, `text/uri-list` for CF_HDROP, `application/x-titania-cf;...` for
  registered and other formats); a writer thread serves them from a snapshot taken at CloseClipboard,
  delayed formats are rendered with WM_RENDERFORMAT on the owner's thread. Others' selections read on
  demand and convert back (CRLF, DIBs from PNG/BMP, DROPFILES with Windows paths). A marker type tells
  our own selection apart. Setting the selection needs the compositor's keyboard focus (its serial);
  without a seat (headless Weston) the clipboard stays inside the process.
- **OLE drag and drop** (`src/oledrag.cpp`): Wayland drags over a window with a registered
  IDropTarget reach it on its thread (DragEnter/Over/Leave/Drop) with an IDataObject that reads the
  offer through the clipboard's MIME mapping; its effect becomes the offer's accepted type and
  action. Windows without one but with WS_EX_ACCEPTFILES get WM_DROPFILES. DoDragDrop with a button
  held over our surface is a `wl_data_device.start_drag` served from the IDataObject; otherwise it
  tracks the mouse itself as Windows does (in-process targets only).
- **IME** (`src/imm.cpp`, `text-input-unstable-v3`): imm32 input contexts per window; text input is
  enabled for the focus window's toplevel with the composition/candidate position (or caret) as the
  cursor rectangle. Preedit/commit/delete_surrounding become WM_IME_STARTCOMPOSITION/COMPOSITION/
  ENDCOMPOSITION (GCS_* data in the context) and Backspace/Delete; DefWindowProc turns results into
  WM_IME_CHAR and WM_CHAR. Windows without a context (or with the IME closed) get WM_CHAR directly.
- **Combo box lists** are xdg_popups with a grab while open (WM_CANCELMODE closes them), children
  of the combo without a Wayland surface or with `TITANIA_XDG_POPUP=0`.
- **File dialogs** (`src/portal.cpp`, `src/comdlg.cpp`) are the desktop's own, through
  xdg-desktop-portal's FileChooser over D-Bus (libdbus opened at run time). The calling thread keeps
  dispatching its messages while the dialog is up and the owner window is disabled, as a modal
  dialog would. Without a portal the dialogs fail (CDERR_DIALOGFAILURE, E_FAIL).
- **Message boxes** (`src/msgbox.cpp`): `MessageBox(Ex/Timeout/Indirect)` is a modal dialog (#32770)
  built from a template like Windows' own (text static 0xFFFF, icon static 20, the MB_TYPEMASK buttons
  with their IDs, MB_DEFBUTTONn, MB_HELP, Ctrl+C copies the box as text, IDTIMEOUT), so it gets the
  dialog's xdg_dialog_v1 modality. Policy for runs nobody can answer, shared with SHMessageBoxCheck
  (`tt_msgbox_auto`): without a compositor or with `TITANIA_MSGBOX=auto` the box is logged and
  answered at once (IDOK/IDYES/IDIGNORE/IDCANCEL for retry-cancel/IDCONTINUE); `TITANIA_MSGBOX=dialog`
  shows it anyway. The test runner sets `auto`.
- **Atoms** (`src/atom.cpp`): local atom tables (`AddAtom`, `RtlCreateAtomTable`) belong to the
  process; the global atom table (`GlobalAddAtom`, `NtAddAtom`) and the user atom table
  (`RegisterWindowMessage`, `RegisterClipboardFormat`) belong to the session, as on Windows: both
  live in `/dev/shm/titania-<uid>-atoms`, so every process (32- and 64-bit) gets the same value
  for a name and DDE can pass atoms between processes (per pid namespace, as the HWND table, with
  its instance in the header: a dead namespace's lock word is cleared). The lock word holds its owner's
  pid with bit 30 set; whether that process lives is a byte lock it holds on the file for its lifetime
  (F_OFD_SETLK at 2^30 + pid), the only truth for such words; a word of an older build (no bit) counts
  by its pid (never a kernel thread's) for 2 s at most. A process-local mutex serialises the own
  threads, so a word naming our pid is a dead namesake's. A dead owner's word is taken over; entries are published by their first reference, so a killed
  process leaves no half-written atom.
- **Windows of other processes** (`src/xwindow.cpp`, `include/xwindow.h`): HWND values come from
  a session-wide table in `/dev/shm/titania-<uid>-hwnd` (`-pidns<inode>-hwnd` outside the first pid namespace;
  none without a /proc of the namespace) (index in the low word, generation in the high word, owner pid, a tag of
  its start time and thread per slot; slot 0 holds the namespace instance, boot id and pid 1's start time, and a
  table inherited from a dead namespace with the same inode has its dead owners' slots freed when opened; the
  first namespace removes the tables of namespaces that are gone), so an HWND names one window in every process and a
  stale handle never reaches the window that reused its slot. `IsWindow` and
  `GetWindowThreadProcessId` on another process's window read the table; `GetClientRect`,
  `GetWindowRect`, `ClientToScreen`, styles, visibility, `GetParent` and `MonitorFromWindow` ask
  the owner through its handle broker socket. A Vulkan surface on another process's HWND is a
  headless one with Titania's own swapchain (64-bit): images in dmabuf memory with a DRM modifier
  both the GPU and the owner's compositor take, passed to the owner over a broker channel; the owner
  wraps them with `zwp_linux_dmabuf_v1` and attaches them to the window's content subsurface,
  paced by frame callbacks (FIFO queues, MAILBOX keeps the newest), and gives each back on
  `wl_buffer.release`. Acquire/present fences and semaphores are signalled by importing
  already-signalled sync files. Without explicit sync, present waits for the frame's GPU work on
  the CPU before the owner gets the image. With `linux-drm-syncobj-v1` in the owner's compositor
  (and sync-file export plus DRM syncobj timelines on the presenter's side) nothing waits: the
  presenter owns one acquire timeline per swapchain and one release timeline per image, passes
  their fds over the channel, turns each present's fence into the frame's acquire point, and takes
  an image back when the compositor signals its release point (or the owner returns the frame
  uncommitted); the owner sets both points with each commit, and a `VK_KHR_swapchain_maintenance1`
  present fence carries the frame's own sync file. While the owner presents into the window
  itself (Vulkan WSI, EGL), that presenter owns the content surface and its one syncobj object:
  with `linux-drm-syncobj-v1` in the compositor nothing of another process is committed meanwhile
  (a commit without points would be the protocol error `no_acquire_point`); its frames go back
  after a frame's time (the newest is kept and shown when the presenter leaves), new swapchains
  are not offered explicit sync, and a running one reports `VK_SUBOPTIMAL_KHR` once such a
  presenter has appeared or the last one has gone for 200 ms. Known limitation: a Vulkan surface
  gives the window back when it is destroyed, but OpenGL never does (`surface_for` in
  `src/opengl.cpp` counts a presenter for any GL surface on the top-level or a child, even when
  creating the EGL surface fails): after one GL probe on a window, a compositor with
  `linux-drm-syncobj-v1` shows no frames of other processes on it for the rest of the session
  (their presenter runs at 10 fps). Giving the count back with the GL surface, or a subsurface per
  channel so that nobody shares a surface, would lift it. The owner's messages to a presenter
  never block and are not dropped (the presenter only reads its socket when it acquires): releases
  wait in the channel while the socket is full, a list of formats is sent at a later check.
  `TITANIA_EXPLICIT_SYNC=0` turns explicit sync off. The formats offered come from the
  `linux-dmabuf` v4 feedback of the content surface; while the window is fullscreen the presenter
  allocates with the scan-out tranche's modifiers first (all common ones if the driver refuses
  those, then linear). When the list changes the owner sends it again and the presenter applies
  Mesa's rule: the swapchain reports `VK_SUBOPTIMAL_KHR` only if its modifier is no longer taken,
  or if the compositor now offers scan-out modifiers of the device's that it is not among; a list
  that merely changed does not. `TITANIA_XP_STATS=1` logs the time in `vkQueuePresentKHR`, the
  presents that waited for the GPU on the CPU and the frames handed over while still rendering
  (presenter), and the time to the commit and the screen (owner, `wp_presentation`). This is how Chromium's GPU process (ANGLE on D3D11 over DXVK)
  renders into the browser's window. One table per PID namespace: owners are found alive by pid,
  and a sandboxed process (bwrap `--unshare-pid`) took live processes' slots for free ones.
  **Messages and hierarchy across processes** (topic 104): a thread that talks to another
  process's windows keeps one connection per process (broker op `HB_WINMSG`, cached per thread; a
  second one while a request waits on the first, for procedures that send back); the owner serves
  each connection on a native thread (`tt-xmsg`). `SendMessage(Timeout)` queues the message to
  the window's thread as a sent message, and that thread writes the answer to the socket itself
  (one thread switch less than through the connection thread). The parameters Windows marshals
  are copied (text messages incl. the LB_/CB_/EM_ string ones as UTF-16 — the receiver's own A/W
  translation runs there —, `WM_COPYDATA` (above 32 KiB through a memfd), `WINDOWPOS`,
  `MINMAXINFO`, `NCCALCSIZE`, `STYLESTRUCT`, `EM_GETSEL`/`GETRECT`/`SETRECT`); creation and
  owner-draw structures are refused (`ERROR_MESSAGE_SYNC_ONLY`), everything else goes as it is
  (`WM_USER`+, `WM_NOTIFY`). A waiting sender handles the messages sent to it meanwhile (per-queue
  eventfd written by `queue_sent` while it waits), also between threads of one process (the wait
  used to only sleep: two threads sending to each other deadlocked). `SendMessageTimeout` honours
  the timeout, `SMTO_BLOCK`, `SMTO_NOTIMEOUTIFNOTHUNG` and `SMTO_ABORTIFHUNG` (hung: a sent message
  has waited 5 s in the receiver's queue); a sender that gives up abandons the message (state 2),
  which still runs unless it is a pointer message of the same process. `PostMessage`,
  `SendNotifyMessage`, `SendMessageCallback` (asynchronous: the reply is read by a watcher thread,
  `tt-xwatch`, and the callback queued to the sender as a reply)
  and `HWND_BROADCAST` reach other processes' windows; Titania's internal message numbers are
  never accepted from another process. `GetClassName`/`GetWindowText(Length)` read the owner's
  stored strings without asking the window; `FindWindow(Ex)`, `EnumWindows`, `EnumThreadWindows`,
  `EnumChildWindows` add other processes' windows after the own (one `XM_LIST` per process; top-level
  lists only from processes of the same prefix — a second instance in another prefix must not hand
  its command line to the first). `SetParent`, `SetWindowPos`/`MoveWindow` (`SWP_ASYNCWINDOWPOS`
  queued), `ShowWindow(Async)`, `EnableWindow` and `SetWindowLong` (not the procedure or instance:
  `ERROR_ACCESS_DENIED`) on another process's window run on that window's thread (`XM_CALL`);
  `DestroyWindow` of another process's window fails with `ERROR_ACCESS_DENIED`, as on Windows. The
  receiver checks every request itself (a client may write packets of its own): the restrictions above,
  pointer messages posted or notified, a marshaled message without a well-formed payload (refused, the
  address never read), `WM_TIMER` with a procedure (dropped; `DispatchMessage` calls only procedures of
  this thread's timers), memfds above 64 MiB; `LB_GETTEXT`/`CB_GETLBTEXT` are sized by the receiver on
  the window's thread (item data for boxes without strings). Replies of a window's thread never block
  (a full socket: the connection thread sends it); at most 64 connections per peer process and 512 in
  all (a send that meets the limit waits for a connection). Enumeration (`FindWindow`, `EnumWindows`,
  broadcasts) waits 200 ms for a process's connection and 1 s for its list and then skips it for 3 s;
  a request about one window waits as Windows does (within `SendMessageTimeout`'s timeout) and fails
  only when the owner has no broker. The handle brokers listen in `$XDG_RUNTIME_DIR/titania` (else
  `/tmp/titania-<uid>`, 0700) as `hb-<pid namespace>-<pid>-<start time>` and serve peers of the same
  user and pid namespace only. The session tables are held with a shared `flock` for a process's
  lifetime; a gone namespace's table is removed only when nobody holds it. A process whose window is a child of another process's
  window watches that process (pidfd) and destroys the child when it ends. The
  owner of a new parent in another process records its foreign child (`XC_CHILD_ADD`) for
  `EnumChildWindows`/`FindWindowEx` and destroys it with the parent. Measured (loaded 14-core host,
  best of runs): cross-process `SendMessage` round trip ~18 us.
  **Embedded children** (topic 104b, `src/xembed.cpp` child side, `src/xwindow.cpp` parent side):
  a child window E whose parent P is in another process (cross-process `SetParent` or
  `CreateWindow`) has no surface; its process opens an embed channel to P's process per E (broker
  op `HB_WINEMBED`; refused unless the peer owns E and P is the receiver's window), same framing as
  the presenter channel. E's place relative to P's client area and its visibility go over it
  (`XE_GEOM`), and E's GDI frames: gdi.cpp's window surface for E is copied (only what changed since
  that buffer was last used) into one of three shm buffers and presented (P's process makes and seals the memfds,
  `SHRINK|GROW|SEAL`, and hands them over with `XE_SHMBUF`: the control channel takes no fd from E's
  process, so no file the compositor cannot map writable reaches `wl_shm`); a frame that
  finds no free buffer is not waited for, its damage rides on the next buffer that comes back. P's
  process puts the frames on a desynchronised `wl_subsurface` of P's toplevel surface at E's place,
  clipped to P's and every ancestor's client area by `wp_viewport` (source crop), with an empty
  input region; frames are paced by its frame callbacks (newest wins), damage passed through. A
  swapchain on E (vulkan.cpp, 64-bit) uses the presenter channel to P's process with E's HWND, and
  its dmabufs (explicit sync included) go to the same subsurface; GDI frames wait while one presents.
  Placement follows `SetWindowPos`/`ShowWindow` of any window in P's process (nothing is committed
  when nothing moved); a hidden or clipped-away child is unmapped and asked for a whole frame again
  (`XE_EXPOSE`) when it shows, while a swapchain's frame stays attached (only the subsurface role
  goes) and is shown again, and swapchain frames presented meanwhile are parked and paced like those
  of a hidden toplevel; the subsurface follows the toplevel's surface serial (a replaced surface
  detaches it); the subsurface goes when E is destroyed, re-parented away, or its
  process ends. Input: P's process hit-tests the pointer against the visible rectangles of its
  embeds (topmost over P's own children, as the subsurface is on top) and forwards mouse messages
  (Wayland's implicit grab while a button is held, or the child's `SetCapture`) as `XE_MOUSE`
  relative to E; E's process hit-tests within E's tree and queues them as hardware input
  (`WM_NCHITTEST`/`WM_SETCURSOR` run there; the cursor shape comes back as `XE_CURSOR`). Keys go to
  E's process while a window under E has the focus and P's focus window is that window (`SetFocus`
  there reports `XE_FOCUS`, taken only for a placed, visible E in P's active toplevel with enabled
  ancestors; the child's cursor shape only while the pointer is over E, its capture only while the
  pointer or a button grab is on E, given up on deactivation or a hide; at most 64 embedded children
  per process, 256 in all). Deactivation of P's toplevel sends `XE_KILLFOCUS` and activation
  `XE_FOCUSIN` (the window that had it gets it back). P's
  `GetFocus` then returns that window, as with the input queues Windows attaches for parent and
  child threads); P's own `SetFocus` takes it back (`XE_KILLFOCUS`). P's client origin on the
  screen comes back as `XE_ORIGIN`, so E's `GetWindowRect`/`ClientToScreen` are screen coordinates
  (they were parent-relative). Measured (headless Weston GL, RADV, FIFO): a child's Vulkan frame
  takes as long to the screen as one presented into another process's toplevel (present-to-display
  72.8 ms avg with 5 queued images, both; same 61 fps). Not yet: swapchains on a descendant of E
  (only E itself), a swapchain of a third process on E (Chromium's GPU process into the browser's
  child window: it reaches E's process, whose window has no surface), custom cursor images (sent as
  the arrow), IME, GDI on another process's window.
- **Monitor identity** (`src/display.cpp`): compositors name outputs after DRM connectors, so
  `/sys/class/drm/card*-<output>/edid` gives the real EDID (no root needed) and the card's PCI
  device the adapter's IDs (names from `pci.ids`). `EnumDisplayDevices`, `QueryDisplayConfig`,
  `DisplayConfigGetDeviceInfo` (EDID name, manufacturer/product IDs, connector type, preferred mode)
  and the setupapi Monitor/Display devices (EDID in the device's hardware key, GPU LUID and output ID
  properties) all use it, with the D3DKMT adapter LUID. Outputs without a DRM connector (nested or
  remote sessions, headless) are Windows' "Default_Monitor" without EDID. `TITANIA_DRM_ROOT`
  points at a fake tree (tests/fake_drm.py).

## 7. Wayland protocols

| Protocol | Used for | Required | Behaviour when missing |
|---|---|---|---|
| `xdg-shell` | top-level windows, fullscreen, maximize, minimize | yes | — |
| `wl_subcompositor` | zero-copy Vulkan client area | yes | — |
| `wp_viewporter` | background buffer, mode emulation, DPI scaling | strongly recommended | full-size shm background; mode emulation degrades to no scaling |
| `xdg-decoration-unstable-v1` | server-side decorations for `WS_CAPTION` windows | no | borderless windows (libdecor fallback on roadmap) |
| `xdg-output-unstable-v1` | logical monitor geometry | no | `wl_output` mode size |
| `relative-pointer-unstable-v1` | raw input, mouse-look | no | no `WM_INPUT` motion |
| `pointer-constraints-unstable-v1` | pointer lock (mouse-look), `ClipCursor` | no | cursor can leave the window |
| `cursor-shape-v1` | standard cursors (`IDC_*`) | no | compositor keeps its cursor |
| `fractional-scale-v1` | per-surface preferred scale | no | integer `wl_output.scale` |
| `tearing-control-v1` | async presentation: Mesa's Vulkan WSI for `VK_PRESENT_MODE_IMMEDIATE_KHR` (vsync off); `TITANIA_ALLOW_TEARING=1` for Titania's own presenters (OpenGL, other processes' frames), never on a surface a Vulkan WSI owns (a second tearing object is a protocol error) | no | vsync only (IMMEDIATE is not offered; vsync off is MAILBOX) |
| `idle-inhibit-unstable-v1` | `SetThreadExecutionState` (no screen blanking in games) | no | screen may blank |
| `pointer-warp-v1` | `SetCursorPos`/`SetPhysicalCursorPos` and `ClipCursor` pulling the cursor in move the real pointer while our surface has it; the compositor's answer and older motion are dropped until the warp's motion or a sync behind it comes (no echo in mouse-look loops). While the pointer is locked (hidden cursor) moves are the locked pointer's cursor position hint, and on unlock the pointer is warped to where the (virtual) cursor is | no | the Windows cursor moves, the real pointer stays (first motion snaps it back) |
| `content-type-v1` | `game` on windows that present through a swapchain (Vulkan: DXVK, VKD3D-Proton, native; OpenGL window surfaces): KWin's adaptive-sync policy and HDMI ALLM key off it; `TITANIA_CONTENT_TYPE=none\|photo\|video` replaces it; on the toplevel surface (Mesa's WSI owns the content subsurface) | no | the compositor treats the game like any window |
| `keyboard-shortcuts-inhibit-unstable-v1` | opt-in only (`TITANIA_INHIBIT_SHORTCUTS=1`): a fullscreen window with the keyboard gets every key; released when it loses the keyboard, leaves fullscreen or is hidden. When the compositor deactivates it (its escape shortcut), no new one is made until the window leaves fullscreen. Off by default: Alt+Tab and the compositor's shortcuts work in fullscreen games, as on Windows | no | compositor shortcuts always work (the default anyway) |
| `xdg-toplevel-icon-v1` | the window icon (`WM_SETICON`, else the class icons) in task bars and window switchers: square premultiplied images at their own sizes and the sizes the compositor prefers, carried by every mapping | no | the compositor's default icon |
| `xdg-dialog-v1` | owned top-level windows are children of the owner's toplevel (`xdg_toplevel.set_parent`, also without this global; re-applied whenever the owner is mapped, never a cycle); dialogs (`#32770`) and windows whose owner is disabled (DialogBox, modal loops) get an `xdg_dialog_v1`, modal while the owner is disabled | no | parent only: no dialog/modal treatment |
| `ext-idle-notify-v1` | `GetLastInputInfo` sees input to native windows: the seat's resume after a second without input counts as input (v2's input notification ignores inhibitors) | no | only input to Titania windows, `SendInput` and process starts count |
| `xdg-activation-v1` | bound for focus requests (token plumbing on roadmap) | no | — |
| `linux-drm-syncobj-v1` | explicit sync for frames of other processes on the content subsurface (acquire and release points per commit); never while a Vulkan WSI or EGL of this process has that surface | no | implicit sync: the presenter waits for the GPU before handing a frame over |
| `linux-dmabuf-v1` v4 | feedback (format table, tranches) for the same frames: formats best first, the scan-out tranche for fullscreen windows | no | v3 modifier events; without the protocol other processes' frames are not shown |
| `presentation-time` | vblank timing per output (`src/vblank.cpp`): feedback on every commit Titania makes and chained on the content surface anchors a vblank grid that `DwmFlush`, `DwmGetCompositionTimingInfo`, `D3DKMTGetScanLine` and `D3DKMTWaitForVerticalBlankEvent(2)` use; swapchain pacing itself is Mesa's | no | grid of the `wl_output` mode's refresh on CLOCK_MONOTONIC (reported in QPC time, §5 "Clocks") |
| `fifo-v1`, `commit-timing-v1` | swapchain pacing is **Mesa's Vulkan WSI** (FIFO present mode: barriers, and timestamps for `VK_EXT_present_timing`), see "Frame pacing" in §8; Titania's own use is opt-in (`TITANIA_COMMIT_PACING`) for GDI frames on the toplevel surface, never on the content surface a WSI may own (one object per surface) | no | GDI frames are committed as they come (the default anyway) |
| `color-management-v1`, `linux-drm-syncobj-v1` | HDR, explicit sync | no | **handled inside Mesa's Vulkan WSI**; Titania passes the swapchain straight through and doesn't hide HDR extensions |
| `text-input-unstable-v3` | IME composition (imm32, `WM_IME_*`) | no | committed text only through the keyboard; no composition |
| `kde_output_order_v1` | primary monitor (KDE only, see §14) | no | first advertised output is primary |

Verified in this repository against headless Weston 13 (the test suite). The compositor
support matrix for KWin, Mutter and wlroots is part of the audit requested in
`docs/ANALYSIS_PROMPT.md`, section E.

## 8. Graphics (`src/vulkan.cpp`, `src/opengl.cpp`, `src/gdi*.cpp`)

- `vulkan-1.dll`/`winevulkan.dll` are builtins. `gen_vulkan.py` generates an `ms_abi` thunk
  for every command in the vendored Vulkan 1.4 headers (633 commands). Struct layouts are
  identical on x86-64, so a thunk only changes calling convention. `VkAllocationCallbacks`
  are dropped because they would be ms_abi functions called by the driver.
- Hand-written commands:
  - `VK_KHR_win32_surface` → `VK_KHR_wayland_surface` on the HWND's subsurface, or
    `VK_EXT_headless_surface` without a compositor (useful for CI and benchmarks).
  - Instance and device extension lists hide Linux-only extensions (`*_fd`, dma-buf, DRM,
    Xlib/XCB/Wayland) and advertise `VK_KHR_win32_surface`.
  - `currentExtent` reports the client size, like Windows drivers (Wayland reports
    "undefined").
  - Calibrated timestamps offer `VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR` instead of the
    host's CLOCK_MONOTONIC(_RAW), as Windows drivers do: QPC is CLOCK_BOOTTIME in 100 ns ticks, so
    the driver's CLOCK_MONOTONIC timestamps get the suspended time added (§5 "Clocks") and are
    divided by 100. DXVK's and VKD3D-Proton's
    `VK_EXT_present_timing` support and `GetClockCalibration` map their times through it.
  - Debug-utils/report callbacks are wrapped from ms_abi to host.
- `vkGetPhysicalDeviceSurfaceSupportKHR` on a Wayland-backed surface also requires the
  driver's `vkGetPhysicalDeviceWaylandPresentationSupportKHR`. Mesa answers "supported" for
  any graphics queue and only fails later with `VK_ERROR_SURFACE_LOST_KHR` when it cannot
  present to the compositor (a hardware driver on a compositor without `linux-dmabuf`); a
  Windows driver's answer is truthful, and apps pick their GPU with it.
- Function pointers come from the host loader's instance-level trampolines, which are valid
  for every device. **Planned optimization:** per-device dispatch tables keyed by the
  dispatchable handle, to drop the loader trampoline hop for `vkCmd*`.
- **DXVK requirements** (from its import table: 237 imports across kernel32, msvcrt, user32,
  gdi32, advapi32, setupapi and version) are all provided. D3DKMT entry points (shared
  resources via KMT handles, keyed mutexes) return `STATUS_NOT_SUPPORTED`, which DXVK treats
  as "feature unavailable". `D3DKMTGetScanLine` and `D3DKMTWaitForVerticalBlankEvent(2)` follow
  the monitor's vblank grid from `wp_presentation` feedback (`src/vblank.cpp`; scan lines from the
  EDID timing, else a CVT reduced-blanking estimate). DXGI's `WaitForVBlank` is DXVK's own.

### Frame pacing: who uses `fifo-v1`, `commit-timing-v1` and `VK_EXT_present_timing`

Audit of 2026-11-30 (Mesa 26.3.1 source, `wayland-info` and `vulkaninfo` on private compositors;
no game was run for it and no protocol trace taken):

| | Weston 15.0.1 (headless) | KWin 6.8.3 `--virtual` |
|---|---|---|
| `wp_fifo_manager_v1` | v1 | v1 |
| `wp_commit_timing_manager_v1` | v1 | **not advertised** (a real DRM session was not checked) |
| `wp_presentation` | v2, CLOCK_MONOTONIC_RAW | v2, CLOCK_MONOTONIC |
| RADV `presentAtAbsoluteTimeSupported` | yes | **no** (Mesa: commit-timing and fifo) |

- **Mesa's Wayland WSI** binds both protocols by itself (`MESA_VK_WSI_DEBUG=nowlts` turns the
  timestamps off) and creates one `wp_fifo_v1` and, with `wp_presentation`, one `wp_commit_timer_v1`
  per swapchain surface. Only `VK_PRESENT_MODE_FIFO_KHR` uses them: `set_barrier` + `wait_barrier`
  per present, plus a timestamp with commit-timing; without fifo-v1 it throttles on frame callbacks.
  MAILBOX and IMMEDIATE use neither. Mesa's EGL uses neither at all.
- **`VK_EXT_present_timing`**: RADV exposes it (lavapipe does not). Stage queries
  (`IMAGE_FIRST_PIXEL_OUT`, `QUEUE_OPERATIONS_END`) need only `wp_presentation`; presenting at an
  absolute time needs commit-timing and fifo, so it works on Weston and not on KWin's virtual
  backend. Relative time is never offered on Wayland.
- **Titania hides none of it**: `hidden_ext` in `src/vulkan.cpp` does not list `VK_EXT_present_timing`,
  `VK_KHR_present_id(2)`, `VK_KHR_present_wait(2)`, swapchain-maintenance1 or calibrated timestamps,
  and the generated thunks forward the four present-timing commands (plain forwards on x86-64,
  converting thunks on i386, the latter not exercised at run time yet). Titania creates no fifo or
  commit-timer object on the content surface. One gap: a `vkQueuePresentKHR` that mixes a
  cross-process swapchain with local ones re-presents the local ones without their `pNext` chain
  (present timing, present id, present mode are lost for that call).
- **DXVK 3.2** uses the extension by default (`dxvk.enablePresentTiming`): timing feedback for frame
  statistics in FIFO modes, and target-time presents only under a frame-rate limit below the refresh
  rate when absolute time is supported; otherwise `present_wait` and its sleep-based limiter.
  **VKD3D-Proton 3.1** references the extension and has a frame-rate limiter with a CPU fallback
  (`VKD3D_FRAME_RATE`); its exact conditions were not verified (release binaries, no source here).
- Titania has no frame limiter of its own (the D3D layers bring theirs), so there is nothing to
  move onto timestamps there.

**GDI frames (`src/pace.cpp`, opt-in).** `TITANIA_COMMIT_PACING=fifo|time|both` lets a GDI frame
that looks like a new animation frame (half a refresh period or more after the commit before, one
or two commits not presented yet) queue behind its predecessor instead of replacing it: a
`wait_barrier`, and/or a timestamp half a period before the vblank after the predecessor's on
`src/vblank.cpp`'s grid (only once feedback anchored it; converted to the compositor's clock).
Flushes in quick succession, a third frame behind a queue, a window on no output and four periods
of silence stay unconstrained. Each paced commit has its own `wp_presentation` feedback. Without
the knob neither manager is bound and no window carries pacing state beyond a few counters.

Hiding a window while a paced commit may still wait in the compositor gives the window a fresh
`wl_surface` (`replace_surface`): the unmapping commit would queue behind the waiting frame, and a
new `xdg_surface` on a surface that still has a buffer is a protocol error on Weston. Waiting for
the queue instead cost 100-125 ms per hide on KWin for a minimised window that kept animating (its
barrier is lifted only at KWin's own slow pace) and, since the wait had to let go of the Wayland
lock, let a concurrent `ShowWindow` slip in and leave the window shown but never configured. The
old surface goes with its fifo/timer objects once a `wl_display.sync` confirms that the unmap's
leave events are through; the content subsurface, a pointer lock or confinement and an idle
inhibitor move to the new one.

It is **off by default** because the measurements do not justify it: a 144 Hz GDI animation with
a timer that is up to 0.4 periods early or late, last 256 of 600 frames, four alternated runs on a
loaded machine (`pace.exe measure`, `TITANIA_COMMIT_PACING=track` as the baseline):

| headless Weston 144 Hz | frames dropped | refreshes that repeated a frame | commit-to-light |
|---|---|---|---|
| unpaced | 17-50 (mean 30) | 12-24 | 1.22 periods |
| `fifo` | 3-14 (mean 9) | 0-6 | 1.70 periods |
| `time` | 13-28 (mean 20) | 12-16 | 1.25 periods |
| `both` | 8-43 (mean 21) | 2-32 | 1.81 periods |

On KWin's virtual backend (fifo only) nothing was gained: 6-22 dropped unpaced, 14-18 with
`fifo`, at 0.99 against 1.32 periods of latency. In the quietest runs of an earlier series the same
animation lost no frame in any mode. Both test compositors are poor stand-ins for a display (headless Weston
re-phases its refresh to the client when idle, KWin's virtual output stalls for 20 periods and
more); the figures on a real output are still to be measured.

### OpenGL (`src/opengl.cpp`, `gen/gen_opengl.py`)

Chosen for performance: GL calls go straight into the host driver. GL-on-Vulkan (Zink) or a
PE-side GL would only add work.

- `gen_opengl.py` reads the system `GL/gl.h` and `GL/glext.h` and generates one ms_abi thunk
  per function (2974). The 336 GL 1.0/1.1 functions are opengl32 exports, as on Windows; the
  rest come from `wglGetProcAddress`. GL types have the same layout on Win64 and Linux x86-64
  (no `long`, `GLhandleARB` is 32-bit on both), so a thunk only changes the calling convention.
- Host pointers are resolved once, at the first WGL call, from `libOpenGL.so.0` and
  `eglGetProcAddress`. These are glvnd dispatch stubs, valid for every context and thread, so
  a thunk is a load and an indirect call. Measured on radeonsi: 8.1 ns for `glColor4ub` and
  5.1 ns for `glIsEnabled`, against 4.3 and 2.9 ns native. The difference is the
  xmm6–15 save/restore that every ms_abi→SysV call needs (§2); a real draw call costs
  hundreds of ns.
- Pixel formats are a fixed list (depth/stencil 24/8, 24/0, 16/0, 0/0; single and double
  buffered; 0/2/4/8 samples), each matched to an EGL config at startup. On Wayland the
  configs are XRGB (opaque, eligible for direct scanout); `cAlphaBits` still reports 8, like
  Windows ICDs. Surfaces are sRGB-capable when `EGL_KHR_gl_colorspace` exists, so
  `GL_FRAMEBUFFER_SRGB` works as on Windows.
- Contexts are created with `EGL_KHR_no_config_context`. `wglCreateContext` gives the newest
  compatibility profile. `wglCreateContextAttribsARB` maps version, profile (core, compat,
  ES), debug, forward-compatible, robustness and no-error. `wglShareLists` recreates the
  second context sharing, which works only before its first use (EGL shares at creation).
- Window surfaces live on the HWND's content subsurface (the one Vulkan uses, scaled by its
  viewport for mode emulation) through `wl_egl_window`; the size follows the client rect at
  `wglMakeCurrent` and `SwapBuffers`.
- **Pacing:** EGL's swap interval stays 0. With `wglSwapIntervalEXT(1)` (the default),
  `SwapBuffers` requests a frame callback before the commit and the next swap waits for it,
  for at most 100 ms. Mesa's own interval-1 path waits without a timeout, so an invisible or
  minimised window would hang. Measured on Weston: 30 swaps take 482 ms at interval 1 and
  18 ms at interval 0.
- Without a compositor, rendering goes into pbuffers on Mesa's surfaceless platform and
  `SwapBuffers` flushes. On compositors without dmabuf (pixman Weston), Mesa falls back to
  llvmpipe by itself.
- `program_invocation_name` is set to the game's `.exe` (`TITANIA_GL_EXE_NAME=0` disables
  this), so Mesa's per-application drirc options apply, including glthread for listed games,
  as they do under Wine.
- Debug-output callbacks are ms_abi; a SysV trampoline calls them, on a TEB created on demand
  if the driver reports from its own thread.
- `wglUseFontBitmaps` builds `glBitmap` display lists from GDI glyphs.
- Not implemented: `PFD_DRAW_TO_BITMAP`, `WGL_ARB_pbuffer`, layer planes,
  `wglUseFontOutlines`. Child windows render into their top-level window's surface without an
  offset.

### Direct3D 10 (`src/d3d10.cpp`)

DXVK 2+ ships only `d3d10core.dll`. `d3d10.dll`/`d3d10_1.dll` are builtins that find the DXGI
factory and adapter, create the device through `D3D10CoreCreateDevice` (DllMain of the native
DLLs runs first), query `ID3D10Device1` for the `*1` variants and create the swap chain through
the factory. The effects framework and the shader compiler entry points return `E_NOTIMPL`.

### GDI (`src/gdi.cpp`, `src/gdi_draw.cpp`, `src/gdi_text.cpp`)

- Objects live in a generation-checked handle table.
- Drawing goes into 32-bpp views (other formats through a shadow copy of only the area an
  operation touches; palette lookups go through a per-bitmap cache).
- A span painter implements ROP2; blits implement ROP3, on all 32 bits of a pixel as Windows' DIB
  engine does. Blits clip the destination (rectangle, surface, clip region) before fetching
  anything: 1:1 blits read source rows directly (32 bpp: memcpy; paletted to 8 bpp: an index map),
  stretches gather rows through a column table, and the common source rops have their own loops.
  Extreme coordinates only cost their visible part (long lines, tall polygons).
- 1 bpp bitmaps follow Windows' colour rules (DDB to DDB copies bits; colour to mono maps the
  source DC's background to 1; pens/brushes/text get the mono fix-up); PALETTEINDEX goes through
  the DC's palette, DIBINDEX through the colour table.
- Every BITMAPINFO goes through one parser (core and V4/V5 headers, DIB_PAL_COLORS, 32-bit size
  overflow); GetDIBits/SetDIBits map scan lines as Windows does (top-down DIBs count from the bottom).
- The scanline rasteriser uses the pixel-centre rule.
- pixman provides regions and HALFTONE filtering. Text uses FreeType and fontconfig.
- A window DC draws into a per-window surface, presented through three `wl_shm` buffers on
  the toplevel (in batches, see §6 "Finished frames only"); the runner checks the pixels with a
  Weston screenshot, `tests/repaint.c` every committed frame through the TitaniaWlTestFrames hook.

### 32-bit programs (`make all32`, `src/seh32.cpp`)

32-bit PE programs run in a 32-bit build of the runtime (multilib, as Wine did for 20 years): the
program calls the runtime directly, without per-call thunks or structure translation. The 64-bit
`titania` re-executes a PE32 program in it (`TITANIA32`, `./titania32` or `build32/titania`) and
the reverse, so `CreateProcess` works across architectures; .NET IL-only images stay 64-bit.

- `WINAPI` is `stdcall` on i386, `CDECL` marks the C runtime and varargs exports
  (`gen/cdecl_exports.py`); 64-bit members are 8-aligned typedefs (MSVC layout); `TT_PAD64` marks
  padding that only exists on x64; TEB/PEB offsets per architecture.
- The TEB is a per-thread GDT TLS entry (`set_thread_area`) in `%fs`; glibc keeps `%gs`.
- Frame-based SEH: signals become exceptions dispatched on the faulting stack through the
  `fs:[0]` chain; `RtlUnwind`, `RaiseException`, contexts and `setjmp` in `seh_asm.S`. The kernel
  restores `esp` from `REG_ESP` of the sigcontext.
- Built with `-mincoming-stack-boundary=2`: Windows only guarantees 4-byte stack alignment on x86.
- Unimplemented stdcall imports pop their arguments (`ret N`): the sizes come from Wine's .spec
  files (`gen/gen_stub_args.py` -> `src/stub_args.inc`).
- msvcrt's x86 exception helpers (`src/msvcrt_eh32.cpp`) for programs linked against the system
  msvcrt.dll: `_except_handler3/4`, `_local_unwind2/4`, `__CxxFrameHandler3`, `_CxxThrowException`,
  rethrow, `type_info`. After a catch block the function's saved ESP is put back, as MSVC's
  `CallCatchBlock` does (catch funclets overwrite it). `tests/msvceh32.cpp` is built by clang for
  `i686-pc-windows-msvc` without a CRT, so it exercises exactly these helpers.
- Vulkan (`gen/gen_vulkan32.py`, `src/vulkan32.h`): MSVC aligns 64-bit members to 8 bytes and the
  Linux i386 ABI to 4, so 172 structures differ. The generator lays out every structure of the
  vendored headers for both ABIs and emits member programs (copy, inline struct, struct array with
  its count member, array of struct pointers, pNext); an interpreter converts parameters in and
  outputs back per call, using an arena. Thunks are stdcall (VKAPI_CALL on x86). Array lengths come
  from the naming convention (`stageCount`/`pStages`, or the count directly before the pointer).
  Unions are copied verbatim, so the extensions that select a union member through another field
  (descriptor heap/buffer, acceleration structures, device-generated commands) are not offered to
  32-bit programs.
- Direct3D 8/9: DXVK on the converted Vulkan bridge (d3d8/9/10/11); ddraw/D3D7 through d7vk.
  Titania never uses wined3d (nor Wine's d3dcompiler_47, which imports it): `d3dcompiler_*` are
  Titania's own fallback builtins on vkd3d-shader (`src/d3dcompiler.cpp`).

## 9. CRT

`src/msvcrt.cpp` implements the msvcrt/UCRT subset mingw-w64 and MSVC programs import. That
covers LLP64-correct printf/scanf (including `__stdio_common_*`), msvcrt's 48-byte `FILE`
and 20-entry `_iob` (mingw's `_lock_file` depends on both), startup and exit tables,
16-bit `wchar_t` string functions, and `ms_abi` libm wrappers (libm clobbers xmm6–15).
MSVC-built games usually also need `vcruntime140`/`msvcp140`. Both are fallback builtins: a copy
shipped with the program (or in `TITANIA_DLL_PATH`, the prefix) still loads as an ordinary PE module.
`ucrtbase` stays builtin: the base layer (ntdll, kernel32, ucrtbase, SEH) is what Microsoft's C++
runtime runs on.

**Redistributables** (`src/redist.cpp`). Titania installs Microsoft's real runtimes into prefixes and
never ships them. The code is one generic installer driven by a table: each row of `ENTRIES` is one
redistributable and holds everything that is specific to it.

| field | meaning |
|---|---|
| `id`, `label`, `version` | the name on the command line and in file and variable names; a pinned installer's version (NULL: the file version of whatever the link serves) |
| `src[x64, x86]` | URL and SHA-256 per architecture (no URL: not for that architecture; no SHA-256: a link to the latest build) |
| `roots`, `signer` | the compiled-in roots its Authenticode chain may end at, and what the signer's subject must contain |
| `triggers` | DLL names (`msvcp100`, `mfc100*`): the loader not finding one starts the install |
| `new_prefix` | install into every new prefix |
| `args`, `log_opt`, `burn` | the silent command line, the option taking a log file, whether the log is Burn's (it has the 32-bit exit code; a Linux exit status keeps 8 bits) |
| `checks` | what must be in the prefix afterwards, per architecture: a registry key with a DWORD of 1 (`CHK_REG`, its `Version` is the installed version), a file in `system32`/`SysWOW64` (`CHK_FILE`), a file there with at least a given FileVersion (`CHK_FILEVER`), a side-by-side assembly in `winsxs` with its manifest (`CHK_SXS`), a key that must exist (`CHK_KEY`: a COM class's `InprocServer32`); an x86 key counts in either registry view (`Wow6432Node`, `Classes\Wow6432Node`) |
| `all_archs` | one installer (`src[x86]`, a 32-bit program) installs both architectures: it runs once and the checks must hold for x64 and x86 |
| `tmpdir`, `then` | an installer that only unpacks: `%TMP%` in `args` is `C:\windows\temp\<tmpdir>` (a fresh private directory: whatever is there, a link or a file too, is removed without being followed, and `drive_c\windows\temp` is opened one component at a time without following links, else the install is refused; removed after), and `then` is the setup program in it with its arguments |
| `classes` | COM classes (`{clsid}`, ProgID globs) that are the entry's: activation tries the class's registered server before a builtin of it (the builtin stays the fallback, also when that server does not load), and a class or ProgID that is not registered starts the install like a trigger DLL; once the builtin served one of them, it serves the process until it ends. One `*` per pattern (the matcher backtracks) |
| `cache_stem`, `state_stem` | file names in the cache and in the prefix |

Adding a redistributable (DirectX, .NET, MSXML, ...) is adding a row (and a root, when its signer chains
elsewhere); nothing below the table knows an entry by name. What the generic part does, for any entry:

- *Obtain*: the host's `curl` (https only, generic User-Agent) fetches the URL into
  `$XDG_CACHE_HOME/titania/redist/<cache_stem>.<arch>.exe`. Nothing runs before the file has the pinned
  SHA-256 (when the entry has one) and `tt_authenticode_check_file` (`src/crypt_msg.cpp`: WinVerifyTrust's
  image-hash and signer checks plus a chain that must end at one of the entry's roots, code-signing
  usage; validity periods are not checked because the signatures are timestamped) accepts it and names
  the entry's signer. Cached installers are shared by all prefixes and re-verified before every run. A
  pinned file is final; an unpinned one is compared with Microsoft's link after a week (its redirect
  names the file's SHA-256, so a HEAD request tells whether a newer one exists) and used as it is when
  offline. `TITANIA_REDIST_URL_<ID>_<X64|X86>` and `TITANIA_REDIST_SHA256_<ID>_<ARCH>` replace URL and
  pin (`-` drops the pin of an overridden URL only; every override is logged); `TITANIA_VCREDIST_TEST_ROOT`
  replaces the roots for the tests' fixtures, only with `TITANIA_TEST_HOOKS=1`. The signer's O and CN
  must equal the entry's signer exactly and its certificate must list code signing in its extended key
  usage; an unpinned entry has a version floor (`min_version`), for a download and a cached file alike. curl runs with `-q` (no `~/.curlrc`),
  `--url`, at most 5 https redirects and the entry's size limit (300 MiB; `webview2` 1 GiB), `file:` only for an overridden URL.
- *Install*: `titania <installer> <args>` in the prefix with `TITANIA_VCREDIST=0`, x64 then x86, run
  from a private copy (`C:\windows\temp\titania-redist.*`) made from one read of the cached file and
  verified again (SHA-256 and signature), so a cache file replaced after its check does not run (the
  copy goes on every exit, a signal included; a killed job's copy is removed by the next install); an
  architecture whose checks already hold at the installer's version is skipped. Success is an exit
  code of 0/3010/1641/1638 and the entry's checks.
- *State*: `<prefix>/<state_stem>.state` records pending/installed/failed with attempts and the reason,
  `<state_stem>.log` the job's output; flock on `<prefix>/vcredist.lock` serialises all installs of a
  prefix (installers do not run side by side). A failed automatic install is retried after a day, five
  attempts at most.
- *When*: `titania --install-redist ID[,ID...]|all [prefix]` in the foreground (`--list-redist` shows ids
  and state); entries with `new_prefix` once per new prefix (no registry hive yet) from `prefix_init`, as
  a detached job (`titania --vcredist-job PREFIX [ID]`, double fork, its own session; the program does
  not wait); entries with `triggers` when the loader misses one of their DLLs (`tt_redist_dll_missing`).
  `TITANIA_VCREDIST=0` turns everything automatic off.

The VC++ 2015-2022 runtime is the entry `vc2015` (`new_prefix`; `titania --install-vcredist [prefix]`,
`vcredist.state`, `vcredist.log` and `TITANIA_VCREDIST_URL_X64/_X86` are its names from before the
table): `aka.ms/vs/17/release/vc_redist.{x64,x86}.exe`, signed under Microsoft Root Certificate
Authority 2011, run as `vc_redist.<arch>.exe /install /quiet /norestart /log
C:\windows\temp\vcredist_<arch>.log`, a WiX Burn bundle (32-bit, so the 32-bit runtime is needed) that
caches itself in `C:\ProgramData\Package Cache`, registers the bundle and runs its Windows Installer
packages through Titania's `msi.dll`. Its checks are
`HKLM\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\{x64,x86}` with `Installed`=1 and the DLLs in
`system32` and `SysWOW64`. Without it (offline, no curl, refused signature) programs keep using the
builtins. A 32-bit installer writes its `Software` keys to the registry's 32-bit view (`WOW6432Node`,
as on Windows), so the registry checks look in both views.

The older VC++ runtimes are entries of the same table, installed when a program asks for one of their
DLLs (`triggers`), x64 and x86. Their installers no longer change, so each is pinned by SHA-256.

| id | runtime | installer and silent switches | signed under | checks |
|---|---|---|---|---|
| `vc2005` | 2005 SP1 MFC security update, 8.0.50727.6195 | IExpress + MSI: `/q:a /c:"msiexec /i vcredist.msi /qn"` | Root 2011 | `Microsoft.VC80.CRT` and `.MFC` in `winsxs` |
| `vc2008` | 2008 SP1 MFC security update, 9.0.30729.6161 | SFX + `install.exe` + MSI: `/q` | Root 2011 | `Microsoft.VC90.CRT` and `.MFC` in `winsxs` |
| `vc2010` | 2010 SP1, 10.0.40219.1 (the installer is the MFC security update: its `.msp` (KB2565063) takes MFC/ATL to .325) | VS setup engine: `/q /norestart` | Root 2011 | `10.0\VC\VCRedist\<arch>` `Installed`=1, msvcr100/msvcp100/mfc100 |
| `vc2012` | 2012 Update 4, 11.0.61030 | Burn: `/install /quiet /norestart /log` | Microsoft Root Certificate Authority (2001), SHA-1 chain | `11.0\VC\Runtimes\<arch>`, msvcr110/msvcp110/mfc110 |
| `vc2013` | 2013 Update 5, 12.0.40664 | Burn: the same | Root 2001 | `12.0\VC\Runtimes\<arch>`, msvcr120/msvcp120/mfc120 |
| `dotnet48` | .NET Framework 4.8 (4.8.03761) | the offline installer (`NDP48-x86-x64-AllOS-ENU.exe`) only unpacks (`/x:%DIR% /q`); its `netfx_Full_x64.msi` (+ `netfx_Full.mzz`), signature-checked like the installer, is installed with `/qn /norestart` | Root 2011 | `NDP\v4\Full` `Install`=1, `mscoreei.dll` and `clr.dll` in `Framework64` and `Framework\v4.0.30319` |

The five VC++ runtimes were installed from Microsoft's files in a sandbox (x64 and x86). What they needed from the
base layer: Authenticode of `.msi` and `.cab` payloads and chains to Microsoft's roots (Burn 3.7, the
2010 setup engine), LZX cabinets (2005, 2008, 2010), `MsiPublishAssemblies` and side-by-side binding
(2005, 2008), an export directory in the 32-bit builtin ntdll (the 2008 x86 `install.exe`).

The DirectX End-User Runtime (June 2010, the last one) is the entry `directx`:
`download.microsoft.com/.../directx_Jun2010_redist.exe`, 96 MB, re-signed by Microsoft in 2025 (SHA-2,
Root 2011; the pin is that file, not the 2010 one other tools know). It is a 32-bit WEXTRACT archive
whose `RUNPROGRAM` is `<None>`: `/Q /C:"cmd"` alone opens the folder dialog, so it runs as
`/Q /T:C:\windows\temp\redist-directx /C` and then `DXSETUP.exe /silent` from there (`tmpdir`, `then`).
DXSETUP (dsetup32, dxupdate) runs once for both architectures (`all_archs`): it checks each component
cabinet's Authenticode signature (wintrust), unpacks it with `SetupIterateCabinet`, installs the x86
INFs' `x64_Install` sections (`DirectX_SysWOW64 = 10,SysWOW64`) with `SetupInstallFromInfSection`, runs
each x64 cabinet's 64-bit `infinst.exe`, and registers XAudio2/XACT with `regsvr32.exe` (64-bit, with
WOW64 redirection turned off) and in process (32-bit, where `%11%` is `SysWOW64`). It needed from the
base layer: setupapi's INF engine (§10a), `SetupDiSetDeviceRegistryProperty`, advpack (`IsNTAdmin`),
sfc, `regsvr32.exe` and WOW64 file-system redirection (§3). Checks: the June 2010 FileVersions of
`d3dx9_43`, `d3dx10_43`, `d3dx11_43`, `d3dcompiler_43` (9.29.952.3111), `xaudio2_7` and `xactengine3_7`
(9.29.1962.0) in `system32` and `SysWOW64`; `HKLM\SOFTWARE\Microsoft\DirectX` `Version` is
`4.09.00.0904` afterwards, as on Windows. A full install takes about ten seconds.

Its triggers are the D3DX names (`d3dx9_*`, `d3dx10*`, `d3dx11_*`, `d3dcsx_42/43`), `d3dcompiler_33`
to `_43`, XACT (`xactengine2_*`, `xactengine3_*`), XAudio2 2.0-2.7, X3DAudio 1.0-1.7 and XAPOFX 1.0-1.5;
not the names Windows itself has (`d3dcompiler_47`, `xaudio2_8/9`, `x3daudio1_8`, `xinput1_4`,
`xinput9_1_0`). How the installed DLLs and Titania's builtins share the names:
- `d3dx9/10/11_*`, `d3dcsx`, `xactengine*`: no builtin; Microsoft's DLL, or Wine's PE copy of a system
  Wine as the last fallback. That copy no longer hides the name from the trigger: the install runs
  first (in the foreground, as there is no builtin) and Wine's copy serves only if it fails.
- `d3dcompiler_33..43`, `x3daudio1_*`, `xapofx1_*`: the installed DLL wins over the builtin (which
  serves until the background install is done).
- XAudio2 2.0-2.7 (COM, `CLSID_XAudio2`): Windows 10 has these only from the redistributable, so
  Microsoft's DLL wins in 32-bit processes (the builtin class factory hands over to it, and
  `CoCreateInstance` finds the `InprocServer32` the setup registered). Microsoft's 64-bit `xaudio2_7`
  keeps heap pointers in 43 bits in its lock-free lists (Windows 7's 8 TB user space); Titania's
  64-bit allocations lie above 8 TB and it crashes at its first voice list, so 64-bit processes get the
  builtin for `xaudio2_0`..`xaudio2_7` (`TITANIA_DLLOVERRIDES=xaudio2_7=n` still forces the file).
- XInput 1.1-1.3 stay builtin-only and are no trigger: Microsoft's `xinput1_3` talks to the XUSB
  kernel driver through `DeviceIoControl` on `\\.\` device paths Titania does not emulate; the
  builtin reads the pads through Titania's input layer (§13) for every XInput name.
`tests/redist_dx_native.sh` installs the real package (from the cache or `TITANIA_TEST_DIRECTX_REDIST`,
never the network) and runs `tests/redist_dx.c` on it: D3DX math and `D3DCompile` on Microsoft's
`d3dx9_43`/`d3dcompiler_43` in both architectures, XAudio2 2.7 on Microsoft's `xaudio2_7` in 32-bit.

MSXML 4.0 SP3 is the entry `msxml4`: Microsoft's last package of it, the MS13-002 security update
`msxml4-KB2758694-enu.exe` (download.microsoft.com, pinned SHA-256, Microsoft Root Certificate Authority 2001), a
whole Windows Installer product (4.30.2117.0) behind Microsoft's cabinet stub, which runs `msiexec /i msxml.msi /l*v
%SYSTEMROOT%\msxml4-KB2758694-enu.LOG` with the entry's `/qn /norestart`. There never was a 64-bit MSXML 4: the entry
has only an x86 source; it puts `msxml4.dll`/`msxml4r.dll` into `SysWOW64`, the `Microsoft.MSXML2` assemblies into
`winsxs` and the classes into the registry. Triggers: an import or `LoadLibrary` of `msxml4`, `CoCreateInstance` of one
of its CLSIDs, `CLSIDFromProgID` of an `Msxml2.*.4.0` ProgID the builtins do not have; a 64-bit program starts nothing
(the install would not help it) and keeps the builtin `DOMDocument40` (`src/msxml.cpp`). Once installed, a 32-bit
program's `DOMDocument40` is Microsoft's, from the next start on: a process the builtin served keeps the builtin (objects of
the two implementations would otherwise meet), and a 64-bit program never tries the 32-bit server. A program file loaded
with `LoadLibrary` is mapped as on Windows: no entry point, imports or TLS (decided once at load).

MSXML 6.0 has no entry. Windows Vista and later ship it as an operating system component (`system32\msxml6.dll`,
6.30), and Microsoft never offered a redistributable for them: the 6.0 SP1 packages (`msxml6_x64.msi`/`_x86.msi`) are
gone from Microsoft's servers, and the only ones still served, the 6.0 SP2 security update KB2758696 for Windows XP and
Server 2003, end at their first action (`SkipInstallCA`, "This package is not supported on this operating system")
on any `VersionNT > 502`, so also on the Windows 10 Titania reports. MSXML 6.0 is Titania's builtin.

**.NET Framework** (`dotnet48`, `src/mscoree.cpp`). On the Windows Titania reports (10.0.19045) the
framework is part of the OS: the offline installer's chainer (`ParameterInfo.xml`) answers "already
installed" for Windows 10 above build 17763, and its Windows 8-10 packages are servicing-stack `.cab`s.
The entry therefore uses the installer only to unpack (`/x:C:\windows\temp\redist-dotnet48 /q`,
`tmpdir`), the unpacked package and cabinet (`then_verify`) pass the installer's signature check, and
`then` installs the Windows Installer package the chainer applies on Windows 7 (with the entry's log
option, `then_log`); the directory is removed. The shim `mscoree.dll` is an OS file on Vista and later and in no redistributable;
Titania's builtin is a set of tail jumps to the same exports of the installed `mscoreei.dll`
(`Framework64`, or `Framework` in the 32-bit runtime, `\v4.0.30319`), present only while the framework is
installed (`builtin_group`), so that before the install `mscoree.dll` is a missing DLL that triggers it;
a native `mscoree.dll` still wins. The registry gets the shim's `.NETFramework\InstallRoot`. A .NET
executable (CLR header, mapped without entry point) starts in `mscoree!_CorExeMain` like on Windows; at
that point the missing framework is installed in the foreground (bounded as above). IL-only AnyCPU images
run 64-bit (the 32-bit runtime hands them over), 32-bit-required/prefer-32-bit or mixed images 32-bit.
`system32\mscoree.dll` and `SysWOW64\mscoree.dll` are stub files with a version resource (the
framework's NGEN custom action checks it), never mapped as code: the loader serves the builtin for them.
The package mixes x86 and x64 DLL custom actions: the other architecture's run in `msiexec`'s custom action
server (`src/msi_remote.cpp`). Status (real installer, sandboxed): the install takes about 45 s; NGEN's
custom actions fail (`CO_E_OBJNOTCONNECTED`, the framework runs without native images, everything is
jitted), `lodctr.exe` and `mofcomp.exe` are missing (performance counters, WMI: not needed to run). Hello
world starts in about 110 ms (both architectures); console, globalization, `System.Security.Cryptography`
(SHA-2, AES, CNG, RSA), sockets, file IO and WinForms (with Wine's PE `gdiplus.dll`) run on x64 and x86.
Open: `HttpListener` (needs the http.sys request queue: `HttpCreateServerSession` and the rest of
`httpapi`), the 64-bit `csc.exe /platform:x86` (`CS1577`, the 32-bit `csc.exe` works), .NET 3.5 SP1
(`dotnetfx35.exe`: its packages are RTM `.msi`s plus `.msp` patches, which Titania's `msiexec` cannot apply
yet; on Windows 8 and later it is a Windows feature from Windows Update) is no entry.

.NET assemblies that a Windows Installer package registers in the global assembly cache (`MsiAssembly`
Attributes 0, as the XNA Framework 4.0's) go there: `C:\Windows\Microsoft.NET\assembly\GAC_<32|64|MSIL>`
for runtime 4, `C:\Windows\assembly\GAC_*` for older runtimes (`src/msi_package.cpp`, `net_assembly`).

The trigger is the loader (`tt_load_library`): a DLL name that no search directory has and that an entry
lists calls `tt_redist_dll_missing`, once per process and entry. Where a builtin serves the name
(`msvcr100`) the program continues on it and the install is a background job, as for new prefixes.
Where there is none (`msvcp100`, `mfc100`) and the program is starting (its static imports, under
the loader lock) the install runs right there, in the foreground with its progress on stderr, and the
loader searches again; it waits 120 s at most, including the wait for another install of the prefix,
then the install goes on in the background (`SIGUSR1`: its output to the log, its own session) and the
program does not start this time. Ctrl-C ends the foreground install together with the installer it
runs. A running program's `LoadLibrary` of such a DLL never waits: the install starts in the
background and the load fails with `ERROR_MOD_NOT_FOUND`, as on Windows; a later load finds the DLL.
Only bare names count (a full path that does not exist is a missing file). `resolve_imports` looks for
such an import before it loads any, so that a program importing `msvcr100` and `msvcp100` gets both
from the install instead of the builtin for the first; when a builtin of the same runtime was loaded
before (an import of a dependent DLL), a line says that this run mixes the two. A failed install is
reported with its reason and the retry command, and not attempted again before a day has passed.

Other vendors' redistributables are rows of the same table with their own signer and root. An installer whose
URL ends in `.msi` is cached and copied as `<stem>.<arch>.msi` and runs as `titania <file>.msi ARGS`, i.e.
`msiexec /i` (`args` `/qn /norestart`, `log_opt` `/l*v`); `CHK_PATH` checks a file anywhere below `C:\`; `needs`
names entries that must be installed first (the install is refused with their retry command, not chained:
it would wait for the prefix lock the install holds).

| id | what | source and signature | checks, triggers |
|---|---|---|---|
| `physx` | NVIDIA PhysX System Software 9.14.0702: PhysXLoader 2.8.4.9 and the engines 2.7.1-2.8.4 (PhysX 2.x games) | `us.download.nvidia.com/Windows/9.14.0702/PhysX-9.14.0702-SystemSoftware.msi`, pinned; NVIDIA Corporation under VeriSign Class 3 Public Primary CA - G5 (compiled in from Microsoft's root list) | `Program Files (x86)\NVIDIA Corporation\PhysX\Common\PhysXLoader{,64}.dll`; `physxloader`, `physxdevice`, `physxupdateloader` (and their `64` names) |
| `physxlegacy` | PhysX System Software Legacy 9.13.0604: the AGEIA engines 2.3.1-2.8.0 | `.../9.13.0604/PhysX-9.13.0604-SystemSoftware-Legacy.msi`, pinned; the same signer and root | on request only |
| `xna40` | Microsoft XNA Framework Redistributable 4.0 (4.0.20823.0) | `download.microsoft.com/.../xnafx40_redist.msi`, pinned; Root 2011 | `Software\Microsoft\XNA\Framework\v4.0` `Installed`=1; on request; `needs` `dotnet48` |
| `webview2` | Microsoft Edge WebView2 Runtime (Evergreen), x64 (serves 32-bit hosts too) | `go.microsoft.com/fwlink/?linkid=2124701` (the standalone EdgeUpdate installer, unpinned: re-checked against where the link leads after a week, EdgeUpdate 1.3.300 or newer and below 1.4, ProductName `Microsoft Edge Update`, OriginalFilename `MicrosoftEdgeUpdateSetup.exe`; waits for a program's own `MicrosoftEdge*` installer running in the prefix); Root 2011 | `EdgeUpdate\Clients\{F3017226-...}` `pv` and `ClientState\{F3017226-...}` (32-bit view, `CHK_REGSZ`/`CHK_KEY`); key trigger: WebView2Loader opening `ClientState\{F3017226-...}` |

PhysX 9.14 is the last System Software that is a Windows Installer package (later ones, up to 9.23.1019, use
NVIDIA's own installer with its services); both packages are one 32-bit package with the 32- and 64-bit loaders
(their custom actions are 32-bit: the 32-bit runtime is needed). They install into Program Files and add
`...\PhysX\Common` to the system `Path` (Environment table), which is how games find `PhysXLoader.dll`. A
process started from Linux takes its environment from the registry as a logon does on Windows
(`tt_registry_environment`, `src/process.cpp`): the values of `HKLM\...\Session Manager\Environment`, overlaid
by those of `HKCU\Environment` (Path: the system's followed by the user's), per key the `REG_SZ` values before the
`REG_EXPAND_SZ` ones, which are expanded against what is known by then; values longer than 32767 characters and
names with `=` are skipped. Path directories are appended to `PATH`; other variables are set when the host and
Titania's defaults did not set them. A program whose import started a foreground install, and a process that
misses a trigger DLL of an installed entry (its environment is older than the install: a launcher started
before it), read the registry's Path again, once per entry, and the loader searches again; only PATH changes
then, under the environment lock. The read costs about 2 ms at start (5 ms with a 2 MB `system.reg`), almost
all of it the registry's load, which a program that uses the registry pays anyway. `--install-redist all` leaves
out an entry whose `needs` this Titania cannot install (one line, no state) and installs what an entry needs
before it. XNA 4.0's package refuses to install without the .NET Framework 4 (it publishes its
assemblies into the GAC and runs DirectX setup from a custom action), so it waits for the .NET entry.

WebView2's standalone installer (`MicrosoftEdgeWebView2RuntimeInstallerX64.exe /silent /install`, 32-bit) installs
EdgeUpdate, whose `/handoff` installs the x64 runtime per machine (Chromium's setup, into
`Program Files (x86)\Microsoft\EdgeWebView\Application\<version>`) and writes the keys WebView2Loader reads, in the
32-bit view. EdgeUpdate's service and scheduled tasks are registered but do not run (no Task Scheduler COM, services
that are not started): no automatic updates; `titania --install-redist webview2` after the weekly re-check brings a
newer runtime. Its link names no checksum: the cache keeps where the link led (`final=` in the `.meta` file) and a
re-check that leads to the same URL keeps the cached file. `key_triggers` are registry keys whose absence starts the
install as a trigger DLL does: `open_key` in `src/registry.cpp` calls `tt_redist_key_missing` (outside the registry
lock) when a key a program opened is not there; it compares the last path component's length and bytes first, so
other keys cost almost nothing. The program sees no runtime this time (as on Windows); the background install takes
about 40 s (1 GB unpacked). `pe_version` reads `RT_VERSION` through the resource directory (the installer keeps it
behind a 280 MiB payload).

Not entries, and why:
- OpenAL (`oalinst.exe` 2.0.7.0, signed by Creative Labs under VeriSign's 1996 Class 3 root): the only download
  left is `www.openal.org/downloads/oalinst.zip`, a zip on a community-run site (icculus.org), not a Creative
  server; Creative's own pages are gone.
- Microsoft's core fonts for the web (Arial, Times New Roman, Courier New, Verdana, Georgia, Trebuchet MS, Comic
  Sans MS, Impact, Webdings, Andale Mono): Microsoft withdrew them in 2002 and no Microsoft server has them (nor the
  PowerPoint Viewer or the euro font update that carried them); the copies left are third-party mirrors. Titania
  uses the host's fonts instead (GDI text, §8, `src/gdi_text.cpp`): a family installed under the Windows name (Arch's `ttf-ms-fonts`
  from the AUR installs the originals) is used as it is, else a metric-compatible one (Liberation or the
  ChromeOS fonts for Arial, Times New Roman and Courier New, Gelasio for Georgia, DejaVu Sans for Verdana and
  Tahoma; `ttf-liberation` is an optional dependency of the package), else fontconfig's alias for the name
  (Andale Mono to monospace) or the generic family of the LOGFONT. EnumFontFamilies reports the Windows core
  fonts under their own names with the face that CreateFont realizes for them. Webdings has no free
  substitute: its symbols need the original.

The builtin msvcp140 (x86-64; `src/msvcp*.cpp`, with msvcp140_1, msvcp140_atomic_wait and
msvcp140_codecvt_ids) covers the STL's exception throwers, `exception_ptr`, error categories, the C
threads layer under `std::mutex`/`condition_variable`/`thread`, locales and facets, and iostreams.
The headers inline much of this, so every object has Microsoft's layout: `_Locimp`'s facet vector,
`ctype`'s table, the streams' vbtables and vtordisp fields, and MSVC's hidden "construct the virtual
base" constructor argument. Exceptions it throws (`std::length_error`, `ios_base::failure`, ...) carry
MSVC RTTI built at first use relative to Titania's ELF image. Builtin frames have no unwind data, so
a throwing export is an assembly entry that raises with its caller's context; exports that throw only
sometimes run behind generated guard stubs that raise after the call returns. Only the "C" locale
exists. `tests/msvcp.cpp` is compiled by clang for `x86_64-pc-windows-msvc` against declarations
modelled on Microsoft's headers, so decorated names, vtable order and layouts come from the compiler.

## 10a. setupapi INF engine (`src/setupapi_inf.cpp`), advpack and sfc (`src/advpack.cpp`)

- **INF files**: the parser follows Windows' grammar (sections merge by name; `key = f1, f2` or bare
  fields, a lone field being its own key; quotes with `""`; `;` comments; `\` continues a line;
  511-character fields; ANSI, UTF-8 with BOM and UTF-16 files) and the error codes and lines of
  `SetupOpenInfFile` (`ERROR_EXPECTED_SECTION_NAME`, `ERROR_BAD_SECTION_NAME_LINE`,
  `ERROR_SECTION_NAME_TOO_LONG`, `ERROR_WRONG_INF_STYLE` for a file without a Windows 4 signature).
  Values substitute `%strkey%` from `[Strings]` of any appended file, `%%`, and directory ids (`%10%`,
  `%11%`, `%1%` the INF's directory, CSIDL ids, user ids from `SetupSetDirectoryId`). The query API
  (`SetupFindFirstLine`/`NextLine`/`NextMatchLine`, `SetupGetLineText`, `SetupGet{String,Int,MultiSz,
  Binary}Field`, `SetupGetLineCount`/`ByIndex`, `SetupEnumInfSections`, `SetupOpenAppendInfFile`
  with `LayoutFile`, `SetupGetInfInformation` and `SetupQueryInf{File,Version}Information`). Handles
  are checked: a bad HINF or queue is `ERROR_INVALID_HANDLE` instead of a crash.
- **File queues**: copy/delete/rename operations (by hand, from INF sections, `SetupQueueDefaultCopy`
  via `[SourceDisksFiles]`/`[SourceDisksNames]` with `.amd64`/`.x86` decoration) committed with the
  `SPFILENOTIFY_*` protocol (`NEEDMEDIA` once per medium, `COPYERROR`/`DELETEERROR`/`RENAMEERROR`,
  `ENDQUEUE` always); a source file that is not on disk comes from the cabinet its medium's tag file
  names; `SP_COPY_NOOVERWRITE`, `REPLACEONLY`, `NEWER_OR_SAME`/`NEWER_ONLY` (FileVersion),
  `DELETESOURCE`. A `CopyFiles` line's flags field holds `COPYFLG_*` values, translated bit by bit
  (`NO_OVERWRITE`, `REPLACEONLY`, `OVERWRITE_OLDER_ONLY`, `NO_VERSION_DIALOG`, `NOVERSIONCHECK`; the
  prompt/reboot/in-use/protection/decompression flags change nothing), never ORed into `SP_COPY_*`.
  A/W callbacks are bridged.
- **Titania safety rule**: the queue engine writes, renames and deletes only inside the prefix's
  `drive_c` (resolved with symbolic links followed); anything else, `Z:` (the host's `/`) included,
  fails with `ERROR_ACCESS_DENIED` through the queue's error callback, as a sandbox would. An
  INF-driven copy never deletes its source (the installer's medium is often a host directory), even
  when the caller's copy style says `SP_COPY_DELETESOURCE`; `SetupQueueCopy`'s own
  `SP_COPY_DELETESOURCE` and `SetupCopyOEMInf`'s delete only inside `drive_c`. A `DelReg` line with
  a root and no subkey deletes no key (on Windows it would try the root itself); a value named on
  it goes from the root. Hostile input stays bounded: only regular files up to 64 MB open as INFs,
  section and string lookups are hashed, directory ids are parsed without overflow, and the OS
  component strings are cut to their fixed arrays. The default callback does everything and ends the queue
  at an error (no dialog: installs run unattended); a file missing for `DelFiles` is skipped.
- **`SetupInstallFromInfSection`**: `CopyFiles` (sections and `@file`), `DelFiles`, `RenFiles` into
  `[DestinationDirs]`, `DelReg` then `AddReg` (the `FLG_ADDREG_*` types and flags, `HKR` = the
  caller's key), `RegisterDlls`/`UnregisterDlls` (`DllRegisterServer`, `DllInstall`; reported to a
  `SPINST_REGISTERCALLBACKAWARE` callback). `UpdateInis`, `BitReg`, `ProfileItems` and the like are
  logged and skipped.
- `SetupIterateCabinet` (src/cab.cpp, Windows' order of errors), `SetupCopyOEMInf` (`%windir%\inf\oem<n>
  .inf`, an identical file reused, the catalog into `catroot`), `SetupRegisterOsComponent` and its query
  and removal (the exception-package registry under `HKLM\SYSTEM\...\Setup\Exception Components`),
  and `SetupDiSetDeviceRegistryProperty` (src/devenum.cpp: the writable SPDRP properties, kept per
  device for the process; administrators only).
- advpack: `IsNTAdmin` (membership in Administrators through `CheckTokenMembership`, so a UAC-filtered
  token is not), `NeedRebootInit`/`NeedReboot` (never), `GetVersionFromFile(Ex)`. sfc:
  `SfcIsFileProtected`/`SfcIsKeyProtected` say "not protected" (Titania has no Resource Protection).
- Not yet: device installs (`SetupDiInstallDevice`, class installers), `SetupScanFileQueue`, disk-space
  lists, `InstallHinfSection`, INF signature checks against catalogs.

## 10. Registry (`src/registry.cpp`)

Two hives, `$PREFIX/system.reg` (HKLM, HKU) and `$PREFIX/user.reg` (HKCU), in a small text
format (`TITANIA REGISTRY 1 <epoch>`; `[escaped\\path] filetime` key lines, `"name"=sz:/expand:/
dword:/hex(type):` value lines). The tree lives in memory, keyed by lowercase UTF-16. The files are
snapshots: every change goes at once into a change log next to them (`system.reg.log`, one text
record per change, appended under `flock("<hive>.lock")`), and the other processes of the prefix
apply the log's new records on their next registry call. A counter per hive in the mmapped
`registry.gen` tells them that the log grew, so a read that finds nothing new costs one atomic
load; a writer applies the others' records before appending its own, so all processes see one
order and no update is lost. RegNotifyChangeKeyValue sees other processes' changes through a
native thread waiting on a futex word in the same page. A log over 1 MiB, and the changes left at
process exit, are folded into a new snapshot (temp file + rename) with the next epoch; a log whose
epoch is older than its snapshot (a crash between the two renames) is ignored. Volatile keys
(`REG_OPTION_VOLATILE`, `HKLM\HARDWARE`) never reach a snapshot: they stay in the log, which
records the boot it belongs to, so they are gone after a reboot.
`HKCR` is `HKLM\Software\Classes`, `HKCU` is `HKU\.Default`; sign-extended predefined
handles (`0xFFFFFFFF80000002`, as 64-bit code passes them) are normalised.
**WOW64 views** as on Windows 7 and later: a 32-bit process sees `HKLM\Software` through
`Software\Wow6432Node`, except the keys Microsoft lists as shared (Policies, Clients, Fonts,
FontSubstitutes, Image File Execution Options, SystemCertificates, ...); `Software\Classes` is shared
except `CLSID`, `Interface`, `DirectShow`, `Media Type` and `MediaFoundation`, which a 32-bit process
finds in `Classes\Wow6432Node` (HKLM and `HKCU\Software\Classes`). `KEY_WOW64_32KEY`/`64KEY` pick
the view in every open, create and delete (`RegOpenKeyEx`, `RegCreateKeyEx`, `RegDeleteKeyEx`,
`RegGetValue`'s `RRF_SUBKEY_WOW64*`, and `NtOpenKey`/`NtCreateKey` in 32-bit processes only: a 64-bit
process's kernel ignores them, as on Windows); a handle keeps its view, and an open
without a flag uses its parent handle's. The redirection works on the key's full path, like the
kernel's: a relative open below a 64-bit handle is redirected too, an explicit `Wow6432Node` is the
32-bit key in every view (and the shared key, for a shared one, in the 32-bit view), and the 64-bit
view is the tree as stored apart from the link `HKLM\Software\Wow6432Node\Classes` ->
`Software\Classes\Wow6432Node` (the 32-bit view shows that key as the shared Classes), so 64-bit
processes pay almost nothing for it. Both views are seeded where Windows
has both (Windows NT `CurrentVersion`, the program folders, with Program Files (x86) for 32-bit
programs, DirectX, MMCSS, the common shell folders); `MachineGuid` is 64-bit only, as on Windows.
A prefix from before the views (one view: 32-bit programs wrote into the 64-bit one) is migrated once
(`HKLM\Software\Titania` `Wow64Views`): its `HKLM\Software` keys, apart from the shared ones,
Windows Installer's own data and Titania's, and the redirected Classes keys are copied into the 32-bit
view where it lacks them, as are keys stored under `Software\Wow6432Node\Classes` (into
`Classes\Wow6432Node`); nothing is deleted or overwritten. Not modelled: the shared keys under `Wow6432Node` are not listed by `RegEnumKey` in the 32-bit view unless they exist
there. Windows Installer keeps its own data (`Installer\UserData`, products, features) in the 64-bit
view from both architectures, writes a 32-bit package's Uninstall key and every component's Registry
rows in the component's view (`msidbComponentAttributes64bit`), and searches `RegLocator` in the view
`msidbLocatorType64bit` names; avrt reads the MMCSS tasks in the 64-bit view, as the service does. The hive is
seeded with what games and launchers probe: Windows 10 22H2 `CurrentVersion` (build 19045),
`HARDWARE\DESCRIPTION\System\CentralProcessor` from `/proc/cpuinfo` (volatile, rebuilt
every start), `DirectX\Version`, `Cryptography\MachineGuid`, and Control Panel defaults.
The complete `Reg*` A/W API is exported, including `RegGetValue` type filtering and
`RegNotifyChangeKeyValue` (one-shot, filters and subtrees, changes of any process). Hive files of
their own (`RegSaveKey`, `RegRestoreKey`, `RegLoadKey`, `RegLoadAppKey`, `RegReplaceKey`, and
`NtSaveKey`/`NtLoadKey`) use the same text format; a loaded hive is written back to its file
after each change and at unload.

### Windows Installer (`src/msi_*.cpp`, `src/cab.cpp`, `src/cabinet.cpp`)

`msi.dll` reads and writes installer databases itself: OLE compound files (v3/v4 read, v3
written), the string pool, column-major table streams, `_Tables`/`_Columns`/`_Streams`, summary
information, and an SQL engine (joins with hash indexes, `DISTINCT`, `ORDER BY`, parameters,
`INSERT`/`UPDATE`/`DELETE`/`CREATE`/`ALTER`/`DROP`, temporary rows and tables). Packages get
the Property table, system properties (Windows 10 values: `VersionNT` 603, 64-bit folders) and
the command line; the condition language and formatted strings follow Windows (Wine's tests as
reference). `InstallExecuteSequence` runs with the standard actions real packages use (AppSearch,
LaunchConditions, FindRelatedProducts, costing, files from embedded/external cabinets or the
source tree with Windows' versioning rules, registry, environment, INI, fonts, shortcuts through
`CLSID_ShellLink`, folders, RemoveExistingProducts, registration). System-changing actions
queue operations on a script that runs at `InstallFinalize`, interleaved with deferred custom
actions (no rollback). Custom actions: DLL (Binary table or installed file, `msi.dll` ordinals
resolve), EXE (four source kinds), set property/directory, error; scripts fail clearly. A package
whose Binary-table DLL custom actions are all of the other architecture (WiX's x86 CAs under the
64-bit msiexec) is handed to that architecture's msiexec. The standard actions run with WOW64
file-system redirection off, as Windows Installer's 64-bit service does (`SystemFolder` is already
`SysWOW64`; WiX Burn installs x64 packages with msi.dll in its 32-bit process); custom actions get
the redirection state the calling thread had when the install started, and the hand-over from a
32-bit process starts the real (64-bit) `system32\msiexec.exe`, never the redirected one. The
verbose log names the installing process's image (`Calling process:`). Products register in the Windows layout
(`Classes\Installer\Products`, `UserData\<SID>\Products\...\InstallProperties`, `Uninstall`,
`UpgradeCodes`, component clients) with the package cached in `C:\windows\Installer`.
Transforms (`src/msi_patch.cpp`): `MsiDatabaseApplyTransform` and `TRANSFORMS` (files, `:substorages`,
validated against the product code/language/version/upgrade code, cached in `C:\windows\Installer\{ProductCode}`
and applied again in maintenance). Patches (`.msp`): `PATCH=`, `MsiApplyPatch`, `MsiApplyMultiplePatches`,
`msiexec /p /update /uninstall`; the patch's transforms change the product's database in memory (the cached
package stays as installed), its cabinets are read from the patch, its files are numbered after those already in
the database and a taken media `DiskId` moves on (patches from one base number alike); patches are applied in
`MsiPatchSequence` order (registered and new together; a later patch with `SupersedeEarlier` supersedes, a patch
without `MsiPatchSequence` obsoletes the codes in its RevisionNumber: state 2/4, registered, not applied), cached
and registered (`Products\..\Patches`, `UserData\..\Patches`), applied again in maintenance and by
`MsiOpenPackage`, removed with `MsiRemovePatches`/`MSIPATCHREMOVE` (`AllowRemoval`: the files it changed are
written back whatever their version, its own files and components go) or with the product. A broken transform
fails as a whole (`ERROR_INSTALL_TRANSFORM_FAILURE`, in a patch `ERROR_PATCH_PACKAGE_INVALID`). Binary-delta file patches (Patch table, PA19/PA30) fail with `ERROR_PATCH_PACKAGE_UNSUPPORTED`.
`msiexec.exe` (like `netsh.exe`, `hostopen.exe` and `regsvr32.exe`, `src/regsvr32.cpp`: `/s /u /n
/i[:cmdline]` with Windows' exit codes) is a builtin program (`src/builtin_programs.cpp`): each prefix has code-less stub PEs
in `system32` (PE32+) and `SysWOW64` (PE32) whose DOS stub names the builtin entry point, so
CreateProcess, ShellExecute and existence checks find it; `titania foo.msi` and `--open` run it.
`MsiPublishAssemblies`/`MsiUnpublishAssemblies` publish global Win32 side-by-side assemblies
(`MsiAssembly` with Attributes 1 and no `File_Application`, identity from `MsiAssemblyName`): the
files in `C:\Windows\WinSxS\<key>\`, the manifest as `WinSxS\Manifests\<key>.manifest`, publisher
policies (`win32-policy`) likewise, where the loader's side-by-side binding (§3) finds them. A
component directory that is already named as WinSxS names it (the VC++ 2005/2008 "uplevel"
components) keeps that name; otherwise the files move into `<arch>_<name>_<token>_<version>_<lang>_`
plus a hash of Titania's own.
UI: silent and basic only (no dialog tables); transforms, patches (`.msp`, the `PATCH` property),
advertisement and a custom-action server for mixed-architecture packages are open. `cabinet.dll`
has FDI on the same cabinet reader: stored, MSZIP (zlib) and LZX folders (`src/lzx.cpp`: verbatim,
aligned-offset and uncompressed blocks, E8 translation; the cabinets of older Microsoft installers).

WinVerifyTrust (`src/crypt_msg.cpp`) checks the Authenticode signature of PE images, of installer
packages (the PKCS#7 in the `\5DigitalSignature` stream over all streams and storage CLSIDs in name
order, with the metadata hash of `\5MsiDigitalSignatureEx` first when present) and of cabinets (the
20 reserved header bytes point at the appended PKCS#7): bootstrappers verify their payloads before
they run them. The Root store holds Microsoft's root certificates (1997, 2001, 2010, 2011;
`src/ms_roots.h`) next to the host's CA bundle, as every Windows does, so those chains are complete.
The rest of the Microsoft Root Program comes in as on Windows, through automatic root update
(`src/crypt_chain.cpp`): `src/authroot_ctl.h` is generated from Microsoft's signed `authroot.stl` and
`disallowedcert.stl` (`gen/gen_authroot.py` checks the signatures; refresh it now and then), and
`src/authroot_certs.h` holds the certificates of the listed roots that may anchor code signatures or
timestamps (376, from Microsoft's `RootDirUrl`, both thumbprints checked; about 650 KB of the binary), so
offline and sandboxed verification matches an up-to-date Windows. A listed root in hand is installed into
the machine's AuthRoot store with the program's usages; a missing issuer the list names comes from the
compiled-in copies or is fetched by thumbprint from `RootDirUrl` (default `ctldl.windowsupdate.com`; policy
`DisableRootAutoUpdate` turns it off) within one deadline per chain (the URL retrieval timeout, 15 s), at
most two same-host redirects, and with a per-process negative cache. The list stays the authority for a
listed root on every use (outside the Root stores people manage): its usages, its NotBefore cut-off
(certificates issued later are not trusted for the cut-off's usages) and its disable date (the root anchors
only chains judged at a verified timestamp before the date, `CERT_CHAIN_TIMESTAMP_TIME`; WinVerifyTrust
evaluates RFC 3161 and Authenticode countersignature timestamps). Other roots carry the same rules as
context properties. Certificates on the disallowed list (MD5 of the public key) are explicitly distrusted;
MD5 below a third-party program root is weak (`CERT_TRUST_HAS_WEAK_SIGNATURE`) for server authentication,
code signing and time stamping, the latter two not for certificates from before March 2009. For every
format a chain that ends in a self-signed certificate the Root store does not hold is
`CERT_E_UNTRUSTEDROOT` and one whose issuer is in neither the signature nor the stores nor the program (a
partial chain) `CERT_E_CHAINING`, as on Windows; the chain is built for code signing. Signed cabinets
must have Microsoft's reserve layout (`cbCFHeader` 20, `cbCFFolder` and `cbCFData` 0, first field
`00 00 10 00`): those bytes lie outside the digest, and other reserve sizes would move what the
extractor reads.

## 11. Networking (`src/ws2_32.cpp`)

A `SOCKET` is the host file descriptor. Everything Winsock defines differently is translated
at the boundary: address-family numbers inside sockaddrs (`AF_INET6` is 23 on Windows and 10
on Linux), `SOL_SOCKET`/`IPPROTO_IP`/`IPPROTO_IPV6`/`IPPROTO_TCP` option numbers and value
formats (`SO_RCVTIMEO` is a DWORD of milliseconds, `linger` uses `u_short` fields, Linux
reports doubled buffer sizes), `addrinfo` (field order differs), `hostent` (short fields),
`fd_set` (an array of sockets rather than a bitmask; `select` runs on `poll`, so there is
no `FD_SETSIZE` limit), 32-bit `timeval`, `WSAPOLLFD` event bits, `getaddrinfo` flags and
`EAI_*` codes, and `errno` → `WSAE*` (non-blocking `connect` reports `WSAEWOULDBLOCK`, as
on Windows). New IPv6 sockets default to `IPV6_V6ONLY`, matching Windows.
One native reactor thread watches sockets with epoll for overlapped operations (events, IOCP,
completion routines), `AcceptEx`/`ConnectEx`, `WSAEventSelect` and `WSAAsyncSelect`. Both select
kinds share the network-event state (mask, events reported but not yet re-enabled by
`recv`/`send`/`accept`/`connect`, error codes); `WSAAsyncSelect` posts one message per event from the
reactor through the native-thread post path (`tt_post_native`), under the socket lock, so nothing
arrives after a new selection or `closesocket`.
`WSAAsyncGetHostByName`/`ByAddr`, `WSAAsyncGetServByName`/`ByPort` and `WSAAsyncGetProtoByName`/
`ByNumber` look up on a native thread each and copy Windows' `hostent`/`servent`/`protoent` layout
(pointers into the caller's buffer, 32/64-bit) before posting; the copy and `WSACancelAsyncRequest`
share a lock, so a cancelled request never touches the buffer. `getprotobyname` uses Windows'
protocol table, not the host's `/etc/protocols`.
`wsock32` has its own ordinal numbers (`#10`-`#12` are `inet_addr`/`inet_ntoa`/`ioctlsocket`, not
ws2_32's order) and Winsock 1.1 `IPPROTO_IP` option numbers in its `getsockopt`/`setsockopt`; the
rest resolves through the group (ws2_32, mswsock). mswsock carries the NT4 name-service calls
(`EnumProtocols`, `GetTypeByName`/`GetNameByType` on `SVCID_TCP`/`SVCID_UDP` GUIDs from the services
database, `GetAddressByName` as `CSADDR_INFO`) and the BSD extras (`dn_expand`, `rresvport`,
`inet_network`). Blocking hooks answer Winsock 1.1 callers only, as on Windows.

## 12. COM and audio (`include/com.h`, `src/audio.cpp`)

**COM.** Interfaces are C++ abstract classes whose virtual methods are `ms_abi`. With single
inheritance, no virtual destructor and no RTTI, the Itanium vtable has exactly the COM
layout, so a `tt::Com<Impl, IAudioClient3>` object can be handed to PE code directly.
Objects that expose several interfaces use tear-offs instead of multiple inheritance, so no
this-adjusting thunks cross the ABI. Classes register with `TT_COM_CLASS(clsid, factory)`;
`CoCreateInstance`, `CoCreateInstanceEx` and `CoGetClassObject` (a generic `IClassFactory`)
find them.

**Out-of-process COM** (`src/orpc.cpp`, `src/orpc_types.cpp`, `include/orpc.h`). Both ends are always
Titania processes of one prefix and user, so the protocol is Titania's own and architecture-neutral
(32- and 64-bit clients and servers mix). Every exporting process listens on a unix stream socket in
`$XDG_RUNTIME_DIR/titania-<prefix hash>/com/` (without it `$TMPDIR/titania-<uid>/<prefix hash>/com/`;
every level must be a 0700 directory of the user, not a symlink, or out-of-process COM is off; peers
are checked with `SO_PEERCRED`); a calling
thread keeps one connection per server and the server one dispatcher thread per connection, so a call
is one write and one blocking read (about 3 us above a bare socket ping-pong for an MTA object; an STA
object adds the hop to its thread). Interfaces are described by type trees from builtin descriptions
(IClassFactory, IDispatch with by-reference arguments, enumerators, connection points, the shell
interfaces), MIDL proxy/stub DLLs (their `/Oicf` format strings, not their code) or MSFT type
libraries (oleautomation and dual interfaces). Client proxies are generic: every vtable slot is an asm
thunk into one marshaller; stubs build an `ms_abi`/stdcall frame and call the object. STA objects are
called on their thread through the apartment's `OleMainThreadWndClass` window, and a thread waiting for
its own call runs incoming ones (callbacks). Class objects registered for `CLSCTX_LOCAL_SERVER` are
published as `com/class-{CLSID}.<pid>`; activation asks the latest publisher or starts `LocalServer32`
with `-Embedding`. The running object table is published the same way (`com/rot/`), keyed by display
name. `explorer.exe` is a builtin program serving `CLSID_ShellWindows` for the de-elevation path of
Chromium/WebView2 (`IShellDispatch2::ShellExecute` from Explorer's token).

**Tokens and UAC** (`src/security.cpp`). By default programs run as an elevated administrator, like
Proton (launchers, installers and anti-cheat setups expect it). `TITANIA_UAC=1` models UAC as on Windows
for an administrator: programs start with the filtered token (medium integrity, Administrators for deny
only); a `requireAdministrator` or `highestAvailable` manifest, ShellExecute `runas`, and UAC's installer
detection (32-bit, no run level, "setup/install/update" in the name) start a program elevated. In both
modes a child inherits its parent's token unless it is elevated so, Explorer (the de-elevation path
Chromium/WebView2 take) runs filtered, the builtin `msiexec` always runs elevated (the Installer service's
custom actions), and the compatibility layers work per program as on Windows: `HKCU`/`HKLM\Software\
Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers` (value = the program's path) or
`__COMPAT_LAYER` with `RUNASADMIN` elevates; `RUNASINVOKER` keeps a manifest from elevating and, in the
default mode, starts a top-level program with the filtered token. Every request is approved (no consent
UI: one Linux user's processes share no security boundary); CreateProcess elevates too, where Windows
fails with `ERROR_ELEVATION_REQUIRED`.

**MMDevAPI/WASAPI** sits on a small sound-server interface (`src/audio_be.h`) with two
implementations, so everything above it (winmm, XAudio2) is backend-neutral:
- **Native PipeWire** (`src/audio_pw.cpp`, the default): libpipewire-0.3 is loaded with `dlopen`, so
  Titania starts without it. Devices are the registry's Audio/Sink and Audio/Source nodes, the
  defaults come from the `default` metadata, volume and mute are the nodes' Props. Streams ask the
  graph for the WASAPI period as their quantum (`node.latency`, IAudioClient3's 3 ms included) and
  meet WASAPI's period thread in a lock-free ring; the process callback runs on PipeWire's
  real-time thread (`PW_STREAM_FLAG_RT_PROCESS`) and never locks, allocates or touches a TEB.
  Render keeps one period ahead of the granted quantum queued.
- **The PulseAudio protocol** (`src/audio_pulse.cpp`, libpulse): PulseAudio, or PipeWire through
  pipewire-pulse. Render streams target three periods.
- Selection: PipeWire if the library loads and a server answers, else the PulseAudio protocol, else
  the null endpoint. `TITANIA_AUDIO=pipewire|pulse|null` forces one; a forced server that is not
  reachable leaves the null endpoint. Endpoint ids derive from the device name (PipeWire's
  `node.name` is the name pipewire-pulse gives the device), so they are the same under both.
- Endpoints are the server's sinks (render) and sources (capture; monitor sources are reached
  through loopback instead), with stable `{0.0.0.00000000}.{guid}` / `{0.0.1.00000000}.{guid}`
  ids. The default endpoint connects with no device name, so it follows the user's default
  device in Plasma or pavucontrol. The lists follow the server: new devices are added, removed
  ones become `DEVICE_STATE_NOTPRESENT`, and `IMMNotificationClient` hears about both and about
  default-device changes.
- `IAudioClient3` covers shared mode (any well-formed PCM/float format; the server resamples
  and remaps) and emulated exclusive mode, in both event-driven and timer-driven styles,
  with Windows' period and buffer rules and error codes.
- Each stream owns the endpoint buffer the app writes into. A period thread (10 ms by
  default, 3 ms minimum through `IAudioClient3`) hands the server exactly as much as it
  requests, so pacing follows the sink's clock and there is no drift. It then signals the
  app's event.
- Capture (`IAudioCaptureClient`) runs the same way in reverse: the period thread moves what the
  server recorded into the endpoint buffer, which is handed out in packets of one period with
  device positions; overruns drop the oldest data and flag `AUDCLNT_BUFFERFLAGS_DATA_DISCONTINUITY`.
  `AUDCLNT_STREAMFLAGS_LOOPBACK` on a render endpoint records the sink's monitor.
- `IAudioClock`/`IAudioClock2` report the *audible* position from the server's interpolated
  timing, like Windows.
- Sessions: streams with the same session GUID on an endpoint share `ISimpleAudioVolume` and
  `IChannelAudioVolume` (also reachable through `IAudioSessionManager2`); session and stream
  volume (`IAudioStreamVolume`) are applied in software on the way out, so per-application
  volume on the desktop stays independent. `IAudioSessionControl2` reports state changes and
  the other session events.
- `IAudioEndpointVolume(Ex)` is the device's volume on the server (the scalar is the server's
  volume, dB its software curve), with `OnNotify` for changes from either side. Requests go
  out one at a time and stale reports are ignored until the server confirms them:
  pipewire-pulse answers with the state the node last reported, so back-to-back changes would
  otherwise undo each other.
- Notifications (`IMMNotificationClient`, `IAudioEndpointVolumeCallback`, `IAudioSessionEvents`)
  run on one Windows notification thread, never on the caller's or the server's thread.
- Without a server (or with `TITANIA_AUDIO=null`) a null endpoint consumes audio in real
  time, so games that insist on an audio device still run.
- winmm's waveOut/waveIn devices are the active endpoints; PlaySound plays through waveOut.
- **MIDI output** (`src/winmm_midi.cpp`, `src/midi_synth.cpp`): one device, "Microsoft GS Wavetable
  Synth" (`MOD_SWSYNTH`), plus the MIDI mapper, as on Windows since Vista; no MIDI input devices.
  Synthesis choice: a General MIDI SoundFont sounds best, but none ships with Titania and most
  systems lack one, while games must never get silence or `MMSYSERR_NODRIVER`. So FluidSynth
  (libfluidsynth loaded with dlopen, only once a SoundFont is found: `TITANIA_SOUNDFONT`, else the
  distributions' default paths such as `/usr/share/soundfonts/default.sf2`) is used when available,
  and otherwise a small builtin GM synthesiser: 64 two-operator FM voices with per-family patches
  for the 128 programs, a synthesised drum kit, the common controllers/RPNs, GM/GS/XG resets and
  master volume. `TITANIA_MIDI_SYNTH=builtin|fluidsynth` forces one. The synthesiser is shared by all
  handles of a process (each handle ends only its own notes on close/reset/pause); applications
  append time-stamped events to a lock-free ring (producers serialise among themselves) and the
  render thread plays each a fixed latency (50 ms, more if the server's quantum needs it) after its
  stamp at the exact frame, so onsets keep their spacing whatever the server's quantum (within
  1 ms on PipeWire at 1024 frames). It queues only what the server takes, stops the stream after
  2 s of silence, never locks or allocates in the callback; builtin synthesis costs ~7 us per
  period on average (`TITANIA_MIDI_STATS=1` prints callback times,
  `TITANIA_MIDI_DUMP=file.wav` records the output). `midiStream*` handles have a player thread
  each (tempo, PPQN/SMPTE time division, `MEVT_F_CALLBACK`, pause/restart/stop, positions).
  DirectMusic is not implemented.
- **MCI** (`src/winmm_mci.cpp`): `mciSendString`/`mciSendCommand` A/W on builtin drivers:
  waveaudio (WAV files through waveOut and the ACM mapper), sequencer (standard MIDI files on the
  MIDI mapper, tempo map, controller chase on seek), mpegvideo/avivideo (the audio of anything
  FFmpeg reads, decoded while it plays; setaudio volume; no video window), cdaudio answers `MCIERR_CANNOT_LOAD_DRIVER` (no
  drive). One lock serialises commands (released while `play ... wait` waits); plays run on a player thread and post
  `MM_MCINOTIFY` (successful/aborted/superseded). The string parser maps to the binary commands and
  follows Windows' error codes; auto-open ("play file.wav") closes the device when playback ends.
  Not yet: recording to a file, video windows, installable MCI drivers.
- **XAudio2** (`src/xaudio2.cpp`): builtin 2.9/2.8 and the COM-registered 2.4-2.7, with X3DAudio,
  for games without the redistributable (a native redistributable DLL still wins). One engine
  thread renders 10 ms passes (source voices with rate conversion, submix stages, the mastering
  voice) into a WASAPI stream; XAPO effect chains, including builtin volume meter and reverb.
  xWMA (WMA v2/Pro) and XMA2 source voices decode with FFmpeg (`src/xaudio2_codec.cpp`, libavcodec
  loaded with dlopen) packet by packet into a small cache; the `XAUDIO2_BUFFER_WMA` packet tables
  locate play and loop regions. A plain xWMA `WAVEFORMATEX` gets the decoder setup Microsoft's
  encoder uses; an ASF-style `WMAUDIO2WAVEFORMAT` tail is used as given. With xWMA builtin, Proton's
  Wine xaudio2 (FAudio) is not used as a fallback: the builtin engine covers what it did, without a
  second engine and its own WASAPI streams.
- **DirectSound** (`src/dsound.cpp`): every `IDirectSound` object mixes into one shared-mode WASAPI
  stream (float, the endpoint's format, 20 ms, event driven) on a Windows mixer thread, as dsound does
  since Vista: all buffers are software buffers. The mix reads straight from buffer memory (PCM
  8/16/24/32-bit, float, `WAVEFORMATEXTENSIBLE` layouts), resamples with Catmull-Rom (an exact copy at
  equal rates) and adds with a per-buffer channel matrix from volume, pan and the 3D model; it takes
  only the device lock and never allocates. The write cursor is the mix position, the play cursor
  trails it by what the device still holds; notifications fire when the mix position passes them,
  `DSBPN_OFFSETSTOP` on Stop and at the end of one-shot buffers. 3D: inverse-distance rolloff, cones,
  Doppler, head-relative/disabled modes, deferred settings, constant-power panning over the
  endpoint's speakers (HRTF algorithms answer `DS_NO_VIRTUALIZATION`, as on Windows since Vista). The
  nine standard DirectX effects are builtin DSP behind their parameter interfaces (`SetFX`,
  `GetObjectInPath`); they run after rate conversion. `DSSCL_WRITEPRIMARY` gives the application the
  primary buffer (secondary buffers are lost until `Restore`). Capture buffers sit on a WASAPI capture
  stream in their own format; capture effects (AEC, noise suppression) answer `DSERR_FXUNAVAILABLE`.
  `IKsPropertySet` exists and supports no property sets (no EAX), like Windows since Vista.
- `IAudioMeterInformation` (from the endpoint or a session's `IAudioSessionControl`): the peaks of
  the last period of this process's streams, after session/stream volume; 0 while nothing runs.
  Other processes' audio is mixed by the server and not metered.
- xapofx (`CreateFX` in xapofx1_0-1_5 and xaudio2_8/2_9, by either generation's CLSIDs): FXEQ (four
  peaking bands), FXEcho (with `FXECHO_INITDATA`), FXMasteringLimiter (loudness gain, instant-attack
  peak limiting below -0.1 dBFS) and FXReverb, as in-place XAPOs.
- Not yet: ducking, spatial audio (`ISpatialAudioClient`), PipeWire device Routes (hardware sinks get
  their node volume).
- **Media Foundation** (`src/mfplat.cpp`, `src/mfreader.cpp`, `src/mfsource.cpp`, `src/mftransform.cpp`,
  `src/mfsession.cpp`, `src/mfsinks.cpp`; FFmpeg loaded with dlopen in `src/mfav.cpp`). Attribute
  stores, media types, samples and event queues in mfplat; the source reader decodes inside itself.
  Playback follows Windows' architecture: the source resolver (URLs, `MFCreateFile` byte streams,
  sync and async) opens Titania's media source, which demuxes anything libavformat reads and delivers
  compressed samples (H.264/HEVC as Annex B with `MF_MT_MPEG_SEQUENCE_HEADER`, AAC user data in the
  `HEAACWAVEINFO` layout) through `IMFMediaStream` events. The decoders and converters are
  synchronous MFTs under Windows' CLSIDs (H.264, HEVC, MPEG-4, VP8/9, WMV, MPEG-2, AAC, MP3, Opus, WMA,
  FLAC; video processor, colour converter, resampler), each able to output any uncompressed type
  (one libswscale/libswresample pass), with `MF_E_TRANSFORM_STREAM_CHANGE` like Windows' decoders;
  `MFTEnum`/`MFTEnumEx`/`MFTGetInfo` list them with `MFTRegister`/`MFTRegisterLocal` MFTs. The
  session activates the output nodes' sinks, the topology loader inserts one transform per branch
  that goes straight to a type the sink takes, and the session then answers stream-sink sample
  requests by pulling through the branch, ends segments with markers and the presentation when every
  sink has rendered its marker. Commands run in order on a work queue and complete with their events.
  Sinks run a presenter thread each against the presentation clock (system time source): sample
  grabber (callback at presentation time, or at once with `MF_SAMPLEGRABBERSINK_IGNORE_CLOCK`), the
  audio renderer on WASAPI (writes so each sample is heard at its time, volume and per-channel volume,
  end marker after the device drained) and the EVR painting RGB32 frames into the window with GDI
  (letterboxed, `IMFVideoDisplayControl`). Not yet: the sink writer, D3D-aware MFTs and DXVA, the
  presentation clock's `IMFTimer`, time-stretched audio at rates other than 1 (muted), tee nodes,
  custom EVR presenters/mixers, the audio renderer as time source (drift against the system clock).

## 13. Gamepads (`src/xinput.cpp`, `src/wgi.cpp`, `src/winmm_joy.cpp`)

XInput reads evdev nodes directly. logind's `uaccess` rules give the seat user access to
joystick devices, so this needs no root and no compositor support. Steam Input's virtual
pads, xpad, xone/xpadneo, hid-playstation and hid-nintendo all appear the same way.
- **Discovery:** an initial scan plus inotify on `/dev/input`, including `IN_ATTRIB`,
  because udev sets permissions after the node appears. A node counts as a gamepad if it
  has `BTN_SOUTH` or `BTN_JOYSTICK` plus `ABS_X`, which filters out the motion and touchpad
  sub-devices.
- **Mapping is positional,** which is what XInput games assume. xpad reports the left face
  button as 0x133, while Sony and Nintendo drivers follow the kernel gamepad spec, where
  0x133 is `BTN_NORTH` (top), so the vendor id selects the layout.
- **Axes:** sticks are rescaled from their ABS ranges with Y inverted. Triggers come from
  `ABS_Z`/`ABS_RZ` (or `ABS_HAT2*`); otherwise `BTN_TL2`/`TR2` give digital 0/255. The
  d-pad comes from `HAT0` or `BTN_DPAD_*`. `SYN_DROPPED` triggers a resync with
  `EVIOCGKEY`/`EVIOCGABS`.
- **Rumble** uses `FF_RUMBLE` (left motor = strong). It is re-armed while active, because
  XInput vibration lasts until changed.
- **User indices** are assigned on connect and kept until that pad disconnects.
- **API coverage:** `XInputGetKeystroke` events, `XInputEnable`, and the ordinal-only
  `XInputGetStateEx` (#100, includes the Guide button) and `XInputGetCapabilitiesEx`
  (#108, vendor/product ids). Builtin modules resolve ordinal imports through `"#N"`
  export names.
- Nodes are never grabbed, so Steam and the desktop keep working.
- **Windows.Gaming.Input** (`src/wgi.cpp`, activated through `RoGetActivationFactory` from
  `src/winrt.cpp`'s runtime class registry): `Gamepad` (the devices XInput maps; readings in WGI
  units, `Vibration` on the rumble motors, vendor button labels), `RawGameController` (every
  controller, numbered like DirectInput: axes 0..1, buttons, hats as eight-way switches, hardware ids),
  `RacingWheel` (`ABS_WHEEL`, gear buttons or "wheel" in the name) and `FlightStick` (a trigger button
  and X/Y); `ArcadeStick` lists nothing. Added/Removed events run on a dispatcher thread that the
  input thread's listener only signals. Lists are snapshots; a controller's objects stay the same
  while it is connected. Evdev has no trigger rumble motors (their values are kept, nothing moves),
  and WGI's `ForceFeedbackMotor` objects are not provided (DirectInput has the effects).
  `TryGetBatteryReport` reads the power supply whose device is the controller's (or an ancestor of
  its input device) in `/sys/class/power_supply`: energy values when the driver has them, else the
  percentage as remaining/full of 100; null for wired controllers.
- **winmm joysticks** (`src/winmm_joy.cpp`): 16 ids, a controller keeps the lowest free one while
  connected; `joyGetPosEx` with every flag (raw data, dead zone, four-way and continuous POV),
  `joyGetDevCaps` A/W, thresholds, and `joySetCapture` posting `MM_JOY1/2*` messages from a window timer.
- **Polling cost:** `XInputGetState(Ex)` reads a per-slot snapshot published under a sequence
  count, without a lock. `XInputGetBatteryInformation` uses the controller's power supply (as WGI's
  battery report; NiMH with a level from the charge, wired without one or while charging on USB): the
  input thread finds the supply once, a low-priority battery thread reads it when a caller finds the
  reading a second old; the caller never touches sysfs.
- **Roadmap:** DirectInput custom forces (`FF_CUSTOM`) and action mapping; raw input HID reports
  (`WM_INPUT` of type `RIM_TYPEHID`).

**Raw HID** (`src/hid.cpp`, `src/devenum.cpp`): hidapi (SDL's HIDAPI drivers, launchers, controller
tools) talks to `/dev/hidraw*`.
- **Enumeration** reads sysfs: `report_descriptor`, `uevent` and the USB interface/device
  directories above it (strings, serial, `bcdDevice`, interface number). Opening with access 0 needs
  no permission on the node, as hidapi's enumeration expects. A device with several top-level
  collections becomes one HID device per collection (`&Col0n`), each handle filtering its reports.
- **Preparsed data** is built in Windows' layout because hidapi reads it directly; `HidP_*` work on it.
- **Device tree** for setupapi/cfgmgr32: HID nodes under the USB interface/composite device or a
  `BTHENUM` node, with the hardware/compatible IDs hidapi uses to tell USB from Bluetooth. DEVINSTs
  are stable; unplugged devices stay as phantoms.
- **Reads**: each handle with read access has a ring of `HidD_SetNumInputBuffers` reports filled
  by a native reader thread; overlapped reads complete from it or wait.
- **Hotplug**: inotify on `/dev` (the hidraw nodes) drives `CM_Register_Notification` callbacks and
  `WM_DEVICECHANGE` for `RegisterDeviceNotification` windows.
- `TITANIA_HID_ROOT` points enumeration at a fake sysfs/dev tree (tests/fake_hid.py).

## 14. KDE-specific code

The rule is standard protocols first. KDE (KWin) protocols are used only where nothing
standard can do the job, and only when the compositor advertises them:

| Gap | KDE protocol | Status |
|---|---|---|
| Wayland has no "primary output"; Windows apps need one (SM_CXSCREEN, fullscreen target, monitor at 0,0) | `kde_output_order_v1` (KWin publishes the user's output order, primary first) | **implemented**, optional; elsewhere the first output is primary |
| Absolute window positioning for multi-window launchers | none available to normal clients (`org_kde_plasma_window_management` is privileged) | not used; positions are virtual |
| Real display-mode switching / EDID mode lists | `kde_output_device_v2` / `kde_output_management_v2` | deliberately not used; modes are emulated (§6), which is better for Alt-Tab and multi-monitor |
| HDR on older KWin before `wp_color_management_v1` | `frog_color_management_v1` | handled by Mesa's WSI, not Titania |
| Server-side decorations on old KWin | `org_kde_kwin_server_decoration` | not needed; KWin supports `xdg-decoration` |

## 15. Performance design

Measured on a 2-vCPU VM (see `tests/bench.c`; VM noise is ±20%):

| Operation | Titania |
|---|---|
| `EnterCriticalSection`+`Leave` (uncontended) | ~15–18 ns |
| `AcquireSRWLockExclusive`+`Release` | ~19 ns |
| `QueryPerformanceCounter` | ~25–31 ns |
| `TlsGetValue` | ~1.5 ns |
| `WaitForSingleObject` on a signaled event | ~7 ns (6-vCPU VM, per-object locks; BENCHMARKS.md) |
| event ping-pong between two threads | ~0.3 µs (6-vCPU VM, spin before sleep; 11 µs with two context switches) |
| `CreateThread` + join | ~53–71 µs |

Design choices that matter more than microbenchmarks:
- **Zero-copy presentation** through Mesa WSI on a subsurface. The compositor scales on the
  GPU for mode emulation; Titania never blits.
- **No server round trips** for window state, messages, handles or sync objects.
- **Fast-path hygiene** for the MS ABI (§2) and in-place futex primitives.
- **Coalesced mouse moves** and per-thread wake words (no polling loops).

- **A 1 ms tick count**: GetTickCount(64) and timeGetTime read CLOCK_BOOTTIME through the vDSO
  (QueryPerformanceCounter's clock, §5 "Clocks"; ~25 ns), so a frame loop
  that moves things by tick deltas gets a new value every millisecond however busy the process is. On Windows GetTickCount
  steps by ~15.6 ms even under `timeBeginPeriod(1)` (only timeGetTime and InterruptTime get
  1 ms), and Wine's wineserver refreshes the tick count on a 16 ms timeout and at every server
  wake-up; the finer tick is deliberate and harmless to programs, which can only rely on an
  upper bound. Code that reads `KUSER_SHARED_DATA` itself (and QueryInterruptTime) sees the same
  clock as of the last tick of an updater thread: every 1 ms by default (`TITANIA_TICK_MS=15.625`:
  Windows' period), ~4 us of CPU per tick, never ahead of the functions. The updater runs with
  the shortest EEVDF slice and follows the most favourable nice a thread of the process is given,
  so busy game threads do not delay it.
- **io_uring for overlapped file reads** (`uring.cpp`): a read that would block on the disk is
  queued on io_uring and pends instead of stalling the caller, so many reads in flight run in
  parallel (3-4x the throughput of a blocking read on a cold file at queue depth 32); cached
  reads still complete at once (RWF_NOWAIT).

Roadmap items with expected impact: io_uring for pipes and sockets (today a thread per pending
operation), TSC-based
`QueryPerformanceCounter` (~8 ns), per-device Vulkan dispatch (§8), and a game-tuned heap
behind `HeapAlloc`.

## 16. Upstream finding: DXVK submission-timeout race

While bringing up DXVK 3.2, Titania's fast thread start exposed a data race in DXVK:
`DxvkSubmissionQueue` starts `m_finishThread` in its member-initializer list, but
`m_submissionTimeout` is declared *after* the thread members, so its default
(5 s) is assigned later. The finish thread caches the timeout at the top of its loop, can
read 0, treats the first submission as a GPU hang, and releases command buffers that are
still executing. The driver then crashes reading freed memory. Wine's slower thread
creation usually hides it. Fix: declare the field before the threads
(`packaging/patches/dxvk/submission-timeout-race.patch`); it is worth reporting upstream.

## 17. Status and roadmap

**Working and tested** (`make check`: 79 headless tests; 92 with a Wayland session, which adds
the window, GDI, OpenGL, Vulkan and Direct3D tests, with screenshot pixel checks on Weston):
- PE loading and CRT.
- Threads and all sync primitives.
- Files and case-insensitive paths.
- C++ exceptions, and SEH including hardware faults.
- Persistent registry.
- Winsock TCP/UDP/IPv6/DNS.
- Audio (§12) on native PipeWire, with the PulseAudio protocol as fallback: WASAPI render,
  capture, loopback, endpoint volume, sessions and device hotplug; waveOut/waveIn and
  PlaySound; builtin XAudio2 2.7-2.9 and X3DAudio. Verified by recording the sink.
- XInput with hotplug and rumble.
- Win32 windows and message loops, Wayland toplevels. user32 draws the non-client area (frames,
  scroll bars, menu bars) and popup menus; comctl32 has the list view, header and tree view.
- Microsoft's VC++ redistributable installed into new prefixes (verified download, silent install, §9);
  builtin `msvcp140` (x86-64; 1310 of 1515 exports) as the fallback.
- Child processes (`spawn.cpp`): `CreateProcess` starts another titania with posix_spawn.
  A shared memfd page carries the exact command line, the environment block, the
  `CREATE_SUSPENDED` gate and the 32-bit exit code. A native epoll thread on pidfds signals
  process objects and job completion ports. Only the three standard handles are inherited.
- I/O completion ports and overlapped I/O (`iocp.cpp`): seekable files complete at once and
  still queue packets; pipes of overlapped handles pend on a worker (poll on the fd and a
  cancel eventfd). A port hands each packet to its most recent waiter (LIFO) through the
  thread's wake word, the futex alertable waits sleep on, so APCs end an alertable
  `GetQueuedCompletionStatusEx`; waiters spin briefly before sleeping like kernel-object waits.
  The last `CloseHandle` of an object cancels its pending operations (objects count handles apart
  from references); `CancelIo` cancels only the calling thread's operations. Named pipes
  (`pipe.cpp`) are Unix-domain sockets (SEQPACKET for message pipes), one listening socket per
  instance, under `$XDG_RUNTIME_DIR/titania-pipes`; a shared namespace page per pipe name holds
  the instances' states (listening, connected, disconnected) for all processes, each slot kept
  alive by an OFD lock of its server, so `ERROR_PIPE_BUSY`, `nMaxInstances`, `WaitNamedPipe`
  and `DisconnectNamedPipe` behave as on Windows across processes. Partial message reads keep the
  rest per pipe end (`ERROR_MORE_DATA`). ntdll has the NT side (`NtCreateNamedPipeFile`,
  `\Device\NamedPipe\`, `FSCTL_PIPE_*`, synchronous).
- Share modes and delete semantics (`share.cpp`): per inode a lock file in
  `$XDG_RUNTIME_DIR/titania-share` whose OFD locks record, per process, opens that read, write
  or delete, opens that deny them, any open, and running images; byte 0 guards
  check-and-register. A crashed process's locks vanish with it. `DeleteFile`/`RemoveDirectory`
  use POSIX semantics (Windows 10 1809+); dispositions and `DELETE_ON_CLOSE` make the file
  delete-pending until its last open anywhere closes. The C runtime's `fopen`/`_open` still open
  files directly (no share check).
- `SuspendThread`: a real-time signal stops the thread in a handler that saves its CONTEXT
  (`GetThreadContext`/`SetThreadContext` work on it) until `ResumeThread`.
- ntdll system calls (`ntdll.cpp`), MSXML (`msxml.cpp`), OLE Automation, security, CNG,
  crypt32, DPAPI, shlwapi, rpcrt4. `GetProcAddress(kernel32, ...)` refuses names Windows
  exports only from kernelbase/API sets (`kernelbase_only.inc`, generated from Wine's specs).
- Overlapped sockets: one epoll reactor drives `WSAEventSelect`, overlapped operations
  (event, IOCP, APC completion), `AcceptEx`/`ConnectEx`/`DisconnectEx` and IP Helper.
- Cross-process kernel objects:
  - inherited handles of every type;
  - named objects across processes;
  - `DuplicateHandle` into and out of other processes through a per-process handle broker
    (`hbroker.cpp`, SCM_RIGHTS);
  - access rights of sections and of files (a read-only duplicate cannot write).
- GDI rendering into window surfaces; OpenGL/WGL on EGL (§8).
- Directory change notifications on inotify (`dirwatch.cpp`); pdh CPU/memory counters.
- `KUSER_SHARED_DATA` at 0x7FFE0000 (`kuser.cpp`); lock-free handle lookups; named objects
  and builtin exports looked up through hash tables (BENCHMARKS.md has the numbers).
- Direct3D 8/9/10/11 through DXVK (`tests/d3dbench.c`), Unity (Chop Chop) and Unigine
  Superposition start; SuperTuxKart runs on the OpenGL path.
- Chromium (headless, multi-process): `--dump-dom` of local pages and of HTTPS sites (TLS,
  certificate verification against the system CA store). Windowed, the GPU process composites
  on the GPU (ANGLE/D3D11/DXVK) into the browser's window (session-wide HWNDs, §6).
- Credential Manager (`credman.cpp`) on the Secret Service (libsecret), encrypted file fallback.
- Vulkan presentation via `VK_KHR_win32_surface`, display-mode emulation,
  **Direct3D 11 through DXVK** and **Direct3D 12 through VKD3D-Proton** (validated on a
  GCN1 GPU with RADV, on headless Weston and in a Plasma session on a physical DisplayPort
  monitor at 2560x1440, 144 Hz: frames paced at the refresh rate, `wp_presentation` feedback,
  VKD3D-Proton's `VK_KHR_present_wait` does not block).

**Not yet implemented** (priority order for running real games):
1. The rest of comctl32: toolbar, status bar, tab, trackbar, up-down and progress controls are
   plain windows; list/tree view label editing, groups, tooltips and drag images. Popup menus are
   drawn into the owner's surface (clipped to it) instead of `xdg_popup`. Mouse routing sends no
   `WM_SETCURSOR`/`WM_MOUSEACTIVATE` yet.
2. The rest of `msvcp140`: `time_get`, the money/messages/collate facets, named locales (only
   "C"), the experimental filesystem functions, a 32-bit build, msvcp140_2's special math.
   kernel32's `FormatMessage` has no system message table (it returns "Error N.").
3. DirectSound on the WASAPI layer; XAudio2 xWMA/XMA voices and xapofx (Proton's Wine xaudio2
   is no longer a fallback); `IAudioMeterInformation`; PipeWire route volume for hardware sinks.
4. An io_uring backend for overlapped files.
5. Windows.Gaming.Input; `winmm` joysticks.
6. 32-bit: ray tracing and descriptor-heap extensions (union selectors in the Vulkan conversion).
7. Media Foundation beyond the source reader (media session, source resolver, sink writer, MFTs;
   `src/mfplat.cpp`, `src/mfreader.cpp` on FFmpeg), IME (`text-input-v3`), Wayland clipboard
   (`wl_data_device`), custom cursor images, GL in child windows at their offset, `WGL_ARB_pbuffer`.
8. Per-object locks for waits and signals (`tt_sync_lock` is global; BENCHMARKS.md).
9. Host-frame DWARF unwinding (§4), ntsync backend (§5), libdecor fallback for
   decorations on GNOME.
10. Display validation beyond the test VM's GCN1 GPU: VRR/FreeSync (amdgpu has none for GCN1),
    refresh rates above DisplayPort 1.2's 144 Hz at 1440p, HDR.

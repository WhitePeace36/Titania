# Process model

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
  costs and the plan for cross-process features are covered in [README.md](README.md#performance-design).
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

## Calling-convention bridging

All exports are `__attribute__((ms_abi))`. Two details matter for performance:

1. `xmm6–xmm15` are callee-saved on Windows and clobbered on SysV. An `ms_abi` function that
   *might* call a SysV function makes GCC spill all ten registers in its prologue, even on
   paths that never make the call. Titania routes rare slow-path calls (futex waits/wakes)
   through tiny `ms_abi` `noinline` trampolines, so hot paths (CRITICAL_SECTION, SRWLOCK,
   condition variables) carry no spills. That cut uncontended lock cost by about 30%.
2. Vulkan thunks must preserve those registers because the driver is SysV, which costs a
   few ns per call. See [graphics.md](graphics.md) for the plan to remove the loader trampoline hop.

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

## Structured exception handling (`src/seh.cpp`, `src/seh_asm.S`)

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
  Code without a module or JIT table is the program's when it runs in memory the program
  allocated (the region table, `tt_vm_program_prot`; no `dladdr` in the handler): its fault is
  dispatched and the unwinder treats it as a leaf, as Windows does. Titania's thunk pools and
  host JITs are not in the table and stay host code. An instruction fetch fault (`PF_INSTR`) is
  decided by the return address at `[rsp]` (a NULL function pointer called by Titania, or an
  unreadable stack, stays a host crash). A leaf walk ends at a return address that is not the
  program's, so a walk never scans the stack. The handlers read the faulting code and stack only fault-safe (`tt_peek_u16`,
  `tt_peek_word`): an execute fault's pc is unreadable.

Limitation: an exception thrown from a WndProc called by `DispatchMessage` cannot unwind
*through* `DispatchMessage` to a handler further up. Fixing it means teaching the unwinder
to step host frames with their DWARF CFI (roadmap).

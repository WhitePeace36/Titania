# Process model

```
            Windows PE code (game.exe, d3d11.dll from DXVK, msvcp140.dll, ...)
                │  Microsoft x64 ABI, TEB at %gs
   ┌────────────┴─────────────────────────────────────────────────────────┐
   │ Titania builtins (C++, ms_abi): ntdll/kernel32 msvcrt/ucrt user32/gdi32 │
   │   vulkan-1  advapi32 (registry)  ws2_32  ole32+MMDevAPI  xinput  ...   │
   └────────────┬───────────────────────┬────────────────────┬────────────┘
                │ futex/mmap/sockets/evdev│ libwayland-client   │ libvulkan   │ libpipewire
            Linux kernel             Wayland compositor     Mesa/NVIDIA   PipeWire
```

## One process: TEB/PEB, threads, process end

- **One process, no server.** Wine routes many operations through `wineserver` (window
  state, handles, sync objects, the registry). Titania keeps all of that in-process. The
  costs and the plan for cross-process features are covered in [README.md](README.md#performance-design).
- **TEB/PEB.** Each thread that runs PE code gets a 8 KiB TEB with the real Windows x64
  offsets (`gs:[0x30]` self, `gs:[0x58]` TLS array, `gs:[0x60]` PEB, `gs:[0x68]` last error,
  TLS slots at `0x1480`). `GS` is free on x86-64 Linux (glibc uses `FS`), so it is set with
  `arch_prctl(ARCH_SET_GS)` and never switched again. PE code and Titania code share the
  thread, so a Win32 call is a plain function call with no context switch.
- **Threads** are pthreads with a TEB and an alternate signal stack. The program's threads, the main thread too, run on a
  stack from the program's address space with the size, guard pages and committed part that Windows gives it; host code
  like shader compilers in Vulkan drivers runs there too and goes on below it ("The stack of a program's thread").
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

## The processes a program sees (`src/proclist.h`)

Every list and every call that takes a process or thread id goes by one set: the Titania processes of the prefix, and
at most two host processes that answer queries and nothing else (the process that started a top-level one; to a Steam
game, the Steam client as `steam.exe`). The lists come as on Windows: Idle (id 0), System (id 4), then the oldest process
first. No host process is behind Idle and System, they never open (`OpenProcess`: 0 `ERROR_INVALID_PARAMETER`, 4 `ERROR_ACCESS_DENIED`), System's thread ids lie above Linux's
`PID_MAX_LIMIT`. Each process writes an entry and a page with its thread ids into
`$XDG_RUNTIME_DIR/titania-<prefix hash>/procs` (without `XDG_RUNTIME_DIR` under `$TMPDIR` or `/tmp`).

**Ids** (`src/util/win_id.h`): a program sees 4 * Linux id + 4, for processes and threads: multiples of 4, as on Windows,
and never System's 4. `id + 1` to `id + 3` name the same process or thread, 1 to 3 none. Inside Titania every id is
Linux' (parameters of functions, shared pages, files, sockets, the handle broker, logs); `tt_win_id` converts where one is
handed to the program, `tt_linux_id` where one comes from it. The input method and clipboard tables hold the program's ids
throughout, because only `GetCurrentThreadId` fills them. The TEB holds the program's ids, so the fast paths convert nothing.
To find a program's process in Linux: id / 4 - 1.

**The handles of other processes** (`NtQuerySystemInformation` classes 64 and 16, `NtQueryInformationProcess` classes 51
and 58): the page also says how many handles are open and where the handle table lies (`src/handle_table.h`), and the
asking process reads the rows out of the other's memory (`/proc/<pid>/mem`, `remote_handles` in `src/ntdll.cpp`). Nobody is asked or
locked, so a stopped or hung process is listed too. Not listed: the handles of System and of host processes, which Titania
does not have, and those of a process Linux does not let us read (Yama `ptrace_scope` 2 and 3).

**The security descriptors of processes and threads** lie behind the same page (`tt_proclist_sd_get`, `tt_proclist_sd_put`), so
`OpenProcess`, `OpenThread`, `NtGetNextProcess` and `NtGetNextThread` of every process respect them and nobody is asked. A flag in the
page says whether there is one; without it, or with an older runtime, nothing is read. Whoever may set one writes it there. An enabled `SeDebugPrivilege` opens
whatever the descriptor says (with `OWNER_RIGHTS` stripping `WRITE_DAC`/`WRITE_OWNER` per Win11 26100); services (LocalSystem) have it on from the start, the user/client tokens they make (`token_of_user`) do not. The runtime's own handles (`tt_spawn_open`) are not checked.

Limit: processes of one prefix see each other only with the same `XDG_RUNTIME_DIR` and in the same pid namespace. Two
programs of a prefix in two containers with a private runtime directory each, or one started without the variable
(ssh, cron), are strangers: no process to one another (`ERROR_INVALID_PARAMETER`), no COM objects or pipes in common. A
process and its children always see each other.

## Stopping a thread

- **Stopping a thread** (`SuspendThread`, `TerminateThread`, `ExitProcess`) never happens inside one of
  Titania's own locks or one of libc's, as Windows stops a thread only on its way out of the kernel.
  - *A thread asleep in a wait for objects* (`wait_core`) is not woken for it: `SuspendThread` marks its sleep word, and whatever ends
    the sleep finds the mark first and stops the thread before anything of the program runs (`src/util/parked_stop.h`). It enters the
    handler when its registers are asked for, and with it all others that were stopped this way: a garbage collector's 48 threads
    stop side by side.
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
    `GetThreadContext`/`SetThreadContext` wait for the real stop (250 ms more); after that, Get shows the
    context taken in the region and Set applies at the real stop only the registers the program changed
    from it (as Windows applies one made during a system call on the return to user mode). `ExitProcess` signals all threads
    first and waits afterwards, so those 250 ms are spent once, not once per thread.
  - A thread stopped inside Titania's code (a wait, a region, a libc return) shows the program's last frame,
    as Windows shows a thread in a system call: the return point of the outermost call into Titania, the
    stack pointer after that return (i386: after the callee's `ret N`), the nonvolatile registers from the
    host frames' unwind tables (x64 xmm6-15 too: `pe_xmm_frame` reads their save rules, which libgcc does not
    keep). A Set that changes it applies when that call returns to the program: the
    return address is swapped for `tt_pe_ret_tramp`, whose `ud2` the fault handlers turn into the new context
    (a trap flag set there single-steps the first instruction of the program's). Pending Sets are records keyed
    by that slot (`pe_recs`), not by thread: a Set inside a callback keeps the outer one, and a fiber that goes on
    on another thread finds its own; the walk ends at SwitchToFiber. A Set takes its record at once (16; none
    free: ERROR_NO_SYSTEM_RESOURCES); a terminated thread's or deleted fiber's are freed. Not found (a signal frame, SwitchToFiber
    or code without unwind tables on the way): the host context, as before.
  `TerminateThread` on a thread that has not reached its start routine does not stop it at all
  (`START_KILLED`): to the program it has ended when the call returns, but the thread itself runs on
  to the check before its start routine, so `DLL_THREAD_ATTACH`/TLS callbacks already under way finish
  *after* `TerminateThread` returned (the alternative, parking it inside the loader lock, blocked every
  later thread start). A callback that blocks for good there still holds the loader lock.
  One that runs is stopped and its host thread stays parked in the stop handler (about 280 KB of addresses). The program's stack
  is freed at once, as on Windows, if it was stopped in the program's code or in a plain wait the program called (`Sleep`,
  `WaitFor*`; `tt_wait_called`, `tt_stopped_stack_free`). In any other call of the runtime a frame may hold what another thread still writes to (a
  job, a sent message): then it stays, as for threads with a message queue, fibers, and programs that patch ntdll.
  *Locks that are no region* (recursive mutexes, GDI+, DirectWrite: held while program memory is read or
  the program is called; each has a `tt_unwind_entry`) go with a thread that ends in the call. `ExitThread` and
  `ExitProcess` drop the caller's own entries first. A thread that `TerminateThread` or `ExitProcess` stopped with
  entries (`susp_in` 5) is woken to drop them itself (`term_release`, `term_deferred_entry`: outside the signal
  handler, on a stack of its own; only the owner can unlock) and stops again; no object of the program is called
  (`tt_unwind_ending`). If its innermost entry is a held `tt::CallEntry` (`tt::CallLock`, `Lock` of storage, GDI+, DirectWrite, `obj_lock`;
  bit 0 of `frame`), it runs to the end of the call first, as in a region: it may hold a lock inside OpenSSL, or its object is half changed;
  a fault meanwhile reaches no handler. It ends earlier where it would call the program (`tt::CallOut`: `tt::AppCall`, and bit 1 of `frame`) or wait for another such lock.
  A storage document left that way fails its next user with `STG_E_REVERTED`, a text layout is analysed again. A thread
  that still waits for its lock ends at once. The caller waits at most 250 ms for all of it. A CRT stream stays locked for good, as on Windows (recorded).
  - One stopped in the runtime's part of `KiUserExceptionDispatcher` (no frame of the program calls it) shows the registers of the
    `CONTEXT` on its stack, at the dispatcher's first instruction, or on the way back (`NtContinue`) where that `CONTEXT` goes on. A
    `SetThreadContext` that moves it goes on with all that was shown and set (`show_dispatch`).
    i386: the same for `RaiseException` and `RtlUnwind`, which show the program's last frame but never return to it
    (`pe_walk::gone`); x64 applies a Set there at the next look (`tt_pe_new`). Without a new Rip or Rsp only the trap flag, MXCSR and the
    x87 control word are taken. Not `NtContinue` on i386: the walk ends at ntdll's stub, most stops
    in it show the thread's start address (SDU-2). `call_veh` holds a no-suspend region while a handler's reference has no entry in `veh_calls` yet.

- **Calls into another process** (`src/hbroker.cpp`, `src/spawn.cpp`): memory, thread and context calls are done by the
  target's handle broker, a native thread that no suspension stops. `NtSuspendProcess`/`NtResumeProcess` therefore
  suspend and resume every thread by its suspend count (`tt_suspend_process_threads`), never the process with a signal.
  The caller waits for the answer as long as the target lives and is not stopped from Linux (`recv_answer`; 30 s are
  only a net under a broker that hangs): no time limit decides whether a call works.
  A caller gives up on a process that is stopped as a whole (from Linux) and closes its connection for good first; the
  broker, which then cannot send its answer, undoes what it did (suspend counts, new handles, a source closed by
  `DUPLICATE_CLOSE_SOURCE`, new memory, views and threads): a call that failed is not done afterwards. Nothing is queued.
  Only a new thread's start (`TTX_RUN`) is carried out also when the caller gave up: `CreateRemoteThread` worked, the thread runs
  when the process goes on. Not when the caller's process has ended by then: its request is refused, the thread stays suspended.
  A process that ends before it answers, but after it took a thread call, has carried it out for the caller (`ended_by_it`): the
  call may be what ended it. A handle's or section's last close there may be what the caller waits for: `DuplicateHandle` and the like return
  when the broker has closed the connection, which it does last (`wait_end`).
  Queries (`HB_KEEP`: VirtualQueryEx and the like) keep their connection, one per process asked: the asking side holds
  up to 8 (`idle`), the broker closes one after 1 s of silence or when its 64 places are taken; each request's sender is
  checked as before.
  A state another process publishes is read again once that process was found dead (it may have published it and ended
  after the first look). APCs for another process's thread are queued by its broker, for a primary thread that has not
  started they wait in the shared page. A request whose caller gave up is dropped, not carried out late.
  The settings another process may set and read (priority class and base priority, boost, page and I/O priority,
  throttling, working-set limits) need no answer: they are kept only in the one page each process shares
  (`src/proc_page.h`), read and written there by both sides. The monitor thread, which sees every child end, never waits
  for another process. The end of another process's thread: that process writes it down in its page and wakes the futex
  `watch` there; one thread of ours for each process with opened threads sleeps on it (`rthread_watcher` in `src/spawn.cpp`).
- **A process that is still starting** (`put_off_reason` in `src/hbroker.cpp`): calls that need its image or its main thread
  (CreateRemoteThread, a debugger, memory layout, suspend, contexts, APCs) stay unread in their socket until
  `tt_hbroker_ready()`, just before the main thread waits for its start; so a `CREATE_SUSPENDED` process answers at once. The
  main thread then waits until they are done (5 s at most): nothing of the program has run when `NtSuspendProcess` or
  `DebugActiveProcess` returns. After 30 s
  all but the new thread and the debugger are served in any case. Queries and handles are served at once. The listener never waits itself. A thread
  call whose sender has four at work waits in the same way. Thread calls keep their connection for the next one (`HB_KEEP`).

## Address space

- **Address space of 32-bit programs**: without `IMAGE_FILE_LARGE_ADDRESS_AWARE` the upper 2 GiB of the
  process are reserved before anything is mapped for the program (`tt_address_space_init`), so the
  kernel places every mapping (heaps, stacks, images, views, driver buffers) below 0x7FFF0000;
  large-address-aware programs (and `PROTON_FORCE_LARGE_ADDRESS_AWARE`) get all 4 GiB, but, as on Windows, memory
  the runtime places for them (VirtualAlloc, the heap, views; not `MEM_TOP_DOWN`) goes bottom-up below 2 GiB first
  (`map_low`: the lowest gap that fits, out of a tree of what is believed to be free there; what turns out to be taken is
  cut out when it is met, `PROCMAP_QUERY` tells how far it goes; the EXE's image range kept free) and above only when
  that is full: code that keeps pointers in 31 bits (mio's named-pipe completion keys) breaks on 0xF2xxxxxx addresses.
- **A 32-bit program that has used up its address space** gets errors and goes on: `src/host_reserve.cpp` keeps 16 MB of address
  space from which a failed host `operator new` is served; new reservations of the program fail with 8 until it is whole again.
- **Address space of 64-bit programs** (`kernel32_vm.cpp`, `tt_address_space_init`): Windows places memory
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
  - host memory (stacks, the heap's own mappings, libraries, the runtime's code) is asked from the kernel,
    one `PROCMAP_QUERY` ioctl on a kept `/proc/self/maps` descriptor per mapping (`tt_host_vma`, ~0.5 us,
    always current); kernels before 6.11 parse the file (milliseconds with thousands of mappings);
  - the heap glibc started after the executable (above 8 TB) is used up at start and a block from above
    8 TB is never handed out by `HeapAlloc`/`malloc` (`heap_low_retry`);
  - `TITANIA_VM_LAYOUT=legacy` turns the pools off (the kernel places everything, as before), as does an
    `RLIMIT_AS` (reservations count against it); `TITANIA_ASLR=0` turns the random start off;
  - the layout is verified, not assumed: after the reservations one `mmap` without an address must land in
    the window. Where it does not (the kernel's bottom-up layout: `setarch -L`, `vm.legacy_va_layout=1`;
    valgrind, qemu-user: their address space ends below the window) every reservation is given back and
    the process runs in the legacy layout, with one log line;
  - Freeing 4 MB or more (`VirtualFree`, `UnmapViewOfFile`, `DiscardVirtualMemory`; `vm_away`): under the memory lock the pages are
    only moved out of the range (`mremap` with `MREMAP_DONTUNMAP`, microseconds), the kernel frees them after it. Other
    threads' `VirtualAlloc` & co. do not wait for that (64 MB: 0.1 ms instead of 2 to 9 ms). The place the pages are moved to is
    hidden from `VirtualQuery`. Not for ranges the kernel cannot move, and on i386 not where 256 MB would not stay free beside it,
    nor before Linux 6.11, where the kernel cannot tell.
    An i386 allocation that finds no room waits for the moves that are running and tries again, up to 8 times.
  - a released range is mapped afresh (`MAP_FIXED`), which is what makes "a free range is untouched
    `PROT_NONE`" true (an allocation there only changes the protection). If the kernel refuses
    (`vm.max_map_count`), anonymous memory is dropped and closed in place instead; a range for which that
    is not possible (a view, an image) is never handed out again;
  - glibc's main arena cannot grow by `brk` any more (the reservation follows the old heap): it becomes
    non-contiguous (1 MiB `mmap` steps, one failing `brk` per step) and no longer trims its top by itself.
    Only the initial thread and threads sharing arena 0 are affected; `malloc_trim` (`HeapCompact`) still
    returns the pages.
  32-bit processes have no pools (the kernel places top-down below the limit above).
- **The system DLLs lie at the same addresses in every process**, as on Windows: injectors start `LoadLibraryW` in
  another process by their own address of it, sandboxes patch another process's ntdll stubs. x64: below `VM_CORE_TOP`
  (256 MiB, 64 MiB free above), which is under everything the kernel places near the top (the initial stack, 16 GiB) and
  above most of what it places from `mmap_base` (1 TiB of random bits); about one start in 3000 finds the runtime or a
  host library there, and `tt_address_space_init` starts the runtime again (at most 3 times, `TITANIA_VA_LAYOUT` counts).
  i386: the slots of `core_slots_32`. Never choose such an address from what happens to be free in this process.

## The stack of a program's thread

- **What the program sees** (Windows 11 26100, tests/test_stack_layout_1440.c): one reservation from `DeallocationStack` to
  `StackBase` of the size the header or `CreateThread` asks for (1 MiB at least), from the bottom: reserved, guard pages
  (three on x64, two on x86; growth keeps their number), committed from `StackLimit`. A stack committed as a whole has no guard
  pages. Nothing of the runtime lies in the range (no host frames, no static TLS, no `struct pthread`): a program may
  clear it (tests/test_main_stack_1440.c). The pthread's own stack is small and only holds the frames below the program's.
- **Room for host code** (`src/stack_room.h`, `tt_vm_stack_alloc`): Windows' own DLLs need little stack, drivers, shader
  compilers and Vulkan layers may need megabytes. Below `DeallocationStack` lies a second allocation, 8 MiB on x64 and up to
  2 MiB minus the stack on i386 (1.25 MiB minus the stack from a program's 33rd thread on, so that many threads take
  little more of the 4 GiB than on Windows; 256 KiB at least), without access. Only a fault in host code opens it
  (`tt_vm_stack_host`), in growing steps, so a call costs nothing; the program's own code faults there as below any
  stack, but while its overflow is pending (a callback that runs in the room) such a fault, or the use of the room's last 128 KiB, which open
  page by page, is the `STATUS_STACK_OVERFLOW`. A fiber's room is that last part only.
  When such a call returns, the guard pages go back in place if the program's own frames leave room for them; if not, the program gets its `STATUS_STACK_OVERFLOW` there, once (`tt_stack_end_quiet`). The room's memory goes back with the thread.
- **A guard page under the runtime's own frames**: `VirtualProtect` runs on the program's stack, Windows' on the kernel's. A page
  that it takes from itself while it holds `mem_lock` is opened at once, and `mem_lock_leave` notes the guard as used up
  (`mem_stack_own`), as on Windows when the call returns to that page.
- **Order at the start**: a thread's TEB is complete before its id is published (`thread_bind`), and the initialisation of
  the DLLs runs below the lower of the first stack pointer and the one the creator set (`init_calls_sp`): what an injector
  has pushed stays.

## Guard pages and the end of a stack

- **Guard pages and the end of a stack**: `PAGE_GUARD` pages have no host access; the fault handlers ask
  `tt_vm_fault` (kernel32_vm.cpp) before anything else. It lifts the guard of the page and the program gets
  `STATUS_GUARD_PAGE_VIOLATION` once. A fault-safe read of the runtime (`tt_peek_word`, the `tt_peek_table`
  reads) that hits a guard page fails *and* has used the guard up, like a probe by the Windows kernel;
  `IsBadReadPtr` does the same; a plain access from the runtime's own code is retried and goes through
  (Windows would raise the exception inside the system DLL). System calls made on a guard page fail with
  `EFAULT` and leave the guard in place (Windows: the call fails and the guard is gone). `PAGE_GUARD` on
  memory without a region (a host thread's stack, on which a console handler runs: `VirtualProtect` on host memory) is kept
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
  (glibc reuses the stack). A stack the program reserved itself and a fiber's (`tt_vm_stack_alloc`: guard pages that walk down, `stack_grow_locked`)
  keep their lowest quarter, 28 KiB at most, as that room (`stack_room`); host
  code that reaches it leaves the same pending overflow (`tt_stack_end_host`).
- **Signals blocked on a program's stack**: the fault that grows the stack must be handled, and the kernel ends the process
  when SIGSEGV is blocked at that moment. glibc blocks every signal inside `pthread_create`, `pthread_cancel`,
  `posix_spawn(p)`, `fork`, `popen`, `system` and in a thread's first `getrandom`; graphics drivers and the runtime do so
  around their thread starts. The executable therefore stands in front of these functions, for host libraries too
  (process.cpp `touch_stack`, `src/unixlib.dynlist`): it touches the next page before the call, takes SIGSEGV out of the
  masks of `pthread_sigmask`/`sigprocmask`, and `thread_bind` makes a thread's random state on the host's stack. The SIGSYS
  handler, which builds the exception for `int 0x80`, leaves SIGSEGV open for the same reason. A new function of glibc
  that blocks signals belongs into the list, but not one of which libc has two versions with different answers: `pthread_kill` is
  hidden, the runtime's only (Steam's libraries ask the old one whether a thread has ended). The kernel's own writes to a local buffer are safe (the
  `call` of the system call's wrapper pushes its return address below the buffer first, which grows the stack), except in
  the glibc functions with the system call in their own frame, which got EFAULT: `isatty`, `tcgetattr`, `tcsetattr`.
- **Segment registers the program writes** (`src/util/sig_entry.h`): the host's thread data are behind `%fs` (x64)
  or `%gs` (i386), which mean nothing to a Windows program, so it may write them (`push fs; pop fs`, `mov fs, 0`,
  `wrfsbase`). Nothing checks that on an API call. The host's next access through the register faults, every handler
  starts in `tt_sig_entry`, which puts the register right before it reads thread data, and the fault handler lets
  the host's instruction run again: one signal for each write that an API call follows. The base to restore lies above the
  signal stack, whose address is in the signal frame. Install a handler that can run on a thread of the program as
  `tt_sig_entry<handler>`, never directly. Selector 53h, which Linux cannot load, is stepped over
  (`tt_selector_53_insn`). Not covered: a base written with `wrfsbase` that points at readable memory, because nothing
  faults then (a check costs 0.9 ns on every API call, +20 %); a signal or exception repairs it.
  32-bit code: a wrong FS (the TEB) is the program's own fault as on Windows, an API call ends in an access violation.
- **Memory the program reaches through FS** (x64): FS has the base 0 on Windows, here it is the host's, so `fs:[0]` is glibc's pointer
  to the thread itself, from which the address of every thread-local variable is computed (3417 places in the runtime, 52 in libc,
  `errno` among them; accesses like `%fs:offset` do not read it). A base of 0 while program code runs would cost 21 to 26 ns
  on every API call. Instead a hardware watchpoint (`tt_fs_watch_open`, a fifth one beside Dr0-3) reports a store there directly behind the
  instruction: the kernel puts the pointer back, the handler goes to the start of the instruction (`fs_store_back`), takes back what
  `xchg` or `pop` changed, and lets it run again with the base 0: the CPU raises the access violation Windows raises, {1, 0}
  (recorded: q1440.segmem.*). While a thread has the watchpoint, "rep movsb" is 30 times slower on it
  (4 KB: 65 ns, then 1900 ns; Ryzen 5800X), a caught violation takes 1.6 us more, a thread switch 0.5 us. So only a thread gets it that
  has stored at address 0 and caught that (`fs:[0]` is the same address), and it goes away after 3 s without another such store
  (`tt_fs_watch_ms`). As long as the program has never stored at `fs:[0]` that is a guess: 100 ms, once a thread. The instruction it finds is remembered, three at most: a breakpoint there (`tt_fs_site_add`) is hit before the
  store, so nothing has to be taken back, and costs only the 0.5 us at a thread switch. Threads that start later have those breakpoints
  for good, and the watchpoint too: while no such instruction is known, for the 3 s after the last new one, and always when there are
  more than three or a store was missed (`tt_fs_site_missed`). The resume flag, which would switch the breakpoint off when the program
  goes on at such a store, is taken away there (`tt_fs_resume`). The program's debug registers come first: the breakpoints give way one
  by one, and the watchpoint takes the place of one of them when they no longer all fit, or when it is wanted and the CPU's four places
  are taken (`tt_fs_watch_open`). Where other code is at a remembered address the breakpoint is off until the watchpoint's time is over;
  a thread that keeps running other code there therefore has the watchpoint, and the slow "rep movsb", nearly all the time: no store is
  lost for speed.
  Only repaired, the exception is lost: a first store without either, and, more than 3 s after the last new instruction, the first store
  by another one in a later thread (one line in the log, also without `TITANIA_DEBUG`: "a store of the program at fs:[0] may have
  raised no access violation").
  Every other signal waits while the fault handler runs: its handler would put the FS base right in between. A thread that hangs in the
  fault handler is therefore missing from the stack dump.
  When the program uses all four of its debug registers, or the kernel refuses (`perf_event_paranoid` above 2, a system call filter),
  nothing is raised and the program goes on behind its store: every signal handler puts the pointer back (`tt_sig_tcb`; i386 too, `gs:[0]`,
  where Windows raises nothing), and a host instruction that faults with an address computed from the overwritten one runs again with the
  right one (`tt_tls_address_back`: one fault, one register; the function's other copies of it cannot be told from numbers of the
  program); a value that points at readable memory is found by the next signal only. Where a function is known to make several such
  addresses, its caller compares the two copies of the pointer first (`tt_tls_pointer_check`, `src/util/tls_pointer.h`): locale names,
  `CreateCompatibleDC`, `DeleteDC`, `RaiseException` (i386), the end of a thread. The address of `errno`, which 1790 functions take, comes
  from a `__errno_location` of our own that does the same, for the host's libraries too. Not covered: the other functions that do (about 530, some 45 of them take a lock: an access violation for the program there, or
  its end), and an access violation of the program's own just below the stored value that is the first fault after the store: not raised.
  `TITANIA_DEBUG=1`: "program wrote fs:[0] at ..., bytes ..., raised | only repaired, watchpoint yes | no".
  Not covered: a load from `fs:[small offset]` reads the host's data instead of raising {0, 0}; a store at another small offset
  overwrites them silently (`fs:[8]` when it becomes 0 and `fs:[10h]` are put back by the next signal); AVX stores, `xadd`, `cmpxchg`,
  `bts`, `stmxcsr` and shifts at `fs:[0]` are only repaired; after `add`, `inc`, `or` ... the flags are those of the operation, after a
  4-byte `xchg` the upper half of the register is 0.
- **The way of an int3** (x64, `SIGTRAP`; some programs raise tens of thousands a second): its handler blocks no signal and ends with a jump
  to `KiUserExceptionDispatcher` that loads the registers and the XSAVE image from the signal frame (`tt_trap_go`), instead of
  `rt_sigreturn`: each change of the signal mask takes a lock of the whole process in the kernel. `tt_trap_entry` notes its frame in
  `tt_sig_top::trap`; a signal that comes in between, at any instruction, is queued again by `tt_sig_wait` with everything blocked, and the
  handler then ends with `rt_sigreturn` as the others do (`uc_link` says so). So no handler ever sees a thread half way. The rare ends (the
  watchpoint at `fs:[0]`, a host library's handler, steps in the runtime's code, RF or another SS) go that way too (`trap_block`).

## Direct system calls (`src/syscall.cpp`)

Games, launchers and DRM (RDR2, Detroit: Become Human) execute `syscall` with Windows' numbers, read the
numbers from ntdll's stubs, run copies of them or jump to the `syscall` inside one.
- **Syscall User Dispatch** (Linux 5.11) on every Windows thread (`thread_bind`). The one range the kernel lets
  through is libc's code, where every Linux system call of the runtime comes from (Titania makes none itself;
  the range must hold libc's signal return trampoline). The selector byte (local-exec TLS) says BLOCK for the
  thread's life: no flip at builtin entries, so a builtin call costs nothing extra and a Linux system call the
  kernel's check (+3-11 ns). Rejected: a flip at every PE/runtime transition (thousands of exports, callbacks,
  APCs, exception dispatch; Wine has one dispatcher where Titania has none).
- **SIGSYS**: from the program's code (anything but an ELF object ld.so loaded, `_dl_find_object`, and the vDSO;
  no locks) the handler sends the
  thread to `tt_sud_nt_entry`: the builtin of `eax & 0xFFF` with the Windows x64 convention (`r10`, `rdx`, `r8`,
  `r9`, stack arguments copied by count), NTSTATUS in `rax`, back after the instruction. Bit 12: win32u's table.
  Unknown numbers: `STATUS_INVALID_SYSTEM_SERVICE`; known but unimplemented: `STATUS_NOT_IMPLEMENTED` for ntdll and
  NTSTATUS-returning win32u families, `0` for other win32u calls (logged once per number).
  From host code (ld.so, the vDSO's fallback, a library's inline system call): `tt_sud_host_entry` repeats it
  with the selector at ALLOW for one instruction (~0.7 us; a resume stack of 8 for nested SIGSYS). The selector
  is a function of the PC (`tt_syscall_pc_set`): a stopped thread whose context is replaced, NtContinue and the
  exit_jmp path reset it; SuspendThread stops in the host entry only on the call itself (ld.so's: busy). A host
  `rt_sigreturn` goes to libc's `__restore_rt`. SIGSYS is unblocked on every bound thread (host threads given a
  TEB may start with all signals blocked; a blocked SUD SIGSYS kills the process). `int 0x2e` in the program's
  code takes the same way (seh.cpp). The handler only rewrites registers.
  **The trap flag** crosses a system call as on Windows: the entry runs without it, the exit's `popfq` puts it
  back, the CPU traps at the final jump (`tt_sud_step_jmp1-2`; `int 2e`: a `popfq` right before its `iretq`) and the fault handler reports the single step at
  the address the call returns to (rax the result, rcx = that address, r11 = the flags with TF). A step into a
  stub's builtin (the program single-steps ntdll's stub) is turned into that same path with the stub's `ret`
  (stub + 0x14) as the return. No cost without TF. 32-bit: a step ends at `call fs:[0xC0]` (not done).
- **The calling thread's own context** (`Nt{Get,Set}ContextThread`, kernel32's wrappers; x86-64): the exports are
  entries in `seh_asm.S` that capture the caller's frame (`tt_self_context`). Get reports it as the return from
  the system call (Rip = the stub's `ret` or the address after the program's `syscall`, Rsp = the return slot, the
  non-volatile registers). Set decides by the parts asked for: none succeeds and changes nothing; debug registers
  are perf breakpoints; control, integer (non-volatile only, a system call frame) and floating point go into the
  frame and the call leaves through it (`tt_self_context_leave`, rax = STATUS_SUCCESS), through the
  instrumentation callback when one is set; with TF the step is reported at the new Rip itself. A Rip that is
  no address raises the access violation { 0, -1 } there (NtContinue too). Segments are accepted and ignored; the
  XSTATE part's YMM upper halves are saved at the entry and loaded on the way out (see XState below). 32-bit: no
  frame, those parts stay ERROR_NOT_SUPPORTED (XSTATE: the live registers).
- **Stubs**: ntdll's `Nt`/`Zw` exports (x86-64; imports, GetProcAddress and the export directory agree) are
  32-byte stubs after the thunks, one per number (unimplemented ones too, exported, so sorting the Zw exports by
  address gives the numbers), with Windows' bytes up to `syscall; ret`;
  `KUSER_SHARED_DATA.SystemCall` is 1, so the `jne` leads to `jmp [0x7FFE1000 + 8n]` (a table page next to
  KUSER_SHARED_DATA) into the builtin. Absolute, so a copy runs the same way.
- **Numbers**: `src/syscall_table.inc`, Windows 10/11 `ntdll` SSNs (Titania reports Windows 11 24H2 build `26100`;
  both x64 `mov r10, rcx; mov eax, <SSN>` and WOW64 i386 `mov eax, <SSN>` stub prologues match 19/19 `win_oracle`
  probes on `10.0.26100`), with argument counts.
- **win32u.dll** (`src/win32u_table.inc`): Wine's `win32u.spec` subset of Windows 10/11's win32u exports and argument
  counts, plus the Windows 11 `NtUser*`/`NtDComposition*` calls `win32u_ext.cpp` adds (its data and `ABI_Get_*`
  exports are no system calls), numbered `0x1000 + index` in C-locale name order (unlike ntdll's Windows SSNs; win32k numbers
  shift between Windows builds and programs normally read them from the stubs; hard-coded win32k numbers are a
  known limit). Initialised lazily on the first load or system32 image read of `win32u` (`tt_win32u_init`: zero startup
  cost for processes that never touch it), with stubs as ntdll's (x86-64: in its image, export directory, system32 file;
  table slots at `0x7FFE1000 + 8 * number`). Calls served directly by user32/gdi32 builtins (`w32_forward`) plus
  adapters (`NtGdiCreateSolidBrush`, `NtUserFindWindowEx`, `NtUserQueryWindow`, `NtUserBuildHwndList`) go there;
  unimplemented NTSTATUS-returning families (`NtGdiDdDDI*`, `NtDxgk*`, `NtDComposition*`/`NtComposition*`/`NtCompositor*`
  and `*Composition*`, `NtFlipObject*`, `NtTokenManager*`, `NtRIM*`, `NtMIT*`, `NtModerncore*`, `NtKST*`,
  `NtUserBuild*List`, `NtUserGetPointerInfoList`) answer `STATUS_NOT_IMPLEMENTED`, the rest `0`. x86: plain exports
  (stdcall unimplemented thunks pop `4n` bytes for known arities `0..17`, `0` for unknown `-1`) and `Wow64Transition`.
- **WOW64**: 32-bit `call fs:[0xC0]` (`WOW32Reserved`, also exported as `ntdll!Wow64Transition`) goes to
  `tt_wow64_transition` (same table, stdcall).
- Off: `TITANIA_SYSCALL_DISPATCH=0`, a kernel without it (one `TITANIA_DEBUG` line), the EOS anti-cheat
  bootstrapper (it makes Linux system calls itself). Limits: a thread-creating `clone` outside libc on a Windows
  thread is not supported; a host library that installs its own SIGSYS handler later takes dispatch over (as in
  Wine); with a clocksource the vDSO cannot read every clock read pays the host round trip.
- **Instrumentation callback** (`src/instrcb.cpp`, NtSetInformationProcess class 40, x86-64): while one is set the
  table page sends every system call stub (ntdll and win32u) to `tt_instr_nt_entry` (none set: the plain table, no
  cost), which calls the builtin and goes on in the callback with r10 = the stub's `ret` (ntdll or win32u stub + 0x14),
  rax = the status/return value, rcx = the callback, r11 = the flags; `tt_sud_nt_entry` the same with r10 = after the
  program's own instruction. Hardware
  exceptions enter the exported `KiUserExceptionDispatcher` with Windows' stack (CONTEXT at rsp, EXCEPTION_RECORD at
  rsp + 0x4f0, trap flag off as Windows clears it), through the callback when one is set; user APCs and a new
  thread's start always go through `KiUserApcDispatcher`/`LdrInitializeThunk` (a captured CONTEXT, NtContinue back
  through ntdll's NtContinue stub; hooks on them fire; the thread start's CONTEXT is the initial one, a hook's change
  of its Rcx, Rdx, Rip or Rsp takes effect), through the callback when one is set. NtContinue: never. The TEB's InstrumentationCallback*
  fields are the callback's. A fault at the callback's own address is dispatched without it. A callback that handles
  a fault itself (Denuvo's) leaves no "dispatching exception" line, so with TITANIA_DEBUG the fault handler logs
  each one it sends there (`log_icb_fault`, once per code and address in the process, the first 256; not single steps
  or execute faults whose fetched address is the program's PAGE_NOACCESS/reserved memory, which is code decrypted on
  demand, also when the instruction starts on the page before); an execute fault also names `[rsp]`, who jumped
  there, with the 64 bytes before it, the six qwords at `[rsp]` and the general registers. With TITANIA_DEBUG the loader also logs the first Win32
  call of each site that goes through a program's hook on an ntdll export (`tt_ntdll_hooked_slow`: the export, the
  hook's first bytes and its jmp target, after nop/0x66 padding). Such hooks are called through kernelbase's in-image
  trampoline (`tt_hooked_nt`, src/nt_hook_call.h; the raise page + 0x40, with .pdata on x86-64), so their return
  address is in kernelbase's MEM_IMAGE and unwinds to the caller, as on Windows. On x86-64 the Win32 exports that get
  there are exported as `TT_NT_BRIDGE` stubs: while ntdll is patched they enter seh_asm.S's `tt_ntb_bridge`, which
  pushes the caller's non-volatile registers below its return address in the layout of the trampoline's MSVC-shaped
  frame; the trampoline points rbp (its frame register) at that record, so the hook's .pdata walk goes hook ->
  kernelbase -> the Win32 caller with its rsp and registers, over the host frames between (ARC Raiders' runtime.dll
  failed fast on them). `tt_seh_frames_left` drops records an unwind leaves; a hook's own runtime calls (bit 0 of
  `tt_ntb_frame`) and records off the current stack fall back to the trampoline's own frame. Not covered:
  KiUserCallbackDispatcher, Win32 functions (no system calls inside the runtime), NtRaiseException (no kernel
  round trip), the main thread's start, r10 of a stub copy outside ntdll (ntdll's own stub), the Rip a hook on
  NtContinue sees for a thread start (`tt_instr_kiuser_resume` in the host binary, not RtlUserThreadStart; the
  Rip/Rsp LdrInitializeThunk saw are in P6Home/P5Home; a hook that changes that Rip leaves the start trampoline
  for good instead of moving the start; showing RtlUserThreadStart would need NtContinue itself to recognise the
  start's CONTEXT); 32-bit:
  STATUS_NOT_SUPPORTED. Another process: its handle broker.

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

**Console input** (`src/console_input.cpp`). One queue of records serves `ReadConsoleInput`, `ReadConsole`, `ReadFile`,
`_getch` and waits on the handle. Whatever arrives (typed keys, `WriteConsoleInput`) is handed to the oldest waiting read
inside the call that brought it, as conhost does, so a later read never gets in first. Only one thread of a process reads the
terminal at a time. A pending `WaitForSingleObject` reads nothing: the watch thread only looks whether something is there,
because the input may be for another process of the console. What a read leaves over stays for the next one: the rest of a
line, and the rest of the bytes of a character that did not fit (`mb_rem`).

**The terminal's mode** (`src/console_tty.cpp`) belongs to all processes of the console. Each one notes in the console's
shared memory what it does with the terminal (line read, key read, wait), and the mode follows from these notes and
`SetConsoleMode`; no process restores what it found. A look at the input (`PeekConsoleInput`, a wait with timeout 0)
leaves the mode as it was: the terminal goes to non-canonical mode only for the moment in which its bytes are counted, at
most every 10 ms. A wait is raw: on Windows only a read of text edits and echoes. Between two looks without a wait the
terminal still edits and echoes. Other programs use the terminal as well. Behind a pipe (`PROGRAM | less`) a wait is raw
only when the program has asked for keys (`ReadConsoleInput`, `PeekConsoleInput`, `GetNumberOfConsoleInputEvents`,
`_getch`, `_kbhit`, or a mode without `ENABLE_LINE_INPUT`); otherwise it keeps the terminal's mode and looks every 50 ms.
The limit of that: a program behind a pipe that has not asked for keys yet, also after it read lines, loses a Backspace or
Ctrl+U typed in a wait, because `less` saves the terminal's mode after its first input and would leave the shell in a raw
one. Where a script goes on when the first process of the console has left it, by its end or `FreeConsole`, while its
child lives, only a read changes the mode, and a wait sees whole lines only while `ENABLE_LINE_INPUT` is on. Different
from Windows: Backspace does not take back characters that were typed before such a look. What is typed in raw mode is
shown by the read that takes it, as conhost does; counters in the shared memory say which bytes the terminal showed
already, and `TITANIA_TEST_TTY_WAIT` (with `TITANIA_TEST_HOOKS=1`) makes the moment between a change and the count longer.
The last process puts the user's mode back, and so does the process a job control shell waits for, and `SIGTSTP` before it
stops. When that process was the console's first one and has ended, no child of it changes the mode any more: the shell takes
the terminal back a moment later. That does not hold for `PROGRAM | cat`: there the shell waits for `cat` as well. `tt_console_exit()` does it; every way out calls it that this process takes itself: the normal exit, `__fastfail`,
a crash, `abort`, the debugger's end, and the signals of `tt_tty_signals`. A new `_exit` or `SIGKILL` on itself needs that
call too, in `seh.cpp` as well as in `seh32.cpp`. `SIGKILL` from outside (also `TerminateProcess` from another process)
runs nothing: after a read of keys or a raw wait, the next change by a process of the console puts the mode back, and
without one the terminal keeps the raw mode. After a read of a line the terminal still edits and echoes, but Ctrl+D and
Ctrl+Z stay plain characters. That limit is accepted, because nothing can run after `SIGKILL`: bash puts all of it back
for itself, zsh only editing and echo, so there the special keys stay off for the programs after it until `stty sane`. The
same holds for a fault handler that faults in itself (`tt_sig_last_words`), which can call nothing. `SIGCONT` sets the
console's mode again. For a console program with a `SetConsoleCtrlHandler` handler `SIGHUP` (the terminal was closed) and
`SIGTERM` are `CTRL_CLOSE_EVENT` (`src/kernel32_more.cpp`): however the handler returns, the process ends by that signal, at
the latest 5 s after it (a kernel timer sends the signal again), and a read of the closed terminal does not return before
that, because the end of the input would end the program while its handler saves. Without a handler the signal ends it at
once. Ctrl+D is character 4 of the line, as on Windows; only a closed terminal ends the input. The
first output asks the terminal for the cursor position (`ESC[6n`) and waits 200 ms at most. The answer comes as if it was
typed, over a slow connection later than that: for 10 s whoever reads the terminal takes it out, and a line read edits
and echoes itself meanwhile. An answer that comes after the program's end goes to the shell. Which
descriptor a console handle has (0 input, 1 and 2 output) is its role; a child's inherited handle keeps it.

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
- **XState (AVX)** (`src/ntdll_rtl_ext.cpp`): with YMM in XCR0 the enabled features are 7 (else 3), also in
  `KUSER_SHARED_DATA.XState`. `InitializeContext{,2}`, `LocateXStateFeature`, the feature masks and
  `Rtl*ExtendedContext`/`RtlCopyContext` take both CONTEXT layouts (x64, x86), with Windows' lengths, a 64-aligned
  XSTATE (compacted: `CompactionMask` bit 63, XSAVEC). Thread contexts carry the YMM upper halves: a suspended
  thread's from its signal frame's XSAVE image (`tt_uc_ymmh`), the calling thread's from the entry (x64) or the
  registers (32-bit), a fault's in its context (`CONTEXT_XSTATE`, the XSTATE in the frame at 0x5c0 / 0x340); Set,
  NtContinue and RtlRestoreContext load them only when the XSTATE `Mask` has AVX (a `Mask` of 0 keeps the thread's,
  not Windows' INIT state), last before the return to the program (glibc's AVX code ends with `vzeroupper`).
  Not carried: another process's threads, a thread stopped inside the runtime (its live registers).
- **Hardware faults** (`SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGTRAP`) in PE code become SEH
  exceptions. The handler runs on the alternate stack, builds `EXCEPTION_RECORD`+`CONTEXT`
  on the faulting thread's stack, and redirects the thread into the dispatcher.
- **Memory faults in host code on a program thread** (`SIGSEGV`/`SIGBUS`: a bad pointer handed to an
  API, a bad callback Titania called) are the program's exception too, an access violation, or an in-page
  error (`C0000006`, `tt_in_page_error`) where the host cannot read or write a page of a file view, as
  Windows raises it inside the system DLL: dispatched with the real context (a handler that repairs the memory continues
  the host code; the frame lies below the host code's red zone). On x64 the walk goes on at the
  innermost program frame above the fault: `src/seh_host_unwind.cpp` steps the host frames with their
  DWARF CFI in the signal handler (libgcc for the integer registers, the FDEs' rules for xmm6-xmm15)
  and the dispatcher takes that context when it meets the host frames (`host_fault_resume`). No
  program frame (a thread's start) or no usable CFI: vectored handlers and the top-level filter only.
  On i386 the handlers are on the frame chain, nothing to step. A `tt_seh_guard` with host code only
  between it and the fault takes it before any frame of the program. `ExceptionAddress` and the
  context's `Rip`/`Eip` are the host pc (needed to continue the host instruction): outside every
  module, `RtlPcToFileHeader` and `RtlLookupFunctionEntry` answer NULL, so a program's own stack walk
  from that context sees a leaf frame there; Titania's dispatch starts at the program frame instead.
  Never silent: each dispatched host fault logs one signal-safe line at the default level (signal, pc
  as host object+offset, thread id, fault address), once per site (the host pc, or the host caller's
  return address for a call into program memory that cannot run) and signal, up to 64 sites per
  process, then one line that further ones are not logged (a fixed count was used up by Denuvo's
  expected faults and hid the crash after them). Host frames are left without cleanup, so a fault that can only be a
  bug of the runtime stays fatal, with that line and the reason (`tt_host_fault_fatal`, `seh_diag.h`):
  inside a no-suspend region (`tt_nosuspend > 0`: a lock of the runtime is held, a handler would hang
  on it), unless each lock held has an entry in the call's frames that an unwind gives back
  (`tt_regions_undone`: GDI's, DirectDraw's and every `tt::UnwindLock`; other code that holds a lock
  while it touches program memory must probe first, `tt_probe_*`), with the stack pointer on the alternate signal stack (inside one of the runtime's handlers), or at a
  fault address inside a host ELF object (`_dl_find_object`: the runtime's or libc's own data, never
  a program's pointer). Unhandled,
  the log names the host object and offset. Other faults in host code (`SIGILL`, `SIGFPE`, `SIGABRT`,
  any fault on a thread without TEB) stay fatal with their default action (core dump), after a
  signal-safe line that is always printed: signal, address, object+offset, thread id.
- More on program faults:
  Code without a module or JIT table is the program's when it runs in memory the program
  allocated (the region table, `tt_vm_program_prot`; no `dladdr` in the handler): its fault is
  dispatched and the unwinder treats it as a leaf, as Windows does. Titania's thunk pools and
  host JITs are not in the table and stay host code. An instruction fetch fault (`PF_INSTR`) is
  decided by the return address at `[rsp]` (a NULL function pointer called by Titania, or an
  unreadable stack, stays a host crash). A leaf walk ends at a return address that is not the
  program's, so a walk never scans the stack. The handlers read the faulting code and stack only fault-safe (`tt_peek_u16`,
  `tt_peek_word`): an execute fault's pc is unreadable.
- **Traps by their vector, as Windows names them** (`seh_diag.h`): #DB (TF, ICEBP, a debug register) is a single
  step after the instruction, #BP a breakpoint one byte back; `int 2d` the debug service (STATUS_BREAKPOINT 3
  bytes on, context 2 bytes on, one parameter rax; in 64-bit code rax 1/3/4/5 raise nothing), `int 2c`
  `int 2c` STATUS_ASSERTION_FAILURE, `int 29` fast fail, `int 2e` a system call, any other `int n`
  (including `int 0x80` on both x64 and i386 via `PR_SET_SYSCALL_USER_DISPATCH`; raw 32-bit compat
  `sysenter`/`syscall` rewrite `pt_regs->ip` to the vDSO landing pad inside Linux before SUD runs) and #GP/#SS/#NP an
  access violation { 0, -1 }; #OF STATUS_INTEGER_OVERFLOW, #BR STATUS_ARRAY_BOUNDS_EXCEEDED; #AC
  (an unaligned access with EFLAGS.AC): in 64-bit code the thread's first one is dispatched once with AC in the
  context (STATUS_DATATYPE_MISALIGNMENT, the code assumed), every later one and the runtime's own code just run
  with AC cleared (Windows keeps AC in the program's flags, not done); 32-bit code: none, as on Windows. Not
  decoded: a bad LOCK prefix comes as illegal instruction.
- A handler's "continue execution" goes through ntdll's `NtContinue` stub (as `KiUserExceptionDispatcher`), so
  a program that rewrote the stub sees it.

### Exceptions that leave a callback of the program

A host frame between the program's callback and the program's caller of the API is walked like any other (x64:
`host_stop` in `src/seh.cpp` asks `tt_host_ctx_caller` for the next program frame, in both phases; i386: the frame
chain passes it). So the program's handler around the API call is reached, `__finally` blocks and C++ destructors on the
way run in order, and an uncaught exception ends the process with its own code. Nothing is done on a normal call: the
cost (a CFI walk) is the exception's. An exception that ends below the next API pays none either: every handler, filter
and `__finally` call notes where its host stack began (`dstack_low`), and a stop there needs no walk (test:
`TitaniaSehGuardTest(NULL, NULL, 0x7E57000A)` counts them). A walk may touch a new stack page: the fault handler grows the
stack before it lets `tt_unwind_guard` take the fault. Three outcomes, as recorded on Windows 11 (`tests/callback_exceptions_1440.c`):

- **The handler is reached**: the default.
- **C000041D**: a call Windows' kernel makes (`tt::KernelCallback`): messages the kernel sends (WM_CREATE, WM_DESTROY, WM_PAINT,
  another thread's SendMessage, everything sent with `from` 0), hooks, WinEvents, EnumDisplayMonitors. The unhandled
  filter runs, then the process ends, whatever handlers are further up.
- **Swallowed**: `tt_seh_guard` around the callback: TimerProc, DllMain, TLS callbacks, EnumResourceTypes/Names
  (EnumResourceLanguages reaches the handler).
  On x64 it refuses once the walk came through another API (DllMain -> InitOnceExecuteOnce -> raise is unhandled); Windows
  swallows it (sweep143, CBK-1), and so does i386.

What a builtin holds across a callback must go back when an exception or a longjmp leaves the frame, where no destructor
runs: a mutex with `tt::UnwindLock`, a count, pin or thread-local mark with `tt::UnwindUndo`. The undo entries and the
guards are lists in thread memory, one set per fiber (`tt_seh_fiber_swap`), never links through the stack: a jump that
nobody reports (`__builtin_longjmp`) leaves entries behind. A program that switches stacks by hand (boost.context) has one list for
all its stacks: a return, an unwind and the next entry run only what lies below them on the stack they are on, by the TEB's bounds
(`tt_stack_low`); the thread's end runs what is made with `at_end`, whatever the stack. The thread's next unwind past their frames runs the undo
entries, and so do the return of the call around them (`~UnwindUndo`, `UnwindUndo::back`) and the next entry, inside its constructor: give it a function that reads the value to put back, and make
the entry before the change. On i386 each entry pushes a registration record too: longjmp unwinds to the fs:0 of its setjmp, so
only a record tells a jump that stays inside a callback from one that leaves the call, and longjmp of Microsoft's static C runtime
calls RtlUnwind only when fs:0 changed. A jump that leaves fs:0 as it was in the callback leaves it at a record of a call that is
gone, so the dispatch and RtlUnwind know these records, and what follows them, by their entries, never by reading the stack
(`undo_entry`), and an entry that goes corrects whatever still names its record (`tt_undo_unlink`). `tt::KernelCallback` is such an
entry on i386, a guard on x64; a guard that ends takes only its own stack's with it (`guard_pop`). The entry of an mmio call has no record: recorded, fs:0 is the program's own after a jump out of an
MMIOPROC and its handler is reached; RtlUnwind leaves such an entry to the next one, the return or `tt_undo_left`. Not Windows'
answer: after such a jump out of a window procedure, a hook or a message of another thread Windows ends the program at the next exception (20 recorded rows,
sweep209); here its handler is reached. An unwind that met only such records leaves the locks further up alone. A guard or a dispatcher context counts only while the object on the stack
still names itself (`dstack_dead`). When the put-back itself calls the program, end the entry first (`UnwindUndo::end`).
Look at the recorded rows before you put something back: Windows leaves some state behind (RichEdit's ENM_CHANGE mask, the
playing mark of a DC after an enhanced metafile, a synchronous WinHTTP request's reference). A close that waits until such calls are over (`acmDriverRemove`,
`CancelMibChangeNotify2`, `EventUnregister`, a WinHTTP request's strand), and a call that refuses while one is in progress,
first ends what jumps left (`tt_undo_left`); a close never waits for the calls of its own thread (`tt_pin_count`): the last
of them frees the object (`acmDriverRemove` refuses inside the driver, except in DRV_DISABLE and DRV_FREE). `mmioClose` waits
for nobody (recorded): the last call that leaves the file frees it. A thread that ends in the call runs only the entries made with `at_end`, the ones others wait for; a thread that
TerminateThread stopped does not run again, so who ended it runs them (`tt_undo_thread_ended`), and so do the main thread and a
thread that ends on a fiber's stack, whose host threads stay: they must not look
at the TEB, the stack or thread-locals of their thread, except its pins. What is counted for another thread is counted and
listed (`UnwindUndo::held`), and given back and unlisted (`end`), under one lock, so that a thread ended anywhere has both or neither.

Near the end of the stack the search uses up the last pages itself, and the fault handler makes the overflow pending: the
return address into the program becomes a page that cannot be executed. Whoever reads return addresses (unwinders, stack
walks, the crash log, and what the stubs of `seh_asm.S` call with the context they took) asks `tt_real_return` for the real one.

## The Windows debugger API (`src/debugapi.cpp`)

A Windows debugger (x64dbg, WinDbg's user mode, a launcher's crash reporter) debugs another
Titania process without ptrace: the debuggee reports its own events.

- **Connection.** `CreateProcess(DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)` and
  `DebugActiveProcess` hand the debuggee one end of a `SOCK_SEQPACKET` pair through its handle
  broker (`HB_DEBUG`, same user and integrity level). A native port thread in the debuggee reads
  the debugger's replies. The debug object lives per debugger thread, as on Windows.
- **Events.** CREATE_PROCESS (image file handle, base, start address, TEB), LOAD_DLL for the
  static imports, the initial breakpoint (ntdll's `DbgBreakPoint` after the imports are loaded,
  `LdrpDoDebuggerBreak`), CREATE/EXIT_THREAD, LOAD/UNLOAD_DLL with `lpImageName` pointing at
  the loader entry's name pointer, OUTPUT_DEBUG_STRING, EXCEPTION first chance (before the
  vectored handlers) and second chance (instead of the top-level filter), EXIT_PROCESS. An attach
  reports the running process (CREATE_PROCESS, its threads and DLLs) and breaks in through a
  thread at `DbgUiRemoteBreakin`.
- **Stopping.** The reporting thread waits until `ContinueDebugEvent`; the other threads are
  frozen meanwhile, apart from their suspend counts (`tt_thread.dbg_frozen`: SuspendThread and
  ResumeThread neither see nor lift it), and a thread that starts meanwhile stops before it runs. `DBG_REPLY_LATER` makes the thread report the event again. Get/Set
  ThreadContext of a thread stopped at an exception read and change the context it resumes with
  (also from a 64-bit debugger on a 32-bit debuggee, `Wow64GetThreadContext`; a 32-bit debugger
  can not debug a 64-bit process: ERROR_NOT_SUPPORTED).
- **Ending.** The debugger's end closes the port: the debuggee dies with it unless
  `DebugSetProcessKillOnExit(FALSE)` or `DebugActiveProcessStop` detached it.
- **Honest answers.** `IsDebuggerPresent` (PEB `BeingDebugged`), `CheckRemoteDebuggerPresent`,
  `ProcessDebugPort/ObjectHandle/Flags` say true only for a debugger of this API; Linux ptrace
  and gdb are never reported. `ThreadHideFromDebugger` hides a thread's events.
- **Single steps and hardware breakpoints.** `EFlags.TF` and int3 become EXCEPTION_SINGLE_STEP
  and EXCEPTION_BREAKPOINT; a context with TF or RF resumes through `iret`. DR0-DR3/DR7 are
  `perf_event_open` breakpoints (no root; `perf_event_paranoid` <= 2) that deliver SIGTRAP to the
  thread, with DR6 rebuilt from the event. A step that enters Titania's own code ends there
  (the next exception is reported at the program's next trap), except across a system call (see Direct system calls).
- **Values of another process's thread** (`src/remote_thread.h`). A handle to such a thread has no `tt_thread` here
  (`tt_thread_obj_remote`): a function that keeps its value there asks the thread's own process (`tt_rthread_value`,
  `HB_TTHREAD` with the THREADINFOCLASS), or fails; it never reports success without the work. Names go both ways.
- **Minidumps.** `MiniDumpWriteDump` of another process (same architecture) reads its threads and their names
  through the broker (`HB_TTHREAD`), its modules from `PEB->Ldr` and its stacks with
  `ReadProcessMemory`; `ClientPointers` exception pointers are read from the dumped process.

# Testing and verification (detail; the rules are in AGENTS.md)

## Unit tests per API function
- At least one successful and one failing case per function, more wherever it has several error
  paths, flags, modes or edge cases worth pinning down (buffer sizes, wrap-around, A/W variants,
  32/64-bit differences). Put them in the subsystem's test program (`tests/<subsystem>.c`), grouped
  per function. This applies to new functions and to existing ones you change.
- Failing case: a call whose expected result is an error (invalid handle/parameter, too-small
  buffer, missing object, ...); check the return value *and* `GetLastError()`/NTSTATUS/HRESULT
  against the documented or Windows-observed value. Successful case: the return value and every output.
- Every bug found gets a regression test that reproduces exactly the input, state or sequence that
  was wrong, fails without the fix and passes with it (show both), and names the bug in a comment next to the check (also for bugs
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

## Reading a TITANIA_DEBUG log

With `TITANIA_DEBUG` or `TITANIA_FRAME_TRACE` set every line `tt_log`/`TT_TRACE` and the crash and relay writers write starts with a 13-byte time
stamp, `SSSSSSSS.mmm ` (CLOCK_MONOTONIC in seconds: one base for all processes of a run), then `[titania:<thread id>] `. (Linux' id, as in `ps`; a program and
Windows tools show 4 * id + 4, tests convert with `tests/linux_id.h`.)
Without it there is no stamp. About 50 direct `fprintf(stderr, "titania: ...")` messages (usage errors, start-up
failures) never have one, so a parser must accept both (`^([0-9]{8}\.[0-9]{3} )?`).

Lines a program can cause in a loop have a budget (`tt_trace_budget`, `src/process.cpp`): 200 of a kind, then `<what>:
further lines are not logged for up to 10 s`, then 20 more, and so on. Failing calls have a budget for each error code, so
the first `VirtualAlloc` that fails for want of memory is in the log however many others fail; a thread's first failed
`VirtualAlloc` with each error always is. A new trace of a failing call passes `&n[err % 64]`.

**Frame times** (`src/frame_trace.cpp`; with `TITANIA_DEBUG`, or alone with `TITANIA_FRAME_TRACE=1`). A frame lasts from
the return of one present to the return of the next. `frame hitch: 290.4 ms, usually 12.1 ms (Vulkan, window 0x10004):
pipelines 80.1 ms (128 x, longest 1.0 ms), the rest 210.3 ms; this thread: 139.4 ms on the CPU, 93 page faults + 0 from
the disk, preempted 201 x; all threads: 151.0 ms on the CPU, 210 page faults + 0 from the disk` is written for a frame
of at least 10 ms and more than 2.5 times the median of the 32 before it, or of 100 ms and more, once 16 are known. The first time of a cause
is the presenting thread's; `+ N ms on other threads` ran next to it (a pipeline compiled in the background does not
have to be the reason). `present` includes `SwapBuffers` waiting for the compositor. `other waits` are the presenting
thread's sleeps and waits for other threads, a vblank (`DwmFlush`) or I/O (`GetOverlappedResult`); `the rest` is its own
code, the driver, waiting for a CPU, and blocking file, pipe and socket reads and `select`. `log` is the time these
lines took to write (a slow terminal or disk).

With Direct3D (`(Direct3D, window ...)`) DXVK and VKD3D-Proton present on a thread of their own, so the causes and `this
thread` say nothing about the game's thread: `waited for the game's next frame` is what the line has for everything that
happened there, and pipelines the game's thread creates are `on other threads`. `present waits` is the time in
`vkWaitForPresentKHR`, with which VKD3D-Proton holds a game back until the compositor has shown an earlier frame: about
as long as the frame, it means that the compositor answered late. Thousands of page faults under `all
threads` are memory used for the first time.

The second line follows the frame back to the thread that held it up: `in that frame: thread 82 "dxvk-submit" waited
99.4 ms for a condition variable at d3d11.dll+0x1519f7, woken by 85 "dxvk-cs", which waited 100.1 ms for a condition
variable at d3d11.dll+0xaa77f, woken by 5 "Render thread", which waited 100.0 ms for time at game.exe+0x5a58; on the CPU
in the last 82.0 ms: ...; all threads: 2.7 ms, usually 2.1 ms per frame; calls: 3 VirtualFree`. It starts with the
presenting thread; each thread is shown with the wait of 5 ms or more that took the most of this frame (what for, and where the
program made the call) and who ended it; what of a wait lies before the frame does not count. A thread of the chain with most of
the CPU time held the frame up: it computed. If there is none, the last one decides: with a wait it waited for that (`time`:
`Sleep`; `for an event until its time limit`: nobody set it in time; `a completion port`: `GetQueuedCompletionStatus`; `a wake`: another thread ended a wait of which nothing more is known, on a
keyed event for example); `without a long wait`
it was in a call the trace does not see as a wait (reading a file, a pipe or a socket, `select`, the driver: see `fence
waits` and `present waits`), or was kept from running. The CPU times begin when the frame became late (1.5 times the
usual length, 5 ms at least and 100 ms at most), for the threads of the chain and the three busiest others; a busy thread outside the chain
is not what the frame waited for. A name is the one the program gave (`SetThreadDescription`), or Linux's; a thread that is gone can have
none, and has `(ended)` for its CPU time; `not measured`: there are more than 512 threads. The first thread after a
wake that Titania or the kernel made (a timer, the end of I/O) can be a helper of Titania.

`82 "Logic" 12.6 ms (asleep at 20 of 23 looks: futex_do_wait (system call 202), perhaps game.exe+0x5a58 19 x, ...)`: neither its
CPU time nor the wait that is shown accounts for the time (for half of it, if there is such a wait), so this is where it was in between: many short waits, or a wait that
Titania does not know (a file, a socket, the driver). The kernel's function and the system call are sure; the place in the program or
its DLLs is the innermost return address on its stack, `perhaps`, because a call that is over may have left it there. The
trace looks every 5 ms, from the moment the frame became late; a thread that did not run at all from then on is not looked at.

A line of its own, some ms after the others, says in whose code that thread computed: `82968 "Logic" from 14.1 to 60.1
ms into the frame of 60.1 ms (44.8 ms on the CPU) was in: game.exe 71 % (+0x3e0e600 40 %, +0x299800 12 %), kernel 12 %,
d3d12core.dll 9 %, Titania 8 % (tt_HeapAlloc 6 %); 5012 page faults + 0 from the disk; SleepEx(0) 0 x; the process read 12.3 MB, 8.1 MB from the disk` (an
example). It is the thread of the chain with the most CPU time, or the busiest of all when none of the chain had a
quarter of the late part: then `(not in the chain above)`, and it may have nothing to do with the frame. The kernel
notes where it is after every ms on the CPU (`perf_event_open`; nothing runs in the thread and no signal is sent to it),
from the moment it was found to be busy, which is at least 1 ms after the frame became late, for at most 1 s; the line
says which part of the frame that was, and the shares are of the time on the CPU in it. Less than 3 ms on the CPU make
no line. So a frame of 30 ms has about 15 samples: believe only what several hitches show.
- The program and its DLLs, and `d3d12core.dll`, `d3d11.dll`: with the three places it was in most, each a block of 512 bytes.
  Mostly there: the same work on Windows, or the translation of the graphics.
- `Titania`: with the functions. Much there is ours to repair. A small one that is called often shows up as itself; a
  call that Titania repeats for a driver is `tt_sud_host_entry`. A stripped `titania` has addresses instead of names.
  `Titania's kernel32.dll`: the stubs in the images of its own DLLs.
- `lib...so`: the driver or another library of the host. `code in no module`: made at run time, by the program (a protector, a
  script engine) or by Titania. One more line then says where that is: `code in no module: 97 % of it in one place (0x1faa8230404, 5 different
  addresses); in an exception, or gone from its handler by a jump, at 14 of 19 looks; another thread in the same 512 bytes at 0 of 19 looks;
  private memory 0x1faa8230000, 64 KB, protection 0x40: 100 % (+0x400 97 %, +0x0 3 %)`; all shares are of these samples. `One place` is 64
  bytes: nearly all of it there means a small loop, which waits or computes; the trace cannot tell which. The looks are every 5 ms. `In an
  exception, or gone from its handler by a jump`: an exception of this thread had begun and no handler had continued the program: it is still handled, or
  the handler left it by a jump of its own (each `__except` of a 32-bit program does), and the thread may be long past it. `0 of 19`: none is known. `Another
  thread in the same 512 bytes`: in the 5 ms before a look both threads were last seen in the same block of such code; often so, together
  with one place, is most likely a lock, but it can be the same work done by several threads. Then the
  three allocations with the most samples: base, size, the protection of those pages as `VirtualQuery` has it, and three blocks of 512 bytes.
- `kernel`: in system calls and page faults: what is left when the samples outside the kernel are taken off (`kernel, or not
  sampled`: the kernel has left some out).
- `SleepEx(0)`: how often it called `Sleep(0)` or `SleepEx(0)`: thousands mean that it waited for something by asking again and
  again (`SwitchToThread` and `NtDelayExecution` are not counted; they show as Titania's functions and `kernel`).
- What the process read since the frame became late (left out below 0.05 MB): with read calls, and from the disk, where a mapped
  file counts too.
`where a busy thread was is not known: the kernel refuses perf_event_open` is written once if it does: with
`kernel.perf_event_paranoid` at 3 or more (some distributions) it says how to allow it; a container's filter can refuse it too.

If the present itself took 5 ms or more, the lines of a hitch have one more: what it waited in, looked at
after 5 ms: `5.1 ms into the present: drm_syncobj_array_wait (system call 16) from libc.so.6+0x11a9ed, perhaps
libdrm.so.2+0x9d3f, perhaps libvulkan_radeon.so+0x1c2d3e, titania`: the kernel's function (system call -1: a page fault), then the
library whose code waits there. That one is sure (`?`: it is in none), also when it makes the system call itself; most
wait through `libc.so`. The others are the return addresses found on the stack, innermost first, each library once, up
to Titania (`...`: there were more): `perhaps`, because what calls that are over have left there looks the same. The one
that is waited for is most often the first `perhaps`, but believe it only when several hitches name it. A
`libVkLayer_...` or overlay library before the driver means a layer.

`usual frame: 16.7 ms, usually 16.6 ms (...)` instead of `frame hitch:` is one frame of each 10 s that was not late, with the same lines (`into the
usual frame of`), looked at from its first ms or two on: what holds a program that is slow all the time. It is within 1.5 times the usual length;
under about 5 ms it has too few samples to say where a thread was. `calls:` has its exceptions.

Ten lines per swapchain and 10 s, a frame of 100 ms or longer than all before it in those 10 s always (100 lines at most); the summary (`frames: ...
hitches: ...`) counts all of them. It also has the length that 5 % and 95 % of the frames stay below, and `changes`:
frames more than 1.5 times longer or shorter than the one before them, by at least 1 ms. Many of those with few hitches
(4 ms and 9 ms in turn) make a monitor with a variable refresh rate flicker. `changes: 0` alone does not mean even
frames: 7 ms and 9 ms in turn, or a slow swing between 5 ms and 14 ms, show only as a distance between the 5 % and the
95 % value. A program that goes from 200 to 30 frames per second has up to 16 hitches until the median has followed.
Last come the program's calls since the summary before that can stall a game (`calls: 59 VirtualAlloc, ..., 9 failed
opens, 3 threads started, 4 exceptions`; a kind without calls is left out). The timed functions are chosen when a
program looks them up, so without tracing they cost nothing.

## Wine parity tools
`gen/wine_gap.py WINE/dlls --summary` lists the Wine exports the builtins do not resolve (it asks
`build/titania --resolve`); `gen/import_census.py DIRS` counts which imports real PE files use;
`gen/import_gaps.py LABEL=DIR ...` does the whole census (docs/IMPORT_GAPS.md).
`tools/ccaudit.py build32/titania WINE/i386-windows [DLL...]` compares the bytes each i386 export pops (cdecl vs
stdcall, argument count) with Wine's i386 DLLs; mismatches and per-DLL counts, exit 1 on a mismatch. The i386
checks (`make check32`, `check32-affected`) run it as `check-cc` after their tests (`check32-affected`: full selections only; a mismatch fails the check after the run) with `WINE_I386` (default: the
system Wine's i386-windows); skipped without Wine i386 DLLs or when they are stripped (distribution packages): point
`WINE_I386` at a Wine or Proton build's `lib/wine/i386-windows`.

## When a test passes
`run NAME MARKER [rc=N] [skip=MARKER2] COMMAND...` in `tests/run_tests.sh`, the same serial and with `-jN`:
- Passed: exit code 0, `MARKER` in the output, no output line that starts with `FAIL`. A crash, a hang until the
  120 s timeout and any other exit code fail, also after the OK line; the FAIL line says which.
- `rc=N`: the test is about that exit code (a crash on purpose: 128 + signal, or the low byte of the NTSTATUS); exactly
  N passes. Never use it to hide a code: a test program returns 0 when it succeeds.
- `skip=MARKER2`: ends as SKIP, counted and listed apart from the passes. Only where this computer lacks what the test
  needs: `${NO_VK:+skip="X SKIP"}` (no Vulkan driver). No marker may accept a SKIP. A tool that is installed and fails
  is `cannot_run NAME WHY`: a failure.
- `sh -c` lines: end with the program's exit code (`out=$(...); rc=$?; ...; exit $rc`); `! command` never fails under
  `set -e`, write `if command; then exit 1; fi`.
- Every program in `TESTS` needs a run line (`tests/par_runner_test.sh` checks this and the rules above).
- `test_winhttpws_keys_1440` needs a host libcurl before 7.88 or after 8.11: with those between, WebSockets over TLS read
  and write without the records in memory that the test is about (`src/http.cpp`).

## Short runs
- `tests/run_tests.sh` (also `make check*`) refuses to start outside a sandbox: it wants / and the home directory read-only and
  no session bus. `TITANIA_TEST_NO_SANDBOX=1` is for a computer made for it; the GitHub workflows set it. The question is
  `tests/in_sandbox.sh`: every script that starts Titania begins with `. "$(dirname "$0")/in_sandbox.sh"`.
- `timeout -k 2 60 sh tests/sandbox.sh -w "$PWD/build" env TITANIA_TEST_ONLY='^files ' sh tests/run_tests.sh`: the sandbox of
  AGENTS.md; 32-bit: `-w "$PWD/build32" env TITANIA_TEST_BUILD=build32 ...`. Its private `/tmp` has no huge pages: with bwrap's own `--tmpfs` a prefix takes 1 GB of memory on kernels whose
  tmpfs default is `huge=always` (each small file 2 MB) and a third more CPU time.
- A run with `TITANIA_TEST_ONLY` spends 0.4 s on itself. A setup (server, clips, compositor) belongs between two `#@ TAG` lines
  behind `want TAG`, a check of the host into a function that asks once (`have_av`, `have_dbus`).
- What a test costs (x64): a program in a running session 0.08 s of CPU time, a session of
  its own 0.35 s (the service hosts and the prefix). So: many cases in one program, many programs in one session.
- Wait for the event, never for a time: a marker file or line, `until ...; do sleep 0.05; done` with a limit. A fixed sleep
  only where the time itself is tested.

## Parallel test runner
`make check -jN` (also `check32`, `check-affected`, `check32-affected`; `TEST_JOBS=N` or `TITANIA_TEST_JOBS=N`
win, `TEST_JOBS=1` builds in parallel and tests serially), inside `tests/sandbox.sh`, runs N tests at a time; a plain `make check` stays serial.
`run` queues the test; `tests/par_run.py` runs the queue at the end, each test with its own `TITANIA_PREFIX` (a
copy of one made at the start), `TMPDIR`, `XDG_RUNTIME_DIR`, `XDG_DATA/CONFIG/STATE_HOME` and PID namespace
(`bwrap --unshare-pid`: the HWND/atom/WNF/WinEvent tables in /dev/shm are per PID namespace, so tests never see
each other's windows; without bwrap: serial). Output and the `== N passed` line are as in serial mode, in
completion order. `run_dxvk` tests always run inline (GPU, presentation timing).
- `run_serial`: timing- or load-sensitive (tick, timers, `sync`, `kernelext`, `dwm`/`pace` resume, `dsound`,
  `midi` stalls, fake input devices, ...): a quiet serial tail after the pool.
- `par_serial_begin` / `par_serial_end`: a block that runs inline while nothing else runs (PipeWire, compositors
  incl. Weston at 144 Hz, /dev/uhid, /dev/uinput, tasksched's service that outlives a test); its `run`s keep the
  shared prefix and environment.
- `par_group NAME` (`""` ends it): tests sharing files in the test directory or a fixture run in order on one
  worker; `pfx:NAME` also shares one private prefix. `par_defer CMD`: a fixture's teardown, after the pool.
- An entry ends within 5 s (aim: 1 to 2 s), not counting its waiting for a processor: `build/test-times.tsv` has the times (that
  one, wall, CPU, name), an entry over 5 s fails the run unless `tests/long_entries.txt` names it, and that list only gets
  shorter. Not measured: a run with `TITANIA_TEST_JOBS=1` (the default, also GitHub's CI) and what runs inline
  (`par_serial_begin` blocks, `run_dxvk`, `remote_test`): look at those yourself.
- To split a long test: a shell script with `CASES="a b"`, a function for each and `cases "$@"` (`tests/in_sandbox.sh`), a C
  program with `PART(case)` and `part=a,b` / `part=rest` (`tests/parts.h`), and a run line for each. Nothing runs side by side
  inside an entry: the runner alone decides how many tests run at once.
- A queued test gets the environment exported when it was queued, its private dirs on top. An inherited
  relative `WAYLAND_DISPLAY` (the user's session) does not resolve in the private `XDG_RUNTIME_DIR`: such tests
  run headless under `-jN`.
- Unless bwrap is setuid, the PID namespace is also a user namespace: root-owned files show as nobody, setuid
  and file capabilities do nothing. Tests that depend on them: `run_serial` (the tail runs unwrapped).
- A test that fails only in parallel mode: rerun it alone (the 120 s timeout stays at N-way load), then group it
  or make it `run_serial`. A `MAKEFLAGS=-jN` exported in the shell makes a plain `make check` parallel too.

## Full run on a machine with a GPU
`tests/sandbox.sh` hides the GPU, so (after `make runtime test-bins`):
```sh
bwrap --ro-bind / / --dev /dev --dev-bind /dev/dri /dev/dri --proc /proc --tmpfs /tmp --tmpfs /dev/shm --tmpfs "/run/user/$(id -u)" \
    --bind "$PWD/build" "$PWD/build" --unshare-net --unshare-pid --die-with-parent --unsetenv WAYLAND_DISPLAY \
    --setenv PIPEWIRE_REMOTE titania-no-such-server --setenv TITANIA_TEST_WESTON 1 \
    --setenv TITANIA_DLL_PATH /path/to/dxvk/x64[:/path/to/vkd3d-proton/x64] sh tests/run_tests.sh
```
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
  `kill -ABRT` + `coredumpctl info <pid>` gives host stacks of all threads (a program that `run_tests.sh` or
  `sandbox.sh` started makes no core dumps: first `prlimit --pid <pid> --core=unlimited`).
- CI (`.github/workflows/tests.yml`, pushes to main): `make check`/`check32` in an Arch container (headless
  Weston, lavapipe, private PipeWire); `TITANIA_CI=1` skips what `tests/ci_skip.list` names (one reason
  each); failures are `::error` annotations, the counts a `::notice` (`tests/ci_annotate.py`).

## Benchmarks
`docs/BENCHMARKS.md` has the Titania-vs-Wine method and numbers; re-measure after changing hot
paths. Benchmarks need nice 0 (`sudo renice -n 0 -p $$` on the test VM) and alternated runs.

Costs that must not depend on the load of the PC are counted, not timed: `tests/step_count.py` runs a program with ptrace and
gives it the number of instructions and of locked writes between two marks (`tests/test_readers_1440.c`). Clock reads need
`STEP_NO_VDSO=1`: the vDSO is not counted, and that of kvm-clock never ends when it is stepped. In 64-bit programs libc is not
counted then either: its functions differ with the processor and its version.

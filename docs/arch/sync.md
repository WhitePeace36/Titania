# Synchronization (`src/sync.cpp`)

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
    and completion routines are exact: a timer has one APC to the arming thread, as Windows'
    timer has one KAPC, so expiries while it is queued add none and it keeps the time of the
    first; cancel and re-arm take it back; a relative timer without a routine that only this process has is
    watched by its only waiter instead (`timer_look`); closing the last handle of an armed timer stops the
    timer, a routine already due still runs. Named and inherited timers keep their state in a shared page like
    events: every process holding one schedules it, the first to see it due fires it under the
    page lock, so it keeps running after the setter exits; unnamed ones stay process-local.
  - *Private namespaces* (`CreatePrivateNamespace`): a namespace is a file named by a hash of its
    boundary descriptor next to the named objects; `alias\name` becomes a name in it.
  - *SignalObjectAndWait* locks both objects and queues the waiter before the signal becomes
    visible, so a `PulseEvent` provoked by the signal always reaches it.
  - *Becoming shared*: a local object moves into a page under its object lock (`tt_shobj_promote`), so `o->sh` is only decided on
    after that lock was taken; a look before it is a hint.
  - *Suspended waiters* take no event, semaphore, mutex or synchronization timer (`q1440.susp.*`): `wake_locked` passes over
    them, the signal goes to the next waiter or stays in the object, and the thread looks at its objects itself when it goes on
    (`tt_stops`). Named objects: every process does this for its own threads. An APC that came meanwhile goes first (`q1440.ways.*`).
  - *PulseEvent of a shared event*: the other processes look at the page when the event is reset already, so the page counts the
    pulses and a waiter notes the count when it starts to wait (`ev_page`, `pulses_look`).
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
  - Objects shared with other processes ([README.md](README.md#performance-design)) keep their state in a page under a
    process-shared lock taken after the local object lock (a futex word whose dead owner is taken over after a liveness check: the 64- and the 32-bit runtime share the page,
    so its layout has fixed-size fields only, versioned by its magic); a relay thread runs the same wake
    logic for changes made elsewhere. `futex_waitv` takes 128 words and queues all of
    them again on every call, so the objects live in groups of 31, one relay thread each (one
    thread below 32 objects); past 32 relays groups fill to the hard 127 (10000 objects: 80
    threads). A relay that cannot start leaves its objects to a running one (up to 127). Relays
    block all signals and get 64 KiB of stack above the static TLS. The wait returns the word that woke it: the relay checks that
    object only, and rescans its group only when the group changed or a word changed before the
    wait began. No timeout, no per-wake walk of all objects; signallers pay nothing extra.
- **ntsync backend (optional, not built).** Linux ≥ 6.14 ships `/dev/ntsync`, which implements NT
  semantics in the kernel (Wine 11 uses it). It would replace the futex fast paths with an
  ioctl per call (a syscall where Titania now needs none), so it only pays for cross-process
  objects; the per-object locks above already remove the global lock it was meant to remove.

## Clocks

Which host clock serves which Windows clock (`include/titania.h`, `src/kuser.cpp`):

| Windows clock | Host clock | Counts host suspend |
|---|---|---|
| GetTickCount(64), timeGetTime (kernel32 and winmm), timeGetSystemTime, message times (`GetMessageTime`, `MSG.time`), DirectInput time stamps | CLOCK_BOOTTIME (vDSO), 1 ms | yes, as on Windows |
| QueryInterruptTime(Precise), `KUSER_SHARED_DATA` InterruptTime/TickCount | CLOCK_BOOTTIME (page: as of the updater's last tick) | yes, as on Windows |
| QueryUnbiasedInterruptTime(Precise), RtlQueryUnbiasedInterruptTime | CLOCK_MONOTONIC | no, as on Windows |
| `KUSER_SHARED_DATA` InterruptTimeBias | CLOCK_BOOTTIME - CLOCK_MONOTONIC | it *is* the suspended time |
| QueryPerformanceCounter, Nt/RtlQueryPerformanceCounter (10 MHz), and every QPC value an API hands out: `DWM_TIMING_INFO` qpcVBlank/qpcCompose, `VK_TIME_DOMAIN_QUERY_PERFORMANCE_COUNTER_KHR` timestamps, IAudioClock/IAudioCaptureClient QPC positions, MFGetSystemTime and the presentation clock's system time, Windows.Gaming.Input reading time stamps | CLOCK_BOOTTIME (vDSO), 100 ns | yes, as on Windows |
| relative waits, `Sleep`, relative waitable timers, `timeSetEvent` periods | CLOCK_MONOTONIC | no, as Windows 8+ timeouts |
| user32's `SetTimer`, `SendMessageTimeout`, `MsgWaitForMultipleObjects`, low-level hook time limit, `IsHungAppWindow` (`tt_awake_fast_100ns`: QPC's TSC reading with CLOCK_MONOTONIC's anchor) | CLOCK_MONOTONIC | no (inferred from the waits: no recording of a Windows PC that slept) |
| GetSystemTime*, absolute waitable timers | CLOCK_REALTIME | wall clock |

After a suspend of N seconds GetTickCount, the interrupt time and QPC have all advanced by N s
(they are one clock: GetTickCount64 read between two QPC readings is never outside them), the
unbiased interrupt time has not, and `InterruptTime - InterruptTimeBias` equals it again. A frame
loop that spans a suspend sees one long frame from every clock, as on Windows. Wine reads
CLOCK_MONOTONIC(_RAW) for all of them and leaves InterruptTimeBias at 0.

**The page's clock while a program pauses.** The updater ticks every millisecond. It slows down only
while *every* thread of the program is in a wait that the clock knows and the process used less than
0.1 ms of CPU in 15.6 ms; it then ticks at the timer resolution of that program: 15.625 ms, or what it
asked for with `timeBeginPeriod`/`NtSetTimerResolution` (with `timeBeginPeriod(1)` a waiting program
therefore still wakes 1000 times a second, as on Windows). A program does not see the slow clock (on
Windows InterruptTime and SystemTime are at most 2 ms old): a known wait that ends, a new thread and
the first call that reads the page bring it up to date and return to 1 ms ticks. Our own threads with a TEB (the workers of the
wave functions, DirectSound, XAudio2, the MIDI synthesizer) count as waiting and their CPU time is taken off (`tt_own_thread`), except while they run a
callback of the program (`tt_program_call`): sound that plays leaves the clock slow.

A *known* wait stands inside a `tt_known_wait` (`src/util/known_wait.h`), which `tt_wait_syscall`, the
condition waits (`tt_cond_clockwait`) and `SyncIo::poll` contain: a mark in the thread's TEB block, two
plain stores around the system call. The barrier between "mark cleared, then the flag read" in the
thread and "flag written, then the marks read" in the updater is the updater's (`membarrier`), so a wait
costs the thread neither an atomic operation nor a system call. A thread in any other wait (a driver's
fence, DNS, a plain lock), and one that is suspended while it runs, keeps the clock at 1 ms: a new
blocking call that nobody marks costs wake-ups and never gives a late time. Mark a wait in which
threads of idle programs sit. The service
hosts (`services.exe`, the shared `svchost.exe`, the session's `explorer.exe`) run none of the
program's code and have no updater (`tt_kuser_stop`); `ReadProcessMemory` of another process' page
reads the caller's own, which is the same page on Windows.

**QPC and the host's CLOCK_MONOTONIC.** The compositor (`wp_presentation` feedback,
commit-timing targets), the Vulkan drivers (`VK_KHR_calibrated_timestamps`,
`VK_EXT_present_timing`), futex and `clock_nanosleep` deadlines all count on CLOCK_MONOTONIC.
Titania therefore keeps everything *internal* on CLOCK_MONOTONIC (the vblank grid of [graphics.md](graphics.md), its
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
- The page's SystemTime (`GetSystemTimeAsFileTime`, `GetSystemTime`) is CLOCK_REALTIME_COARSE, the
  time of the kernel's last tick. No file gets an earlier stamp than that, so one made after the time
  was read is never older. Kernels with ticks longer than 1 ms get the exact clock, whose steps stay
  within Windows' 2 ms; there a new file can still be a tick older. Newer kernels stamp a file whose
  times somebody has asked for with the exact time: where a file's time is handed out
  (`util/file_stamp.h`) the SystemTime goes up to it, so no file is newer than the time read next.
  The CRTs' `time()`, and msvcrt.dll's `_ftime`, read the page too; the UCRT's `_ftime` is exact.
- An absolute due time (waitable and pool timers, the timeouts of waits) is reached when the page's
  SystemTime is: `tt_kuser_until_100ns` says how long that takes, `tt_kuser_reach` is the end of a
  wait. The program never reads a time before the one it waited for, and no file it makes then is older
  (Windows, sweep260: 0 of 1800 and 0 of 200). Relative ones: CLOCK_MONOTONIC.
  The wait ends exactly, before the kernel's tick shows that time, so the page's SystemTime goes up to the
  due time by hand, and `files_reach` makes Linux (6.13 and newer) stamp files from there on, 5 us for
  each wait. On older kernels the wait lasts until the tick is shown, 1.3 ms on average; how long after
  its own time that is, is learned, so the wait looks for it once and not every 50 us.
- The time stamp counter as clock: steered every ms by at most 500 ppm. Is it 1 ms ahead all the same,
  or 1 ms behind twice in 5 s (once: a short suspend, QPC jumps to the kernel's clock), its rate is
  wrong. Ahead, QPC runs at half speed until the kernel's clock has caught up, 2 ms. If Linux still has
  tsc as its clock source (a time service corrects the system time, which also moves CLOCK_BOOTTIME by
  up to 8 %), the rate is measured again while the clock goes on; if not, Linux has given the counter
  up, and so does the process, for good.
- Code that needs a QPC value *now* reads `tt_qpc_100ns()`; code that needs a deadline or an
  interval reads CLOCK_MONOTONIC and never mixes the two.

`TITANIA_TEST_SUSPEND_OFFSET_MS=N` (or `N@T`: the gap appears T ms after the start; user32's test hook
`TitaniaTestSlept(N)` makes it when the test is ready) simulates a suspend of N ms and 51 ns for the tests; `-N` puts CLOCK_BOOTTIME N ms behind CLOCK_MONOTONIC, as a
time namespace can (the difference keeps its sign in conversions; only the page's unsigned
InterruptTimeBias is clamped to 0) (`TITANIA_TEST_SLOW_CLOCK_US=N`: the bias' clock reads take
N us, as with hpet; `TITANIA_TEST_NO_TICK_UPDATER=1`: no updater thread; `TITANIA_TEST_TSC_CLOCK=1`:
QPC and the tick counts from the time stamp counter also where Linux' own clock source is another one,
whose rate `TitaniaTestCounterRate` then falsifies, `=2`: and Linux changes its clock source then); `TITANIA_TICK_START_MS` shifts the interrupt time (tick wrap tests).

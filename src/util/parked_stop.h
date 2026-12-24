/* parked_stop.h: SuspendThread of a thread that sleeps in a wait for objects (sync.cpp wait_core) wakes nobody. The suspender
 * marks the thread's sleep word (tt_thread.wake_sleeping) instead of sending it a signal and waiting for the answer.
 * What makes that a real stop: the thread leaves its sleep only by exchanging the word for 0. So one of the two always sees
 * the other: it had the word back before the suspender's compare-and-swap (then it is stopped by a signal as any running
 * thread), or it finds TT_SLEEP_STOPPED, whatever woke it, and stops itself before anything of the program runs.
 * (A new context can take it out of the sleep as well: the stop handler clears the word then.)
 * Only a wait that keeps to this may sleep with TT_SLEEP_STOPPABLE; the others, and one inside a no-suspend region, use TT_SLEEP. Wakers only ask for "not 0". */
#pragma once
#include <stdint.h>

enum tt_sleep_word : uint32_t {
    TT_SLEEP = 1,
    TT_SLEEP_STOPPED = 2,     /* suspended in its sleep */
    TT_SLEEP_RESUMED = 3,     /* and resumed: it looks at its objects again, signals passed over it (wake_locked) */
    TT_SLEEP_STOPPABLE = 4,
};
/* tt_thread.susp_in meanwhile: stopped, as 1 and 5 are ((x & 3) == 1), but no registers are saved */
enum : uint32_t { TT_SUSP_IN_SLEEP = 9 };
void tt_stop_self(void);   /* process_suspend.cpp: the calling thread stops until its suspend count is 0 */

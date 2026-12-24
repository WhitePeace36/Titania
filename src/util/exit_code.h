#pragma once
/* The exit code of a process where everybody finds it: in the page its process list entry shares (proclist.cpp). Whoever ends
 * the process writes it, the first one counts: the process itself (tt_own_exit_claim; also in a signal handler) or the one that
 * terminates it. Whoever opens the process maps the page then and keeps it: its file goes with the process. */
#include "titania.h"
#include <memory>
/* as tt_spawn_shared's exit_code and exited: 0 runs, 2 being written, 1 written. In the page code is, before that, what a process
 * has that ended without a word: 1 (killed from outside), 0 once a job may end it that way (tt_own_exit_by_job) */
struct alignas(8) tt_exit_code { uint32_t code, state; };
static_assert(offsetof(tt_spawn_shared, exited) == offsetof(tt_spawn_shared, exit_code) + 4 && sizeof(tt_exit_code) == 8, "one layout");
typedef std::shared_ptr<tt_exit_code> tt_exit_ref;

/* false: another end came first */
static inline bool tt_exit_claim(tt_exit_code *e, uint32_t code)
{
    return tt_spawn_claim_exit((tt_spawn_shared *)((char *)e - offsetof(tt_spawn_shared, exit_code)), code);
}
/* bounded: one that died or was stopped between claim and publish would hold up the caller for ever */
static inline bool tt_exit_read(const tt_exit_code *e, uint32_t *code)
{
    uint32_t s;
    for (int spins = 0; (s = __atomic_load_n(&e->state, __ATOMIC_ACQUIRE)) == 2 && spins < 1000; spins++) sched_yield();
    if (s != 1) return false;
    *code = e->code;
    return true;
}
/* this process ends with code: for its creator and for everybody who opened it. False: another end came first, its code stays */
bool tt_own_exit_claim(uint32_t code);
/* from now on the kernel may end this process with the last handle of a job (spawn.cpp job::life): Windows 11 26100 gives it 0 */
void tt_own_exit_by_job(void);
/* the job of a process ends it (TerminateJobObject, KILL_ON_JOB_CLOSE), said in its page before the end itself; NULL: this process */
void tt_exit_by_job(const tt_exit_ref &exit);
/* our page for a program we create (CLOEXEC, -1: none); there, once we have ended: did our job end us, and with which code */
int tt_own_page_fd(void);
bool tt_page_by_job(int fd, uint32_t *code);
/* the exit code of the process pid that started at `start` (tt_proc_start's), also when it has ended and is not reaped yet */
tt_exit_ref tt_proclist_exit_code(DWORD pid, uint64_t start);
/* the exit code of a thread of that process, one of the last that ended; false: it is not among them */
bool tt_proclist_ended_thread(const tt_exit_ref &exit, DWORD tid, DWORD *code);
bool tt_proclist_thread_runs(const tt_exit_ref &exit, DWORD tid);   /* false: also one of more than the page has room for */
/* sleeping until a thread of that process ends: watch() first, then the look at the threads, then wait() with what watch() gave. It
 * returns at each end of a thread, at a wake(), at the limit (NULL: none); not when the process is killed: wake() then */
uint32_t tt_proclist_watch(const tt_exit_ref &exit);
static inline bool tt_proclist_watch_told(uint32_t seen) { return seen & 2u; }   /* false: an older Titania's process, which wakes nobody */
void tt_proclist_watch_wait(const tt_exit_ref &exit, uint32_t seen, const struct timespec *limit);
void tt_proclist_watch_wake(const tt_exit_ref &exit);

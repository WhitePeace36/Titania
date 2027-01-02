/* process_internal.h: declarations shared by the process.cpp group (process, process_env, process_suspend,
 * process_thread; see process.cpp) */
#pragma once

#include "titania.h"
#include "fingerprint.h"
#include "amd_gpu.h"
#include <atomic>
#include <sys/resource.h>
#include <dlfcn.h>
#include <string>
#include <vector>
#include <algorithm>
#include <asm/prctl.h>
#include <asm/ldt.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <linux/futex.h>
#include <unistd.h>
#include <stdarg.h>
#include <setjmp.h>
#include <dirent.h>
#include <strings.h>
#include <errno.h>
#include <time.h>
#include <pwd.h>
#include <sched.h>
#include <limits.h>
#include <ctype.h>
#include <signal.h>
#include <link.h>
#include <sys/auxv.h>
#include <ucontext.h>
#include <fcntl.h>
#include <sys/prctl.h>
#include <unwind.h>
#include <gnu/libc-version.h>

#define TT_NOSP __attribute__((no_stack_protector))
#ifdef __x86_64__
extern "C" WINAPI __attribute__((visibility("hidden"))) long tt_host_syscall6_ms(long nr, long a1, long a2, long a3, long a4, long a5, long a6);
#endif

extern char *tt_dll_path;
extern void tt_fls_thread_init(tt_thread *t);
extern void tt_thread_clear_nt_priority(tt_thread *t);
/* A CreateThread thread's way to its start routine, in tt_thread.resume_futex: created suspended, released
 * to start, in its start routine, or terminated before it got there. TerminateThread ends a thread that has
 * not reached its start routine by taking it to START_KILLED instead of stopping it where it is: on its way
 * there it holds Titania's own locks (the loader lock around DLL_THREAD_ATTACH, the heap's), and a thread
 * parked for good inside one blocked every later thread start. Bug: terminating a thread right after
 * CreateThread did that now and then (tests/process.c does it 50 times; under load the next thread hung). */
enum { START_SUSPENDED = 0, START_GO = 1, START_RUNNING = 2, START_KILLED = 3 };
static inline long futex_op(void *a, int op, int v, const struct timespec *t) { return syscall(SYS_futex, a, op, v, t, NULL, 0); }

/* defined in one file of the group, declared nowhere else */
extern pthread_mutex_t tt_env_lock;
extern char **tt_env;
void tt_suspend_init(void);
void tt_suspended_peb_restore(void);
WINAPI __attribute__((no_stack_protector)) void tt_look_arm(void);
void tt_look_wake(void);
tt_object *tt_thread_object_by_id(DWORD tid);
/* syscall.cpp (C++ linkage: the block-scope declaration in extern "C" tt_pe_ret_apply took C linkage without an earlier one) */
void tt_syscall_pc_set(uintptr_t pc);

namespace tt_process {
/* defined in one file of the process.cpp group and used by the others */
void apply_pending(tt_thread *t);
void thread_started(tt_thread *t, const tt_thread *creator);
/* around a call that starts a thread or a process (process_thread.cpp): Linux gives it the processors of the calling thread, Windows never does */
struct start_mask {
    explicit start_mask(bool process);
    ~start_mask() { if (pid) restore(); }
private:
    void restore();
    tt_thread *t = nullptr;
    pid_t pid = 0;   /* ours, when the calling thread runs on other processors now */
    const bool process;
};
extern __thread tt_thread *bound_thread;
extern __thread bool ensure_dtor_armed;
extern int create_fail_ms;
void drop_live(tt_thread *t, DWORD code);
int env_find(const char *name, size_t nl);
void *env_set_locked(const char *name, size_t nl, const char *value);
void env_free_evict(void *evict);
void peb_env_sync(void);
#if !TT_64
void peb64_params_sync_cwd(void);
void peb64_params_sync_env(void);
#endif
void freeze_gate(tt_thread *t);
void initial_context(const tt_thread *t, CONTEXT *c);
extern int live_threads;
extern int log_fd_cached;
extern tt_thread *main_thread;
bool mkdirs(const char *path);
void pe_thread_gone(tt_thread *t);
const char *prefix_path(char *buf, size_t n);
WINAPI DWORD resume_thread(tt_thread *t);
extern volatile int shutdown_in_progress;
extern bool spawn_service;
void susp_ctx_lock(tt_thread *t);
void susp_ctx_unlock(tt_thread *t);
bool suspend_begin(tt_thread *t, uint32_t *gen, bool wake_look = true);
extern pthread_mutex_t suspend_lock;
bool suspend_signal(tt_thread *t);
WINAPI DWORD suspend_thread(tt_thread *t, bool locked, DWORD *err = NULL);
void suspend_wait(tt_thread *t, uint32_t gen, uint64_t start, uint64_t seen, bool event = false);
void susp_release(tt_thread *t);
DWORD thread_context(tt_thread *t, CONTEXT *c, bool set, tt_ymm *ymm = nullptr);
tt_thread *thread_from_handle(HANDLE h, tt::Ref &ref);
bool thread_from_handle_ok(HANDLE h);
void thread_list_remove(tt_thread *t);
void rundown_terminated(tt_thread *t);
enum thread_end : uint8_t { THREAD_ENDS, THREAD_PARKS, THREAD_STOPPED };   /* t is the caller, whose host thread ends or stays; another thread, stopped for good */
void thread_let_go(tt_thread *t, thread_end how);
bool tt_thread_dead_exit_code(DWORD tid, DWORD *code);
WINAPI void __attribute__((noreturn)) tt_ExitThread(DWORD code);
int tt_log_fd(void);
int tt_log_fd_cached(void);
void tt_log_write_raw(const char *buf, size_t n);
void tt_log_flush_sync(void);
extern int bind_delay_ms, create_delay_ms;
} // namespace tt_process
using namespace tt_process;

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

struct TempResumeRetire;
extern TempResumeRetire *g_temp_resume_retired;
WINAPI __attribute__((noinline, cold)) void tt_temp_resume_drain_retired_slow(void);
static inline __attribute__((always_inline)) void tt_temp_resume_drain_retired(void)
{
    if (__builtin_expect(__atomic_load_n(&g_temp_resume_retired, __ATOMIC_ACQUIRE) != nullptr, 0))
        tt_temp_resume_drain_retired_slow();
}

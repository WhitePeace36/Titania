/*
 * The Windows debugger API: the debugger's side (WaitForDebugEvent, ContinueDebugEvent, DebugActiveProcess,
 * CreateProcess with DEBUG_PROCESS) and the debuggee's (its events, IsDebuggerPresent and the debug port queries,
 * the hardware breakpoints of the thread contexts).
 *
 * A debuggee has one port: a SOCK_SEQPACKET connection to its debugger, handed over through the debuggee's handle
 * broker (HB_DEBUG; hbroker.cpp checks the sender). A process created with DEBUG_PROCESS waits for it before any
 * DllMain runs, then reports CREATE_PROCESS, LOAD_DLL for what is loaded and the initial breakpoint (ntdll's
 * LdrpDoDebuggerBreak); an attached one gets those events from the port thread, the process frozen, and a break-in
 * thread (DbgUiRemoteBreakin) as on Windows.
 * An event goes out from the thread it is about, which waits for the debugger's ContinueDebugEvent. One event at a
 * time (the event lock), and every other program thread stops meanwhile (tt_freeze_others), as Windows freezes a
 * debuggee: apart from the suspend counts (a debugger's SuspendThread/ResumeThread during the event change only them,
 * the thread stays frozen until the continue), threads that start meanwhile stop before they run. A native thread,
 * the port thread, reads what the debugger sends: a continue (it lets the others go, releases the event lock and wakes
 * the waiting thread, so a thread terminated while it waited holds nothing up), detach, kill-on-exit, break-in. The
 * port closing (the debugger ended) ends the debuggee with kill-on-exit (the default), else detaches it. A thread
 * stopped at an event shows the event's context to Get/SetThreadContext (t->dbg_ctx): an exception's context is where
 * the thread goes on with DBG_CONTINUE. DBG_REPLY_LATER: the thread lets the others go and sends the event again (a
 * debugger that suspended it first gets it after ResumeThread).
 * The debugger: one debug object per thread (Windows keeps it in the TEB) with its debuggees' ports. WaitForDebugEvent
 * polls them and makes the event's handles (the process, a handle per thread (OpenThread's kind: the debuggee's broker
 * answers for its threads), the image file (the debuggee's descriptor, a regular file: the debugger opens no path it
 * names)); the process's and threads' handles are closed when
 * EXIT_PROCESS/EXIT_THREAD is continued or the debugger detaches, the files are the debugger's. A port that closes
 * without EXIT_PROCESS (the debuggee was killed) is reported as EXIT_PROCESS.
 * IsDebuggerPresent reads PEB.BeingDebugged, which the port sets and clears; the debug port queries
 * (CheckRemoteDebuggerPresent, ProcessDebugPort/ObjectHandle/Flags) ask the process itself. A Linux tracer (gdb,
 * strace) is not a Windows debugger: it changes none of these answers.
 *
 * Hardware breakpoints: Dr0-3/Dr7 of a context become perf_event breakpoints of that thread (PERF_TYPE_BREAKPOINT
 * with sigtrap: no ptrace, no privileges beyond perf_event_paranoid <= 2); a hit is EXCEPTION_SINGLE_STEP with Dr6.
 * Where the kernel refuses them the registers are kept and reported but never hit (logged once).
 *
 * A context changed at an event that is no exception: the debug registers count (send_event), and where it is recorded (q1440.change.*)
 * the trap flag and the instruction pointer: at CREATE_PROCESS, the first LOAD_DLL (trap flag), CREATE_THREAD (start_taken), at the
 * loader's breakpoint and a string (event_changed). Everything else changed there is dropped, and all of it at EXIT_THREAD.
 *
 * Not done: DBG_REPLY_LATER for an attach's synthetic events; single-stepping into the runtime's own code (a step that
 * enters a builtin function ends there: the program runs on to the next breakpoint).
 */
#include "titania.h"
#include "util/nested_suspend.h"
#define TT_BUILTIN_CACHED(dll, name) __extension__ ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* process_suspend.cpp */
#include "nt_due.h"
#include "util/named_object.h"
#include "util/nosuspend.h"
#include "util/unwind_undo.h"
#include "util/guest_copy.h"
#include "util/sa_copy.h"
#include "util/exit_code.h"
#include "util/readlink_str.h"
#include "console_session.h"
#include "util/wow64_mirror.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/filetime.h"
#include "util/poll_eintr.h"
#include "util/fd_pass.h"
#include "util/handle_rights.h"
#include "util/sig_entry.h"
#include "util/tls_pointer.h"
#include "remote_thread.h"
#include "loader_internal.h"
#include "util/loader_lock.h"
#include "seh_diag.h"
#include "nt_internal.h"
#include "module_lookup.h"
#include "util/known_wait.h"
#include "util/win_id.h"
#include "util/open_eintr.h"
#include "util/try_alloc.h"
#include "util/wow64_out.h"
#include <new>
struct SD_;
namespace tt_sec { bool probe_sd_read(const SD_ *sd, NTSTATUS *status); }
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <algorithm>
#include <vector>
#include <time.h>
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */
extern void tt_freeze_for_event(void);
extern unsigned tt_freeze_pause;

#ifndef __x86_64__
extern void tt_capture_fp_context32(CONTEXT *ctx);   /* seh32.cpp */
extern "C" void __attribute__((noreturn)) tt_restore_context_self32(CONTEXT *c, const uint8_t *ymmh);
extern uintptr_t tt_raise_return_pc32;   /* seh32.cpp */
#endif
extern "C" void tt_dispatch_signal(EXCEPTION_RECORD *rec, CONTEXT *ctx);   /* seh.cpp, seh32.cpp */
extern "C" WINAPI void tt_capture_context_self(CONTEXT *c) __attribute__((returns_twice));   /* (event_step goes back to where it was called) */

/* zero-syscall read-probe helper via tt_peek_table (symmetric to tt_probe_write_range in titania.h) */
static inline __attribute__((always_inline)) bool dbg_touch_read_byte(const void *a)
{
    __asm__ goto("1: cmpb $0, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(a) : "cc", "memory" : fault);
    return true;
fault:
    return false;
}
static inline __attribute__((always_inline)) bool dbg_probe_read_range(const void *p, size_t n, NTSTATUS *status)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + n - 1;
    if (!a || a > max || last < a || last > max) {
        *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    uintptr_t cur = a;
    for (;;) {
        if (!dbg_touch_read_byte((const void *)cur)) {
            *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : STATUS_ACCESS_VIOLATION;
            return false;
        }
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
static inline bool dbg_pseudo_handle(HANDLE h, bool include_process)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -2 || v == -4 || v == -5 || v == -6 || (include_process && v == -1);
}

volatile int tt_dbg_on;
__thread bool tt_dbg_ctx_given;   /* NtRaiseException: the event's debug registers are those of the program's CONTEXT, not the live ones */
extern void tt_xstate_ymm_set(CONTEXT *c, const uint8_t *ymmh);   /* ntdll_rtl_ext.cpp */
/* x86: what is left of a Dr7 when the thread runs with it: no reserved and global bits; nothing armed: 100h (recorded q1440.own.*, .never.*) */
#ifndef __x86_64__
static inline uint32_t dr7_kept(uint32_t dr7) { return dr7 & 0x55u ? dr7 & ~0xFCAAu : 0x100u; }
#endif
DWORD tt_main_thread_id(void);   /* process.cpp */
HANDLE tt_spawn_open(DWORD pid);   /* spawn.cpp */
HANDLE tt_spawn_open_access(DWORD pid, DWORD access, bool max = false);
DWORD tt_spawn_pid(HANDLE h);
bool tt_spawn_ended(HANDLE h);
bool tt_spawn_obj_ended(tt_object *o);
int tt_process_is_32bit(HANDLE h);
bool tt_pid_alive(pid_t pid);
HANDLE tt_thread_create_native(void *start, void *arg, DWORD *err);   /* process.cpp: CreateThread without a TEB, no DLL hears of it */

#define DBG_CONTINUE_              0x00010002u
#define DBG_EXCEPTION_HANDLED_     0x00010001u
#define DBG_EXCEPTION_NOT_HANDLED_ 0x80010001u
#define DBG_REPLY_LATER_           0x40010001u
#define STATUS_DEBUGGER_INACTIVE_  0xC0000354u

int (*tt_builtin_program_entry(const void *base, const char *unix_exe))(void);   /* builtin_programs.cpp */
#if !TT_64
extern uint8_t *tt_peb64_shadow;
#else
extern "C" void tt_k32_enum_wow64_host_modules(DWORD pid, void (*cb)(void *ctx, DWORD64 base, DWORD size, const WCHAR *wpath), void *ctx);
#endif
extern DWORD tt_thread_op_by_id(DWORD tid, int op, DWORD arg, CONTEXT *c, DWORD *out, tt_rthread_info *info);
namespace {
/* the port's records, the same in both runtimes */
enum { DBGM_EVENT = 1, DBGM_CONTINUE, DBGM_DETACH, DBGM_KILL_ON_EXIT, DBGM_BREAK, DBGM_NEWCHILD, DBGM_ATTACH_DONE, DBGM_ATTACH_RESUME, DBGM_ORIGIN };
struct dbg_msg {
    uint32_t op, tid, code, flags;      /* EVENT: code the event, flags 1: first chance, 2: no first chance of a trap of the processor (from a 32-bit program); CONTINUE: code the status */
    uint64_t a[8];                      /* per event (fill_* below) */
    uint32_t exc_code, exc_flags, exc_nparams, pad;
    uint64_t exc_rec, exc_addr, exc_info[15];
    char path[1024];                    /* CREATE_PROCESS, LOAD_DLL: the image's Windows path (UTF-8) */
};
static_assert(sizeof(dbg_msg) == 1256, "dbg_msg: one layout for both runtimes");

/* nowait: the debugger's side, which never blocks on a debuggee that stopped reading its port (false: treat it as hung) */
bool send_rec(int fd, const dbg_msg &m, int pass_fd = -1, bool nowait = false)
{
    iovec v = { (void *)&m, sizeof m };
    const int flags = MSG_NOSIGNAL | (nowait ? MSG_DONTWAIT : 0);
    if (m.op != DBGM_ORIGIN)
        return tt_send_fds(fd, &v, 1, &pass_fd, pass_fd >= 0 ? 1 : 0, flags) == (ssize_t)sizeof m;
    /* who sends it: checked by the kernel */
    msghdr h = {}; h.msg_iov = &v; h.msg_iovlen = 1;
    alignas(cmsghdr) char ctl[CMSG_SPACE(sizeof(ucred))] = {};
    const ucred me = { getpid(), geteuid(), getegid() };
    h.msg_control = ctl; h.msg_controllen = sizeof ctl;
    cmsghdr *c = CMSG_FIRSTHDR(&h);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_CREDENTIALS; c->cmsg_len = CMSG_LEN(sizeof me);
    memcpy(CMSG_DATA(c), &me, sizeof me);
    ssize_t r;
    do r = sendmsg(fd, &h, flags); while (r < 0 && errno == EINTR);
    return r == (ssize_t)sizeof m;
}
/* one record: 1, 0 at the end (the other side closed), -1 on an error; *fd: a descriptor that came with it; *from: the process
 * that sent it, when it says so (DBGM_ORIGIN) */
int recv_rec(int fd, dbg_msg *m, int *got_fd, int flags = 0, pid_t *from = nullptr)
{
    *got_fd = -1;
    iovec v = { m, sizeof *m };
    tt_fd_cred cred;
    int nfd = 0;
    ssize_t r;
    /* a peer that closed with records of ours unread makes the next recv ECONNRESET (Linux) though what it sent first is
     * still queued: read on (bug: DebugActiveProcessStop's DETACH was lost, the debuggee took it for a dead debugger) */
    for (bool reset = false;;) {
        r = tt_recv_fds(fd, &v, 1, got_fd, 1, &nfd, flags | MSG_TRUNC, from ? &cred : nullptr);
        if (r >= 0 || errno != ECONNRESET || reset) break;
        reset = true;
    }
    const int saved_errno = r < 0 ? errno : 0;
    if (from && cred.pidfd >= 0) close(cred.pidfd);
    if (r == 0) { if (*got_fd >= 0) { close(*got_fd); *got_fd = -1; } return 0; }
    if (r < 0) {
        if (*got_fd >= 0) { close(*got_fd); *got_fd = -1; }
        errno = saved_errno;
        return saved_errno == EAGAIN || saved_errno == EWOULDBLOCK ? -2 : -1;
    }
    if (r != (ssize_t)sizeof *m) { if (*got_fd >= 0) { close(*got_fd); *got_fd = -1; } return -1; }
    if (from) *from = cred.pid;
    m->path[sizeof m->path - 1] = 0;
    return 1;
}
DWORD gettid_(void) { return (DWORD)syscall(SYS_gettid); }
void set_pc(CONTEXT *c, uintptr_t pc)
{
#ifdef __x86_64__
    c->Rip = pc;
#else
    c->Eip = (DWORD)pc;
#endif
}
uintptr_t get_pc(const CONTEXT *c)
{
#ifdef __x86_64__
    return (uintptr_t)c->Rip;
#else
    return c->Eip;
#endif
}

/* ================================================================== the debuggee */

pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;   /* the port's install and teardown, the stopped threads' contexts */
int port_fd = -1;           /* our end of the debugger's port, -1: not debugged */
int start_sent;             /* CREATE_PROCESS went out: the other events may follow */
int exiting;                /* EXIT_PROCESS went out */
uint32_t attach_pending;    /* attach_events() is still delivering initial attach records */
uint32_t pending_breakin;   /* a break-in arrived while attach_pending was set (deferred until attach finishes) */
uint32_t port_gen;          /* futex: bumped when a port is installed (the DEBUG_PROCESS start waits for it) */
bool port_created;          /* true while current port came from HD_CREATED (not HD_ATTACH) */
bool kill_on_exit = true;
bool attach_answered = true;   /* the debugger was told that it has us */
bool no_inherit;            /* DEBUG_ONLY_THIS_PROCESS: our children are not debugged with us */
pthread_t port_thread;
bool port_thread_set;
bool detach_hold;             /* test hook (TitaniaDebugTest 9): after a detach the old port thread waits for the next port (2 s at most) */
uint64_t port_stall_until;   /* test hook (TitaniaDebugTest 3): the port thread reads nothing until then (100 ns) */

/* the event lock: 0 free, 1 held, 2 held with waiters (a futex mutex that the port thread releases for the event's
 * thread) */
uint32_t ev_lock_word, ev_serial, ev_exc_waiting;
/* the threads that wait for it inside a no-suspend region (the loader lock's): whoever has it need not wait for their stop
 * (tt_dbg_waits_for_event). One without room here is waited for. Only in a region: there nobody ends a thread before it is out */
tt_thread *ev_waiting[64];
void ev_lock(void)
{
    tt_nosuspend_enter();
    uint32_t c = 0;
    if (__atomic_compare_exchange_n(&ev_lock_word, &c, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    const bool outer_ns = tt_nosuspend > 1;
    tt_thread **mark = nullptr, *self = outer_ns && tt_thread_has_teb() ? tt_current() : nullptr;
    for (tt_thread *&w : ev_waiting) {
        tt_thread *none = nullptr;
        if (self && __atomic_compare_exchange_n(&w, &none, self, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) { mark = &w; break; }
    }
    if (mark && __atomic_load_n(&self->susp_count, __ATOMIC_SEQ_CST) > 0) tt_futex_wake(&self->susp_ack, INT32_MAX);   /* (a freeze may wait for us already) */
    if (c != 2) c = __atomic_exchange_n(&ev_lock_word, 2, __ATOMIC_ACQUIRE);
    while (c != 0) {
        uintptr_t prev_futex = tt_blocked_futex;
        tt_blocked_futex = (uintptr_t)&ev_lock_word;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (!outer_ns && __builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            tt_ns_blocked--; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_blocked_futex = prev_futex; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_nosuspend_leave();
            tt_nosuspend_enter();
            c = __atomic_exchange_n(&ev_lock_word, 2, __ATOMIC_ACQUIRE);
            continue;
        }
        tt_promote_nested_suspend();
        if (__atomic_load_n(&ev_lock_word, __ATOMIC_RELAXED) == 2)
            tt_futex_wait(&ev_lock_word, 2, NULL);
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_blocked_futex = prev_futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        c = __atomic_exchange_n(&ev_lock_word, 2, __ATOMIC_ACQUIRE);
    }
    if (mark) __atomic_store_n(mark, (tt_thread *)nullptr, __ATOMIC_RELEASE);
}
void ev_unlock(void)
{
    if (__atomic_fetch_sub(&ev_lock_word, 1, __ATOMIC_RELEASE) != 1) { __atomic_store_n(&ev_lock_word, 0, __ATOMIC_RELEASE); tt_futex_wake(&ev_lock_word, 1); }
}
void ev_unlock_local(void)
{
    ev_unlock();
    tt_nosuspend_leave();
}
/* the event in flight (event lock): what its thread waits for */
struct ev_wait { uint32_t done, status; bool frozen, exc, locked; };   /* locked: its thread holds the event lock (send_event) */
ev_wait *ev_current;
std::vector<DWORD> dbg_attach_susp;   /* tids suspended by attach_events() until DBGM_ATTACH_RESUME or detach() */

void resume_attach_susp_list(const std::vector<DWORD> &tids)
{
    for (DWORD tid : tids) {
        DWORD dummy = 0;
        ::tt_thread_op_by_id(tid, TT_MT_RESUME, 0, NULL, &dummy, NULL);
    }
}
void resume_attach_susp(DWORD tid)
{
    std::vector<DWORD> to_res;
    DWORD single_tid = 0;
    pthread_mutex_lock(&state_lock);
    if (tid == 0) {
        to_res.swap(dbg_attach_susp);
    } else {
        for (size_t i = 0; i < dbg_attach_susp.size(); i++) {
            if (dbg_attach_susp[i] == tid) {
                dbg_attach_susp.erase(dbg_attach_susp.begin() + (long)i);
                single_tid = tid;
                break;
            }
        }
    }
    pthread_mutex_unlock(&state_lock);
    if (single_tid) {
        DWORD dummy = 0;
        ::tt_thread_op_by_id(single_tid, TT_MT_RESUME, 0, NULL, &dummy, NULL);
    } else {
        resume_attach_susp_list(to_res);
    }
}

/* Every detach is one more; how many sends are under way. An event goes out only on the port that was there when it began, and the
 * port is closed only when nobody sends on it. (Bug: the next debugger's port got the same descriptor, and the event went there, while
 * its attach waited for the event lock: the program and the debugger hung) */
uint32_t port_serial, port_sending;
bool port_send(uint32_t serial, int fd, const dbg_msg &m, int img_fd)
{
    tt::NoSuspend whole;   /* (stopped in here, the detach would wait for us) */
    __atomic_add_fetch(&port_sending, 1, __ATOMIC_SEQ_CST);
    const bool sent = __atomic_load_n(&port_serial, __ATOMIC_SEQ_CST) == serial && send_rec(fd, m, img_fd);
    __atomic_sub_fetch(&port_sending, 1, __ATOMIC_SEQ_CST);
    return sent;
}
void set_being_debugged(bool on)
{
    uint8_t v = on ? 1 : 0;
    if (tt_peb) *(volatile uint8_t *)(tt_peb + PEB_BeingDebugged) = v;
#if !TT_64
    if (::tt_peb64_shadow) *(volatile uint8_t *)(::tt_peb64_shadow + PEB_BeingDebugged) = v;
#endif
    __atomic_store_n(&tt_dbg_on, on ? 1 : 0, __ATOMIC_RELEASE);
}
/* the event in flight is over: the others go on, the lock is free, its thread wakes (it may be gone: terminated). Only
 * whoever takes w out of ev_current ends it (bug: a detach racing a failed send, or a stale w, unfroze and unlocked
 * twice, the second time another event's freeze and lock, review 183 L3); false: someone else did. */
bool complete(ev_wait *w, uint32_t status)
{
    ev_wait *cur = w;
    if (!__atomic_compare_exchange_n(&ev_current, &cur, (ev_wait *)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return false;
    w->status = status;
    if (w->frozen) tt_unfreeze();
    if (w->locked) ev_unlock();
    __atomic_store_n(&w->done, 1, __ATOMIC_RELEASE);
    tt_futex_wake(&w->done, 1);
    return true;
}
/* the debugger is gone or let us go: no more events; one in flight goes on as if it had not been sent */
void detach(void)
{
    std::vector<DWORD> to_res;
    pthread_mutex_lock(&state_lock);
    int fd = port_fd;
    __atomic_add_fetch(&port_serial, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&port_fd, -1, __ATOMIC_RELEASE);
    __atomic_store_n(&port_created, false, __ATOMIC_RELEASE);
    __atomic_store_n(&attach_pending, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&pending_breakin, 0, __ATOMIC_RELEASE);
    to_res.swap(dbg_attach_susp);
    set_being_debugged(false);
    pthread_mutex_unlock(&state_lock);
    resume_attach_susp_list(to_res);
    tt_futex_wake(&ev_exc_waiting, INT32_MAX);
    if (ev_wait *w = __atomic_load_n(&ev_current, __ATOMIC_SEQ_CST)) complete(w, w->exc ? DBG_EXCEPTION_NOT_HANDLED_ : DBG_CONTINUE_);
    /* Close port_fd LAST so the debugger's POLLHUP wait in DebugActiveProcessStop sees BeingDebugged=0 and all resumes done. */
    if (fd < 0) return;
    shutdown(fd, SHUT_RDWR);   /* (a send that waits for room comes back) */
    while (__atomic_load_n(&port_sending, __ATOMIC_SEQ_CST)) usleep(50);
    close(fd);
}
extern "C" void tt_audio_process_exit(void);
void hangup(void)
{
    /* DebugSetProcessKillOnExit(TRUE), the default: the debugger's end is ours; not once we are ending anyway (the
     * debugger closes the port after EXIT_PROCESS. Bug: that killed us before our exit code was set) */
    if (kill_on_exit && __atomic_load_n(&attach_answered, __ATOMIC_ACQUIRE) && !__atomic_load_n(&exiting, __ATOMIC_ACQUIRE)) {
        TT_TRACE("debugger gone: process ends\n");
        tt_own_exit_claim(STATUS_DEBUGGER_INACTIVE_);
        tt_audio_process_exit();
        tt_console_exit();   /* the terminal's mode */
        kill(getpid(), SIGKILL);
        for (;;) pause();
    }
    detach();
}
DWORD breakin(void);
/* a control record from the debugger; false: the port is closed now */
bool control(const dbg_msg &m)
{
    switch (m.op) {
    case DBGM_CONTINUE: {
        ev_wait *w = __atomic_load_n(&ev_current, __ATOMIC_ACQUIRE);
        if (w) complete(w, m.code);
        return true;
    }
    case DBGM_DETACH: detach(); return false;
    case DBGM_KILL_ON_EXIT: kill_on_exit = m.code != 0; return true;
    case DBGM_BREAK: breakin(); return true;
    case DBGM_ATTACH_RESUME: resume_attach_susp(m.tid); return true;
    default: return true;
    }
}
#if !TT_64
/* Win11 WoW64 LOAD_DLL_DEBUG_EVENT reports 32-bit system DLLs under SysWOW64 (the real mapped section path),
 * while PEB32->Ldr (m->win_path / GetModuleFileNameW) holds C:\windows\system32\. Cache guest-readable
 * WCHAR* slots in dedicated anonymous bump pages (never tt_heap_alloc, so DebugActiveProcess cannot deadlock
 * if a frozen guest thread holds HeapLock(GetProcessHeap())), leaving >= MAX_PATH*sizeof(WCHAR) readable slack
 * at the end of every chunk so fixed-size ReadProcessMemory(..., MAX_PATH*sizeof(WCHAR)) never hits unmapped pages. */
pthread_mutex_t wow_dbg_name_mu = PTHREAD_MUTEX_INITIALIZER;
struct wow_dbg_name_entry { wow_dbg_name_entry *next; uint32_t len; WCHAR *ptr; WCHAR text[1]; };
wow_dbg_name_entry *wow_dbg_name_head = nullptr;
uint8_t *wow_dbg_arena = nullptr;
size_t wow_dbg_arena_pos = 0, wow_dbg_arena_cap = 0;

WCHAR **wow_dbg_syswow64_slot(const WCHAR *wp, std::string *utf8_out)
{
    if (!wp) return nullptr;
    size_t len = tt_wcslen(wp);
    if (len <= 20 || len > 32768 || wp[1] != (WCHAR)':') return nullptr;
    static const char k_sys[] = "\\windows\\system32\\";
    for (size_t i = 0; i < 18; i++) {
        WCHAR c = wp[2 + i];
        if (c >= (WCHAR)'A' && c <= (WCHAR)'Z') c = (WCHAR)(c + 32);
        if (c != (WCHAR)k_sys[i]) return nullptr;
    }
    static const WCHAR k_wow[18] = {
        '\\','w','i','n','d','o','w','s','\\','S','y','s','W','O','W','6','4','\\'
    };
    const size_t slack = 260u * sizeof(WCHAR);
    const size_t align = alignof(wow_dbg_name_entry);
    size_t raw = offsetof(wow_dbg_name_entry, text) + (len + 1) * sizeof(WCHAR);
    size_t need = (raw + align - 1) & ~(align - 1);
    WCHAR **slot = nullptr;
    const WCHAR *cached_text = nullptr;

    pthread_mutex_lock(&wow_dbg_name_mu);
    for (wow_dbg_name_entry *e = wow_dbg_name_head; e; e = e->next) {
        if (e->len == len && e->text[0] == wp[0] &&
            memcmp(e->text + 20, wp + 20, (len - 20) * sizeof(WCHAR)) == 0) {
            slot = &e->ptr;
            cached_text = e->text;
            break;
        }
    }
    if (!slot) {
        if (!wow_dbg_arena || need + slack > wow_dbg_arena_cap - wow_dbg_arena_pos) {
            size_t chunk = need + slack <= 65536u ? 65536u : ((need + slack + 4095u) & ~(size_t)4095u);
            void *p = tt_vm_mmap_user(chunk, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p != MAP_FAILED) {
                wow_dbg_arena = (uint8_t *)p;
                wow_dbg_arena_pos = 0;
                wow_dbg_arena_cap = chunk;
            }
        }
        if (wow_dbg_arena && need + slack <= wow_dbg_arena_cap - wow_dbg_arena_pos) {
            auto *e = (wow_dbg_name_entry *)(wow_dbg_arena + wow_dbg_arena_pos);
            wow_dbg_arena_pos += need;
            e->len = (uint32_t)len;
            e->text[0] = wp[0];
            e->text[1] = (WCHAR)':';
            memcpy(e->text + 2, k_wow, sizeof k_wow);
            memcpy(e->text + 20, wp + 20, (len - 20 + 1) * sizeof(WCHAR));
            e->ptr = e->text;
            e->next = wow_dbg_name_head;
            wow_dbg_name_head = e;
            slot = &e->ptr;
            cached_text = e->text;
        }
    }
    pthread_mutex_unlock(&wow_dbg_name_mu);

    if (cached_text && utf8_out) {
        char *u = tt_w2u(cached_text, (int)len);
        if (u) { *utf8_out = u; free(u); }
    }
    return slot;
}
#endif
struct mod_info { uint64_t base, name_ptr, dbg_off, dbg_size; std::string path, unix_path; };
void module_info(const tt_module *m, mod_info *o)
{
    o->base = (uint64_t)(uintptr_t)m->base;
    o->name_ptr = m->ldr ? (uint64_t)(uintptr_t)&m->ldr->FullDllName.Buffer : 0;   /* a pointer to the name's pointer, as lpImageName */
    o->dbg_off = o->dbg_size = 0;
    const uint8_t *b = m->base;
    uint32_t lfanew;   /* COFF symbols: FileHeader.PointerToSymbolTable/NumberOfSymbols (the header is mapped, readable) */
    if (b && m->size >= 0x200 && (memcpy(&lfanew, b + 0x3C, 4), lfanew <= m->size - 24 && lfanew < 0x1000)) {
        uint32_t off, n;
        memcpy(&off, b + lfanew + 12, 4); memcpy(&n, b + lfanew + 16, 4);
        o->dbg_off = off; o->dbg_size = n;
    }
#if !TT_64
    if (m != tt_main_module && m->win_path) {
        if (WCHAR **slot = wow_dbg_syswow64_slot(m->win_path, &o->path))
            o->name_ptr = (uint64_t)(uintptr_t)slot;
    }
#endif
    if (o->path.empty() && m->win_path) {
        char *u = tt_w2u(m->win_path, -1);
        if (u) {
            size_t ulen = strlen(u);
            if (tt::try_str_reserve(o->path, ulen)) o->path.assign(u, ulen);
            free(u);
        }
    }
    if (m->unix_path) {
        size_t ulen = strlen(m->unix_path);
        if (tt::try_str_reserve(o->unix_path, ulen)) o->unix_path.assign(m->unix_path, ulen);
    } else {
        o->unix_path.clear();
    }
}
/* the image file for the debugger's hFile: ours to open, the debugger gets the descriptor (it never opens a path we
 * name: review 157 M3, a FIFO hung it). A regular file or nothing (-1). */
int image_fd(const mod_info &i)
{
    char *conv = i.unix_path.empty() && !i.path.empty() ? tt_win_to_unix(i.path.c_str()) : NULL;
    const char *p = !i.unix_path.empty() ? i.unix_path.c_str() : conv;
    int fd = p ? tt_open_eintr(p, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK) : -1;
    free(conv);
    struct stat st;
    if (fd >= 0 && (fstat(fd, &st) || !S_ISREG(st.st_mode))) { close(fd); fd = -1; }
    return fd;
}
void fill_dll(dbg_msg *m, const mod_info &i, DWORD tid)
{
    memset(m, 0, sizeof *m);
    m->op = DBGM_EVENT; m->tid = tid; m->code = 6;   /* LOAD_DLL_DEBUG_EVENT */
    m->a[0] = i.base; m->a[3] = i.name_ptr; m->a[4] = i.dbg_off; m->a[5] = i.dbg_size;
    snprintf(m->path, sizeof m->path, "%s", i.path.c_str());
}
/* The debugger hears of each DLL once, though the list below is read at any moment of a load: `told` are those it was given with the
 * attach, whose own LOAD_DLL may still come; `leaving` those whose UNLOAD_DLL came before the list was read (event lock) */
std::vector<const tt_module *> attach_told, attach_leaving;
std::vector<DWORD> attach_tids_told;   /* RBV-6: tids reported by attach_events(), suppressed in tt_dbg_thread_start (event lock) */
/* attach: for an attach, in a read section of the list, without the loader lock */
std::vector<mod_info> modules_now(bool skip_main, bool attach = false)
{
    std::vector<mod_info> v;
    tt::LoaderScopedLock lk(tt::LoaderScopedLock::DeferTag{});
    if (!attach) lk.lock();
    for (tt_module *m = tt_modules; m; m = m->next) {
        if ((skip_main && m == tt_main_module) || (m->builtin && m->refcount <= 0)) continue;   /* (freed) */
        if (attach) {
            if (std::find(attach_leaving.begin(), attach_leaving.end(), m) != attach_leaving.end()) continue;
            if (!tt::try_vec_grow(attach_told, attach_told.size() + 1)) break;
        }
        if (!tt::try_vec_grow(v, v.size() + 1)) break;
        if (attach) attach_told.push_back(m);
        mod_info i; module_info(m, &i); v.push_back(std::move(i));
    }
    return v;
}
void fill_process(dbg_msg *m, DWORD tid, uint64_t teb, uint64_t start, int *img)
{
    memset(m, 0, sizeof *m);
    m->op = DBGM_EVENT; m->tid = tid; m->code = 3;   /* CREATE_PROCESS_DEBUG_EVENT */
    mod_info i = {};
    if (tt_main_module) {
        module_info(tt_main_module, &i);
        if (!start) start = (uint64_t)(uintptr_t)tt_main_module->entry;
        /* a builtin program's stub (cmd.exe etc.) has no PE entry point: its thread starts at the builtin entry */
        if (!start) start = (uint64_t)(uintptr_t)tt_builtin_program_entry(tt_main_module->base, tt_main_module->unix_path);
    }
    m->a[0] = i.base; m->a[1] = teb; m->a[2] = start; m->a[3] = i.name_ptr; m->a[4] = i.dbg_off; m->a[5] = i.dbg_size;
    snprintf(m->path, sizeof m->path, "%s", i.path.c_str());
    *img = tt_main_module ? image_fd(i) : -1;
}
/* DebugActiveProcess: the process as it is now, frozen, then a break-in thread.
 * All initial attach snapshot events (CREATE_PROCESS, ntdll LOAD_DLL, CREATE_THREADs, remaining LOAD_DLLs)
 * are streamed up front followed by DBGM_ATTACH_DONE so NtDebugActiveProcess buffers them synchronously
 * (as Windows queues them before returning, so WaitForDebugEvent(0) sees every initial event immediately),
 * then we wait for the final DBGM_CONTINUE before unfreezing and firing breakin(). */
static bool is_ntdll_mod(const mod_info &i)
{
    const char *s = i.path.c_str();
    const char *sl = strrchr(s, '\\');
    const char *sl2 = strrchr(s, '/');
    const char *base = sl && (!sl2 || sl > sl2) ? sl + 1 : sl2 ? sl2 + 1 : s;
    return !strcasecmp(base, "ntdll.dll") || !strcasecmp(base, "ntdll");
}
/* (event lock held) does this LOAD_DLL (UNLOAD_DLL) of mod go to the debugger? */
bool dll_is_news(const tt_module *mod, bool load)
{
    const bool told = std::erase(attach_told, mod) != 0;
    if (!__atomic_load_n(&start_sent, __ATOMIC_ACQUIRE)) {   /* the attach is about to read the list */
        if (!load) {
            if (tt::try_vec_grow(attach_leaving, attach_leaving.size() + 1))
                attach_leaving.push_back(mod);
        } else {
            std::erase(attach_leaving, mod);
        }
        return false;
    }
    return load ? !told : told || mod->builtin || (tt_module_ldr_flags(mod) & LDRP_LOAD_NOTIFICATIONS_SENT);   /* (a load that fails: only when it was told) */
}
/* false: detached, this port thread ends */
bool attach_events(void)
{
    /* Without the loader lock, whoever holds it and whatever for: a DllMain or a notification callback that does not come back, a thread
     * that was ended in one (recorded, RUN28 JW: every event at once. Bugs: the attach waited for it; a DLL that was being loaded came
     * twice). Nothing below may take it */
    ev_lock();
    attach_told.clear();
    attach_tids_told.clear();
    tt_freeze_others();
    struct th { DWORD tid; uint64_t teb, start; };
    std::vector<th> threads;
    DWORD main_tid = tt_main_thread_id();
    bool have_main = false;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next) {   /* LIFO: each older thread goes before the newer ones, after main */
            if (t->finished || !t->tid || !t->teb || __atomic_load_n(&t->dbg_hidden, __ATOMIC_ACQUIRE)) continue;
            void *sa = __atomic_load_n(&t->win32_start, __ATOMIC_ACQUIRE);
            th e = { (DWORD)t->tid, (uint64_t)(uintptr_t)t->teb, (uint64_t)(uintptr_t)(sa ? sa : (void *)t->start) };
            if (!tt::try_vec_grow(threads, threads.size() + 1)) break;
            if (e.tid == main_tid) { threads.insert(threads.begin(), e); have_main = true; }
            else threads.insert(threads.begin() + have_main, e);
        }
    }
    const bool told_ok = tt::try_vec_grow(attach_tids_told, threads.size());
    std::vector<mod_info> mods;
    { tt::ModListRead rd; mods = modules_now(true, true); }
    attach_leaving.clear();
    /* Win11 DbgkpPostFakeThreadMessages suspends every existing thread during NtDebugActiveProcess
     * (so ResumeThread before WaitForDebugEvent sees +1, ContinueDebugEvent on the fake CREATE event
     * resumes it via DBGM_ATTACH_RESUME, and detach/hangup resumes any un-continued threads). */
    {
        std::vector<DWORD> susps;
        if (tt::try_vec_grow(susps, threads.size())) {
            for (const th &e : threads) {
                DWORD dummy = 0;
                if (!::tt_thread_op_by_id(e.tid, TT_MT_SUSPEND, 0, NULL, &dummy, NULL)) susps.push_back(e.tid);
            }
        }
        if (!susps.empty()) {
            bool recorded = false;
            {
                tt::SysvScopedLock sl(state_lock);
                size_t need = 0;
                if (tt::checked_add(dbg_attach_susp.size(), susps.size(), &need) &&
                    tt::try_vec_grow(dbg_attach_susp, need)) {
                    dbg_attach_susp.insert(dbg_attach_susp.end(), susps.begin(), susps.end());
                    recorded = true;
                }
            }
            if (!recorded) {
                for (DWORD tid : susps) {
                    DWORD dummy = 0;
                    (void)::tt_thread_op_by_id(tid, TT_MT_RESUME, 0, NULL, &dummy, NULL);
                }
            }
        }
    }
    auto send_snap = [](const dbg_msg &msg, int img_fd) -> bool {
        bool sent = send_rec(port_fd, msg, img_fd);
        if (img_fd >= 0) close(img_fd);
        return sent;
    };
    size_t ntdll_idx = mods.size();
    for (size_t i = 0; i < mods.size(); i++) {
        if (is_ntdll_mod(mods[i])) { ntdll_idx = i; break; }
    }
    bool ok = true, sent_any = false;
    DWORD dll_tid = threads.empty() ? gettid_() : threads[0].tid;
    dbg_msg m;
    if (!threads.empty()) {
        int img;
        fill_process(&m, threads[0].tid, threads[0].teb, threads[0].tid == main_tid ? 0 : threads[0].start, &img);
        ok = send_snap(m, img);
        if (ok && told_ok && attach_tids_told.size() < attach_tids_told.capacity()) attach_tids_told.push_back(threads[0].tid);
        sent_any = true;
    }
    /* Vista+ order: ntdll.dll LOAD_DLL right after CREATE_PROCESS, before CREATE_THREADs */
    if (ok && ntdll_idx < mods.size()) {
        fill_dll(&m, mods[ntdll_idx], dll_tid);
        ok = send_snap(m, image_fd(mods[ntdll_idx]));
        sent_any = true;
    }
    for (size_t i = 1; ok && i < threads.size(); i++) {
        memset(&m, 0, sizeof m);
        m.op = DBGM_EVENT; m.tid = threads[i].tid; m.code = 2;   /* CREATE_THREAD_DEBUG_EVENT */
        m.a[1] = threads[i].teb; m.a[2] = threads[i].start;
        ok = send_snap(m, -1);
        if (ok && told_ok && attach_tids_told.size() < attach_tids_told.capacity()) attach_tids_told.push_back(threads[i].tid);
        sent_any = true;
    }
    for (size_t i = 0; ok && i < mods.size(); i++) {
        if (i == ntdll_idx) continue;
        fill_dll(&m, mods[i], dll_tid);
        ok = send_snap(m, image_fd(mods[i]));
        sent_any = true;
    }
    if (ok) {
        memset(&m, 0, sizeof m);
        m.op = DBGM_ATTACH_DONE;
        ok = send_snap(m, -1);
    }
    bool got_detach = false;
    if (ok && sent_any) {
        for (;;) {
            dbg_msg r; int fd;
            int k = recv_rec(port_fd, &r, &fd);
            if (fd >= 0) close(fd);
            if (k <= 0) { ok = false; break; }
            if (r.op == DBGM_CONTINUE) { resume_attach_susp(0); break; }
            if (r.op == DBGM_ATTACH_RESUME) {
                resume_attach_susp(r.tid);
                dbg_msg ack = {}; ack.op = DBGM_ATTACH_RESUME; ack.tid = r.tid;
                send_rec(port_fd, ack, -1);
                continue;
            }
            if (r.op == DBGM_DETACH) { got_detach = true; ok = false; break; }
            if (r.op == DBGM_BREAK) {
                pthread_mutex_lock(&state_lock);
                pending_breakin = 1;
                pthread_mutex_unlock(&state_lock);
                continue;
            }
            if (!control(r)) { ok = false; break; }
        }
    }
    __atomic_store_n(&start_sent, 1, __ATOMIC_RELEASE);   /* the program's own events from now on */
    tt_unfreeze();
    ev_unlock_local();
    if (got_detach) {
        const uint32_t gen = __atomic_load_n(&port_gen, __ATOMIC_ACQUIRE);
        detach();
        for (int i = 0; __builtin_expect(detach_hold, 0) && i < 20000 && __atomic_load_n(&port_gen, __ATOMIC_ACQUIRE) == gen; i++) usleep(100);
        return false;
    }
    bool do_break = false;
    pthread_mutex_lock(&state_lock);
    attach_pending = 0;
    if (pending_breakin) { pending_breakin = 0; do_break = true; }
    pthread_mutex_unlock(&state_lock);
    if (ok && do_break) breakin();
    return true;
}
void *port_main(void *arg)
{
    pthread_setname_np(pthread_self(), "tt-dbgport");
    if (arg && !attach_events()) return NULL;   /* (port_fd can be the next debugger's by now: this thread would swallow the answers to its events) */
    for (;;) {
        int fd = __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE);
        if (fd < 0) return NULL;
        dbg_msg m; int got;
        while (__builtin_expect(__atomic_load_n(&port_stall_until, __ATOMIC_RELAXED) > tt_monotonic_100ns(), 0)) usleep(10000);
        int k = recv_rec(fd, &m, &got);
        if (got >= 0) close(got);
        if (k < 0 && __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) != fd) return NULL;   /* detached meanwhile */
        if (k <= 0) { hangup(); return NULL; }
        if (!control(m)) return NULL;
    }
}

/* An exception's context waits for its turn: debug registers set meanwhile (at another thread's event) count, those it was captured with
 * would go back over them. Dr6 stays, it tells the hit */
void dr_refresh(tt_thread *t, CONTEXT *c)
{
    const auto dr6 = c->Dr6;
    tt_dr_get(t, c);
    if (dr6 && c->Dr7) c->Dr6 = dr6;
}
/* test hook (TitaniaDebugTest 7, 8): Dr0 set from outside right after an event, once */
uintptr_t late_dr0;
__attribute__((noinline, cold)) void late_set(tt_thread *t)
{
    alignas(16) CONTEXT d = {};
    d.Dr0 = late_dr0; d.Dr7 = 1;
    late_dr0 = 0;
    tt_dr_set(t, &d);
}
/* An event from the calling thread: sent, then the thread waits for the debugger's answer. ctx: the thread's context
 * at the event (GetThreadContext shows it; SetThreadContext changes it). The status, or what goes without a
 * debugger. */
static void exc_waiting_undo(void *p)
{
    if (!p) return;
    if (__atomic_sub_fetch(&ev_exc_waiting, 1, __ATOMIC_ACQ_REL) == 0)
        tt_futex_wake(&ev_exc_waiting, INT32_MAX);
}
uint32_t send_event(dbg_msg *m, CONTEXT *ctx, int img_fd = -1, bool *delivered = nullptr, const tt_module *dll = nullptr)
{
    struct img_close { int fd; ~img_close() { if (fd >= 0) close(fd); } } img_owner = { img_fd };   /* (sent with every try) */
    tt_thread *self = tt_thread_has_teb() ? tt_current() : NULL;
    uint32_t none = m->code == 1 ? DBG_EXCEPTION_NOT_HANDLED_ : DBG_CONTINUE_;
    const bool raised = m->code == 1;
    if (self && __atomic_load_n(&self->dbg_hidden, __ATOMIC_ACQUIRE)) return none;   /* ThreadHideFromDebugger */
    if (port_thread_set && pthread_equal(pthread_self(), port_thread)) return none;   /* (not from the port thread itself) */
    /* a created process: nothing before its CREATE_PROCESS (the port arrives while its imports load; those DLLs are
     * reported after it, as on Windows. Bug: they went out first, then again) */
    const bool attaching = dll && __atomic_load_n(&attach_pending, __ATOMIC_ACQUIRE);   /* (read first: start_sent is set before it is cleared) */
    if (!attaching && !__atomic_load_n(&start_sent, __ATOMIC_ACQUIRE) && m->code != 3) return none;
    for (;;) {
        if (m->code == 4 /* EXIT_THREAD_DEBUG_EVENT */) {
            for (;;) {
                uint32_t w = __atomic_load_n(&ev_exc_waiting, __ATOMIC_ACQUIRE);
                if (!w || __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) < 0) break;
                struct timespec ts = { 0, 5 * 1000000 };
                tt_futex_wait(&ev_exc_waiting, w, &ts);
            }
        }
        bool counted_exc = (m->code == 1 /* EXCEPTION_DEBUG_EVENT */);
        tt::UnwindUndo exc_undo((void *)nullptr, exc_waiting_undo, /*at_end=*/true);
        if (counted_exc) {
            tt::NoSuspend ns;
            __atomic_add_fetch(&ev_exc_waiting, 1, __ATOMIC_ACQ_REL);
            exc_undo.held((void *)1);
        }
        ev_lock();
        if (m->code == 4 && __atomic_load_n(&ev_exc_waiting, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) >= 0) {
            exc_undo.end();
            ev_unlock_local();
            continue;
        }
        if (counted_exc) {
            tt::NoSuspend ns;
            exc_undo.held(nullptr);
            exc_undo.end();
            if (__atomic_sub_fetch(&ev_exc_waiting, 1, __ATOMIC_ACQ_REL) == 0)
                tt_futex_wake(&ev_exc_waiting, INT32_MAX);
        } else {
            exc_undo.end();
        }
        const uint32_t port = __atomic_load_n(&port_serial, __ATOMIC_SEQ_CST);
        int fd = __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE);
        /* (start_sent again: the port can be the next debugger's by now, whose attach is still to come) */
        if (fd < 0 || (dll ? !dll_is_news(dll, m->code == 6) : m->code != 3 && !__atomic_load_n(&start_sent, __ATOMIC_ACQUIRE))) { ev_unlock_local(); return none; }
        if (m->code == 2 && std::erase(attach_tids_told, m->tid) != 0) { ev_unlock_local(); return none; }
        if (m->code == 4) std::erase(attach_tids_told, m->tid);
        ev_wait w = {}; w.exc = m->code == 1;
        if (self && ctx) {
            pthread_mutex_lock(&state_lock);
            if (raised && (m->flags & 1) && !m->pad && (ctx->ContextFlags & 0x10u)) dr_refresh(self, ctx);
            __atomic_store_n(&self->dbg_ctx, ctx, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&state_lock);
        }
        tt_freeze_for_event(); w.frozen = w.locked = true;   /* (not ended or stopped before the event is out) */
        __atomic_store_n(&ev_current, &w, __ATOMIC_SEQ_CST);
        __atomic_add_fetch(&ev_serial, 1, __ATOMIC_ACQ_REL);
        unsigned alarm_left = alarm(0);   /* (ExitProcess's watchdog: the debugger's time is not the shutdown's) */
        bool sent = port_send(port, fd, *m, img_fd);
        if (!sent && !complete(&w, none)) sent = true;   /* (a detach meanwhile ended it: its status) */
        tt_nosuspend_leave();
        tt_nosuspend_leave();
        if (sent) while (!__atomic_load_n(&w.done, __ATOMIC_ACQUIRE)) tt_futex_wait(&w.done, 0, NULL);
        if (sent && delivered) *delivered = true;
        if (alarm_left) alarm(alarm_left);
        const bool later = w.status == DBG_REPLY_LATER_;
        if (self && ctx) {
            /* The debug registers of ctx become the thread's under the lock: a set from outside comes before (into ctx) or after, and stays:
             * the flag goes where ctx is used again. DBG_EXCEPTION_NOT_HANDLED: tt_dbg_exception */
            pthread_mutex_lock(&state_lock);
            __atomic_store_n(&self->dbg_ctx, (CONTEXT *)NULL, __ATOMIC_RELEASE);
            if ((ctx->ContextFlags & 0x10u) && !(raised && w.status == DBG_EXCEPTION_NOT_HANDLED_)) {
                tt_dr_restore(ctx);
                if (raised ? !later : later) ctx->ContextFlags &= ~0x10u;
            }
            pthread_mutex_unlock(&state_lock);
        }
        if (__builtin_expect(late_dr0 != 0, 0)) late_set(self);
        if (!later) return w.status;
        /* DBG_REPLY_LATER: the others went on and the lock is free; threads waiting with events of their own go first */
        if (__atomic_load_n(&ev_lock_word, __ATOMIC_ACQUIRE) == 2) {
            uint32_t s = __atomic_load_n(&ev_serial, __ATOMIC_ACQUIRE);
            struct timespec ts = { 0, 50 * 1000000 };
            tt_futex_wait(&ev_serial, s, &ts);
        }
    }
}
void capture(CONTEXT *c)
{
    memset(c, 0, sizeof *c);
    tt_capture_context_self(c);
    /* (without the flag 10h: a get reads the live ones, and only what a debugger set at this event goes back, send_event) */
    if (tt_thread_has_teb()) tt_dr_get(tt_current(), c);
#ifndef __x86_64__
    ::tt_capture_fp_context32(c);
#endif
}
}
/* the export as the program finds it, with its patches (instrcb.cpp too) */
void *tt_ntdll_export(const char *name)
{
    /* Builtin ntdll is never unloaded; resolve outside ModListRead since tt_get_proc_address may take locks. */
    tt_module *nt = tt::with_module_by_name("ntdll", [](tt_module *m) { return m && m->builtin ? m : nullptr; });
    if (nt) {
        if (void *p = tt_get_proc_address(nt, name, 0)) return p;
    }
    return tt_builtin_lookup("ntdll", name);
}
static void *ntdll_export_cached(void **fb_slot, const char *name)
{
    tt_module *nt = tt::with_module_by_name("ntdll", [](tt_module *m) { return m && m->builtin ? m : nullptr; });
    if (nt) {
        if (void *p = tt_get_proc_address(nt, name, 0)) return p;
    }
    return tt_cached_builtin(fb_slot, "ntdll", name);
}
#define TT_NTDLL_EXPORT_CACHED(name) __extension__ ({ static void *tt_slot_ = nullptr; ntdll_export_cached(&tt_slot_, "" name); })
namespace {
/* a single step of the calling thread, here: as the trap would come (the debugger, then the program's handlers), then it returns */
__attribute__((noinline, cold)) void event_step(void)
{
    alignas(16) CONTEXT c = {};
    volatile bool told = false;
    tt_capture_context_self(&c);
    if (told) return;
    told = true;
    siginfo_t si = {};
    si.si_code = TRAP_TRACE;
    tt_dr_trap(&c, &si);
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = 0x80000004; rec.ExceptionAddress = (void *)get_pc(&c);
    tt_dispatch_signal(&rec, &c);
}
/* The loader's breakpoint and a string: the trap flag a debugger set in c counts, on x86 the instruction pointer (it was pc), too (recorded
 * q1440.change.*; x64: an access violation there that is not explained, so it is dropped as before). Not with a lock of the runtime held */
void event_changed(CONTEXT *c, [[maybe_unused]] uintptr_t pc)
{
    if (tt_nosuspend) return;
#ifndef __x86_64__
    if (get_pc(c) != pc) tt_restore_context_self32(c, NULL);
#endif
    if (c->EFlags & 0x100u) event_step();
}
/* the start of a thread: what a debugger changed in c goes into the context the thread starts with; pc: it was that, 0: does not count */
bool start_taken(CONTEXT *start, const CONTEXT *c, uintptr_t pc)
{
    const bool moved = pc && get_pc(c) != pc, step = c->EFlags & 0x100u;
    if (moved) set_pc(start, get_pc(c));
    if (step) start->EFlags |= 0x100u;
    return moved || step;
}
const CONTEXT *loader_bp;   /* the context of the loader's breakpoint, while it is reported */
/* the initial breakpoint and a break-in's: an int3 in DbgBreakPoint as the debugger sees it; nothing happens either
 * way (LdrpDoDebuggerBreak and DbgUiRemoteBreakin catch it) */
void report_breakpoint(bool initial = false)
{
    alignas(16) CONTEXT c;
    capture(&c);
    if (initial) __atomic_store_n(&loader_bp, &c, __ATOMIC_RELEASE);
    uintptr_t bp = (uintptr_t)(initial ? TT_NTDLL_EXPORT_CACHED("DbgUserBreakPoint") : TT_NTDLL_EXPORT_CACHED("DbgBreakPoint"));
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = 0x80000003; rec.ExceptionAddress = (void *)bp; rec.NumberParameters = 1;
    set_pc(&c, bp + 1);
    const bool go_on = tt_dbg_exception(&rec, &c, true, false);
    if (initial) __atomic_store_n(&loader_bp, (const CONTEXT *)NULL, __ATOMIC_RELEASE);
    if (initial && go_on) event_changed(&c, bp + 1);
}
/* the break-in thread; 0 or a Win32 error. Also from the port's and the broker's threads, which have no TEB: the
 * thread start that writes no last error (bug: CreateThread's failure wrote it through the TEB and crashed us,
 * review 157 L5) */
DWORD breakin(void)
{
    if (!tt_dbg_on) return 0;
    void *start = TT_NTDLL_EXPORT_CACHED("DbgUiRemoteBreakin");   /* (a program that patched it gets its patch) */
    DWORD err = ERROR_PROC_NOT_FOUND;
    HANDLE h = start ? tt_thread_create_native(start, NULL, &err) : NULL;
    if (!h) return err;
    if (tt::Ref ho = tt::handle(h, TT_OBJ_THREAD)) tt_handle_close_if(h, ho.get());
    return 0;
}
/* a port for us: from the debugger that attaches, or (created) from our creator */
DWORD install_port(int fd, bool created, bool only_this, bool auto_breakin = true)
{
    pthread_mutex_lock(&state_lock);
    if (port_fd >= 0) { pthread_mutex_unlock(&state_lock); close(fd); return ERROR_INVALID_PARAMETER; }   /* STATUS_PORT_ALREADY_SET */
    int fl = fcntl(fd, F_GETFD); if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
    bool prev_ni = __atomic_load_n(&no_inherit, __ATOMIC_RELAXED);
    bool ni = !created || only_this;
    kill_on_exit = true;
    __atomic_store_n(&attach_answered, created, __ATOMIC_RELEASE);
    __atomic_store_n(&no_inherit, ni, __ATOMIC_RELEASE);
    __atomic_store_n(&port_fd, fd, __ATOMIC_RELEASE);
    __atomic_store_n(&port_created, created, __ATOMIC_RELEASE);
    __atomic_store_n(&start_sent, 0, __ATOMIC_RELEASE);   /* (set once CREATE_PROCESS went out: process_start, attach_events) */
    __atomic_store_n(&attach_pending, created ? 0u : 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&pending_breakin, (!created && auto_breakin) ? 1u : 0u, __ATOMIC_RELEASE);
    set_being_debugged(true);
    pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 256 << 10);
    pthread_t th;
    int r = pthread_create(&th, &a, port_main, created ? NULL : (void *)1);
    pthread_attr_destroy(&a);
    if (r) { __atomic_store_n(&port_fd, -1, __ATOMIC_RELEASE); __atomic_store_n(&port_created, false, __ATOMIC_RELEASE); __atomic_store_n(&no_inherit, prev_ni, __ATOMIC_RELEASE); __atomic_store_n(&attach_pending, 0, __ATOMIC_RELEASE); __atomic_store_n(&pending_breakin, 0, __ATOMIC_RELEASE); set_being_debugged(false); pthread_mutex_unlock(&state_lock); close(fd); return ERROR_NOT_ENOUGH_MEMORY; }
    if (ni && tt_spawn_info) __atomic_fetch_or(&tt_spawn_info->flags, TT_SPAWN_NO_DEBUG_INHERIT_LIVE, __ATOMIC_RELEASE);
    port_thread = th; port_thread_set = true;
    pthread_mutex_unlock(&state_lock);
    __atomic_add_fetch(&port_gen, 1, __ATOMIC_ACQ_REL);
    tt_futex_wake(&port_gen, INT32_MAX);
    return 0;
}
}   /* namespace */

/* t waits for the event lock in a no-suspend region: it runs nothing of the program before that is free (freeze_others) */
bool tt_dbg_waits_for_event(const tt_thread *t)
{
    for (tt_thread *&w : ev_waiting) if (__atomic_load_n(&w, __ATOMIC_SEQ_CST) == t) return true;
    return false;
}
bool tt_dbg_attaching(void) { return __atomic_load_n(&attach_pending, __ATOMIC_ACQUIRE) != 0; }
/* The answer to HD_ATTACH went out. Until then the end of the port is a debugger that gave up (we were stopped from Linux)
 * and was told that it failed: we go on. Bug: we were killed. */
void tt_dbg_answered(int op) { if (op == HD_ATTACH) __atomic_store_n(&attach_answered, true, __ATOMIC_RELEASE); }
/* the handle broker's HB_DEBUG (native thread): 0 or a Win32 error; fd is taken */
DWORD tt_dbg_serve(int op, uint32_t arg, int fd, pid_t sender, uint32_t *out)
{
    *out = 0;
    switch (op) {
    case HD_ATTACH: case HD_CREATED: {
        if (fd < 0) return ERROR_INVALID_PARAMETER;
        bool created = op == HD_CREATED;
        /* only our creator hands us the port we wait for (it holds our debugger's other end) */
        if (created && (!tt_spawn_info || !(tt_spawn_info->flags & TT_SPAWN_DEBUG) || !tt_spawn_thread_caller_ok(sender))) { close(fd); return ERROR_ACCESS_DENIED; }
        if (created && (arg & HD_CREATED_TELL)) {   /* first on the port, before our creator passes its other end on (child_ok_locked) */
            dbg_msg m = {}; m.op = DBGM_ORIGIN; m.a[0] = tt_spawn_info->parent_pid;
            if (!send_rec(fd, m)) { close(fd); return ERROR_ACCESS_DENIED; }
        }
        return install_port(fd, created, created && (tt_spawn_info->flags & TT_SPAWN_DEBUG_ONLY_THIS), (arg & 1u) == 0);
    }
    case HD_QUERY:
        if (fd >= 0) close(fd);
        *out = (__atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) >= 0 ? 1u : 0u) | (__atomic_load_n(&no_inherit, __ATOMIC_ACQUIRE) ? 2u : 0u);
        return 0;
    case HD_BREAK: {
        if (fd >= 0) close(fd);
        pthread_mutex_lock(&state_lock);
        bool defer = attach_pending != 0;
        if (defer) pending_breakin = 1;
        pthread_mutex_unlock(&state_lock);
        return defer ? 0 : breakin();
    }
    default:
        if (fd >= 0) close(fd);
        return ERROR_INVALID_PARAMETER;
    }
}

/* ---- the events (the hooks check tt_dbg_on first) */
/* OutputDebugString already delivered the event and got DBG_EXCEPTION_NOT_HANDLED: skip the duplicate
 * OUTPUT_DEBUG_STRING_EVENT when kernel32 immediately raises DBG_PRINTEXCEPTION_C/_WIDE_C for VEH */
static __thread const void *ods_skip_a, *ods_skip_w;
void tt_dbg_ods_swap(const void *&a, const void *&w)
{
    const void *pa = ods_skip_a, *pw = ods_skip_w;
    ods_skip_a = a; ods_skip_w = w;
    a = pa; w = pw;
}
bool tt_dbg_exception(EXCEPTION_RECORD *rec, CONTEXT *ctx, bool first, bool int3)
{
    const bool given = tt_dbg_ctx_given;
    tt_dbg_ctx_given = false;
    if (!tt_dbg_on) return false;
    dbg_msg m = {};
    m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 1; m.flags = first ? 1 : 0;   /* EXCEPTION_DEBUG_EVENT */
    m.pad = given;   /* (for send_event, and with bit 1 of flags for wait_dbg_obj: no trap of the processor) */
#if !TT_64
    /* (a trap of the processor always has 10h, tt_dr_trap; the address: RaiseException. A second chance: not recorded, the code stays) */
    if (!first || !(ctx->ContextFlags & 0x10u) || rec->ExceptionAddress == (void *)__atomic_load_n(&tt_raise_return_pc32, __ATOMIC_ACQUIRE)) m.flags |= 2;
#endif
    /* a program's own DBG_PRINTEXCEPTION_C/_WIDE_C is an OUTPUT_DEBUG_STRING_EVENT, as Windows makes of them */
    if (first && rec->ExceptionCode == 0x40010006u && rec->NumberParameters >= 2) {
        if (ods_skip_a && rec->ExceptionInformation[1] == (ULONG_PTR)ods_skip_a) { ods_skip_a = nullptr; return false; }
        ods_skip_a = ods_skip_w = nullptr;
        m.code = 8; m.a[0] = rec->ExceptionInformation[1]; m.a[1] = rec->ExceptionInformation[0];
    } else if (first && rec->ExceptionCode == 0x4001000Au && rec->NumberParameters >= 4) {
        if (ods_skip_w && rec->ExceptionInformation[1] == (ULONG_PTR)ods_skip_w) {
            ods_skip_w = nullptr;
            ods_skip_a = (const void *)rec->ExceptionInformation[3];
            return false;
        }
        ods_skip_a = ods_skip_w = nullptr;
        m.code = 8; m.a[0] = rec->ExceptionInformation[3]; m.a[1] = rec->ExceptionInformation[2];
        m.a[2] = rec->ExceptionInformation[1]; m.a[3] = rec->ExceptionInformation[0];
    } else {
        ods_skip_a = ods_skip_w = nullptr;
        m.exc_code = rec->ExceptionCode; m.exc_flags = rec->ExceptionFlags;
        m.exc_nparams = rec->NumberParameters > 15 ? 15 : rec->NumberParameters;
        m.exc_rec = (uint64_t)(uintptr_t)rec->ExceptionRecord; m.exc_addr = (uint64_t)(uintptr_t)rec->ExceptionAddress;
        for (DWORD i = 0; i < m.exc_nparams; i++) m.exc_info[i] = rec->ExceptionInformation[i];
    }
    if (int3) set_pc(ctx, get_pc(ctx) + 1);   /* the debugger sees the instruction after the int3, as on Windows */
    uint64_t expected_pc = int3 ? get_pc(ctx) : 0;
    /* RaiseException with a code of the program (customer bit: never a fault) and DBG_EXCEPTION_NOT_HANDLED: the handlers get the context of the
     * exception, whatever the debugger set (recorded q1440.event.*, .change.*.at_first_chance_exception; a fault: not recorded) */
    const bool own = first && (rec->ExceptionCode & 0x20000000u);
    alignas(16) CONTEXT was;
    alignas(16) uint8_t ymmh[256];
    NTSTATUS xst = 0;
    const uint8_t *y = NULL;
    if (own) { was = *ctx; y = tt_xstate_ymm_in(ctx, ymmh, &xst); }
    uint32_t st = send_event(&m, ctx);
    if (m.code == 8) return st != DBG_EXCEPTION_NOT_HANDLED_;
    if (st == DBG_CONTINUE_ || st == DBG_EXCEPTION_HANDLED_) return true;
    if (int3 && get_pc(ctx) == expected_pc) set_pc(ctx, expected_pc - 1);
    if (!own) return false;
    [[maybe_unused]] const bool step = ctx->EFlags & ~was.EFlags & 0x100u;
    *ctx = was;
    if (y) tt_xstate_ymm_set(ctx, y);
    if (!given && (ctx->ContextFlags & 0x10u) && tt_thread_has_teb()) dr_refresh(tt_current(), ctx);
#ifndef __x86_64__
    if (step) event_step();   /* (at KiUserExceptionDispatcher, which starts without the flag on x64 only; recorded) */
#endif
    return false;
}
void tt_dbg_thread_start(tt_thread *t)
{
    if (!tt_dbg_on) return;
    dbg_msg m = {};
    m.op = DBGM_EVENT; m.tid = (DWORD)t->tid; m.code = 2;   /* CREATE_THREAD_DEBUG_EVENT */
    void *sa = __atomic_load_n(&t->win32_start, __ATOMIC_ACQUIRE);
    m.a[1] = (uint64_t)(uintptr_t)t->teb; m.a[2] = (uint64_t)(uintptr_t)(sa ? sa : (void *)t->start);
    alignas(16) CONTEXT c, start;
    tt_thread_initial_context(t, &c);   /* at RtlUserThreadStart, as Windows shows it */
    c.ContextFlags &= ~0x10u;           /* (as capture()) */
    start = c;
    /* (SetThreadContext made the debug registers of a context set before the start the thread's own: written again at the start they would
     * go over those set at this event; recorded q1440.change.write_A_watch.thread_created_suspended_and_context_set) */
    if (t->init_ctx) t->init_ctx->ContextFlags &= ~0x10u;
    send_event(&m, &c);
    if (!start_taken(t->init_ctx ? t->init_ctx : &start, &c, get_pc(&start)) || t->init_ctx) return;
    if ((t->init_ctx = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15))) *t->init_ctx = start;
}
void tt_dbg_thread_exit(tt_thread *t, DWORD code)
{
    if (!tt_dbg_on) return;
    if (t && __atomic_load_n(&t->dbg_hidden, __ATOMIC_ACQUIRE)) {
        ev_lock();
        std::erase(attach_tids_told, (DWORD)t->tid);
        ev_unlock_local();
        return;
    }
    dbg_msg m = {};
    m.op = DBGM_EVENT; m.tid = (DWORD)t->tid; m.code = 4; m.a[0] = code;   /* EXIT_THREAD_DEBUG_EVENT */
    alignas(16) CONTEXT c; capture(&c);
    send_event(&m, &c);
}
void tt_dbg_process_exit(DWORD code)
{
    static int once;
    if (!tt_dbg_on || __atomic_exchange_n(&once, 1, __ATOMIC_ACQ_REL)) return;
    __atomic_store_n(&exiting, 1, __ATOMIC_RELEASE);
    if (!__atomic_load_n(&start_sent, __ATOMIC_ACQUIRE)) return;
    dbg_msg m = {};
    m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 5; m.a[0] = code;   /* EXIT_PROCESS_DEBUG_EVENT */
    /* Win11 DbgkExitProcess queues EXIT_PROCESS_DEBUG_EVENT with DEBUG_EVENT_NOWAIT so the process
     * finishes exiting even if the debugger waits on hProcess before calling ContinueDebugEvent.
     * The other threads were ended: one that was about to send its event took the lock with it (bug: we waited for it, no
     * EXIT_PROCESS, the process hung for 5 s). An event in flight and an attach still end as always */
    const bool lock = !tt_process_is_terminating() || __atomic_load_n(&ev_current, __ATOMIC_ACQUIRE) || __atomic_load_n(&attach_pending, __ATOMIC_ACQUIRE);
    if (lock) ev_lock();
    const uint32_t port = __atomic_load_n(&port_serial, __ATOMIC_SEQ_CST);
    int fd = __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE);
    if (fd >= 0) port_send(port, fd, m, -1);
    if (lock) ev_unlock_local();
}
void tt_dbg_dll(const tt_module *mod, bool load)
{
    if (!tt_dbg_on || mod == tt_main_module) return;
    dbg_msg m;
    int img = -1;
    if (load) { mod_info i; module_info(mod, &i); fill_dll(&m, i, gettid_()); img = image_fd(i); }
    else { memset(&m, 0, sizeof m); m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 7; m.a[0] = (uint64_t)(uintptr_t)mod->base; }   /* UNLOAD_DLL_DEBUG_EVENT */
    alignas(16) CONTEXT c; capture(&c);
    send_event(&m, &c, img, nullptr, mod);
}
/* mod has left the list of modules, its memory may be the next one's (bug: that one counted as told and had no LOAD_DLL: a DLL that goes
 * without an UNLOAD_DLL, or by a thread that is hidden from the debugger) */
void tt_dbg_dll_gone(const tt_module *mod)
{
    ev_lock();
    std::erase(attach_told, mod);
    ev_unlock_local();
}
bool tt_dbg_sec_image(void *base, int fd, bool load)
{
    if (!tt_dbg_on || !base || !tt_thread_has_teb()) return false;
    dbg_msg m;
    int img = -1;
    if (load) {
        if (fd < 0) return false;
        uint8_t dos[0x40];
        if (!tt_peek_copy(dos, base, sizeof dos)) return false;
        if (dos[0] != 'M' || dos[1] != 'Z') return false;
        int32_t pe_signed = 0; memcpy(&pe_signed, dos + 0x3C, 4);
        if (pe_signed < 0x40) return false;
        uintptr_t baddr = (uintptr_t)base, umax = tt_probe_user_max();
        uint64_t pe = (uint64_t)(uint32_t)pe_signed;
        if (baddr > umax || pe > (uint64_t)(umax - baddr) || (uint64_t)(umax - baddr) - pe < 24u) return false;
        uint8_t nt[24];
        if (!tt_peek_copy(nt, (const uint8_t *)base + (uintptr_t)pe, sizeof nt)) return false;
        if (memcmp(nt, "PE\0\0", 4) != 0) return false;
        uint16_t machine = 0; memcpy(&machine, nt + 4, 2);
#if !defined(__x86_64__)
        /* Win11 WoW64: 32-bit debuggers do not receive LOAD_DLL_DEBUG_EVENT for 64-bit SEC_IMAGE views. */
        if (machine != 0x014Cu) return false;
#else
        (void)machine;
#endif
        mod_info i = {};
        i.base = (uint64_t)(uintptr_t)base;
        memcpy(&i.dbg_off, nt + 12, 4);
        memcpy(&i.dbg_size, nt + 16, 4);
        char lnk[64];
        std::string upath;
        snprintf(lnk, sizeof lnk, "/proc/self/fd/%d", fd);
        if (tt_readlink_str(lnk, upath)) {
            i.unix_path = upath;
            if (char *wp = tt_unix_to_win(upath.c_str())) { i.path = wp; free(wp); }
        }
        fill_dll(&m, i, gettid_());
        img = image_fd(i);
    } else {
        memset(&m, 0, sizeof m);
        m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 7; m.a[0] = (uint64_t)(uintptr_t)base;   /* UNLOAD_DLL_DEBUG_EVENT */
    }
    alignas(16) CONTEXT c; capture(&c);
    bool sent = false;
    send_event(&m, &c, img, &sent);
    return sent;
}
/* OutputDebugString with a debugger: the string reaches it (the ANSI one; WaitForDebugEventEx gets OutputDebugStringW's
 * as it was). True when a debugger took it. */
bool tt_dbg_output(const char *a, const WCHAR *w)
{
    if (!tt_dbg_on) return false;
    char *conv = NULL;
    if (w && !a) a = conv = tt_w2acp(w, -1);
    if (!a) return false;
    dbg_msg m = {};
    m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 8;   /* OUTPUT_DEBUG_STRING_EVENT */
    m.a[0] = (uint64_t)(uintptr_t)a; m.a[1] = strlen(a) + 1;
    if (w) { m.a[2] = (uint64_t)(uintptr_t)w; size_t n = 0; while (w[n]) n++; m.a[3] = n + 1; }
    alignas(16) CONTEXT c; capture(&c);
    const uintptr_t pc = get_pc(&c);
    ods_skip_a = ods_skip_w = nullptr;
    bool sent = false;   /* (a hidden thread or no port: no debugger took it, the string is raised) */
    uint32_t st = send_event(&m, &c, -1, &sent);
    free(conv);
    if (!sent || !st) return false;
    if (st == DBG_EXCEPTION_NOT_HANDLED_) {
        if (w) ods_skip_w = w;
        else ods_skip_a = a;
        return false;
    }
    event_changed(&c, pc);
    return true;
}
/* the start of a process created with DEBUG_PROCESS (before any DllMain): the port, then the events. start_ctx: the context the thread
 * starts with; true: the debugger changed it */
extern "C" void tt_heap_apply_debug_flags(void);
bool tt_dbg_process_start(tt_module *main, CONTEXT *start_ctx)
{
    /* the creator hands the port over right after CreateProcess; wait on port_gen==0 (not port_fd<0) against a
     * fixed CLOCK_MONOTONIC deadline so an early kill_on_exit=false detach or EINTR never stalls/kills us */
    const uint64_t deadline = tt_monotonic_100ns() + 300000000ULL;   /* 30 s */
    while (__atomic_load_n(&port_gen, __ATOMIC_ACQUIRE) == 0) {
        uint64_t now = tt_monotonic_100ns();
        if (now >= deadline || !tt_pid_alive((pid_t)tt_spawn_info->parent_pid)) {
            if (__atomic_load_n(&port_gen, __ATOMIC_ACQUIRE) != 0) break;
            tt_log("created for a debugger that never attached: ending\n");
            tt_exit_process((int)STATUS_DEBUGGER_INACTIVE_);
        }
        uint32_t g = __atomic_load_n(&port_gen, __ATOMIC_ACQUIRE);
        if (g != 0) break;
        uint64_t rem_ns = (deadline - now) * 100ULL;
        if (rem_ns > 100000000ULL) rem_ns = 100000000ULL;
        struct timespec ts = { 0, (long)rem_ns };
        tt_futex_wait(&port_gen, g, &ts);
    }
    if (__atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) < 0 || !__atomic_load_n(&port_created, __ATOMIC_ACQUIRE)) return false;
    /* a process created by a debugger has the debug heap flags (FLG_HEAP_ENABLE_TAIL_CHECK | FREE_CHECK |
     * VALIDATE_PARAMETERS), as on Windows, unless _NO_DEBUG_HEAP=1 */
    char *nd = tt_env_get("_NO_DEBUG_HEAP");
    if (!(nd && nd[0] == '1')) {
        *(volatile uint32_t *)(tt_peb + PEB_NtGlobalFlag) |= 0x70;
#if !TT_64
        tt_peb64_or_u32(PEB64_NtGlobalFlag, 0x70u);
#endif
        tt_heap_apply_debug_flags();
    }
    free(nd);
    tt_thread *self = tt_current();
    dbg_msg m;
    int img;
    fill_process(&m, (DWORD)self->tid, (uint64_t)(uintptr_t)self->teb, (uint64_t)(uintptr_t)main->entry, &img);
    alignas(16) CONTEXT c, start; capture(&c);
    __atomic_store_n(&start_sent, 1, __ATOMIC_RELEASE);
    const uintptr_t pc = get_pc(&c);
    send_event(&m, &c, img);
    bool changed = start_taken(start_ctx, &c, pc);
    /* After its breakpoint the loader goes on with the context of the thread's start: debug registers that a debugger set after the first DLL
     * (ntdll), at a later one or at the breakpoint, are gone (recorded q1440.event.at_first_breakpoint, q1440.change.write_A_watch) */
    capture(&start);
    bool first = true;
    for (const mod_info &i : modules_now(true)) {
        fill_dll(&m, i, (DWORD)self->tid);
        send_event(&m, &c, image_fd(i));   /* (the first one: the thread has not run since CREATE_PROCESS) */
        if (first) changed |= start_taken(start_ctx, &c, 0);
        capture(&c);
        if (first) start = c;
        first = false;
    }
    report_breakpoint(true);
    tt_dr_restore(&start);
    return changed;
}
bool tt_dbg_thread_context_ex(tt_thread *t, CONTEXT *c, bool set, tt_ymm *ymm)
{
    pthread_mutex_lock(&state_lock);
    CONTEXT *d = __atomic_load_n(&t->dbg_ctx, __ATOMIC_ACQUIRE);
    if (d) {
        extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
        extern void tt_dr_sanitize(CONTEXT *c);
        DWORD f = c->ContextFlags;
        const DWORD arch = TT_64 ? 0x00100000u : 0x00010000u;
        if (!set) {
            if ((f & arch) == arch) tt_context_copy(c, d, f & ~(DWORD)0x40);
            if ((f & (arch | 0x10u)) == (arch | 0x10u) && !(d->ContextFlags & 0x10u)) tt_dr_get(t, c);
            c->ContextFlags = f;
            if (ymm) { NTSTATUS xst = 0; ymm->state = tt_xstate_ymm_in(d, ymm->h, &xst) ? 1 : 0; }
        } else if ((f & arch) == arch) {
            DWORD all = d->ContextFlags;
            DWORD sf = f & ~(DWORD)0x40;
            tt_context_copy(d, c, sf);
            d->ContextFlags = all | sf;
#ifdef __x86_64__
            if (sf & 0x10u) tt_dr_sanitize(d);   /* read back at the event as Windows keeps them (recorded) */
#else
            if ((sf & 0x10u) && d == __atomic_load_n(&loader_bp, __ATOMIC_ACQUIRE)) {   /* (at any other event: as set; all 0: not recorded) */
                d->Dr6 = 0;
                if (d->Dr0 | d->Dr1 | d->Dr2 | d->Dr3 | d->Dr7) d->Dr7 = dr7_kept(d->Dr7);
            }
#endif
            if ((f & 0x40) && ymm && ymm->state) tt_xstate_ymm_set(d, ymm->h);
        }
    }
    pthread_mutex_unlock(&state_lock);
    return d != NULL;
}
bool tt_dbg_thread_context(tt_thread *t, CONTEXT *c, bool set) { return tt_dbg_thread_context_ex(t, c, set, nullptr); }
/* this process's debug port (0: none) and DEBUG_ONLY_THIS_PROCESS, for the queries (ntdll.cpp): process h, own or
 * another Titania process (asked through its broker: not debugged when it cannot be asked). False: not a process. */
bool tt_dbg_query(HANDLE h, bool *debugged, bool *only_this)
{
    *debugged = *only_this = false;
    if (h == (HANDLE)(LONG_PTR)-1) {
        *debugged = __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) >= 0;
        *only_this = __atomic_load_n(&no_inherit, __ATOMIC_ACQUIRE);
        return true;
    }
    DWORD pid = tt_spawn_pid(h);
    if (!pid) return false;
    if (pid == tt_self_pid()) { *debugged = __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) >= 0; *only_this = __atomic_load_n(&no_inherit, __ATOMIC_ACQUIRE); return true; }
    extern bool tt_spawn_no_debug_inherit(HANDLE h);
    if (h != (HANDLE)(LONG_PTR)-1 && tt_spawn_ended(h)) {
        *only_this = tt_spawn_no_debug_inherit(h);
        return true;   /* exited: never query a reused PID; preserve EPROCESS.NoDebugInherit */
    }
    uint32_t out = 0;
    if (!tt_hbroker_debug((pid_t)pid, HD_QUERY, 0, -1, &out)) {
        *debugged = out & 1; *only_this = (out & 2) != 0;
    } else if (h != (HANDLE)(LONG_PTR)-1) {
        *only_this = tt_spawn_no_debug_inherit(h);
    }
    return true;
}
/* CreateProcess: whether the child is debugged along with us (we are, by DEBUG_PROCESS, and it is not a debugger's own) */
bool tt_dbg_inherited(DWORD flags) { return !(flags & 3) && __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) >= 0 && !__atomic_load_n(&no_inherit, __ATOMIC_ACQUIRE); }
/* NtQueryPortInformationProcess: nonzero while this process has a debug port (a Windows debugger attached through
 * the debugger API, as ProcessDebugPort reports it); a Linux tracer is no port. No argument, no handle. */
static WINAPI ULONG tt_NtQueryPortInformationProcess(void) { return __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE) >= 0 ? 1u : 0u; }

/* ================================================================== the debugger & NT debug objects */

namespace {
constexpr int DBG_OBJ_KIND = 0x4E544442;
constexpr NTSTATUS DBG_ST_SUCCESS = 0, DBG_ST_USER_APC = 0x000000C0, DBG_ST_ALERTED = 0x00000101,
    DBG_ST_TIMEOUT = 0x00000102,
    DBG_ST_UNSUCCESSFUL = (NTSTATUS)0xC0000001u,
    DBG_ST_INFO_LEN = (NTSTATUS)0xC0000004u,
    DBG_ST_ACC_VIOL = (NTSTATUS)0xC0000005u, DBG_ST_BAD_HANDLE = (NTSTATUS)0xC0000008u,
    DBG_ST_BAD_PARAM = (NTSTATUS)0xC000000Du, DBG_ST_NO_MEM = (NTSTATUS)0xC0000017u,
    DBG_ST_ACC_DENIED = (NTSTATUS)0xC0000022u, DBG_ST_TYPE_MIS = (NTSTATUS)0xC0000024u,
    DBG_ST_PORT_ALREADY_SET = (NTSTATUS)0xC0000048u,
    DBG_ST_NOT_SUPP = (NTSTATUS)0xC00000BBu, DBG_ST_PORT_NOT_SET = (NTSTATUS)0xC0000353u,
    DBG_ST_DEBUGGER_INACTIVE = (NTSTATUS)STATUS_DEBUGGER_INACTIVE_;
constexpr DWORD DBG_READ_EVENT = 0x0001, DBG_PROCESS_ASSIGN = 0x0002, DBG_SET_INFO = 0x0004;
constexpr DWORD DBG_PRINTEXCEPTION_C_ = 0x40010006u, DBG_RIPEXCEPTION_ = 0x40010007u, DBG_PRINTEXCEPTION_WIDE_C_ = 0x4001000Au;

struct DBG_OA_ { ULONG Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName; ULONG Attributes; void *SD, *SQOS; };
struct DBG_CID_ { HANDLE UniqueProcess, UniqueThread; };
static_assert(sizeof(DBG_CID_) == (TT_64 ? 16 : 8), "CLIENT_ID size");

struct DBGKM_EXCEPTION_ { EXCEPTION_RECORD ExceptionRecord; ULONG FirstChance; };
struct DBGKM_CREATE_THREAD_ { ULONG SubSystemKey; void *StartAddress; };
struct DBGKM_CREATE_PROCESS_ {
    ULONG SubSystemKey; HANDLE FileHandle; void *BaseOfImage;
    ULONG DebugInfoFileOffset, DebugInfoSize;
    DBGKM_CREATE_THREAD_ InitialThread;
};
struct DBGKM_EXIT_THREAD_ { NTSTATUS ExitStatus; };
struct DBGKM_EXIT_PROCESS_ { NTSTATUS ExitStatus; };
struct DBGKM_LOAD_DLL_ { HANDLE FileHandle; void *BaseOfDll; ULONG DebugInfoFileOffset, DebugInfoSize; void *NamePointer; };
struct DBGKM_UNLOAD_DLL_ { void *BaseAddress; };
struct DBGUI_CREATE_THREAD_ { HANDLE HandleToThread; DBGKM_CREATE_THREAD_ NewThread; };
struct DBGUI_CREATE_PROCESS_ { HANDLE HandleToProcess; HANDLE HandleToThread; DBGKM_CREATE_PROCESS_ NewProcess; };
struct DBGUI_WAIT_STATE_CHANGE_ {
    ULONG NewState;
    DBG_CID_ AppClientId;
    union {
        DBGKM_EXCEPTION_ Exception;
        DBGUI_CREATE_THREAD_ CreateThread;
        DBGUI_CREATE_PROCESS_ CreateProcessInfo;
        DBGKM_EXIT_THREAD_ ExitThread;
        DBGKM_EXIT_PROCESS_ ExitProcess;
        DBGKM_LOAD_DLL_ LoadDll;
        DBGKM_UNLOAD_DLL_ UnloadDll;
    } StateInfo;
};
static_assert(sizeof(DBGUI_WAIT_STATE_CHANGE_) == (TT_64 ? 184 : 96), "DBGUI_WAIT_STATE_CHANGE size");
static_assert(offsetof(DBGUI_WAIT_STATE_CHANGE_, AppClientId) == (TT_64 ? 8 : 4), "DBGUI AppClientId offset");
static_assert(offsetof(DBGUI_WAIT_STATE_CHANGE_, StateInfo) == (TT_64 ? 24 : 12), "DBGUI StateInfo offset");

struct queued_ev { dbg_msg m; int fd; };
struct target_thread { DWORD tid; HANDLE h; tt_object *obj; };
struct target {
    DWORD pid; int fd; HANDLE hproc; tt_object *hproc_obj = nullptr;
    bool hung, exit_reported, pending, synth, only_this;   /* only_this: DEBUG_ONLY_THIS_PROCESS (no NEWCHILD from it) */
    bool is_attach = false;
    bool wow64_mods_queued = false;
    bool wow64_init_bp_done = false;
    DWORD ptid, pcode;
    std::vector<target_thread> threads;   /* the thread handles of its events (ours to close) */
    std::vector<queued_ev> attach_q;                 /* initial attach events buffered synchronously on attach */
    size_t attach_pos = 0;
    std::vector<DWORD> attach_susp_tids;             /* threads suspended at NtDebugActiveProcess until their fake CREATE is continued */
};
#if TT_64
void append_wow64_host_dll_events(DWORD pid, DWORD tid, std::vector<queued_ev> &dst)
{
    struct Ctx { DWORD tid; std::vector<queued_ev> *dst; };
    Ctx c = { tid, &dst };
    auto cb = [](void *p, DWORD64 base, DWORD size, const WCHAR *wpath) {
        (void)size; (void)wpath;
        Ctx *x = (Ctx *)p;
        queued_ev q = {};
        q.m.op = DBGM_EVENT;
        q.m.tid = x->tid;
        q.m.code = 6;   /* LOAD_DLL_DEBUG_EVENT */
        q.m.a[0] = base;
        q.fd = -1;
        if (tt::try_vec_grow(*x->dst, x->dst->size() + 1)) x->dst->push_back(q);
    };
    tt_k32_enum_wow64_host_modules(pid, cb, &c);
}
#endif
struct debug_object {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<target *> t;
    int wake_fd = -1;
    bool kill_on_exit = true;
    bool closed = false;
};
void dbg_wake(debug_object *d)
{
    if (d && d->wake_fd >= 0) {
        uint64_t one = 1;
        (void)!write(d->wake_fd, &one, sizeof one);
    }
}
pthread_mutex_t dbg_name_lock = PTHREAD_MUTEX_INITIALIZER;
struct named_dbg_entry { std::u16string name; tt_object *obj; };
std::vector<named_dbg_entry> &named_dbgs()
{
    static std::vector<named_dbg_entry> v;
    return v;
}
std::u16string dbg_norm_name(const std::u16string &s, bool ci)
{
    if (!ci) return s;
    std::u16string r = s;
    for (auto &c : r) if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
    return r;
}
bool dbg_unregister_named(debug_object *d)
{
    tt_object *drop = nullptr;
    {
        tt::SysvScopedLock l(dbg_name_lock);
        auto &v = named_dbgs();
        for (auto it = v.begin(); it != v.end(); ++it) {
            if (it->obj->u.custom.data == d) {
                if (__atomic_load_n(&it->obj->handles, __ATOMIC_ACQUIRE) > 0) return false;
                drop = it->obj;
                v.erase(it);
                break;
            }
        }
    }
    if (drop) tt_object_release(drop);
    return true;
}
void dbg_obj_last_close(void *p)
{
    debug_object *d = (debug_object *)p;
    if (!d) return;
    if (!dbg_unregister_named(d)) return;
    pthread_mutex_lock(&d->mu);
    d->closed = true;
    dbg_wake(d);
    pthread_mutex_unlock(&d->mu);
}

DWORD map_dbg_access(DWORD a)
{
    DWORD g = a & 0x001F000Fu;
    if (a & 0x80000000u) g |= 0x20001u;   /* GENERIC_READ -> STANDARD_RIGHTS_READ | DEBUG_READ_EVENT */
    if (a & 0x40000000u) g |= 0x20002u;   /* GENERIC_WRITE -> STANDARD_RIGHTS_WRITE | DEBUG_PROCESS_ASSIGN */
    if (a & 0x20000000u) g |= 0x120000u;  /* GENERIC_EXECUTE */
    if (a & 0x10000000u) g |= 0x1F000Fu;  /* GENERIC_ALL */
    if (a & 0x02000000u) g |= 0x1F000Fu;  /* MAXIMUM_ALLOWED */
    return g ? g : 0x00800000u /* TT_ACCESS_NONE */;
}

void close_handle_if(HANDLE h, tt_object *expect)
{
    if (h && expect) tt_handle_close_if(h, expect);
    if (expect) tt_object_release(expect);
}
void wait_detach_eof(int dfd)
{
    if (dfd < 0) return;
    uint64_t end = tt_monotonic_100ns() + 5000000ULL; /* 500 ms */
    for (;;) {
        uint64_t now = tt_monotonic_100ns();
        if (now >= end) break;
        int ms = (int)((end - now + 9999ULL) / 10000ULL);
        int pr = tt_poll_fd_eintr(dfd, POLLIN | POLLHUP, ms);
        if (pr <= 0) break;
        dbg_msg junk; int jfd = -1;
        int k = recv_rec(dfd, &junk, &jfd, MSG_DONTWAIT);
        if (jfd >= 0) close(jfd);
        if (k == -2) continue;
        if (k <= 0) break; /* EOF: debuggee's detach() closed its end */
    }
    close(dfd);
}
void drop_from_obj_locked(debug_object *d, target *t)
{
    for (size_t i = 0; i < d->t.size(); i++) if (d->t[i] == t) { d->t.erase(d->t.begin() + (long)i); break; }
    t->attach_susp_tids.clear();
    for (size_t i = t->attach_pos; i < t->attach_q.size(); i++)
        if (t->attach_q[i].fd >= 0) close(t->attach_q[i].fd);
    t->attach_q.clear();
    if (t->fd >= 0) close(t->fd);
    for (auto &p : t->threads) close_handle_if(p.h, p.obj);
    close_handle_if(t->hproc, t->hproc_obj);
    delete t;
    dbg_wake(d);
}
void dbg_obj_destroy(void *p)
{
    debug_object *d = (debug_object *)p;
    if (!d) return;
    pthread_mutex_lock(&d->mu);
    while (!d->t.empty()) {
        target *t = d->t.back();
        if (!d->kill_on_exit && !t->hung) {
            dbg_msg m = {}; m.op = DBGM_DETACH;
            send_rec(t->fd, m, -1, true);
        }
        drop_from_obj_locked(d, t);
    }
    int wfd = d->wake_fd;
    d->wake_fd = -1;
    pthread_mutex_unlock(&d->mu);
    if (wfd >= 0) close(wfd);
    pthread_mutex_destroy(&d->mu);
    delete d;
}
NTSTATUS dbg_obj_ref(HANDLE h, DWORD need_right, tt::Ref &r, debug_object **out)
{
    if (dbg_pseudo_handle(h, true)) return DBG_ST_TYPE_MIS;
    DWORD rights = 0;
    r = tt_ref_rights(h, 0, &rights);
    if (!r) return DBG_ST_BAD_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != DBG_OBJ_KIND) return DBG_ST_TYPE_MIS;
    if (need_right && !(rights & need_right)) return DBG_ST_ACC_DENIED;
    if (out) {
        if (!r->u.custom.data) return DBG_ST_UNSUCCESSFUL;
        *out = (debug_object *)r->u.custom.data;
    }
    return DBG_ST_SUCCESS;
}
target *find_target_locked(debug_object *d, DWORD pid)
{
    for (target *t : d->t) if (t->pid == pid) return t;
    return NULL;
}
target *add_target_locked(debug_object *d, DWORD pid, int fd, HANDLE hproc, bool only_this = false)
{
    if (!tt::try_vec_grow(d->t, d->t.size() + 1)) return NULL;
    target *t = new (std::nothrow) target();
    if (!t) return NULL;
    t->pid = pid; t->fd = fd; t->hproc = hproc; t->only_this = only_this;
    if (hproc) {
        tt::Ref pr = tt::handle(hproc, TT_OBJ_PROCESS);
        if (pr) { t->hproc_obj = pr.get(); __atomic_add_fetch(&t->hproc_obj->refs, 1, __ATOMIC_ACQ_REL); }
    }
    d->t.push_back(t);
    if (!d->kill_on_exit) { dbg_msg m = {}; m.op = DBGM_KILL_ON_EXIT; m.code = 0; if (!send_rec(fd, m, -1, true)) t->hung = true; }
    dbg_wake(d);
    return t;
}
/* DBGM_NEWCHILD from debuggee t: process pid, its port in fd. Only a process t created to be debugged with it, and a
 * real port: never what the debuggee merely names (bug: any pid was taken, and the debugger then acted on an unrelated
 * process with its own rights; review 157 M2). The process has said on its port who created it: it is not asked, that took as
 * long as it liked, and the events of all others waited (DB-1). */
bool child_ok_locked(debug_object *d, target *t, DWORD pid, int fd)
{
    if (t->only_this || !pid || pid == (DWORD)getpid() || find_target_locked(d, pid)) return false;
    int v = 0; socklen_t l = sizeof v;
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &l) || v != AF_UNIX) return false;
    l = sizeof v;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &l) || v != SOCK_SEQPACKET) return false;
    const int on = 1, off = 0;
    dbg_msg m; int no_fd; pid_t from = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof on)) return false;
    const int k = recv_rec(fd, &m, &no_fd, MSG_DONTWAIT, &from);
    if (no_fd >= 0) close(no_fd);
    /* (off again: later records bring descriptors, there is no room for both) */
    return !setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &off, sizeof off) && k == 1 && m.op == DBGM_ORIGIN && (DWORD)from == pid && m.a[0] == t->pid;
}
HANDLE thread_handle(target *t, DWORD tid)
{
    for (auto &p : t->threads) if (p.tid == tid) return p.h;
    DWORD saved = tt_get_last_error();
    HANDLE h = tt_rthread_open_listed(t->pid, tid);
    tt_set_last_error(saved);
    if (h) {
        tt_object *obj = nullptr;
        tt::Ref tr = tt::handle(h, TT_OBJ_THREAD);
        if (tr) { obj = tr.get(); __atomic_add_fetch(&obj->refs, 1, __ATOMIC_ACQ_REL); }
        t->threads.push_back({ tid, h, obj });
    }
    return h;
}
/* hFile: the image the debuggee sent (a descriptor, never a path of its choosing: review 157 M3), a regular file or
 * nothing; fd is taken */
HANDLE image_handle(int fd)
{
    struct stat st;
    if (fd < 0) return NULL;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) { close(fd); return NULL; }
    int fl = fcntl(fd, F_GETFL); if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    char lp[48];
    std::string path;
    snprintf(lp, sizeof lp, "/proc/self/fd/%d", fd);
    bool have_path = tt_readlink_str(lp, path);
    char *path_dup = have_path ? strdup(path.c_str()) : NULL;
    if (have_path && !path_dup) { close(fd); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { free(path_dup); close(fd); return NULL; }
    o->u.file.fd = fd;
    o->u.file.path = path_dup;
    o->u.file.access = 0x120089;   /* FILE_GENERIC_READ */
    HANDLE h = tt_handle_alloc(o);
    if (!h) tt_object_release(o);
    return h;
}
#pragma pack(push, 8)
struct DEBUG_EVENT_ {
    DWORD dwDebugEventCode, dwProcessId, dwThreadId;
    union {
        struct { EXCEPTION_RECORD ExceptionRecord; DWORD dwFirstChance; } Exception;
        struct { HANDLE hThread; void *lpThreadLocalBase, *lpStartAddress; } CreateThread;
        struct { HANDLE hFile, hProcess, hThread; void *lpBaseOfImage; DWORD dwDebugInfoFileOffset, nDebugInfoSize;
                 void *lpThreadLocalBase, *lpStartAddress, *lpImageName; WORD fUnicode; } CreateProcessInfo;
        struct { DWORD dwExitCode; } ExitThread, ExitProcess;
        struct { HANDLE hFile; void *lpBaseOfDll; DWORD dwDebugInfoFileOffset, nDebugInfoSize; void *lpImageName; WORD fUnicode; } LoadDll;
        struct { void *lpBaseOfDll; } UnloadDll;
        struct { char *lpDebugStringData; WORD fUnicode, nDebugStringLength; } DebugString;
        struct { DWORD dwError, dwType; } RipInfo;
    } u;
};
#pragma pack(pop)
static_assert(sizeof(DEBUG_EVENT_) == (TT_64 ? 176 : 96), "DEBUG_EVENT");
#define P(v) ((void *)(uintptr_t)(v))

void convert_win(target *t, const dbg_msg &m, DEBUG_EVENT_ *ev, bool ex, int img)
{
    if (m.code != 3 && m.code != 6 && img >= 0) { close(img); img = -1; }
    memset(ev, 0, sizeof *ev);
    ev->dwDebugEventCode = m.code; ev->dwProcessId = tt_win_id(t->pid); ev->dwThreadId = tt_win_id(m.tid);
    switch (m.code) {
    case 1: {
        /* with any number of parameters, 0 for a missing one (recorded, sweep335 ods.*; NtWaitForDebugEvent reports an exception: convert_nt) */
        if (m.exc_code == DBG_RIPEXCEPTION_) {
            ev->dwDebugEventCode = 9;
            ev->u.RipInfo.dwError = (DWORD)m.exc_info[0]; ev->u.RipInfo.dwType = (DWORD)m.exc_info[1];
            break;
        }
        if ((m.flags & 1) && (m.exc_code == DBG_PRINTEXCEPTION_C_ || m.exc_code == DBG_PRINTEXCEPTION_WIDE_C_)) {   /* with too few for a string (tt_dbg_exception) */
            ev->dwDebugEventCode = 8;
            break;
        }
        EXCEPTION_RECORD &r = ev->u.Exception.ExceptionRecord;
        r.ExceptionCode = m.exc_code; r.ExceptionFlags = m.exc_flags; r.ExceptionRecord = (EXCEPTION_RECORD *)P(m.exc_rec);
        /* at most EXCEPTION_MAXIMUM_PARAMETERS, as Windows guarantees (bug: what a debuggee sent, review 157 L1) */
        r.ExceptionAddress = P(m.exc_addr); r.NumberParameters = m.exc_nparams < EXCEPTION_MAXIMUM_PARAMETERS ? m.exc_nparams : EXCEPTION_MAXIMUM_PARAMETERS;
        for (DWORD i = 0; i < m.exc_nparams && i < EXCEPTION_MAXIMUM_PARAMETERS; i++) r.ExceptionInformation[i] = (ULONG_PTR)m.exc_info[i];
        ev->u.Exception.dwFirstChance = m.flags & 1;
        break;
    }
    case 2:
        ev->u.CreateThread.hThread = thread_handle(t, m.tid);
        ev->u.CreateThread.lpThreadLocalBase = P(m.a[1]); ev->u.CreateThread.lpStartAddress = P(m.a[2]);
        break;
    case 3: {
        auto &c = ev->u.CreateProcessInfo;
        c.hFile = image_handle(img); c.hProcess = t->hproc; c.hThread = thread_handle(t, m.tid);
        c.lpBaseOfImage = P(m.a[0]); c.dwDebugInfoFileOffset = (DWORD)m.a[4]; c.nDebugInfoSize = (DWORD)m.a[5];
        c.lpThreadLocalBase = P(m.a[1]); c.lpStartAddress = P(m.a[2]); c.lpImageName = P(m.a[3]); c.fUnicode = 1;
        break;
    }
    case 4: ev->u.ExitThread.dwExitCode = (DWORD)m.a[0]; break;
    case 5: ev->u.ExitProcess.dwExitCode = (DWORD)m.a[0]; t->exit_reported = true; break;
    case 6: {
        auto &l = ev->u.LoadDll;
        l.hFile = image_handle(img); l.lpBaseOfDll = P(m.a[0]); l.dwDebugInfoFileOffset = (DWORD)m.a[4]; l.nDebugInfoSize = (DWORD)m.a[5];
        l.lpImageName = P(m.a[3]); l.fUnicode = 1;
        break;
    }
    case 7: ev->u.UnloadDll.lpBaseOfDll = P(m.a[0]); break;
    case 8: {
        auto &s = ev->u.DebugString;
        bool wide = ex && m.a[2];
        s.lpDebugStringData = (char *)P(wide ? m.a[2] : m.a[0]); s.fUnicode = wide; s.nDebugStringLength = (WORD)(wide ? m.a[3] : m.a[1]);
        break;
    }
    }
    t->pending = true; t->synth = false; t->ptid = m.tid; t->pcode = m.code;
}

void convert_nt(target *t, const dbg_msg &m, DBGUI_WAIT_STATE_CHANGE_ *st, int img)
{
    if (m.code != 3 && m.code != 6 && img >= 0) { close(img); img = -1; }
    memset(st, 0, sizeof *st);
    st->AppClientId.UniqueProcess = (HANDLE)(ULONG_PTR)tt_win_id(t->pid);
    st->AppClientId.UniqueThread = (HANDLE)(ULONG_PTR)tt_win_id(m.tid);
    switch (m.code) {
    case 1: {
        st->NewState = m.exc_code == 0x80000003u ? 7 /* DbgBreakpointStateChange */
                     : m.exc_code == 0x80000004u ? 8 /* DbgSingleStepStateChange */
                     : 6 /* DbgExceptionStateChange */;
        EXCEPTION_RECORD &r = st->StateInfo.Exception.ExceptionRecord;
        r.ExceptionCode = m.exc_code; r.ExceptionFlags = m.exc_flags; r.ExceptionRecord = (EXCEPTION_RECORD *)P(m.exc_rec);
        r.ExceptionAddress = P(m.exc_addr);
        r.NumberParameters = m.exc_nparams < EXCEPTION_MAXIMUM_PARAMETERS ? m.exc_nparams : EXCEPTION_MAXIMUM_PARAMETERS;
        for (DWORD i = 0; i < r.NumberParameters; i++) r.ExceptionInformation[i] = (ULONG_PTR)m.exc_info[i];
        st->StateInfo.Exception.FirstChance = m.flags & 1;
        break;
    }
    case 2:
        st->NewState = 2; /* DbgCreateThreadStateChange */
        st->StateInfo.CreateThread.HandleToThread = thread_handle(t, m.tid);
        st->StateInfo.CreateThread.NewThread.StartAddress = P(m.a[2]);
        break;
    case 3: {
        st->NewState = 3; /* DbgCreateProcessStateChange */
        auto &c = st->StateInfo.CreateProcessInfo;
        c.HandleToProcess = t->hproc;
        c.HandleToThread = thread_handle(t, m.tid);
        c.NewProcess.FileHandle = image_handle(img);
        c.NewProcess.BaseOfImage = P(m.a[0]);
        c.NewProcess.DebugInfoFileOffset = (ULONG)m.a[4];
        c.NewProcess.DebugInfoSize = (ULONG)m.a[5];
        c.NewProcess.InitialThread.StartAddress = P(m.a[2]);
        break;
    }
    case 4:
        st->NewState = 4; /* DbgExitThreadStateChange */
        st->StateInfo.ExitThread.ExitStatus = (NTSTATUS)m.a[0];
        break;
    case 5:
        st->NewState = 5; /* DbgExitProcessStateChange */
        st->StateInfo.ExitProcess.ExitStatus = (NTSTATUS)m.a[0];
        t->exit_reported = true;
        break;
    case 6: {
        st->NewState = 9; /* DbgLoadDllStateChange */
        auto &l = st->StateInfo.LoadDll;
        l.FileHandle = image_handle(img);
        l.BaseOfDll = P(m.a[0]);
        l.DebugInfoFileOffset = (ULONG)m.a[4];
        l.DebugInfoSize = (ULONG)m.a[5];
        l.NamePointer = P(m.a[3]);
        break;
    }
    case 7:
        st->NewState = 10; /* DbgUnloadDllStateChange */
        st->StateInfo.UnloadDll.BaseAddress = P(m.a[0]);
        break;
    case 8: {
        /* Windows delivers OutputDebugStringA/W over the debug port as DBG_PRINTEXCEPTION(_WIDE)_C.
         * Wide strings carry all 4 params ([0]=wide_len, [1]=wide_ptr, [2]=ansi_len, [3]=ansi_ptr)
         * so non-Ex DbgUiConvertStateChangeStructure can extract the ANSI copy. */
        st->NewState = 6; /* DbgExceptionStateChange */
        EXCEPTION_RECORD &r = st->StateInfo.Exception.ExceptionRecord;
        bool wide = m.a[2] != 0;
        r.ExceptionCode = wide ? DBG_PRINTEXCEPTION_WIDE_C_ : DBG_PRINTEXCEPTION_C_;
        if (wide) {
            r.NumberParameters = 4;
            r.ExceptionInformation[0] = (ULONG_PTR)m.a[3];
            r.ExceptionInformation[1] = (ULONG_PTR)m.a[2];
            r.ExceptionInformation[2] = (ULONG_PTR)m.a[1];
            r.ExceptionInformation[3] = (ULONG_PTR)m.a[0];
        } else {
            r.NumberParameters = 2;
            r.ExceptionInformation[0] = (ULONG_PTR)m.a[1];
            r.ExceptionInformation[1] = (ULONG_PTR)m.a[0];
        }
        st->StateInfo.Exception.FirstChance = 1;
        break;
    }
    }
    t->pending = true; t->synth = false; t->ptid = m.tid; t->pcode = m.code;
}

/* a port that closed before EXIT_PROCESS: it was killed (TerminateProcess, a signal); its exit code once it is gone */
DWORD query_dead_exit_code(tt_object *o)
{
    if (!o) return 0;
    DWORD code = 0x103;
    for (int i = 0; i < 200; i++) {
        tt_spawn_sync_obj(o);
        tt_obj_lock(o);
        bool exited = o->u.process.exited;
        if (exited) code = o->u.process.status;
        tt_obj_unlock(o);
        if (exited) break;
        if (o->u.process.pidfd < 0) break;
        int pr = tt_poll_fd_eintr(o->u.process.pidfd, POLLIN, 10);
        if (pr > 0) {
            tt_spawn_sync_obj(o);
            break;
        }
    }
    for (int i = 0; i < 50 && code == 0x103; i++) {
        tt_spawn_sync_obj(o);
        tt_obj_lock(o);
        if (o->u.process.exited) code = o->u.process.status;
        tt_obj_unlock(o);
        if (code != 0x103) break;
        usleep(2000);
    }
    return code == 0x103 ? 0 : code;
}

struct AlertWakeGuard {
    tt_thread *me = nullptr;
    int alert_fd = -1;
    int prev_fd1 = 0;
    bool armed = false;
    bool saw_wake = false;
    explicit AlertWakeGuard(bool alertable)
    {
        if (!alertable || !tt_thread_has_teb()) return;
        me = tt_current();
        if (!me) return;
        alert_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (alert_fd >= 0) {
            prev_fd1 = __atomic_exchange_n(&me->msg_wake_fd1, alert_fd + 1, __ATOMIC_SEQ_CST);
            armed = true;
        }
    }
    void disarm()
    {
        if (!armed) return;
        armed = false;
        const int saved_errno = errno;
        __atomic_store_n(&me->msg_wake_fd1, prev_fd1, __ATOMIC_SEQ_CST);
        for (unsigned spins = 0; __atomic_load_n(&me->msg_wake_busy, __ATOMIC_SEQ_CST) != 0; ++spins) {
            if (spins < 64u) __builtin_ia32_pause();
            else if (spins < 128u) sched_yield();
            else { struct timespec ts = { 0, 50000 }; nanosleep(&ts, nullptr); }
        }
        if (prev_fd1 && saw_wake) {
            uint64_t one = 1;
            ssize_t r;
            do { r = write(prev_fd1 - 1, &one, sizeof one); } while (r < 0 && errno == EINTR);
        }
        close(alert_fd);
        alert_fd = -1;
        errno = saved_errno;
    }
    ~AlertWakeGuard() { disarm(); }
};

void synth_exit_win(target *t, DEBUG_EVENT_ *ev, DWORD code)
{
    memset(ev, 0, sizeof *ev);
    ev->dwDebugEventCode = 5; ev->dwProcessId = tt_win_id(t->pid);
    DWORD tid = t->threads.empty() ? 0 : t->threads[0].tid;
    ev->dwThreadId = tt_win_id(tid);
    ev->u.ExitProcess.dwExitCode = code;
    t->exit_reported = true; t->pending = true; t->synth = true; t->ptid = tid; t->pcode = 5;
}

void synth_exit_nt(target *t, DBGUI_WAIT_STATE_CHANGE_ *st, DWORD code)
{
    memset(st, 0, sizeof *st);
    st->NewState = 5; /* DbgExitProcessStateChange */
    DWORD tid = t->threads.empty() ? 0 : t->threads[0].tid;
    st->AppClientId.UniqueProcess = (HANDLE)(ULONG_PTR)tt_win_id(t->pid);
    st->AppClientId.UniqueThread = (HANDLE)(ULONG_PTR)tt_win_id(tid);
    st->StateInfo.ExitProcess.ExitStatus = (NTSTATUS)code;
    t->exit_reported = true; t->pending = true; t->synth = true; t->ptid = tid; t->pcode = 5;
}

/* shared wait loop for WaitForDebugEvent(Ex) and NtWaitForDebugEvent / DbgUiWaitStateChange */
NTSTATUS wait_dbg_obj(tt_object *obj, debug_object *d, uint64_t end_100ns, bool has_timeout, bool alertable,
                      DEBUG_EVENT_ *win_ev, bool ex, DBGUI_WAIT_STATE_CHANGE_ *nt_ev, DEBUG_EVENT_ *guest_win_ev = nullptr)
{
    AlertWakeGuard aw(alertable);
    /* Probe guest DEBUG_EVENT only once an event is ready (never on timeout, preserving PAGE_GUARD on Win11). */
    bool guest_probed = (win_ev == nullptr);
    auto ensure_guest_writable = [&](NTSTATUS *pst) -> bool {
        if (guest_probed) return true;
        if (!tt_probe_write_range(guest_win_ev, sizeof *guest_win_ev, pst)) return false;
        guest_probed = true;
        return true;
    };
    for (;;) {
        if (alertable && aw.me) {
            if (__atomic_exchange_n(&aw.me->user_alerted, 0, __ATOMIC_ACQ_REL)) return DBG_ST_ALERTED;
            if (__atomic_load_n(&aw.me->apcs, __ATOMIC_ACQUIRE) != NULL) {
                aw.disarm();
                tt_run_apcs();
                return DBG_ST_USER_APC;
            }
        }
        tt::Ref hung_ref;
        DWORD hung_pid = 0;
        std::vector<pollfd> pf;
        std::vector<std::pair<DWORD, int>> who;
        pthread_mutex_lock(&d->mu);
        if (d->closed || __atomic_load_n(&obj->handles, __ATOMIC_ACQUIRE) == 0) {
            pthread_mutex_unlock(&d->mu);
            return DBG_ST_DEBUGGER_INACTIVE;
        }
        /* Deliver buffered initial attach events first (zero-timeout WaitForDebugEvent sees them immediately),
         * never delivering a second event for a target whose current event has not yet been continued. */
        bool need_probe = false;
        for (target *t : d->t) {
            if (!t->pending && t->attach_pos < t->attach_q.size()) {
                if (!guest_probed) { need_probe = true; break; }
                const queued_ev &q = t->attach_q[t->attach_pos++];
                if (win_ev) convert_win(t, q.m, win_ev, ex, q.fd);
                else convert_nt(t, q.m, nt_ev, q.fd);
                if (t->attach_pos >= t->attach_q.size()) { t->attach_q.clear(); t->attach_pos = 0; }
                pthread_mutex_unlock(&d->mu);
                return DBG_ST_SUCCESS;
            }
        }
        if (need_probe) {
            pthread_mutex_unlock(&d->mu);
            NTSTATUS pst = 0;
            if (!ensure_guest_writable(&pst)) return pst;
            continue;
        }
        for (target *t : d->t) {
            if (t->hung && !t->exit_reported && !t->pending) {
                hung_pid = t->pid;
                hung_ref = tt::handle(t->hproc, TT_OBJ_PROCESS);
                break;
            }
        }
        if (hung_pid) {
            pthread_mutex_unlock(&d->mu);
            NTSTATUS pst = 0;
            if (!ensure_guest_writable(&pst)) return pst;
            DWORD code = query_dead_exit_code(hung_ref.get());
            pthread_mutex_lock(&d->mu);
            target *t = find_target_locked(d, hung_pid);
            if (t && t->hung && !t->exit_reported && !t->pending) {
                if (win_ev) synth_exit_win(t, win_ev, code);
                else synth_exit_nt(t, nt_ev, code);
                pthread_mutex_unlock(&d->mu);
                return DBG_ST_SUCCESS;
            }
            pthread_mutex_unlock(&d->mu);
            continue;
        }
        size_t pf_need = (d->wake_fd >= 0 ? 1u : 0u) + (aw.alert_fd >= 0 ? 1u : 0u) + d->t.size();
        if (!tt::try_vec_grow(pf, pf_need) || !tt::try_vec_grow(who, d->t.size())) {
            pthread_mutex_unlock(&d->mu);
            return (NTSTATUS)0xC0000017u;
        }
        if (d->wake_fd >= 0) pf.push_back({ d->wake_fd, POLLIN, 0 });
        int alert_idx = -1;
        if (aw.alert_fd >= 0) {
            alert_idx = (int)pf.size();
            pf.push_back({ aw.alert_fd, POLLIN, 0 });
        }
        size_t target_base = pf.size();
        for (target *t : d->t) if (!t->hung && !t->pending) { pf.push_back({ t->fd, POLLIN, 0 }); who.push_back({ t->pid, t->fd }); }
        pthread_mutex_unlock(&d->mu);

        int timeout = -1;
        if (has_timeout) {
            uint64_t now = tt_monotonic_100ns();
            if (now >= end_100ns) {
                timeout = 0;
            } else {
                uint64_t rem_ms = (end_100ns - now + 9999) / 10000;
                timeout = rem_ms > 60000 ? 60000 : (int)rem_ms;
            }
        }
        int n;
        { tt_known_wait known; n = tt_poll_eintr(pf.data(), pf.size(), timeout); }
        if (n <= 0) {
            if (has_timeout && tt_monotonic_100ns() >= end_100ns) return DBG_ST_TIMEOUT;
            continue;
        }
        if (d->wake_fd >= 0 && !pf.empty() && pf[0].revents) {
            uint64_t v;
            ssize_t rr;
            do { rr = read(d->wake_fd, &v, sizeof v); } while (rr < 0 && errno == EINTR);
        }
        if (alert_idx >= 0 && pf[(size_t)alert_idx].revents) {
            uint64_t v;
            ssize_t rr;
            do { rr = read(aw.alert_fd, &v, sizeof v); } while (rr < 0 && errno == EINTR);
            aw.saw_wake = true;
        }

        pthread_mutex_lock(&d->mu);
        tt::Malloc<dbg_msg> mb((dbg_msg *)malloc(sizeof(dbg_msg)));
        if (!mb) { pthread_mutex_unlock(&d->mu); return (NTSTATUS)0xC0000017u; }
        for (size_t i = target_base; i < pf.size(); i++) {
            if (!pf[i].revents) continue;
            size_t wi = i - target_base;
            target *t = find_target_locked(d, who[wi].first);
            if (!t || t->fd != who[wi].second || t->hung || t->pending) continue;
            dbg_msg &m = *mb;
            int fd;
            int k = recv_rec(t->fd, &m, &fd, MSG_DONTWAIT);
            if (k == -2) continue;
            if (k <= 0) { t->hung = true; if (fd >= 0) close(fd); continue; }
            if (m.op == DBGM_NEWCHILD) {   /* a debuggee started a process that is debugged with it (DEBUG_PROCESS) */
                if (fd < 0) continue;
                if (!child_ok_locked(d, t, (DWORD)m.a[0], fd)) { close(fd); continue; }
                DWORD saved = tt_get_last_error();
                HANDLE hp = tt_spawn_open((DWORD)m.a[0]);
                tt_set_last_error(saved);
                if (!hp) { close(fd); continue; }
                tt::Ref hp_obj = tt::handle(hp, TT_OBJ_PROCESS);
                int fl = fcntl(fd, F_GETFD); if (fl >= 0) fcntl(fd, F_SETFD, fl | FD_CLOEXEC);
                if (!add_target_locked(d, (DWORD)m.a[0], fd, hp)) {
                    m = {}; m.op = DBGM_DETACH;
                    send_rec(fd, m, -1, true);
                    close(fd);
                    if (hp_obj) tt_handle_close_if(hp, hp_obj.get());
                }
                continue;
            }
            if (m.op != DBGM_EVENT || m.code < 1 || m.code > 8) { if (fd >= 0) close(fd); continue; }
#if TT_64
            /* Win11 64->32 WoW64 debugging: emit 64-bit WoW64 host DLL loads right after CREATE_PROCESS
             * and follow the initial 64-bit EXCEPTION_BREAKPOINT with STATUS_WX86_BREAKPOINT. */
            if (t->hproc && tt_process_is_32bit(t->hproc) > 0) {
                if (m.code == 3 && !t->wow64_mods_queued) {
                    t->wow64_mods_queued = true;
                    append_wow64_host_dll_events(t->pid, m.tid, t->attach_q);
                } else if (m.code == 1 && m.exc_code == 0x80000004u && !m.pad && !(m.flags & 2)) {
                    m.exc_code = 0x4000001Eu;   /* STATUS_WX86_SINGLE_STEP: trap flag and breakpoints (recorded q1440.wow.*), not what the program raises */
                } else if (m.code == 1 && m.exc_code == 0x80000003u && (m.flags & 1) &&
                           !t->is_attach && !t->wow64_init_bp_done) {
                    if (!tt::try_vec_grow(t->attach_q, t->attach_q.size() + (guest_probed ? 1u : 2u))) {
                        if (fd >= 0) close(fd);
                        pthread_mutex_unlock(&d->mu);
                        return (NTSTATUS)0xC0000017u;
                    }
                    t->wow64_init_bp_done = true;
                    t->attach_q.emplace_back();
                    queued_ev &q = t->attach_q.back();
                    q.m = m;
                    q.m.exc_code = 0x4000001Fu;   /* STATUS_WX86_BREAKPOINT */
                    q.fd = -1;
                    m.exc_addr = (uint64_t)(uintptr_t)TT_NTDLL_EXPORT_CACHED("DbgBreakPoint");   /* the first one is the 64-bit ntdll's (at the base its LOAD_DLL told) */
                }
            }
#endif
            if (!guest_probed) {
                if (!tt::try_vec_grow(t->attach_q, t->attach_q.size() + 1)) {
                    if (fd >= 0) close(fd);
                    pthread_mutex_unlock(&d->mu);
                    return (NTSTATUS)0xC0000017u;
                }
                auto it = t->attach_q.emplace(t->attach_q.begin() + (ptrdiff_t)t->attach_pos);
                it->m = m;
                it->fd = fd;
                need_probe = true;
                break;
            }
            if (win_ev) convert_win(t, m, win_ev, ex, fd);
            else convert_nt(t, m, nt_ev, fd);
            pthread_mutex_unlock(&d->mu);
            return DBG_ST_SUCCESS;
        }
        pthread_mutex_unlock(&d->mu);
        if (need_probe) {
            NTSTATUS pst = 0;
            if (!ensure_guest_writable(&pst)) { dbg_wake(d); return pst; }
        }
    }
}

void *query_thread_teb(HANDLE hThread)
{
    if (!hThread) return NULL;
    struct TBI { LONG ExitStatus; void *TebBaseAddress; ULONG_PTR UniqueProcess, UniqueThread, AffinityMask; LONG Priority, BasePriority; };
    TBI tbi = {};
    if (tt_nt_query_info_thread_internal(hThread, 0 /* ThreadBasicInformation */, &tbi, sizeof tbi, NULL) == 0) return tbi.TebBaseAddress;
    return NULL;
}

NTSTATUS convert_state_change(const DBGUI_WAIT_STATE_CHANGE_ *state, DEBUG_EVENT_ *ev, bool ex)
{
    NTSTATUS pst = 0;
    if (!dbg_probe_read_range(state, sizeof *state, &pst)) return pst;
    if (!tt_probe_write_range(ev, sizeof *ev, &pst)) return pst;
    DBGUI_WAIT_STATE_CHANGE_ s;
    memcpy(&s, state, sizeof s);
    DEBUG_EVENT_ out = {};
    out.dwProcessId = (DWORD)(ULONG_PTR)s.AppClientId.UniqueProcess;
    out.dwThreadId = (DWORD)(ULONG_PTR)s.AppClientId.UniqueThread;
    switch (s.NewState) {
    case 2: /* DbgCreateThreadStateChange */
        out.dwDebugEventCode = 2;
        out.u.CreateThread.hThread = s.StateInfo.CreateThread.HandleToThread;
        out.u.CreateThread.lpThreadLocalBase = query_thread_teb(s.StateInfo.CreateThread.HandleToThread);
        out.u.CreateThread.lpStartAddress = s.StateInfo.CreateThread.NewThread.StartAddress;
        break;
    case 3: { /* DbgCreateProcessStateChange */
        const auto &c = s.StateInfo.CreateProcessInfo;
        out.dwDebugEventCode = 3;
        out.u.CreateProcessInfo.hFile = c.NewProcess.FileHandle;
        out.u.CreateProcessInfo.hProcess = c.HandleToProcess;
        out.u.CreateProcessInfo.hThread = c.HandleToThread;
        out.u.CreateProcessInfo.lpBaseOfImage = c.NewProcess.BaseOfImage;
        out.u.CreateProcessInfo.dwDebugInfoFileOffset = c.NewProcess.DebugInfoFileOffset;
        out.u.CreateProcessInfo.nDebugInfoSize = c.NewProcess.DebugInfoSize;
        out.u.CreateProcessInfo.lpThreadLocalBase = query_thread_teb(c.HandleToThread);
        out.u.CreateProcessInfo.lpStartAddress = c.NewProcess.InitialThread.StartAddress;
        out.u.CreateProcessInfo.lpImageName = NULL;
        out.u.CreateProcessInfo.fUnicode = 1;
        break;
    }
    case 4: /* DbgExitThreadStateChange */
        out.dwDebugEventCode = 4;
        out.u.ExitThread.dwExitCode = (DWORD)s.StateInfo.ExitThread.ExitStatus;
        break;
    case 5: /* DbgExitProcessStateChange */
        out.dwDebugEventCode = 5;
        out.u.ExitProcess.dwExitCode = (DWORD)s.StateInfo.ExitProcess.ExitStatus;
        break;
    case 6: /* DbgExceptionStateChange */
    case 7: /* DbgBreakpointStateChange */
    case 8: { /* DbgSingleStepStateChange */
        const auto &e = s.StateInfo.Exception;
        DWORD code = e.ExceptionRecord.ExceptionCode;
        if (code == DBG_PRINTEXCEPTION_C_ && e.ExceptionRecord.NumberParameters >= 2) {
            out.dwDebugEventCode = 8;
            out.u.DebugString.lpDebugStringData = (char *)(uintptr_t)e.ExceptionRecord.ExceptionInformation[1];
            out.u.DebugString.fUnicode = 0;
            out.u.DebugString.nDebugStringLength = (WORD)e.ExceptionRecord.ExceptionInformation[0];
        } else if (code == DBG_PRINTEXCEPTION_WIDE_C_ && e.ExceptionRecord.NumberParameters >= 2 && (ex || e.ExceptionRecord.NumberParameters >= 4)) {
            out.dwDebugEventCode = 8;
            if (ex) {
                out.u.DebugString.lpDebugStringData = (char *)(uintptr_t)e.ExceptionRecord.ExceptionInformation[1];
                out.u.DebugString.fUnicode = 1;
                out.u.DebugString.nDebugStringLength = (WORD)e.ExceptionRecord.ExceptionInformation[0];
            } else {
                out.u.DebugString.lpDebugStringData = (char *)(uintptr_t)e.ExceptionRecord.ExceptionInformation[3];
                out.u.DebugString.fUnicode = 0;
                out.u.DebugString.nDebugStringLength = (WORD)e.ExceptionRecord.ExceptionInformation[2];
            }
        } else if (code == DBG_RIPEXCEPTION_ && e.ExceptionRecord.NumberParameters >= 2) {
            out.dwDebugEventCode = 9;
            out.u.RipInfo.dwError = (DWORD)e.ExceptionRecord.ExceptionInformation[0];
            out.u.RipInfo.dwType = (DWORD)e.ExceptionRecord.ExceptionInformation[1];
        } else {
            out.dwDebugEventCode = 1;
            out.u.Exception.ExceptionRecord = e.ExceptionRecord;
            out.u.Exception.dwFirstChance = e.FirstChance;
        }
        break;
    }
    case 9: { /* DbgLoadDllStateChange */
        const auto &l = s.StateInfo.LoadDll;
        out.dwDebugEventCode = 6;
        out.u.LoadDll.hFile = l.FileHandle;
        out.u.LoadDll.lpBaseOfDll = l.BaseOfDll;
        out.u.LoadDll.dwDebugInfoFileOffset = l.DebugInfoFileOffset;
        out.u.LoadDll.nDebugInfoSize = l.DebugInfoSize;
        out.u.LoadDll.lpImageName = l.NamePointer;
        out.u.LoadDll.fUnicode = 1;
        break;
    }
    case 10: /* DbgUnloadDllStateChange */
        out.dwDebugEventCode = 7;
        out.u.UnloadDll.lpBaseOfDll = s.StateInfo.UnloadDll.BaseAddress;
        break;
    default:
        ev->dwProcessId = out.dwProcessId;
        ev->dwThreadId = out.dwThreadId;
        return DBG_ST_UNSUCCESSFUL;
    }
    memcpy(ev, &out, sizeof out);
    return DBG_ST_SUCCESS;
}

}   /* namespace */

DWORD tt_dbg_rights(DWORD access) { return map_dbg_access(access); }   /* DuplicateHandle (sync.cpp) */

bool tt_dbg_object_name(const tt_object *o, std::u16string &out)
{
    if (!o || o->type != TT_OBJ_CUSTOM || o->u.custom.kind != DBG_OBJ_KIND) return false;
    tt::SysvScopedLock l(dbg_name_lock);
    for (const auto &e : named_dbgs()) {
        if (e.obj == o) { out = e.name; return true; }
    }
    return false;
}

static NTSTATUS nt_create_debug_object_impl(HANDLE *out, DWORD access, const DBG_OA_ *oa, ULONG flags, bool probe_guest)
{
    NTSTATUS pst = 0;
    if (probe_guest) {
        if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return pst;
        if (TT_64) { HANDLE zero = NULL; if (!tt_poke_copy(out, &zero, sizeof zero)) return DBG_ST_ACC_VIOL; }   /* (WoW64: tt_wow64_out) */
    }
    if (flags & ~1u /* DEBUG_KILL_ON_CLOSE */) return DBG_ST_BAD_PARAM;
    DBG_OA_ oa_copy = {};
    std::u16string name_u16;
    bool has_name = false;
    if (oa) {
        if (tt_oa_misaligned(oa)) return (NTSTATUS)0x80000002u; /* STATUS_DATATYPE_MISALIGNMENT */
        if (probe_guest && !dbg_probe_read_range(oa, sizeof oa_copy, &pst)) return pst;
        if (!tt_peek_copy(&oa_copy, oa, sizeof oa_copy)) return DBG_ST_ACC_VIOL;
        if (!tt_oa_header_ok(oa_copy.Length, oa_copy.Attributes)) return DBG_ST_BAD_PARAM;
        if (oa_copy.ObjectName) {
            if (probe_guest && !dbg_probe_read_range(oa_copy.ObjectName, sizeof(UNICODE_STRING), &pst)) return pst;
            UNICODE_STRING us = {};
            if (!tt_peek_copy(&us, oa_copy.ObjectName, sizeof us)) return DBG_ST_ACC_VIOL;
            if (us.Length && ((uintptr_t)us.Buffer & 1)) return (NTSTATUS)0x80000002u; /* STATUS_DATATYPE_MISALIGNMENT */
            if (us.Length && probe_guest && !dbg_probe_read_range(us.Buffer, us.Length, &pst)) return pst;
            if ((us.Length & 1) || us.Length >= 0xFFFE) return (NTSTATUS)0xC0000033u; /* STATUS_OBJECT_NAME_INVALID */
            if (us.Length) {
                if (!tt::try_str_reset_resize(name_u16, us.Length / 2)) return DBG_ST_NO_MEM;
                if (!tt_peek_copy(name_u16.data(), us.Buffer, us.Length)) return DBG_ST_ACC_VIOL;
                has_name = true;
                extern NTSTATUS tt_nt_own_list_name(const void *oa);   /* ntdll_obj.cpp */
                DBG_OA_ c = oa_copy; us.Buffer = (WCHAR *)name_u16.data(); c.ObjectName = &us;
                if (NTSTATUS st = tt_nt_own_list_name(&c)) return st;
            }
        }
        if (oa_copy.RootDirectory) {
            if (!oa_copy.ObjectName) return (NTSTATUS)0xC0000033u;
            if (has_name) {
                if (dbg_pseudo_handle(oa_copy.RootDirectory, true)) return DBG_ST_TYPE_MIS;
                tt::Ref rr = tt::handle(oa_copy.RootDirectory, 0);
                if (!rr) return DBG_ST_BAD_HANDLE;
                extern bool tt_nt_dir_path(HANDLE h, std::u16string &out);
                std::u16string dpath;
                if (!tt_nt_dir_path(oa_copy.RootDirectory, dpath)) return DBG_ST_TYPE_MIS;
                if (name_u16[0] == u'\\') return (NTSTATUS)0xC000003Bu;
                name_u16 = (dpath == u"\\" ? dpath : dpath + u'\\') + name_u16;
            }
        }
    }
    if (oa && (oa_copy.Attributes & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061u; /* STATUS_PRIVILEGE_NOT_HELD */
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061u; /* STATUS_PRIVILEGE_NOT_HELD */
    std::vector<BYTE> init_sd;
    if (oa_copy.SD) {
        if (probe_guest && !tt_sec::probe_sd_read((const SD_ *)oa_copy.SD, &pst)) return pst;
        struct { DWORD len; void *sd; BOOL inh; } sa_ = { sizeof(sa_), oa_copy.SD, FALSE };
        tt_sa_copy own;
        const void *sa_p = &sa_;
        if (DWORD se = own.check(sa_p)) return tt_sa_status(se, DBG_ST_BAD_PARAM);
        extern bool tt_sa_build_sd_for_type(int obj_type, int custom_kind, const void *sa, std::vector<BYTE> *out);
        tt_sa_build_sd_for_type(TT_OBJ_CUSTOM, DBG_OBJ_KIND, sa_p, &init_sd);
    }
    DWORD create_rights = map_dbg_access(access) | (access & 0x01000000u);
    auto apply_sd = [&](tt_object *o) {
        if (!init_sd.empty()) {
            extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
            tt_object_sd_set_raw(o, init_sd.data(), init_sd.size());
        }
    };
    if (has_name) {
        bool ci = (oa_copy.Attributes & 0x40 /* OBJ_CASE_INSENSITIVE */) != 0;
        std::u16string key = dbg_norm_name(name_u16, ci);
        HANDLE res_h = nullptr;
        NTSTATUS res_st = DBG_ST_SUCCESS;
        tt_object *existing_obj = nullptr;
        tt_object *res_obj = nullptr;
        {
            tt::SysvScopedLock l(dbg_name_lock);
            auto &v = named_dbgs();
            for (const auto &e : v) {
                if (dbg_norm_name(e.name, ci) == key) {
                    if (__atomic_load_n(&e.obj->handles, __ATOMIC_ACQUIRE) <= 0) continue;
                    if (!(oa_copy.Attributes & 0x80 /* OBJ_OPENIF */)) return (NTSTATUS)0xC0000035u; /* STATUS_OBJECT_NAME_COLLISION */
                    if (!access) return DBG_ST_ACC_DENIED;
                    if (!tt_object_handle_pin(e.obj)) continue;
                    existing_obj = e.obj;
                    break;
                }
            }
            if (!existing_obj) {
                if (!tt::try_vec_grow(v, v.size() + 1u)) return DBG_ST_NO_MEM;
                tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
                if (!o) return DBG_ST_NO_MEM;
                debug_object *d = new (std::nothrow) debug_object();
                if (!d) { tt_object_release(o); return DBG_ST_NO_MEM; }
                d->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
                if (d->wake_fd < 0) { delete d; tt_object_release(o); return DBG_ST_NO_MEM; }
                d->kill_on_exit = (flags & 1u) != 0;
                o->u.custom.kind = DBG_OBJ_KIND;
                o->u.custom.data = d;
                o->u.custom.destroy = dbg_obj_destroy;
                o->u.custom.last_close = dbg_obj_last_close;
                apply_sd(o);
                __atomic_add_fetch(&o->refs, 2, __ATOMIC_ACQ_REL);   /* named_dbgs + poke pin */
                HANDLE h = tt_handle_alloc_flags_access(o, (oa_copy.Attributes & 2 /* OBJ_INHERIT */) ? 1u : 0u, create_rights);
                if (!h) { tt_object_release(o); tt_object_release(o); tt_object_release(o); return DBG_ST_NO_MEM; }
                v.push_back({ std::move(name_u16), o });
                res_obj = o;
                res_h = h;
            }
        }
        if (existing_obj) {
            extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
            DWORD req = map_dbg_access(access) & ~0x00800000u;
            if (!req && !(access & 0x01000000u)) { tt_object_handle_unpin(existing_obj); return DBG_ST_ACC_DENIED; }
            DWORD check_mask = (access & 0x02000000u) ? access : (req | (access & 0x0DE00000u) | (access & ~0x001F000Fu & 0x00FFFFFFu));
            DWORD granted_sd = 0;
            if (DWORD se = tt_object_access_check(existing_obj, check_mask, false, &granted_sd)) {
                tt_object_handle_unpin(existing_obj);
                return se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061u : DBG_ST_ACC_DENIED;
            }
            DWORD ex_rights = ((access & 0x02000000u) && granted_sd) ? (granted_sd | 0x00800000u) : create_rights;
            __atomic_add_fetch(&existing_obj->refs, 1, __ATOMIC_ACQ_REL);
            HANDLE h = tt_handle_alloc_counted(existing_obj, ex_rights, (oa_copy.Attributes & 2 /* OBJ_INHERIT */) != 0, true);
            if (!h) { tt_object_release(existing_obj); tt_object_release(existing_obj); return DBG_ST_NO_MEM; }
            res_obj = existing_obj;
            res_h = h;
            res_st = (NTSTATUS)0x40000000u; /* STATUS_OBJECT_NAME_EXISTS */
        }
        bool poked = tt_poke_copy(out, &res_h, sizeof res_h);
        if (!poked) tt_handle_close_if(res_h, res_obj);
        tt_object_release(res_obj);
        return poked ? res_st : (NTSTATUS)0xC0000005u;
    }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return DBG_ST_NO_MEM;
    debug_object *d = new (std::nothrow) debug_object();
    if (!d) { tt_object_release(o); return DBG_ST_NO_MEM; }
    d->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (d->wake_fd < 0) { delete d; tt_object_release(o); return DBG_ST_NO_MEM; }
    d->kill_on_exit = (flags & 1u) != 0;
    o->u.custom.kind = DBG_OBJ_KIND;
    o->u.custom.data = d;
    o->u.custom.destroy = dbg_obj_destroy;
    o->u.custom.last_close = dbg_obj_last_close;
    apply_sd(o);
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, (oa_copy.Attributes & 2 /* OBJ_INHERIT */) ? 1u : 0u, create_rights);
    if (!h) { tt_object_release(o); tt_object_release(o); return DBG_ST_NO_MEM; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? DBG_ST_SUCCESS : (NTSTATUS)0xC0000005u;
}

static WINAPI NTSTATUS tt_NtCreateDebugObject(HANDLE *out, DWORD access, const DBG_OA_ *oa, ULONG flags)
{
    return tt_wow64_out(nt_create_debug_object_impl(out, access, oa, flags, true), out, oa);
}

static WINAPI NTSTATUS tt_NtDebugActiveProcess(HANDLE process, HANDLE dbg_handle)
{
    DWORD pid = 0;
    if (process == (HANDLE)(LONG_PTR)-1) {
        pid = (DWORD)getpid();
    } else {
        tt::Ref pr; DWORD rights = 0;
        if (NTSTATUS st = tt_nt_ref_rights(process, TT_OBJ_PROCESS, pr, &rights)) return st;
        if (!tt_rights_any(rights, 0x0800 /* PROCESS_SUSPEND_RESUME */)) return DBG_ST_ACC_DENIED;
        pid = (DWORD)pr->u.process.pid;
    }
    tt::Ref dr;
    debug_object *d = nullptr;
    if (NTSTATUS st = dbg_obj_ref(dbg_handle, DBG_PROCESS_ASSIGN, dr, &d)) return st;
    if (!pid || pid == (DWORD)getpid()) return DBG_ST_ACC_DENIED;
    if (!TT_64 && tt_process_is_32bit(process) == 0) return DBG_ST_NOT_SUPP;
    /* Wait for a just-spawned child's image load before attaching so attach_events() never freezes
     * win_main_thread mid-load (which would deadlock WaitForDebugEvent -> tt_rthread_open -> tt_spawn_wait_setup). */
    if (process != (HANDLE)(LONG_PTR)-1) tt_spawn_wait_setup(process);

    DWORD saved_err = tt_get_last_error();
    HANDLE hp = tt_spawn_open(pid);
    tt_set_last_error(saved_err);
    if (!hp) return DBG_ST_ACC_DENIED;
    tt::Ref hp_obj = tt::handle(hp, TT_OBJ_PROCESS);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv)) { if (hp_obj) tt_handle_close_if(hp, hp_obj.get()); return DBG_ST_NO_MEM; }
    uint32_t out = 0;
    /* arg=1: attach only (no auto-breakin); DbgUiDebugActiveProcess issues DbgUiIssueRemoteBreakin */
    DWORD err = tt_hbroker_debug((pid_t)pid, HD_ATTACH, 1, sv[1], &out);
    close(sv[1]);
    if (err) {
        close(sv[0]); if (hp_obj) tt_handle_close_if(hp, hp_obj.get());
        if (err == ERROR_INVALID_PARAMETER) return DBG_ST_PORT_ALREADY_SET;
        if (err == ERROR_ACCESS_DENIED) return DBG_ST_ACC_DENIED;
        if (err == ERROR_NOT_ENOUGH_MEMORY) return DBG_ST_NO_MEM;
        return DBG_ST_BAD_PARAM;
    }

    /* Drain initial attach snapshot events synchronously (until DBGM_ATTACH_DONE) before returning so
     * WaitForDebugEvent(0) immediately observes CREATE_PROCESS / LOAD_DLL / CREATE_THREAD as on Windows. All of them, however
     * long the process takes (bug: after 5 s success without them; what came later was taken for events that happen then,
     * and a continue for one of them answered an exception the debugger had not seen). One that Linux has stopped for 5 s is let go */
    std::vector<queued_ev> init_q;
    uint64_t ran = tt_monotonic_100ns();
    for (;;) {
        int pr = tt_poll_fd_eintr(sv[0], POLLIN, 250);
        if (pr < 0) break;
        if (!pr) {
            const uint64_t now = tt_monotonic_100ns();
            if (!tt_proc_stopped((pid_t)pid)) ran = now;
            if (now - ran < 50000000ULL) continue;
            dbg_msg m = {}; m.op = DBGM_DETACH;
            send_rec(sv[0], m, -1, true);
            for (const queued_ev &q : init_q) if (q.fd >= 0) close(q.fd);
            close(sv[0]); if (hp_obj) tt_handle_close_if(hp, hp_obj.get());
            return DBG_ST_ACC_DENIED;
        }
        dbg_msg m; int fd = -1;
        int k = recv_rec(sv[0], &m, &fd, MSG_DONTWAIT);
        if (k == -2) continue;
        if (k <= 0) { if (fd >= 0) close(fd); break; }
        if (m.op == DBGM_ATTACH_DONE) { if (fd >= 0) close(fd); break; }
        if (m.op == DBGM_EVENT && m.code >= 1 && m.code <= 8) init_q.push_back({ m, fd });
        else if (fd >= 0) close(fd);
    }

    /* Record attach-time CREATE_PROCESS/CREATE_THREAD tids (already suspended by debuggee's attach_events())
     * so ContinueDebugEvent sends DBGM_ATTACH_RESUME for each fake create event. */
    std::vector<DWORD> attach_susp_tids;
    for (const queued_ev &q : init_q) {
        if ((q.m.code == 2 || q.m.code == 3) && q.m.tid) attach_susp_tids.push_back(q.m.tid);
    }

#if TT_64
    bool wow64_attach_mods = false;
    if (hp && tt_process_is_32bit(hp) > 0 && !init_q.empty() && init_q[0].m.code == 3) {
        std::vector<queued_ev> w64_evs;
        append_wow64_host_dll_events(pid, init_q[0].m.tid, w64_evs);
        init_q.insert(init_q.begin() + 1, w64_evs.begin(), w64_evs.end());
        wow64_attach_mods = true;
    }
#endif

    pthread_mutex_lock(&d->mu);
    target *t = add_target_locked(d, pid, sv[0], hp, true);
    if (!t) {
        pthread_mutex_unlock(&d->mu);
        dbg_msg dm = {}; dm.op = DBGM_DETACH;
        send_rec(sv[0], dm, -1, true);
        for (const queued_ev &q : init_q) if (q.fd >= 0) close(q.fd);
        close(sv[0]); if (hp_obj) tt_handle_close_if(hp, hp_obj.get());
        return DBG_ST_NO_MEM;
    }
    t->is_attach = true;
#if TT_64
    t->wow64_mods_queued = wow64_attach_mods;
#endif
    t->attach_q = std::move(init_q);
    t->attach_pos = 0;
    t->attach_susp_tids = std::move(attach_susp_tids);
    pthread_mutex_unlock(&d->mu);
    return DBG_ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtRemoveProcessDebug(HANDLE process, HANDLE dbg_handle)
{
    DWORD pid = 0;
    if (process == (HANDLE)(LONG_PTR)-1) {
        pid = (DWORD)getpid();
    } else {
        tt::Ref pr; DWORD rights = 0;
        if (NTSTATUS st = tt_nt_ref_rights(process, TT_OBJ_PROCESS, pr, &rights)) return st;
        if (!tt_rights_any(rights, 0x0800 /* PROCESS_SUSPEND_RESUME */)) return DBG_ST_ACC_DENIED;
        pid = (DWORD)pr->u.process.pid;
    }
    tt::Ref dr;
    debug_object *d = nullptr;
    if (NTSTATUS st = dbg_obj_ref(dbg_handle, DBG_PROCESS_ASSIGN, dr, &d)) return st;

    int dfd = -1;
    pthread_mutex_lock(&d->mu);
    target *hit = find_target_locked(d, pid);
    if (!hit) { pthread_mutex_unlock(&d->mu); return DBG_ST_PORT_NOT_SET; }
    dbg_msg m = {}; m.op = DBGM_DETACH;
    if (!hit->hung && send_rec(hit->fd, m, -1, true)) { dfd = hit->fd; hit->fd = -1; }
    drop_from_obj_locked(d, hit);
    pthread_mutex_unlock(&d->mu);
    wait_detach_eof(dfd);
    return DBG_ST_SUCCESS;
}

static NTSTATUS nt_set_info_debug_object_impl(HANDLE dbg_handle, ULONG info_class,
                                              void *info, ULONG len, ULONG *ret_len, bool probe_guest)
{
    NTSTATUS pst = 0;
    if (probe_guest && ret_len && !tt_probe_write_range(ret_len, sizeof(ULONG), &pst)) return pst;
    if (info_class != 1 /* DebugObjectFlagsInformation */) return DBG_ST_BAD_PARAM;
    if (len != sizeof(ULONG)) {
        if (ret_len) { ULONG need = sizeof(ULONG); if (!tt_poke_copy(ret_len, &need, sizeof need)) return DBG_ST_ACC_VIOL; }
        return DBG_ST_INFO_LEN;
    }
    if (probe_guest && !dbg_probe_read_range(info, sizeof(ULONG), &pst)) return pst;
    ULONG flags = 0;
    if (!tt_peek_copy(&flags, info, sizeof flags)) return DBG_ST_ACC_VIOL;
    if (flags & ~1u /* DEBUG_KILL_ON_CLOSE */) return DBG_ST_BAD_PARAM;

    tt::Ref dr;
    debug_object *d = nullptr;
    if (NTSTATUS st = dbg_obj_ref(dbg_handle, DBG_SET_INFO, dr, &d)) return st;

    pthread_mutex_lock(&d->mu);
    d->kill_on_exit = (flags & 1u) != 0;
    dbg_msg m = {}; m.op = DBGM_KILL_ON_EXIT; m.code = d->kill_on_exit ? 1 : 0;
    for (target *t : d->t) if (!t->hung && !send_rec(t->fd, m, -1, true)) { t->hung = true; dbg_wake(d); }
    pthread_mutex_unlock(&d->mu);
    if (ret_len) { ULONG z = 0; if (!tt_poke_copy(ret_len, &z, sizeof z)) return DBG_ST_ACC_VIOL; }
    return DBG_ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtSetInformationDebugObject(HANDLE dbg_handle, ULONG info_class,
                                                      void *info, ULONG len, ULONG *ret_len)
{
    return nt_set_info_debug_object_impl(dbg_handle, info_class, info, len, ret_len, true);
}

static WINAPI NTSTATUS tt_NtWaitForDebugEvent(HANDLE dbg_handle, BOOLEAN alertable,
                                              void *timeout_ptr, DBGUI_WAIT_STATE_CHANGE_ *state)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(state, sizeof *state, &pst)) return pst;
    int64_t to = 0;
    bool has_timeout = false;
    uint64_t end_100ns = 0;
    if (timeout_ptr) {
        if (!tt_probe_read_i64((const LONGLONG *)timeout_ptr, &to, &pst)) return pst;
        has_timeout = true;
        uint64_t now = tt_monotonic_100ns();
        uint64_t rel = to <= 0 ? tt_due_100ns(to, 0) : tt_kuser_until_100ns((uint64_t)to);
        end_100ns = rel > UINT64_MAX - now ? UINT64_MAX : now + rel;
    }
    tt::Ref dr;
    debug_object *d = nullptr;
    if (NTSTATUS st = dbg_obj_ref(dbg_handle, DBG_READ_EVENT, dr, &d)) return st;

    DBGUI_WAIT_STATE_CHANGE_ out = {};
    NTSTATUS st = wait_dbg_obj(dr.get(), d, end_100ns, has_timeout, alertable != 0, nullptr, false, &out);
    if (st == DBG_ST_TIMEOUT && has_timeout && to > 0) tt_kuser_reach(to);
    if (st == DBG_ST_SUCCESS && !tt_poke_copy(state, &out, sizeof out)) return DBG_ST_ACC_VIOL;
    return st;
}

static NTSTATUS nt_debug_continue_impl(HANDLE dbg_handle, const DBG_CID_ *cid, NTSTATUS status, bool probe_cid)
{
    DWORD st = (DWORD)status;
    if (st != DBG_CONTINUE_ && st != DBG_EXCEPTION_NOT_HANDLED_ && st != DBG_EXCEPTION_HANDLED_ && st != DBG_REPLY_LATER_)
        return DBG_ST_BAD_PARAM;
    if (probe_cid) {
        NTSTATUS pst = 0;
        if (!dbg_probe_read_range(cid, sizeof *cid, &pst)) return pst;
    }
    DBG_CID_ c;
    memcpy(&c, cid, sizeof c);
    tt::Ref dr;
    debug_object *d = nullptr;
    if (NTSTATUS r = dbg_obj_ref(dbg_handle, DBG_READ_EVENT, dr, &d)) return r;

    DWORD pid = tt_linux_id((DWORD)(ULONG_PTR)c.UniqueProcess), tid = tt_linux_id((DWORD)(ULONG_PTR)c.UniqueThread);
    if (tt_win_id(pid) != (DWORD)(ULONG_PTR)c.UniqueProcess || tt_win_id(tid) != (DWORD)(ULONG_PTR)c.UniqueThread) return DBG_ST_BAD_PARAM;   /* (compared with the event's: id + 1 names none here) */
    int afd = -1;
    pthread_mutex_lock(&d->mu);
    target *t = find_target_locked(d, pid);
    if (!t || !t->pending || t->ptid != tid) { pthread_mutex_unlock(&d->mu); return DBG_ST_BAD_PARAM; }
    if (!t->synth && !t->hung && (t->pcode == 2 || t->pcode == 3)) {
        for (size_t i = 0; i < t->attach_susp_tids.size(); i++) {
            if (t->attach_susp_tids[i] == tid) {
                t->attach_susp_tids.erase(t->attach_susp_tids.begin() + (long)i);
                if (t->fd >= 0) afd = fcntl(t->fd, F_DUPFD_CLOEXEC, 3);
                break;
            }
        }
    }
    if (afd >= 0) {
        /* Synchronously release this thread's attach-time suspension in debuggee's attach_events() off-lock
         * (t->pending stays true so no waiter polls t->fd concurrently). */
        pthread_mutex_unlock(&d->mu);
        dbg_msg rm = {}; rm.op = DBGM_ATTACH_RESUME; rm.tid = tid;
        if (send_rec(afd, rm, -1, true)) {
            if (tt_poll_fd_eintr(afd, POLLIN, 1000) > 0) {
                dbg_msg ack; int ack_fd = -1;
                recv_rec(afd, &ack, &ack_fd, MSG_DONTWAIT);
                if (ack_fd >= 0) close(ack_fd);
            }
        }
        close(afd);
        pthread_mutex_lock(&d->mu);
        t = find_target_locked(d, pid);
        if (!t || !t->pending || t->ptid != tid) { pthread_mutex_unlock(&d->mu); return DBG_ST_SUCCESS; }
    }
    t->pending = false;
    if (!t->synth) {
        if (t->attach_pos < t->attach_q.size()) {
            dbg_wake(d);
        } else {
            dbg_msg m = {}; m.op = DBGM_CONTINUE; m.tid = tid; m.code = st;
            if (!send_rec(t->fd, m, -1, true)) t->hung = true;
            dbg_wake(d);
        }
    }
    if (st != DBG_REPLY_LATER_ || t->synth) {
        if (t->pcode == 4) {
            for (size_t i = 0; i < t->threads.size(); i++) if (t->threads[i].tid == tid) {
                close_handle_if(t->threads[i].h, t->threads[i].obj);
                t->threads.erase(t->threads.begin() + (long)i);
                break;
            }
        } else if (t->pcode == 5) {
            drop_from_obj_locked(d, t);
        }
    }
    pthread_mutex_unlock(&d->mu);
    return DBG_ST_SUCCESS;
}

static WINAPI NTSTATUS tt_NtDebugContinue(HANDLE dbg_handle, const DBG_CID_ *cid, NTSTATUS status)
{
    return nt_debug_continue_impl(dbg_handle, cid, status, true);
}

/* ---- ntdll DbgUi* layer (backed by TEB::DbgSsReserved[1] + Nt*Debug* syscalls) ---- */

static WINAPI HANDLE tt_DbgUiGetThreadDebugObject(void)
{
    return tt_thread_has_teb() ? TEB_FIELD(HANDLE, TEB_DbgSsReserved + sizeof(void *)) : NULL;
}
static WINAPI void tt_DbgUiSetThreadDebugObject(HANDLE h)
{
    if (tt_thread_has_teb()) TEB_FIELD(HANDLE, TEB_DbgSsReserved + sizeof(void *)) = h;
}
static WINAPI NTSTATUS tt_DbgUiConnectToDbg(void)
{
    if (tt_DbgUiGetThreadDebugObject()) return DBG_ST_SUCCESS;
    HANDLE h = NULL;
    DBG_OA_ oa = { sizeof oa, NULL, NULL, 0, NULL, NULL };
    NTSTATUS st = nt_create_debug_object_impl(&h, 0x001F000Fu /* DEBUG_ALL_ACCESS */, &oa, 1 /* DEBUG_KILL_ON_CLOSE */, false);
    if (st == DBG_ST_SUCCESS) tt_DbgUiSetThreadDebugObject(h);
    return st;
}
static WINAPI NTSTATUS tt_DbgUiIssueRemoteBreakin(HANDLE process)
{
    DWORD pid = 0;
    if (process == (HANDLE)(LONG_PTR)-1) {
        pid = (DWORD)getpid();
    } else {
        tt::Ref pr; DWORD rights = 0;
        if (NTSTATUS st = tt_nt_ref_rights(process, TT_OBJ_PROCESS, pr, &rights)) return st;
        if (!tt_rights_any(rights, 0x0002 /* PROCESS_CREATE_THREAD */)) return DBG_ST_ACC_DENIED;
        pid = (DWORD)pr->u.process.pid;
    }
    if (!pid) return DBG_ST_BAD_HANDLE;
    DWORD err = 0;
    if (pid == (DWORD)getpid()) err = breakin();
    else { uint32_t out = 0; err = tt_hbroker_debug((pid_t)pid, HD_BREAK, 0, -1, &out); }
    if (!err) return DBG_ST_SUCCESS;
    if (err == ERROR_ACCESS_DENIED) return DBG_ST_ACC_DENIED;
    if (err == ERROR_NOT_ENOUGH_MEMORY) return DBG_ST_NO_MEM;
    return DBG_ST_UNSUCCESSFUL;
}
static WINAPI NTSTATUS tt_DbgUiDebugActiveProcess(HANDLE process)
{
    NTSTATUS st = tt_NtDebugActiveProcess(process, tt_DbgUiGetThreadDebugObject());
    if (st != DBG_ST_SUCCESS) return st;
    st = tt_DbgUiIssueRemoteBreakin(process);
    if (st != DBG_ST_SUCCESS) tt_NtRemoveProcessDebug(process, tt_DbgUiGetThreadDebugObject());
    return st;
}
static WINAPI NTSTATUS tt_DbgUiStopDebugging(HANDLE process)
{
    return tt_NtRemoveProcessDebug(process, tt_DbgUiGetThreadDebugObject());
}
static WINAPI NTSTATUS tt_DbgUiWaitStateChange(DBGUI_WAIT_STATE_CHANGE_ *state, void *timeout)
{
    return tt_NtWaitForDebugEvent(tt_DbgUiGetThreadDebugObject(), TRUE, timeout, state);
}
static WINAPI NTSTATUS tt_DbgUiContinue(const DBG_CID_ *cid, NTSTATUS status)
{
    return tt_NtDebugContinue(tt_DbgUiGetThreadDebugObject(), cid, status);
}
static WINAPI NTSTATUS tt_DbgUiConvertStateChangeStructure(const DBGUI_WAIT_STATE_CHANGE_ *state, DEBUG_EVENT_ *ev)
{
    return convert_state_change(state, ev, false);
}
static WINAPI NTSTATUS tt_DbgUiConvertStateChangeStructureEx(const DBGUI_WAIT_STATE_CHANGE_ *state, DEBUG_EVENT_ *ev)
{
    return convert_state_change(state, ev, true);
}
static WINAPI void tt_DbgUiRemoteBreakin(void *arg)
{
    (void)arg;
    uint8_t *peb = tt_current_peb();
    uint8_t bd = 0;
    if (peb && tt_peek_u8(peb + PEB_BeingDebugged, &bd) && bd && tt_dbg_on) report_breakpoint();
    typedef void (WINAPI *et_t)(DWORD);
    static void *slot; et_t et = (et_t)tt_cached_builtin(&slot, "kernel32", "ExitThread");
    et(0);
}
/* Real int3; ret stubs matching Windows ntdll!DbgUserBreakPoint and ntdll!DbgBreakPoint so VEHs/debuggers
 * observe ExceptionAddress at the int3 byte with NumberParameters == 1 and resume via Rip/Eip += 1. */
asm(".text\n.p2align 4\n"
    ".globl tt_DbgUserBreakPoint\n.hidden tt_DbgUserBreakPoint\n.type tt_DbgUserBreakPoint, @function\n"
    "tt_DbgUserBreakPoint:\n"
    "int3\n"
    "ret\n"
    ".size tt_DbgUserBreakPoint, . - tt_DbgUserBreakPoint\n"
    ".p2align 4\n"
    ".globl tt_DbgBreakPoint\n.hidden tt_DbgBreakPoint\n.type tt_DbgBreakPoint, @function\n"
    "tt_DbgBreakPoint:\n"
    "int3\n"
    "ret\n"
    ".size tt_DbgBreakPoint, . - tt_DbgBreakPoint\n");
extern "C" void WINAPI tt_DbgUserBreakPoint(void);
extern "C" void WINAPI tt_DbgBreakPoint(void);

extern "C" uintptr_t tt_ntdll_userbp_pc, tt_ntdll_dbgbp_pc, tt_kb_debugbreak_pc;
bool tt_is_dbg_bp_addr(uintptr_t pc)
{
    if (pc == (uintptr_t)tt_DbgUserBreakPoint || pc == (uintptr_t)tt_DbgBreakPoint) return true;
    uintptr_t u = __atomic_load_n(&tt_ntdll_userbp_pc, __ATOMIC_ACQUIRE);
    uintptr_t d = __atomic_load_n(&tt_ntdll_dbgbp_pc, __ATOMIC_ACQUIRE);
    uintptr_t k = __atomic_load_n(&tt_kb_debugbreak_pc, __ATOMIC_ACQUIRE);   /* kernelbase's DebugBreak: its int3 is at +2 */
    return (u && pc == u) || (d && pc == d) || (k && pc == k + 2);
}

/* Close TEB::DbgSsReserved[1] on thread exit so debug objects never leak and DebugSetProcessKillOnExit fires */
void tt_dbg_thread_teardown(tt_thread *t)
{
    if (!t || !t->teb) return;
    HANDLE *slot = (HANDLE *)(t->teb + TEB_DbgSsReserved + sizeof(void *));
    HANDLE h = __atomic_exchange_n(slot, (HANDLE)NULL, __ATOMIC_ACQ_REL);
    if (!h) return;
    tt::Ref dr;
    if (dbg_obj_ref(h, 0, dr, nullptr) == DBG_ST_SUCCESS) {
        tt_handle_close_if(h, dr.get());
    }
}

/* ---- kernel32 Win32 debugger API (interoperates with TEB::DbgSsReserved[1]) ---- */

static BOOL wait_event_win(DEBUG_EVENT_ *ev, DWORD ms, bool ex)
{
    tt::Ref dr;
    debug_object *d = nullptr;
    if (NTSTATUS st = dbg_obj_ref(tt_DbgUiGetThreadDebugObject(), DBG_READ_EVENT, dr, &d)) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    bool has_timeout = ms != 0xFFFFFFFFu;
    uint64_t now = has_timeout ? tt_monotonic_100ns() : 0;
    uint64_t rel = (uint64_t)ms * 10000ull;
    uint64_t end = has_timeout ? (rel > UINT64_MAX - now ? UINT64_MAX : now + rel) : 0;
    DEBUG_EVENT_ out = {};
    NTSTATUS st = wait_dbg_obj(dr.get(), d, end, has_timeout, false, &out, ex, nullptr, ev);
    if (st == DBG_ST_TIMEOUT) { tt_set_last_nt_error(st); tt_set_last_error(121 /* ERROR_SEM_TIMEOUT */); return FALSE; }
    if (st != DBG_ST_SUCCESS) { tt_set_last_nt_error(st); return FALSE; }
    if (!tt_poke_copy(ev, &out, sizeof out)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WaitForDebugEvent(DEBUG_EVENT_ *ev, DWORD ms) { return wait_event_win(ev, ms, false); }
static WINAPI BOOL tt_WaitForDebugEventEx(DEBUG_EVENT_ *ev, DWORD ms) { return wait_event_win(ev, ms, true); }
static WINAPI BOOL tt_ContinueDebugEvent(DWORD pid, DWORD tid, DWORD status)
{
    if (status != DBG_CONTINUE_ &&
        status != DBG_EXCEPTION_HANDLED_ &&
        status != DBG_EXCEPTION_NOT_HANDLED_ &&
        status != DBG_REPLY_LATER_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE dbg = tt_DbgUiGetThreadDebugObject();
    if (!dbg) { tt_set_last_nt_error(DBG_ST_BAD_HANDLE); return FALSE; }   /* NtDebugContinue(NULL): STATUS_INVALID_HANDLE */
    DBG_CID_ cid = { (HANDLE)(ULONG_PTR)pid, (HANDLE)(ULONG_PTR)tid };
    NTSTATUS st = nt_debug_continue_impl(dbg, &cid, (NTSTATUS)status, false);
    if (st != DBG_ST_SUCCESS) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
/* what the descriptor of a process has to grant (RUN30 sweep474: exact 6 bits 2, 8, 10, 20, 400, 800) */
constexpr DWORD DBG_PROCESS_RIGHTS = 0x0C3Au | TT_PROCESS_ACCESS_TRACKED;
static WINAPI BOOL tt_DebugActiveProcess(DWORD pid)
{
    /* the thread's debug object first, as Windows: it stays when the process cannot be opened (a later
     * WaitForDebugEvent times out with ERROR_SEM_TIMEOUT, oracle p13.dbgloop.wait_empty_object) */
    if (NTSTATUS st = tt_DbgUiConnectToDbg()) { tt_set_last_nt_error(st); return FALSE; }
    if (tt_linux_id(pid) == getpid()) { tt_set_last_nt_error(DBG_ST_ACC_DENIED); return FALSE; }
    HANDLE hp = tt_spawn_open_access(tt_linux_id(pid), DBG_PROCESS_RIGHTS);
    if (!hp) return FALSE;   /* (the last error is set: no process of that id, or one that is not a program's to change) */
    tt::Ref hp_obj = tt::handle(hp, TT_OBJ_PROCESS);
    if (!TT_64 && tt_process_is_32bit(hp) == 0) { if (hp_obj) tt_handle_close_if(hp, hp_obj.get()); tt_set_last_nt_error(DBG_ST_NOT_SUPP); return FALSE; }
    NTSTATUS st = tt_DbgUiDebugActiveProcess(hp);
    if (hp_obj) tt_handle_close_if(hp, hp_obj.get());
    if (st != DBG_ST_SUCCESS) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
/* Windows' order: the process (no such id: ERROR_INVALID_PARAMETER), the thread's debug object (none: ERROR_INVALID_HANDLE),
 * then NtRemoveProcessDebug (a process this debugger does not debug, itself too: ERROR_ACCESS_DENIED) */
static WINAPI BOOL tt_DebugActiveProcessStop(DWORD id)
{
    const DWORD pid = tt_linux_id(id);
    HANDLE hp = tt_spawn_open(pid);
    if (!hp) return FALSE;   /* (the last error is set) */
    if (tt::Ref hp_obj = tt::handle(hp, TT_OBJ_PROCESS)) tt_handle_close_if(hp, hp_obj.get());
    tt::Ref dr;
    debug_object *d = nullptr;
    if (NTSTATUS st = dbg_obj_ref(tt_DbgUiGetThreadDebugObject(), DBG_PROCESS_ASSIGN, dr, &d)) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    int dfd = -1;
    pthread_mutex_lock(&d->mu);
    target *t = find_target_locked(d, pid);
    if (!t) { pthread_mutex_unlock(&d->mu); tt_set_last_nt_error(DBG_ST_ACC_DENIED); return FALSE; }
    dbg_msg m = {}; m.op = DBGM_DETACH;
    if (!t->hung && send_rec(t->fd, m, -1, true)) { dfd = t->fd; t->fd = -1; }
    drop_from_obj_locked(d, t);
    pthread_mutex_unlock(&d->mu);
    wait_detach_eof(dfd);
    return TRUE;
}
static WINAPI BOOL tt_DebugSetProcessKillOnExit(BOOL kill)
{
    HANDLE dbg = tt_DbgUiGetThreadDebugObject();
    if (!dbg) { tt_set_last_nt_error(DBG_ST_BAD_HANDLE); return FALSE; }
    ULONG f = kill ? 1u : 0u;
    NTSTATUS st = nt_set_info_debug_object_impl(dbg, 1, &f, sizeof f, nullptr, false);
    if (st != DBG_ST_SUCCESS) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_DebugBreakProcess(HANDLE h)
{
    DWORD pid = 0;
    if (h == (HANDLE)(LONG_PTR)-1) {
        pid = (DWORD)getpid();
    } else {
        tt::Ref pr;
        DWORD rights = 0;
        if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, pr, &rights)) {
            tt_set_last_nt_error(st);
            return FALSE;
        }
        if (!tt_rights_any(rights, 0x0002 /* PROCESS_CREATE_THREAD */)) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        pid = (DWORD)pr->u.process.pid;
        if (!pid) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (tt_spawn_obj_ended(pr.get())) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    if (pid == (DWORD)getpid()) { if (DWORD e = breakin()) { tt_set_last_error(e); return FALSE; } return TRUE; }
    uint32_t out;
    DWORD err = tt_hbroker_debug((pid_t)pid, HD_BREAK, 0, -1, &out);
    if (err) { tt_set_last_error(err); return FALSE; }
    return TRUE;
}
/* Validate a debug object handle for PS_ATTRIBUTE_DEBUG_PORT (NtCreateUserProcess) without touching LastError. */
NTSTATUS tt_dbg_validate_port(HANDLE h)
{
    tt::Ref dr; debug_object *d = nullptr;
    return dbg_obj_ref(h, DBG_PROCESS_ASSIGN, dr, &d);
}
static bool dbg_created_impl(DWORD pid, HANDLE hproc, DWORD flags, HANDLE explicit_dbg, bool only_this)
{
    bool attach = explicit_dbg != NULL || (flags & 3) != 0;
    /* a 32-bit debugger can not debug a 64-bit process (CreateProcess fails, as on Windows) */
    if (!TT_64 && attach && tt_process_is_32bit(hproc) == 0) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return false; }
    tt::Ref proc_ref, dr;
    debug_object *d = nullptr;
    HANDLE own = NULL;
    if (attach) {
        HANDLE dh = explicit_dbg;
        if (!dh) {
            if (NTSTATUS st = tt_DbgUiConnectToDbg()) { tt_set_last_nt_error(st); return false; }
            dh = tt_DbgUiGetThreadDebugObject();
        }
        proc_ref = tt::handle(hproc, TT_OBJ_PROCESS);
        if (!proc_ref) { tt_set_last_nt_error(DBG_ST_BAD_HANDLE); return false; }
        if (NTSTATUS st = dbg_obj_ref(dh, DBG_PROCESS_ASSIGN, dr, &d)) {
            tt_set_last_nt_error(st); return false;
        }
        __atomic_add_fetch(&proc_ref->refs, 1, __ATOMIC_ACQ_REL);
        own = tt_handle_alloc(proc_ref.get());
        if (!own) { tt_object_release(proc_ref.get()); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    }
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv)) { if (own) tt_handle_close_if(own, proc_ref.get()); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    uint32_t out;
    DWORD err = tt_hbroker_debug((pid_t)pid, HD_CREATED, attach ? 0u : (uint32_t)HD_CREATED_TELL, sv[1], &out);
    close(sv[1]);
    if (err) { close(sv[0]); if (own) tt_handle_close_if(own, proc_ref.get()); tt_set_last_error(err); return false; }
    if (attach) {
        pthread_mutex_lock(&d->mu);
        target *t = add_target_locked(d, pid, sv[0], own, explicit_dbg ? only_this : (flags & 2) != 0);
        pthread_mutex_unlock(&d->mu);
        if (!t) {
            dbg_msg dm = {}; dm.op = DBGM_DETACH;
            send_rec(sv[0], dm, -1, true);
            close(sv[0]); if (own) tt_handle_close_if(own, proc_ref.get());
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        return true;
    }
    /* inherited: our debugger gets the other end through our port */
    dbg_msg m = {}; m.op = DBGM_NEWCHILD; m.a[0] = pid;
    int fd = __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE);
    bool ok = fd >= 0 && send_rec(fd, m, sv[0]);
    close(sv[0]);
    if (!ok) { tt_set_last_error(ERROR_ACCESS_DENIED); return false; }
    return true;
}
/* CreateProcess with DEBUG_PROCESS/DEBUG_ONLY_THIS_PROCESS (the calling thread debugs it), or by a debuggee whose
 * children are debugged with it (inherited): the new process's port. False with the last error: it was not set up. */
bool tt_dbg_created(DWORD pid, HANDLE hproc, DWORD flags)
{
    return dbg_created_impl(pid, hproc, flags, NULL, (flags & 2) != 0);
}
bool tt_dbg_created_port(DWORD pid, HANDLE hproc, HANDLE dbg_handle, bool only_this)
{
    return dbg_created_impl(pid, hproc, 0, dbg_handle, only_this);
}

/* ================================================================== hardware breakpoints (Dr0-3, Dr7) */

namespace {
int dr_open(pid_t tid, uint64_t addr, unsigned rw, unsigned len, int idx)
{
    perf_event_attr a;
    memset(&a, 0, sizeof a);
    a.type = PERF_TYPE_BREAKPOINT; a.size = sizeof a;
    a.bp_addr = addr;
    switch (rw) {
    case 0: a.bp_type = HW_BREAKPOINT_X; a.bp_len = 8; break;   /* the kernel's sizeof(long), also for a 32-bit process (bug: 4 was refused, EINVAL) */
    case 1: a.bp_type = HW_BREAKPOINT_W; break;
    case 3: a.bp_type = HW_BREAKPOINT_RW; break;
    default: return -1;   /* I/O breakpoints do not exist for programs */
    }
    if (rw) {
        a.bp_len = len == 0 ? 1 : len == 1 ? 2 : len == 3 ? 4 : 8;
        a.bp_addr &= ~(uint64_t)(a.bp_len - 1);   /* the CPU ignores the low bits (perf refuses them: bug, an unaligned
                                                   * data breakpoint was never hit; review 157 L6) */
    }
    a.sample_period = 1;
    a.sigtrap = 1; a.remove_on_exec = 1;   /* SIGTRAP (TRAP_PERF) on the thread itself, sig_data the register */
    a.sig_data = (uint64_t)idx + 1;
    a.exclude_kernel = 1; a.exclude_hv = 1;
    return (int)syscall(SYS_perf_event_open, &a, tid, -1, -1, 8 /* PERF_FLAG_FD_CLOEXEC */);
}
}
static pthread_mutex_t dr_lock = PTHREAD_MUTEX_INITIALIZER;
/* The program's store at fs:0 (sig_entry.h) is seen by a fifth breakpoint of the runtime's, reported directly behind the store,
 * before any host code runs. Dr0-3 are the program's: when it needs all four, this one gives way.
 * While it is there the thread is slow: "rep movsb" 30 times (the CPU's fast copy is off), a caught violation 1.6 us, a thread switch
 * 0.5 us. So only a thread has it that stored at address 0 and caught that, and it goes when tt_fs_watch_ms pass without another one.
 * What it finds is remembered: a breakpoint at the instruction itself is hit before the store and costs the thread switch only. All
 * later threads start with those; with the watchpoint too while no such instruction is known, for the same time after the last new
 * one, and for good when there are more of them than breakpoints or one was missed. */
#ifdef __x86_64__
unsigned tt_fs_watch_ms = 3000;
extern tt_sig_top *tt_thread_sig_top(tt_thread *t);
static tt_sig_top *sig_top_of_thread(tt_thread *t)   /* null: it has none yet, or no more */
{
    return tt_thread_sig_top(t);
}
static constexpr unsigned fs_sites = sizeof tt_sig_top::site / sizeof(int);
static uintptr_t fs_site[fs_sites];
static uint64_t fs_site_new;   /* when the last one was found */
static bool fs_site_more;
static bool fs_data_shut(tt_sig_top *top)   /* true: it was open */
{
    int old = __atomic_load_n(&top->watch, __ATOMIC_ACQUIRE);
    const int timer = top->timer;   /* (read before: the thread may open the next one right after the exchange) */
    if (old <= 0 || !__atomic_compare_exchange_n(&top->watch, &old, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return false;
    syscall(SYS_timer_delete, timer);
    close(old - 1);
    return true;
}
static bool fs_site_shut(tt_sig_top *top)   /* the last breakpoint at a known store; true: there was one */
{
    for (unsigned i = fs_sites; i--; ) {
        int old = __atomic_load_n(&top->site[i], __ATOMIC_ACQUIRE);
        if (old > 0 && __atomic_compare_exchange_n(&top->site[i], &old, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) { close(old - 1); return true; }
    }
    return false;
}
static void fs_watch_shut(tt_sig_top *top) { fs_data_shut(top); while (fs_site_shut(top)) ; }
/* The breakpoints at the known stores, for the thread itself (tid 0) or one that stands still. No place for all of them, the program
 * uses its debug registers: the watchpoint, which sees every store, in the place of one */
static void fs_sites_open(tt_sig_top *top, pid_t tid)
{
    const int e = errno;
    bool all = true;
    for (unsigned i = 0; i < fs_sites && __atomic_load_n(&top->watch, __ATOMIC_RELAXED) >= 0; i++) {
        const uintptr_t pc = __atomic_load_n(&fs_site[i], __ATOMIC_ACQUIRE);
        if (!pc) break;
        if (__atomic_load_n(&top->site[i], __ATOMIC_RELAXED)) continue;
        const int fd = dr_open(tid, pc, 0, 0, TT_FS_SITE - 1);
        if (fd < 0) all = false;
        else if (int old = __atomic_exchange_n(&top->site[i], fd + 1, __ATOMIC_ACQ_REL); old > 0) close(old - 1);
    }
    if (!all) tt_fs_watch_open(top, tid);
    errno = e;
}
void tt_fs_site_add(tt_sig_top *top, uintptr_t pc)
{
    for (unsigned i = 0; i < fs_sites; i++) {
        uintptr_t is = __atomic_load_n(&fs_site[i], __ATOMIC_ACQUIRE);
        if (!is) {
            __atomic_store_n(&fs_site_new, tt_monotonic_100ns(), __ATOMIC_RELEASE);
            __atomic_compare_exchange_n(&fs_site[i], &is, pc, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
        }
        if (is && is != pc) continue;
        if (top->site[i] < 0) top->site[i] = 0;
        return fs_sites_open(top, 0);
    }
    __atomic_store_n(&fs_site_more, true, __ATOMIC_RELAXED);
    top->again = 1;   /* (no breakpoint for this one: the watchpoint is still needed) */
}
/* Other code is at pc by now: no more signals from there, and the store may be somewhere else */
void tt_fs_site_gone(tt_sig_top *top, uintptr_t pc)
{
    for (unsigned i = 0; i < fs_sites; i++)
        if (__atomic_load_n(&fs_site[i], __ATOMIC_ACQUIRE) == pc) if (int old = __atomic_exchange_n(&top->site[i], -1, __ATOMIC_ACQ_REL); old > 0) close(old - 1);
    tt_fs_watch_open(top);
}
/* A store that nothing saw. In a thread with the breakpoints its instruction is not one of those: threads get both from now on */
void tt_fs_site_missed(tt_sig_top *top)
{
    if (!top->watch && top->site[0]) { __atomic_store_n(&fs_site_more, true, __ATOMIC_RELAXED); tt_fs_lost_note(); }
    fs_sites_open(top, 0);
    tt_fs_watch_open(top);
}
/* The number + 1 of the program's own breakpoint at pc, in this thread */
int tt_dr_exec(uintptr_t pc)
{
    const tt_thread *t = tt_thread_has_teb() ? tt_current() : nullptr;
    const uint32_t dr7 = t ? __atomic_load_n(&t->dr7, __ATOMIC_ACQUIRE) : 0;
    for (int i = 0; i < 4; i++) if ((dr7 >> (2 * i) & 1) && !(dr7 >> (16 + 4 * i) & 3) && __atomic_load_n(&t->dr[i], __ATOMIC_RELAXED) == pc) return i + 1;
    return 0;
}
/* The program goes on at pc with the resume flag, which switches every breakpoint there off for one instruction, and with the host's FS
 * base. true: the flag has to go, a known store is there. (Not with a breakpoint of the program's own there, it would be hit for
 * ever: the watchpoint sees the store then) */
bool tt_fs_resume(tt_sig_top *top, uintptr_t pc)
{
    if (!top && tt_thread_has_teb()) top = sig_top_of_thread(tt_current());
    for (unsigned i = 0; top && i < fs_sites; i++) {
        if (__atomic_load_n(&top->site[i], __ATOMIC_RELAXED) <= 0 || __atomic_load_n(&fs_site[i], __ATOMIC_RELAXED) != pc) continue;
        if (!tt_dr_exec(pc)) return true;
        tt_fs_watch_open(top);
    }
    return false;
}
void tt_fs_watch_start(tt_sig_top *top)
{
    fs_sites_open(top, 0);
    /* (where one new store was found, a moment ago, there may be more) */
    if (!__atomic_load_n(&fs_site[0], __ATOMIC_ACQUIRE) || __atomic_load_n(&fs_site_more, __ATOMIC_RELAXED) ||
        tt_monotonic_100ns() - __atomic_load_n(&fs_site_new, __ATOMIC_ACQUIRE) < tt_fs_watch_ms * (uint64_t)10000) tt_fs_watch_open(top);
}
/* tests/test_segment_registers_1440.c, once: 1 opens the watchpoint again while it is being opened, as another thread does; where it is open
 * already 2 sends the signal of its timer, 3 that of a timer of somebody else's twice */
int tt_fs_open_test;
__attribute__((noinline, cold)) static void fs_open_test_signal(const tt_sig_top *top)
{
    sigset_t m;
    sigemptyset(&m); sigaddset(&m, SIG_STACKDUMP);
    pthread_sigmask(SIG_UNBLOCK, &m, NULL);   /* (it comes right here, not when the fault handler is through) */
    siginfo_t q = {};
    q.si_signo = SIG_STACKDUMP; q.si_code = SI_TIMER; q.si_timerid = tt_fs_open_test == 2 ? top->timer : ~top->timer;
    for (int n = tt_fs_open_test; --n; ) syscall(SYS_rt_tgsigqueueinfo, getpid(), (pid_t)syscall(SYS_gettid), SIG_STACKDUMP, &q);
    tt_fs_open_test = 0;
}
void tt_fs_watch_open(tt_sig_top *top, pid_t tid)
{
    top->again = 1;   /* (first: its time may run out right now) */
    int none = 0;
    if (!__atomic_compare_exchange_n(&top->watch, &none, FS_WATCH_OPENING, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        if (__builtin_expect(tt_fs_open_test > 1, 0)) fs_open_test_signal(top);
        return;
    }
    top->again = 0;
    const int e = errno;
    if (__builtin_expect(tt_fs_open_test == 1, 0)) { tt_fs_open_test = 0; tt_fs_watch_open(top, tid); }
    int fd = dr_open(tid, top->base, 1, 2 /* 8 bytes */, TT_FS_WATCH - 1);
    while (fd < 0 && errno == ENOSPC && fs_site_shut(top)) fd = dr_open(tid, top->base, 1, 2, TT_FS_WATCH - 1);   /* (it sees that store too) */
    if (fd >= 0) {
        struct sigevent ev = {};
        ev.sigev_notify = SIGEV_THREAD_ID; ev.sigev_signo = SIG_STACKDUMP; ev._sigev_un._tid = tid ? tid : (pid_t)syscall(SYS_gettid);
        /* (nothing has been stored there yet, it is a guess: 100 ms, the whole time when it was right) */
        const unsigned ms = tt_fs_watch_ms, first = tt_fs_stored || ms < 100 ? ms : 100;
        const struct itimerspec it = { { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000 }, { (time_t)(first / 1000), (long)(first % 1000) * 1000000 } };
        if (syscall(SYS_timer_create, CLOCK_MONOTONIC, &ev, &top->timer) != 0) { const int why = errno; close(fd); fd = -1; errno = why; }
        else syscall(SYS_timer_settime, top->timer, 0, &it, NULL);
    }
    __atomic_store_n(&top->watch, fd >= 0 ? fd + 1 : -errno, __ATOMIC_RELEASE);
    errno = e;
}
void tt_fs_watch_tick(tt_sig_top *top)
{
    const int e = errno;
    const bool more = top->again;
    top->again = 0;
    if (!more) {
        fs_data_shut(top);
        for (int &s : top->site) if (s < 0) s = 0;   /* (the store may be there again: one signal when it is not) */
        fs_sites_open(top, 0);
    }
    errno = e;
}
void tt_fs_watch_end(tt_sig_top *top)
{
    tt::SysvScopedLock l(dr_lock);   /* (a SetThreadContext that found the TEB before is through with it) */
    fs_watch_shut(top);
}
#endif
/* util/tls_pointer.h: what a signal handler does first, without a signal. The register itself stays: the functions on the stack have read
 * their stack check value through it (bug: with a base of the program's the process ended, "stack smashing detected") */
WINAPI __attribute__((noinline, cold)) void tt_tls_pointer_back(void)
{
    ucontext_t uc = {};
#ifdef __x86_64__
    uc.uc_mcontext.gregs[REG_RIP] = (greg_t)__builtin_return_address(0);
#else
    uc.uc_mcontext.gregs[REG_EIP] = (greg_t)__builtin_return_address(0);
#endif
    tt_sig_top *const top = sigaltstack(NULL, &uc.uc_stack) == 0 ? tt_sig_top_of(&uc) : nullptr;
#ifdef __x86_64__
    const bool host = top && tt_fs_base() == top->base;
#else
    uint16_t gs;
    __asm__ volatile("movw %%gs, %0" : "=rm"(gs));
    const bool host = top && gs == tt_host_gs;
#endif
    if (host) tt_sig_tcb(top, &uc);
}
/* The word between the two pointers, libc's table of the thread-local storage of libraries: the program's store may have reached it, or
 * libc has made a longer one since a handler last looked. That one has its length in front. */
void tt_sig_dtv(tt_sig_top *top)
{
    const int e = errno;
    uintptr_t *tcb = (uintptr_t *)top->base, n = 0;
    if (tt_seh_safe_read(tcb[1] - 2 * sizeof(void *), &n, sizeof n) && n && n < 0x100000) top->dtv = tcb[1];
    else tcb[1] = top->dtv;
    errno = e;
}
static bool fs_place_free(tt_thread *t)   /* one, for the program's breakpoint. false: there was none (i386: never) */
{
#ifdef __x86_64__
    if (tt_sig_top *top = sig_top_of_thread(t)) return fs_site_shut(top) || fs_data_shut(top);
#endif
    (void)t;
    return false;
}
#ifdef __x86_64__
/* What Windows keeps of the debug registers of a SetThreadContext: no address above the program's, no reserved Dr7 bits (10..15
 * incl. GD=0x2000), no global enable bits (1, 3, 5, 7). x64, recorded on 26100: Dr6 is not taken over, and with nothing left in Dr7
 * all of them are 0; bits 8 and 9 (300h) count as something. (x86, the WOW64 context: tt_dr_ran.) */
static void dr_sanitize(uint64_t dr[4], uint32_t *dr6, uint32_t *dr7)
{
    const uint64_t max_user = (uint64_t)(uintptr_t)tt_max_app_address();
    *dr7 &= ~0xFCAAu;
    const bool armed = *dr7 & 0x355u;
    *dr6 = 0;
    if (!armed) *dr7 = 0;
    for (int i = 0; i < 4; i++) if (dr[i] > max_user || !armed) dr[i] = 0;
}
void tt_dr_sanitize(CONTEXT *c)
{
    uint64_t dr[4] = { c->Dr0, c->Dr1, c->Dr2, c->Dr3 };
    uint32_t dr6 = (uint32_t)c->Dr6, dr7 = (uint32_t)c->Dr7;
    dr_sanitize(dr, &dr6, &dr7);
    c->Dr0 = dr[0]; c->Dr1 = dr[1]; c->Dr2 = dr[2]; c->Dr3 = dr[3]; c->Dr6 = dr6; c->Dr7 = dr7;
}
#endif
/* Bit 10 of the CPU's Dr7 is always set. Windows' x64 contexts (GetThreadContext, an exception's) show it once the thread has run with the
 * value, and both architectures Dr6 as FFFF0FF0; before that they say what was set (recorded). It is kept in tt_thread::dr7.
 * x86: tt_thread has just what was set until the thread runs with it (tt_dr_ran); there DR7_RAN alone means set, with Dr7 = 0 */
static constexpr uint32_t DR7_RAN = 0x400, DR6_NONE = 0xFFFF0FF0u;
void tt_dr_ran(tt_thread *t)   /* t goes on */
{
#ifdef __x86_64__
    if (__atomic_load_n(&t->dr7, __ATOMIC_ACQUIRE)) __atomic_or_fetch(&t->dr7, DR7_RAN, __ATOMIC_ACQ_REL);
#else
    uint32_t dr7 = __atomic_load_n(&t->dr7, __ATOMIC_ACQUIRE);
    if (dr7 && __atomic_compare_exchange_n(&t->dr7, &dr7, dr7_kept(dr7), false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))   /* (else: set again meanwhile) */
        __atomic_store_n(&t->dr6, DR6_NONE, __ATOMIC_RELEASE);
#endif
}
/* after tt_dr_get in a 32-bit process, for a 64-bit program's GetThreadContext (recorded q1440.wow.Wow64SetThreadContext.*) */
void tt_dr_show_ran([[maybe_unused]] const tt_thread *t, [[maybe_unused]] CONTEXT *c)
{
#ifndef __x86_64__
    const uint32_t dr7 = __atomic_load_n(&t->dr7, __ATOMIC_ACQUIRE);
    if (!(c->ContextFlags & 0x10u) || !dr7) return;
    c->Dr7 = dr7_kept(dr7);
    if (__atomic_load_n(&t->dr6, __ATOMIC_RELAXED) == DR6_NONE) c->Dr7 |= DR7_RAN;
    else c->Dr6 = 0;
#endif
}
extern "C" { __attribute__((visibility("hidden"))) uint8_t tt_dr_ever_set = 0; }
/* the debug registers of a context for thread t (set: Dr0-3/Dr7 become its breakpoints) */
void tt_dr_set(tt_thread *t, const CONTEXT *c)
{
    uint64_t dr[4] = { c->Dr0, c->Dr1, c->Dr2, c->Dr3 };
    uint32_t dr6 = (uint32_t)c->Dr6, dr7 = (uint32_t)c->Dr7;
#ifdef __x86_64__
    dr_sanitize(dr, &dr6, &dr7);
#else
    if (!dr7 && (dr[0] | dr[1] | dr[2] | dr[3] | dr6)) dr7 = DR7_RAN;
    const uint64_t max_user = (uint64_t)(uintptr_t)tt_max_app_address();
#endif
    /* Publish before writing t->dr* so no thread can observe non-zero DRs while tt_dr_ever_set is still 0. */
    if (dr7 || dr6 || dr[0] || dr[1] || dr[2] || dr[3])
        __atomic_store_n(&tt_dr_ever_set, 1u, __ATOMIC_RELEASE);
    tt::SysvScopedLock l(dr_lock);
    for (int i = 0; i < 4; i++) {
        bool on = (dr7 >> (2 * i)) & 1;
#ifndef __x86_64__
        if (dr[i] > max_user) on = false;   /* (shown, but nothing of the program's is there) */
#endif
        unsigned rw = (dr7 >> (16 + 4 * i)) & 3, len = (dr7 >> (18 + 4 * i)) & 3;
        uint32_t old7 = __atomic_load_n(&t->dr7, __ATOMIC_RELAXED);
        bool was = (old7 >> (2 * i)) & 1;
        bool same = was == on && __atomic_load_n(&t->dr[i], __ATOMIC_RELAXED) == dr[i] &&
                    ((old7 >> (16 + 4 * i)) & 15) == ((dr7 >> (16 + 4 * i)) & 15);
        if (same && (!on || __atomic_load_n(&t->dr_fd1[i], __ATOMIC_ACQUIRE))) continue;
        /* the descriptors change hands atomically: the thread itself (tt_dr_restore) and a SetThreadContext of
         * another one may race; each is closed once (bug: twice, the second time someone else's; review 157 L7) */
        if (int old = __atomic_exchange_n(&t->dr_fd1[i], 0, __ATOMIC_ACQ_REL)) close(old - 1);
        if (on && t->tid) {
            int fd = dr_open(t->tid, dr[i], rw, len, i);
            while (fd < 0 && errno == ENOSPC && fs_place_free(t)) fd = dr_open(t->tid, dr[i], rw, len, i);
            if (fd >= 0) { if (int old = __atomic_exchange_n(&t->dr_fd1[i], fd + 1, __ATOMIC_ACQ_REL)) close(old - 1); }
            else { static int said; if (!said++) tt_log("hardware breakpoints: perf_event_open refused (%s): Dr0-3 are kept but never hit\n", strerror(errno)); }
        }
    }
#ifdef __x86_64__
    if (tt_sig_top *top = sig_top_of_thread(t)) {   /* (one may be free now) */
        int refused = __atomic_load_n(&top->watch, __ATOMIC_RELAXED);
        if (refused < 0 && refused != FS_WATCH_OPENING) __atomic_compare_exchange_n(&top->watch, &refused, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        if (__builtin_expect(tt_fs_stored, 0) && t->tid) fs_sites_open(top, t->tid);
    }
#endif
    for (int i = 0; i < 4; i++) __atomic_store_n(&t->dr[i], dr[i], __ATOMIC_RELEASE);
    __atomic_store_n(&t->dr6, dr6, __ATOMIC_RELEASE);
    __atomic_store_n(&t->dr7, dr7, __ATOMIC_RELEASE);
    if (!t->suspended && __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) tt_dr_ran(t);   /* (else when it goes on) */
}
void tt_dr_get(tt_thread *t, CONTEXT *c)
{
    uint32_t dr7 = __atomic_load_n(&t->dr7, __ATOMIC_ACQUIRE);
#ifdef __x86_64__
    if (!(dr7 & ~DR7_RAN)) dr7 = 0;   /* (0 set while tt_dr_ran added it) */
#endif
    c->Dr0 = __atomic_load_n(&t->dr[0], __ATOMIC_RELAXED);
    c->Dr1 = __atomic_load_n(&t->dr[1], __ATOMIC_RELAXED);
    c->Dr2 = __atomic_load_n(&t->dr[2], __ATOMIC_RELAXED);
    c->Dr3 = __atomic_load_n(&t->dr[3], __ATOMIC_RELAXED);
#ifndef __x86_64__
    c->Dr6 = __atomic_load_n(&t->dr6, __ATOMIC_RELAXED);
    c->Dr7 = dr7 == DR7_RAN ? 0 : dr7;
#else
    if (dr7) {   /* (dr_sanitize: 0 with nothing armed) */
        c->Dr6 = dr7 & DR7_RAN ? DR6_NONE : __atomic_load_n(&t->dr6, __ATOMIC_RELAXED);
        c->Dr7 = dr7;
    } else {
        c->Dr6 = 0; c->Dr7 = 0;
    }
    /* (DebugControl stays the caller's: recorded) */
    c->LastBranchToRip = 0;
    c->LastBranchFromRip = 0;
    c->LastExceptionToRip = 0;
    c->LastExceptionFromRip = 0;
#endif
}
void tt_dr_clear(tt_thread *t)
{
    tt::SysvScopedLock l(dr_lock);
    while (fs_place_free(t)) ;
    for (int i = 0; i < 4; i++) if (int old = __atomic_exchange_n(&t->dr_fd1[i], 0, __ATOMIC_ACQ_REL)) close(old - 1);
    __atomic_store_n(&t->dr7, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&t->dr6, 0u, __ATOMIC_RELEASE);
}
/* the signal handler (async-signal-safe): a single step or a breakpoint hit, Dr6 says which (B0-B3, BS) */
void tt_dr_trap(CONTEXT *c, const void *siginfo)
{
    const siginfo_t *si = (const siginfo_t *)siginfo;
    tt_thread *t = tt_thread_has_teb() ? tt_current() : NULL;
    uint32_t dr6 = DR6_NONE;
    if (si->si_code == 6 /* TRAP_PERF */) {
        uintptr_t data;   /* si_perf_data: right after si_addr */
        memcpy(&data, (const char *)&si->si_addr + sizeof(void *), sizeof data);
        if (data >= 1 && data <= 4) dr6 |= 1u << (data - 1);
        if (dr6 & 15 && t) {
            /* Linux tells one register of several (recorded: all of them, q1440.hit.two_on_the_same_variable, q1440.step.Dr0_*): with it the
             * armed ones that cover all of its bytes, of its kind; a watch for reads and writes when it is one for writes */
            const uint32_t dr7 = __atomic_load_n(&t->dr7, __ATOMIC_ACQUIRE);
            auto place = [&](unsigned k) {
                const uintptr_t mask = "\0\1\7\3"[dr7 >> (18 + 4 * k) & 3];
                struct { uintptr_t lo, hi; unsigned kind; } p = { (uintptr_t)__atomic_load_n(&t->dr[k], __ATOMIC_RELAXED) & ~mask, 0, dr7 >> (16 + 4 * k) & 3 };
                p.hi = p.lo + mask;
                return p;
            };
            const auto hit = place((unsigned)data - 1);
            for (unsigned k = 0; k < 4; k++) {
                const auto p = place(k);
                if ((dr7 >> (2 * k) & 1) && p.lo <= hit.lo && p.hi >= hit.hi && (p.kind == hit.kind || (hit.kind == 1 && p.kind == 3))) dr6 |= 1u << k;
            }
            /* a breakpoint on code: Linux sets the resume flag, Windows leaves that to the handler and the place hits again (recorded, q1440.hit.execute.*) */
            if (!hit.kind) c->EFlags &= ~0x10000u;
        }
    } else dr6 |= 0x4000;   /* BS */
    /* Windows' kernel hands the debug registers to a context only while one is armed (DebugActive): a trap-flag step
     * of a thread without breakpoints reports Dr6 0, no BS (oracle; x86 once they were set: Dr7 100h, and BS). GetThreadContext does not show the hit (recorded, q1440.hit.*) */
    if (t) { tt_dr_get(t, c); if (c->Dr7) c->Dr6 = dr6; }
    else {
        c->Dr6 = dr6;
#ifdef __x86_64__
        c->DebugControl = 0;
        c->LastBranchToRip = 0;
        c->LastBranchFromRip = 0;
        c->LastExceptionToRip = 0;
        c->LastExceptionFromRip = 0;
#endif
    }
#ifdef __x86_64__
    c->ContextFlags |= CONTEXT_AMD64 | 0x10;
#else
    c->ContextFlags |= CONTEXT_i386 | 0x10;
#endif
}
/* a context the thread goes on with (NtContinue, an exception handler's): its debug registers, when it has them */
void tt_dr_restore(const CONTEXT *c)
{
    if (!tt_thread_has_teb()) return;   /* (the callers test CONTEXT_DEBUG_REGISTERS inline) */
    tt_thread *t = tt_current();
    uint32_t dr7 = __atomic_load_n(&t->dr7, __ATOMIC_ACQUIRE);
    if ((c->Dr7 & ~(decltype(c->Dr7))DR7_RAN) == (dr7 & ~DR7_RAN) &&
        c->Dr0 == __atomic_load_n(&t->dr[0], __ATOMIC_RELAXED) &&
        c->Dr1 == __atomic_load_n(&t->dr[1], __ATOMIC_RELAXED) &&
        c->Dr2 == __atomic_load_n(&t->dr[2], __ATOMIC_RELAXED) &&
        c->Dr3 == __atomic_load_n(&t->dr[3], __ATOMIC_RELAXED)) return;
    tt_dr_set(t, c);
}

/* test hook (tests/debugapi.c): 0 the number of our descriptors; as a debuggee that does what a hostile one could:
 * 1 NEWCHILD for process a (a socket of ours as its port), 2 LOAD_DLL at base a with path s whose image is a FIFO made
 * there, 3 the port thread stops reading for a ms, 4 an exception (code a) claiming 0xFFFFFFFF parameters; 5 Dr0 = a, set
 * between an event's capture and its turn (another thread's event): is it still there after the event?, 6 the Dr7 that a set of 0
 * leaves when the thread goes on meanwhile (tt_dr_ran); 7 as 5 for an exception (code 80000003) that shows its debug registers,
 * 8 the program's string with Dr0 = a set from outside right after its (first) event (late_set), 9 detach_hold,
 * 10 tt_freeze_pause = a */
static WINAPI LONG_PTR tt_TitaniaDebugTest(int op, ULONG_PTR a, const char *s)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -1;
    switch (op) {
    case 0: {
        LONG_PTR n = 0;
        if (DIR *d = opendir("/proc/self/fd")) { while (readdir(d)) n++; closedir(d); n -= 3; }   /* (., .. and the DIR's) */
        return n;
    }
    case 1: {
        int fd = __atomic_load_n(&port_fd, __ATOMIC_ACQUIRE), sv[2];
        if (fd < 0 || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv)) return 0;
        dbg_msg m = {}; m.op = DBGM_NEWCHILD; m.a[0] = a;
        bool ok = send_rec(fd, m, sv[0]);
        close(sv[0]); close(sv[1]);
        return ok;
    }
    case 2: {
        char *u = s ? tt_win_to_unix(s) : NULL;
        if (!u) return 0;
        unlink(u);
        int f = mkfifo(u, 0600) ? -1 : tt_open_eintr(u, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        dbg_msg m = {}; m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 6; m.a[0] = a;
        snprintf(m.path, sizeof m.path, "%s", s);
        alignas(16) CONTEXT c; capture(&c);
        if (f >= 0) send_event(&m, &c, f);
        unlink(u); free(u);
        return f >= 0;
    }
    case 3: __atomic_store_n(&port_stall_until, tt_monotonic_100ns() + (uint64_t)a * 10000, __ATOMIC_RELAXED); return 1;
    case 4: {
        dbg_msg m = {}; m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 1; m.flags = 1;
        m.exc_code = (uint32_t)a; m.exc_nparams = 0xFFFFFFFFu;
        alignas(16) CONTEXT c; capture(&c);
        return send_event(&m, &c);
    }
    case 5: {
        dbg_msg m = {}; m.op = DBGM_EVENT; m.tid = gettid_(); m.code = 7;   /* UNLOAD_DLL_DEBUG_EVENT */
        alignas(16) CONTEXT c, d = {}; capture(&c);
        d.Dr0 = a; d.Dr7 = 1;
        tt_dr_set(tt_current(), &d);
        send_event(&m, &c);
        tt_dr_get(tt_current(), &d);
        return d.Dr0 == a && (d.Dr7 & 1);
    }
    case 6:
#ifdef __x86_64__
        __atomic_store_n(&tt_dr_ever_set, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_current()->dr7, DR7_RAN, __ATOMIC_RELEASE);
#else
        tt_dr_ran(tt_current());
#endif
        return 1;
    case 7: {
        alignas(16) CONTEXT c, d = {}; capture(&c);
        c.ContextFlags |= 0x10u;
        EXCEPTION_RECORD rec = {};
        rec.ExceptionCode = 0x80000003; rec.NumberParameters = 1;
        d.Dr0 = a; d.Dr7 = 1;
        tt_dr_set(tt_current(), &d);
        if (tt_dbg_exception(&rec, &c, true, false) && (c.ContextFlags & 0x10u)) tt_dr_restore(&c);   /* (as the thread goes on) */
        tt_dr_get(tt_current(), &d);
        return d.Dr0 == a && (d.Dr7 & 1);
    }
    case 9: detach_hold = true; return 1;
    case 10: __atomic_store_n(&tt_freeze_pause, (unsigned)a, __ATOMIC_RELAXED); return 1;
    case 8: {
        alignas(16) CONTEXT d;
        late_dr0 = a;
        tt_dbg_output("late", NULL);
        tt_dr_get(tt_current(), &d);
        return d.Dr0 == a && (d.Dr7 & 1);
    }
    }
    return -1;
}

/* JIT post-mortem debugger (HKLM\Software\Microsoft\Windows NT\CurrentVersion\AeDebug):
 * when Auto == "1" and SEM_NOGPFAULTERRORBOX is clear, creates an inheritable event, formats
 * the Debugger command line with (pid, event), launches it, and waits on {event, hProcess}. */
bool tt_dbg_aedebug_launch(void)
{
    if (tt_dbg_on) return false;
    static LONG in_ae = 0;
    if (__atomic_exchange_n(&in_ae, 1, __ATOMIC_ACQ_REL)) return false;
    DWORD saved_err = tt_get_last_error();
    struct ClearGuard { LONG *p; DWORD err; ~ClearGuard() { tt_set_last_error(err); __atomic_store_n(p, 0, __ATOMIC_RELEASE); } } cg{ &in_ae, saved_err };

    typedef UINT (WINAPI *gem_t)(void);
    if (auto gem = (gem_t)TT_BUILTIN_CACHED("kernel32", "GetErrorMode")) {
        if (gem() & 0x0002u /* SEM_NOGPFAULTERRORBOX */) return false;
    }

    typedef LONG (WINAPI *ropen_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rquery_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rclose_t)(HANDLE);
    auto ropen = (ropen_t)TT_BUILTIN_CACHED("advapi32", "RegOpenKeyExW");
    auto rquery = (rquery_t)TT_BUILTIN_CACHED("advapi32", "RegQueryValueExW");
    auto rclose = (rclose_t)TT_BUILTIN_CACHED("advapi32", "RegCloseKey");
    if (!ropen || !rquery || !rclose) return false;

    static const char16_t k_key[] = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\AeDebug";
    static const char16_t k_auto[] = u"Auto";
    static const char16_t k_dbg[] = u"Debugger";
    HANDLE hkey = NULL;
    if (ropen((HANDLE)(LONG_PTR)(int32_t)0x80000002u /* HKLM */, (const WCHAR *)k_key, 0, 0x20019u /* KEY_READ */, &hkey) != 0 || !hkey)
        return false;

    WCHAR auto_val[16] = {};
    DWORD type = 0, cb = sizeof(auto_val);
    bool auto_on = (rquery(hkey, (const WCHAR *)k_auto, NULL, &type, (BYTE *)auto_val, &cb) == 0 &&
                    (type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */) &&
                    cb >= sizeof(WCHAR) && auto_val[0] == u'1');
    std::vector<WCHAR> dbg_buf;
    DWORD dbg_type = 0, dbg_cb = 0;
    bool have_dbg = false;
    if (auto_on) {
        for (int attempt = 0; attempt < 4; attempt++) {
            DWORD want_cb = dbg_cb;
            LONG rc = rquery(hkey, (const WCHAR *)k_dbg, NULL, &dbg_type,
                             dbg_buf.empty() ? NULL : (BYTE *)dbg_buf.data(), &want_cb);
            if (rc == 0 && !dbg_buf.empty()) {
                if ((dbg_type == 1 || dbg_type == 2) && want_cb >= sizeof(WCHAR)) {
                    size_t chars = want_cb / sizeof(WCHAR);
                    if (chars >= dbg_buf.size()) chars = dbg_buf.size() - 1;
                    dbg_buf[chars] = 0;
                    have_dbg = (dbg_buf[0] != 0);
                }
                break;
            }
            if ((rc == 0 && dbg_buf.empty()) || rc == 234 /* ERROR_MORE_DATA */) {
                if ((dbg_type != 1 && dbg_type != 2) || want_cb < sizeof(WCHAR)) break;
                size_t chars = (size_t)(want_cb / sizeof(WCHAR)) + ((want_cb & 1u) ? 1u : 0u);
                size_t alloc_chars = 0;
                if (chars > UINT32_MAX / sizeof(WCHAR) ||
                    !tt::checked_add(chars, (size_t)1, &alloc_chars) ||
                    !tt::try_vec_grow(dbg_buf, alloc_chars))
                    break;
                dbg_buf.assign(alloc_chars, 0);
                dbg_cb = (DWORD)(chars * sizeof(WCHAR));
                continue;
            }
            break;
        }
    }
    rclose(hkey);
    if (!have_dbg) return false;

    std::vector<WCHAR> tpl;
    if (dbg_type == 2 /* REG_EXPAND_SZ */) {
        typedef DWORD (WINAPI *exp_t)(const WCHAR *, WCHAR *, DWORD);
        if (auto exp = (exp_t)TT_BUILTIN_CACHED("kernel32", "ExpandEnvironmentStringsW")) {
            DWORD cap = exp(dbg_buf.data(), NULL, 0);
            bool exp_ok = false;
            for (int attempt = 0; attempt < 4 && cap > 0; attempt++) {
                size_t alloc_chars = 0;
                if (!tt::checked_add((size_t)cap, (size_t)1, &alloc_chars) || !tt::try_vec_grow(tpl, alloc_chars))
                    break;
                tpl.assign(alloc_chars, 0);
                DWORD got = exp(dbg_buf.data(), tpl.data(), cap);
                if (got == 0) break;
                if (got <= cap) { exp_ok = true; break; }
                cap = got;
            }
            if (!exp_ok) tpl.clear();
        }
    }
    const WCHAR *src = tpl.empty() ? dbg_buf.data() : tpl.data();

    struct AE_SEC_ATTR { DWORD len; void *sd; BOOL inherit; };
    struct AE_STARTUPINFOW {
        DWORD cb; WCHAR *res, *desk, *title;
        DWORD x, y, xs, ys, xc, yc, fill, flags;
        WORD show, cbRes2; BYTE *lpRes2;
        HANDLE hIn, hOut, hErr;
    };
    struct AE_PROC_INFO { HANDLE hProc, hThread; DWORD pid, tid; };
    static_assert(sizeof(AE_SEC_ATTR) == (TT_64 ? 24 : 12), "SECURITY_ATTRIBUTES ABI");
    static_assert(sizeof(AE_STARTUPINFOW) == (TT_64 ? 104 : 68), "STARTUPINFOW ABI");
    static_assert(sizeof(AE_PROC_INFO) == (TT_64 ? 24 : 16), "PROCESS_INFORMATION ABI");

    typedef HANDLE (WINAPI *cev_t)(void *, BOOL, BOOL, const WCHAR *);
    typedef DWORD (WINAPI *gpid_t)(void);
    typedef BOOL (WINAPI *cpw_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
    typedef DWORD (WINAPI *wfmo_t)(DWORD, const HANDLE *, BOOL, DWORD);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    auto cev = (cev_t)TT_BUILTIN_CACHED("kernel32", "CreateEventW");
    auto gpid = (gpid_t)TT_BUILTIN_CACHED("kernel32", "GetCurrentProcessId");
    auto cpw = (cpw_t)TT_BUILTIN_CACHED("kernel32", "CreateProcessW");
    auto wfmo = (wfmo_t)TT_BUILTIN_CACHED("kernel32", "WaitForMultipleObjects");
    auto ch = (ch_t)TT_BUILTIN_CACHED("kernel32", "CloseHandle");
    if (!cev || !gpid || !cpw || !wfmo || !ch) return false;

    AE_SEC_ATTR sa = { sizeof(sa), NULL, TRUE };
    HANDLE ev = cev(&sa, TRUE, FALSE, NULL);
    if (!ev) return false;

    /* Safe formatting: substitute up to 2 integer/pointer placeholders (%ld/%lu/%d/%u/%x/%X/%p/%P/%Id/%Iu/%I64d/%I64u/%I32d) with (pid, ev). */
    uint64_t vals[2] = { (uint64_t)gpid(), (uint64_t)(uintptr_t)ev };
    int arg_i = 0;
    std::vector<WCHAR> cmd;
    auto push_cmd = [&](WCHAR c) -> bool {
        if (!tt::try_vec_grow(cmd, cmd.size() + 1)) return false;
        cmd.push_back(c);
        return true;
    };
    if (!tt::try_vec_grow(cmd, cmd.size() + 256)) { ch(ev); return false; }
    for (size_t i = 0; src[i]; ) {
        if (src[i] == u'%') {
            if (src[i + 1] == u'%') { if (!push_cmd(u'%')) { ch(ev); return false; } i += 2; continue; }
            size_t j = i + 1;
            while (src[j] == u'l' || src[j] == u'h' || src[j] == u'I' || src[j] == u'z') {
                if (src[j] == u'I' && ((src[j + 1] == u'6' && src[j + 2] == u'4') || (src[j + 1] == u'3' && src[j + 2] == u'2')))
                    j += 3;
                else
                    j++;
            }
            WCHAR sp = src[j];
            if (arg_i < 2 && (sp == u'd' || sp == u'i' || sp == u'u' || sp == u'x' || sp == u'X' || sp == u'p' || sp == u'P')) {
                char num[32];
                const char *fmt = (sp == u'x' || sp == u'p') ? "%llx" : (sp == u'X' || sp == u'P') ? "%llX" : (sp == u'u') ? "%llu" : "%lld";
                int n = snprintf(num, sizeof(num), fmt, (unsigned long long)vals[arg_i++]);
                for (int k = 0; k < n; k++) if (!push_cmd((WCHAR)(unsigned char)num[k])) { ch(ev); return false; }
                i = j + 1;
                continue;
            }
        }
        if (!push_cmd(src[i++])) { ch(ev); return false; }
    }
    if (!push_cmd(0)) { ch(ev); return false; }

    AE_STARTUPINFOW si = {};
    si.cb = sizeof(si);
    AE_PROC_INFO pi = {};
    tt_spawn_no_job = true;   /* Windows Error Reporting has a part in it (its job is not recorded: in doubt nobody ends it) */
    const BOOL ok = cpw(NULL, cmd.data(), NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    tt_spawn_no_job = false;
    if (!ok) {
        ch(ev);
        return false;
    }

    HANDLE wait_h[2] = { ev, pi.hProc };
    DWORD wr = wfmo(2, wait_h, FALSE, 0xFFFFFFFFu /* INFINITE */);
    ch(ev);
    ch(pi.hThread);
    ch(pi.hProc);
    return wr == 0 /* WAIT_OBJECT_0 */;
}

TT_EXPORTS("kernel32", debugapi_k32, TT_X(TitaniaDebugTest),
    TT_X(WaitForDebugEvent), TT_X(WaitForDebugEventEx), TT_X(ContinueDebugEvent), TT_X(DebugActiveProcess),
    TT_X(DebugActiveProcessStop), TT_X(DebugSetProcessKillOnExit), TT_X(DebugBreakProcess))
TT_EXPORTS("ntdll", debugapi_ntdll,
    TT_X(DbgUiConnectToDbg), TT_X(DbgUiGetThreadDebugObject), TT_X(DbgUiSetThreadDebugObject),
    TT_X(DbgUiDebugActiveProcess), TT_X(DbgUiStopDebugging), TT_X(DbgUiWaitStateChange), TT_X(DbgUiContinue),
    TT_X(DbgUiConvertStateChangeStructure), TT_X(DbgUiConvertStateChangeStructureEx),
    TT_X(DbgUiIssueRemoteBreakin), TT_X(DbgUiRemoteBreakin), TT_X(DbgUserBreakPoint), TT_X(DbgBreakPoint),
    TT_X(NtCreateDebugObject), TT_X(NtDebugActiveProcess), TT_X(NtRemoveProcessDebug),
    TT_X(NtSetInformationDebugObject), TT_X(NtWaitForDebugEvent), TT_X(NtDebugContinue), TT_X(NtQueryPortInformationProcess),
    { "ZwQueryPortInformationProcess", (void *)tt_NtQueryPortInformationProcess },
    { "ZwCreateDebugObject", (void *)tt_NtCreateDebugObject },
    { "ZwDebugActiveProcess", (void *)tt_NtDebugActiveProcess },
    { "ZwRemoveProcessDebug", (void *)tt_NtRemoveProcessDebug },
    { "ZwSetInformationDebugObject", (void *)tt_NtSetInformationDebugObject },
    { "ZwWaitForDebugEvent", (void *)tt_NtWaitForDebugEvent },
    { "ZwDebugContinue", (void *)tt_NtDebugContinue })

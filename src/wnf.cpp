/*
 * Windows Notification Facility (ntdll NtQueryWnfStateData, RtlSubscribeWnfStateChangeNotification):
 * named session states that system components publish and programs read or watch.
 *
 * Titania publishes one: the foreground window's process id (WNF_SHEL state 15, a DWORD), which the shell
 * keeps on Windows and which GameInput's service (GameInputRedistService, src/redist.cpp entry "gameinput")
 * reads to deliver input only to the foreground process (GameInputDefaultFocusPolicy): with no foreground
 * process it blocks every client. user32 publishes it when a window of the process is activated (the
 * compositor's keyboard focus; ShowWindow/SetForegroundWindow without a compositor) and clears it when that
 * ends. It is session-wide: a session table (tt_session_shm_name "wnf2") holding a 64-bit word (change stamp
 * << 32 | pid), a foreground HWND word (hwnd << 32 | stamp), and a futex sequence that every change bumps. A pid that is gone reads as 0.
 *
 * Every other state is one that was never written: no data, change stamp 0, and a subscription that never
 * fires. Callbacks run on one Titania thread per process (a Windows thread, as ntdll's WNF worker), in
 * order, after the subscription's stamp: a state changed before the subscription is delivered at once.
 * NtQueryWnfStateNameInformation answers for these names; NtUpdateWnfStateData writes none (no program may).
 */
#include "titania.h"
#include "security_internal.h"
#include "util/handle_rights.h"
#include "nt_io.h"
#include "xwindow.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/fiber_tls.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/win_id.h"
#include "util/guest_copy.h"
#include "util/unflocked_mmap.h"
#include "util/io_threads.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <memory>
#include <unordered_map>
#include <vector>
#include <new>

extern bool tt_process_is_shutting_down(void);   /* process_thread.cpp */
extern bool tt_caller_is_system_service(void);   /* security_objects.cpp */
extern "C" bool tt_tp_queue_work_internal(DWORD (WINAPI *fn)(void *), void *ctx);   /* threadpool.cpp */

namespace {
typedef int32_t NTSTATUS_;
const NTSTATUS_ ST_SUCCESS = 0, ST_UNSUCCESSFUL = (NTSTATUS_)0xC0000001,
                ST_INVALID_INFO_CLASS_ = (NTSTATUS_)0xC0000003, ST_INFO_LENGTH_MISMATCH_ = (NTSTATUS_)0xC0000004,
                ST_ACCESS_VIOLATION = (NTSTATUS_)0xC0000005, ST_INVALID_HANDLE = (NTSTATUS_)0xC0000008,
                ST_INVALID_PARAMETER = (NTSTATUS_)0xC000000D, ST_NO_MEMORY = (NTSTATUS_)0xC0000017,
                ST_ACCESS_DENIED_ = (NTSTATUS_)0xC0000022, ST_BUFFER_TOO_SMALL = (NTSTATUS_)0xC0000023,
                ST_OBJECT_TYPE_MISMATCH = (NTSTATUS_)0xC0000024, ST_OBJECT_NAME_NOT_FOUND_ = (NTSTATUS_)0xC0000034,
                ST_UNKNOWN_REVISION = (NTSTATUS_)0xC0000058, ST_PRIVILEGE_NOT_HELD = (NTSTATUS_)0xC0000061,
                ST_INVALID_ACL = (NTSTATUS_)0xC0000077,
                ST_INVALID_SID = (NTSTATUS_)0xC0000078, ST_INVALID_SECURITY_DESCR = (NTSTATUS_)0xC0000079,
                ST_DATATYPE_MISALIGNMENT = (NTSTATUS_)0x80000002, ST_NO_MORE_ENTRIES = (NTSTATUS_)0x8000001A;
const DWORD WNF_ACCESS_READ_   = 0x00000001u;
const DWORD WNF_ACCESS_WRITE_  = 0x00000002u;
const DWORD WNF_ACCESS_DELETE_ = 0x00010000u;
const GENERIC_MAPPING_ kWnfMap = { 0x00020001u, 0x00020002u, 0x00020000u, 0x001F0003u };
const uint64_t WNF_SHEL_FOREGROUND = 0x0D83063EA3BC7875ull;   /* WNF_SHEL, sequence 15: the foreground process id */
const uint64_t WNF_NAME_XOR_KEY = 0x41C64E6DA3BC0074ull;

struct WNF_DELIVERY_DESCRIPTOR_ {
    alignas(8) uint64_t SubscriptionId;
    alignas(8) uint64_t StateName;
    ULONG ChangeStamp;
    ULONG StateDataSize;
    ULONG EventMask;
    uint8_t TypeId[16];
    ULONG StateDataOffset;
};
static_assert(sizeof(WNF_DELIVERY_DESCRIPTOR_) == 48, "WNF_DELIVERY_DESCRIPTOR size");
static_assert(offsetof(WNF_DELIVERY_DESCRIPTOR_, StateName) == 8, "WNF_DELIVERY_DESCRIPTOR::StateName");
static_assert(offsetof(WNF_DELIVERY_DESCRIPTOR_, ChangeStamp) == 16, "WNF_DELIVERY_DESCRIPTOR::ChangeStamp");
static_assert(offsetof(WNF_DELIVERY_DESCRIPTOR_, TypeId) == 28, "WNF_DELIVERY_DESCRIPTOR::TypeId");
static_assert(offsetof(WNF_DELIVERY_DESCRIPTOR_, StateDataOffset) == 44, "WNF_DELIVERY_DESCRIPTOR::StateDataOffset");

struct wnf_state_entry {
    uint64_t name = 0;
    ULONG lifetime = 0;
    ULONG scope = 0;
    ULONG max_size = 4096;
    bool has_type = false;
    uint8_t type_id[16] = {};
    uint32_t stamp = 0;
    std::vector<uint8_t> data;
    std::vector<BYTE> sd;
};
struct wnf_ksub {
    uint64_t id = 0;
    uint64_t state = 0;
    uint32_t seen_stamp = 0;
    ULONG event_mask = 0;
    bool pending = false;
};
pthread_mutex_t wnf_store_lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t wnf_next_seq = 1;
uint64_t wnf_next_sub_id = 1;
tt_object *wnf_notify_event = nullptr;

struct WnfTables {
    std::unordered_map<uint64_t, wnf_state_entry> states;
    std::vector<wnf_ksub> ksubs;
};
WnfTables *g_wnf_tables = nullptr;
WINAPI __attribute__((noinline, cold)) WnfTables *wnf_tables_init()
{
    alignas(WnfTables) static unsigned char storage[sizeof(WnfTables)];
    static WnfTables *t = new (storage) WnfTables();
    __atomic_store_n(&g_wnf_tables, t, __ATOMIC_RELEASE);
    return t;
}
inline WnfTables &wnf_tables()
{
    WnfTables *t = __atomic_load_n(&g_wnf_tables, __ATOMIC_ACQUIRE);
    return __builtin_expect(t != nullptr, 1) ? *t : *wnf_tables_init();
}
inline std::unordered_map<uint64_t, wnf_state_entry> &wnf_states() { return wnf_tables().states; }
inline std::vector<wnf_ksub> &wnf_ksubs() { return wnf_tables().ksubs; }
bool wnf_is_pseudo_handle(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    return v == -1 || v == -2 || v == -4 || v == -5 || v == -6;
}
void wnf_signal_notify_locked(tt_object **ev_out)
{
    *ev_out = nullptr;
    if (wnf_notify_event) {
        __atomic_add_fetch(&wnf_notify_event->refs, 1, __ATOMIC_ACQ_REL);
        *ev_out = wnf_notify_event;
    }
}

struct page { uint32_t magic, seq, cookie, pad; uint64_t fg, fg_win; };
static_assert(sizeof(page) == 32 && offsetof(page, fg) == 16 && offsetof(page, fg_win) == 24, "one layout for 32- and 64-bit processes");
const uint32_t MAGIC = 0x326e7754u;   /* 'Twn2' */
page *shared;
int shared_state;   /* 0 not tried, 1 mapped */
pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;

/* A table inherited from a dead pid namespace with the same inode: its foreground pid names nobody here. The cookie comes
 * last, whoever sees ours sees that pid gone (bug: the other way round, a second process could read it). A process only
 * sets a pid after this, so the one read before a foreign cookie is the old one, and a newer one is never taken away. */
void adopt_page(page *pg, uint32_t c)
{
    uint64_t fg = __atomic_load_n(&pg->fg, __ATOMIC_ACQUIRE);
    uint64_t fw = __atomic_load_n(&pg->fg_win, __ATOMIC_ACQUIRE);
    uint32_t old = __atomic_load_n(&pg->cookie, __ATOMIC_ACQUIRE);
    if (old == c) return;
    __atomic_compare_exchange_n(&pg->fg, &fg, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    __atomic_compare_exchange_n(&pg->fg_win, &fw, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    __atomic_compare_exchange_n(&pg->cookie, &old, c, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
/* Monotonic stamp in low 32 bits prevents a preempted writer from clobbering a newer foreground HWND. */
void write_fg_win(page *pg, uint32_t stamp, uint32_t hwnd)
{
    uint64_t cur = __atomic_load_n(&pg->fg_win, __ATOMIC_ACQUIRE);
    uint64_t next = ((uint64_t)hwnd << 32) | stamp;
    while ((int32_t)((uint32_t)cur - stamp) <= 0) {
        if (cur == next) return;
        if (__atomic_compare_exchange_n(&pg->fg_win, &cur, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
    }
}
page *map_page()
{
    if (__atomic_load_n(&shared_state, __ATOMIC_ACQUIRE)) return shared;
    tt::SysvScopedLock l(init_lock);
    if (shared_state) return shared;
    char name[96]; uint64_t cookie = 0;
    void *p = MAP_FAILED;
    int fd = tt_session_shm_name(name, sizeof name, "wnf2", &cookie) ? tt_session_shm_open(name) : -1;
    if (fd >= 0) {
        struct stat st;
        if (!fstat(fd, &st) && st.st_uid == getuid() && !(st.st_mode & 077) && tt_fd_fill(fd, sizeof(page)))
            p = tt::mmap_unflocked(fd, sizeof(page), PROT_READ | PROT_WRITE);
        if (p == MAP_FAILED) { close(fd); fd = -1; }   /* (else open for good: its flock says the page is in use, xwindow.cpp's sweep) */
    }
    if (p != MAP_FAILED) {
        /* a table of another layout (another Titania version in the session): not ours to read; a private page */
        uint32_t zero = 0;
        page *pg = (page *)p;
        if (!__atomic_compare_exchange_n(&pg->magic, &zero, MAGIC, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) && zero != MAGIC) {
            munmap(p, sizeof(page));
            if (fd >= 0) { close(fd); fd = -1; }
            p = MAP_FAILED;
        }
    }
    if (p == MAP_FAILED) p = mmap(NULL, sizeof(page), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);   /* this process's alone */
    if (p == MAP_FAILED) return nullptr;
    page *pg = (page *)p;
    uint32_t c = (uint32_t)(cookie ^ (cookie >> 32)) | 1, zero = 0;
    __atomic_compare_exchange_n(&pg->magic, &zero, MAGIC, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    adopt_page(pg, c);
    shared = pg;
    __atomic_store_n(&shared_state, 1, __ATOMIC_RELEASE);
    return shared;
}

void bump(page *pg)
{
    __atomic_add_fetch(&pg->seq, 1, __ATOMIC_ACQ_REL);
    syscall(SYS_futex, &pg->seq, FUTEX_WAKE, INT32_MAX, NULL, NULL, 0);   /* (shared: other processes' watchers) */
}

/* the foreground state: stamp and pid (0 when its process is gone) */
void foreground(uint32_t *stamp, uint32_t *pid)
{
    page *pg = map_page();
    uint64_t w = pg ? __atomic_load_n(&pg->fg, __ATOMIC_ACQUIRE) : 0;
    *stamp = (uint32_t)(w >> 32);
    *pid = (uint32_t)w;
    if (*pid && *pid != tt_self_pid() && !tt_pid_alive((pid_t)*pid)) *pid = 0;
    *pid = tt_win_id(*pid);
}

/* ---- subscriptions ---- */
typedef NTSTATUS_ (WINAPI *wnf_callback)(uint64_t state, uint32_t stamp, const void *type, void *context, const void *buf, ULONG size);
struct sub { uint64_t state; wnf_callback cb; void *ctx; uint32_t seen; bool dead; sub *next_retired = nullptr; };
pthread_mutex_t sub_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t sub_cond = PTHREAD_COND_INITIALIZER;
std::vector<sub *> *subs;
sub *retired_subs;
sub *running;              /* the subscription whose callback runs now */
uint64_t running_fid;      /* fiber ID running `running`'s callback (sub_lock) */
bool watcher_started;
pthread_mutex_t ho_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t ho_cv = PTHREAD_COND_INITIALIZER;
bool ho_started;
bool ho_restart;

void wnf_drain_retired_subs(void);
TT_RETIRE_DRAIN_HOOK(g_wnf_sub_drain_hook, wnf_drain_retired_subs)

void wnf_repush_retired_subs(void *p)
{
    auto *rem = static_cast<sub *>(p);
    if (!rem) return;
    sub *tail = rem;
    while (tail->next_retired) tail = tail->next_retired;
    {
        tt::PlainLock l(sub_lock);
        tail->next_retired = retired_subs;
        __atomic_store_n(&retired_subs, rem, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_wnf_sub_drain_hook);
}
void wnf_drain_retired_subs(void)
{
    if (__builtin_expect(!__atomic_load_n(&retired_subs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_wnf_sub_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, wnf_repush_retired_subs, /*at_end=*/true);
    sub *list = nullptr;
    {
        tt::SysvScopedLock l(sub_lock);
        list = retired_subs;
        __atomic_store_n(&retired_subs, (sub *)nullptr, __ATOMIC_RELEASE);
        repush.held(list);
    }
    while (list) {
        sub *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}
inline void wnf_retire_sub_locked(sub *s)
{
    s->next_retired = retired_subs;
    __atomic_store_n(&retired_subs, s, __ATOMIC_RELEASE);
}

DWORD WINAPI watcher(void *);
void watcher_start_undo(void *p)
{
    if (!p) return;
    bool need_handover = false;
    bool retired = false;
    tt_mutex_lock_plain(&sub_lock);
    watcher_started = false;
    if (p != (void *)1 && subs) {
        sub *s = static_cast<sub *>(p);
        for (auto it = subs->begin(); it != subs->end(); ++it) {
            if (*it == s) {
                subs->erase(it);
                wnf_retire_sub_locked(s);
                retired = true;
                break;
            }
        }
    }
    if (subs && !tt_process_is_terminating()) {
        for (sub *cur : *subs) {
            if (!cur->dead && cur->state == WNF_SHEL_FOREGROUND) { need_handover = true; break; }
        }
    }
    tt_mutex_unlock_plain(&sub_lock);
    if (retired) {
        if (tt_unwind_ending || tt_nosuspend != 0) tt_retire_drain_mark(&g_wnf_sub_drain_hook);
        else wnf_drain_retired_subs();
    }
    if (need_handover && __atomic_load_n(&ho_started, __ATOMIC_ACQUIRE)) {
        tt_mutex_lock_plain(&ho_lock);
        ho_restart = true;
        pthread_cond_signal(&ho_cv);
        tt_mutex_unlock_plain(&ho_lock);
    }
}
bool start_watcher(tt::UnwindUndo *su = nullptr)
{
    DWORD err;
    HANDLE t = nullptr;
    {
        tt::NoStop ns;
        t = tt_thread_create_internal(64 << 10, watcher, nullptr, 0, nullptr, &err);
        if (t) {
            if (su) su->end();
            if (tt::Ref tr = tt::handle(t, TT_OBJ_THREAD)) tt_handle_close_if(t, tr.get());
        }
    }
    return t != nullptr;
}
DWORD WINAPI wnf_restart_work(void *)
{
    if (tt_process_is_terminating()) return 0;
    tt::UnwindUndo start_undo(nullptr, watcher_start_undo, /*at_end=*/true);
    bool need = false;
    {
        tt::SysvScopedLock l(sub_lock);
        if (!watcher_started && subs) {
            for (sub *s : *subs) {
                if (!s->dead && s->state == WNF_SHEL_FOREGROUND) { need = true; break; }
            }
            if (need) {
                tt::NoStop ns;
                watcher_started = true;
                start_undo.held((void *)1);
            } else {
                for (size_t i = 0; i < subs->size(); ) {
                    if ((*subs)[i]->dead) { sub *d = (*subs)[i]; subs->erase(subs->begin() + (long)i); wnf_retire_sub_locked(d); }
                    else i++;
                }
            }
        }
    }
    wnf_drain_retired_subs();
    if (need && !start_watcher(&start_undo)) {
        tt::SysvScopedLock l(sub_lock);
        tt::NoStop ns;
        start_undo.end();
        watcher_started = false;
    }
    return 0;
}
/* Dedicated host handover helper: started lazily on a clean thread so watcher_ended (at_end=true)
 * restarts the WNF watcher cleanly after TerminateThread or callback SEH unwind without spawning
 * inside tt_unwind_ending / tt_nosuspend. Dispatches start_watcher on a threadpool worker with a TEB. */
void *wnf_handover_thread(void *)
{
    for (;;) {
        {
            tt::SysvScopedLock l(ho_lock);
            while (!ho_restart) pthread_cond_wait(&ho_cv, &ho_lock);
            ho_restart = false;
        }
        if (tt_process_is_terminating()) continue;
        (void)tt_tp_queue_work_internal(wnf_restart_work, nullptr);
    }
    return nullptr;
}
void ensure_handover_helper(void)
{
    if (__atomic_load_n(&ho_started, __ATOMIC_ACQUIRE)) return;
    tt::SysvScopedLock l(ho_lock);
    if (ho_started || tt_process_is_terminating()) return;
    pthread_t th;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 256 << 10);
    if (pthread_create(&th, &a, wnf_handover_thread, nullptr) == 0)
        __atomic_store_n(&ho_started, true, __ATOMIC_RELEASE);
    pthread_attr_destroy(&a);
}
void maybe_restart_watcher(void)
{
    if (tt_nosuspend || tt_process_is_terminating()) return;
    tt::UnwindUndo start_undo(nullptr, watcher_start_undo, /*at_end=*/true);
    bool need = false;
    {
        tt::SysvScopedLock l(sub_lock);
        if (!watcher_started && subs) {
            for (sub *s : *subs)
                if (!s->dead && s->state == WNF_SHEL_FOREGROUND) { need = true; break; }
            if (need) {
                tt::NoStop ns;
                watcher_started = true;
                start_undo.held((void *)1);
            }
        }
    }
    if (need && !start_watcher(&start_undo)) {
        tt::SysvScopedLock l(sub_lock);
        tt::NoStop ns;
        start_undo.end();
        watcher_started = false;
    }
}
/* the program ended the watcher, by ExitThread in a callback, SEH unwind, or TerminateThread: the wait for that
 * callback is over, and the host handover helper starts a replacement watcher for remaining subscriptions. */
void watcher_ended(void *)
{
    bool need_handover = false;
    tt_mutex_lock_plain(&sub_lock);
    running = nullptr;
    running_fid = 0;
    pthread_cond_broadcast(&sub_cond);
    watcher_started = false;
    if (subs && !subs->empty() && !tt_process_is_terminating())
        need_handover = true;
    tt_mutex_unlock_plain(&sub_lock);
    if (__atomic_load_n(&retired_subs, __ATOMIC_ACQUIRE))
        tt_retire_drain_mark(&g_wnf_sub_drain_hook);
    if (need_handover && __atomic_load_n(&ho_started, __ATOMIC_ACQUIRE)) {
        tt_mutex_lock_plain(&ho_lock);
        ho_restart = true;
        pthread_cond_signal(&ho_cv);
        tt_mutex_unlock_plain(&ho_lock);
    }
}

DWORD WINAPI watcher(void *)
{
    tt::UnwindUndo replaced(nullptr, watcher_ended, true);
    page *pg = map_page();
    if (!pg) {
        tt::SysvScopedLock l(sub_lock);
        tt::NoStop ns;
        replaced.end();
        watcher_started = false;
        return 0;
    }
    const uint64_t my_fid = tt_fiber_id();
    for (;;) {
        uint32_t seq = __atomic_load_n(&pg->seq, __ATOMIC_ACQUIRE);
        uint32_t stamp, pid;
        foreground(&stamp, &pid);
        pthread_mutex_lock(&sub_lock);
        for (size_t i = 0; i < subs->size(); i++) {
            sub *s = (*subs)[i];
            if (s->dead) { subs->erase(subs->begin() + (long)i--); wnf_retire_sub_locked(s); continue; }
            if (s->state != WNF_SHEL_FOREGROUND || stamp == s->seen) continue;
            s->seen = stamp;
            running = s;
            running_fid = my_fid;
            pthread_mutex_unlock(&sub_lock);
            wnf_drain_retired_subs();
            if (tt_code_callable((const void *)s->cb)) {
                tt::GuestScratch<uint32_t> gpid;
                if (gpid) {
                    tt::UnwindUndo pid_u(gpid.heap ? (void *)gpid.get() : nullptr, tt_heap_free);
                    *gpid.get() = pid;
                    tt::AppCall app;
                    s->cb(s->state, stamp, NULL, s->ctx, gpid.get(), sizeof *gpid.get());
                }
            }
            pthread_mutex_lock(&sub_lock);
            running = nullptr;
            running_fid = 0;
            pthread_cond_broadcast(&sub_cond);
            i = (size_t)-1;   /* the list may have changed meanwhile: from the start (seen stamps are skipped) */
        }
        pthread_mutex_unlock(&sub_lock);
        wnf_drain_retired_subs();
        syscall(SYS_futex, &pg->seq, FUTEX_WAIT, seq, NULL, NULL, 0);
    }
    return 0;
}
} // namespace

extern HWND tt_user_fg_window(void);   /* user32_geom.cpp */
/* user32: a window of this process became the foreground window (set) or stopped being it (clears only our pid) */
void tt_wnf_foreground_hwnd(bool set, HWND h)
{
    page *pg = map_page();
    if (!pg) return;
    uint32_t me = tt_self_pid();
    uint32_t hw = set ? (uint32_t)(uintptr_t)h : 0;
    uint64_t w = __atomic_load_n(&pg->fg, __ATOMIC_ACQUIRE);
    for (;;) {
        uint32_t pid = (uint32_t)w;
        uint32_t st = (uint32_t)(w >> 32);
        if (set ? pid == me : pid != me) {
            if (set && hw) write_fg_win(pg, st, hw);
            return;   /* no pid change */
        }
        uint32_t nst = st + 1;
        uint64_t n = ((uint64_t)nst << 32) | (set ? me : 0);
        if (__atomic_compare_exchange_n(&pg->fg, &w, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            write_fg_win(pg, nst, hw);
            break;
        }
    }
    bump(pg);
    maybe_restart_watcher();
}
void tt_wnf_foreground_update(HWND h)
{
    if (!h) return;
    page *pg = map_page();
    if (!pg) return;
    uint64_t w = __atomic_load_n(&pg->fg, __ATOMIC_ACQUIRE);
    if ((uint32_t)w == tt_self_pid())
        write_fg_win(pg, (uint32_t)(w >> 32), (uint32_t)(uintptr_t)h);
}
void tt_wnf_foreground(bool set)
{
    tt_wnf_foreground_hwnd(set, set ? tt_user_fg_window() : NULL);
}
HWND tt_wnf_foreground_window(pid_t *out_pid, uint32_t *out_tid)
{
    page *pg = map_page();
    if (!pg) return NULL;
    uint32_t me = tt_self_pid();
    for (int tries = 0; tries < 2; tries++) {
        uint64_t w = __atomic_load_n(&pg->fg, __ATOMIC_ACQUIRE);
        uint32_t pid = (uint32_t)w;
        if (!pid || pid == me) return NULL;
        uint64_t fw = __atomic_load_n(&pg->fg_win, __ATOMIC_ACQUIRE);
        uint32_t hw = (uint32_t)(fw >> 32);
        if (!hw) {
            if ((uint32_t)fw != (uint32_t)(w >> 32)) continue;
            return NULL;
        }
        HWND h = (HWND)(uintptr_t)hw;
        uint32_t tid = 0;
        if (tt_xwin_owner(h, &tid) == (pid_t)pid) {
            if (out_pid) *out_pid = (pid_t)pid;
            if (out_tid) *out_tid = tid;
            return h;
        }
        if ((uint32_t)fw != (uint32_t)(w >> 32)) continue;
        return NULL;
    }
    return NULL;
}

/* the name's lifetime (bits 4-5 of the decoded name): 0 well known (registered by Windows), 1 permanent,
 * 2 persistent, 3 temporary (made by NtCreateWnfStateName) */
static unsigned name_lifetime(uint64_t state) { return (unsigned)((state ^ WNF_NAME_XOR_KEY) >> 4 & 3); }

/* Validate decoded WNF_STATE_NAME_INTERNAL header fields (Version==1, DataScope<=5, !Temp+Persist). */
static bool wnf_state_name_valid(uint64_t state)
{
    uint64_t raw = state ^ WNF_NAME_XOR_KEY;
    ULONG version = (ULONG)(raw & 0xFu);
    ULONG lifetime = name_lifetime(state);
    ULONG scope = (ULONG)((raw >> 6) & 0xFu);
    ULONG persist = (ULONG)((raw >> 10) & 1u);
    if (version != 1u || scope > 5u) return false;
    if (lifetime == 3u && persist) return false;
    return true;
}

static DWORD wnf_token_il(token *t, bool *ac_out = nullptr)
{
    bool sys = (t == process_token() && tt_caller_is_system_service());
    tt::SysvScopedLock l(t->lock);
    if (ac_out) *ac_out = t->appcontainer;
    if (t->kind & IMP_ANONYMOUS) return 0u;
    if (sys || (t->acct == TOK_ACCT_SYSTEM && t->il < 0)) return 16384u;
    return token_il(t);
}

/* Enforce stored self-relative SD + MIC on a WNF state entry (H46-ABI-05, H48-VA-02). */
static bool wnf_check_access(const std::vector<BYTE> &sd, DWORD desired)
{
    TokRef eff((HANDLE)(LONG_PTR)-6);
    if (!eff) return false;
    if (token_type_imp(eff.t) && ((eff.t->kind & 0xFFu) < 2u || (eff.t->kind & IMP_ANONYMOUS)))
        return false;
    if (sd.size() < 20u) {
        bool ac = false;
        DWORD level = wnf_token_il(eff.t, &ac);
        if (ac) return false;
        if (8192u /* Medium IL */ > level) {
            DWORD denied = tt_mic_denied(1u /* NO_WRITE_UP */, kWnfMap.GenericRead, kWnfMap.GenericWrite, kWnfMap.GenericExecute) | WNF_ACCESS_DELETE_;
            if (desired & denied) return false;
        }
        return true;
    }
    sd_view v;
    if (!view_sd((const SD_ *)sd.data(), sd.size(), v)) return false;
    DWORD granted = 0;
    if (object_access_tok(v, desired, &kWnfMap, &granted, -6) != 0)
        return false;
    /* Enforce MIC NO_WRITE_UP for DELETE (0x10000), which is outside kWnfMap.GenericWrite. */
    if (desired & WNF_ACCESS_DELETE_) {
        DWORD label = 8192u, policy = 1u;
        if (const ACL_ *s = (const ACL_ *)v.part[2]; s && s->AclSize >= sizeof(ACL_)) {
            const BYTE *p = (const BYTE *)(s + 1), *lim = (const BYTE *)s + s->AclSize;
            for (WORD i = 0; i < s->AceCount; i++) {
                if ((size_t)(lim - p) < 4u) break;
                WORD sz = tt_rd16_le(p + 2);
                if (sz < 4u || (size_t)sz > (size_t)(lim - p)) break;
                if (p[0] == 0x11 && !(p[1] & 0x08) && sz >= 20u && p[9] >= 1 && (size_t)sz >= 16u + 4u * (size_t)p[9]) {
                    policy = tt_rd32_le(p + 4);
                    label = tt_rd32_le(p + 8 + 8 + 4 * (p[9] - 1));
                    break;
                }
                p += sz;
            }
        }
        bool ac = false;
        DWORD level = wnf_token_il(eff.t, &ac);
        if (ac && level < 8192u && label <= 8192u) level = 8192u;
        if (label > level && (policy & 1u /* SYSTEM_MANDATORY_LABEL_NO_WRITE_UP */))
            return false;
    }
    return true;
}

static WINAPI NTSTATUS_ tt_NtQueryWnfStateData(const uint64_t *state, const void *type, const void *scope, ULONG *stamp, void *buf, ULONG *size)
{
    (void)type; (void)scope;
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (!stamp || !size) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(stamp, sizeof *stamp, &pst)) return (NTSTATUS_)pst;
    if (!tt_probe_write_range(size, sizeof *size, &pst)) return (NTSTATUS_)pst;
    ULONG have = 0;
    if (!tt_peek_copy(&have, size, sizeof have)) return ST_ACCESS_VIOLATION;
    if (buf && have && !tt_probe_write_range(buf, have, &pst)) return (NTSTATUS_)pst;
    if (!wnf_state_name_valid((uint64_t)state_val)) return ST_INVALID_PARAMETER;
    if ((uint64_t)state_val != WNF_SHEL_FOREGROUND) {
        ULONG st = 0, need = 0;
        std::vector<uint8_t> staged;
        {
            tt::SysvScopedLock lk(wnf_store_lock);
            auto &stmap = wnf_states();
            auto it = stmap.find((uint64_t)state_val);
            if (it == stmap.end())
                return ST_OBJECT_NAME_NOT_FOUND_;
            const wnf_state_entry &e = it->second;
            if (!wnf_check_access(e.sd, WNF_ACCESS_READ_))
                return ST_ACCESS_DENIED_;
            st = e.stamp;
            need = (ULONG)e.data.size();
            if (need > 0 && buf && have >= need) {
                if (!tt::try_alloc_probe(need)) return ST_NO_MEMORY;
                staged = e.data;
            }
        }
        if (!tt_poke_copy(stamp, &st, sizeof st) || !tt_poke_copy(size, &need, sizeof need))
            return ST_ACCESS_VIOLATION;
        if (need == 0) return ST_SUCCESS;
        if (have < need || !buf) return ST_BUFFER_TOO_SMALL;
        if (!tt_poke_copy(buf, staged.data(), need)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    uint32_t st, pid;
    foreground(&st, &pid);
    if (!tt_poke_copy(stamp, &st, sizeof st)) return ST_ACCESS_VIOLATION;
    if (!st) { ULONG z = 0; return tt_poke_copy(size, &z, sizeof z) ? ST_SUCCESS : ST_ACCESS_VIOLATION; }   /* never written */
    ULONG need = sizeof pid;
    if (!tt_poke_copy(size, &need, sizeof need)) return ST_ACCESS_VIOLATION;
    if (have < sizeof pid || !buf) return ST_BUFFER_TOO_SMALL;
    return tt_poke_copy(buf, &pid, sizeof pid) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS_ tt_RtlUnsubscribeWnfNotificationWaitForCompletion(void *p);

static WINAPI NTSTATUS_ tt_RtlSubscribeWnfStateChangeNotification(void **out, uint64_t state, ULONG stamp, void *callback, void *context,
                                                                  const void *type, ULONG group, ULONG flags)
{
    (void)type; (void)group; (void)flags;
    if (!out || !callback || !tt_code_callable(callback)) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return (NTSTATUS_)pst;
    if (state != WNF_SHEL_FOREGROUND) {
        tt::SysvScopedLock lk(wnf_store_lock);
        auto &stmap = wnf_states();
        auto it = stmap.find(state);
        if (it != stmap.end() && !wnf_check_access(it->second.sd, WNF_ACCESS_READ_))
            return ST_ACCESS_DENIED_;
    }
    if (state == WNF_SHEL_FOREGROUND) ensure_handover_helper();
    sub *s = new (std::nothrow) sub{ state, (wnf_callback)callback, context, stamp, false };
    if (!s) return ST_NO_MEMORY;
    tt::UnwindUndo start_undo(nullptr, watcher_start_undo, /*at_end=*/true);
    pthread_mutex_lock(&sub_lock);
    if (!subs) {
        subs = new (std::nothrow) std::vector<sub *>;
        if (!subs) { pthread_mutex_unlock(&sub_lock); delete s; return ST_NO_MEMORY; }
    }
    if (!tt::try_vec_grow(*subs, subs->size() + 1)) {
        pthread_mutex_unlock(&sub_lock);
        delete s;
        return ST_NO_MEMORY;
    }
    bool start = state == WNF_SHEL_FOREGROUND && !watcher_started;
    {
        tt::NoStop ns;
        subs->push_back(s);
        if (start) {
            watcher_started = true;
            start_undo.held(s);
        }
    }
    pthread_mutex_unlock(&sub_lock);
    if (start) {
        if (!start_watcher(&start_undo)) {
            pthread_mutex_lock(&sub_lock);
            bool owned = false;
            {
                tt::NoStop ns;
                start_undo.end();
                watcher_started = false;
                for (auto it = subs->begin(); it != subs->end(); ++it) {
                    if (*it == s) { subs->erase(it); owned = true; break; }
                }
            }
            pthread_mutex_unlock(&sub_lock);
            if (owned) delete s;
            return ST_NO_MEMORY;
        }
    } else if (state == WNF_SHEL_FOREGROUND) {
        page *pg = map_page();
        if (pg) bump(pg);   /* the watcher looks at the new subscription (a state changed before it is delivered now) */
    }
    if (!tt_poke_copy(out, &s, sizeof s)) {
        tt_RtlUnsubscribeWnfNotificationWaitForCompletion(s);
        return ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}

/* the callback does not run after this returns (it may be running now on the watcher: waited for, unless
 * this is that callback) */
static WINAPI NTSTATUS_ tt_RtlUnsubscribeWnfNotificationWaitForCompletion(void *p)
{
    sub *s = (sub *)p;
    if (!s) return ST_INVALID_PARAMETER;
    const uint64_t self_fid = tt_fiber_id();
    pthread_mutex_lock(&sub_lock);
    bool found = false;
    if (subs) {
        for (sub *cur : *subs) if (cur == s && !cur->dead) { found = true; break; }
    }
    if (!found) {
        pthread_mutex_unlock(&sub_lock);
        return ST_INVALID_PARAMETER;
    }
    uint64_t state = s->state;
    s->dead = true;
    while (running == s && running_fid != self_fid && !tt_process_is_shutting_down()) tt_cond_wait_look(&sub_cond, &sub_lock);
    sub *to_free = nullptr;
    if ((state != WNF_SHEL_FOREGROUND || !watcher_started) && subs) {   /* not on any live watcher walk: freed now */
        for (size_t i = 0; i < subs->size(); i++) {
            if ((*subs)[i] == s) {
                subs->erase(subs->begin() + (long)i);
                to_free = s;
                break;
            }
        }
    }
    pthread_mutex_unlock(&sub_lock);
    delete to_free;
    wnf_drain_retired_subs();
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_RtlUnsubscribeWnfStateChangeNotification(void *s) { return tt_RtlUnsubscribeWnfNotificationWaitForCompletion(s); }

namespace {
const NTSTATUS_ ST_INVALID_INFO_CLASS = (NTSTATUS_)0xC0000003, ST_INFO_LENGTH_MISMATCH = (NTSTATUS_)0xC0000004,
                ST_ACCESS_DENIED = (NTSTATUS_)0xC0000022, ST_OBJECT_NAME_NOT_FOUND = (NTSTATUS_)0xC0000034;
bool has_subscriber(uint64_t state)
{
    pthread_mutex_lock(&sub_lock);
    bool any = false;
    if (subs) for (sub *s : *subs) if (!s->dead && s->state == state) { any = true; break; }
    pthread_mutex_unlock(&sub_lock);
    if (any) return true;
    tt::SysvScopedLock lk(wnf_store_lock);
    for (const wnf_ksub &ks : wnf_ksubs()) if (ks.state == state) return true;
    return false;
}
} // namespace

/* NtQueryWnfStateNameInformation: WnfInfoStateNameExist (0), WnfInfoSubscribersPresent (1), WnfInfoIsQuiescent (2),
 * each a ULONG. Both WNF_SHEL_FOREGROUND and states created by NtCreateWnfStateName exist. */
static WINAPI NTSTATUS_ tt_NtQueryWnfStateNameInformation(const uint64_t *state, ULONG cls, const void *scope, void *buf, ULONG len)
{
    (void)scope;
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (cls > 2) return ST_INVALID_INFO_CLASS;
    if (len != sizeof(ULONG)) return ST_INFO_LENGTH_MISMATCH;
    if (!tt_probe_write_range(buf, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    if (!wnf_state_name_valid((uint64_t)state_val)) return ST_INVALID_PARAMETER;
    bool known = false;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        if ((uint64_t)state_val == WNF_SHEL_FOREGROUND) {
            known = true;
        } else {
            auto &stmap = wnf_states();
            auto it = stmap.find((uint64_t)state_val);
            if (it != stmap.end()) {
                if (!wnf_check_access(it->second.sd, WNF_ACCESS_READ_))
                    return ST_ACCESS_DENIED;
                known = true;
            }
        }
    }
    ULONG v = 0;
    if (cls == 0) v = known ? 1u : 0u;
    else if (!known) return ST_OBJECT_NAME_NOT_FOUND;
    else if (cls == 1) v = has_subscriber((uint64_t)state_val) ? 1u : 0u;
    else v = 1;
    if (!tt_poke_copy(buf, &v, sizeof v)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS_ tt_NtUpdateWnfStateData(const uint64_t *state, const void *buf, ULONG len, const void *type,
                                                 const void *scope, ULONG match_stamp, ULONG check_stamp)
{
    (void)scope;
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (len > 4096 /* WNF_MAXIMUM_DATA_SIZE */) return ST_INVALID_PARAMETER;
    uint8_t staged_small[512];
    std::unique_ptr<uint8_t[]> staged_heap;
    uint8_t *staged = staged_small;
    if (len > sizeof(staged_small)) {
        staged_heap.reset(new (std::nothrow) uint8_t[len]);
        if (!staged_heap) return ST_NO_MEMORY;
        staged = staged_heap.get();
    }
    if (len && (!tt_probe_read_range(buf, len, &pst) || !tt_peek_copy(staged, buf, len)))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    uint8_t staged_type[16];
    if (type && (!tt_probe_read_range(type, 16 /* WNF_TYPE_ID: a GUID */, &pst) || !tt_peek_copy(staged_type, type, 16)))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    if (!wnf_state_name_valid((uint64_t)state_val)) return ST_INVALID_PARAMETER;
    if ((uint64_t)state_val == WNF_SHEL_FOREGROUND || name_lifetime((uint64_t)state_val) == 0) return ST_ACCESS_DENIED;
    tt_object *ev_to_signal = nullptr;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        auto &stmap = wnf_states();
        auto it = stmap.find((uint64_t)state_val);
        if (it == stmap.end()) return ST_OBJECT_NAME_NOT_FOUND;
        wnf_state_entry &e = it->second;
        if (!wnf_check_access(e.sd, WNF_ACCESS_WRITE_)) return ST_ACCESS_DENIED;
        if (len > e.max_size) return ST_INVALID_PARAMETER;
        if (e.has_type && type && memcmp(e.type_id, staged_type, 16) != 0) return ST_INVALID_PARAMETER;
        if (check_stamp && e.stamp != match_stamp) return ST_UNSUCCESSFUL;
        if (len > e.data.capacity()) {
            if (!tt::try_vec_grow(e.data, len)) return ST_NO_MEMORY;
        }
        e.data.resize(len);
        if (len) memcpy(e.data.data(), staged, len);
        e.stamp++;
        if (e.stamp == 0) e.stamp = 1;
        bool any_sub = false;
        for (wnf_ksub &ks : wnf_ksubs()) {
            if (ks.state == e.name) {
                ks.pending = true;
                any_sub = true;
            }
        }
        if (any_sub) wnf_signal_notify_locked(&ev_to_signal);
    }
    if (ev_to_signal) {
        tt_event_set(ev_to_signal);
        tt_object_release(ev_to_signal);
    }
    return ST_SUCCESS;
}

/* Validate & capture guest SECURITY_DESCRIPTOR following Win11 SeCaptureSecurityDescriptor two-phase order
 * (probe DACL -> SACL -> Owner -> Group, validate contents, then build self-relative SD with token defaults). */
static NTSTATUS_ wnf_capture_sd(const void *sd, std::vector<BYTE> &sd_out)
{
    sd_out.clear();
    if (!sd) return ST_INVALID_PARAMETER;
    if ((uintptr_t)sd & 3u) return ST_DATATYPE_MISALIGNMENT;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(sd, 4, &pst)) return (NTSTATUS_)pst;
    DWORD hdr = 0;
    if (!tt_peek_copy(&hdr, sd, sizeof hdr)) return ST_ACCESS_VIOLATION;
    const BYTE rev = (BYTE)hdr;
    const WORD ctrl = (WORD)(hdr >> 16);
    const bool rel = (ctrl & 0x8000u /* SE_SELF_RELATIVE */) != 0;
    const size_t min_sz = rel ? 20u : (TT_64 ? 40u : 20u);
    if (!tt_probe_read_range(sd, min_sz, &pst)) return (NTSTATUS_)pst;
    if (rev != 1u) return ST_UNKNOWN_REVISION;

    const BYTE *parts[4] = {}; /* 0=Owner, 1=Group, 2=Sacl, 3=Dacl */
    bool part_oob[4] = {};
    if (rel) {
        DWORD off[4] = {};
        if (!tt_peek_copy(off, (const BYTE *)sd + 4, sizeof off)) return ST_ACCESS_VIOLATION;
        const uintptr_t base = (uintptr_t)sd;
        const uintptr_t umax = tt_probe_user_max();
        for (int i = 0; i < 4; i++) {
            if (!off[i]) continue;
            if (i == 2 && !(ctrl & 0x0010u /* SE_SACL_PRESENT */)) continue;
            if (i == 3 && !(ctrl & 0x0004u /* SE_DACL_PRESENT */)) continue;
            if ((uintptr_t)off[i] > umax - base) part_oob[i] = true;
            parts[i] = (const BYTE *)(base + (uintptr_t)off[i]);
        }
    } else {
        const void *ptrs[4] = {};
        if (!tt_peek_copy(ptrs, (const BYTE *)sd + (TT_64 ? 8u : 4u), sizeof ptrs)) return ST_ACCESS_VIOLATION;
        parts[0] = (const BYTE *)ptrs[0];
        parts[1] = (const BYTE *)ptrs[1];
        parts[2] = (ctrl & 0x0010u /* SE_SACL_PRESENT */) ? (const BYTE *)ptrs[2] : nullptr;
        parts[3] = (ctrl & 0x0004u /* SE_DACL_PRESENT */) ? (const BYTE *)ptrs[3] : nullptr;
    }

    std::vector<BYTE> acl_snap[2]; /* 0=Dacl, 1=Sacl */
    ACL_ acl_hdr[2] = {};
    const int acl_idx[2] = { 3, 2 };
    for (int k = 0; k < 2; k++) {
        const int idx = acl_idx[k];
        const BYTE *p = parts[idx];
        if (!p && !part_oob[idx]) continue;
        if (part_oob[idx]) return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(p, sizeof(ACL_), &pst)) return (NTSTATUS_)pst;
        if (!tt_peek_copy(&acl_hdr[k], p, sizeof(ACL_))) return ST_ACCESS_VIOLATION;
        if (acl_hdr[k].AclSize < sizeof(ACL_)) return ST_INVALID_ACL;
        if ((uintptr_t)p & 3u) return ST_DATATYPE_MISALIGNMENT;
        if (!tt_probe_read_range(p, acl_hdr[k].AclSize, &pst)) return (NTSTATUS_)pst;
        if (!tt::try_vec_grow(acl_snap[k], acl_hdr[k].AclSize)) return ST_NO_MEMORY;
        acl_snap[k].resize(acl_hdr[k].AclSize);
        if (!tt_peek_copy(acl_snap[k].data(), p, acl_hdr[k].AclSize)) return ST_ACCESS_VIOLATION;
        memcpy(acl_snap[k].data(), &acl_hdr[k], sizeof(ACL_));
    }
    sid_buf sid_snap[2] = {}; /* 0=Owner, 1=Group */
    BYTE sid_hdr[2][2] = {};
    for (int i = 0; i < 2; i++) {
        const BYTE *p = parts[i];
        if (!p && !part_oob[i]) continue;
        if ((uintptr_t)p & 3u) return ST_DATATYPE_MISALIGNMENT;
        if (part_oob[i]) return ST_ACCESS_VIOLATION;
        if (!tt_probe_read_range(p, 8, &pst)) return (NTSTATUS_)pst;
        if (!tt_peek_copy(sid_hdr[i], p, sizeof sid_hdr[i])) return ST_ACCESS_VIOLATION;
        if (sid_hdr[i][1] <= 15u) {
            size_t slen = 8u + 4u * (size_t)sid_hdr[i][1];
            if (!tt_probe_read_range(p, slen, &pst)) return (NTSTATUS_)pst;
            if (!tt_peek_copy(sid_snap[i].b, p, slen)) return ST_ACCESS_VIOLATION;
            memcpy(sid_snap[i].b, sid_hdr[i], sizeof sid_hdr[i]);
        }
    }

    for (int k = 0; k < 2; k++) {
        if (acl_snap[k].empty()) continue;
        if ((acl_hdr[k].AclSize & 3u) || !tt_sec::acl_ok((const ACL_ *)acl_snap[k].data(), acl_hdr[k]))
            return ST_INVALID_ACL;
    }
    for (int i = 0; i < 2; i++) {
        if (!parts[i]) continue;
        if (sid_hdr[i][0] != 1u || sid_hdr[i][1] > 15u) return ST_INVALID_SID;
    }

    /* Enforce SeRelabelPrivilege if caller stamps a SACL mandatory label above caller IL. */
    if ((ctrl & 0x0010u) && !acl_snap[1].empty()) {
        const ACL_ *s = (const ACL_ *)acl_snap[1].data();
        const BYTE *p = (const BYTE *)(s + 1), *lim = (const BYTE *)s + s->AclSize;
        DWORD max_lbl = 0;
        bool has_lbl = false;
        for (WORD i = 0; i < s->AceCount; i++) {
            if ((size_t)(lim - p) < 4u) break;
            WORD sz = tt_rd16_le(p + 2);
            if (sz < 4u || (size_t)sz > (size_t)(lim - p)) break;
            if (p[0] == 0x11 && !(p[1] & 0x08) && sz >= 20u && p[9] >= 1 && (size_t)sz >= 16u + 4u * (size_t)p[9]) {
                DWORD lbl = tt_rd32_le(p + 8 + 8 + 4 * (p[9] - 1));
                if (!has_lbl || lbl > max_lbl) { max_lbl = lbl; has_lbl = true; }
            }
            p += sz;
        }
        if (has_lbl) {
            TokRef eff((HANDLE)(LONG_PTR)-6);
            DWORD caller_il = 0;
            bool relabel = false;
            if (eff) {
                if (!(token_type_imp(eff.t) && ((eff.t->kind & 0xFFu) < 2u || (eff.t->kind & IMP_ANONYMOUS)))) {
                    relabel = token_priv_enabled(eff.t, 32 /* SeRelabelPrivilege */);
                }
                caller_il = wnf_token_il(eff.t);
            }
            if (max_lbl > caller_il && !relabel)
                return ST_PRIVILEGE_NOT_HELD;
        }
    }

    sd_view v = {};
    v.ctrl = (WORD)(ctrl & (0x0004u | 0x0010u | 0x0400u | 0x0800u | 0x1000u | 0x2000u));
    sid_buf def_owner = {}, def_group = {};
    if (!parts[0] || !parts[1]) {
        TokRef t((HANDLE)(LONG_PTR)-6);
        if (t) {
            tt::SysvScopedLock l(t->lock);
            if (!parts[0]) def_owner = token_owner_sid(t.t);
            if (!parts[1]) def_group = t->group;
        } else {
            if (!parts[0]) def_owner = user_sid();
            if (!parts[1]) def_group = none_group_sid();
        }
    }
    v.part[0] = parts[0] ? sid_snap[0].b : def_owner.b;
    v.part[1] = parts[1] ? sid_snap[1].b : def_group.b;
    if (ctrl & 0x0010u) {
        v.part[2] = acl_snap[1].empty() ? nullptr : acl_snap[1].data();
        v.ctrl |= 0x0010u;
    }
    std::vector<BYTE> mapped_dacl;
    eff_dacl def_dacl;
    if (ctrl & 0x0004u) {
        if (!acl_snap[0].empty()) {
            tt_sec::acl_overflow = false;
            mapped_dacl = tt_sec::mapped_acl((const ACL_ *)acl_snap[0].data(), &kWnfMap);
            if (tt_sec::acl_overflow) return ST_INVALID_ACL;
            v.part[3] = mapped_dacl.data();
        } else {
            v.part[3] = nullptr;
        }
        v.ctrl |= 0x0004u;
    } else {
        def_dacl = tt_sec::default_dacl(&kWnfMap);
        v.part[3] = def_dacl.null ? nullptr : def_dacl.acl.data();
        v.ctrl |= 0x0004u;
    }
    sd_out = tt_sec::build_sd(v, 0xFu);
    if (sd_out.size() < 20u) return ST_NO_MEMORY;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_NtCreateWnfStateName(uint64_t *state_out, ULONG name_lifetime_arg, ULONG data_scope,
                                                BOOLEAN persist_data, const void *type_id, ULONG max_state_size,
                                                const void *security_descriptor)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(state_out, sizeof(uint64_t), &pst)) return (NTSTATUS_)pst;
    uint8_t staged_type[16];
    if (type_id && (!tt_probe_read_range(type_id, 16, &pst) || !tt_peek_copy(staged_type, type_id, 16)))
        return pst ? (NTSTATUS_)pst : ST_ACCESS_VIOLATION;
    std::vector<BYTE> sd_buf;
    if (NTSTATUS_ sdst = wnf_capture_sd(security_descriptor, sd_buf)) return sdst;
    /* WnfWellKnownStateName (0) cannot be created from user mode; valid are 1=Permanent, 2=Persistent, 3=Temporary.
     * Win11 rejects WnfTemporaryStateName (3) combined with WnfDataScopeProcess (3) with STATUS_INVALID_PARAMETER. */
    if (name_lifetime_arg < 1 || name_lifetime_arg > 3) return ST_INVALID_PARAMETER;
    if (data_scope > 5 /* WnfDataScopePhysicalMachine */) return ST_INVALID_PARAMETER;
    if (name_lifetime_arg == 3 /* WnfTemporaryStateName */ && data_scope == 3 /* WnfDataScopeProcess */)
        return ST_INVALID_PARAMETER;
    if (persist_data && name_lifetime_arg == 3 /* WnfTemporaryStateName */) return ST_INVALID_PARAMETER;
    if (max_state_size > 4096u /* WNF_MAXIMUM_DATA_SIZE */) return ST_INVALID_PARAMETER;

    uint64_t encoded = 0;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        auto &stmap = wnf_states();
        if (!tt::try_hash_insert_probe(stmap, sd_buf.size())) return ST_NO_MEMORY;
        uint64_t seq = wnf_next_seq++;
        uint64_t raw = 1ull /* Version=1 */
                     | ((uint64_t)(name_lifetime_arg & 3u) << 4)
                     | ((uint64_t)(data_scope & 0xFu) << 6)
                     | ((uint64_t)(persist_data ? 1u : 0u) << 10)
                     | ((seq & 0x1FFFFFFFFFFFFFull) << 11);
        encoded = raw ^ WNF_NAME_XOR_KEY;
        wnf_state_entry e;
        e.name = encoded;
        e.lifetime = name_lifetime_arg;
        e.scope = data_scope;
        e.max_size = max_state_size ? max_state_size : 4096u;
        e.sd = std::move(sd_buf);
        if (type_id) {
            e.has_type = true;
            memcpy(e.type_id, staged_type, 16);
        }
        stmap.emplace(encoded, std::move(e));
    }
    return tt_poke_copy(state_out, &encoded, sizeof encoded) ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS_ tt_NtDeleteWnfStateData(const uint64_t *state, const void *explicit_scope)
{
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (explicit_scope && !tt_probe_read_range(explicit_scope, sizeof(ULONG), &pst)) return (NTSTATUS_)pst;
    if (!wnf_state_name_valid((uint64_t)state_val)) return ST_INVALID_PARAMETER;
    if ((uint64_t)state_val == WNF_SHEL_FOREGROUND || name_lifetime((uint64_t)state_val) == 0) return ST_ACCESS_DENIED;
    tt_object *ev_to_signal = nullptr;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        auto &stmap = wnf_states();
        auto it = stmap.find((uint64_t)state_val);
        if (it == stmap.end()) return ST_OBJECT_NAME_NOT_FOUND;
        if (!wnf_check_access(it->second.sd, WNF_ACCESS_WRITE_)) return ST_ACCESS_DENIED;
        if (!it->second.data.empty()) {
            it->second.data.clear();
            it->second.stamp++;
            if (it->second.stamp == 0) it->second.stamp = 1;
            bool any_sub = false;
            for (wnf_ksub &ks : wnf_ksubs()) {
                if (ks.state == it->second.name) {
                    ks.pending = true;
                    any_sub = true;
                }
            }
            if (any_sub) wnf_signal_notify_locked(&ev_to_signal);
        }
    }
    if (ev_to_signal) {
        tt_event_set(ev_to_signal);
        tt_object_release(ev_to_signal);
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_NtDeleteWnfStateName(const uint64_t *state)
{
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (!wnf_state_name_valid((uint64_t)state_val)) return ST_INVALID_PARAMETER;
    if ((uint64_t)state_val == WNF_SHEL_FOREGROUND || name_lifetime((uint64_t)state_val) == 0) return ST_ACCESS_DENIED;
    tt::SysvScopedLock lk(wnf_store_lock);
    auto &stmap = wnf_states();
    auto it = stmap.find((uint64_t)state_val);
    if (it == stmap.end()) return ST_OBJECT_NAME_NOT_FOUND;
    if (!wnf_check_access(it->second.sd, WNF_ACCESS_DELETE_)) return ST_ACCESS_DENIED;
    stmap.erase(it);
    std::erase_if(wnf_ksubs(), [&](const wnf_ksub &k) { return k.state == (uint64_t)state_val; });
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_NtSubscribeWnfStateChange(const uint64_t *state, ULONG change_stamp,
                                                     ULONG event_mask, uint64_t *sub_id_out)
{
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (sub_id_out && !tt_probe_write_range(sub_id_out, sizeof(uint64_t), &pst)) return (NTSTATUS_)pst;
    if (!event_mask || !wnf_state_name_valid((uint64_t)state_val)) return ST_INVALID_PARAMETER;
    uint64_t sname = (uint64_t)state_val;
    uint64_t sid = 0;
    tt_object *ev_to_signal = nullptr;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        uint32_t cur_stamp = 0;
        if (sname == WNF_SHEL_FOREGROUND) {
            uint32_t pid = 0;
            foreground(&cur_stamp, &pid);
        } else {
            auto &stmap = wnf_states();
            auto it = stmap.find(sname);
            if (it == stmap.end()) return ST_OBJECT_NAME_NOT_FOUND;
            if (!wnf_check_access(it->second.sd, WNF_ACCESS_READ_)) return ST_ACCESS_DENIED;
            cur_stamp = it->second.stamp;
        }
        auto &ks = wnf_ksubs();
        bool found = false;
        for (wnf_ksub &k : ks) {
            if (k.state == sname) {
                k.event_mask |= event_mask;
                k.seen_stamp = change_stamp;
                if (cur_stamp != change_stamp) k.pending = true;
                sid = k.id;
                found = true;
                if (k.pending) wnf_signal_notify_locked(&ev_to_signal);
                break;
            }
        }
        if (!found) {
            if (!tt::try_vec_grow(ks, ks.size() + 1)) return ST_NO_MEMORY;
            sid = wnf_next_sub_id++;
            bool pend = (cur_stamp != 0 && cur_stamp != change_stamp);
            ks.push_back({ sid, sname, change_stamp, event_mask, pend });
            if (pend) wnf_signal_notify_locked(&ev_to_signal);
        }
    }
    bool poked = !sub_id_out || tt_poke_copy(sub_id_out, &sid, sizeof sid);
    if (ev_to_signal) {
        if (poked) tt_event_set(ev_to_signal);
        tt_object_release(ev_to_signal);
    }
    return poked ? ST_SUCCESS : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS_ tt_NtUnsubscribeWnfStateChange(const uint64_t *state)
{
    NTSTATUS pst = 0;
    int64_t state_val = 0;
    if (!tt_probe_read_i64((const LONGLONG *)state, &state_val, &pst)) return (NTSTATUS_)pst;
    if (!wnf_state_name_valid((uint64_t)state_val)) return ST_INVALID_PARAMETER;
    uint64_t sname = (uint64_t)state_val;
    tt::ScopedLock lk(wnf_store_lock);
    const size_t removed = std::erase_if(wnf_ksubs(), [&](const wnf_ksub &k) { return k.state == sname; });
    return removed ? ST_SUCCESS : ST_OBJECT_NAME_NOT_FOUND;
}

static WINAPI NTSTATUS_ tt_NtGetCompleteWnfStateSubscription(const uint64_t *old_state, const uint64_t *old_sub_id,
                                                             ULONG old_event_mask, ULONG old_status,
                                                             void *delivery_buf, ULONG buf_size)
{
    (void)old_event_mask; (void)old_status;
    NTSTATUS pst = 0;
    int64_t old_sv = 0, old_id = 0;
    if (old_state && !tt_probe_read_i64((const LONGLONG *)old_state, &old_sv, &pst)) return (NTSTATUS_)pst;
    if (old_sub_id && !tt_probe_read_i64((const LONGLONG *)old_sub_id, &old_id, &pst)) return (NTSTATUS_)pst;
    if (!delivery_buf) return ST_ACCESS_VIOLATION;
    if (buf_size && !tt_probe_write_range(delivery_buf, buf_size, &pst)) return (NTSTATUS_)pst;
    if (buf_size < sizeof(WNF_DELIVERY_DESCRIPTOR_)) return ST_BUFFER_TOO_SMALL;

    WNF_DELIVERY_DESCRIPTOR_ desc = {};
    std::vector<uint8_t> staged_payload;
    bool found = false, too_small = false;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        auto &ks = wnf_ksubs();
        for (wnf_ksub &k : ks) {
            if (!k.pending) continue;
            desc = {};
            desc.SubscriptionId = k.id;
            desc.StateName = k.state;
            desc.EventMask = k.event_mask;
            desc.StateDataOffset = (ULONG)sizeof(WNF_DELIVERY_DESCRIPTOR_);
            uint32_t fg_pid = 0;
            const uint8_t *payload = nullptr;
            ULONG payload_sz = 0;
            if (k.state == WNF_SHEL_FOREGROUND) {
                uint32_t fg_st = 0;
                foreground(&fg_st, &fg_pid);
                desc.ChangeStamp = fg_st;
                if (fg_st) {
                    payload = (const uint8_t *)&fg_pid;
                    payload_sz = sizeof fg_pid;
                }
            } else {
                auto it = wnf_states().find(k.state);
                if (it == wnf_states().end()) { k.pending = false; continue; }
                desc.ChangeStamp = it->second.stamp;
                if (it->second.has_type) memcpy(desc.TypeId, it->second.type_id, 16);
                payload_sz = (ULONG)it->second.data.size();
                payload = payload_sz ? it->second.data.data() : nullptr;
            }
            desc.StateDataSize = payload_sz;
            found = true;
            if (buf_size < sizeof(WNF_DELIVERY_DESCRIPTOR_) + payload_sz) {
                too_small = true;
                break;
            }
            if (payload_sz && payload) {
                if (!tt::try_alloc_probe(payload_sz)) return ST_NO_MEMORY;
                staged_payload.assign(payload, payload + payload_sz);
            }
            k.seen_stamp = desc.ChangeStamp;
            k.pending = false;
            break;
        }
    }
    if (!found) return ST_NO_MORE_ENTRIES;
    if (!tt_poke_copy(delivery_buf, &desc, sizeof desc)) return ST_ACCESS_VIOLATION;
    if (too_small) return ST_BUFFER_TOO_SMALL;
    if (!staged_payload.empty() &&
        !tt_poke_copy((uint8_t *)delivery_buf + sizeof(WNF_DELIVERY_DESCRIPTOR_), staged_payload.data(), staged_payload.size()))
        return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS_ tt_NtSetWnfProcessNotificationEvent(HANDLE h)
{
    if (wnf_is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc = 0;
    tt::Ref ev = tt_ref_rights(h, 0, &acc);
    if (!ev) return ST_INVALID_HANDLE;
    if (ev->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x2u /* EVENT_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    tt_object *old = nullptr;
    tt_object *to_sig = nullptr;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        old = wnf_notify_event;
        wnf_notify_event = ev.release();
        for (const wnf_ksub &k : wnf_ksubs()) {
            if (k.pending) {
                to_sig = wnf_notify_event;
                __atomic_add_fetch(&to_sig->refs, 1, __ATOMIC_ACQ_REL);
                break;
            }
        }
    }
    if (old) tt_object_release(old);
    if (to_sig) {
        tt_event_set(to_sig);
        tt_object_release(to_sig);
    }
    return ST_SUCCESS;
}

/* Unified WNF store bridges for Rtl*WnfStateData* in ntdll_proc_rtl.cpp */
NTSTATUS tt_wnf_rtl_publish(uint64_t state_name, const void *type_id, const void *buf,
                            ULONG len, const void *scope, bool check_stamp, ULONG match_stamp)
{
    (void)scope;
    NTSTATUS pst = 0;
    if (len && (!buf || !tt_probe_read_range(buf, len, &pst))) return pst ? pst : (NTSTATUS)ST_INVALID_PARAMETER;
    if (len > 4096u) return (NTSTATUS)ST_BUFFER_TOO_SMALL;
    uint8_t staged_small[512];
    std::unique_ptr<uint8_t[]> staged_heap;
    uint8_t *staged = staged_small;
    if (len > sizeof staged_small) {
        staged_heap.reset(new (std::nothrow) uint8_t[len]);
        if (!staged_heap) return (NTSTATUS)ST_NO_MEMORY;
        staged = staged_heap.get();
    }
    if (len && !tt_peek_copy(staged, buf, len)) return (NTSTATUS)ST_ACCESS_VIOLATION;
    uint8_t staged_type[16];
    if (type_id && (!tt_probe_read_range(type_id, 16, &pst) || !tt_peek_copy(staged_type, type_id, 16)))
        return pst ? pst : (NTSTATUS)ST_ACCESS_VIOLATION;
    tt_object *ev_to_signal = nullptr;
    {
        tt::SysvScopedLock lk(wnf_store_lock);
        auto &stmap = wnf_states();
        auto it = stmap.find(state_name);
        if (it == stmap.end()) {
            if (check_stamp && 0u != match_stamp) return (NTSTATUS)ST_UNSUCCESSFUL;
            wnf_state_entry e{};
            if (len && !tt::try_vec_grow(e.data, len)) return (NTSTATUS)ST_NO_MEMORY;
            if (!tt::try_hash_insert_probe(stmap)) return (NTSTATUS)ST_NO_MEMORY;
            e.name = state_name;
            e.max_size = 4096u;
            if (type_id) { e.has_type = true; memcpy(e.type_id, staged_type, 16); }
            it = stmap.emplace(state_name, std::move(e)).first;
        } else {
            if (!wnf_check_access(it->second.sd, WNF_ACCESS_WRITE_)) return (NTSTATUS)ST_ACCESS_DENIED;
            if (check_stamp && it->second.stamp != match_stamp) return (NTSTATUS)ST_UNSUCCESSFUL;
            if (len > it->second.max_size) return (NTSTATUS)ST_INVALID_PARAMETER;
            if (it->second.has_type && type_id && memcmp(it->second.type_id, staged_type, 16) != 0)
                return (NTSTATUS)ST_INVALID_PARAMETER;
            if (len > it->second.data.capacity()) {
                if (!tt::try_vec_grow(it->second.data, len)) return (NTSTATUS)ST_NO_MEMORY;
            }
        }
        wnf_state_entry &e = it->second;
        e.data.assign(staged, staged + len);
        e.stamp++;
        if (e.stamp == 0) e.stamp = 1;
        bool any_sub = false;
        for (wnf_ksub &ks : wnf_ksubs()) {
            if (ks.state == state_name) { ks.pending = true; any_sub = true; }
        }
        if (any_sub) wnf_signal_notify_locked(&ev_to_signal);
    }
    if (ev_to_signal) {
        tt_event_set(ev_to_signal);
        tt_object_release(ev_to_signal);
    }
    return (NTSTATUS)ST_SUCCESS;
}

NTSTATUS tt_wnf_rtl_query(ULONG *stamp_out, uint64_t state_name, void *cb, void *ctx,
                          const void *type_id, const void *scope)
{
    (void)scope;
    NTSTATUS pst = 0;
    if (stamp_out && !tt_probe_write_range(stamp_out, sizeof *stamp_out, &pst)) return pst;
    if (cb && !tt_code_callable(cb)) return (NTSTATUS)ST_INVALID_PARAMETER;
    ULONG st_val = 0;
    tt::BoxVec<uint8_t> staged;
    if (!staged.v) return (NTSTATUS)ST_NO_MEMORY;
    if (state_name == WNF_SHEL_FOREGROUND) {
        uint32_t fg_st = 0, pid = 0;
        foreground(&fg_st, &pid);
        st_val = fg_st;
        if (cb && fg_st) {
            if (!tt::try_alloc_probe(sizeof pid)) return (NTSTATUS)ST_NO_MEMORY;
            staged.v->resize(sizeof pid);
            memcpy(staged.v->data(), &pid, sizeof pid);
        }
    } else {
        tt::SysvScopedLock lk(wnf_store_lock);
        auto &stmap = wnf_states();
        auto it = stmap.find(state_name);
        if (it != stmap.end()) {
            if (!wnf_check_access(it->second.sd, WNF_ACCESS_READ_)) return (NTSTATUS)ST_ACCESS_DENIED;
            st_val = it->second.stamp;
            if (cb && !it->second.data.empty()) {
                if (!tt::try_alloc_probe(it->second.data.size())) return (NTSTATUS)ST_NO_MEMORY;
                *staged.v = it->second.data;
            }
        }
    }
    if (stamp_out && !tt_poke_copy(stamp_out, &st_val, sizeof st_val)) return (NTSTATUS)ST_ACCESS_VIOLATION;
    if (cb) {
        tt::AppCall app;
        return (NTSTATUS)((wnf_callback)cb)(state_name, st_val, type_id, ctx,
                                            staged.v->empty() ? nullptr : staged.v->data(), (ULONG)staged.v->size());
    }
    return (NTSTATUS)ST_SUCCESS;
}

/* test hook (TITANIA_TEST_HOOKS=1, test_small_batch1_1440.exe wnf): what a process does with the session's table first */
static WINAPI void tt_TitaniaWnfAdoptTest(void *pg, DWORD cookie)
{
    if (!pg) return;
    adopt_page((page *)pg, cookie);
}

TT_EXPORTS("ntdll", wnf, TT_X(TitaniaWnfAdoptTest),
           TT_X(NtQueryWnfStateData), { "ZwQueryWnfStateData", (void *)tt_NtQueryWnfStateData },
           TT_X(NtQueryWnfStateNameInformation), { "ZwQueryWnfStateNameInformation", (void *)tt_NtQueryWnfStateNameInformation },
           TT_X(NtUpdateWnfStateData), { "ZwUpdateWnfStateData", (void *)tt_NtUpdateWnfStateData },
           TT_X(NtCreateWnfStateName), { "ZwCreateWnfStateName", (void *)tt_NtCreateWnfStateName },
           TT_X(NtDeleteWnfStateData), { "ZwDeleteWnfStateData", (void *)tt_NtDeleteWnfStateData },
           TT_X(NtDeleteWnfStateName), { "ZwDeleteWnfStateName", (void *)tt_NtDeleteWnfStateName },
           TT_X(NtGetCompleteWnfStateSubscription), { "ZwGetCompleteWnfStateSubscription", (void *)tt_NtGetCompleteWnfStateSubscription },
           TT_X(NtSetWnfProcessNotificationEvent), { "ZwSetWnfProcessNotificationEvent", (void *)tt_NtSetWnfProcessNotificationEvent },
           TT_X(NtSubscribeWnfStateChange), { "ZwSubscribeWnfStateChange", (void *)tt_NtSubscribeWnfStateChange },
           TT_X(NtUnsubscribeWnfStateChange), { "ZwUnsubscribeWnfStateChange", (void *)tt_NtUnsubscribeWnfStateChange },
           TT_X(RtlSubscribeWnfStateChangeNotification), TT_X(RtlUnsubscribeWnfNotificationWaitForCompletion),
           TT_X(RtlUnsubscribeWnfStateChangeNotification))

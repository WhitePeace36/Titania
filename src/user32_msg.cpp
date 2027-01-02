/* user32_msg.cpp: SendMessage, PostMessage, timers, PeekMessage/GetMessage, MsgWaitForMultipleObjects, DispatchMessage (split from user32.cpp) */
#include "user32_internal.h"
#include "frame_trace.h"
#include "util/muldiv64.h"
#include "proclist.h"
#include "util/rwlock.h"
#include "util/k32_alloc.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/guest_probe.h"
#include "util/take_msg.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/retire_drain.h"
#include "util/sysv_lock.h"
#include "util/win_id.h"
#include <linux/futex.h>
#include <sys/syscall.h>
#include <time.h>
#include <list>
#include <new>
#include <unordered_map>
#define TT_NOSP __attribute__((no_stack_protector))
extern void tt_user_ensure_gui_thread(void);   /* user32.cpp */

struct tt_paint_dirty {
    std::list<tt_window *> list;
    std::unordered_map<tt_window *, std::list<tt_window *>::iterator> idx;
};

struct timer_key {
    HWND hwnd;
    UINT_PTR id;
    bool sys;
    bool operator==(const timer_key &o) const { return hwnd == o.hwnd && id == o.id && sys == o.sys; }
};
struct timer_key_hash {
    size_t operator()(const timer_key &k) const noexcept
    {
        uint64_t h = (uint64_t)(uintptr_t)k.hwnd * 0x9E3779B97F4A7C15ull;
        h ^= (uint64_t)k.id + 0x9E3779B97F4A7C15ull + (h << 6) + (h >> 2);
        return (size_t)(h ^ (k.sys ? 1ull : 0ull));
    }
};
struct tt_timer_store {
    std::vector<tt_timer *> heap;
    std::unordered_map<timer_key, tt_timer *, timer_key_hash> by_key;
    std::unordered_map<HWND, tt_timer *> by_hwnd;
    std::unordered_map<void *, uint32_t> proc_refs;
    uint32_t sets;   /* SetTimer calls (tt_timer.set_no) */
};

extern "C" WINAPI uint64_t tt_tick_fast_ms(void);
static WINAPI __attribute__((noinline)) DWORD msg_wait_slow(DWORD n, const HANDLE *hs, DWORD ms, DWORD mask, DWORD flags);

static void heap_sift_up(std::vector<tt_timer *> &h, uint32_t i)
{
    tt_timer *t = h[i];
    while (i > 0) {
        uint32_t p = (i - 1u) >> 1;
        if (h[p]->due <= t->due) break;
        h[i] = h[p];
        h[i]->heap_idx = i;
        i = p;
    }
    h[i] = t;
    t->heap_idx = i;
}
static void heap_sift_down(std::vector<tt_timer *> &h, uint32_t i)
{
    uint32_t n = (uint32_t)h.size();
    tt_timer *t = h[i];
    for (;;) {
        uint32_t l = (i << 1) + 1u;
        if (l >= n) break;
        uint32_t r = l + 1u;
        uint32_t best = (r < n && h[r]->due < h[l]->due) ? r : l;
        if (t->due <= h[best]->due) break;
        h[i] = h[best];
        h[i]->heap_idx = i;
        i = best;
    }
    h[i] = t;
    t->heap_idx = i;
}
static inline void heap_update(std::vector<tt_timer *> &h, uint32_t i, uint64_t old_due)
{
    if (h[i]->due < old_due) heap_sift_up(h, i);
    else if (h[i]->due > old_due) heap_sift_down(h, i);
}
static void heap_remove(std::vector<tt_timer *> &h, uint32_t i)
{
    uint32_t last = (uint32_t)h.size() - 1u;
    if (i != last) {
        uint64_t old_due = h[i]->due;
        tt_timer *moved = h[last];
        h[i] = moved;
        moved->heap_idx = i;
        h.pop_back();
        heap_update(h, i, old_due);
    } else {
        h.pop_back();
    }
}
static void timer_hwnd_link(tt_timer_store *ts, tt_timer *t)
{
    if (!t->hwnd) return;
    tt_timer *&head = ts->by_hwnd[t->hwnd];
    t->hwnd_prev = nullptr;
    t->hwnd_next = head;
    if (head) head->hwnd_prev = t;
    head = t;
}
static void timer_hwnd_unlink(tt_timer_store *ts, tt_timer *t)
{
    if (!t->hwnd) return;
    if (t->hwnd_prev) t->hwnd_prev->hwnd_next = t->hwnd_next;
    else {
        auto it = ts->by_hwnd.find(t->hwnd);
        if (it != ts->by_hwnd.end()) {
            if (t->hwnd_next) it->second = t->hwnd_next;
            else ts->by_hwnd.erase(it);
        }
    }
    if (t->hwnd_next) t->hwnd_next->hwnd_prev = t->hwnd_prev;
    t->hwnd_prev = t->hwnd_next = nullptr;
}
static void timer_proc_inc(tt_timer_store *ts, void *proc)
{
    if (proc) ts->proc_refs[proc]++;
}
static void timer_proc_dec(tt_timer_store *ts, void *proc)
{
    if (!proc) return;
    auto it = ts->proc_refs.find(proc);
    if (it != ts->proc_refs.end() && --it->second == 0) ts->proc_refs.erase(it);
}
void tt_user32::paint_dirty_set(struct tt_msgq *q, tt_window *w, bool dirty)
{
    msgq_lock(q);
    tt_paint_dirty *pd = q->paint_dirty;
    if (dirty) {
        if (!pd) {
            pd = new (std::nothrow) tt_paint_dirty();
            if (!pd) { msgq_unlock(q); return; }
            __atomic_store_n(&q->paint_dirty, pd, __ATOMIC_RELEASE);
        }
        auto it = pd->idx.find(w);
        if (it == pd->idx.end()) {
            pd->list.push_back(w);
            pd->idx.emplace(w, std::prev(pd->list.end()));
        }
    } else if (pd) {
        auto it = pd->idx.find(w);
        if (it != pd->idx.end()) {
            pd->list.erase(it->second);
            pd->idx.erase(it);
        }
    }
    msgq_unlock(q);
}
void tt_user32::msgq_aux_free(struct tt_msgq *q)
{
    if (q->timer_store) {
        for (tt_timer *t : q->timer_store->heap) free(t);
        delete q->timer_store;
        q->timer_store = nullptr;
    }
    if (q->paint_dirty) {
        delete q->paint_dirty;
        q->paint_dirty = nullptr;
    }
}

/* ------------------------------------------------------------------ messages */

/* HWND_BROADCAST (0xFFFF) and HWND_TOPMOST (-1): every top-level window of the session (other processes'
 * too, as on Windows). Private WM_USER..0xBFFF messages are never broadcast. */
static inline bool is_broadcast_hwnd(HWND h) { return h == (HWND)(LONG_PTR)0xFFFF || h == (HWND)(LONG_PTR)-1; }
static inline bool is_broadcast_msg(UINT m) { return m < 0x0400u || m >= 0xC000u; }
static void broadcast_local_targets(std::vector<HWND> &list)
{
    pthread_mutex_lock(&win_lock);
    sorted_children(NULL, list);
    FOR_WINDOWS(c) {
        if (!__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) && !c->message_only && c->parent && (c->style & WS_POPUP)) {
            if (!tt::try_vec_grow(list, list.size() + 1)) break;
            list.push_back(c->hwnd);
        }
    }
    pthread_mutex_unlock(&win_lock);
}
static WINAPI __attribute__((noinline, cold)) void broadcast_send(UINT m, WPARAM w, LPARAM l, uint8_t from, UINT flags, UINT timeout)
{
    if (!is_broadcast_msg(m)) return;
    tt::BoxVec<HWND> list;
    if (!list.v) return;
    broadcast_local_targets(*list.v);
    foreign_toplevels(*list.v);
    LRESULT r;
    for (HWND h : *list.v) send_message_ex(h, m, w, l, from, flags, timeout, &r);
}
/* 0 with the error of a message that is refused for its number or, below WM_USER, for its pointer */
static WINAPI __attribute__((noinline, cold)) BOOL refuse_message(UINT m)
{
    tt_set_last_error(m > MSG_LAST ? ERROR_INVALID_PARAMETER : 1159 /* ERROR_MESSAGE_SYNC_ONLY */);
    return FALSE;
}
WINAPI TT_NOSP __attribute__((noinline)) LRESULT tt_user32::call_wndproc_hooked_kernel(tt_window *w, UINT m, WPARAM wp, LPARAM lp, uint8_t from, int slot)
{
    tt::KernelCallback kernel;
    return call_wndproc_hooked(w, m, wp, lp, from, slot, true);
}
static WINAPI TT_NOSP __attribute__((noinline)) LRESULT send_api_hooked_kernel(HWND h, UINT m, WPARAM w, LPARAM l, uint8_t from)
{
    tt::KernelCallback kernel;
    return send_message_from(h, m, w, l, from);
}
static inline LRESULT send_api(HWND h, UINT m, WPARAM w, LPARAM l, uint8_t from)
{
    if (__builtin_expect(m > MSG_LAST, 0)) return refuse_message(m);
    if (__builtin_expect(is_broadcast_hwnd(h), 0)) { broadcast_send(m, w, l, from, 0, XM_NO_TIMEOUT); return 1; }
    if (__builtin_expect(sent_hooked(), 0)) return send_api_hooked_kernel(h, m, w, l, from);
    return send_message_from(h, m, w, l, from);
}
/* SendMessageA/W: the parameters translated for the window procedure's kind (bug: A was W) */
WINAPI TT_NOSP LRESULT tt_user32::tt_SendMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { return send_api(h, m, w, l, 2); }
static WINAPI TT_NOSP LRESULT tt_SendMessageA(HWND h, UINT m, WPARAM w, LPARAM l) { return send_api(h, m, w, l, 1); }
/* SendMessageTimeout: the timeout and SMTO_ABORTIFHUNG / SMTO_BLOCK / SMTO_NOTIMEOUTIFNOTHUNG count for
 * other threads' and other processes' windows (bug: ignored, a hung receiver hung the caller, and the
 * result was always TRUE). 0 with ERROR_TIMEOUT when it times out or the receiver is hung; *r untouched
 * then. HWND_BROADCAST: every top-level window, each with the timeout; TRUE. */
static WINAPI __attribute__((noinline)) BOOL smto_slow(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r, uint8_t from)
{
    LRESULT x;
    /* Win11: uTimeout == 0 means infinite; negative signed 32-bit values (>= 0x80000000) time out immediately. */
    UINT eff_t = (t == 0) ? XM_NO_TIMEOUT : ((int32_t)t < 0) ? 0u : t;
    if (is_broadcast_hwnd(h)) { broadcast_send(m, w, l, from, f, eff_t); if (r) *r = 0; return TRUE; }
    bool sent_ok;
    { tt::KernelCallback kernel; sent_ok = send_message_ex(h, m, w, l, from ? from : 2, f, eff_t, &x); }
    if (!sent_ok) {
        if (r && tt_get_last_error() == ERROR_INVALID_WINDOW_HANDLE) *r = 0;
        return FALSE;
    }
    if (r) *r = (DWORD_PTR)x;
    return TRUE;
}
static WINAPI TT_NOSP BOOL smto(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r, uint8_t from)
{
    if (__builtin_expect(m > MSG_LAST, 0)) return FALSE;   /* no error set (recorded, question 261) */
    if (__builtin_expect((f & ~(SMTO_BLOCK_ | SMTO_ABORTIFHUNG_ | SMTO_NOTIMEOUTIFNOTHUNG_ | SMTO_ERRORONEXIT_)) != 0, 0)) return FALSE;
    NTSTATUS pst = 0;
    if (r && __builtin_expect(!tt_probe_write_range(r, sizeof *r, &pst), 0)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (__builtin_expect(!is_broadcast_hwnd(h) && !sent_hooked(), 1)) {
        tt_window *win = tt_window_get(h);
        tt_thread *me = tt_thread_has_teb_ms() ? tt_current() : nullptr;
        if (__builtin_expect(win != nullptr && me != nullptr && win->thread == me, 1)) {
            LRESULT x;
            { tt::KernelCallback kernel; x = send_message_from(h, m, w, l, from ? from : 2); }
            if (r) *r = (DWORD_PTR)x;
            return TRUE;
        }
    }
    return smto_slow(h, m, w, l, f, t, r, from);
}
static WINAPI TT_NOSP LRESULT tt_SendMessageTimeoutW(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r) { return smto(h, m, w, l, f, t, r, 2); }
/* waits until h (of process pid, 0: ours) is gone, at most until `deadline`; meanwhile others' SendMessage to this thread runs */
static bool wait_window_gone(HWND h, pid_t pid, uint64_t deadline)
{
    if (pid ? tt_xwin_owner(h, NULL) != pid : !tt_window_get(h)) return true;
    if (tt_monotonic_100ns() >= deadline) return false;
    tt_thread *me = tt_ensure_thread();
    uint64_t wait_100ns = 10000;   /* 1 ms -> 10 ms backoff for window destruction; sent messages wake immediately */
    tt::UnwindUndo on_unwind((void *)nullptr, [](void *n) { if (n) __atomic_sub_fetch((uint32_t *)n, 1, __ATOMIC_RELEASE); }, /*at_end=*/true);
    { tt::NoStop ns; __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST); on_unwind.held(&me->msg_waiting); }
    bool gone = false;
    for (;;) {
        if (pid ? tt_xwin_owner(h, NULL) != pid : !tt_window_get(h)) { gone = true; break; }
        uint64_t now = tt_monotonic_100ns();
        if (now >= deadline) break;
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        struct tt_msgq *q = my_queue();
        if (q && q != &dead_queue && __atomic_load_n(&q->sent, __ATOMIC_ACQUIRE)) { process_sent(q); continue; }
        uint64_t step = deadline - now;
        if (step > wait_100ns) step = wait_100ns;
        struct timespec ts = { (time_t)(step / 10000000ull), (long)((step % 10000000ull) * 100ull) };
        __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
        if (__atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
            tt_futex_wait(&me->wake_seq, seq, &ts);
        __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        if (wait_100ns < 100000) wait_100ns = wait_100ns * 2 > 100000 ? 100000 : wait_100ns * 2;
    }
    { tt::NoStop ns; on_unwind.end(); __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE); }
    return gone;
}
/* EndTask: WM_CLOSE, and with `force` a window that is still there afterwards goes anyway: the caller's own is destroyed,
 * another process is terminated. A window of another thread of this process cannot be forced (ERROR_ACCESS_DENIED). */
static WINAPI BOOL tt_EndTask(HWND h, BOOL shutdown, BOOL force)
{
    (void)shutdown;
    if (h == tt_GetDesktopWindow()) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    pid_t pid = tt_window_get(h) ? 0 : tt_xwin_owner(h, NULL);   /* 0: a window of this process */
    if (!pid && !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    uint64_t deadline = tt_monotonic_100ns() + 50000000ull;   /* 5 s, Windows' hung-app time */
    bool answered = smto(h, 0x0010 /* WM_CLOSE */, 0, 0, 0x2 /* SMTO_ABORTIFHUNG */, 5000, NULL, 2);
    tt_window *w = tt_window_get(h);
    /* many programs only note WM_CLOSE and then save and close from their main loop: give them the rest of the time */
    bool wait = answered && !(w && w->thread == tt_ensure_thread());
    if (wait_window_gone(h, pid, wait ? deadline : 0)) return TRUE;
    if (!force) { tt_set_last_error(1460 /* ERROR_TIMEOUT */); return FALSE; }
    w = tt_window_get(h);
    if (w) {
        if (w->thread == tt_ensure_thread()) return tt_DestroyWindow(h);
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    static void *s_terminate = nullptr, *s_close = nullptr;
    auto terminate = (BOOL (WINAPI *)(HANDLE, UINT))tt_cached_builtin(&s_terminate, "kernel32", "TerminateProcess");
    auto close = (BOOL (WINAPI *)(HANDLE))tt_cached_builtin(&s_close, "kernel32", "CloseHandle");
    /* TKS-4: keep main's answer (integrity check + tt_spawn_open without cross-process DACL refusal until recorded) */
    extern bool tt_open_process_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights);
    extern HANDLE tt_spawn_open(DWORD pid);
    if (tt_process_scope((DWORD)pid) == TT_SCOPE_PREFIX) {
        DWORD rights = 0x0001u /* PROCESS_TERMINATE */ | TT_PROCESS_ACCESS_TRACKED;
        if (!tt_open_process_mic(pid, &rights, false, 0)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    HANDLE p = tt_spawn_open((DWORD)pid);
    if (!p) return FALSE;
    /* asked again with the process open: the id may have been reused since the window's owner was read */
    BOOL ok = tt_xwin_owner(h, NULL) != pid || terminate(p, 1);
    close(p);
    return ok;
}
static WINAPI TT_NOSP LRESULT tt_SendMessageTimeoutA(HWND h, UINT m, WPARAM w, LPARAM l, UINT f, UINT t, DWORD_PTR *r) { return smto(h, m, w, l, f, t, r, 1); }
/* a builtin control's SendMessage: untranslated, and from user mode, as in Windows' user32 and comctl32 */
LRESULT tt_send_raw(HWND h, UINT m, WPARAM w, LPARAM l)
{
    tt_window *win = tt_window_get(h);
    return win && win->thread == tt_ensure_thread() ? send_same_thread(win, m, w, l, 3) : send_message(h, m, w, l);
}
/* Windows' set of messages below WM_USER whose parameters point at memory (Wine: message_pointer_flags).
 * PostMessage and PostThreadMessage refuse them always, SendNotifyMessage and SendMessageCallback for other
 * threads and processes (ERROR_MESSAGE_SYNC_ONLY): the pointed-at data would be gone or in another process. Between processes,
 * SendMessage marshals them or refuses them (xm_kind): nothing known to carry a pointer goes raw (M2: the
 * list box, combo box, edit and scroll bar messages with a RECT, array or range went raw, and the
 * receiver's control wrote through the sender's address; the LB_/CB_/EM_ string messages could be posted).
 * WM_SETTINGCHANGE / WM_DEVMODECHANGE carry one only when lParam is set, WM_DEVICECHANGE only with 0x8000
 * in wParam (a DEV_BROADCAST_HDR). WM_USER and up (and WM_NOTIFY when sent) go as they are, as on Windows. */
static WINAPI bool pointer_message_winapi(UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case 0x0001: case 0x000C: case 0x000D: case 0x0024: case 0x002B: case 0x002C: case 0x002D: case 0x0039:   /* CREATE, SET/GETTEXT, GETMINMAXINFO, DRAW/MEASURE/DELETE/COMPAREITEM */
    case 0x0046: case 0x0047: case 0x004A: case 0x0053: case 0x007C: case 0x007D:                           /* WINDOWPOSCHANGING/ED, COPYDATA, HELP, STYLECHANGING/ED */
    case 0x0081: case 0x0083: case 0x0087:                                                                    /* NCCREATE, NCCALCSIZE, GETDLGCODE (a MSG) */
    case 0x00B0: case 0x00B2: case 0x00B3: case 0x00B4: case 0x00C2: case 0x00C4: case 0x00CB:                /* EM_GETSEL, GET/SETRECT(NP), REPLACESEL, GETLINE, SETTABSTOPS */
    case 0x00E3: case 0x00E9: case 0x00EA: case 0x00EB:                                                       /* SBM_GETRANGE, SET/GETSCROLLINFO, GETSCROLLBARINFO */
    case 0x0140: case 0x0143: case 0x0145: case 0x0148: case 0x014A: case 0x014C: case 0x014D: case 0x0152: case 0x0158:
        /* CB_GETEDITSEL, ADDSTRING, DIR, GETLBTEXT, INSERTSTRING, FINDSTRING, SELECTSTRING, GETDROPPEDCONTROLRECT, FINDSTRINGEXACT */
    case 0x0180: case 0x0181: case 0x0189: case 0x018C: case 0x018D: case 0x018F:                             /* LB_ADDSTRING, INSERTSTRING, GETTEXT, SELECTSTRING, DIR, FINDSTRING */
    case 0x0191: case 0x0192: case 0x0196: case 0x0198: case 0x01A2:                                          /* LB_GETSELITEMS, SETTABSTOPS, ADDFILE, GETITEMRECT, FINDSTRINGEXACT */
    case 0x0213: case 0x0214: case 0x0216:                                                                    /* NEXTMENU, SIZING, MOVING */
    case 0x0220: case 0x0229: case 0x022A: case 0x022B: case 0x022D: case 0x022E: case 0x022F:                /* MDICREATE, MDIGETACTIVE, DROPOBJECT, QUERYDROPOBJECT, DRAGLOOP/SELECT/MOVE */
    case 0x030C:                                                                                              /* ASKCBFORMATNAME */
        return true;
    case 0x001A: case 0x001B: return lp != 0;   /* WM_SETTINGCHANGE, WM_DEVMODECHANGE */
    case 0x0219: return (wp & 0x8000) != 0;     /* WM_DEVICECHANGE */
    }
    return false;
}
bool tt_user32::pointer_message(UINT m, WPARAM wp, LPARAM lp) { return m < 0x0400u && pointer_message_winapi(m, wp, lp); }
/* an operation on another process's window run by its thread (XM_CALL); false with the error set */
bool tt_user32::xcall(HWND h, uint32_t op, uint64_t wp, uint64_t lp, uint64_t a0, uint64_t a1, LRESULT *res, bool async)
{
    tt_xm_hdr req = {}, rep = {};
    req.op = XM_CALL; req.msg = op; req.wp = wp; req.lp = lp; req.arg[0] = a0; req.arg[1] = a1;
    std::vector<uint8_t> out;
    bool book = op == XC_CHILD_ADD || op == XC_CHILD_REMOVE;   /* the owner's connection thread answers these itself */
    if (!xm_call(h, &req, NULL, 0, &rep, &out, async ? 0x10000 : book ? SMTO_BLOCK_ : 0, book ? 5000 : XM_NO_TIMEOUT)) return false;
    if (res) *res = (LRESULT)rep.result;
    return true;
}

struct SentAsyncPool {
    static constexpr unsigned CAP = 64u;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    tt_sent *head = nullptr;
    unsigned cnt = 0;
    bool dead = false;
    ~SentAsyncPool()
    {
        tt_sent *list = nullptr;
        {
            tt::SysvScopedLock lk(mu);
            dead = true;
            list = head;
            head = nullptr;
            cnt = 0;
        }
        while (tt_sent *s = list) { list = s->next; free(s); }
    }
    tt_sent *alloc()
    {
        tt_sent *s = nullptr;
        {
            tt::SysvScopedLock lk(mu);
            if (head) { s = head; head = s->next; cnt--; }
        }
        if (s) {
            memset(s, 0, sizeof *s);
            return s;
        }
        return (tt_sent *)calloc(1, sizeof(tt_sent));
    }
    void release(tt_sent *s)
    {
        if (!s) return;
        if (tt_unwind_ending) {
            if (tt_mutex_trylock_plain(&mu) == 0) {
                if (!dead && cnt < CAP) { s->next = head; head = s; cnt++; tt_mutex_unlock_plain(&mu); return; }
                tt_mutex_unlock_plain(&mu);
            }
            free(s);
            return;
        }
        {
            tt::SysvScopedLock lk(mu);
            if (!dead && cnt < CAP) { s->next = head; head = s; cnt++; return; }
        }
        free(s);
    }
};
static SentAsyncPool g_sent_async_pool;
tt_sent *tt_user32::sent_async_alloc(void) { return g_sent_async_pool.alloc(); }
void tt_user32::sent_async_free(tt_sent *s) { g_sent_async_pool.release(s); }

/* SendNotifyMessage / SendMessageCallback: the own thread's window runs the message at once; another
 * thread's gets it as a sent message without the sender waiting */
static WINAPI BOOL send_async(HWND h, UINT m, WPARAM w, LPARAM l, SENDASYNCPROC_ cb, ULONG_PTR data, int kind, uint8_t from, bool broadcast = false)
{
    if (m > MSG_LAST) return refuse_message(m);
    if (cb && !tt_code_callable((const void *)cb)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (is_broadcast_hwnd(h)) {                   /* HWND_BROADCAST / HWND_TOPMOST: every top-level window */
        if (!is_broadcast_msg(m)) return TRUE;
        tt::BoxVec<HWND> list;
        if (!list.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        broadcast_local_targets(*list.v);
        foreign_toplevels(*list.v);
        for (HWND t : *list.v) send_async(t, m, w, l, cb, data, kind, from, true);
        return TRUE;
    }
    tt_window *win = tt_window_get(h);
    if (!win && tt_xwin_owner(h, NULL)) {           /* another process's window */
        if (pointer_message(m, w, l)) { tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */); return FALSE; }
        /* the result comes back like a reply: the callback runs when this thread next retrieves messages */
        if (kind == SENT_CALLBACK && cb) return xproc_callback(h, m, w, l, from, cb, data);
        tt_xm_hdr req = {}, rp = {};
        req.op = XM_NOTIFY; req.msg = m; req.from = from ? from : 2; req.wp = (uint64_t)w; req.lp = (uint64_t)(int64_t)l;
        std::vector<uint8_t> out;
        return xm_call(h, &req, NULL, 0, &rp, &out, SMTO_BLOCK_, 5000);
    }
    if (!win) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }   /* bug: TRUE for any handle */
    if (pointer_message(m, w, l)) { tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */); return FALSE; }
    tt_thread *me = tt_ensure_thread();
    bool force_queue = (kind == SENT_CALLBACK && !cb && data == 1);
    if ((!win->thread || win->thread == me) && !(broadcast && kind == SENT_CALLBACK) && !force_queue) {
        tt::KernelCallback kernel;
        LRESULT r = call_wndproc_from(win, m, w, l, from == 2, MAP_SEND);
        if (cb && tt_code_callable((const void *)cb)) { tt::AppCall app; cb(h, m, data, r); }
        return TRUE;
    }
    if (!win->thread) return TRUE;
    tt_sent *s = sent_async_alloc();
    if (!s) return FALSE;
    /* the reply goes to the sender's queue whenever the receiver gets to the message, maybe after the sender ended:
     * pinned, so it is never recycled for another thread meanwhile (review 100 F2: a freed sender was dereferenced) */
    if (kind == SENT_CALLBACK && cb) tt_thread_pin(me);
    s->hwnd = h; s->msg = m; s->w = w; s->l = l; s->sender = me; s->kind = kind; s->cb = cb; s->cb_data = data; s->from = from;
    queue_sent(win->thread, s);
    return TRUE;
}
void tt_user32::send_notify(HWND h, UINT m, WPARAM wp, LPARAM lp) { send_async(h, m, wp, lp, nullptr, 0, SENT_NOTIFY, 2); }
static WINAPI BOOL tt_SendNotifyMessageW(HWND h, UINT m, WPARAM w, LPARAM l) { return send_async(h, m, w, l, nullptr, 0, SENT_NOTIFY, 2); }
static WINAPI BOOL tt_SendNotifyMessageA(HWND h, UINT m, WPARAM w, LPARAM l) { return send_async(h, m, w, l, nullptr, 0, SENT_NOTIFY, 1); }
static WINAPI BOOL tt_SendMessageCallbackW(HWND h, UINT m, WPARAM w, LPARAM l, SENDASYNCPROC_ cb, ULONG_PTR data)
{
    return send_async(h, m, w, l, cb, data, SENT_CALLBACK, 2);
}
static WINAPI BOOL tt_SendMessageCallbackA(HWND h, UINT m, WPARAM w, LPARAM l, SENDASYNCPROC_ cb, ULONG_PTR data)
{
    return send_async(h, m, w, l, cb, data, SENT_CALLBACK, 1);
}
/* PostMessage to another process's window: queued there by the owner (the parameters as they are; those
 * pointing at memory are refused, ERROR_MESSAGE_SYNC_ONLY, as on Windows; DDE packed lParams / HGLOBALs
 * are marshaled across processes) */
static BOOL xproc_post(HWND h, UINT m, WPARAM wp, LPARAM lp)   /* pointer messages: refused by tt_PostMessageW */
{
    tt_xm_hdr req = {}, rp = {};
    req.op = XM_POST; req.msg = m; req.from = 2; req.wp = (uint64_t)wp; req.lp = (uint64_t)(int64_t)lp;
    std::vector<uint8_t> out;
    if (m == 0x03E4 /* WM_DDE_ACK */) {
        typedef BOOL (WINAPI *unpack_t)(UINT, LPARAM, UINT_PTR *, UINT_PTR *);
        typedef BOOL (WINAPI *free_t)(UINT, LPARAM);
        static void *s_unpack = nullptr, *s_free = nullptr;
        auto unpack = (unpack_t)tt_cached_builtin(&s_unpack, "user32", "UnpackDDElParam");
        auto free_lp = (free_t)tt_cached_builtin(&s_free, "user32", "FreeDDElParam");
        UINT_PTR lo = 0, hi = 0;
        if (unpack && unpack(m, lp, &lo, &hi)) {
            uint64_t pair[2] = { (uint64_t)lo, (uint64_t)hi };
            BOOL ok = xm_call(h, &req, pair, sizeof pair, &rp, &out, SMTO_BLOCK_, 5000);
            if (ok && free_lp) free_lp(m, lp);
            return ok;
        }
    } else if (m == 0x03E2 /* WM_DDE_ADVISE */ || m == 0x03E5 /* WM_DDE_DATA */ || m == 0x03E7 /* WM_DDE_POKE */) {
        typedef BOOL (WINAPI *unpack_t)(UINT, LPARAM, UINT_PTR *, UINT_PTR *);
        typedef BOOL (WINAPI *free_t)(UINT, LPARAM);
        static void *s_unpack = nullptr, *s_free = nullptr;
        auto unpack = (unpack_t)tt_cached_builtin(&s_unpack, "user32", "UnpackDDElParam");
        auto free_lp = (free_t)tt_cached_builtin(&s_free, "user32", "FreeDDElParam");
        UINT_PTR lo = 0, hi = 0;
        if (unpack && unpack(m, lp, &lo, &hi)) {
            SIZE_T sz = lo ? tt_GlobalSize((HANDLE)lo) : 0;
            if (sz > (SIZE_T)(UINT32_MAX - 24u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            void *p = sz ? tt_GlobalLock((HANDLE)lo) : nullptr;
            if (!p) sz = 0;
            size_t total = 24 + (size_t)sz;
            uint8_t *buf = (uint8_t *)malloc(total);
            if (!buf) { if (p) tt_GlobalUnlock((HANDLE)lo); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            uint64_t hdr[3] = { (uint64_t)hi, p ? 1ull : 0ull, (uint64_t)lo };
            memcpy(buf, hdr, 24);
            if (p && sz) memcpy(buf + 24, p, (size_t)sz);
            if (p) tt_GlobalUnlock((HANDLE)lo);
            BOOL ok = xm_call(h, &req, buf, (uint32_t)total, &rp, &out, SMTO_BLOCK_, 5000);
            free(buf);
            if (ok && free_lp) free_lp(m, lp);
            return ok;
        }
    } else if (m == 0x03E8 /* WM_DDE_EXECUTE */ && lp) {
        SIZE_T sz = tt_GlobalSize((HANDLE)lp);
        if (sz > (SIZE_T)(UINT32_MAX - 8u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        if (sz > 0) {
            void *p = tt_GlobalLock((HANDLE)lp);
            if (p) {
                size_t total = 8 + (size_t)sz;
                uint8_t *buf = (uint8_t *)malloc(total);
                if (!buf) { tt_GlobalUnlock((HANDLE)lp); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                uint64_t orig = (uint64_t)(uintptr_t)lp;
                memcpy(buf, &orig, 8);
                memcpy(buf + 8, p, (size_t)sz);
                tt_GlobalUnlock((HANDLE)lp);
                BOOL ok = xm_call(h, &req, buf, (uint32_t)total, &rp, &out, SMTO_BLOCK_, 5000);
                free(buf);
                return ok;
            }
        }
    }
    return xm_call(h, &req, NULL, 0, &rp, &out, SMTO_BLOCK_, 5000);
}
static WINAPI __attribute__((noinline, cold)) BOOL post_message_slow(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (!h) return queue_post_slow_ms(tt_ensure_thread(), NULL, m, wp, lp);
    if (is_broadcast_hwnd(h)) {   /* HWND_BROADCAST / HWND_TOPMOST: every top-level window of the session */
        if (!is_broadcast_msg(m)) return TRUE;
        std::vector<HWND> list;
        broadcast_local_targets(list);
        for (HWND t : list) if (tt_window *x = tt_window_get(t)) queue_post_program(x->thread, t, m, wp, lp);
        std::vector<HWND> others; foreign_toplevels(others);
        for (HWND t : others) xproc_post(t, m, wp, lp);
        return TRUE;
    }
    if (tt_window *tw = tt_window_get(h); tw && !tw->thread) return TRUE;
    if (tt_xwin_owner(h, NULL)) return xproc_post(h, m, wp, lp);
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE;
}
static inline __attribute__((always_inline)) BOOL queue_post_fast_ms(tt_thread *t, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (__builtin_expect(m == 0x0312u /* WM_HOTKEY: a class of its own */, 0)) return queue_post_slow_ms(t, h, m, wp, lp);
    struct tt_msgq *q;
    bool ref_held = false;
    if (__builtin_expect(t == tt_current(), 1)) {
        q = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
        if (__builtin_expect(!q || q == &dead_queue, 0)) return queue_post_slow_ms(t, h, m, wp, lp);
    } else {
        tt_nosuspend_enter();   /* as queue_ref: ended in here, the thread would leave the counts raised */
        __atomic_add_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
        q = __atomic_load_n(&t->msgq, __ATOMIC_SEQ_CST);
        if (__builtin_expect(!q || q == &dead_queue, 0)) {
            __atomic_sub_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
            msgq_region_leave();
            return queue_post_slow_ms(t, h, m, wp, lp);
        }
        __atomic_add_fetch(&q->users, 1, __ATOMIC_SEQ_CST);
        __atomic_sub_fetch(&q_lookups, 1, __ATOMIC_SEQ_CST);
        ref_held = true;
    }
    DWORD ts = (DWORD)tt_tick_fast_ms();
    POINT pt = cursor_pos_get();
    msgq_lock(q);
    int slot = q->tail, next = (slot + 1) & q->mask, posted = msgq_n(q, QS_POSTMESSAGE_);
    if (__builtin_expect(next == q->head || posted >= QPOST_MAX, 0)) {   /* the ring has to grow, or the limit is reached */
        msgq_unlock(q);
        if (ref_held) { __atomic_sub_fetch(&q->users, 1, __ATOMIC_RELEASE); msgq_region_leave(); }
        return queue_post_slow_ms(t, h, m, wp, lp);
    }
    struct msgq_entry *e = &q->e[slot];
    e->msg.hwnd = h; e->msg.message = m; e->msg.wParam = wp; e->msg.lParam = lp; e->msg.time = ts; e->msg.pt = pt;
    e->extra = 0; e->xc = 0;
    e->pointer_frame_id = 0; e->qs = QS_POSTED_; e->input_src = 0;   /* (side by side: one store) */
    e->hw = 0;
    __atomic_store_n(&q->n_of[__builtin_ctz(QS_POSTMESSAGE_)], posted + 1, __ATOMIC_RELEASE);
    __atomic_store_n(&q->tail, next, __ATOMIC_RELEASE);
    __atomic_or_fetch(&q->changed, (uint32_t)QS_POSTED_, __ATOMIC_RELEASE);
    msgq_unlock(q);   /* (a full barrier: a waiter counted in msg_waiting before it looked) */
    if (__builtin_expect(__atomic_load_n(&t->msg_waiting, __ATOMIC_SEQ_CST) != 0 ||
                         __atomic_load_n(&t->msg_wake_fd1, __ATOMIC_SEQ_CST) != 0, 0))
        tt_thread_wake(t);
    if (__builtin_expect(ref_held, 0)) { __atomic_sub_fetch(&q->users, 1, __ATOMIC_RELEASE); msgq_region_leave(); }
    return TRUE;
}
/* a number above MSG_LAST; or a pointer, which would outlive what it points at: Windows refuses these even for the own thread */
static inline __attribute__((always_inline)) bool post_refused(UINT m, WPARAM wp, LPARAM lp)
{
    return __builtin_expect(m - 0x0400u > MSG_LAST - 0x0400u, 0) && (m > MSG_LAST || pointer_message_winapi(m, wp, lp));
}
WINAPI TT_NOSP BOOL tt_user32::tt_PostMessageW(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (__builtin_expect(post_refused(m, wp, lp), 0)) return refuse_message(m);
    if (!h) {
        tt_thread *me = tt_current();
        if (__builtin_expect(me != NULL, 1)) return queue_post_fast_ms(me, NULL, m, wp, lp);
        return post_message_slow(NULL, m, wp, lp);
    }
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(w != NULL && w->thread != NULL, 1)) return queue_post_fast_ms(w->thread, h, m, wp, lp);
    return post_message_slow(h, m, wp, lp);
}
/* PostMessageA / PostThreadMessageA: characters are queued in UTF-16 (GetMessageA gives them back in the
 * ANSI code page); a WM_CHAR lead byte waits for its trail byte and posts nothing (Windows, Wine) */
static WINAPI BOOL tt_PostThreadMessageW(DWORD tid, UINT m, WPARAM wp, LPARAM lp);
static WINAPI __attribute__((noinline, cold)) BOOL post_message_a_char_slow(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (!char_atow(m, &wp, MAP_POST)) return TRUE;
    return tt_PostMessageW(h, m, wp, lp);
}
WINAPI TT_NOSP BOOL tt_user32::tt_PostMessageA(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (__builtin_expect(is_value_char_msg(m), 0) && tt_acp_table) {
        bool dbcs = tt_acp == 932u || tt_acp == 936u || tt_acp == 949u || tt_acp == 950u || tt_acp == 1361u;
        if (!(tt_acp_ascii && ((m != WM_CHAR && (wp & 0xFFFFu) < 0x80u) || (!dbcs && wp < 0x80u))))
            return post_message_a_char_slow(h, m, wp, lp);
    }
    return tt_PostMessageW(h, m, wp, lp);
}
static WINAPI __attribute__((noinline, cold)) BOOL post_thread_message_a_char_slow(DWORD tid, UINT m, WPARAM wp, LPARAM lp)
{
    if (!char_atow(m, &wp, MAP_POST)) return TRUE;
    return tt_PostThreadMessageW(tid, m, wp, lp);
}
static WINAPI TT_NOSP BOOL tt_PostThreadMessageA(DWORD tid, UINT m, WPARAM wp, LPARAM lp)
{
    if (__builtin_expect(is_value_char_msg(m), 0) && tt_acp_table) {
        bool dbcs = tt_acp == 932u || tt_acp == 936u || tt_acp == 949u || tt_acp == 950u || tt_acp == 1361u;
        if (!(tt_acp_ascii && ((m != WM_CHAR && (wp & 0xFFFFu) < 0x80u) || (!dbcs && wp < 0x80u))))
            return post_thread_message_a_char_slow(tid, m, wp, lp);
    }
    return tt_PostThreadMessageW(tid, m, wp, lp);
}
static WINAPI __attribute__((noinline, cold)) BOOL post_thread_message_slow(DWORD tid, UINT m, WPARAM wp, LPARAM lp)
{
    ::tt_user_ensure_gui_thread();   /* Win11: calling user32 converts the calling thread to a GUI thread */
    tt_thread *t;
    {
        tt::SysvScopedRdLock rlk(tt_threads_lock);
        t = tt_threads;
        while (t && (DWORD)t->tid != tid) t = t->next;
        if (t) tt_thread_ref(t);   /* it may end and go once the list lock is let go */
    }
    if (!t) { tt_set_last_error(1444 /* ERROR_INVALID_THREAD_ID */); return FALSE; }
    /* Win11 26100: PostThreadMessage to a non-GUI thread fails ERROR_INVALID_THREAD_ID without creating its queue. */
    struct tt_msgq *tq = __atomic_load_n(&t->msgq, __ATOMIC_ACQUIRE);
    if (!tq || tq == &dead_queue) {
        tt_thread_unref(t);
        tt_set_last_error(1444 /* ERROR_INVALID_THREAD_ID */);
        return FALSE;
    }
    BOOL r = queue_post_fast_ms(t, NULL, m, wp, lp);
    tt_thread_unref(t);
    return r;
}
static WINAPI TT_NOSP BOOL tt_PostThreadMessageW(DWORD tid, UINT m, WPARAM wp, LPARAM lp)
{
    if (__builtin_expect(post_refused(m, wp, lp), 0)) return refuse_message(m);
    tt_thread *me = tt_current();
    if (__builtin_expect(me != NULL && me->tid == tt_linux_id(tid), 1))
        return queue_post_fast_ms(me, NULL, m, wp, lp);
    return post_thread_message_slow(tt_linux_id(tid), m, wp, lp);
}
WINAPI void tt_user32::tt_PostQuitMessage(int code)
{
    struct tt_msgq *q = my_queue();
    if (q == &dead_queue) return;   /* no memory for a queue */
    msgq_lock(q);
    q->quit_code = code;
    __atomic_store_n(&q->quit, true, __ATOMIC_RELEASE);
    msgq_unlock(q);
    __atomic_or_fetch(&q->changed, (uint32_t)QS_POSTED_, __ATOMIC_RELEASE);
    tt_thread_wake_msg(q->owner);
}

/* The clock of timers and time limits: without the time the PC slept (100 ns: no 64-bit __udivdi3 on i386 hot loops). */
static inline uint64_t now_100ns(void) { return tt_awake_fast_100ns(); }
/* A timer's next tick is a period after the last one was due, however late that was taken (bug: a period after it was taken, so every
 * delay added up); ticks missed meanwhile are the one WM_TIMER just taken. */
static uint64_t timer_next_due(const tt_timer *t, uint64_t now)
{
    uint64_t period = (uint64_t)(t->ms ? t->ms : 1) * 10000ull, due = t->due + period;
    return __builtin_expect(due > now, 1) ? due : now + period - (now - due) % period;
}

/* Of the timers due now the one that became due first; of those due in the same tick of Windows' clock (15.625 ms) the one set last
 * (recorded on Windows 11 26100, RUN18 part AK; that this also holds for different moments of one tick is inferred). Under the lock; a node's children in the heap are never due before it */
static tt_timer *timer_due_pick(const std::vector<tt_timer *> &heap, uint64_t now, HWND filter, bool want_timer, bool want_sys)
{
    constexpr uint64_t TICK = 156250;
    tt_timer *hit = nullptr;
    uint64_t last = now, hit_tick = 0;   /* last: what is due later does not come now */
    uint32_t stack[32], sp = 0, n = (uint32_t)heap.size();   /* (at most one entry per level and one more) */
    if (n) stack[sp++] = 0;
    while (sp) {
        uint32_t i = stack[--sp];
        tt_timer *t = heap[i];
        if (t->due > last) continue;
        if ((t->sys ? want_sys : want_timer) && hwnd_matches(filter, t->hwnd)) {
            uint64_t tick = t->due / TICK;
            if (!hit || tick < hit_tick || (int32_t)(t->set_no - hit->set_no) > 0) {   /* (tick > hit_tick: beyond last) */
                hit = t; hit_tick = tick;
                last = std::min(now, (tick + 1) * TICK - 1);
            }
        }
        if (2 * i + 2 < n) stack[sp++] = 2 * i + 2;
        if (2 * i + 1 < n) stack[sp++] = 2 * i + 1;
    }
    return hit;
}
static inline void timers_changed_locked(struct tt_msgq *q)
{
    uint64_t e = (q->timer_store && !q->timer_store->heap.empty()) ? q->timer_store->heap[0]->due : ~0ull;
    __atomic_store_n(&q->earliest_due, e, __ATOMIC_RELEASE);
}
/* A key-down's characters travel with it (Titania works them out from the layout when the key comes,
 * dead keys included) and are posted by TranslateMessage, as on Windows: a program that does not
 * translate gets no WM_CHAR. Packed: c0 | c1 << 16 | c2 << 32, dead << 48, sys << 49, count << 50,
 * 1 << 52 (worked out, maybe no characters at all). */
uint64_t tt_user32::key_chars_pack(const WCHAR *c, int n, bool dead, bool sys)
{
    uint64_t v = 0;
    for (int i = 0; i < n && i < 3; i++) v |= (uint64_t)c[i] << (16 * i);
    return v | ((uint64_t)dead << 48) | ((uint64_t)sys << 49) | ((uint64_t)(n > 3 ? 3 : n) << 50) | (1ull << 52);
}
/* the thread's recently retrieved key-downs with characters (a program may translate a copy later,
 * even one whose hwnd it changed: matched by message, wParam, lParam and time) */
struct key_stash { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; DWORD time; uint64_t xc; };
static __thread key_stash key_stashes[8];
static __thread unsigned key_stash_next;
static void key_chars_stash(const MSG *m, uint64_t xc)
{
    for (key_stash &k : key_stashes)   /* the same message seen again (PM_NOREMOVE, then PM_REMOVE) */
        if (k.xc && k.msg == m->message && k.wp == m->wParam && k.lp == m->lParam && k.time == m->time) { k.xc = xc; return; }
    key_stashes[key_stash_next++ % 8] = { m->hwnd, m->message, m->wParam, m->lParam, m->time, xc };
}
static uint64_t key_chars_take(const MSG *m)
{
    for (key_stash &k : key_stashes)
        if (k.xc && k.msg == m->message && k.wp == m->wParam && k.lp == m->lParam && k.time == m->time) {
            uint64_t v = k.xc; k.xc = 0; return v;
        }
    return 0;
}

struct msg_src_stash_ent { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; DWORD time; uint16_t src; };
static __thread msg_src_stash_ent msg_src_stashes[8];
static __thread unsigned msg_src_stash_next;
static bool msg_src_match(const msg_src_stash_ent &e, const MSG *m)
{
    if (e.hwnd != m->hwnd || e.msg != m->message || e.lp != m->lParam || e.time != m->time) return false;
    /* PeekMessageA may translate wParam on character messages after retrieval */
    if (m->message == WM_CHAR || m->message == WM_SYSCHAR || m->message == 0x0103 || m->message == 0x0107) return true;
    return e.wp == m->wParam;
}
static void msg_src_stash(const MSG *m, uint16_t src)
{
    for (msg_src_stash_ent &e : msg_src_stashes) {
        if (e.src && msg_src_match(e, m)) { e.src = src; return; }
    }
    if (src) msg_src_stashes[msg_src_stash_next++ & 7] = { m->hwnd, m->message, m->wParam, m->lParam, m->time, src };
}
static uint16_t msg_src_take(const MSG *m)
{
    for (unsigned k = 1; k <= 8; k++) {
        msg_src_stash_ent &e = msg_src_stashes[(msg_src_stash_next - k) & 7];
        if (e.src && msg_src_match(e, m)) { uint16_t s = e.src; e.src = 0; return s; }
    }
    return 0;
}

/* PeekMessage's hWnd: NULL any, -1 only thread messages (no window), else the window or one of its children */
/* -1, HWND_BOTTOM (1) and 0xFFFF all mean the thread's own messages (Wine user32:msg waited for good with 1) */
static bool thread_filter(HWND f) { return f == (HWND)(LONG_PTR)-1 || f == (HWND)(LONG_PTR)1 || f == (HWND)(LONG_PTR)0xFFFF; }
bool tt_user32::hwnd_matches(HWND filter, HWND h)
{
    if (!filter) return true;
    if (thread_filter(filter)) return h == NULL;
    if (h == filter) return true;
    tt_window *w = h ? tt_window_get(h) : nullptr;
    return w && is_descendant(w, filter);
}
static inline bool range_matches(UINT fmin, UINT fmax, UINT m) { return m >= fmin && (!fmax || m <= fmax); }
void tt_user32::remove_entry(struct tt_msgq *q, int i)
{
    msgq_count(q, q->e[i].qs, -1);
    if (q->coalesce_mm_idx >= 0) {
        if (q->coalesce_mm_idx == i) { q->coalesce_mm_idx = -1; q->coalesce_mm_peeked = false; }
        else if (((q->coalesce_mm_idx - q->head) & q->mask) < ((i - q->head) & q->mask))
            q->coalesce_mm_idx = (q->coalesce_mm_idx + 1) & q->mask;
    }
    for (int j = i; j != q->head; ) { int p = (j - 1) & q->mask; q->e[j] = q->e[p]; j = p; }
    __atomic_store_n(&q->head, (q->head + 1) & q->mask, __ATOMIC_RELEASE);
}
/* the QS_* bits of the entries in the ring. An input-ordered internal message behind a key cannot run yet: not one for MsgWait to run */
static uint32_t entry_bits_locked(struct tt_msgq *q)
{
    uint32_t b = 0;
    int used = msgq_used(q);
    if (used == msgq_n(q, QS_POSTMESSAGE_) && !msgq_n(q, QS_HOTKEY_)) return used ? QS_POSTED_ : 0;
    if (!msgq_n(q, QS_INTERNAL_)) {
        for (unsigned k = 0; k < sizeof q->n_of / sizeof *q->n_of; k++) if (q->n_of[k]) b |= 1u << k;
        return b & QS_POSTMESSAGE_ ? b | QS_ALLPOSTMESSAGE_ : b;
    }
    bool key_before = false;
    for (int i = q->head; i != q->tail; i = (i + 1) & q->mask) {
        uint32_t r = qs_report(q->e[i].qs);
        if ((q->e[i].qs & QS_INTERNAL_) && (q->e[i].qs & QS_KEY_) && key_before) r &= ~(uint32_t)QS_INTERNAL_;
        if (key_class(q->e[i].qs, q->e[i].msg.message)) key_before = true;
        b |= r;
    }
    return b;
}
/* an internal entry left the queue (under q->lock): the class it was reported as is no longer "new"
 * unless another entry of that class is still there (bug: the bit outlived the entry, and a wait whose
 * peeks never covered that class returned at once for ever: MsgWait + PeekMessage(PM_QS_POSTMESSAGE)
 * after one IME commit spun) */
static void internal_left_locked(struct tt_msgq *q, uint16_t qs)
{
    uint32_t rem = entry_bits_locked(q) | (q->quit ? (uint32_t)QS_POSTED_ : 0);
    uint32_t drop = qs_report(qs) & ~rem;
    if (drop) __atomic_and_fetch(&q->changed, ~drop, __ATOMIC_ACQ_REL);
}
extern "C" void tt_user32_purge_window_msgs(tt_thread *t, HWND h)
{
    if (!t || !h) return;
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (!q || q == &dead_queue) return;
    if (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE)) return;
    msgq_lock(q);
    uint16_t dropped_qs = msgq_drop_if(q, [&](int i) {
        if ((q->e[i].qs & QS_INTERNAL_) || q->e[i].msg.hwnd != h) return false;
        if (q->e[i].msg.message == WM_QUIT && !__atomic_load_n(&q->quit, __ATOMIC_ACQUIRE)) {
            q->quit_code = (int)q->e[i].msg.wParam;
            __atomic_store_n(&q->quit, true, __ATOMIC_RELEASE);
            __atomic_or_fetch(&q->changed, QS_POSTMESSAGE_ | QS_ALLPOSTMESSAGE_, __ATOMIC_ACQ_REL);
        }
        return true;
    });
    if (dropped_qs) internal_left_locked(q, dropped_qs);
    msgq_unlock(q);
}
/* fetch the next message; returns false if nothing available. Windows' order: posted messages, the
 * quit flag, hardware input, WM_PAINT, WM_TIMER (sent messages are handled before any of them).
 * qsmask (PeekMessage's PM_QS_* high word, 0: all) picks the classes; Titania's internal messages
 * pass any filter. Looking clears the "changed" bits of the classes looked for (GetQueueStatus). */
/* Win11 keeps QS_POSTMESSAGE in GetQueueStatus's present word immediately after PeekMessage removes WM_QUIT
 * until the next PeekMessage finds no posted/quit message (user32:msg:14493). */
static __thread bool quit_qs_sticky;

enum : uint16_t { SRC_INTERNAL = 0xFFFF };   /* peek's in_src for Titania's own messages (no device and origin) */
/* (quit_stays: tt_user_take_msg's, the WM_QUIT of PostQuitMessage stays in the queue) */
static bool peek_queue(bool quit_stays, MSG *out, HWND filter, UINT fmin, UINT fmax, bool remove, bool *hw, uint32_t qsmask, LPARAM *extra, uint16_t *in_src, bool *queued)
{
    if (hw) *hw = false;
    *queued = false;
    if (extra) *extra = 0;
    if (in_src) *in_src = 0;
    struct tt_msgq *q = my_queue();
    uint32_t mask = qsmask ? qsmask : 0xFFFF;
    if (mask & QS_POSTMESSAGE_) mask |= QS_ALLPOSTMESSAGE_ | QS_TIMER_ | QS_HOTKEY_;   /* PM_QS_POSTMESSAGE covers timers and hot keys */
    if (mask & QS_RAWINPUT_) mask |= QS_KEY_ | QS_MOUSEMOVE_ | QS_MOUSEBUTTON_;   /* Windows PeekMessage treats QS_RAWINPUT as covering hardware input */
    /* the "new" bits go before the sent messages are handled: one sent meanwhile keeps its
     * QS_SENDMESSAGE (bug: cleared after, a message sent in between was neither handled nor new, and
     * MsgWaitForMultipleObjects slept while the sender waited) */
    uint32_t clear_mask = (mask & 0xFFFF) | QS_SENDMESSAGE_;
    if (__atomic_load_n(&q->changed, __ATOMIC_RELAXED) & clear_mask) __atomic_and_fetch(&q->changed, ~clear_mask, __ATOMIC_ACQ_REL);
    bool had_sent = __atomic_load_n(&q->sent, __ATOMIC_ACQUIRE) != nullptr;
    process_sent(q);
    if (had_sent && qsmask) return false;   /* Windows: PeekMessage with PM_QS_* returns FALSE after dispatching sent messages */
    /* a timer is due: the lock is taken only then (games poll PeekMessage every frame, often with
     * a timer set that is not due) */
    uint64_t due = __atomic_load_n(&q->earliest_due, __ATOMIC_RELAXED), tnow = due != ~0ull ? now_100ns() : 0;
    bool timer_due = due != ~0ull && tnow >= due;
    if ((mask & QS_TIMER_) && timer_due) __atomic_store_n(&q->timers_seen, tnow + 1, __ATOMIC_RELEASE);   /* owner-thread-only: timers due now were looked at */
    int key_skipped;   /* ring position (from head) of the first key the filter skipped (below) */
    /* Empty-queue fast path: nothing posted, no quit -> skip the lock. A message posted
     * concurrently is seen on the next call; waiters read their wake sequence before peeking, so no
     * wakeup is lost. */
    if (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&q->quit, __ATOMIC_ACQUIRE)) {
        if (mask & QS_POSTMESSAGE_) quit_qs_sticky = false;
        goto paint;
    }
    msgq_lock(q);
    /* an input-ordered internal message passes any filter, but never a key the filter left in the
     * queue before it (bug: PeekMessage(WM_MOUSEFIRST..WM_MOUSELAST) skipped a queued key and ran the
     * input method's commit behind it: the text came before the key's character) */
    key_skipped = QMAX;
    for (int pass = 0; pass < 2; pass++) {   /* 0: posted (and internal), 1: hardware input */
        int i = q->head;
        /* nothing of the pass there: not walked (with one of Titania's own there both are: a key counts in the first pass, too) */
        if ((pass || !(q->e[i].qs & QS_POSTED_)) && !msgq_n(q, QS_INTERNAL_) &&
            msgq_n(q, QS_POSTMESSAGE_) + msgq_n(q, QS_TIMER_) == (pass ? msgq_used(q) : 0)) i = q->tail;
        for (; i != q->tail; i = (i + 1) & q->mask) {
            const struct msgq_entry *x = &q->e[i];
            const MSG *m = &x->msg;
            uint16_t c = x->qs;
            auto pos = [&] { return (i - q->head) & q->mask; };
            if (c & QS_INTERNAL_) {
                if (pass != ((c & QS_KEY_) ? 1 : 0)) continue;   /* any filter; input-ordered ones with the input */
                if ((c & QS_KEY_) && key_skipped < pos()) continue;
            } else {
                if (pass == 0 ? !(c & (QS_POSTED_ | QS_TIMER_)) : (c & (QS_POSTED_ | QS_TIMER_))) continue;
                if (!(c & mask) || !hwnd_matches(filter, m->hwnd) || !range_matches(fmin, fmax, m->message)) {
                    if (key_class(c, m->message) && pos() < key_skipped) key_skipped = pos();
                    continue;
                }
            }
            *out = *m;
            if (hw) *hw = x->hw;
            if (extra) *extra = x->extra;
            if (in_src) *in_src = c & QS_INTERNAL_ ? (uint16_t)SRC_INTERNAL : x->input_src;
            if (x->xc) key_chars_stash(out, x->xc);   /* for TranslateMessage */
            /* mouse input stays queued until hit-tested and past WH_MOUSE (dropped before HCBT_CLICKSKIPPED); queued: the caller drops it */
            bool defer_rm = (c & (QS_MOUSEMOVE_ | QS_MOUSEBUTTON_)) && (x->hw || (__atomic_load_n(&hook_mask, __ATOMIC_RELAXED) & HOOK_BIT(WH_MOUSE_)));
            *queued = !(c & QS_INTERNAL_) && (!remove || defer_rm);
            if ((remove && !defer_rm) || (c & QS_INTERNAL_)) {
                if ((c & QS_POINTER_) && x->pointer_frame_id)
                    pointer_note_retrieved(x->pointer_frame_id, (uint16_t)(out->wParam & 0xFFFFu));
                remove_entry(q, i);
                if (c & QS_INTERNAL_) internal_left_locked(q, c);
                else if (pass == 0 && (mask & QS_POSTMESSAGE_)) quit_qs_sticky = false;
            }
            msgq_unlock(q);
            return true;
        }
        /* PostQuitMessage's: whatever the window and the range are, but not while a posted message waits, matched or not (recorded, sweep287 quit.*) */
        if (pass == 0 && q->quit && (mask & QS_POSTMESSAGE_) && !msgq_n(q, QS_POSTMESSAGE_) && !quit_stays) {
            *out = (MSG){ NULL, WM_QUIT, (WPARAM)q->quit_code, 0, msg_time(), cursor_pos_get() };
            if (remove) {
                __atomic_store_n(&q->quit, false, __ATOMIC_RELEASE);
                quit_qs_sticky = true;
            }
            msgq_unlock(q);
            return true;
        }
        if (pass == 0 && (mask & QS_POSTMESSAGE_)) quit_qs_sticky = false;
    }
    msgq_unlock(q);
paint:
    /* WM_PAINT for invalid windows of this thread (per-queue dirty list: O(1) per paint, parent-before-child).
     * The hint is cleared before the scan and set again on a hit, so a window invalidated meanwhile is never missed. */
    if ((mask & QS_PAINT_) && !thread_filter(filter) && range_matches(fmin, fmax, WM_PAINT) &&
        __atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE) && __atomic_exchange_n(&q->paint_hint, 0, __ATOMIC_ACQ_REL)) {
        if (filter) {
            tt_window *fw = tt_window_get(filter);
            if (fw && !__atomic_load_n(&fw->destroyed, __ATOMIC_ACQUIRE) && __atomic_load_n(&fw->needs_paint, __ATOMIC_ACQUIRE) &&
                !fw->dispatching_paint && fw->visible && fw->thread == q->owner && shown_on_screen(fw) &&
                !ancestor_needs_paint(fw)) {
                *out = (MSG){ fw->hwnd, WM_PAINT, 0, 0, msg_time(), cursor_pos_get() };
                __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
                return true;
            }
        }
        tt_window *chosen = nullptr;
        bool hit = false;
        msgq_lock(q);
        if (tt_paint_dirty *pd = q->paint_dirty) {
            size_t n = pd->list.size();
            for (auto it = pd->list.begin(); n-- > 0 && it != pd->list.end(); ) {
                tt_window *w = *it;
                if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) || !__atomic_load_n(&w->needs_paint, __ATOMIC_ACQUIRE) || w->thread != q->owner) {
                    pd->idx.erase(w);
                    it = pd->list.erase(it);
                    continue;
                }
                if (!w->visible || !shown_on_screen(w) || w->dispatching_paint) {
                    auto cur = it++;
                    pd->list.splice(pd->list.end(), pd->list, cur);
                    continue;
                }
                hit = true;
                if (!hwnd_matches(filter, w->hwnd)) { ++it; continue; }
                bool blocked_by_anc = false;
                for (tt_window *p = w; (tt_is_child(p)) && (p = tt_window_get(p->parent)); ) {
                    if (__atomic_load_n(&p->needs_paint, __ATOMIC_ACQUIRE)) {
                        if (p->thread == q->owner && !p->dispatching_paint && hwnd_matches(filter, p->hwnd)) w = p;
                        else { blocked_by_anc = true; break; }
                    }
                }
                if (blocked_by_anc) { ++it; continue; }
                chosen = w;
                break;
            }
        }
        msgq_unlock(q);
        if (hit) __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
        if (chosen) {
            *out = (MSG){ chosen->hwnd, WM_PAINT, 0, 0, msg_time(), cursor_pos_get() };
            return true;
        }
    }
    /* timers last (a walk of the heap's due part); none while the posted messages are at their limit
     * (Windows 11 26100, question 260: not even asked for by its number) */
    if ((mask & QS_TIMER_) && timer_due && msgq_n(q, QS_POSTMESSAGE_) < QPOST_MAX && (range_matches(fmin, fmax, WM_TIMER) || range_matches(fmin, fmax, 0x0118 /* WM_SYSTIMER */))) {
        msgq_lock(q);
        tt_timer_store *ts = q->timer_store;
        if (ts && !ts->heap.empty()) {
            uint64_t now = now_100ns();
            if (tt_timer *hit = timer_due_pick(ts->heap, now, filter, range_matches(fmin, fmax, WM_TIMER), range_matches(fmin, fmax, 0x0118u))) {
                UINT tmsg = hit->sys ? 0x0118u /* WM_SYSTIMER */ : (UINT)WM_TIMER;
                *out = (MSG){ hit->hwnd, tmsg, hit->id, (LPARAM)hit->proc, msg_time(), cursor_pos_get() };
                uint64_t old_due = hit->due;
                if (remove) {
                    hit->due = timer_next_due(hit, now);
                    heap_update(ts->heap, hit->heap_idx, old_due);
                    timers_changed_locked(q);
                } else {
                    /* Materialize peeked timer at ring tail so messages posted later do not preempt it (user32:msg:14777). */
                    if (msgq_room(q, QS_TIMER_)) {
                        int slot = q->tail;
                        q->e[slot].msg = *out;
                        q->e[slot].hw = false;
                        q->e[slot].qs = QS_TIMER_;
                        q->e[slot].xc = 0;
                        q->e[slot].pointer_frame_id = 0;
                        q->e[slot].extra = 0;
                        q->e[slot].input_src = 0;
                        msgq_count(q, QS_TIMER_, 1);
                        __atomic_store_n(&q->tail, (slot + 1) & q->mask, __ATOMIC_RELEASE);
                        hit->due = timer_next_due(hit, now);
                        heap_update(ts->heap, hit->heap_idx, old_due);
                        timers_changed_locked(q);
                    }
                }
                msgq_unlock(q);
                return true;
            }
        }
        msgq_unlock(q);
    }
    return false;
}

/* A paint batch: from the first WM_PAINT a thread retrieves until no window of the thread needs
 * painting any more (looked at in EndPaint, at the end of DispatchMessage(WM_PAINT) and by the next retrieval), window DCs released
 * meanwhile present together (gdi.cpp, tt_gdi_defer). */
static tt::FiberVal<bool> paint_batch;
static bool paint_pending_locked(struct tt_msgq *q)
{
    tt_paint_dirty *pd = q->paint_dirty;
    if (!pd || pd->list.empty()) return false;
    for (auto it = pd->list.begin(); it != pd->list.end(); ) {
        tt_window *w = *it;
        if (__atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE) || !__atomic_load_n(&w->needs_paint, __ATOMIC_ACQUIRE) || w->thread != q->owner) {
            pd->idx.erase(w);
            it = pd->list.erase(it);
            continue;
        }
        if (w->visible && shown_on_screen(w)) return true;
        ++it;
    }
    return false;
}
static bool paint_pending(struct tt_msgq *q)
{
    if (!__atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE)) return false;
    msgq_lock(q);
    bool r = paint_pending_locked(q);
    msgq_unlock(q);
    return r;
}
/* bug: only the next retrieval ended the batch, and the picture of a program that loads for a second after it painted came a second late */
void tt_user_painted(void)
{
    if (paint_batch.get() && !paint_pending(my_queue())) {
        paint_batch.set(false);
        tt_gdi_defer(false);
        if (__builtin_expect(__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED) != 0, 0))
            tt_gdi_flush_held_ms();
    }
}
static bool peek(bool quit_stays, MSG *out, HWND filter, UINT fmin, UINT fmax, bool remove, bool *hw, uint32_t qsmask, LPARAM *extra, uint16_t *in_src, bool *queued)
{
    bool hwl = false;
    bool r = peek_queue(quit_stays, out, filter, fmin, fmax, remove, &hwl, qsmask, extra, in_src, queued);
    if (hw) *hw = hwl;
    if (r && out->message == WM_PAINT) {
        if (remove && !paint_batch.get() && paint_batch.set(true)) tt_gdi_defer(true);
    } else if (paint_batch.get() && (!r || !paint_pending(my_queue()))) {
        paint_batch.set(false);
        tt_gdi_defer(false);
        if (__builtin_expect(__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED) != 0, 0))
            tt_gdi_flush_held_ms();
    }
    return r;
}

/* The soonest due time before `limit` of the timers `takes` accepts (limit: none). Under the lock; a node's children in the heap are never due before it */
template <class F> static uint64_t timer_soonest_locked(const std::vector<tt_timer *> &heap, uint64_t limit, F takes)
{
    uint32_t stack[32], sp = 0, n = (uint32_t)heap.size();   /* (at most one entry per level and one more) */
    if (n) stack[sp++] = 0;
    while (sp) {
        uint32_t i = stack[--sp];
        if (heap[i]->due >= limit) continue;
        if (takes(heap[i])) { limit = heap[i]->due; continue; }
        if (2 * i + 2 < n) stack[sp++] = 2 * i + 2;
        if (2 * i + 1 < n) stack[sp++] = 2 * i + 1;
    }
    return limit;
}
static uint64_t next_timer_due(HWND filter, UINT fmin, UINT fmax)
{
    struct tt_msgq *q = my_queue();
    uint64_t earliest = __atomic_load_n(&q->earliest_due, __ATOMIC_ACQUIRE);
    if (earliest == ~0ull || msgq_n(q, QS_POSTMESSAGE_) >= QPOST_MAX) return ~0ull;   /* (peek_queue gives none) */
    bool want_t = range_matches(fmin, fmax, WM_TIMER), want_s = range_matches(fmin, fmax, 0x0118u /* WM_SYSTIMER */);
    if (!want_t && !want_s) return ~0ull;
    if (!filter && want_t && want_s) return earliest;
    uint64_t best = ~0ull;
    msgq_lock(q);
    if (q->timer_store) best = timer_soonest_locked(q->timer_store->heap, best, [&](const tt_timer *t) { return (t->sys ? want_s : want_t) && hwnd_matches(filter, t->hwnd); });
    msgq_unlock(q);
    return best;
}

/* the QS bits of what is in the queue now (GetQueueStatus' low word); a timer that came due since
 * the last look counts as "changed" once */
static uint32_t queue_wake_bits(struct tt_msgq *q)
{
    msgq_lock(q);
    uint32_t b = entry_bits_locked(q);
    if (q->quit || (quit_qs_sticky && q == my_queue())) b |= QS_POSTED_;
    if (q->sent) b |= QS_SENDMESSAGE_;
    if (q->timer_store && !q->timer_store->heap.empty()) {
        uint64_t now = now_100ns();
        if (q->timer_store->heap[0]->due <= now) {
            b |= QS_TIMER_;
            uint64_t seen = __atomic_load_n(&q->timers_seen, __ATOMIC_ACQUIRE);
            if (timer_soonest_locked(q->timer_store->heap, now + 1, [seen](const tt_timer *t) { return t->due >= seen; }) <= now)   /* one not seen due yet */
                __atomic_or_fetch(&q->changed, (uint32_t)QS_TIMER_, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&q->timers_seen, now + 1, __ATOMIC_RELEASE);
    }
    if (__atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE) && paint_pending_locked(q)) b |= QS_PAINT_;
    msgq_unlock(q);
    return b;
}
/* due timestamp (100 ns) of the next timer not seen due yet (~0ull: none) */
static uint64_t next_unseen_timer_due(struct tt_msgq *q)
{
    if (__atomic_load_n(&q->earliest_due, __ATOMIC_ACQUIRE) == ~0ull) return ~0ull;
    uint64_t best_due = ~0ull;
    msgq_lock(q);
    if (q->timer_store) best_due = timer_soonest_locked(q->timer_store->heap, best_due, [seen = __atomic_load_n(&q->timers_seen, __ATOMIC_ACQUIRE)](const tt_timer *t) { return t->due >= seen; });
    msgq_unlock(q);
    return best_due;
}
static inline bool rem_100ns_to_mono_abs(uint64_t rem_100ns, struct timespec *abs)
{
    uint32_t rem;
    uint64_t sec = tt_div64_32(rem_100ns, 10000000u, &rem);
    if (sec >= (sizeof(time_t) == 4 ? 0x3FFFFFFFull : 0x100000000ull)) return false;
    clock_gettime(CLOCK_MONOTONIC, abs);
    abs->tv_sec += (time_t)sec;
    abs->tv_nsec += (long)rem * 100L;
    if (abs->tv_nsec >= 1000000000L) { abs->tv_sec++; abs->tv_nsec -= 1000000000L; }
    return true;
}
static inline void msg_futex_wait_abs(tt_thread *me, uint32_t seq, const struct timespec *pabs)
{
    __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq) {
        if (pabs)
            tt_wait_syscall(SYS_futex, &me->wake_seq, FUTEX_WAIT_BITSET_PRIVATE, seq, pabs, NULL, FUTEX_BITSET_MATCH_ANY);
        else
            tt_futex_wait(&me->wake_seq, seq, NULL);
    }
    __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
}

__thread DWORD tt_user32::last_msg_time;   /* GetMessageTime/GetMessagePos: the last message retrieved */
static __thread POINT last_msg_pt;
static WINAPI LONG tt_GetMessageTime(void) { return (LONG)last_msg_time; }
/* the test hook (TITANIA_TEST_HOOKS=1): a key from the compositor (evdev code), as wl_keyboard
 * delivers it to the active window; evdev 0 only says whether the hook is there */
static WINAPI BOOL tt_TitaniaInjectKey(UINT evdev, BOOL down, UINT utf32)
{
    if (!test_hooks_on()) return FALSE;
    if (evdev && !tt_wl_test_key(evdev, down)) tt_user_on_key(tt_window_get(active_hwnd), evdev, down, 0, utf32, false);
    return TRUE;
}
/* test hooks: the compositor holds all of a toplevel's buffers (hold) or releases them; the frame
 * last committed to its surface */
bool tt_user32::test_hooks_on(void)
{
    static int8_t cached = -1;
    int8_t v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (__builtin_expect(v < 0, 0)) {
        const char *e = getenv("TITANIA_TEST_HOOKS");
        v = (e && e[0] == '1') ? 1 : 0;
        __atomic_store_n(&cached, v, __ATOMIC_RELAXED);
    }
    return v != 0;
}
/* test hook: one of Titania's plain internal messages (a thread call, queued like a configure) for
 * the calling thread; it does nothing when run */
bool tt_post_thread_call(tt_thread *t, void (*fn)(void *), void *arg);
static void test_noop_call(void *) {}
static WINAPI BOOL tt_TitaniaTestPostCall(void) { return test_hooks_on() && tt_post_thread_call(tt_ensure_thread(), test_noop_call, nullptr); }
static WINAPI BOOL tt_TitaniaWlTestHold(HWND h, BOOL hold)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    return w && w->wl && tt_wl_test_hold(w->wl, hold);
}
/* test hook: the last frame's pixel with alpha, the alpha multiplier sent (UINT32_MAX: none) and the input
 * region's rectangle count (-1: the whole surface) of a layered / region window */
static WINAPI BOOL tt_TitaniaWlTestCompose(HWND h, int x, int y, DWORD *argb, DWORD *mult, int *input_rects)
{
    if (!argb || !mult || !input_rects) return FALSE;
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    uint32_t a = 0, m = 0;
    if (!w || !w->wl || !tt_wl_test_compose(w->wl, x, y, &a, &m, input_rects)) return FALSE;
    *argb = a; *mult = m;
    return TRUE;
}
/* test hook. 0: how often the calling thread counts as waiting for messages; 1: it gets no queue, as without memory; 2: how many
 * pictures of the top-level window h went to the compositor (also without one); 3: the next picture of a glass window loses its
 * negative margins on the way; 4: is that still to come; 5: live glass_map entries */
static WINAPI int tt_TitaniaTestMsg(int what, HWND h)
{
    if (!test_hooks_on()) return -1;
    tt_thread *me = tt_ensure_thread();
    extern int tt_gdi_test_presents(HWND top);
    if (what == 2) return tt_gdi_test_presents(h);
    extern int tt_glass_test_off;
    extern uint32_t tt_window_glass_map_count(void);
    if (what == 3) tt_glass_test_off = 1;
    if (what == 3 || what == 4) return tt_glass_test_off;
    if (what == 5) return (int)tt_window_glass_map_count();
    if (what == 1) return __sync_bool_compare_and_swap(&me->msgq, NULL, &dead_queue);
    return (int)__atomic_load_n(&me->msg_waiting, __ATOMIC_RELAXED);
}
static WINAPI DWORD tt_TitaniaWlFramePixel(HWND h, int x, int y)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    return w && w->wl ? tt_wl_test_frame_pixel(w->wl, x, y) : 0xFFFFFFFF;
}
/* test hooks: the frames committed to a toplevel since the last call (probe pixel, damage); pointer
 * input as the compositor sends it (motion at surface x, y; a button with its serial; button 1: the
 * pointer comes back after the compositor's move; 2 / 3: a configure with / without the resizing
 * state); the last
 * xdg_toplevel.move/resize request */
static WINAPI int tt_TitaniaWlTestFrames(HWND h, int x, int y, DWORD *px, RECT *damage, int max)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    if (max == -1) return w && w->wl ? tt_wl_test_shown(w->wl) : -1;   /* whether its own surface is mapped (asked) */
    if (max == -2) return w ? (w->wl ? tt_wl_test_decorated(w->wl) : (tt_window_wants_ssd(w) ? 1 : 0)) : -1;   /* Wayland SSD vs CSD decoration mode */
    return w && w->wl ? tt_wl_test_frames(w->wl, x, y, (uint32_t *)px, damage, max) : -1;
}
/* test hook: commit pacing (wayland.cpp tt_wl_test_pace). h NULL: the pacing logic alone on the
 * caller's state (a zeroed tt_pace): op 0 a commit, in = { now, period, next vblank, anchored,
 * modes }, out = { wait, timestamp, epoch, outstanding, commits, waits }; op 1 feedback, in =
 * { epoch, presented }, out the same. */
static WINAPI int tt_TitaniaWlTestPace(HWND h, int op, LONGLONG *out, int max, void *state, const LONGLONG *in)
{
    if (!test_hooks_on()) return -1;
    if (!h) {
        tt_pace *p = (tt_pace *)state;
        if (!p || !in || !out || max < 6 || op < 0 || op > 2) return -1;
        tt_pace_plan plan = {};
        if (op == 0) tt_pace_commit(p, in[0], in[1], in[2], in[3] != 0, (unsigned)in[4], &plan);
        else if (op == 1) tt_pace_resolved(p, (uint32_t)in[0], in[1] != 0);
        else tt_pace_restart(p);
        out[0] = plan.wait; out[1] = plan.target_ns; out[2] = op == 0 ? plan.epoch : p->epoch; out[3] = p->outstanding; out[4] = (LONGLONG)p->commits; out[5] = (LONGLONG)p->waits;
        return 6;
    }
    tt_window *w = tt_window_get(h);
    return w && w->wl ? tt_wl_test_pace(w->wl, op, (int64_t *)out, max) : -1;
}
static WINAPI BOOL tt_TitaniaWlTestPointer(HWND h, int x, int y, UINT button, BOOL down, UINT serial)
{
    if (!test_hooks_on()) return FALSE;
    tt_window *w = tt_window_get(h);
    if (button == 9) {
        /* inject relative pointer motion (headless-safe): serial > 1 runs a batched dispatch burst */
        if (w) tt_user_on_pointer_enter(w, true);
        UINT n = serial ? serial : 1;
        if (n > 1) tt_user_input_batch_begin();
        for (UINT i = 0; i < n; i++)
            tt_user_on_pointer_relative((double)x, (double)y, (double)x, (double)y, down != FALSE);
        if (n > 1) tt_user_input_batch_end();
        return TRUE;
    }
    if (!w || !w->wl) return FALSE;
    if (button == 1) { tt_wl_test_reenter(w->wl); return TRUE; }   /* the compositor's move or resize ends */
    if (button == 2 || button == 3) { tt_wl_test_resizing(w->wl, button == 2); return TRUE; }   /* a configure with / without the resizing state */
    if (button == 4) { tt_wl_test_rel_delay((unsigned)x); return TRUE; }   /* the event thread waits x ms before each relative motion */
    if (button == 5) { tt_wl_test_refuse_fullscreen(x != 0); return TRUE; }   /* x: the compositor ignores (un)fullscreen requests */
    if (button == 7) { tt_wl_test_ignore_drag(x != 0); return TRUE; }   /* x: the compositor ignores start_drag (sends nothing) */
    if (button == 8) return tt_wl_test_drag_icon();   /* (w << 16) | h of the last Wayland drag's icon */
    if (button == 6) return tt_wl_test_configure(w->wl, x, y, (int)serial);   /* a configure x*y, flags serial; FALSE: request not yet answered */
    tt_user_on_pointer_motion(w, x, y);
    if (button) tt_wl_test_button(w->wl, button, down, serial);
    return TRUE;
}
/* test hook: the compositor's keyboard focus came to (focused) or left a toplevel (tt_user_on_focus) */
static WINAPI BOOL tt_TitaniaWlTestFocus(HWND h, BOOL focused)
{
    tt_window *w = test_hooks_on() ? tt_window_get(h) : nullptr;
    if (!w) return FALSE;
    tt_user_on_focus(w, focused != FALSE);
    return TRUE;
}
/* test hook: input from a host thread, as the Wayland connection's is (the low-level hooks treat it apart). what: 0 a key
 * (evdev code x, y: 1 down, 2 repeat), 1 motion to x, y on h's surface, 2 relative motion, 3 a button (evdev code x, y down),
 * 4 the pointer enters (x) or leaves h, 5 the keyboard focus does, 6 Num Lock is x, 7 the keyboard focus comes to h with key x
 * (evdev) held (wl_keyboard.enter's keys) */
static WINAPI BOOL tt_TitaniaTestHostInput(HWND h, int what, int x, int y)
{
    if (!test_hooks_on()) return FALSE;
    struct args { tt_window *w; int what, x, y; } a = { tt_window_get(h), what, x, y };
    if (!a.w) return FALSE;
    pthread_t t;
    return !pthread_create(&t, nullptr, [](void *p) -> void * {
        const args &i = *(const args *)p;
        switch (i.what) {
        case 0: tt_user_on_key(i.w, (uint32_t)i.x, i.y & 1, 0, 0, i.y & 2); break;
        case 1: tt_user_on_pointer_motion(i.w, i.x, i.y); break;
        case 2: tt_user_on_pointer_relative(i.x, i.y, i.x, i.y, false); break;
        case 3: tt_user_on_pointer_button(i.w, (uint32_t)i.x, i.y); break;
        case 4: tt_user_on_pointer_enter(i.w, i.x); break;
        case 5: tt_user_on_focus(i.w, i.x); break;
        case 6: tt_user_on_kb_locks(0, false, i.x); break;
        case 7: { uint32_t k = (uint32_t)i.x; tt_user_on_focus(i.w, true); tt_user_on_focus_keys(i.w, &k, 1); break; }
        }
        return nullptr;
    }, &a) && !pthread_join(t, nullptr);
}
static WINAPI int tt_TitaniaWlTestGrab(UINT *serial, int *edges)
{
    if (!test_hooks_on()) return -1;
    uint32_t s; int e; int n = tt_wl_test_grab(&s, &e);
    if (serial) *serial = s;
    if (edges) *edges = e;
    return n;
}
/* test hook: explicit sync of swapchains on other processes' windows (vulkan.cpp, tt_xp_test) */
static WINAPI int tt_TitaniaXpTest(HWND h, int what) { return test_hooks_on() ? tt_xp_test(h, what) : -1; }
/* test hook: what another process's embedded child shows at a point of top's surface (tt_xembed_test);
 * top NULL, x -1: the cursor shape last given to the compositor; top NULL, x -2: a crafted embed
 * channel of this process (tt_xembed_test_raw: y the scenario, out[0] the child, out[1] the parent); x -5: our
 * broker answers "did you ask" (HB_WINASK) with "no" y ms late; x -8: our embedded children read XE_ORIGIN y ms late;
 * x -9: the next time one of our windows' embedded children is placed takes y ms before its lock (y 0: -1 once it does);
 * x -11: tt_xembed_test_focus = y (y < 0: only asked) */
static WINAPI int64_t tt_TitaniaXembedTest(HWND top, int x, int y, uint64_t *out)
{
    if (!test_hooks_on()) return -3;
    if (!top && x == -1) return tt_wl_test_cursor_idc();
    if (!top && x == -2) return out ? tt_xembed_test_raw((HWND)(uintptr_t)out[0], (HWND)(uintptr_t)out[1], y, out) : -3;
    if (!top && x == -5) { extern int tt_hb_test_winask_delay; __atomic_store_n(&tt_hb_test_winask_delay, y, __ATOMIC_RELAXED); return 0; }   /* our HB_WINASK answers y ms late */
    if (!top && x == -8) { extern int tt_xembed_test_delay; __atomic_store_n(&tt_xembed_test_delay, y, __ATOMIC_RELAXED); return 0; }
    if (!top && x == -9) { extern int tt_xembed_test_place; if (y > 0) __atomic_store_n(&tt_xembed_test_place, y, __ATOMIC_RELAXED); return __atomic_load_n(&tt_xembed_test_place, __ATOMIC_RELAXED); }
    if (!top && x == -11) { extern int tt_xembed_test_focus; if (y >= 0) __atomic_store_n(&tt_xembed_test_focus, y, __ATOMIC_RELEASE); return __atomic_load_n(&tt_xembed_test_focus, __ATOMIC_ACQUIRE); }
    uint64_t o[4]; int64_t r = tt_xembed_test(top, x, y, o);
    if (out) memcpy(out, o, sizeof o);
    return r;
}
/* test hooks: linux-dmabuf feedback (wayland.cpp) and the presenter's choice of modifiers (xwindow.cpp).
 *   what 0: a feedback of two tranches (a: scan-out, b: the rest; indices, counts in bytes) over
 *           `table` (size bytes) -> the pairs in out (tt_dmabuf_fmt[max]), their number
 *   what 1: table = a tt_xp_formats' entries (size of them), a = the device's modifiers (na of them),
 *           nb = the DRM format -> the modifiers in out (uint64_t[max]), the scan-out ones first;
 *           their number, the number of scan-out ones << 16
 *   what 2: what the lists of windows look like from now on: size 0 = as they are, 1 = every pair of
 *           a fullscreen window's surface feedback is scan-out, 2 = every pair but those with the
 *           modifier *a (uint64_t), | 4 = in reverse order
 *   what 3: table, size, a, na, nb as for 1, b = uint64_t[2]: a swapchain's modifier and whether the
 *           driver refused the scan-out ones for it -> 1 if a new swapchain would be allocated better
 *           (VK_SUBOPTIMAL_KHR), else 0
 *   what 4: the newest channel another process has to window (HWND)size -> out = uint64_t[9] (max >= 9),
 *           see tt_xp_owner_info
 *   what 5: 1 if a presenter of this process on window (HWND)size keeps other processes' frames from
 *           being committed, else 0
 *   what 6: SO_SNDBUF = na for the live channels to window (HWND)size (a presenter's socket that is
 *           full soon)
 *   what 7: 1 if this process can offer explicit sync at all (the compositor has linux-drm-syncobj-v1 and
 *           TITANIA_EXPLICIT_SYNC is not 0), whatever presents on a window now, else 0 */
static WINAPI int tt_TitaniaDmabufTest(int what, const void *table, UINT size, const void *a, UINT na, const void *b, UINT nb, void *out, int max)
{
    if (!test_hooks_on()) return -1;
    if (what == 0) return tt_wl_test_dmabuf_feedback(table, size, a, na, b, nb, (tt_dmabuf_fmt *)out, max);
    if (what == 2) {
        uint64_t m = 0;
        if (a && na >= sizeof m && !tt_probe_peek_copy(&m, a, sizeof m)) return -1;
        tt_wl_test_dmabuf_scanout((int)size, m);
        return 0;
    }
    if (what == 4) {
        uint64_t info[9] = {};
        return out && max >= 9 && tt_xp_owner_info((HWND)(uintptr_t)size, info) &&
               tt_probe_poke_copy(out, info, sizeof info) ? 0 : -1;
    }
    if (what == 5) { tt_window *w = tt_window_get((HWND)(uintptr_t)size); return w ? tt_wl_remote_blocked(w) : -1; }
    if (what == 6) return tt_xp_owner_sndbuf((HWND)(uintptr_t)size, (int)na) ? 0 : -1;
    if (what == 7) return tt_xp_explicit_sync() && tt_wl_syncobj_available();
    if ((what != 1 && what != 3) || size > TT_XP_MAX_FORMATS || (size && !table) || (na && !a) ||
        (what == 1 && (max < 0 || (UINT)max < na || (na && !out))) || (what == 3 && !b))
        return -1;
    std::vector<tt_dmabuf_fmt> tbl;
    if (size) {
        size_t tbytes = 0;
        if (!tt::checked_mul((size_t)size, sizeof(tt_dmabuf_fmt), &tbytes) || !tt::try_vec_grow(tbl, size))
            return -1;
        tbl.resize(size);
        if (!tt_probe_peek_copy(tbl.data(), table, tbytes)) return -1;
    }
    std::vector<uint64_t> mods_in;
    if (na) {
        size_t abytes = 0;
        if (!tt::checked_mul((size_t)na, sizeof(uint64_t), &abytes) || !tt::try_vec_grow(mods_in, na))
            return -1;
        mods_in.resize(na);
        if (!tt_probe_peek_copy(mods_in.data(), a, abytes)) return -1;
    }
    uint64_t sw[2] = {};
    if (what == 3 && !tt_probe_peek_copy(sw, b, sizeof sw)) return -1;
    std::vector<uint64_t> mods_out;
    if (what == 1 && na) {
        size_t obytes = 0;
        if (!tt::checked_mul((size_t)na, sizeof(uint64_t), &obytes) || !tt_probe_write(out, obytes) ||
            !tt::try_vec_grow(mods_out, na))
            return -1;
        mods_out.resize(na);
    }
    static tt_xp_formats f;
    static pthread_mutex_t l = PTHREAD_MUTEX_INITIALIZER;
    uint32_t nscan = 0, n = 0;
    int sub = 0;
    {
        tt::SysvScopedLock lock(l);
        f.count = size;
        if (size) memcpy(f.f, tbl.data(), (size_t)size * sizeof f.f[0]);
        if (what == 3) sub = tt_xp_suboptimal(&f, nb, mods_in.data(), na, sw[0], sw[1] != 0) ? 1 : 0;
        else n = tt_xp_pick_modifiers(&f, nb, mods_in.data(), na, mods_out.data(), &nscan);
    }
    if (what == 3) return sub;
    if (n && !tt_probe_poke_copy(out, mods_out.data(), (size_t)n * sizeof(uint64_t))) return -1;
    return (int)(n | (nscan << 16));
}
static WINAPI DWORD tt_GetMessagePos(void) { return (DWORD)(uint16_t)last_msg_pt.x | ((DWORD)(uint16_t)last_msg_pt.y << 16); }
tt_user32::FiberProxy<ULONG_PTR> tt_user32::injected_extra;             /* dwExtraInfo of the current SendInput event */
__thread LPARAM tt_user32::last_msg_extra;                /* per-thread GetMessageExtraInfo / SetMessageExtraInfo value */
static WINAPI LPARAM tt_GetMessageExtraInfo(void) { return last_msg_extra; }
static WINAPI LPARAM tt_SetMessageExtraInfo(LPARAM lp)
{
    LPARAM prev = last_msg_extra;
    last_msg_extra = lp;
    return prev;
}

#define TT_NOSP __attribute__((no_stack_protector))
extern void tt_user_ensure_gui_thread(void);   /* user32.cpp */
/* input seen with PM_NOREMOVE and dropped: that entry goes, not whatever comes first now (a window procedure or hook ran
 * since and may have retrieved messages itself) */
void tt_user32::drop_input(const MSG *m)
{
    struct tt_msgq *q = my_queue();
    msgq_guard l(q);
    for (int i = q->head; i != q->tail; i = (i + 1) & q->mask) {
        const MSG &e = q->e[i].msg;
        if ((q->e[i].qs & (QS_POSTED_ | QS_INTERNAL_)) || e.hwnd != m->hwnd || e.message != m->message || e.wParam != m->wParam || e.lParam != m->lParam || e.time != m->time) continue;
        remove_entry(q, i);
        return;
    }
}
static inline bool msg_hwnd_valid(HWND h)
{
    return !h || thread_filter(h) || tt_window_get(h) || tt_xwin_owner(h, NULL);
}
/* the mouse button a button message is for, as hit_test_input leaves it (client or non-client, a double-click is a
 * press): +VK pressed, -VK released, 0 none (bug: double-clicks, non-client and X buttons left the sync state as it was) */
static int msg_button(UINT msg, WPARAM wp)
{
    if (msg >= 0x00A1 && msg <= 0x00AD) msg += WM_LBUTTONDOWN - 0x00A1;   /* WM_NC*BUTTON*: as the client message */
    switch (msg) {
    case WM_LBUTTONDOWN: case 0x0203 /* WM_LBUTTONDBLCLK */: return 0x01;
    case WM_RBUTTONDOWN: case 0x0206 /* WM_RBUTTONDBLCLK */: return 0x02;
    case WM_MBUTTONDOWN: case 0x0209 /* WM_MBUTTONDBLCLK */: return 0x04;
    case WM_LBUTTONUP: return -0x01;
    case WM_RBUTTONUP: return -0x02;
    case WM_MBUTTONUP: return -0x04;
    case WM_XBUTTONDOWN: case 0x020D /* WM_XBUTTONDBLCLK */: case WM_XBUTTONUP: {
        int vk = HIWORD_(wp) == 1 ? 0x05 /* VK_XBUTTON1 */ : HIWORD_(wp) == 2 ? 0x06 /* VK_XBUTTON2 */ : 0;
        return msg == WM_XBUTTONUP ? -vk : vk;
    }
    }
    return 0;
}
/* the thread's key state (GetKeyState) follows input as it is removed, before the WH_KEYBOARD hook sees it
 * (Win11: a hook's GetKeyState(VK_MENU) has Alt down for its key-down, up for its key-up) */
static __attribute__((noinline)) void sync_keys_from_input(MSG *m, uint16_t src, bool update)
{
    struct tt_msgq *dq = my_queue();
    if (src && dq != &dead_queue) {
        if (m->message == WM_KEYDOWN || m->message == 0x0104 /* WM_SYSKEYDOWN */ ||
            m->message == WM_KEYUP || m->message == 0x0105 /* WM_SYSKEYUP */) {
            bool down = (m->message == WM_KEYDOWN || m->message == 0x0104);
            uint8_t vk = (uint8_t)(m->wParam & 0xFF);
            bool prev_down = (dq->sync_keys[vk] & 0x80) != 0;
            if (prev_down) m->lParam |= (LPARAM)0x40000000L;
            else m->lParam &= ~(LPARAM)0x40000000L;
            if (!update) return;
            auto upd = [&](uint8_t k) {
                if (down) {
                    bool was = (dq->sync_keys[k] & 0x80) != 0;
                    dq->sync_keys[k] |= 0x80;
                    if (!was && !(m->lParam & 0x40000000)) dq->sync_keys[k] ^= 1;   /* any key toggles, not only the locks (Win11 26100: 'J') */
                } else {
                    dq->sync_keys[k] &= (uint8_t)~0x80;
                }
            };
            if (vk == 0x10 || vk == 0x11 || vk == 0x12) {
                uint8_t sc = (uint8_t)((m->lParam >> 16) & 0xFF);
                bool ext = (m->lParam & (1L << 24)) != 0;
                uint8_t lvk = vk == 0x10 ? 0xA0 : vk == 0x11 ? 0xA2 : 0xA4;
                uint8_t side;
                if (vk == 0x10) {
                    if (sc == 0x36) side = 0xA1;
                    else if (sc == 0x2A) side = 0xA0;
                    else {
                        bool r_async = (__atomic_load_n(&key_state[0xA1], __ATOMIC_RELAXED) & 0x80) != 0;
                        bool r_sync = (dq->sync_keys[0xA1] & 0x80) != 0;
                        side = (r_async == down && r_sync != down) ? 0xA1 : 0xA0;
                    }
                } else {
                    side = ext ? (uint8_t)(lvk + 1) : lvk;
                }
                upd(side);
                /* the other side changed with no message for it (released while another window had the focus):
                 * its state now, as GetKeyState would pull it (bug: a stale side kept the generic key down) */
                uint8_t other = side == lvk ? (uint8_t)(lvk + 1) : lvk;
                uint64_t oseq = __atomic_load_n(&key_async_seq[other], __ATOMIC_ACQUIRE);
                if (__atomic_load_n(&dq->sync_key_seq[other], __ATOMIC_ACQUIRE) != oseq) {
                    dq->sync_keys[other] = __atomic_load_n(&key_state[other], __ATOMIC_RELAXED);
                    __atomic_store_n(&dq->sync_key_seq[other], oseq, __ATOMIC_RELEASE);
                }
                /* bit 0 of the generic key and of the mouse buttons does not toggle: not recorded (Windows question 109c, only 'J' is) */
                if ((dq->sync_keys[lvk] | dq->sync_keys[lvk + 1]) & 0x80) dq->sync_keys[vk] |= 0x80;
                else dq->sync_keys[vk] &= (uint8_t)~0x80;
            } else {
                upd(vk);
            }
        } else if (update) {
            if (int b = msg_button(m->message, m->wParam)) {
                if (b > 0) dq->sync_keys[b] |= 0x80; else dq->sync_keys[-b] &= (uint8_t)~0x80;
            }
        }
    }
}
static void run_internal(MSG *m)
{
    if (m->message == TT_WM_CONFIGURE) handle_internal(m);
    else ((void (*)(void *))m->wParam)((void *)m->lParam);
}
static WINAPI __attribute__((noinline)) BOOL peek_message_w_slow(MSG *dst, HWND h, UINT a, UINT b, UINT flags, bool quit_stays)
{
    if (__builtin_expect(h != NULL, 0) && !msg_hwnd_valid(h)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    /* the program's structure is written last, without the queue lock: a wild pointer faults in the program instead
     * of leaving the lock taken for good (Wine user32:msg peeks with NULL) */
    MSG msg, *m = &msg;
    for (;;) {
        bool hw, queued;   /* queued: the entry is still in the queue (dropped at most once, from `seen`) */
        LPARAM extra = 0;
        uint16_t src = 0;
        uint32_t qs = flags >> 16;   /* PM_QS_*: which classes */
        if (!peek(quit_stays, m, h, a, b, flags & PM_REMOVE, &hw, qs, &extra, &src, &queued)) {
            if (flags & PM_REMOVE) {
                uint64_t now100 = now_100ns();
                uint64_t last = __atomic_load_n(&idle_peek_fast_100ns, __ATOMIC_RELAXED);
                if (__builtin_expect(!last || now100 < last || (now100 - last) >= 500000ull, 0))
                    idle_peek_empty(now100);
            }
            return FALSE;
        }
        if (src == SRC_INTERNAL) { run_internal(m); continue; }
        MSG seen = *m;
        if (hw && !hit_test_input(m, flags & PM_REMOVE, src, extra, &seen, &queued)) {   /* nowhere to go, or a WH_MOUSE hook: dropped */
            if (queued) drop_input(&seen);
            continue;
        }
        uint32_t hooks = __atomic_load_n(&hook_mask, __ATOMIC_RELAXED) & (HOOK_BIT(WH_GETMESSAGE_) | HOOK_BIT(WH_KEYBOARD_) | HOOK_BIT(WH_MOUSE_));
        /* (src: input, not a message a program posted) */
        if (src) sync_keys_from_input(m, src, (flags & PM_REMOVE) != 0);
        if (__builtin_expect(hooks, 0) && src && !hw) {
            bool eaten;
            { input_src_scope scope(src); eaten = input_hook_eats(m, flags & PM_REMOVE, extra, &seen, &queued); }
            if (eaten) { if (queued) drop_input(&seen); continue; }
        }
        if (queued && (flags & PM_REMOVE)) drop_input(&seen);
        if (flags & PM_REMOVE) {
            if (m->message == 0x00FF /* WM_INPUT */) {
                static __thread HANDLE cur_raw_input;
                if (cur_raw_input && cur_raw_input != (HANDLE)m->lParam) raw_invalidate(cur_raw_input);
                cur_raw_input = (HANDLE)m->lParam;
            }
            last_msg_time = m->time; last_msg_pt = m->pt; last_msg_extra = extra; msg_src_stash(m, src);
            if (__builtin_expect(__atomic_load_n(&tt_imm_has_installed, __ATOMIC_RELAXED) != 0, 0) &&
                (m->message == WM_KEYDOWN || m->message == WM_KEYUP || m->message == 0x0104 || m->message == 0x0105))
                tt_imm_filter_key_msg(m);
        }
        if (__builtin_expect(hooks, 0)) {
            input_src_scope scope(src);
            call_hooks(WH_GETMESSAGE_, 0 /* HC_ACTION */, flags & PM_REMOVE, (LPARAM)m);   /* it may change the message */
        }
        if (__builtin_expect(!dst, 0)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }   /* the message is gone all the same */
        *dst = msg;
        if (__builtin_expect(__atomic_load_n(&idle_peek_notified, __ATOMIC_RELAXED) != 0, 0)) idle_peek_got_msg();
        return TRUE;
    }
}
bool tt_user_take_msg(void *m, HWND h, UINT first, UINT last)
{
    return peek_message_w_slow((MSG *)m, h, first, last, PM_REMOVE, true);
}
bool tt_user_quit_pending(void) { return __atomic_load_n(&my_queue()->quit, __ATOMIC_ACQUIRE); }
WINAPI TT_NOSP BOOL tt_user32::tt_PeekMessageW(MSG *m, HWND h, UINT a, UINT b, UINT flags)
{
    if (__builtin_expect(__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED) != 0, 0))
        tt_gdi_flush_held_ms();
    tt_thread *me = tt_current();
    struct tt_msgq *q = me ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;
    if (__builtin_expect(!h && q && q != &dead_queue && !paint_batch.get(), 1)) {
        uint32_t qs = flags >> 16;
        uint32_t mask = qs ? qs : 0xFFFF;
        if (mask & QS_POSTMESSAGE_) mask |= QS_ALLPOSTMESSAGE_ | QS_TIMER_ | QS_HOTKEY_;
        if (mask & QS_RAWINPUT_) mask |= QS_KEY_ | QS_MOUSEMOVE_ | QS_MOUSEBUTTON_;
        uint64_t due = __atomic_load_n(&q->earliest_due, __ATOMIC_ACQUIRE);
        if (!(__atomic_load_n(&q->changed, __ATOMIC_ACQUIRE) & (mask | QS_SENDMESSAGE_)) &&
            !__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&q->quit, __ATOMIC_ACQUIRE) &&
            !quit_qs_sticky &&
            !__atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE)) {
            uint64_t now100 = now_100ns();
            bool want_timer = (mask & QS_TIMER_) && (range_matches(a, b, WM_TIMER) || range_matches(a, b, 0x0118u /* WM_SYSTIMER */));
            if (due == ~0ull || now100 < due || !want_timer) {
                if ((mask & QS_TIMER_) && due != ~0ull && now100 >= due)
                    __atomic_store_n(&q->timers_seen, now100 + 1, __ATOMIC_RELEASE);
                __atomic_store_n(&q->last_pump_100ns, now100, __ATOMIC_RELEASE);
                if (flags & PM_REMOVE) {
                    uint64_t last = __atomic_load_n(&idle_peek_fast_100ns, __ATOMIC_RELAXED);
                    if (__builtin_expect(!last || now100 < last || (now100 - last) >= 500000ull, 0))
                        idle_peek_empty(now100);
                }
                return FALSE;
            }
        }
    }
    return peek_message_w_slow(m, h, a, b, flags, false);
}
static void msg_wait_left(void *msg_waiting) { if (msg_waiting) __atomic_sub_fetch((uint32_t *)msg_waiting, 1, __ATOMIC_RELEASE); }
static WINAPI __attribute__((noinline)) BOOL get_message_w_wait(MSG *m, HWND h, UINT a, UINT b)
{
    tt_thread *me = tt_ensure_thread();
    if (!m) { tt_set_last_error(998 /* ERROR_NOACCESS */); return -1; }
    if (!msg_hwnd_valid(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return -1; }
    if (tt_PeekMessageW(m, h, a, b, PM_REMOVE)) return m->message != WM_QUIT;
    tt::UnwindUndo on_unwind((void *)nullptr, msg_wait_left, true);   /* at_end=true: longjmp/TerminateThread decrements msg_waiting */
    tt::UnwindUndo on_idle((void *)nullptr, idle_leave, true);   /* at_end=true: TerminateThread decrements s->waiters */
    tt_nosuspend_enter();
    __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST);
    on_unwind.held(&me->msg_waiting);
    void *idle_s = idle_enter();
    on_idle.held(idle_s);
    tt_nosuspend_leave();
    auto leave_wait = [&] {
        tt_nosuspend_enter();
        on_idle.end();
        idle_leave(idle_s);
        on_unwind.end();
        __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
        tt_nosuspend_leave();
    };
    static __thread unsigned getmsg_spin_misses, getmsg_spin_skips;
    bool spun = false;
    for (;;) {
        uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
        if (!msg_hwnd_valid(h)) {
            leave_wait();
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return -1;
        }
        if (tt_PeekMessageW(m, h, a, b, PM_REMOVE)) {
            leave_wait();
            return m->message != WM_QUIT;
        }
        uint64_t due = next_timer_due(h, a, b);
        struct timespec abs;
        const struct timespec *pabs = NULL;
        if (due != ~0ull) {
            uint64_t cur = now_100ns();
            if (due <= cur) continue;
            uint64_t rem_100ns = due - cur;
            if (rem_100ns <= 250ull) {
                while (now_100ns() < due && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                    __builtin_ia32_pause();
                continue;
            }
            if (rem_100ns_to_mono_abs(rem_100ns, &abs)) pabs = &abs;
        }
        if (!spun) {
            spun = true;
            int base = tt_wait_spin_budget();
            int spin = 0;
            if (base > 0) {
                if (getmsg_spin_misses >= 3u) {
                    if (++getmsg_spin_skips >= 32u) { getmsg_spin_skips = 0; spin = (base + 3) >> 2; }
                } else {
                    getmsg_spin_skips = 0;
                    spin = getmsg_spin_misses == 2u ? ((base + 3) >> 2)
                         : getmsg_spin_misses == 1u ? ((base + 1) >> 1) : base;
                }
            }
            if (spin > 0) {
                bool woke = false;
                for (int sp = 0; sp < spin; sp++) {
                    if (__atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) != seq ||
                        (due != ~0ull && now_100ns() >= due)) { woke = true; break; }
                    __builtin_ia32_pause();
                }
                if (woke) {
                    if (getmsg_spin_misses) getmsg_spin_misses--;
                    continue;
                }
                if (getmsg_spin_misses < 3u) getmsg_spin_misses++;
            }
        }
        msg_futex_wait_abs(me, seq, pabs);
    }
}
static WINAPI TT_NOSP BOOL tt_GetMessageW(MSG *m, HWND h, UINT a, UINT b)
{
    if (__builtin_expect(!m || h != NULL, 0))
        return get_message_w_wait(m, h, a, b);
    if (__builtin_expect(tt_PeekMessageW(m, NULL, a, b, PM_REMOVE), 1))
        return m->message != WM_QUIT;
    return get_message_w_wait(m, NULL, a, b);
}
/* the A forms: characters in the ANSI code page, a double-byte one as two WM_CHARs (bug: aliases of the
 * W functions; the queue held whatever post_chars had guessed for the window) */
static WINAPI __attribute__((noinline, cold)) BOOL ms_get_trail_take(MSG *m, HWND h, UINT a, UINT b, bool remove)
{
    return get_trail_take(m, h, a, b, remove) ? TRUE : FALSE;
}
static WINAPI __attribute__((noinline, cold)) void ms_msg_wtoa(MSG *m, bool remove)
{
    msg_wtoa(m, remove);
}
static inline bool msg_is_value_char(UINT m)
{
    return is_char_msg(m) || m == 0x0286 || m == 0x002F || m == 0x0120 || m == 0x00CC;
}
static WINAPI TT_NOSP BOOL tt_PeekMessageA(MSG *m, HWND h, UINT a, UINT b, UINT flags)
{
    if (__builtin_expect(get_trail.message != 0, 0) && ms_get_trail_take(m, h, a, b, (flags & PM_REMOVE) != 0)) return TRUE;
    if (!tt_PeekMessageW(m, h, a, b, flags)) return FALSE;
    if (__builtin_expect(m && msg_is_value_char(m->message), 0))
        ms_msg_wtoa(m, (flags & PM_REMOVE) != 0);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetMessageA(MSG *m, HWND h, UINT a, UINT b)
{
    if (__builtin_expect(get_trail.message != 0, 0) && ms_get_trail_take(m, h, a, b, true)) return TRUE;
    BOOL r = tt_GetMessageW(m, h, a, b);
    if (r == -1) return -1;
    if (__builtin_expect(m && msg_is_value_char(m->message), 0))
        ms_msg_wtoa(m, true);
    return r;
}
/* MsgWaitForMultipleObjectsEx: what wakes it. New messages of the mask's classes (since GetQueueStatus /
 * PeekMessage last looked), or with MWMO_INPUTAVAILABLE any of them in the queue. Titania's internal
 * messages wake it too; they are handled here and the wait goes on. */
static tt::FiberVal<uint32_t> mw_mask;
static tt::FiberVal<bool> mw_available;
static bool msgwait_ready_ex(bool internal)
{
    struct tt_msgq *q = my_queue();
    uint32_t cur_mask = mw_mask.get();
    bool cur_avail = mw_available.get();
    /* Lock-free fast path when no timer is due (queue_wake_bits has no timer side effects):
     * avoids q->lock + ring scan on every MsgWaitForMultipleObjectsEx probe/wakeup. */
    uint64_t due = __atomic_load_n(&q->earliest_due, __ATOMIC_ACQUIRE);
    if (due == ~0ull || now_100ns() < due) {
        uint32_t ch = __atomic_load_n(&q->changed, __ATOMIC_ACQUIRE);
        if (ch & cur_mask) return true;
        bool has_internal = internal && msgq_n(q, QS_INTERNAL_) > 0;
        if (!has_internal) {
            if (!cur_avail) return false;
            if (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE) &&
                !__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE) &&
                !__atomic_load_n(&q->quit, __ATOMIC_ACQUIRE) &&
                !quit_qs_sticky &&
                (!(cur_mask & QS_PAINT_) || !__atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE)))
                return false;
        }
    }
    uint32_t wake = queue_wake_bits(q);
    if (internal && (wake & QS_INTERNAL_)) return true;
    uint32_t ch = __atomic_load_n(&q->changed, __ATOMIC_ACQUIRE);
    return (ch & cur_mask) || (cur_avail && (wake & cur_mask));
}
static bool msgwait_ready(void) { return msgwait_ready_ex(true); }
/* runs Titania's internal messages (MsgWaitForMultipleObjects), but not input-ordered ones behind a
 * queued key: they wait for the program to retrieve it (bug: run at once, the input method's commit
 * overtook a key already queued; then, behind any input, a mouse move held them back too) */
static void drain_internal(struct tt_msgq *q)
{
    for (;;) {
        MSG m; bool found = false, key_before = false;
        msgq_lock(q);
        for (int i = q->head; i != q->tail; i = (i + 1) & q->mask) {
            uint16_t c = q->e[i].qs;
            if (!(c & QS_INTERNAL_)) { if (key_class(c, q->e[i].msg.message)) key_before = true; continue; }
            if ((c & QS_KEY_) && key_before) continue;
            m = q->e[i].msg; remove_entry(q, i); internal_left_locked(q, c); found = true; break;
        }
        msgq_unlock(q);
        if (!found) return;
        run_internal(&m);
    }
}
extern bool tt_process_is_shutting_down(void);
struct MsgWaitOwner { tt_thread *t; MsgWaitOwner *next; };
static constexpr unsigned MSG_WAIT_POOL_CAP = 64;
static MsgWaitOwner *g_msg_wait_pool[MSG_WAIT_POOL_CAP];
static int32_t g_msg_wait_pool_n = 0;
static uint32_t g_msg_wait_pool_hint = 0;
static MsgWaitOwner *msg_wait_pool_try_pop(void)
{
    if (__atomic_load_n(&g_msg_wait_pool_n, __ATOMIC_ACQUIRE) <= 0) return nullptr;
    unsigned start = __atomic_load_n(&g_msg_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < MSG_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (MSG_WAIT_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_msg_wait_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (MsgWaitOwner *o = __atomic_exchange_n(&g_msg_wait_pool[idx], (MsgWaitOwner *)nullptr, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_msg_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_msg_wait_pool_hint, idx, __ATOMIC_RELAXED);
            return o;
        }
    }
    return nullptr;
}
static bool msg_wait_pool_try_push(MsgWaitOwner *o)
{
    if (!o || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_msg_wait_pool_n, __ATOMIC_RELAXED) >= (int32_t)MSG_WAIT_POOL_CAP) return false;
    o->t = nullptr;
    o->next = nullptr;
    unsigned start = __atomic_load_n(&g_msg_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < MSG_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (MSG_WAIT_POOL_CAP - 1u);
        if (__atomic_load_n(&g_msg_wait_pool[idx], __ATOMIC_RELAXED) != nullptr) continue;
        MsgWaitOwner *exp = nullptr;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_msg_wait_pool[idx], &exp, o, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_msg_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_msg_wait_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
static void msg_wait_recycle(MsgWaitOwner *o)
{
    if (!o) return;
    if (!msg_wait_pool_try_push(o)) delete o;
}
static MsgWaitOwner *g_msg_wait_retired = nullptr;
static void msg_wait_drain_retired(void);
TT_RETIRE_DRAIN_HOOK(g_msg_wait_drain_hook, msg_wait_drain_retired)
static void msg_wait_repush(void *p)
{
    auto *rem = static_cast<MsgWaitOwner *>(p);
    if (!rem) return;
    MsgWaitOwner *tail = rem;
    while (tail->next) tail = tail->next;
    MsgWaitOwner *h = __atomic_load_n(&g_msg_wait_retired, __ATOMIC_RELAXED);
    do { tail->next = h; }
    while (!__atomic_compare_exchange_n(&g_msg_wait_retired, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_msg_wait_drain_hook);
}
static void msg_wait_drain_retired(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_msg_wait_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_msg_wait_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, msg_wait_repush, /*at_end=*/true);
    MsgWaitOwner *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_msg_wait_retired, (MsgWaitOwner *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        MsgWaitOwner *cur = list;
        if (tt_thread *t = cur->t) {
            cur->t = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_thread_unref(t);
        }
        bool recycled = false;
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = nullptr;
            repush.held(list);
            recycled = msg_wait_pool_try_push(cur);
        }
        if (!recycled) delete cur;
    }
    repush.end();
}
static void msg_wait_owner_leave(void *p)
{
    auto *o = static_cast<MsgWaitOwner *>(p);
    if (!o) return;
    if (o->t) msg_wait_left(&o->t->msg_waiting);
    if (tt_unwind_ending || tt_nosuspend) {
        MsgWaitOwner *h = __atomic_load_n(&g_msg_wait_retired, __ATOMIC_RELAXED);
        do { o->next = h; }
        while (!__atomic_compare_exchange_n(&g_msg_wait_retired, &h, o, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_msg_wait_drain_hook);
    } else {
        tt_thread *t = o->t;
        msg_wait_recycle(o);
        if (t) tt_thread_unref(t);
    }
}
static WINAPI __attribute__((noinline)) DWORD msg_wait_slow(DWORD n, const HANDLE *hs, DWORD ms, DWORD mask, DWORD flags)
{
    if (__builtin_expect(__atomic_load_n(&g_msg_wait_retired, __ATOMIC_RELAXED) != nullptr, 0))
        msg_wait_drain_retired();
    tt_thread *me = tt_ensure_thread();
    struct tt_msgq *q = queue_of(me);
    __atomic_store_n(&q->last_pump_100ns, now_100ns(), __ATOMIC_RELEASE);
    uint32_t saved_mask; bool saved_avail;   /* an APC may wait too */
    bool idle_counted = ((mask & 0xFFFF & ~QS_INTERNAL_) != 0) && ms != 0;
    /* Restore fiber-local wait mask on SEH unwind; msg_waiting and idle_s use at_end=true carrying original `me`. */
    tt::UnwindUndo on_unwind([&] {
        saved_mask = mw_mask.get(); saved_avail = mw_available.get();
        return (void *)(uintptr_t)(saved_mask | (saved_avail ? 0x10000u : 0));
    }, [](void *p) {
        mw_mask.set((uint32_t)(uintptr_t)p & 0xFFFFu); mw_available.set((((uintptr_t)p >> 16) & 1u) != 0);
    });
    tt::UnwindUndo on_wait((void *)nullptr, msg_wait_owner_leave, true);   /* at_end=true: DeleteFiber/TerminateThread/SEH decrements original me */
    tt::UnwindUndo on_idle((void *)nullptr, idle_leave, true);   /* at_end=true: TerminateThread decrements s->waiters */
    mw_mask.set(mask & 0xFFFF & ~QS_INTERNAL_); mw_available.set((flags & 4 /* MWMO_INPUTAVAILABLE */) != 0);
    bool all = flags & 1 /* MWMO_WAITALL */, alertable = flags & 2 /* MWMO_ALERTABLE */;
    MsgWaitOwner *wait_o = nullptr;
    void *idle_s = nullptr;
    if (idle_counted) {
        tt_nosuspend_enter();
        wait_o = msg_wait_pool_try_pop();
        if (!wait_o) wait_o = new (std::nothrow) MsgWaitOwner{};
        if (wait_o) {
            wait_o->t = me;
            wait_o->next = nullptr;
            tt_thread_ref(me);
            __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST);
            on_wait.held(wait_o);
            idle_s = idle_enter();
            on_idle.held(idle_s);
        }
        tt_nosuspend_leave();
    }
    uint64_t cur0 = (ms == INFINITE || ms == 0) ? 0ull : now_100ns();
    uint64_t deadline = (ms == INFINITE) ? ~0ull : (ms == 0 ? 0ull : cur0 + (uint64_t)ms * 10000ull);
    bool first = true;
    DWORD r;
    for (;;) {
        uint64_t target = deadline;
        uint64_t tdue = (ms == 0) ? ~0ull : next_unseen_timer_due(q);
        bool timer_cut = (tdue != ~0ull && tdue < target);
        if (timer_cut) target = tdue;   /* a timer coming due is a new QS_TIMER */
        uint64_t rem_100ns;
        if (target == ~0ull) rem_100ns = ~0ull;
        else if (target == 0) rem_100ns = 0;
        else {
            uint64_t cur = (first && cur0) ? cur0 : now_100ns();
            rem_100ns = target > cur ? (target - cur) : 0;
        }
        first = false;
        if (!all && msgwait_ready()) {
            /* Win11 26100 (msgqueue.c:236): a waiting message is reported before a signalled object and before APCs */
            r = WAIT_OBJECT_0 + n;
        } else if (n == 0 && !alertable) {
            if (rem_100ns == 0) {
                r = msgwait_ready() ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
            } else {
                tt::UnwindUndo on_mw((void *)nullptr, msg_wait_left, true);
                if (!idle_counted) {
                    tt::NoStop ns;
                    __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST);
                    on_mw.held(&me->msg_waiting);
                }
                for (;;) {
                    uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
                    if (msgwait_ready()) { r = WAIT_OBJECT_0; break; }
                    struct timespec abs;
                    const struct timespec *pabs = NULL;
                    if (target != ~0ull) {
                        uint64_t c2 = now_100ns();
                        if (c2 >= target) { r = WAIT_TIMEOUT; break; }
                        if (target - c2 <= 250ull) {
                            while (now_100ns() < target && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                                __builtin_ia32_pause();
                            continue;
                        }
                        if (rem_100ns_to_mono_abs(target - c2, &abs)) pabs = &abs;
                    }
                    msg_futex_wait_abs(me, seq, pabs);
                }
                if (!idle_counted) {
                    tt::NoStop ns;
                    on_mw.end();
                    __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
                }
            }
        } else if (target == ~0ull || rem_100ns == 0 || rem_100ns >= 10000ull) {
            uint32_t rem_sub = 0;
            DWORD wait_ms = (target == ~0ull) ? INFINITE : (DWORD)tt_div64_32(rem_100ns, 10000u, &rem_sub);
            r = tt_wait_ex(n, hs, all, wait_ms, alertable, (n > 0 && !all && wait_ms == 0) ? NULL : msgwait_ready);
            if (r == WAIT_TIMEOUT && target != ~0ull && rem_sub > 0 && now_100ns() < target)
                continue;   /* floor finished whole ms; loop to finish sub-ms tail without +1 ms overshoot */
        } else {
            /* Sub-ms tail (0 < rem_100ns < 1 ms) with handles or alertable: poll objects/APCs
             * immediately, then sleep in <= 100 us absolute-futex slices on wake_seq until target. */
            r = tt_wait_ex(n, hs, all, 0, alertable, (n > 0 && !all) ? NULL : msgwait_ready);
            if (r == WAIT_TIMEOUT) {
                tt::UnwindUndo on_mw((void *)nullptr, msg_wait_left, true);
                if (!idle_counted) {
                    tt::NoStop ns;
                    __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST);
                    on_mw.held(&me->msg_waiting);
                }
                for (;;) {
                    uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
                    if (!all && msgwait_ready()) { r = WAIT_OBJECT_0 + n; break; }
                    r = tt_wait_ex(n, hs, all, 0, alertable, (n > 0 && !all) ? NULL : msgwait_ready);
                    if (r != WAIT_TIMEOUT) break;
                    uint64_t c2 = now_100ns();
                    if (c2 >= target) { r = WAIT_TIMEOUT; break; }
                    uint64_t step = target - c2;
                    if (step <= 250ull) {
                        while (now_100ns() < target && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                            __builtin_ia32_pause();
                        continue;
                    }
                    if (step > 1000ull) step = 1000ull;   /* 100 us slice */
                    struct timespec slice_abs;
                    if (rem_100ns_to_mono_abs(step, &slice_abs))
                        msg_futex_wait_abs(me, seq, &slice_abs);
                }
                if (!idle_counted) {
                    tt::NoStop ns;
                    on_mw.end();
                    __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
                }
            }
        }
        if (r == WAIT_OBJECT_0 + n) {
            bool ready = false;
            if (msgq_n(q, QS_INTERNAL_) > 0 && (queue_wake_bits(q) & QS_INTERNAL_)) {
                /* a procedure called in there may look at the queue: what came before or meanwhile is then no longer new (bug: slept on) */
                auto queued = [q] { return msgq_used(q) - msgq_n(q, QS_INTERNAL_) + q->quit; };
                ready = msgwait_ready_ex(false);
                int before = queued();
                drain_internal(q);
                ready = ready || (queued() > before && (queue_wake_bits(q) & mw_mask.get()));
            }
            if (!ready && !msgwait_ready_ex(false)) continue;   /* only Titania's own */
        }
        if (r == WAIT_TIMEOUT && timer_cut) {
            if (all && now_100ns() >= tdue) (void)queue_wake_bits(q);   /* advance timers_seen so MWMO_WAITALL never busy-spins on expired tdue */
            continue;
        }
        break;
    }
    on_unwind.back();
    if (idle_s) {
        tt_nosuspend_enter();
        on_idle.end();
        idle_leave(idle_s);
        tt_nosuspend_leave();
    }
    mw_mask.set(saved_mask); mw_available.set(saved_avail);
    __atomic_store_n(&q->last_pump_100ns, now_100ns(), __ATOMIC_RELEASE);
    if (wait_o) {
        tt_nosuspend_enter();
        on_wait.end();
        __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE);
        msg_wait_recycle(wait_o);
        tt_thread_unref(me);
        tt_nosuspend_leave();
    }
    if (__builtin_expect(__atomic_load_n(&g_msg_wait_retired, __ATOMIC_RELAXED) != nullptr, 0))
        msg_wait_drain_retired();
    return r;
}
static WINAPI TT_NOSP DWORD tt_MsgWaitForMultipleObjectsEx(DWORD n, const HANDLE *hs, DWORD ms, DWORD mask, DWORD flags)
{
    if (__builtin_expect(n > 63 || (n && !hs) || (flags & ~7u), 0)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return WAIT_FAILED; }   /* MAXIMUM_WAIT_OBJECTS - 1 */
    if (__builtin_expect(__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED) != 0, 0))
        tt_gdi_flush_held_ms();
    tt_thread *me = tt_current();
    struct tt_msgq *q = me ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;
    if (__builtin_expect(n == 0 && ms == 0 && q && q != &dead_queue && !(flags & 3u /* MWMO_WAITALL | MWMO_ALERTABLE */) &&
                         msgq_n(q, QS_INTERNAL_) == 0, 1)) {
        uint32_t eff = mask & 0xFFFFu & ~QS_INTERNAL_;
        uint64_t now100 = now_100ns();
        if (!eff) {
            __atomic_store_n(&q->last_pump_100ns, now100, __ATOMIC_RELEASE);
            return WAIT_TIMEOUT;
        }
        uint64_t due = __atomic_load_n(&q->earliest_due, __ATOMIC_ACQUIRE);
        if (due == ~0ull || now100 < due) {
            uint32_t ch = __atomic_load_n(&q->changed, __ATOMIC_ACQUIRE);
            if (ch & eff) {
                __atomic_store_n(&q->last_pump_100ns, now100, __ATOMIC_RELEASE);
                return WAIT_OBJECT_0;
            }
            bool avail = (flags & 4u /* MWMO_INPUTAVAILABLE */) != 0;
            if (!avail ||
                (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE) &&
                 !__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE) &&
                 !__atomic_load_n(&q->quit, __ATOMIC_ACQUIRE) &&
                 !quit_qs_sticky &&
                 (!(eff & QS_PAINT_) || !__atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE)))) {
                __atomic_store_n(&q->last_pump_100ns, now100, __ATOMIC_RELEASE);
                return WAIT_TIMEOUT;
            }
        }
    }
    return msg_wait_slow(n, hs, ms, mask, flags);
}
static WINAPI TT_NOSP DWORD tt_MsgWaitForMultipleObjects(DWORD n, const HANDLE *hs, BOOL all, DWORD ms, DWORD mask) { return tt_MsgWaitForMultipleObjectsEx(n, hs, ms, mask, all ? 1 : 0); }
/* until something new arrives (as MsgWaitForMultipleObjectsEx(0, NULL, INFINITE, QS_ALLINPUT, 0)) */
static WINAPI BOOL tt_WaitMessage(void) { tt_MsgWaitForMultipleObjectsEx(0, NULL, INFINITE, 0x1CFF /* QS_ALLINPUT */, 0); return TRUE; }
/* MAKELONG(new since the last look, in the queue now) for the classes asked; the new ones are reported once */
static WINAPI __attribute__((noinline, cold)) DWORD get_queue_status_slow(UINT f)
{
    struct tt_msgq *q = my_queue();
    __atomic_store_n(&q->last_pump_100ns, now_100ns(), __ATOMIC_RELEASE);
    /* nothing runs here (Windows calls no window procedure from it); Titania's internal messages
     * show as the class PeekMessage retrieves them with, so a loop gated on this opens and its
     * PeekMessage runs them (bug: never reported, the gate stayed shut and the input method's text
     * never came) */
    uint32_t wake = queue_wake_bits(q) & f;
    uint32_t ch = __atomic_load_n(&q->changed, __ATOMIC_ACQUIRE) & f;
    if (ch) ch = __atomic_fetch_and(&q->changed, ~(uint32_t)f, __ATOMIC_ACQ_REL) & f;
    return (wake << 16) | ch;   /* high word: in the queue; low word: new since the last look */
}
static WINAPI TT_NOSP DWORD tt_GetQueueStatus(UINT f)
{
    if (__builtin_expect((f & ~(0x1CFFu /* QS_ALLINPUT */ | QS_ALLPOSTMESSAGE_ | 0x8000 /* QS_SMRESULT */)) != 0, 0)) {
        tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */);
        return 0;
    }
    tt_thread *me = tt_current();
    struct tt_msgq *q = me ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;
    if (__builtin_expect(q && q != &dead_queue, 1)) {
        uint64_t now = now_100ns();
        __atomic_store_n(&q->last_pump_100ns, now, __ATOMIC_RELEASE);
        if (__atomic_load_n(&q->head, __ATOMIC_ACQUIRE) == __atomic_load_n(&q->tail, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&q->quit, __ATOMIC_ACQUIRE) &&
            !quit_qs_sticky &&
            !__atomic_load_n(&q->sent, __ATOMIC_ACQUIRE) &&
            !__atomic_load_n(&q->paint_hint, __ATOMIC_ACQUIRE) &&
            (__atomic_load_n(&q->changed, __ATOMIC_ACQUIRE) & f) == 0) {
            uint64_t due = __atomic_load_n(&q->earliest_due, __ATOMIC_ACQUIRE);
            if (due == ~0ull || now < due) return 0;
        }
    }
    return get_queue_status_slow(f);
}
static WINAPI __attribute__((noinline, cold)) BOOL get_input_state_slow(void)
{
    return (queue_wake_bits(my_queue()) & (QS_KEY_ | QS_MOUSEBUTTON_)) != 0;
}
/* keyboard or mouse-button input waiting (the input method's events count as keys; nothing runs here) */
static WINAPI TT_NOSP BOOL tt_GetInputState(void)
{
    tt_thread *me = tt_current();
    struct tt_msgq *q = me ? __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE) : NULL;
    if (__builtin_expect(!q || q == &dead_queue, 0)) return get_input_state_slow();
    return (msgq_n(q, QS_KEY_) | msgq_n(q, QS_MOUSEBUTTON_)) != 0;
}

/* posts the characters of a key-down: those Titania worked out when the key came, or for a key
 * message the program made itself, what the layout gives for its virtual key now. Nonzero for every
 * key message, translated or not (Windows); zero for anything else. */
static WINAPI __attribute__((noinline, cold)) BOOL translate_keydown_slow(const MSG *m)
{
    bool sys = m->message == 0x0104;
    WCHAR c[3]; int n = 0; bool dead = false;
    if (uint64_t xc = key_chars_take(m)) {
        n = (int)((xc >> 50) & 3); dead = (xc >> 48) & 1;
        for (int i = 0; i < n; i++) c[i] = (WCHAR)(xc >> (16 * i));
    } else if ((m->wParam & 0xFFFF) == 0xE7 /* VK_PACKET */) {
        if ((m->wParam >> 16) & 0xFFFF) { c[0] = (WCHAR)(m->wParam >> 16); n = 1; }   /* a program's VK_PACKET: the character in the high word */
    } else {
        BYTE st[256];
        struct tt_msgq *tq = my_queue();
        if (tq != &dead_queue) {
            for (int i = 0; i < 256; i++) {
                uint64_t aseq = __atomic_load_n(&key_async_seq[i], __ATOMIC_ACQUIRE);
                if (__atomic_load_n(&tq->sync_key_seq[i], __ATOMIC_ACQUIRE) != aseq) {
                    tq->sync_keys[i] = __atomic_load_n(&key_state[i], __ATOMIC_RELAXED);
                    __atomic_store_n(&tq->sync_key_seq[i], aseq, __ATOMIC_RELEASE);
                }
            }
            memcpy(st, tq->sync_keys, 256);
        } else for (int i = 0; i < 256; i++) st[i] = __atomic_load_n(&key_state[i], __ATOMIC_RELAXED);
        WCHAR b[4];
        int r = to_unicode_ex_impl((UINT)(m->wParam & 0xFF), (UINT)((m->lParam >> 16) & 0xFF), st, b, 4, 0, NULL);
        if (r < 0) { c[0] = b[0]; n = 1; dead = true; }
        else for (int i = 0; i < r && i < 3; i++) c[n++] = b[i];
    }
    UINT msg = dead ? (sys ? 0x0107 /* WM_SYSDEADCHAR */ : 0x0103 /* WM_DEADCHAR */) : (sys ? WM_SYSCHAR : WM_CHAR);
    LPARAM lp = m->lParam & ~((LPARAM)1 << 31);
    if (n > 0) {
        tt_window *w = tt_window_get(m->hwnd);
        if (w) post_chars(w, msg, c, n, lp);   /* Win11: WM_CHAR/WM_SYSCHAR/WM_*DEADCHAR report IMDT_UNAVAILABLE/IMO_UNAVAILABLE */
        else for (int i = 0; i < n; i++) tt_PostMessageW(m->hwnd, msg, c[i], lp);
    }
    return TRUE;
}
WINAPI TT_NOSP BOOL tt_user32::tt_TranslateMessage(const MSG *m)
{
    if (!m) return FALSE;
    if (__builtin_expect(m->wParam == 0xE5u /* VK_PROCESSKEY */, 0) &&
        (m->message == WM_KEYDOWN || m->message == WM_KEYUP || m->message == 0x0104 || m->message == 0x0105))
        return tt_imm_translate_key_msg(m);
    switch (m->message) {
    case WM_KEYUP: case 0x0105 /* WM_SYSKEYUP */: return TRUE;
    case WM_KEYDOWN: case 0x0104 /* WM_SYSKEYDOWN */: return translate_keydown_slow(m);
    default: return FALSE;
    }
}
static bool timer_proc_known(void *proc)
{
    if (!proc) return false;
    struct tt_msgq *q = queue_of(tt_ensure_thread());
    if (q == &dead_queue) return false;
    msgq_lock(q);
    bool k = q->timer_store && q->timer_store->proc_refs.find(proc) != q->timer_store->proc_refs.end();
    msgq_unlock(q);
    return k;
}
static WINAPI __attribute__((noinline, cold)) LRESULT dispatch_timer_slow(const MSG *m)
{
    /* only a procedure a timer of this thread was set with (Windows validates it: a posted WM_TIMER, from
     * another process too, must not make DispatchMessage call any address). Wrap in tt_seh_guard to match
     * Windows user-mode callback dispatch catching exceptions thrown inside TIMERPROC. */
    if (!timer_proc_known((void *)m->lParam)) return 0;
    struct TimerCall {
        void (WINAPI *proc)(HWND, UINT, UINT_PTR, DWORD);
        HWND hwnd;
        UINT msg;
        UINT_PTR id;
        DWORD time;
    } tc = { (void (WINAPI *)(HWND, UINT, UINT_PTR, DWORD))m->lParam, m->hwnd, m->message, m->wParam, msg_time() };
    if (!m->hwnd) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);   /* recorded: a thread's own timer leaves it, 0 is the result */
    DWORD code = 0;
    tt_seh_guard([](void *a) {
        TimerCall *c = (TimerCall *)a;
        tt_window *w = c->hwnd ? tt_window_get(c->hwnd) : nullptr;
        if (w) call_timer_in_ctx(w, c->proc, c->hwnd, c->msg, c->id, c->time);
        else { tt::AppCall app; c->proc(c->hwnd, c->msg, c->id, c->time); }
    }, &tc, nullptr, nullptr, &code);
    return 0;
}
static WINAPI __attribute__((noinline, cold)) tt_thread *dispatch_ensure_thread_slow(void) { return tt_ensure_thread(); }
static WINAPI __attribute__((noinline, cold)) LRESULT dispatch_xlate_slow(tt_window *w, UINT msg, WPARAM wp, LPARAM lp, bool unicode)
{
    return call_wndproc_from_nohook(w, msg, wp, lp, unicode, MAP_DISPATCH);
}
static WINAPI __attribute__((noinline, cold)) void dispatch_paint_validate_slow(HWND hwnd)
{
    tt_window *w = tt_window_get(hwnd);
    if (w && (__atomic_load_n(&w->needs_ncpaint, __ATOMIC_ACQUIRE) || __atomic_load_n(&w->erase_pending, __ATOMIC_ACQUIRE))) erase_now(hwnd);   /* no BeginPaint: send pending NC/erase, keep client invalid */
}
static inline __attribute__((always_inline)) LRESULT dispatch_call(tt_window *w, UINT msg, WPARAM wp, LPARAM lp, bool unicode)
{
    WNDPROC p = w->proc;
    if (!p) return 0;
    if (__builtin_expect(xlate_msg(msg), 0)) return dispatch_xlate_slow(w, msg, wp, lp, unicode);
    return call_proc_in_ctx(w, p, w->hwnd, msg, wp, lp);
}
static WINAPI TT_NOSP __attribute__((noinline)) LRESULT dispatch_input(tt_window *w, UINT msg, WPARAM wp, LPARAM lp, bool unicode, uint16_t src)
{
    input_src_scope scope(src);
    return dispatch_call(w, msg, wp, lp, unicode);
}
/* the paint was handled, or an exception left the handler: the window asks for one again if it still needs it */
static inline __attribute__((always_inline)) void dispatch_paint_done(HWND hwnd)
{
    tt_window *w = tt_window_get(hwnd);
    if (!w || !w->dispatching_paint || --w->dispatching_paint || !__atomic_load_n(&w->needs_paint, __ATOMIC_ACQUIRE) || !w->thread) return;
    if (struct tt_msgq *q = __atomic_load_n(&w->thread->msgq, __ATOMIC_ACQUIRE); q && q != &dead_queue) __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
}
static void dispatch_paint_unwind(void *h)
{
    dispatch_paint_done((HWND)h);
    if (paint_batch.get()) {
        paint_batch.set(false);
        tt_gdi_defer(false);
        if (__builtin_expect(__atomic_load_n(&tt_gdi_held_dirty, __ATOMIC_RELAXED) != 0, 0))
            tt_gdi_flush_held_ms();
    }
}
static WINAPI __attribute__((noinline)) void paint_dispatched(void) { tt_user_painted(); }
static WINAPI TT_NOSP __attribute__((noinline)) LRESULT dispatch_paint(tt_window *w, HWND hwnd, WPARAM wp, LPARAM lp)
{
    uint32_t seq = paint_seq;
    LRESULT r = 0;
    if (w->proc) {
        w->dispatching_paint++;
        tt::UnwindUndo on_unwind((void *)hwnd, dispatch_paint_unwind);
        { tt::KernelCallback kernel; r = dispatch_call(w, WM_PAINT, wp, lp, true); }
        dispatch_paint_done(hwnd);
    }
    if (seq == paint_seq) dispatch_paint_validate_slow(hwnd);
    if (paint_batch.get()) paint_dispatched();   /* painted without EndPaint */
    return r;
}
/* DispatchMessageA/W: the message translated from the retrieving API's kind to the procedure's */
static WINAPI TT_NOSP LRESULT dispatch_message(const MSG *m, bool unicode)
{
    NTSTATUS pst = 0;
    if (!m || !tt_probe_read_range(m, sizeof *m, &pst)) {
        tt_set_last_error(ERROR_NOACCESS);
        return 0;
    }
    UINT msg = m->message;
    WPARAM wp = m->wParam;
    LPARAM lp = m->lParam;
    if (__builtin_expect(msg > MSG_LAST, 0)) return refuse_message(msg);
    if (__builtin_expect((msg == WM_TIMER || (msg == 0x0118 /* WM_SYSTIMER */ && (lp == (LPARAM)(uintptr_t)tme_hover_timer_proc || lp == (LPARAM)(uintptr_t)flash_timer_proc))) && lp, 0))
        return dispatch_timer_slow(m);
    HWND hwnd = m->hwnd;
    tt_window *w = tt_window_get(hwnd);
    if (!w) { if (hwnd) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    tt_thread *me = tt_current();
    if (__builtin_expect(!me, 0)) me = dispatch_ensure_thread_slow();
    if (w->thread != me) {
        if (msg < 0x0400u && pointer_message_winapi(msg, wp, lp)) tt_set_last_error(1159 /* ERROR_MESSAGE_SYNC_ONLY */);
        return 0;
    }
    if (msg == WM_PAINT) return dispatch_paint(w, hwnd, wp, lp);
    uint16_t src = msg_src_take(m);
    if (__builtin_expect(src | cur_input_src_device | cur_input_src_origin, 0)) return dispatch_input(w, msg, wp, lp, unicode, src);
    return dispatch_call(w, msg, wp, lp, unicode);
}
WINAPI TT_NOSP LRESULT tt_user32::tt_DispatchMessageW(const MSG *m) { return dispatch_message(m, true); }
static WINAPI TT_NOSP LRESULT tt_DispatchMessageA(const MSG *m) { return dispatch_message(m, false); }
/* IsDialogMessageA (dialog.cpp): an ANSI character message in UTF-16; false: a lead byte, kept */
bool tt_msg_char_atow(MSG *m) { return !value_char_msg(m->message) || char_atow(m->message, &m->wParam, MAP_DIALOG); }

static WINAPI __attribute__((noinline, cold)) BOOL is_gui_thread_slow(BOOL convert)
{
    tt_thread *me = tt_ensure_thread();
    struct tt_msgq *q = __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE);
    if (q && q != &dead_queue) return TRUE;
    if (!convert) return FALSE;
    q = queue_of(me);
    if (!q || q == &dead_queue) return ERROR_NOT_ENOUGH_MEMORY;
    return TRUE;
}
/* IsGUIThread: checks whether the calling thread has a Win32 message queue; with bConvert=TRUE,
 * initializes it (returning ERROR_NOT_ENOUGH_MEMORY directly on OOM, as on Windows). */
static WINAPI TT_NOSP BOOL tt_IsGUIThread(BOOL convert)
{
    tt_thread *me = tt_current();
    if (__builtin_expect(me != nullptr, 1)) {
        struct tt_msgq *q = __atomic_load_n(&me->msgq, __ATOMIC_ACQUIRE);
        if (q && q != &dead_queue) return TRUE;
        if (!convert) return FALSE;
    }
    return is_gui_thread_slow(convert);
}

/* SetCoalescableTimer / NtUserSetTimer / SetSystemTimer: uToleranceDelay must be
 * TIMERV_DEFAULT_COALESCING (0), TIMERV_NO_COALESCING (0xFFFFFFFF), or 1..TIMERV_COALESCING_MAX
 * (0x7FFFFFF5) with clamped_ms + tol <= USER_TIMER_MAXIMUM (0x7FFFFFFF). */
static constexpr int MAX_QUEUE_TIMERS = 10000;
static void purge_materialized_timer_locked(struct tt_msgq *q, HWND h, UINT_PTR id, bool sys)
{
    if (!msgq_n(q, QS_TIMER_)) return;
    UINT tmsg = sys ? 0x0118u : (UINT)WM_TIMER;
    if (msgq_drop_if(q, [&](int r) { return q->e[r].qs == QS_TIMER_ && q->e[r].msg.message == tmsg && q->e[r].msg.hwnd == h && q->e[r].msg.wParam == id; }))
        internal_left_locked(q, QS_TIMER_);
}
/* the queue-lock work of SetTimer / KillTimer: no TEB, no LastError (err), so that window_timer can run on the Wayland thread */
static WINAPI __attribute__((noinline)) UINT_PTR timer_set_q(struct tt_msgq *q, tt_window *tw, HWND h, UINT_PTR id, UINT ms, void *proc, bool sys, DWORD *err)
{
    struct TimerWriterGuard {
        struct tt_msgq *q;
        explicit TimerWriterGuard(struct tt_msgq *q_) : q(q_) { __atomic_add_fetch(&q->timer_writers, 1, __ATOMIC_SEQ_CST); }
        ~TimerWriterGuard() { __atomic_sub_fetch(&q->timer_writers, 1, __ATOMIC_RELEASE); }
    } twg(q);
    msgq_lock(q);
    if (tw && __atomic_load_n(&tw->destroyed, __ATOMIC_SEQ_CST)) {
        msgq_unlock(q);
        *err = ERROR_INVALID_WINDOW_HANDLE;
        return 0;
    }
    tt_timer_store *ts = q->timer_store;
    tt_timer *t = nullptr;
    if (ts && (h || id)) {
        auto it = ts->by_key.find(timer_key{ h, id, sys });
        if (it != ts->by_key.end()) t = it->second;
    }
    uint64_t due = now_100ns() + (uint64_t)ms * 10000ull;
    if (!t) {
        if (q->timer_count >= MAX_QUEUE_TIMERS) {
            msgq_unlock(q);
            *err = 1158 /* ERROR_NO_MORE_USER_HANDLES */;
            return 0;
        }
        t = (tt_timer *)calloc(1, sizeof *t);
        if (!t) { msgq_unlock(q); *err = ERROR_NOT_ENOUGH_MEMORY; return 0; }
        if (!ts) {
            ts = new (std::nothrow) tt_timer_store();
            if (!ts) { free(t); msgq_unlock(q); *err = ERROR_NOT_ENOUGH_MEMORY; return 0; }
            q->timer_store = ts;
        }
        if (!h) { static UINT_PTR next = 0x7000; id = __atomic_add_fetch(&next, 1, __ATOMIC_RELAXED); }
        t->hwnd = h; t->id = id; t->ms = ms; t->due = due; t->proc = proc; t->sys = sys;
        t->heap_idx = (uint32_t)ts->heap.size();
        ts->heap.push_back(t);
        heap_sift_up(ts->heap, t->heap_idx);
        ts->by_key.emplace(timer_key{ h, id, sys }, t);
        timer_hwnd_link(ts, t);
        timer_proc_inc(ts, proc);
        __atomic_store_n(&q->timer_count, q->timer_count + 1, __ATOMIC_RELEASE);
    } else {
        uint64_t prev_due = t->due;
        if (t->proc != proc) {
            timer_proc_dec(ts, t->proc);
            timer_proc_inc(ts, proc);
            t->proc = proc;
        }
        t->ms = ms;
        t->due = due;
        heap_update(ts->heap, t->heap_idx, prev_due);
        purge_materialized_timer_locked(q, h, id, sys);
    }
    t->set_no = ++ts->sets;
    timers_changed_locked(q);
    msgq_unlock(q);
    tt_thread_wake_msg(q->owner);
    return id ? id : 1;
}
WINAPI TT_NOSP UINT_PTR tt_set_timer_ex(HWND h, UINT_PTR id, UINT ms, void *proc, ULONG tol, bool sys)
{
    if (tol > 0x7FFFFFF5u && tol != 0xFFFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (ms < 10) ms = 10;
    else if (ms > 0x7FFFFFFFu) ms = 0x7FFFFFFFu;
    if (tol && tol != 0xFFFFFFFFu && (uint64_t)ms + tol > 0x7FFFFFFFu) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (sys && !h) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    tt_window *tw = nullptr;
    if (h) {
        tw = tt_window_get(h);
        if (!tw || !tw->thread) {
            tt_set_last_error((tw || tt_xwin_owner(h, NULL)) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE);
            return 0;
        }
    }
    queue_ref ref(tw ? tw->thread : ensure_thread_ms());
    if (ref.q == &dead_queue) { tt_set_last_error(h ? ERROR_INVALID_WINDOW_HANDLE : ERROR_NOT_ENOUGH_MEMORY); return 0; }   /* ended or OOM */
    DWORD err = 0;
    UINT_PTR r = timer_set_q(ref.q, tw, h, id, ms, proc, sys, &err);
    if (!r) tt_set_last_error(err);
    return r;
}
static WINAPI __attribute__((noinline)) bool timer_kill_q(struct tt_msgq *q, HWND h, UINT_PTR id, bool sys)
{
    msgq_lock(q);
    bool removed = false;
    if (tt_timer_store *ts = q->timer_store) {
        auto it = ts->by_key.find(timer_key{ h, id, sys });
        if (it != ts->by_key.end()) {
            tt_timer *t = it->second;
            ts->by_key.erase(it);
            timer_hwnd_unlink(ts, t);
            timer_proc_dec(ts, t->proc);
            heap_remove(ts->heap, t->heap_idx);
            free(t);
            if (q->timer_count > 0) __atomic_store_n(&q->timer_count, q->timer_count - 1, __ATOMIC_RELEASE);
            purge_materialized_timer_locked(q, h, id, sys);
            timers_changed_locked(q);
            removed = true;
        }
    }
    msgq_unlock(q);
    return removed;
}
/* a window's timer from any thread, TEB or not, LastError untouched (arm false: kill); false: no such window or timer */
bool tt_user32::window_timer(HWND h, UINT_PTR id, UINT ms, void *proc, bool sys, bool arm)
{
    tt_window *tw = tt_window_get(h);
    if (!tw || !tw->thread) return false;
    queue_ref ref(tw->thread);
    if (ref.q == &dead_queue) return false;
    if (!arm) return timer_kill_q(ref.q, h, id, sys);
    DWORD err;
    return timer_set_q(ref.q, tw, h, id, ms < 10 ? 10 : ms > 0x7FFFFFFFu ? 0x7FFFFFFFu : ms, proc, sys, &err) != 0;
}
WINAPI TT_NOSP BOOL tt_kill_timer_ex(HWND h, UINT_PTR id, bool sys)
{
    tt_window *tw = nullptr;
    if (h) {
        tw = tt_window_get(h);
        if (!tw || !tw->thread) {
            tt_set_last_error((tw || tt_xwin_owner(h, NULL)) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
    }
    queue_ref ref(tw ? tw->thread : ensure_thread_ms());
    if (ref.q == &dead_queue) return FALSE;
    return timer_kill_q(ref.q, h, id, sys) ? TRUE : FALSE;
}
void tt_timers_window_destroyed(tt_thread *th, HWND h)
{
    if (!th || !h) return;
    queue_ref ref(th);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    /* Dekker check: read timer_writers first (SEQ_CST), then timer_count (ACQUIRE) so no in-flight timer_set_q can slip past */
    if (__builtin_expect(__atomic_load_n(&q->timer_writers, __ATOMIC_SEQ_CST) == 0 &&
                         __atomic_load_n(&q->timer_count, __ATOMIC_ACQUIRE) == 0, 1))
        return;
    msgq_lock(q);
    if (tt_timer_store *ts = q->timer_store) {
        auto it = ts->by_hwnd.find(h);
        if (it != ts->by_hwnd.end()) {
            tt_timer *t = it->second;
            ts->by_hwnd.erase(it);
            while (t) {
                tt_timer *next = t->hwnd_next;
                ts->by_key.erase(timer_key{ t->hwnd, t->id, t->sys });
                timer_proc_dec(ts, t->proc);
                heap_remove(ts->heap, t->heap_idx);
                free(t);
                if (q->timer_count > 0) __atomic_store_n(&q->timer_count, q->timer_count - 1, __ATOMIC_RELEASE);
                t = next;
            }
            timers_changed_locked(q);
        }
    }
    msgq_unlock(q);
}
static WINAPI TT_NOSP UINT_PTR tt_SetCoalescableTimer(HWND h, UINT_PTR id, UINT ms, void *proc, ULONG tol)
{
    return tt_set_timer_ex(h, id, ms, proc, tol, false);
}
static WINAPI TT_NOSP UINT_PTR tt_SetTimer(HWND h, UINT_PTR id, UINT ms, void *proc)
{
    return tt_set_timer_ex(h, id, ms, proc, 0 /* TIMERV_DEFAULT_COALESCING */, false);
}
static WINAPI TT_NOSP BOOL tt_KillTimer(HWND h, UINT_PTR id)
{
    return tt_kill_timer_ex(h, id, false);
}

TT_EXPORTS("user32", user32_testhooks_msg, TT_X(TitaniaInjectKey), TT_X(TitaniaTestMsg), TT_X(TitaniaTestPostCall), TT_X(TitaniaWlTestHold), TT_X(TitaniaWlFramePixel),
    TT_X(TitaniaWlTestCompose), TT_X(TitaniaWlTestFrames), TT_X(TitaniaWlTestPointer), TT_X(TitaniaWlTestGrab), TT_X(TitaniaWlTestPace),
    TT_X(TitaniaXpTest), TT_X(TitaniaXembedTest), TT_X(TitaniaWlTestFocus), TT_X(TitaniaTestHostInput), TT_X(TitaniaDmabufTest))
TT_EXPORTS("user32", user32_msg, TT_X(GetMessageTime), TT_X(GetMessagePos), TT_X(EndTask),
    { "GetUnpredictedMessagePos", (void *)tt_GetMessagePos },   /* no touch prediction here: the position is the real one */
    TT_X(GetMessageExtraInfo), TT_X(SetMessageExtraInfo), TT_X(SendMessageW), TT_X(SendMessageA),
    TT_X(SendMessageTimeoutW), TT_X(SendMessageTimeoutA), TT_X(SendNotifyMessageW), TT_X(SendNotifyMessageA), TT_X(SendMessageCallbackW),
    TT_X(SendMessageCallbackA), TT_X(PostMessageW), TT_X(PostMessageA), TT_X(PostThreadMessageW), TT_X(PostThreadMessageA), TT_X(PostQuitMessage),
    TT_X(PeekMessageW), TT_X(PeekMessageA), TT_X(GetMessageW), TT_X(GetMessageA), TT_X(WaitMessage), TT_X(MsgWaitForMultipleObjects),
    TT_X(MsgWaitForMultipleObjectsEx), TT_X(GetQueueStatus), TT_X(GetInputState), TT_X(IsGUIThread), TT_X(TranslateMessage), TT_X(DispatchMessageW),
    TT_X(DispatchMessageA), TT_X(SetTimer), TT_X(SetCoalescableTimer), TT_X(KillTimer))

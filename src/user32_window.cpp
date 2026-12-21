/* user32_window.cpp: WinEvent hooks, CreateWindow, update regions, DestroyWindow, ShowWindow, the window tree, FindWindow and EnumWindows (split from user32.cpp) */
#include "user32_internal.h"
#include <unordered_map>
#include <unordered_set>
extern "C" void tt_clear_real_class(HWND);
extern "C" const char *tt_lookup_real_class(HWND);
extern "C" HWND tt_get_shell_window_for_desk(int desk);
bool tt_menu_valid(HMENU h);                    /* menu.cpp */
bool tt_trace_budget(unsigned *n, const char *what); /* process.cpp */
extern DWORD g_proc_default_layout;            /* user32_ui_ext.cpp: SetProcessDefaultLayout */
#include "nls.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

void tt_wl_sync_gl_children(struct tt_wl_window *ww);
void tt_timers_window_destroyed(tt_thread *th, HWND h);
extern "C" void tt_shell_window_destroyed(HWND h);
extern "C" void tt_user32_focus_window_destroyed(HWND h);
extern "C" void tt_user32_purge_window_msgs(tt_thread *t, HWND h);
uint32_t tt_user32::win_live_count = 0;
uint32_t tt_user32::win_peak_count = 0;
static int free_slot_hint = 1;                     /* protected by win_lock */
static std::unordered_set<HWND> promoted_owners;   /* protected by win_lock */
struct zlist { tt_window *first = nullptr, *last = nullptr; };
static zlist top_zlist, msg_zlist;                 /* protected by win_lock */
static std::unordered_map<HWND, zlist> foreign_zlists; /* protected by win_lock */
static DWORD g_cached_pid = 0;

static WINAPI __attribute__((noinline, cold)) DWORD get_cached_pid_slow(void)
{
    DWORD p = (DWORD)getpid();
    __atomic_store_n(&g_cached_pid, p, __ATOMIC_RELEASE);
    return p;
}
static inline DWORD cached_pid(void)
{
    DWORD p = __atomic_load_n(&g_cached_pid, __ATOMIC_RELAXED);
    return __builtin_expect(p != 0, 1) ? p : get_cached_pid_slow();
}

static bool zlist_endpoints_locked(HWND parent, bool msg_only, tt_window **zp_out, uint8_t *kind_out,
                                   tt_window ***first_out, tt_window ***last_out, bool create)
{
    if (!parent) {
        zlist &zl = msg_only ? msg_zlist : top_zlist;
        *kind_out = msg_only ? 2 : 1;
        *zp_out = nullptr;
        *first_out = &zl.first;
        *last_out = &zl.last;
        return true;
    }
    int pi = hwnd_index(parent);
    tt_window *p = (pi >= 0) ? __atomic_load_n(&windows[pi], __ATOMIC_ACQUIRE) : nullptr;
    if (p && (uint32_t)(uintptr_t)p->hwnd == (uint32_t)(uintptr_t)parent) {
        *kind_out = 3;
        *zp_out = p;
        *first_out = &p->first_child;
        *last_out = &p->last_child;
        return true;
    }
    if (create) {
        zlist &zl = foreign_zlists[parent];
        *kind_out = 4;
        *zp_out = nullptr;
        *first_out = &zl.first;
        *last_out = &zl.last;
        return true;
    }
    auto it = foreign_zlists.find(parent);
    if (it == foreign_zlists.end()) return false;
    *kind_out = 4;
    *zp_out = nullptr;
    *first_out = &it->second.first;
    *last_out = &it->second.last;
    return true;
}
static void zlist_unlink_locked(tt_window *w)
{
    if (!w || !w->zlist_kind) return;
    tt_window **first = nullptr, **last = nullptr;
    std::unordered_map<HWND, zlist>::iterator fit;
    bool has_fit = false;
    if (w->zlist_kind == 1) { first = &top_zlist.first; last = &top_zlist.last; }
    else if (w->zlist_kind == 2) { first = &msg_zlist.first; last = &msg_zlist.last; }
    else if (w->zlist_kind == 3 && w->zparent) { first = &w->zparent->first_child; last = &w->zparent->last_child; }
    else if (w->zlist_kind == 4) {
        fit = foreign_zlists.find(w->zparent_hwnd);
        if (fit != foreign_zlists.end()) { has_fit = true; first = &fit->second.first; last = &fit->second.last; }
    }
    if (first && last) {
        if (w->prev_sib) w->prev_sib->next_sib = w->next_sib;
        else *first = w->next_sib;
        if (w->next_sib) w->next_sib->prev_sib = w->prev_sib;
        else *last = w->prev_sib;
        if (has_fit && !*first) foreign_zlists.erase(fit);
    }
    w->prev_sib = w->next_sib = w->zparent = nullptr;
    w->zparent_hwnd = NULL;
    w->zlist_kind = 0;
}
static void zlist_place_between_locked(tt_window *w, tt_window **first, tt_window **last,
                                       tt_window *prev, tt_window *next, tt_window *zp, uint8_t kind, HWND zp_hwnd)
{
    w->prev_sib = prev;
    w->next_sib = next;
    if (prev) prev->next_sib = w; else *first = w;
    if (next) next->prev_sib = w; else *last = w;
    w->zparent = zp;
    w->zparent_hwnd = zp_hwnd;
    w->zlist_kind = kind;
}
static void zlist_insert_front_locked(tt_window *w)
{
    zlist_unlink_locked(w);
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, true);
    zlist_place_between_locked(w, first, last, nullptr, *first, zp, kind, w->parent);
}
static void zlist_insert_back_locked(tt_window *w)
{
    zlist_unlink_locked(w);
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, true);
    zlist_place_between_locked(w, first, last, *last, nullptr, zp, kind, w->parent);
}
static void zlist_insert_by_zorder_locked(tt_window *w)
{
    zlist_unlink_locked(w);
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, true);
    if (!*first || w->zorder <= (*first)->zorder) {
        zlist_place_between_locked(w, first, last, nullptr, *first, zp, kind, w->parent);
    } else if (w->zorder >= (*last)->zorder) {
        zlist_place_between_locked(w, first, last, *last, nullptr, zp, kind, w->parent);
    } else {
        tt_window *c = *first;
        while (c && c->zorder <= w->zorder) c = c->next_sib;
        zlist_place_between_locked(w, first, last, c ? c->prev_sib : *last, c, zp, kind, w->parent);
    }
}
static void zlist_detach_children_locked(tt_window *w)
{
    if (!w || !w->first_child) return;
    zlist &dst = foreign_zlists[w->hwnd];
    for (tt_window *c = w->first_child; c; c = c->next_sib) {
        c->zparent = nullptr;
        c->zparent_hwnd = w->hwnd;
        c->zlist_kind = 4;
    }
    if (!dst.first) {
        dst.first = w->first_child;
        dst.last = w->last_child;
    } else {
        dst.last->next_sib = w->first_child;
        w->first_child->prev_sib = dst.last;
        dst.last = w->last_child;
    }
    w->first_child = w->last_child = nullptr;
}
static void zlist_sync_locked(tt_window *w)
{
    if (!w || !w->zlist_kind) return;
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    bool found = zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, false);
    if (!found || w->zlist_kind != kind || w->zparent != zp || w->zparent_hwnd != w->parent)
        zlist_insert_by_zorder_locked(w);
}
static void zlist_insert_after_locked(tt_window *w, tt_window *a)
{
    if (!w || !a || w == a) return;
    zlist_sync_locked(a);
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, true);
    if (a->zlist_kind != kind || a->zparent != zp || a->zparent_hwnd != w->parent) {
        zlist_insert_by_zorder_locked(w);
        return;
    }
    zlist_unlink_locked(w);
    zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, true);
    zlist_place_between_locked(w, first, last, a, a->next_sib, zp, kind, w->parent);
}
static void zlist_insert_before_locked(tt_window *w, tt_window *b)
{
    if (!w || !b || w == b) return;
    zlist_sync_locked(b);
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, true);
    if (b->zlist_kind != kind || b->zparent != zp || b->zparent_hwnd != w->parent) {
        zlist_insert_by_zorder_locked(w);
        return;
    }
    zlist_unlink_locked(w);
    zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, true);
    zlist_place_between_locked(w, first, last, b->prev_sib, b, zp, kind, w->parent);
}
static struct tt_wl_window *gl_ancestor_wl(tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (struct tt_wl_window *wl = __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE)) return wl;
        if (!w->parent) return NULL;
        w = tt_window_get(w->parent);
    }
    return w ? __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) : NULL;
}

/* ------------------------------------------------------------------ WinEvent hooks (SetWinEventHook)
 * Hooks are kept per process, newest first; unhooked ones stay in the list marked dead (an event being
 * delivered may hold one). Who gets an event, as on Windows:
 *   - an out-of-context hook (WINEVENT_OUTOFCONTEXT) of the generating thread: called at once, on it;
 *   - one of another thread: queued to the hooking thread like a sent message, called when that thread
 *     retrieves or waits for messages (GetMessage, PeekMessage, SendMessage, MsgWaitForMultipleObjects);
 *   - an in-context hook (WINEVENT_INCONTEXT): called on the generating thread for events of this process.
 *     Events of another process reach it out of context (Windows does the same where it cannot load the
 *     hook's module into the other process, e.g. across 32/64 bits): Titania loads no DLL into others.
 * Events of other processes come from them (XM_WINEVENT, xwindow.cpp) for hooks without a process filter
 * of ours; Titania's own windows generate EVENT_OBJECT_CREATE/DESTROY/SHOW/HIDE/NAMECHANGE/LOCATIONCHANGE,
 * EVENT_SYSTEM_FOREGROUND and EVENT_SYSTEM_MINIMIZESTART/END, programs anything with NotifyWinEvent.
 * A thread's hooks go with it (Windows removes them when the hooking thread ends). */
typedef void (WINAPI *WINEVENTPROC_)(HANDLE, DWORD, HWND, LONG, LONG, DWORD, DWORD);
enum { WINEVENT_SKIPOWNTHREAD_ = 1, WINEVENT_SKIPOWNPROCESS_ = 2, WINEVENT_INCONTEXT_ = 4 };
/* refs: the list's (until unhooked) and each queued SENT_WINEVENT's / running call's; freed at 0 */
struct tt_wehook { uint32_t min, max, idproc, idthread, flags; WINEVENTPROC_ fn; tt_thread *owner; DWORD owner_tid; int slot; bool dead; int refs; tt_wehook *next; };
static tt_wehook *wehooks;
static int wehooks_live;   /* live hooks of this process (the fast path of an event without any) */
static pthread_mutex_t wehook_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int wev_depth;
static void wev_call(tt_wehook *k, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    if (wev_depth >= 32) return;   /* a callback that makes the event again, without end */
    wev_depth++;
    k->fn((HANDLE)k, ev, h, obj, child, tid, time);
    wev_depth--;
}
static void wev_unref(tt_wehook *k) { if (!__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL)) free(k); }
/* a sent message nobody waits for, freed (a WinEvent lets go of its hook) */
void tt_user32::sent_free_unwaited(tt_sent *s)
{
    if (s->kind == SENT_WINEVENT) wev_unref((tt_wehook *)s->cb_data);
    free(s);
}
void tt_user32::wev_run(tt_sent *s)
{
    tt_wehook *k = (tt_wehook *)s->cb_data;
    if (!__atomic_load_n(&k->dead, __ATOMIC_ACQUIRE)) wev_call(k, s->msg, s->hwnd, (LONG)s->w, (LONG)s->l, (DWORD)s->arg[0], (DWORD)s->arg[1]);
}
static bool wev_queue(tt_wehook *k, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    tt_sent *s = (tt_sent *)calloc(1, sizeof *s);
    if (!s) { wev_unref(k); return false; }
    s->kind = SENT_WINEVENT; s->hwnd = h; s->msg = ev; s->w = (WPARAM)(ULONG_PTR)(ULONG)obj; s->l = (LPARAM)child;
    s->arg[0] = tid; s->arg[1] = time; s->cb_data = (ULONG_PTR)k;   /* (the caller's reference goes with it) */
    return queue_sent(k->owner, s);   /* (frees it when the thread is gone) */
}
/* the event for this process's hooks. remote: it comes from process `pid` (out of context only, no own-process
 * or own-thread skipping); me: the generating thread when it is ours and has a TEB (synchronous calls), else NULL */
void tt_user32::wev_local(DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time, bool remote, uint32_t pid, tt_thread *me)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) return;
    std::vector<tt_wehook *> sync, async;
    pthread_mutex_lock(&wehook_lock);
    for (tt_wehook *k = wehooks; k; k = k->next) {
        if (ev < k->min || ev > k->max) continue;
        if ((k->idproc && k->idproc != pid) || (k->idthread && k->idthread != tid)) continue;
        if (!remote && ((k->flags & WINEVENT_SKIPOWNPROCESS_) || ((k->flags & WINEVENT_SKIPOWNTHREAD_) && k->owner_tid == tid))) continue;
        __atomic_add_fetch(&k->refs, 1, __ATOMIC_RELAXED);
        if (!remote && me && (k->owner == me || (k->flags & WINEVENT_INCONTEXT_))) sync.push_back(k); else async.push_back(k);
    }
    pthread_mutex_unlock(&wehook_lock);
    for (tt_wehook *k : async) wev_queue(k, ev, h, obj, child, tid, time);
    for (tt_wehook *k : sync) { if (!__atomic_load_n(&k->dead, __ATOMIC_ACQUIRE)) wev_call(k, ev, h, obj, child, tid, time); wev_unref(k); }
}
/* An event of ours. src: the thread it belongs to (a window's, for events the Wayland thread or another
 * thread generates for it), NULL: the calling thread */
static void win_event(DWORD ev, HWND h, LONG obj, LONG child, tt_thread *src = NULL)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE) && !tt_wev_any()) return;   /* no hook anywhere: one load or two */
    tt_thread *me = tt_thread_has_teb() ? tt_current() : NULL;
    if (!src) src = me;
    DWORD tid = src ? (DWORD)src->tid : 0, time = msg_time();
    wev_local(ev, h, obj, child, tid, time, false, (uint32_t)getpid(), me);
    std::vector<pid_t> pids;
    tt_wev_targets(ev, tid, &pids);
    if (pids.empty()) return;
    tt_xm_hdr q = {};
    q.op = XM_WINEVENT; q.hwnd = (uint32_t)(uintptr_t)h; q.msg = ev;
    q.wp = (uint64_t)(int64_t)obj; q.lp = (uint64_t)(int64_t)child; q.arg[0] = tid; q.arg[1] = time;
    tt_wev_send(pids, q);
}
void tt_user32::window_event(DWORD ev, tt_window *w) { win_event(ev, w->hwnd, 0 /* OBJID_WINDOW */, 0 /* CHILDID_SELF */, w->thread); }
void tt_user32::client_event(DWORD ev, tt_window *w) { win_event(ev, w->hwnd, -4 /* OBJID_CLIENT */, 0 /* CHILDID_SELF */, w->thread); }
/* the foreground window changes (GetForegroundWindow): EVENT_SYSTEM_FOREGROUND for a new one */
void tt_user32::set_active(tt_window *w)
{
    HWND h = w ? w->hwnd : NULL;
    if (__atomic_exchange_n(&active_hwnd, h, __ATOMIC_ACQ_REL) != h && w) {
        if (w->thread) sync_queue_cursor_state((DWORD)w->thread->tid);
        window_event(EVENT_SYSTEM_FOREGROUND_, w);
    }
}
static WINAPI HANDLE tt_SetWinEventHook(DWORD min, DWORD max, HMODULE mod, void *fn, DWORD idproc, DWORD idthread, DWORD flags)
{
    /* Windows' checks, in its order: an in-context hook needs its module; the range; the procedure */
    if ((flags & WINEVENT_INCONTEXT_) && !mod) { tt_set_last_error(1428 /* ERROR_HOOK_NEEDS_HMOD */); return NULL; }
    if (min > max) { tt_set_last_error(1426 /* ERROR_INVALID_HOOK_FILTER */); return NULL; }
    if (!fn) { tt_set_last_error(1427 /* ERROR_INVALID_FILTER_PROC */); return NULL; }
    if (idthread && (!idproc || idproc == (DWORD)getpid())) {
        bool live = false;
        pthread_mutex_lock(&tt_threads_lock);
        for (tt_thread *t = tt_threads; t; t = t->next) {
            if ((DWORD)t->tid == idthread && !t->finished) { live = true; break; }
        }
        pthread_mutex_unlock(&tt_threads_lock);
        if (!live) { tt_set_last_error(1444 /* ERROR_INVALID_THREAD_ID */); return NULL; }
    }
    tt_wehook *k = (tt_wehook *)calloc(1, sizeof *k);
    if (!k) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    k->refs = 1;
    k->min = min; k->max = max; k->idproc = idproc; k->idthread = idthread; k->flags = flags; k->fn = (WINEVENTPROC_)fn;
    k->owner = tt_ensure_thread(); k->owner_tid = (DWORD)k->owner->tid;
    tt_thread_pin(k->owner);   /* (its callbacks are queued to it) */
    /* other processes' events: only a hook that can hear them is in the session's table */
    k->slot = idproc != (DWORD)getpid() ? tt_wev_register(min, max, idproc, idthread, flags) : -1;
    pthread_mutex_lock(&wehook_lock);
    k->next = wehooks; wehooks = k;
    __atomic_add_fetch(&wehooks_live, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&wehook_lock);
    TT_TRACE("SetWinEventHook(%#x-%#x, pid %u, tid %u, flags %#x) -> %p\n", min, max, idproc, idthread, flags, (void *)k);
    return (HANDLE)k;
}
/* unhooked: out of the list (events no longer find it), freed once no queued event or running call holds it */
static void wehook_kill(tt_wehook **link)   /* wehook_lock held */
{
    tt_wehook *k = *link;
    *link = k->next;
    __atomic_store_n(&k->dead, true, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&wehooks_live, 1, __ATOMIC_RELEASE);
    tt_wev_unregister(k->slot);
    wev_unref(k);
}
static WINAPI BOOL tt_UnhookWinEvent(HANDLE hh)
{
    pthread_mutex_lock(&wehook_lock);
    for (tt_wehook **p = &wehooks; *p; p = &(*p)->next) if (*p == (tt_wehook *)hh) { wehook_kill(p); pthread_mutex_unlock(&wehook_lock); return TRUE; }
    pthread_mutex_unlock(&wehook_lock);
    tt_set_last_error(ERROR_INVALID_HANDLE);
    return FALSE;
}
void tt_user32::wehooks_thread_exit(tt_thread *t)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&wehook_lock);
    for (tt_wehook **p = &wehooks; *p;) if ((*p)->owner == t) wehook_kill(p); else p = &(*p)->next;
    pthread_mutex_unlock(&wehook_lock);
}
static WINAPI void tt_NotifyWinEvent(DWORD ev, HWND h, LONG obj, LONG child)
{
    if (!tt_window_get(h)) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    win_event(ev, h, obj, child);
}
/* is there a hook (of any process) that an event `ev` of this thread would reach */
static WINAPI BOOL tt_IsWinEventHookInstalled(DWORD ev)
{
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    if (__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&wehook_lock);
        for (tt_wehook *k = wehooks; k; k = k->next)
            if (ev >= k->min && ev <= k->max && !(k->flags & WINEVENT_SKIPOWNPROCESS_) && (!k->idproc || k->idproc == (DWORD)getpid())
                && (!k->idthread || k->idthread == tid)) { pthread_mutex_unlock(&wehook_lock); return TRUE; }
        pthread_mutex_unlock(&wehook_lock);
    }
    std::vector<pid_t> pids;
    tt_wev_targets(ev, tid, &pids, true);   /* (a hooking process that just ended has no hook) */
    return !pids.empty();
}
/* the styles a window really gets, as Windows corrects them: a top-level window clips its siblings,
 * an overlapped one has a caption; WS_EX_WINDOWEDGE follows the frame (Wine's fix_exstyle, Windows-
 * verified in its tests: every overlapped window has it, a popup only with a dialog frame) */
DWORD tt_user32::fix_exstyle(DWORD style, DWORD ex)
{
    if ((ex & 0x1 /* WS_EX_DLGMODALFRAME */) || (!(ex & 0x20000 /* WS_EX_STATICEDGE */) && (style & (WS_DLGFRAME | WS_THICKFRAME))))
        return ex | 0x100 /* WS_EX_WINDOWEDGE */;
    return ex & ~0x100u;
}
static DWORD window_style(DWORD style)
{
    if ((style & (WS_CHILD | WS_POPUP)) != WS_CHILD) { style |= 0x04000000 /* WS_CLIPSIBLINGS */; if (!(style & WS_POPUP)) style |= WS_CAPTION; }
    return style;
}
static DWORD window_exstyle(DWORD style, DWORD ex)
{
    ex = fix_exstyle(style, ex);
    if ((window_style(style) & (WS_DLGFRAME | WS_THICKFRAME)) && !(style & (WS_CHILD | WS_POPUP))) ex |= 0x100;
    return ex;
}
/* the menu lpszMenuName of the class names, from the window's module */
static HMENU load_class_menu(tt_class *c, HINSTANCE inst)
{
    const WCHAR *name = c->menu_w;
    if (!name) return NULL;
    std::u16string copy;   /* SetClassLongPtr may replace the class's string */
    if ((ULONG_PTR)name >> 16) {
        pthread_mutex_lock(&win_lock);
        name = c->menu_w;
        if ((ULONG_PTR)name >> 16) { copy = (const char16_t *)name; name = (const WCHAR *)copy.c_str(); }
        pthread_mutex_unlock(&win_lock);
    }
    HMENU m = tt_menu_load(inst, name);
    return m || c->inst == inst ? m : tt_menu_load(c->inst, name);   /* a DLL's class, a window made with the exe's instance */
}
static WCHAR *wcs_dup(const WCHAR *s)
{
    size_t n = tt_wcslen(s);
    WCHAR *d = (WCHAR *)malloc((n + 1) * sizeof *d);
    if (d) { memcpy(d, s, n * sizeof *d); d[n] = 0; }
    return d;
}
static void insert_below_locked(tt_window *w, tt_window *a);
static tt_window *lowest_topmost_locked(tt_window *skip);
/* unicode: the strings' kind; kind: the window's kind for the system controls (the creating API's) */
static HWND create_window(DWORD ex, const void *cls_name, const void *title, DWORD style, int x, int y, int cx, int cy,
                          HWND parent, HMENU menu, HINSTANCE inst, void *param, bool unicode, bool kind)
{
    tt_thread *me = tt_ensure_thread();
    if (queue_of(me) == &dead_queue) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    const int x0 = x, y0 = y, cx0 = cx, cy0 = cy;   /* with CW_USEDEFAULT */
    const DWORD style0 = style;
    if (ex & 0x40 /* WS_EX_MDICHILD */) {   /* a child; a framed one unless the client has MDIS_ALLCHILDSTYLES */
        tt_window *client = tt_window_get(parent);
        if (!client && parent != tt_GetDesktopWindow()) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        const char *rc = client ? tt_lookup_real_class(parent) : nullptr;
        bool is_mdiclient = client && (!wcscmp_ci(client->cls->name, (const WCHAR *)u"mdiclient") || (rc && !strcasecmp(rc, "MDIClient")));
        if (!is_mdiclient) return NULL;   /* only an MDI client (or superclassed MDIClient) has MDI children (Windows, Wine) */
        if (client->style & 1 /* MDIS_ALLCHILDSTYLES */) {
            if (style & WS_POPUP) return NULL;
        } else style = (style & ~WS_POPUP) | WS_VISIBLE | WS_CAPTION | WS_THICKFRAME | 0x000B0000 /* WS_SYSMENU | WS_MINIMIZEBOX | WS_MAXIMIZEBOX */;
        style |= WS_CHILD | 0x04000000 /* WS_CLIPSIBLINGS */;
    }
    if (parent && parent != HWND_MESSAGE && parent != tt_GetDesktopWindow() && !tt_window_get(parent) && !tt_xwin_owner(parent, NULL)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL;
    }
    if (tt_window *ppw = tt_window_get(parent); ppw && is_unlinked_window(ppw)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL;
    }
    if (!cls_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    /* cls_now: what the window takes from this registration of the class. Another thread may unregister it meanwhile,
     * and its struct then serves another class (bug: extra bytes of one, size and procedure of the other) */
    tt_class cls_now;
    tt_class *cls = find_or_system_class(class_key(cls_name, unicode, inst), true, &cls_now);
    if (!cls) {
        if (tt_debug) { class_key k(cls_name, unicode); TT_TRACE("CreateWindow: no class %s\n", tt::U8(k.name).c_str()); }
        tt_set_last_error(1407 /* ERROR_CANNOT_FIND_WND_CLASS */); return NULL;
    }
    /* Windows loads uxtheme.dll on first window creation when visual styles are active (user32:class:2367) */
    {
        static int uxtheme_init = 0;
        if (parent != HWND_MESSAGE && !__atomic_load_n(&uxtheme_init, __ATOMIC_ACQUIRE) &&
            __atomic_exchange_n(&uxtheme_init, 1, __ATOMIC_ACQ_REL) == 0) {
            typedef HMODULE (WINAPI *llw_t)(LPCWSTR);
            static void *llw_s;
            if (auto llw = (llw_t)tt_cached_builtin(&llw_s, "kernel32", "LoadLibraryW")) {
                DWORD saved_err = tt_get_last_error();
                llw((LPCWSTR)u"uxtheme.dll");
                tt_set_last_error(saved_err);
            }
        }
    }
    if ((style & (WS_CHILD | WS_POPUP)) == WS_CHILD && !parent) { tt_set_last_error(1406 /* ERROR_TLW_WITH_WSCHILD */); return NULL; }
    /* a window that is no child takes a menu: a value that is none fails (Windows) */
    if (menu && !tt_is_child_style(style) && !::tt_menu_valid(menu)) { tt_set_last_error(1401 /* ERROR_INVALID_MENU_HANDLE */); return NULL; }
    /* the mirrored layout: a child inherits its parent's unless that one has WS_EX_NOINHERITLAYOUT, a window of no
     * parent or owner takes the process default (SetProcessDefaultLayout) */
    if (tt_is_child_style(style)) {
        tt_window *pw = tt_window_get(parent); tt_xwin_info xi;
        DWORD pex = pw ? pw->exstyle : parent != HWND_MESSAGE && foreign(parent, &xi) ? xi.exstyle : 0;
        if ((pex & (0x400000 /* WS_EX_LAYOUTRTL */ | 0x100000 /* WS_EX_NOINHERITLAYOUT */)) == 0x400000) ex |= 0x400000;
    } else if ((!parent || parent == tt_GetDesktopWindow()) && (__atomic_load_n(&g_proc_default_layout, __ATOMIC_ACQUIRE) & 1 /* LAYOUT_RTL */)) ex |= 0x400000;
    /* a child of no window (a stale handle) fails as on Windows; another process's window is a parent too */
    if (tt_is_child_style(style) && parent != HWND_MESSAGE && parent != tt_GetDesktopWindow() && !tt_window_get(parent) && !tt_xwin_owner(parent, NULL)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL;
    }
    WNDPROC win_proc = cls_now.dual ? dual_proc(cls_now.proc, kind) : cls_now.proc;
    /* the program's title, read before win_lock is taken: a fault under the lock would leave it locked for good.
     * ANSI resource-ordinal escape {0xFF, lo, hi} (used by Static SS_BITMAP/SS_ICON) maps to {0xFFFF, id, 0}. */
    WCHAR *text = nullptr;
    const bool win_uni = cls_now.dual ? kind : cls_now.unicode;
    if (title) {
        bool static_res_ord = !unicode && !wcscmp_ci(cls_now.name, (const WCHAR *)u"static") &&
                              ((style & 0x1Fu) == 0x03u /* SS_ICON */ || (style & 0x1Fu) == 0x0Eu /* SS_BITMAP */);
        if (unicode) {
            if (!win_uni) {
                char *a = tt_w2acp((const WCHAR *)title, -1);
                text = a ? tt_acp2w(a, -1) : wcs_dup((const WCHAR *)title);
                free(a);
            } else text = wcs_dup((const WCHAR *)title);
        } else if (static_res_ord) {
            if (WCHAR *ord = (WCHAR *)xl_ansi_ordinal(title, true)) text = ord;
            else text = tt_acp2w((const char *)title, -1);
        }
        else text = tt_acp2w((const char *)title, -1);   /* the ANSI code page */
    }
    uint8_t *extra = (uint8_t *)calloc(1, (size_t)cls_now.wnd_extra + 8);
    tt_window *w = (tt_window *)calloc(1, sizeof *w);
    if (!extra || !w || (title && !text)) {
        free(extra); free(w); free(text); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    /* a window that is no child gets its class's menu when it names none (Wine user32:menu; bug: a menu named in
     * WNDCLASS never appeared) */
    HMENU class_menu = !menu && !tt_is_child_style(style) ? load_class_menu(cls, inst) : NULL;
    if (class_menu) menu = class_menu;
    auto fail = [&](DWORD err) {
        free(extra); free(w); free(text); tt_menu_window_destroyed(NULL, class_menu);
        tt_set_last_error(err);
        return (HWND)NULL;
    };
    pthread_mutex_lock(&win_lock);
    if (cls->gone || cls->serial != cls_now.serial) { pthread_mutex_unlock(&win_lock); return fail(1407 /* ERROR_CANNOT_FIND_WND_CLASS */); }
    int idx = -1;
    HWND hwnd = tt_xwin_alloc((uint32_t)me->tid, &idx);   /* unique in the session */
    /* never an index a live window of ours holds (its slot was taken from us: another process thought we had
     * gone, or a window made while the table was full has it): replacing it lost that window. The slot stays
     * ours, the next one is taken. */
    for (int tries = 0; hwnd && windows[idx] && tries < 64; tries++) {
        tt_xwin_heal(windows[idx]->hwnd, (uint32_t)windows[idx]->thread->tid);   /* the slot names that window again */
        hwnd = tt_xwin_alloc((uint32_t)me->tid, &idx);
    }
    if (hwnd && windows[idx]) hwnd = NULL;
    if (!hwnd) {   /* no shared table: unique in this process */
        idx = -1;
        int start = (free_slot_hint >= 1 && free_slot_hint < MAX_WINDOWS) ? free_slot_hint : 1;
        for (int n = 0; n < MAX_WINDOWS - 1; n++) {
            int i = start + n;
            if (i >= MAX_WINDOWS) i -= (MAX_WINDOWS - 1);
            if (!windows[i] && i != DESKTOP_INDEX) {
                idx = i;
                free_slot_hint = (i + 1 < MAX_WINDOWS) ? i + 1 : 1;
                break;
            }
        }
        if (idx >= 0) hwnd = HWND_FROM_INDEX(idx);
    }
    if (idx < 0) { pthread_mutex_unlock(&win_lock); return fail(ERROR_NOT_ENOUGH_MEMORY); }
    DWORD cs_ex = fix_exstyle(style, ex);
    DWORD norm_style = window_style(style);
    DWORD norm_ex = window_exstyle(style, ex);
    w->hwnd = hwnd;
    w->cls = cls; w->proc = win_proc; w->style = style & ~WS_VISIBLE /* shown after WM_CREATE: not yet in the CBT hook */; w->exstyle = cs_ex & ~0x80000u /* WS_EX_LAYERED */; w->thread = me; w->inst = inst; w->menu = menu;
    desktop_window_created(w->hwnd, me);
    tt_thread_pin(me);   /* (windows may outlive their thread) */
    /* the procedure's kind: the class's (RegisterClassA/W), as on Windows (bug: the creating API's); the
     * system controls are both and take the creating API's, as their A and W procedures do on Windows */
    w->unicode = w->proc_unicode = cls_now.dual ? kind : cls_now.unicode; w->enabled = !(w->style & WS_DISABLED);
    w->extra = extra; w->wnd_extra = cls_now.wnd_extra;
    if (parent == HWND_MESSAGE) { parent = NULL; w->message_only = true; }
    /* A child has a parent; anything else, WS_CHILD | WS_POPUP included, is a top-level window owned by the
     * given window's top-level window, as Windows makes it (review F5: WS_CHILD | WS_POPUP was a child of it) */
    if (tt_is_child_style(style)) { w->parent = parent; w->id = (LONG_PTR)menu; }
    else {
        tt_window *ow = tt_window_get(parent);
        for (int d = 0; ow && d < 64 && tt_is_child_style(ow->style) && ow->parent; d++) { tt_window *up = tt_window_get(ow->parent); if (!up) break; ow = up; }
        w->owner = ow ? ow->hwnd : parent == tt_GetDesktopWindow() ? nullptr : parent;   /* owned by the desktop: not owned (user32:win:154) */
    }
    {   /* DPI context: a child takes its parent's, anything else the creating thread's */
        tt_window *pw = (tt_is_child_style(style)) ? tt_window_get(parent) : nullptr;
        w->dpi_ctx = pw ? pw->dpi_ctx : current_dpi_ctx();
        w->dpi_hosting = thread_dpi_hosting;
    }
    /* new children go below their siblings (dialog controls enumerate in template order),
     * new top-level windows above their band (non-topmost below existing WS_EX_TOPMOST windows) */
    if (tt_is_child_style(style)) w->zorder = ++zorder_bottom;
    else if (!w->message_only && !(norm_ex & 0x8u /* WS_EX_TOPMOST */)) {
        if (tt_window *lt = lowest_topmost_locked(w)) insert_below_locked(w, lt);
        else w->zorder = --zorder_top;
    } else {
        w->zorder = --zorder_top;
    }
    w->title = text;
    RECT mr = monitor_rect(0);
    if ((style & (WS_CHILD | WS_POPUP)) && !(ex & 0x40 /* WS_EX_MDICHILD */)) {
        if (x == CW_USEDEFAULT) x = 0;
        if (y == CW_USEDEFAULT) y = 0;
        if (cx == CW_USEDEFAULT) cx = 0;
        if (cy == CW_USEDEFAULT) cy = 0;
    } else {
        if (x == CW_USEDEFAULT) { x = mr.left + 64; y = mr.top + 64; }
        if (cx == CW_USEDEFAULT) { cx = (mr.right - mr.left) * 3 / 4; cy = (mr.bottom - mr.top) * 3 / 4; }
    }
    if (cx < 0) cx = 0;
    if (cy < 0) cy = 0;
    int rx = x;
    if (tt_is_child_style(style)) {
        if (tt_window *pw = tt_window_get(parent); pw && (pw->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */))
            rx = (pw->client.right - pw->client.left) - x - cx;
    }
    w->rect = (RECT){ rx, y, rx + cx, y + cy };
    w->normal_rect = w->rect;
    w->has_normal_rect = true;
    update_client(w);
    __atomic_store_n(&windows[idx], w, __ATOMIC_RELEASE);
    uint32_t live = __atomic_add_fetch(&win_live_count, 1, __ATOMIC_RELEASE);
    uint32_t peak = __atomic_load_n(&win_peak_count, __ATOMIC_RELAXED);
    while (live > peak && !__atomic_compare_exchange_n(&win_peak_count, &peak, live, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    pthread_mutex_unlock(&win_lock);

    if (!tt_is_child_style(style) && menu) tt_menu_window_attach(w->hwnd, menu);
    w->in_create = true;
    { extern void tt_scroll_forget(HWND); tt_scroll_forget(w->hwnd); }   /* clear stale state; DefWindowProc(WM_NCCREATE) initializes WS_*SCROLL */
    const void *cs_cls = cls_name;
    if ((uintptr_t)cls_name < 0x10000) {
        cs_cls = (const void *)(uintptr_t)cls_now.atom;
    } else {
        WCHAR passed_w[256];
        class_name_from(cls_name, unicode, passed_w);
        if (wcscmp_ci(passed_w, cls_now.name) != 0) cs_cls = (const void *)(uintptr_t)cls_now.atom;
    }
    CREATESTRUCTW cs = { param, inst, menu, parent, cy, cx, y, x, (LONG)style, title, cs_cls, cs_ex };
    /* an MDI child's lpCreateParams is a structure with what the program passed, not its parameter itself (Wine
     * user32:win test_mdi dereferences it) */
    struct { const void *cls, *title; HANDLE owner; int x, y, cx, cy; DWORD style; LPARAM param; } mdi = { cls_name, title, inst, x0, y0, cx0, cy0, style0, (LPARAM)param };   /* MDICREATESTRUCT */
    if (ex & 0x40 /* WS_EX_MDICHILD */) cs.lpCreateParams = &mdi;
    {   /* WH_CBT HCBT_CREATEWND: nonzero cancels the creation */
        struct { CREATESTRUCTW *lpcs; HWND insert_after; } cbt = { &cs, NULL };
        if (hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_CREATEWND_, (WPARAM)w->hwnd, (LPARAM)&cbt, unicode)) {
            TT_TRACE("CreateWindow cancelled by a CBT hook\n");
            if (!__atomic_exchange_n(&w->destroyed, true, __ATOMIC_SEQ_CST))
                __atomic_sub_fetch(&win_live_count, 1, __ATOMIC_RELEASE);
            { extern void tt_scroll_forget(HWND); tt_scroll_forget(w->hwnd); }   /* tt_scroll_created ran above */
            tt_menu_window_destroyed(w->hwnd, class_menu);
            pthread_mutex_lock(&win_lock);
            if (windows[idx] == w) {
                __atomic_store_n(&windows[idx], (tt_window *)NULL, __ATOMIC_RELEASE);
                if (idx > 0 && idx != DESKTOP_INDEX) free_slot_hint = idx;
            }
            zlist_detach_children_locked(w);
            zlist_unlink_locked(w);
            win_unlink(w);
            pthread_mutex_unlock(&win_lock);
            tt_xwin_free(w->hwnd);
            return NULL;
        }
        pthread_mutex_lock(&win_lock);
        bool dead = __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE);
        if (!dead) { win_link(w); zlist_insert_by_zorder_locked(w); }
        pthread_mutex_unlock(&win_lock);
        if (dead) return NULL;
        if (cs.x != x || cs.y != y || cs.cx != cx || cs.cy != cy)   /* a hook may place and size the window */
            w->normal_rect = w->rect = (RECT){ cs.x, cs.y, cs.x + std::max(cs.cx, 0), cs.y + std::max(cs.cy, 0) };
        if (w->style == (style & ~WS_VISIBLE)) w->style = norm_style & ~WS_VISIBLE;
        else w->style &= ~WS_VISIBLE;
        if (w->exstyle == (cs_ex & ~0x80000u)) w->exstyle = norm_ex;
        else w->exstyle |= (ex & 0x80000u);
        update_client(w);
        if (cbt.insert_after) set_zorder(w, cbt.insert_after);
    }
    if ((norm_style & WS_THICKFRAME) || !(norm_style & (WS_POPUP | WS_CHILD))) {
        DWORD adj_st = norm_style;
        if ((adj_st & WS_CAPTION) == WS_CAPTION) adj_st &= ~WS_BORDER;
        RECT maxr = mr;
        if (w->parent && tt_is_child(w)) {
            if (tt_window *pw = tt_window_get(w->parent))
                maxr = (RECT){ 0, 0, pw->client.right - pw->client.left, pw->client.bottom - pw->client.top };
            else
                maxr = (RECT){ 0, 0, 0, 0 };
        }
        RECT ins; frame_insets(adj_st, norm_ex, &ins, tt_is_child(w));
        if (norm_ex & 0x200 /* WS_EX_CLIENTEDGE */) { ins.left += 2; ins.top += 2; ins.right += 2; ins.bottom += 2; }
        maxr.left -= ins.left; maxr.top -= ins.top; maxr.right += ins.right; maxr.bottom += ins.bottom;
        LONG min_x = 0, min_y = 0;
        if (norm_style & (WS_DLGFRAME | WS_BORDER)) {
            min_x = (norm_ex & WS_EX_TOOLWINDOW) ? 42 : tt_GetSystemMetrics(34 /* SM_CXMINTRACK */);
            min_y = tt_GetSystemMetrics(35 /* SM_CYMINTRACK */);
        } else if (norm_style & WS_THICKFRAME) {
            min_x = ins.left * 2;
            min_y = ins.top * 2;
        }
        MINMAXINFO mmi = {
            { 0, 0 },
            { maxr.right - maxr.left, maxr.bottom - maxr.top },
            { maxr.left, maxr.top },
            { min_x, min_y },
            { tt_GetSystemMetrics(59 /* SM_CXMAXTRACK */), tt_GetSystemMetrics(60 /* SM_CYMAXTRACK */) }
        };
        call_wndproc(w, WM_GETMINMAXINFO, 0, (LPARAM)&mmi);
        if (!tt_window_get(w->hwnd) || w->destroyed) return NULL;
        int w_cx = w->rect.right - w->rect.left, w_cy = w->rect.bottom - w->rect.top;
        if (w_cx > mmi.ptMaxTrackSize.x) w_cx = mmi.ptMaxTrackSize.x;
        if (w_cy > mmi.ptMaxTrackSize.y) w_cy = mmi.ptMaxTrackSize.y;
        if (w_cx < mmi.ptMinTrackSize.x) w_cx = mmi.ptMinTrackSize.x;
        if (w_cy < mmi.ptMinTrackSize.y) w_cy = mmi.ptMinTrackSize.y;
        if (w_cx != w->rect.right - w->rect.left || w_cy != w->rect.bottom - w->rect.top) {
            w->rect.right = w->rect.left + w_cx;
            w->rect.bottom = w->rect.top + w_cy;
            w->normal_rect = w->rect;
            cs.cx = w_cx; cs.cy = w_cy;
        }
    }
    /* A refused creation destroys the window as Windows does (review F2: before, the handle was only freed;
     * children created in WM_CREATE, hot keys, properties and scroll state outlived it, and a reused handle
     * adopted the orphans) and gives the handle back (bug: the slot stayed taken; 16384 refused creations
     * and CreateWindow failed for good). */
    /* the create structure's strings in the procedure's kind (bug: the creating API's) */
    if (!call_wndproc_from(w, WM_NCCREATE, 0, (LPARAM)&cs, unicode, MAP_CALL)) {
        TT_TRACE("WM_NCCREATE returned FALSE\n");
        destroy_window(w, DESTROY_NCCREATE_FAILED);
        return NULL;
    }
    tt_imm_window_created(w);
    update_client(w, true);
    if (!tt_is_child(w) && !w->message_only) tt_set_last_error(0);   /* as Windows (oracle): a top-level window past WM_NCCREATE clears the error, also when WM_CREATE fails */
    if (call_wndproc_from(w, WM_CREATE, 0, (LPARAM)&cs, unicode, MAP_CALL) == -1) { destroy_window(w, DESTROY_CREATE_FAILED); return NULL; }
    w->in_create = false;
    if (w->destroyed) return NULL;
    bool is_menu = !wcscmp_ci(cls->name, (const WCHAR *)u"#32768");
    bool is_tip  = !wcscmp_ci(cls->name, (const WCHAR *)u"tooltips_class32");
    if (!(tt_is_child_style(style)) && (is_menu || is_tip)) {
        /* a menu or a tooltip: an xdg_popup of its owner's surface (menus grab the input), else drawn into
         * the owner's surface (TITANIA_XDG_POPUP=0 forces that). Menus require a visible owner so hidden-owner
         * tray menus keep the layer-shell/toplevel fallback; tooltips may be created before their owner is
         * shown, inside the owner's WM_CREATE, or unowned with tools bound later via TTM_ADDTOOL. */
        const char *env = getenv("TITANIA_XDG_POPUP");
        bool allow_popup = !(env && env[0] == '0');
        tt_window *o = (w->owner && tt_window_get(w->owner)) ? tt_window_get(tt_GetAncestor(w->owner, 2 /* GA_ROOT */)) : NULL;
        struct tt_wl_window *owl = o ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : NULL;
        if (o && allow_popup && (is_tip ? (owl || (o->in_create && !o->message_only && tt_wl_available())) : (o->visible && owl))) {
            w->wl_popup = true;
            if (owl) __atomic_store_n(&w->wl, tt_wl_create_popup(w, owl, is_menu), __ATOMIC_RELEASE);
        } else if (is_tip && !w->owner && allow_popup && tt_wl_available()) {
            w->wl_popup = true;
        } else if (o) {
            w->overlay = o->visible;
        }
    }
    if (!w->wl && !tt_is_child(w) && !w->message_only && !w->overlay && !w->wl_popup)
        __atomic_store_n(&w->wl, tt_wl_available() ? tt_wl_create_toplevel(w) : NULL, __ATOMIC_RELEASE);
    if (style & WS_MINIMIZE) {
        w->minimized = true;   /* created minimized (Windows), shown so below */
        if (!tt_is_child(w) && !w->message_only) {
            int min_cx = tt_GetSystemMetrics(57 /* SM_CXMINIMIZED */), min_cy = tt_GetSystemMetrics(58 /* SM_CYMINIMIZED */);
            w->normal_rect = w->rect;
            w->has_normal_rect = true;
            w->rect = (RECT){ -32000, -32000, -32000 + min_cx, -32000 + min_cy };
            update_client(w);
        }
    }
    window_event(EVENT_OBJECT_CREATE_, w);   /* after WM_CREATE, before the size messages and before it is shown (Windows' order) */
    if (w->style & (WS_CHILD | WS_POPUP)) send_create_size(w, false);
    else w->need_size = true;
    if (w->destroyed) return NULL;
    if (tt_is_child(w) && !(w->exstyle & 0x00000004u /* WS_EX_NOPARENTNOTIFY */) && w->parent && tt_window_get(w->parent)) {
        send_notify(w->parent, 0x0210 /* WM_PARENTNOTIFY */, (WPARAM)(WM_CREATE | ((DWORD)(WORD)w->id << 16)), (LPARAM)w->hwnd);
        if (w->destroyed) return NULL;
    }
    if (tt_is_child_style(style) && parent && !tt_window_get(parent) && tt_xwin_owner(parent, NULL)) {   /* created into another process's window */
        xcall(parent, XC_CHILD_ADD, (uint64_t)(uintptr_t)w->hwnd, 0, 0, 0, NULL, false);
        if (pid_t pp = tt_xwin_owner(parent, NULL)) xwatch_parent(pp);   /* its process may end without destroying it */
        embed_sync(w);
    }
    if (tt_debug) {
        static unsigned cw_traces;
        if (tt_trace_budget(&cw_traces, "CreateWindow")) {
            char *cn = tt_w2u(cls->name, -1);
            TT_TRACE("CreateWindow %p class=%s style=%#x %dx%d\n", w->hwnd, cn ? cn : "", style, cx, cy);
            free(cn);
        }
    }
    if (style & WS_VISIBLE) { w->style &= ~WS_VISIBLE; tt_ShowWindow(w->hwnd, w->minimized ? SW_SHOWMINIMIZED : (style & WS_MAXIMIZE) ? SW_SHOWMAXIMIZED : SW_SHOWNORMAL); }
    else if (w->wl && w->visible && !w->wl_parked) {
        /* Shown during WM_CREATE before w->wl existed: sync fullscreen/maximized state and map once. */
        if (w->maximized) tt_wl_set_maximized(w->wl, true);
        if (w->minimized) tt_wl_set_minimized(w->wl);
        bool sized = sync_backend(w);
        if (!w->destroyed && w->wl && w->visible && !w->wl_parked) {
            tt_wlhints_before_show(w);
            tt_wl_show(w->wl, true);
        }
        if (sized && !w->destroyed) send_size_move(w);
    }
    return w->hwnd;
}

static WINAPI HWND tt_CreateWindowExW(DWORD ex, LPCWSTR cls, LPCWSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, true, true); }
HWND tt_create_window_kind(DWORD ex, LPCWSTR cls, LPCWSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param, bool unicode)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, true, unicode); }
static WINAPI HWND tt_CreateWindowExA(DWORD ex, LPCSTR cls, LPCSTR title, DWORD style, int x, int y, int w, int h, HWND parent, HMENU menu, HINSTANCE inst, void *param)
{ return create_window(ex, cls, title, style, x, y, w, h, parent, menu, inst, param, false, false); }

void tt_user_bind_popup_parent(HWND h, HWND tool_hwnd)
{
    tt_window *w = tt_window_get(h);
    if (!w || w->destroyed || !w->wl_popup || !tool_hwnd || !tt_window_get(tool_hwnd)) return;
    tt_window *o = tt_window_get(tt_GetAncestor(tool_hwnd, 2 /* GA_ROOT */));
    struct tt_wl_window *owl = o ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : NULL;
    if (!o || o == w || !owl) return;
    if (!w->wl) __atomic_store_n(&w->wl, tt_wl_create_popup(w, owl, false), __ATOMIC_RELEASE);
    else tt_wl_set_popup_parent(w->wl, owl);
}

/* on screen: the window and every ancestor it is a child of are visible (IsWindowVisible) */
bool tt_user32::shown_on_screen(const tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (!w->visible || !(w->style & WS_VISIBLE) || w->no_redraw || w->message_only) return false;   /* under the message root: never visible */
        if (!(tt_is_child(w))) return true;
        w = tt_window_get(w->parent);
    }
    return w == nullptr || w->visible;
}
bool tt_user32::is_descendant(const tt_window *c, HWND root)
{
    for (int d = 0; c && d < 64 && (tt_is_child(c)); d++) { if (c->parent == root) return true; c = tt_window_get(c->parent); }
    return false;
}

/* ------------------------------------------------------------------ update regions
 * Every window has an update region (client coordinates) as on Windows: InvalidateRect/Rgn and
 * RedrawWindow add to it, ValidateRect/Rgn and BeginPaint take from it, WM_PAINT is owed while it
 * is not empty (or RDW_INTERNALPAINT asked for one). Without WS_CLIPCHILDREN (or with
 * RDW_ALLCHILDREN) the part over a child goes to the child too: the parent paints over it. BeginPaint
 * clips to the region, so the erase and the paint only touch what was invalidated. */
pthread_mutex_t tt_user32::upd_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
__attribute__((constructor)) static void upd_lock_region(void) { tt_mutex_region(&tt_user32::upd_lock); }
int tt_user32::client_w(const tt_window *w) { return w->client.right - w->client.left; }
int tt_user32::client_h(const tt_window *w) { return w->client.bottom - w->client.top; }
static bool upd_has_client_dirty(const tt_window *w)
{
    if (!w->update || !pixman_region32_not_empty(w->update)) return false;
    int cw = client_w(w), ch = client_h(w);
    if (cw <= 0 || ch <= 0) return false;
    pixman_region32_t cl;
    pixman_region32_init_rect(&cl, 0, 0, (unsigned)cw, (unsigned)ch);
    pixman_region32_intersect(&cl, &cl, w->update);
    bool nonempty = pixman_region32_not_empty(&cl);
    pixman_region32_fini(&cl);
    return nonempty;
}
/* needs_paint follows the region; the queue's hint makes peek() look for WM_PAINT */
void tt_user32::upd_changed(tt_window *w)
{
    bool need = upd_has_client_dirty(w) || w->internal_paint;
    bool was = w->needs_paint;
    w->needs_paint = need;
    if (!need) w->erase_pending = false;
    if (w->thread) {
        if (need) {
            queue_ref ref(w->thread);
            struct tt_msgq *q = ref.q;
            if (q != &dead_queue) {
                paint_dirty_set(q, w, true);
                __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
                if (!was || w->visible) __atomic_or_fetch(&q->changed, (uint32_t)QS_PAINT_, __ATOMIC_RELEASE);
            }
        } else if (was) {
            queue_ref ref(w->thread);
            struct tt_msgq *q = ref.q;
            if (q != &dead_queue) paint_dirty_set(q, w, false);
        }
    }
}
/* add a region (client coordinates, NULL: the whole client area) to the update region */
static void upd_add(tt_window *w, const pixman_region32_t *r, bool erase)
{
    if (!w->update) { w->update = new pixman_region32_t; pixman_region32_init(w->update); }
    pixman_region32_t c; pixman_region32_init_rect(&c, 0, 0, (unsigned)std::max(0, client_w(w)), (unsigned)std::max(0, client_h(w)));
    if (r) {
        pixman_region32_intersect(&c, &c, (pixman_region32_t *)r);
        if (pixman_region32_not_empty(&c)) {
            pixman_region32_union(w->update, w->update, (pixman_region32_t *)r);
            if (erase) w->erase_pending = true;
        }
    } else {
        w->update_full = true;
        if (pixman_region32_not_empty(&c)) {
            pixman_region32_union(w->update, w->update, &c);
            if (erase) w->erase_pending = true;
        }
    }
    pixman_region32_fini(&c);
    upd_changed(w);
}
static void upd_sub(tt_window *w, const pixman_region32_t *r)
{
    if (w->update) {
        if (r) {
            pixman_region32_subtract(w->update, w->update, (pixman_region32_t *)r);
            if (!upd_has_client_dirty(w)) pixman_region32_clear(w->update);
        } else pixman_region32_clear(w->update);
    }
    w->update_full = false;
    upd_changed(w);
}
/* the visible child windows of w (first_child -> next_sib is already Z-ordered top-to-bottom) */
std::vector<tt_window *> tt_user32::visible_children(tt_window *w)
{
    std::vector<tt_window *> kids;
    pthread_mutex_lock(&win_lock);
    for (tt_window *c = w->first_child; c; c = c->next_sib)
        if (!c->destroyed && c->visible && tt_is_child(c) && c->parent == w->hwnd) kids.push_back(c);
    pthread_mutex_unlock(&win_lock);
    return kids;
}
/* RedrawWindow's invalidation and validation for one window and, as the flags and WS_CLIPCHILDREN say,
 * its children. rgn: client coordinates (it may reach into the frame), NULL: the whole window. */
static void redraw_rgn(tt_window *w, const pixman_region32_t *rgn, UINT f, int depth = 0)
{
    if (!w || depth > 64) return;
    int ww = w->rect.right - w->rect.left, wh = w->rect.bottom - w->rect.top;
    /* the window rectangle in client coordinates: does rgn touch the frame? */
    pixman_region32_t win, cl;
    pixman_region32_init_rect(&win, -w->client.left, -w->client.top, (unsigned)std::max(0, ww), (unsigned)std::max(0, wh));
    pixman_region32_init_rect(&cl, 0, 0, (unsigned)std::max(0, client_w(w)), (unsigned)std::max(0, client_h(w)));
    if (rgn) pixman_region32_intersect(&win, &win, (pixman_region32_t *)rgn);
    if (f & RDW_INVALIDATE_) {
        if (f & RDW_FRAME_) w->needs_ncpaint = true;
        if (f & RDW_INTERNALPAINT_) {
            w->internal_paint = true;
            if (f & RDW_ERASE_) w->erase_pending = true;
        }
        upd_add(w, rgn, f & RDW_ERASE_);
    } else if (f & RDW_VALIDATE_) {
        if (f & RDW_NOFRAME_) w->needs_ncpaint = false;
        if (f & RDW_NOINTERNALPAINT_) w->internal_paint = false;
        if (f & RDW_NOERASE_) w->erase_pending = false;
        upd_sub(w, rgn);
    } else {
        if (f & RDW_INTERNALPAINT_) w->internal_paint = true;
        if (f & RDW_NOINTERNALPAINT_) w->internal_paint = false;
        upd_changed(w);
    }
    bool children = (f & RDW_ALLCHILDREN_) || (!(f & RDW_NOCHILDREN_) && !(w->style & 0x02000000 /* WS_CLIPCHILDREN */));
    if (children && (f & (RDW_INVALIDATE_ | RDW_VALIDATE_))) {
        for (tt_window *c : visible_children(w)) {
            /* the part of rgn over the child, in the child's client coordinates; the parent paints over
             * the child's frame too, so a child whose frame it touches draws its frame again */
            pixman_region32_t k;
            pixman_region32_init_rect(&k, c->rect.left, c->rect.top, (unsigned)std::max(0L, (long)(c->rect.right - c->rect.left)), (unsigned)std::max(0L, (long)(c->rect.bottom - c->rect.top)));
            pixman_region32_intersect(&k, &k, rgn ? &win : &cl);
            if (pixman_region32_not_empty(&k)) {
                pixman_region32_translate(&k, -(c->rect.left + c->client.left), -(c->rect.top + c->client.top));
                redraw_rgn(c, &k, (f & RDW_INVALIDATE_) ? f | RDW_FRAME_ : f, depth + 1);
            }
            pixman_region32_fini(&k);
        }
    }
    pixman_region32_fini(&win); pixman_region32_fini(&cl);
}
void tt_user32::redraw_locked(tt_window *w, const pixman_region32_t *rgn, UINT f)
{
    pthread_mutex_lock(&upd_lock);
    redraw_rgn(w, rgn, f);
    pthread_mutex_unlock(&upd_lock);
    if (w->thread) tt_thread_wake(w->thread);
}
/* invalidate the whole window as InvalidateRect(w, NULL, TRUE) does (children without WS_CLIPCHILDREN) */
void tt_user32::mark_needs_paint(tt_window *w) { redraw_locked(w, nullptr, RDW_INVALIDATE_ | RDW_ERASE_); }
/* the window and all its children paint again, frames included (a page shown) */
void tt_user32::redraw_tree(tt_window *root)
{
    if (!root) return;
    root->needs_ncpaint = true;
    redraw_locked(root, nullptr, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_FRAME_ | RDW_ALLCHILDREN_);
}
/* a child's old place (a rectangle in its parent's client coordinates) shows the parent again, and
 * the siblings that were under it */
void tt_user32::redraw_parent_area(tt_window *child, RECT r)
{
    tt_window *p = (tt_is_child(child)) ? tt_window_get(child->parent) : nullptr;
    if (!p || r.right <= r.left || r.bottom <= r.top) return;
    pixman_region32_t g; pixman_region32_init_rect(&g, r.left, r.top, (unsigned)(r.right - r.left), (unsigned)(r.bottom - r.top));
    redraw_locked(p, &g, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_ALLCHILDREN_);
    pixman_region32_fini(&g);
}
bool tt_window_take_update(tt_window *w, pixman_region32_t *out, bool *erase, bool *full_out)
{
    pthread_mutex_lock(&upd_lock);
    if (w->update) pixman_region32_copy(out, w->update); else pixman_region32_clear(out);
    *erase = w->erase_pending;
    if (full_out) *full_out = w->update_full;
    w->erase_pending = false; w->internal_paint = false; w->update_full = false;
    if (w->update) pixman_region32_clear(w->update);
    upd_changed(w);
    pthread_mutex_unlock(&upd_lock);
    return pixman_region32_not_empty(out);
}
/* the update region may change (another thread invalidating) or go away (DestroyWindow) at any time:
 * readers outside user32 get a copy made under upd_lock */
void tt_window_copy_update(tt_window *w, pixman_region32_t *out)
{
    pthread_mutex_lock(&upd_lock);
    if (w->update) {
        pixman_region32_t cl;
        pixman_region32_init_rect(&cl, 0, 0, (unsigned)std::max(0, client_w(w)), (unsigned)std::max(0, client_h(w)));
        pixman_region32_intersect(out, w->update, &cl);
        pixman_region32_fini(&cl);
    } else pixman_region32_clear(out);
    pthread_mutex_unlock(&upd_lock);
}
/* screen rectangles of a window and of its client area */
static RECT screen_window_rect(tt_window *w)
{
    RECT r = w->rect;
    if (tt_window *p = (tt_is_child(w)) ? tt_window_get(w->parent) : nullptr) { LONG x, y; client_origin(p, &x, &y); r.left += x; r.right += x; r.top += y; r.bottom += y; }
    return r;
}
static RECT screen_client_rect(tt_window *w)
{
    LONG x, y; client_origin(w, &x, &y);
    return { x, y, x + client_w(w), y + client_h(w) };
}
static void sub_rect(pixman_region32_t *r, const RECT &x)
{
    if (x.right <= x.left || x.bottom <= x.top) return;
    pixman_region32_t t; pixman_region32_init_rect(&t, x.left, x.top, (unsigned)(x.right - x.left), (unsigned)(x.bottom - x.top));
    pixman_region32_subtract(r, r, &t);
    pixman_region32_fini(&t);
}
/* without the visible children of `parent` (all of them, or those above `below`) */
static void sub_windows(pixman_region32_t *r, tt_window *parent, const tt_window *below)
{
    for (tt_window *s : visible_children(parent)) {
        if (s == below || (below && s->zorder >= below->zorder)) continue;
        sub_rect(r, screen_window_rect(s));
    }
}
/* What a window DC may draw on, in its toplevel's surface pixels: the window (or its client area),
 * inside every ancestor's client area, without the siblings above it (DCX_CLIPSIBLINGS, then each
 * ancestor's WS_CLIPSIBLINGS) and without its children (DCX_CLIPCHILDREN), as Windows clips. */
void tt_window_visible_region(tt_window *w, bool whole, bool clip_children, bool clip_siblings, pixman_region32_t *out)
{
    RECT r = whole ? screen_window_rect(w) : screen_client_rect(w);
    pixman_region32_init_rect(out, r.left, r.top, (unsigned)std::max(0L, (long)(r.right - r.left)), (unsigned)std::max(0L, (long)(r.bottom - r.top)));
    if (clip_children) sub_windows(out, w, nullptr);
    tt_window *c = w, *top = w;
    for (int d = 0; d < 64 && (tt_is_child(c)); d++) {
        tt_window *p = tt_window_get(c->parent);
        if (!p) break;
        if (d == 0 ? clip_siblings : (c->style & 0x04000000 /* WS_CLIPSIBLINGS */) != 0) sub_windows(out, p, c);
        RECT pc = screen_client_rect(p);
        pixman_region32_t t; pixman_region32_init_rect(&t, pc.left, pc.top, (unsigned)std::max(0L, (long)(pc.right - pc.left)), (unsigned)std::max(0L, (long)(pc.bottom - pc.top)));
        pixman_region32_intersect(out, out, &t);
        pixman_region32_fini(&t);
        c = top = p;
    }
    RECT sr; tt_window_surface_rect(top, &sr);
    pixman_region32_translate(out, -sr.left, -sr.top);
}
/* An overlay (a menu or tooltip drawn into its owner's surface) that hides, moves or goes away
 * leaves its pixels behind: the owner's toplevel, its children and the other overlays on it paint
 * again. */
void tt_user32::overlay_uncover(tt_window *ov)
{
    if (!ov || !ov->overlay || !ov->visible) return;
    tt_window *o = tt_window_get(ov->owner);
    for (int d = 0; o && (tt_is_child(o)) && o->parent && d < 64; d++) o = tt_window_get(o->parent);
    if (!o) return;
    std::vector<HWND> todo;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(c) {
        if (c->destroyed || c == ov || !c->visible) continue;
        tt_window *r = c;   /* the toplevel whose surface c draws into */
        for (int d = 0; r && d < 64; d++) {
            if (r == o) break;
            if (r->overlay && !(tt_is_child(r))) r = tt_window_get(r->owner);
            else if ((tt_is_child(r)) && r->parent) r = tt_window_get(r->parent);
            else { r = NULL; break; }
        }
        if (r == o) todo.push_back(c->hwnd);
    }
    pthread_mutex_unlock(&win_lock);
    for (HWND h : todo) tt_window_redraw_frame(h);
}
tt_window *tt_user32::pointer_window;   /* the top-level window the Wayland pointer is on */
/* WM_DESTROY for a window, then for the children below it: they all still exist then (a program reads its controls in
 * WM_DESTROY), and destroy_children takes them apart afterwards. */
static void send_destroy(tt_window *w)
{
    if (w->destroy_sent) return;
    w->destroy_sent = true;
    HWND h = w->hwnd;
    tt_clip_owner_destroying(h);   /* the clipboard owner renders its delayed formats (WM_RENDERALLFORMATS) */
    call_wndproc(w, WM_DESTROY, 0, 0);
    std::vector<HWND> kids;        /* (the walk does not survive program code) */
    pthread_mutex_lock(&win_lock);
    for (tt_window *c = w->first_child; c; c = c->next_sib)
        if (!c->destroyed && c->parent == h && (!c->thread || c->thread == w->thread)) kids.push_back(c->hwnd);
    pthread_mutex_unlock(&win_lock);
    for (HWND k : kids) if (tt_window *c = tt_window_get(k); c && c->parent == h) send_destroy(c);
}
/* Destroys h's children (unless owned_only) and owned windows. The walk runs without the lock while each destroy runs program
 * code, and a window may be created meanwhile (another thread, a WM_DESTROY handler) behind a node the walk
 * stands on: walk again until a pass destroys nothing (review F7). A child whose destruction a CBT hook vetoes
 * counts as nothing, so the passes end. */
static void destroy_children(HWND h, bool owned_only, bool destroy_owned = true)
{
    tt_thread *me = tt_ensure_thread();
    HWND desk = tt_GetDesktopWindow();
    std::unordered_set<HWND> cross_queued;
    std::vector<HWND> todo;
    for (bool again = true; again; ) {
        again = false;
        todo.clear();
        pthread_mutex_lock(&win_lock);
        if (!owned_only) {
            tt_window *pw = tt_window_get(h);
            tt_window *first = pw ? pw->first_child : nullptr;
            if (!first) {
                auto fit = foreign_zlists.find(h);
                if (fit != foreign_zlists.end()) first = fit->second.first;
            }
            for (tt_window *c = first; c; c = c->next_sib)
                if (!c->destroyed && !c->destroying && c->parent == h && !cross_queued.count(c->hwnd))
                    todo.push_back(c->hwnd);
        }
        if (destroy_owned) {
            /* an owned window that has a parent of its own now (SetParent) outlives its owner (user32:win:360) */
            for (tt_window *list : { top_zlist.first, msg_zlist.first }) {
                for (tt_window *c = list; c; c = c->next_sib)
                    if (!c->destroyed && !c->destroying && c->owner == h && (!c->parent || c->parent == desk) &&
                        !cross_queued.count(c->hwnd))
                        todo.push_back(c->hwnd);
            }
        }
        pthread_mutex_unlock(&win_lock);
        for (HWND ch : todo) {
            tt_window *c = tt_window_get(ch);
            if (!c || c->destroyed || c->destroying) continue;
            if (c->thread && c->thread != me) {
                if (cross_queued.insert(ch).second) destroy_on_thread(c->thread, ch);
                continue;
            }
            tt_DestroyWindow(ch);
            if (!tt_window_get(ch) || c->destroyed) again = true;
        }
    }
}
/* A thread takes its windows with it when it ends, as on Windows: no message, no hook (none of its code runs any
 * more). Children and owned windows on other threads are destroyed by those. */
void tt_user32::windows_thread_exit(tt_thread *t)
{
    if (!t->msgq || t->msgq == &dead_queue) return;   /* never made a window */
    std::vector<HWND> mine;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(c) if (c->thread == t && !__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE)) mine.push_back(c->hwnd);
    pthread_mutex_unlock(&win_lock);
    for (HWND h : mine) {
        if (tt_window *c = tt_window_get(h); c && c->thread == t && !__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE))
            destroy_window(c, DESTROY_THREAD_END);
    }
}
bool tt_user32::is_unlinked_window(const tt_window *w)
{
    if (!w) return false;
    if (__atomic_load_n(&w->ncdestroying, __ATOMIC_ACQUIRE)) return true;
    return w->parent && w->parent != tt_GetDesktopWindow() && w->parent != HWND_FROM_INDEX(MESSAGE_INDEX) &&
           !tt_window_get(w->parent) && !tt_xwin_owner(w->parent, NULL);
}
static tt_window *next_active_zorder(tt_window *skip, bool allow_other_thread, bool skip_minimized)
{
    tt_window *next_w = nullptr, *fallback = nullptr;
    pthread_mutex_lock(&win_lock);
    for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
        if (c == skip || c->destroyed || c->parent || tt_is_child(c) || c->message_only) continue;
        if (c->owner == skip->hwnd) continue;
        if (!tt_can_activate_window(c) || !c->visible || tt_imm_is_ime_window(c->hwnd)) continue;
        if (skip_minimized && c->minimized) continue;
        if (c->thread == skip->thread) { next_w = c; break; }
        if (allow_other_thread && !fallback) fallback = c;
    }
    pthread_mutex_unlock(&win_lock);
    return next_w ? next_w : fallback;
}
BOOL tt_user32::destroy_window(tt_window *w, destroy_how how)
{
    HWND h = w->hwnd;
    const bool messages = how != DESTROY_THREAD_END;
    if (w->destroying && messages) return TRUE;   /* reached again through an owner cycle (A owns B owns A): recursed forever */
    w->destroying = true;
    if (how == DESTROY_CALL && !w->destroy_sent /* else it goes with its parent */ && hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_DESTROYWND_, (WPARAM)h, 0)) { w->destroying = false; return FALSE; }
    if (how == DESTROY_CALL && !w->destroy_sent && tt_is_child(w) && !(w->exstyle & 0x00000004u /* WS_EX_NOPARENTNOTIFY */) && w->parent && tt_window_get(w->parent)) {
        send_notify(w->parent, 0x0210 /* WM_PARENTNOTIFY */, (WPARAM)(WM_DESTROY | ((DWORD)(WORD)w->id << 16)), (LPARAM)h);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
    }
    bool was_vis = w->visible;
    if (messages && how != DESTROY_NCCREATE_FAILED && w->visible && !w->destroy_sent) {
        call_wndproc(w, WM_SHOWWINDOW, FALSE, 0);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
        /* the window's place, as Windows reports it even with SWP_NOMOVE | SWP_NOSIZE (user32:win:1064) */
        WINDOWPOS wp = { h, nullptr, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top,
                         SWP_HIDEWINDOW | SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER };
        call_wndproc(w, WM_WINDOWPOSCHANGING, 0, (LPARAM)&wp);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
        w->visible = false; w->style &= ~WS_VISIBLE;
        wp.flags |= 0x1800 /* SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE */;
        call_wndproc(w, WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
    }
    if ((how == DESTROY_CALL || how == DESTROY_THREAD_END) && !w->destroy_sent) {
        if (tt_is_child(w)) {
            if (messages && focus_within(h) && w->parent) {
                if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed && !pw->destroying) {
                    tt_SetFocus(w->parent);
                    if (!tt_window_get(h) || w->destroyed) return TRUE;
                }
            }
        } else {
            if (__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h) {
                tt_window *next_w = nullptr;
                if (messages && w->owner) {
                    tt_window *ow = tt_window_get(w->owner);
                    if (ow && ow != w && tt_can_activate_window(ow) && ow->visible && ow->thread == w->thread)
                        next_w = ow;
                }
                if (!next_w) next_w = next_active_zorder(w, !messages, true);
                if (!next_w) next_w = next_active_zorder(w, !messages, false);
                activate_change(next_w);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
                if (!__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE)) {
                    pthread_mutex_lock(&input_state_lock);
                    lock_from_warp = false;
                    pthread_mutex_unlock(&input_state_lock);
                    tt_wnf_foreground(false);
                    update_pointer_mode();
                }
            }
            if (messages && focus_within(h)) {
                tt_SetFocus(NULL);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            }
        }
    }
    overlay_uncover(w);
    {   /* children of other processes go with it: their threads destroy them (queued, as Windows' server does) */
        std::vector<HWND> xs; xchildren_of(h, xs);
        for (HWND x : xs) { xcall(x, XC_DESTROY, 0, 0, 0, 0, NULL, true); xchild_note(h, x, false); }
    }
    bool top_owner = !w->parent && !tt_is_child(w);
    if (messages) { if (top_owner) destroy_children(h, true, true); }   /* owned windows of top-level first */
    else {
        HWND desk = tt_GetDesktopWindow();
        std::vector<std::pair<tt_thread *, HWND>> xdestroy;
        pthread_mutex_lock(&win_lock);
        for (tt_window *c = win_first; c; c = c->lnext) {
            if (__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) || c->thread == w->thread) continue;
            if (c->parent == h) {
                /* Other-thread children survive parent thread exit as hidden orphaned windows until
                 * the child's thread next pumps messages (Win11 user32:win:867,990; user32_585). */
                c->visible = false;
                __atomic_and_fetch(&c->style, ~(DWORD)WS_VISIBLE, __ATOMIC_RELEASE);
                xdestroy.push_back({ c->thread, c->hwnd });
            } else if (top_owner && c->owner == h && (!c->parent || c->parent == desk)) {
                xdestroy.push_back({ c->thread, c->hwnd });
            }
        }
        pthread_mutex_unlock(&win_lock);
        for (auto &o : xdestroy) destroy_on_thread(o.first, o.second);
    }
    w->in_create = false;
    if (how == DESTROY_CALL) {   /* (a creation that failed was never announced) */
        if (was_vis) window_event(EVENT_OBJECT_HIDE_, w);
        window_event(EVENT_OBJECT_DESTROY_, w);
    }
    if (messages && how != DESTROY_NCCREATE_FAILED) {
        send_destroy(w);
    }
    if (messages) {
        destroy_children(h, false, top_owner);   /* also what its WM_DESTROY handler created: Windows destroys it too (it survived it) */
        __atomic_store_n(&w->ncdestroying, true, __ATOMIC_RELEASE);
        call_wndproc(w, WM_NCDESTROY, 0, 0);
    }
    bool uncover = was_vis && (tt_is_child(w));
    /* Set before the focus, active and pointer window are looked at below (focus_event, pointer_motion). The first one
     * takes the window apart: a thread that ends and one that destroys the parent may both get here. */
    if (__atomic_exchange_n(&w->destroyed, true, __ATOMIC_SEQ_CST)) return TRUE;
    __atomic_sub_fetch(&win_live_count, 1, __ATOMIC_RELEASE);
    tt_clear_real_class(h);
    tt_dialog_forget(h);
    if (__builtin_expect(__atomic_load_n(&tt_richedit_dirty_scroll_count, __ATOMIC_ACQUIRE) != 0, 0))
        tt_richedit_window_destroyed(w);
    if (!messages) { tt_listbox_forget(h); tt_combo_forget(h); }   /* no WM_NCDESTROY told them */
    if (uncover) redraw_parent_area(w, w->rect);   /* its place shows the parent again */
    pthread_mutex_lock(&upd_lock);
    if (w->update) { pixman_region32_fini(w->update); delete w->update; w->update = NULL; }
    bool had_paint = w->needs_paint;
    w->needs_paint = false;
    if (had_paint && w->thread) {
        queue_ref ref(w->thread);
        if (ref.q != &dead_queue) paint_dirty_set(ref.q, w, false);
    }
    pthread_mutex_unlock(&upd_lock);
    { tt_scroll_forget(h); }   /* a later window with this handle starts without scroll state */
    placement_forget(h);
    tt_menu_window_destroyed(h, tt_is_child(w) ? NULL : w->menu);   /* a window takes its menu with it */
    tt_shell_window_destroyed(h);
    tt_user32_focus_window_destroyed(h);   /* shell_ext: property store, animations, appbar, theme/notify state */
    tt_user32_purge_window_msgs(w->thread, h);
    props_free(w);              /* the system removes properties left after WM_NCDESTROY */
    if (w->wrgn) {
        pthread_mutex_lock(&tt_wrgn_lock);
        pixman_region32_t *r = w->wrgn; w->wrgn = nullptr;
        pthread_mutex_unlock(&tt_wrgn_lock);
        pixman_region32_fini(r); free(r);
    }
    struct tt_wl_window *old_wl = __atomic_exchange_n(&w->wl, (struct tt_wl_window *)NULL, __ATOMIC_ACQ_REL);
    { tt_gl_window_destroyed(w->hwnd, false); }   /* its EGL surface, before the Wayland one goes */
    { tt_gdi_window_destroyed(w); }   /* its surface and own DC */
    if (old_wl) tt_wl_destroy(old_wl);
    w->fullscreen = false; w->fs_pending = false; w->fs_req = 0;
    tt_wlhints_destroyed(w);
    {
        HWND expected = h;
        __atomic_compare_exchange_n(&focus_hwnd, &expected, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    if (w->thread) {
        if (struct tt_msgq *tq = __atomic_load_n(&w->thread->msgq, __ATOMIC_ACQUIRE); tq && tq != &dead_queue) {
            HWND exp = h;
            __atomic_compare_exchange_n(&tq->active_hwnd, &exp, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        }
    }
    if (__atomic_load_n(&active_hwnd, __ATOMIC_RELAXED) == h) {
        __atomic_store_n(&active_hwnd, (HWND)NULL, __ATOMIC_RELAXED);
        pthread_mutex_lock(&input_state_lock);
        lock_from_warp = false;
        pthread_mutex_unlock(&input_state_lock);
        tt_wnf_foreground(false);
        update_pointer_mode();
    }
    if (wl_focus_hwnd == h) __atomic_store_n(&wl_focus_hwnd, (HWND)NULL, __ATOMIC_RELAXED);   /* the compositor focuses another surface next */
    {
        HWND expected = h;
        __atomic_compare_exchange_n(&capture_hwnd, &expected, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }   /* the capture goes with its window (Wine's server clears it silently too) */
    pthread_mutex_lock(&input_state_lock);
    if (pointer_window == w) pointer_window = NULL;   /* the backend's leave for a dead surface never comes */
    pthread_mutex_unlock(&input_state_lock);
    hotkeys_window_destroyed(h);
    pointer_window_destroyed(h);
    rawinput_window_destroyed(h);
    ::tt_timers_window_destroyed(w->thread, h);
    desktop_window_destroyed(h);
    if (w->parent && !tt_window_get(w->parent) && tt_xwin_owner(w->parent, NULL))   /* a child of another process's window: it forgets it */
        xcall(w->parent, XC_CHILD_REMOVE, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
    if (tt_xembed_host(h)) tt_xembed_update(h, NULL, RECT{}, false);   /* its subsurface there goes */
    /* the slot is reused later; the struct stays (type-stable: backend events, maps keyed by it), what it owns goes */
    pthread_mutex_lock(&win_lock);
    int i = hwnd_index(h);
    if (i >= 0 && windows[i] == w) {
        __atomic_store_n(&windows[i], (tt_window *)NULL, __ATOMIC_RELEASE);
        if (i > 0 && i != DESKTOP_INDEX) free_slot_hint = i;
    }
    zlist_detach_children_locked(w);
    zlist_unlink_locked(w);
    win_unlink(w);
    promoted_owners.erase(h);
    free(w->title);   /* readers on other threads hold win_lock; the struct stays, its title (up to 1 MiB) need not */
    w->title = NULL;
    uint8_t *extra = w->extra;   /* other threads copy it under win_lock (extra_copy), this one is its own */
    __atomic_store_n(&w->extra, (uint8_t *)NULL, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&win_lock);
    free(extra);
    tt_xwin_free(h);
    tt_imm_window_destroyed(how == DESTROY_THREAD_END);
    if (how == DESTROY_CALL && !tt_is_child(w) && !w->message_only) tt_set_last_error(0);   /* as its creation (oracle p6.ui.comctl32.TreeView/TabControl.get_count): a top-level window's DestroyWindow clears the error, a child's leaves it */
    return TRUE;
}
bool tt_thread_has_window(HWND except)
{
    tt_thread *t = tt_ensure_thread();
    FOR_WINDOWS(c) if (c->thread == t && !__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) && !c->message_only && c->hwnd != except && !tt_imm_is_ime_window(c->hwnd)) return true;
    return false;
}
WINAPI BOOL tt_user32::tt_DestroyWindow(HWND h)
{
    tt_window *w = tt_window_get(h);
    /* another process's or another thread's window: Windows refuses (only its own thread may destroy it) */
    if (!w) { tt_set_last_error(tt_xwin_owner(h, NULL) ? ERROR_ACCESS_DENIED : ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (w->thread && w->thread != tt_ensure_thread()) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    return destroy_window(w, DESTROY_CALL);
}

static HWND any_parent(HWND h);
/* whether the keyboard focus is on top or one of its children, also a child of another process embedded under it */
bool tt_user32::focus_within(HWND top)
{
    HWND x = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
    for (int d = 0; d < 1024 && x; d++) {
        if (x == top) return true;
        tt_window *w = tt_window_get(x);
        if (w && !tt_is_child(w)) return false;
        x = w ? w->parent : any_parent(x);
    }
    return false;
}
BOOL tt_user32::show_window(HWND h, int cmd, bool from_swp, bool *size_needed_out)
{
    tt_window *w = tt_window_get(h);
    if (!w) {   /* another process's window: its thread shows it (bug: FALSE without an error) */
        LRESULT r = 0;
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        return xcall(h, XC_SHOWWINDOW, (uint64_t)cmd, 0, 0, 0, &r, false) ? (BOOL)r : FALSE;
    }
    if (cmd == 10 /* SW_SHOWDEFAULT */) {
        uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
        if (!peb || !tt_mem_readable(peb + PEB_ProcessParameters, sizeof(void *))) peb = tt_peb;
        if (peb) {
            RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS **)(peb + PEB_ProcessParameters);
            if (pp && tt_mem_writable(&pp->WindowFlags, sizeof pp->WindowFlags) &&
                tt_mem_readable(&pp->ShowWindowFlags, sizeof pp->ShowWindowFlags) &&
                (__atomic_fetch_and(&pp->WindowFlags, ~1u, __ATOMIC_ACQ_REL) & 1u /* STARTF_USESHOWWINDOW */))
                cmd = (int)__atomic_load_n(&pp->ShowWindowFlags, __ATOMIC_ACQUIRE);
        }
    }
    if (tt_debug > 1) {
        static unsigned sw_traces;
        if (tt_trace_budget(&sw_traces, "ShowWindow"))
            TT_TRACE("ShowWindow(%p, %d) style %#x ex %#x %ldx%ld\n", h, cmd, w->style, w->exstyle, (long)(w->rect.right - w->rect.left), (long)(w->rect.bottom - w->rect.top));
    }
    if (hooked(WH_CBT_) && (cmd == SW_SHOWMINIMIZED || cmd == SW_SHOWMAXIMIZED || cmd == SW_MINIMIZE || cmd == 7 /* SW_SHOWMINNOACTIVE */ || cmd == 11 /* SW_FORCEMINIMIZE */
        || ((w->minimized || w->maximized) && (cmd == SW_RESTORE || cmd == SW_SHOWNORMAL || cmd == 10 /* SW_SHOWDEFAULT */ || cmd == 4 /* SW_SHOWNOACTIVATE */)))
        && (call_hooks(WH_CBT_, HCBT_MINMAX_, (WPARAM)h, cmd) || w->destroyed)) return w->visible ? 0x18 : FALSE;
    bool hide_no_activate = (from_swp && cmd == -1);
    if (hide_no_activate) cmd = SW_HIDE;
    bool was = w->visible && !w->no_redraw, was_min = w->minimized, was_max = w->maximized;
    bool show = cmd != SW_HIDE;
    auto send = [&](UINT msg, WPARAM wp, LPARAM lp) {
        if (!w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, msg, wp, lp);
        else send_message(h, msg, wp, lp);
    };
    /* WM_WINDOWPOSCHANGING and WM_WINDOWPOSCHANGED around the change (SetWindowPos sends its own); the flags as the program left them */
    auto send_pos = [&](UINT msg, UINT more) {
        UINT quiet = tt_is_child(w) || cmd == 4 /* SW_SHOWNOACTIVATE */ || cmd == 7 /* SW_SHOWMINNOACTIVE */ ? SWP_NOACTIVATE | SWP_NOZORDER : cmd == 8 /* SW_SHOWNA */ ? SWP_NOACTIVATE : 0;
        WINDOWPOS p = { h, NULL, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top,
                        SWP_NOSIZE | SWP_NOMOVE | (show ? SWP_SHOWWINDOW : SWP_HIDEWINDOW) | quiet | more };
        send(msg, 0, (LPARAM)&p);
        return p.flags;
    };
    bool parent_vis = !tt_is_child(w) || (tt_window_get(w->parent) && shown_on_screen(tt_window_get(w->parent)));
    bool quiet_hidden_child = tt_is_child(w) && !parent_vis && (cmd == SW_HIDE || cmd == 4 /* SW_SHOWNOACTIVATE */ || cmd == 8 /* SW_SHOWNA */) && !was_min && !was_max;
    if (!from_swp) {
        if (show != was) {
            send(WM_SHOWWINDOW, show, 0);
            if (w->destroyed) return was ? 0x18 : FALSE;
            if (!quiet_hidden_child && !(send_pos(WM_WINDOWPOSCHANGING, 0) & (SWP_SHOWWINDOW | SWP_HIDEWINDOW))) return was ? 0x18 : FALSE;   /* refused */
            if (w->destroyed) return was ? 0x18 : FALSE;
        } else if (show && cmd == 8 /* SW_SHOWNA */ && tt_is_child(w) && !parent_vis) {
            send(WM_SHOWWINDOW, TRUE, 0);
            if (w->destroyed) return was ? 0x18 : FALSE;
        }
    }
    if (!show && was) overlay_uncover(w);
    w->no_redraw = false;
    w->visible = show;
    if (!show) w->cfg_maximized = false;
    if (show) w->style |= WS_VISIBLE; else w->style &= ~WS_VISIBLE;
    /* Windows (and Wine's window_min_maximize): SW_RESTORE, SW_SHOWNORMAL, SW_SHOWDEFAULT and SW_SHOWNOACTIVATE
     * restore a minimized window (to maximized when it was before, except SW_SHOWNOACTIVATE) and a maximized one */
    bool restore = cmd == SW_RESTORE || cmd == SW_SHOWNORMAL || cmd == 10 /* SW_SHOWDEFAULT */ || cmd == 4 /* SW_SHOWNOACTIVATE */;
    if (cmd == SW_SHOWMAXIMIZED) {
        if (!w->maximized && !w->minimized && !w->fullscreen) {
            w->normal_rect = w->rect;
            w->has_normal_rect = true;
        }
        w->minimized = false; w->maximized = true; tt_wl_set_maximized(w->wl, true);
    } else if (cmd == SW_MINIMIZE || cmd == SW_SHOWMINIMIZED || cmd == 7 /* SW_SHOWMINNOACTIVE */ || cmd == 11 /* SW_FORCEMINIMIZE */) {
        if (!w->maximized && !w->minimized && !w->fullscreen) {
            w->normal_rect = w->rect;
            w->has_normal_rect = true;
        }
        w->minimized = true; tt_wl_set_minimized(w->wl);
    } else if (restore && w->minimized) {
        w->minimized = false;
        if (cmd == 4 && w->maximized) { w->maximized = false; tt_wl_set_maximized(w->wl, false); }
    } else if (restore && w->maximized) { w->maximized = false; tt_wl_set_maximized(w->wl, false); }
    if (w->minimized) w->style |= WS_MINIMIZE; else w->style &= ~WS_MINIMIZE;   /* DXVK and games read GWL_STYLE */
    if (w->minimized != was_min || w->maximized != was_max || cmd == SW_SHOWMAXIMIZED) {   /* (WS_MAXIMIZE given at creation stays until a change) */
        if (w->maximized && !w->minimized) w->style |= WS_MAXIMIZE; else w->style &= ~WS_MAXIMIZE;
    }
    /* the app brings a minimized window back: the compositor still has it minimized (no unset_minimized in
     * xdg-shell), so ask for activation as Windows activates it (a no-op when it has the focus already).
     * Likewise, if a tray/notification ProvideXdgActivationToken just arrived and the app activates an
     * already-visible background window via ShowWindow(SW_SHOW/SW_SHOWNORMAL/SW_RESTORE/SW_SHOWMAXIMIZED),
     * consume the token to raise and focus it. */
    bool wl_activated = false;
    if (w->wl && !w->minimized && cmd != 4 && cmd != 8 &&
        !(w->exstyle & 0x08000000u /* WS_EX_NOACTIVATE */) && !(w->style & WS_DISABLED) &&
        !w->overlay && !w->wl_popup &&
        (was_min || (was && show && tt_wl_has_runtime_token()))) {
        wl_activated = tt_wl_activate(w->wl) != 0;
    }
    if (show != was) window_event(show ? EVENT_OBJECT_SHOW_ : EVENT_OBJECT_HIDE_, w);
    /* not a window created or shown minimized: a compositor may focus that one as it maps it */
    w->restore_on_focus = w->minimized && (was_min ? w->restore_on_focus : was);
    if (show != was || w->minimized != was_min) tt_dcomp_window_changed();   /* (every path that hides, shows, minimizes or restores comes here) */
    bool size_needed = w->minimized != was_min;
    if (w->minimized != was_min)   /* bug 282: Unity waits for SIZE_RESTORED after a minimize */
        window_event(w->minimized ? EVENT_SYSTEM_MINIMIZESTART_ : EVENT_SYSTEM_MINIMIZEEND_, w);
    placement_on_show(w, was_min, was_max);
    /* Child windows minimize/maximize/restore inside their parent's client area immediately via SetWindowPos. */
    if (!from_swp && tt_is_child(w)) {
        if (w->minimized && !was_min) {
            if (tt_window *pw = tt_window_get(w->parent)) {
                int min_cx = tt_GetSystemMetrics(57 /* SM_CXMINIMIZED */), min_cy = tt_GetSystemMetrics(58 /* SM_CYMINIMIZED */);
                POINT mp = { 0, (pw->client.bottom - pw->client.top) - min_cy };
                placement_get_min_pos(h, &mp);
                tt_SetWindowPos(h, NULL, mp.x, mp.y, min_cx, min_cy, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
                size_needed = false;
            }
        } else if (!w->minimized && w->maximized && (!was_max || was_min)) {
            if (tt_window *pw = tt_window_get(w->parent)) {
                int pcw = pw->client.right - pw->client.left, pch = pw->client.bottom - pw->client.top;
                RECT ins; frame_insets(w, &ins);
                int bx = ins.left;
                MINMAXINFO mmi = { { 0, 0 }, { pcw + 2 * bx, pch + 2 * bx }, { -bx, -bx }, { 0, 0 }, { 32767, 32767 } };
                send(WM_GETMINMAXINFO, 0, (LPARAM)&mmi);
                if (tt_window_get(h) && !w->destroyed) {
                    tt_SetWindowPos(h, (HWND)0 /* HWND_TOP */, mmi.ptMaxPosition.x, mmi.ptMaxPosition.y, mmi.ptMaxSize.x, mmi.ptMaxSize.y, SWP_FRAMECHANGED);
                    size_needed = false;
                }
            }
        } else if (!w->minimized && (was_min || w->maximized != was_max)) {
            if (!w->maximized && w->has_normal_rect) {
                RECT r = w->normal_rect;
                UINT sf = SWP_NOZORDER | (cmd == SW_RESTORE ? 0 : SWP_NOACTIVATE) | SWP_FRAMECHANGED;
                tt_SetWindowPos(h, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top, sf);
                if (was_min && cmd == SW_RESTORE && tt_window_get(h) && !w->destroyed) {
                    HWND root = tt_GetAncestor(h, 2 /* GA_ROOT */);
                    if (root && root != h && tt_window_get(root))
                        tt_SetWindowPos(root, (HWND)0 /* HWND_TOP */, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                }
                size_needed = false;
            }
        }
    }
    /* When no mapped Wayland surface is awaiting a compositor configure (headless, parked, hidden, or not yet
     * configured maximized), apply maximize/restore geometry locally and emit WM_WINDOWPOSCHANGING/CHANGED + WM_SIZE. */
    bool unmapped = !w->wl || w->wl_parked;
    if (!tt_is_child(w) && w->minimized && !was_min && !w->message_only) {
        int min_cx = tt_GetSystemMetrics(57 /* SM_CXMINIMIZED */), min_cy = tt_GetSystemMetrics(58 /* SM_CYMINIMIZED */);
        RECT target = { -32000, -32000, -32000 + min_cx, -32000 + min_cy };
        if (w->owner) {
            RECT mr = monitor_rect(window_monitor(w));
            int sx = mr.left, sy = mr.bottom - min_cy;
            for (int tries = 0; tries < 64; tries++) {
                bool clash = false;
                pthread_mutex_lock(&win_lock);
                for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
                    if (c != w && !c->destroyed && c->minimized && c->owner && c->rect.left == sx && c->rect.top == sy) { clash = true; break; }
                }
                pthread_mutex_unlock(&win_lock);
                if (!clash) break;
                sx += min_cx;
                if (sx + min_cx > mr.right) { sx = mr.left; sy -= min_cy; if (sy < mr.top) { sx = mr.left; sy = mr.bottom - min_cy; break; } }
            }
            target = (RECT){ sx, sy, sx + min_cx, sy + min_cy };
        }
        if (!from_swp) {
            w->minimized = false; w->style &= ~WS_MINIMIZE;
            WINDOWPOS wp = { h, nullptr, target.left, target.top, target.right - target.left, target.bottom - target.top,
                             SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED };
            send(WM_WINDOWPOSCHANGING, 0, (LPARAM)&wp);
            if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
            w->minimized = true; w->style |= WS_MINIMIZE;
            target = (RECT){ wp.x, wp.y, wp.x + wp.cx, wp.y + wp.cy };
        }
        RECT old_r = w->rect, old_c = w->client;
        w->rect = target;
        update_client(w, true, true, &old_r, &old_c, nullptr);
        if (!from_swp) {
            WINDOWPOS wp = { h, nullptr, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top,
                             SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED };
            send(WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
            if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
            size_needed = false;
        } else {
            size_needed = true;
        }
    } else if (!tt_is_child(w) && !w->minimized && (w->maximized != was_max || was_min)) {
        if (w->maximized) {
            RECT target = w->rect;
            if (!w->message_only) {
                RECT mr = monitor_rect(window_monitor(w));
                RECT ins; frame_insets(w->style & ~WS_BORDER, w->exstyle, &ins, false);
                if (w->exstyle & 0x200 /* WS_EX_CLIENTEDGE */) { ins.left += 2; ins.top += 2; ins.right += 2; ins.bottom += 2; }
                target = (RECT){ mr.left - ins.left, mr.top - ins.top, mr.right + ins.right, mr.bottom + ins.bottom };
            }
            if (!from_swp && !w->message_only) {
                if (was_min) { w->minimized = true; w->style |= WS_MINIMIZE; }
                WINDOWPOS wp = { h, nullptr, target.left, target.top, target.right - target.left, target.bottom - target.top,
                                 SWP_NOZORDER | SWP_FRAMECHANGED | (!was && show ? SWP_SHOWWINDOW : 0u) };
                send(WM_WINDOWPOSCHANGING, 0, (LPARAM)&wp);
                if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                w->minimized = false; w->style &= ~WS_MINIMIZE;
                target = (RECT){ wp.x, wp.y, wp.x + wp.cx, wp.y + wp.cy };
            }
            RECT old_r = w->rect, old_c = w->client;
            w->rect = target;
            update_client(w, true, true, &old_r, &old_c, nullptr);
            if (!from_swp && !w->message_only) {
                WINDOWPOS wp = { h, nullptr, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top,
                                 SWP_NOZORDER | SWP_FRAMECHANGED | (!was && show ? SWP_SHOWWINDOW : 0u) };
                send(WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
                if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                size_needed = false;
            } else {
                size_needed = true;
            }
        } else if (unmapped || !was || !w->cfg_maximized) {
            RECT target = w->has_normal_rect ? w->normal_rect : w->rect;
            if (!from_swp && !w->message_only) {
                if (was_min) { w->minimized = true; w->style |= WS_MINIMIZE; }
                WINDOWPOS wp = { h, nullptr, target.left, target.top, target.right - target.left, target.bottom - target.top,
                                 SWP_NOZORDER | SWP_FRAMECHANGED | (!was && show ? SWP_SHOWWINDOW : 0u) };
                send(WM_WINDOWPOSCHANGING, 0, (LPARAM)&wp);
                if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                w->minimized = false; w->style &= ~WS_MINIMIZE;
                target = (RECT){ wp.x, wp.y, wp.x + wp.cx, wp.y + wp.cy };
            }
            RECT old_r = w->rect, old_c = w->client;
            w->rect = target;
            update_client(w, true, true, &old_r, &old_c, nullptr);
            if (!from_swp && !w->message_only) {
                WINDOWPOS wp = { h, nullptr, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top,
                                 SWP_NOZORDER | SWP_FRAMECHANGED | (!was && show ? SWP_SHOWWINDOW : 0u) };
                send(WM_WINDOWPOSCHANGED, 0, (LPARAM)&wp);
                if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                size_needed = false;
            } else {
                size_needed = true;
            }
        }
    }
    if (show && w->wl_popup && !w->wl && !w->wl_parked && tt_wl_available()) {
        HWND ph = w->owner ? w->owner : __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        tt_window *o = (ph && tt_window_get(ph)) ? tt_window_get(tt_GetAncestor(ph, 2 /* GA_ROOT */)) : NULL;
        struct tt_wl_window *owl = o ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : NULL;
        bool is_menu = w->cls && !wcscmp_ci(w->cls->name, (const WCHAR *)u"#32768");
        if (o && o != w && owl) {
            __atomic_store_n(&w->wl, tt_wl_create_popup(w, owl, is_menu), __ATOMIC_RELEASE);
        } else if (!w->owner) {
            w->wl_popup = false;
            __atomic_store_n(&w->wl, tt_wl_create_toplevel(w), __ATOMIC_RELEASE);
        }
    }
    if (w->wl && !w->wl_parked) {   /* (a parked surface: embedded elsewhere, review 107 R-L4) */
        if (show) {
            if (sync_backend(w)) size_needed = true;
            tt_wlhints_before_show(w);
        }
        tt_wl_show(w->wl, show);
    }
    if (size_needed) {
        if (from_swp) { if (size_needed_out) *size_needed_out = true; }
        else send_size_move(w);
    }
    if (show && !was) redraw_tree(w);                                      /* it and its children */
    if (!show && was && (tt_is_child(w))) redraw_parent_area(w, w->rect);   /* what it uncovers */
    bool activate = cmd != 4 /* SW_SHOWNOACTIVATE */ && cmd != 8 /* SW_SHOWNA */ && cmd != 7 /* SW_SHOWMINNOACTIVE */ &&
                    cmd != SW_MINIMIZE && cmd != 11 /* SW_FORCEMINIMIZE */ &&
                    !w->overlay && !w->wl_popup && !w->message_only &&
                    !(w->exstyle & 0x08000000u /* WS_EX_NOACTIVATE */) && !(w->style & WS_DISABLED);   /* (those activate the next window) */
    if (show && !from_swp && !tt_is_child(w) && !w->message_only && (!was || (activate && !w->minimized))) {
        set_zorder(w, (HWND)0 /* HWND_TOP */, false, nullptr);
    }
    if (!show && was && !hide_no_activate && !tt_is_child(w) && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h) {
        tt_window *next_w = nullptr;
        if (w->owner) {
            tt_window *ow = tt_window_get(w->owner);
            if (ow && ow != w && tt_can_activate_window(ow) && ow->visible && !ow->minimized)
                next_w = ow;
        }
        if (!next_w) next_w = next_active_zorder(w, true, true);
        if (!next_w) next_w = next_active_zorder(w, true, false);
        if (next_w && !next_w->destroyed) set_zorder(next_w, (HWND)0 /* HWND_TOP */, false, nullptr);
        activate_change(next_w);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    } else if (show && w->minimized && !was_min && !from_swp && tt_is_child(w) && focus_within(h) && w->parent) {
        if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed) tt_SetFocus(w->parent);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    } else if (show && w->minimized && !was_min && !from_swp && !tt_is_child(w) && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h) {
        if (cmd == SW_MINIMIZE || cmd == 7 /* SW_SHOWMINNOACTIVE */ || cmd == 11 /* SW_FORCEMINIMIZE */) {
            tt_window *next_w = next_active_zorder(w, true, true);
            if (next_w && !next_w->destroyed) set_zorder(next_w, (HWND)0 /* HWND_TOP */, false, nullptr);
            activate_change(next_w);
            if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
        } else if (cmd == SW_SHOWMINIMIZED && focus_within(h)) {
            tt_SetFocus(NULL);
            if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
        }
    }
    bool want_act = show && !tt_is_child(w) && activate &&
                    (!was || was_min || (!w->minimized && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != h));
    if (want_act && was && tt_wl_available() && !wl_activated) {
        if (w->wl ? !tt_wl_activate(w->wl) : !tt_wl_may_activate()) want_act = false;
    }
    if (want_act && !(hooked(WH_CBT_) && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != h && (cbt_refuses_activation(h, false) || w->destroyed))) {
        if (!w->wl) tt_wnf_foreground(true);   /* no compositor to decide (with one, its keyboard focus does: tt_user_on_focus) */
        if (was_min && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h) {
            send_notify(h, WM_NCACTIVATE, TRUE, 0);
            if ((w = tt_window_get(h)) && !w->destroyed)
                send_notify(h, WM_ACTIVATE, 1 /* WA_ACTIVE */, 0);
            if ((w = tt_window_get(h)) && !w->destroyed && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h && !focus_within(h))
                tt_SetFocus(h);
        } else {
            activate_change(w);
        }
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    }
    if (show != was) {
        if (struct tt_wl_window *aww = gl_ancestor_wl(w)) tt_wl_sync_gl_children(aww);
        embed_sync(w); tt_xembed_relayout();
        if (!from_swp && show && !tt_is_child(w) && !w->destroyed) erase_now(h);   /* a top-level one's frame and background before WM_WINDOWPOSCHANGED (Windows) */
        if (!from_swp && !quiet_hidden_child && !w->destroyed && w == tt_window_get(h)) send_pos(WM_WINDOWPOSCHANGED, 0x1800 /* SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE */);
    }
    if (show && !from_swp && w->need_size && w == tt_window_get(h) && !w->destroyed) send_create_size(w, true);
    return was ? 0x18 : FALSE;   /* Windows' value for a window that was visible */
}
WINAPI BOOL tt_user32::tt_ShowWindow(HWND h, int cmd) { return show_window(h, cmd, false, nullptr); }
static WINAPI BOOL tt_ShowWindowAsync(HWND h, int cmd)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        if (tt_xwin_owner(h, NULL)) return xcall(h, XC_SHOWWINDOW, (uint64_t)cmd, 0, 0, 0, NULL, true);   /* queued, not waited for */
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }
    if (w->thread && w->thread != tt_ensure_thread()) return xc_notify(w->thread, h, XC_SHOWWINDOW, (WPARAM)cmd, 0);
    return tt_ShowWindow(h, cmd);
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

static inline HWND desktop_window() { return HWND_FROM_INDEX(DESKTOP_INDEX); }
static inline HWND message_window() { return HWND_FROM_INDEX(MESSAGE_INDEX); }
static inline __attribute__((always_inline)) bool shown_on_screen_fast(const tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (!w->visible || !(w->style & WS_VISIBLE) || w->no_redraw || w->message_only) return false;
        if (!(tt_is_child(w))) return true;
        w = tt_window_get(w->parent);
    }
    return w == nullptr || w->visible;
}
/* another process's window (xwindow.cpp): what its owner says about it */
bool tt_user32::foreign(HWND h, tt_xwin_info *i) { return !tt_window_get(h) && tt_xwin_query(h, i); }
static WINAPI __attribute__((noinline, cold)) BOOL is_window_foreign(HWND h) { return tt_xwin_owner(h, NULL) != 0; }
static WINAPI __attribute__((noinline, cold)) BOOL is_window_visible_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.visible;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL is_window_enabled_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.enabled;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL is_iconic_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.iconic;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL is_zoomed_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.zoomed;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) BOOL is_window_unicode_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.unicode;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI __attribute__((noinline, cold)) HWND get_parent_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) {
        if (xi.style & WS_POPUP) return (HWND)(uintptr_t)xi.owner;
        if (xi.style & WS_CHILD) return xi.parent ? (HWND)(uintptr_t)xi.parent : desktop_window();
        return NULL;
    }
    if (h != desktop_window() && h != message_window()) tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return NULL;
}
static WINAPI TT_NOSP BOOL tt_IsWindow(HWND h)
{
    if (tt_window_get(h) != NULL || h == desktop_window() || h == message_window()) return TRUE;
    return is_window_foreign(h);
}
static WINAPI TT_NOSP BOOL tt_IsWindowVisible(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return shown_on_screen_fast(w);
    if (h == desktop_window()) return TRUE;
    if (h == message_window()) return FALSE;
    return is_window_visible_slow(h);
}
static WINAPI TT_NOSP BOOL tt_IsWindowEnabled(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return w->enabled;
    if (h == desktop_window() || h == message_window()) return TRUE;
    return is_window_enabled_slow(h);
}
/* EnableWindow: a window being disabled gets WM_CANCELMODE, and WM_ENABLE follows when the state
 * changes (controls repaint in their disabled look on it: check boxes kept their enabled glyph) */
WINAPI BOOL tt_user32::tt_EnableWindow(HWND h, BOOL e)
{
    tt_window *w = tt_window_get(h);
    if (!w && tt_xwin_owner(h, NULL)) { LRESULT r = 0; xcall(h, XC_ENABLE, (uint64_t)(e != FALSE), 0, 0, 0, &r, false); return (BOOL)r; }
    if (!w) { tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */); return FALSE; }
    bool was = w->enabled, now = e != FALSE;
    if (was && !now) {
        tt_SendMessageW(h, 0x001F /* WM_CANCELMODE */, 0, 0);
        if (!(w = tt_window_get(h)) || w->destroyed) return !was;
        w->enabled = false;
        w->style |= WS_DISABLED;
        HWND cur_focus = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        if (cur_focus) {
            bool inside = (cur_focus == h);
            int d = 0;
            for (tt_window *fw = inside ? nullptr : tt_window_get(cur_focus); fw && tt_is_child(fw) && d < 64; fw = tt_window_get(fw->parent), d++) {
                if (fw->parent == h) { inside = true; break; }
            }
            if (inside) {
                tt_window *fw = tt_window_get(cur_focus);
                if (fw && fw->thread && same_input_queue((DWORD)tt_ensure_thread()->tid, (DWORD)fw->thread->tid)) {
                    tt_SetFocus(nullptr);
                } else {
                    HWND expected = cur_focus;
                    if (__atomic_compare_exchange_n(&focus_hwnd, &expected, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                        if (!fw) tt_xembed_take_focus(cur_focus);
                        if (HWND oe = embed_root(fw)) tt_xembed_focus(oe, NULL, false);
                        if (fw && !fw->destroyed) send_notify(cur_focus, WM_KILLFOCUS, 0, 0);
                        tt_imm_focus_changed(fw ? cur_focus : NULL, NULL);
                    }
                }
            }
        }
    } else {
        w->enabled = now;
        if (now) w->style &= ~WS_DISABLED; else w->style |= WS_DISABLED;
    }
    if (!(w = tt_window_get(h))) return !was;
    if (was != now) {
        tt_SendMessageW(h, 0x000A /* WM_ENABLE */, now, 0);
        tt_window *w2 = tt_window_get(h);
        tt_wlhints_enabled_changed(w2);
        embed_sync(w2);
        tt_xembed_relayout();
    }   /* input over embedded children */
    return !was;
}
static WINAPI TT_NOSP BOOL tt_IsIconic(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return w->minimized;
    if (h == desktop_window()) return FALSE;
    return is_iconic_slow(h);
}
static WINAPI TT_NOSP BOOL tt_IsZoomed(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return w->maximized && !w->minimized;   /* (maximized: restore-to-maximized while minimized) */
    if (h == desktop_window()) return FALSE;
    return is_zoomed_slow(h);
}
static WINAPI TT_NOSP BOOL tt_IsWindowUnicode(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return w->proc_unicode;
    if (h == desktop_window()) return TRUE;
    return is_window_unicode_slow(h);
}
/* the parent of any window, ours or another process's (NULL: none, or no such window) */
static HWND any_parent(HWND h)
{
    if (tt_window *w = tt_window_get(h)) return w->parent == HWND_MESSAGE ? NULL : w->parent;
    tt_xwin_info xi;
    return foreign(h, &xi) ? (HWND)(uintptr_t)xi.parent : NULL;
}
static bool any_window(HWND h) { return tt_window_get(h) || tt_xwin_owner(h, NULL); }
static WINAPI BOOL tt_IsChild(HWND p, HWND c)
{
    if ((!any_window(p) && p != tt_GetDesktopWindow()) || (!any_window(c) && c != tt_GetDesktopWindow())) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return FALSE;
    }
    HWND x = c;
    for (int d = 0; d < 1024 && x; d++) {
        if (tt_window *wx = tt_window_get(x); wx && !(wx->style & WS_CHILD)) break;
        HWND up = any_parent(x);
        if (up == p) return TRUE;
        x = up;
    }
    return FALSE;
}
static WINAPI TT_NOSP HWND tt_GetParent(HWND h)
{
    tt_window *w = tt_window_get(h);
    if (!w) return get_parent_slow(h);
    /* Windows: a popup's owner, a child's parent (the desktop or message-only root for a top-level WS_CHILD),
     * nothing for an overlapped window, owned or not (bug: the owner of any owned window; a window of
     * another process still went by "parent, else owner", review F5) */
    if (w->style & WS_POPUP) return w->owner;
    if (w->style & WS_CHILD) return w->parent ? w->parent : (w->message_only ? message_window() : desktop_window());
    return NULL;
}
/* GA_PARENT: the parent (the desktop for a top-level window); GA_ROOT: the top-level window up the parent chain;
 * GA_ROOTOWNER: that one, then up GetParent (the owners of popups), as Windows does. Bug: GA_PARENT returned the
 * root, and GA_ROOTOWNER walked the window's own owners before its parents (a child of an owned popup ended at the
 * popup, not at its owner). */
WINAPI HWND tt_user32::tt_GetAncestor(HWND h, UINT f)
{
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL)) { if (h != tt_GetDesktopWindow() && h != message_window()) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    /* the chain may cross into other processes (SetParent across processes) */
    if (f == 1 /* GA_PARENT */) { HWND p = any_parent(h); return p && any_window(p) ? p : (w && w->message_only ? message_window() : tt_GetDesktopWindow()); }
    if (f != 2 /* GA_ROOT */ && f != 3 /* GA_ROOTOWNER */) return NULL;
    HWND r = h;
    if (f == 3) {
        HWND msgw = message_window();
        for (int d = 0; d < 1024; d++) {   /* up to the desktop for a child of it (user32:win:162) */
            HWND o = tt_GetParent(r);
            if (!o || o == r) break;
            r = o;
            if (!any_window(r) || r == msgw) break;
        }
        return r;
    }
    for (int d = 0; d < 1024; d++) { HWND p = any_parent(r); if (!p || !any_window(p)) break; r = p; }
    return r;
}
/* SetParent across processes (a browser's window embedded in its host's, WebView2, CEF): the window's own
 * thread re-parents it (another process's window: asked through its owner), and the new parent's
 * process learns of its child there (XC_CHILD_ADD: EnumChildWindows, FindWindowEx, destruction with
 * the parent) */
WINAPI HWND tt_user32::tt_SetParent(HWND h, HWND p)
{
    tt_window *w = tt_window_get(h);
    if (!w) {
        LRESULT r = 0;
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        if (p && p != tt_GetDesktopWindow() && p != HWND_MESSAGE && !tt_window_get(p) && !tt_xwin_owner(p, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        if (!xcall(h, XC_SETPARENT, (uint64_t)(int64_t)(intptr_t)p, 0, 0, 0, &r, false)) return NULL;   /* HWND_MESSAGE is -3 in every process */
        if (!r) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return (HWND)r;
    }
    if (p == h || is_unlinked_window(w)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    bool to_msg = (p == HWND_MESSAGE || p == message_window());
    HWND new_parent = (p == tt_GetDesktopWindow() || to_msg) ? NULL : p;
    tt_window *pw = new_parent ? tt_window_get(new_parent) : nullptr;
    tt_xwin_info xi;
    if (new_parent && !pw && !foreign(new_parent, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    if (pw && is_unlinked_window(pw)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    /* cross-process cycle check outside win_lock (IPC) */
    if (new_parent && !pw) {
        HWND anc = new_parent;
        for (int d = 0; anc && d < 1024; d++) {
            if (anc == h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
            anc = any_parent(anc);
        }
    }
    /* windows of different DPI awareness only mix where a thread asked for it (DPI_HOSTING_BEHAVIOR_MIXED) */
    if (pw && (pw->dpi_ctx & 0xf) != (w->dpi_ctx & 0xf) && !pw->dpi_hosting && !w->dpi_hosting) {
        tt_set_last_error(5023 /* ERROR_INVALID_STATE */); return NULL;
    }
    bool was_vis = w->visible;
    if (was_vis) {
        if (!w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, WM_SHOWWINDOW, FALSE, 0);
        else send_message(h, WM_SHOWWINDOW, FALSE, 0);
        w = tt_window_get(h);
        if (!w || w->destroyed) return NULL;
    }
    struct tt_wl_window *old_ww = gl_ancestor_wl(w);
    HWND o = NULL;
    bool was_msg = false, changed = false, local_parent = false;
    LONG rx = 0, ry = 0;
    {
        tt::ScopedLock l(win_lock);
        w = tt_window_get(h);
        if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        tt_window *lpw = new_parent ? tt_window_get(new_parent) : nullptr;
        if (pw && !lpw) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        local_parent = (lpw != nullptr);
        tt_window *anc = lpw;
        for (int d = 0; anc && d < 1024; d++) {
            if (anc->hwnd == h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
            anc = anc->parent ? tt_window_get(anc->parent) : (anc->owner ? tt_window_get(anc->owner) : nullptr);
        }
        if (anc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        o = w->parent;
        was_msg = w->message_only;
        w->parent = new_parent;
        w->message_only = to_msg;
        changed = (o != w->parent || was_msg != w->message_only);
        if (changed) {
            w->destroy_sent = false;   /* (its old parent's WM_DESTROY reached it: its own destruction is later) */
            if (w->zlist_kind) zlist_insert_by_zorder_locked(w);
        }
        if (lpw) w->dpi_ctx = lpw->dpi_ctx;
        rx = w->rect.left; ry = w->rect.top;
    }
    if (changed) {   /* the other processes involved learn of it */
        if (o && !tt_window_get(o) && tt_xwin_owner(o, NULL)) xcall(o, XC_CHILD_REMOVE, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
        if (new_parent && !local_parent && !to_msg) {
            xcall(p, XC_CHILD_ADD, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
            if (pid_t pp = tt_xwin_owner(p, NULL)) xwatch_parent(pp);   /* its process may end without destroying it */
        }
        sync_toplevel(w);
        embed_sync(w);   /* its pixels and input go to the new parent's process, or come back */
        if (old_ww) tt_wl_sync_gl_children(old_ww);
    }
    set_window_pos_internal(h, (HWND)0 /* HWND_TOP */, (int)rx, (int)ry, 0, 0, SWP_NOSIZE, changed);
    if (was_vis && (w = tt_window_get(h)) && !w->destroyed) {
        if (!w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, WM_SHOWWINDOW, TRUE, 0);
        else send_message(h, WM_SHOWWINDOW, TRUE, 0);
    }
    return o ? o : (was_msg ? message_window() : tt_GetDesktopWindow());   /* a top-level window's parent is the desktop or message root */
}
WINAPI HWND tt_user32::tt_GetDesktopWindow(void) { return HWND_FROM_INDEX(DESKTOP_INDEX); }
static WINAPI HWND tt_GetShellWindow(void) { return tt_get_shell_window_for_desk(get_thread_desktop_obj(tt_ensure_thread())); }
/* siblings: windows with the same parent (top-level: parent NULL and matching message_only), ordered by zorder */
static tt_window *sibling_edge(HWND parent, bool top, bool msg_only = false)
{
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    if (!zlist_endpoints_locked(parent, msg_only, &zp, &kind, &first, &last, false)) return NULL;
    for (tt_window *c = top ? *first : *last; c; c = top ? c->next_sib : c->prev_sib) {
        if (!c->destroyed && c->parent == parent && (parent || c->message_only == msg_only)) return c;
    }
    return NULL;
}
static tt_window *sibling_step(tt_window *w, bool next)
{
    if (!w || !w->zlist_kind) return NULL;
    zlist_sync_locked(w);
    for (tt_window *c = next ? w->next_sib : w->prev_sib; c; c = next ? c->next_sib : c->prev_sib) {
        if (!c->destroyed && c->parent == w->parent && (w->parent || c->message_only == w->message_only)) return c;
    }
    return NULL;
}
/* children of parent (NULL: top-level windows, without message-only ones unless msg_only) from top to bottom; win_lock held */
void tt_user32::sorted_children(HWND parent, std::vector<HWND> &out, bool msg_only)
{
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    if (!zlist_endpoints_locked(parent, msg_only, &zp, &kind, &first, &last, false)) return;
    for (tt_window *c = *first; c; c = c->next_sib) {
        if (c->destroyed) continue;
        if (parent ? c->parent == parent : (!c->parent && !tt_is_child(c) && c->message_only == msg_only))
            out.push_back(c->hwnd);
    }
}
static void descendants_rec(HWND parent, std::vector<HWND> &out, int depth)
{
    if (depth >= 64) return;
    std::vector<HWND> kids;
    sorted_children(parent, kids);
    for (HWND k : kids) { out.push_back(k); descendants_rec(k, out, depth + 1); }
}
void tt_user32::descendants(HWND parent, std::vector<HWND> &out)   /* depth-first, parents before their children; win_lock held */
{
    descendants_rec(parent, out, 0);
}
static WINAPI HWND tt_GetWindow(HWND h, UINT cmd)
{
    tt_window *w = tt_window_get(h), *r = NULL;
    if (!w) {
        if (h == tt_GetDesktopWindow() || h == message_window()) {
            if (cmd == 5) {
                pthread_mutex_lock(&win_lock);
                r = sibling_edge(NULL, true, h == message_window());
                pthread_mutex_unlock(&win_lock);
                return r ? r->hwnd : NULL;
            }
            if (cmd <= 6) return NULL;
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
        tt_xwin_info xi;
        if (!foreign(h, &xi)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        switch (cmd) {
        case 4: return (HWND)(uintptr_t)xi.owner;                  /* GW_OWNER */
        case 5: {                                                  /* GW_CHILD */
            std::vector<xm_win> kids;
            foreign_children(h, kids);
            return kids.empty() ? NULL : kids[0].hwnd;
        }
        case 0: case 1: case 2: case 3: case 6: return NULL;
        default: tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL;
        }
    }
    pthread_mutex_lock(&win_lock);
    switch (cmd) {
    case 0: r = sibling_edge(w->parent, true, w->message_only); break;   /* GW_HWNDFIRST */
    case 1: r = sibling_edge(w->parent, false, w->message_only); break;  /* GW_HWNDLAST */
    case 2: r = sibling_step(w, true); break;                            /* GW_HWNDNEXT */
    case 3: r = sibling_step(w, false); break;                           /* GW_HWNDPREV */
    case 4: r = tt_window_get(w->owner); break;                          /* GW_OWNER */
    case 5: r = sibling_edge(h, true, false); break;                     /* GW_CHILD */
    case 6:                                                          /* GW_ENABLEDPOPUP */
        if (!w->parent && !tt_is_child(w) && !w->message_only) {
            for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
                if (!c->destroyed && !c->parent && !tt_is_child(c) && !c->message_only && c->owner == h && c->visible && c->enabled) {
                    r = c;
                    break;
                }
            }
        }
        break;
    default: pthread_mutex_unlock(&win_lock); tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL;
    }
    pthread_mutex_unlock(&win_lock);
    return r ? r->hwnd : NULL;
}
static WINAPI HWND tt_GetTopWindow(HWND h)
{
    if (h == tt_GetDesktopWindow()) h = NULL;
    if (h == message_window()) {
        pthread_mutex_lock(&win_lock);
        tt_window *r = sibling_edge(NULL, true, true);
        pthread_mutex_unlock(&win_lock);
        return r ? r->hwnd : NULL;
    }
    if (h && !tt_window_get(h)) {
        if (tt_xwin_owner(h, NULL)) {
            std::vector<xm_win> kids;
            foreign_children(h, kids);
            return kids.empty() ? NULL : kids[0].hwnd;
        }
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return NULL;
    }
    pthread_mutex_lock(&win_lock);
    tt_window *r = sibling_edge(h, true, false);
    pthread_mutex_unlock(&win_lock);
    return r ? r->hwnd : NULL;
}
/* SetWindowPos z-order: HWND_TOP/TOPMOST above all siblings, HWND_BOTTOM below, else just below 'after'.
 * Maintains WS_EX_TOPMOST band and owned-popup topmost propagation for top-level windows. */
static void insert_below_locked(tt_window *w, tt_window *a)
{
    if (w == a) return;
    if (a->zlist_kind) {
        if (w->zlist_kind) zlist_insert_after_locked(w, a);
        w->zorder = a->zorder + 1;
        if (w->zorder > zorder_bottom) zorder_bottom = w->zorder;
        tt_window *start = w->zlist_kind ? w->next_sib : a->next_sib;
        int64_t prev_z = w->zorder;
        for (tt_window *c = start; c; c = c->next_sib) {
            if (c == w) continue;
            if (c->zorder > prev_z) break;
            c->zorder = ++prev_z;
            if (c->zorder > zorder_bottom) zorder_bottom = c->zorder;
        }
        return;
    }
    FOR_WINDOWS(c) {
        if (c != w && c->parent == w->parent && (w->parent || c->message_only == w->message_only) && c->zorder > a->zorder) {
            c->zorder++;
            if (c->zorder > zorder_bottom) zorder_bottom = c->zorder;
        }
    }
    w->zorder = a->zorder + 1;
    if (w->zorder > zorder_bottom) zorder_bottom = w->zorder;
}
static void insert_above_locked(tt_window *w, tt_window *b)
{
    if (w == b) return;
    if (b->zlist_kind) {
        if (w->zlist_kind) zlist_insert_before_locked(w, b);
        tt_window *prev = w->zlist_kind ? w->prev_sib : b->prev_sib;
        if (prev == w) prev = prev->prev_sib;
        if (!prev || prev->zorder < b->zorder - 1) {
            w->zorder = b->zorder - 1;
            if (w->zorder < zorder_top) zorder_top = w->zorder;
            return;
        }
        int64_t target = b->zorder;
        w->zorder = target;
        if (w->zorder < zorder_top) zorder_top = w->zorder;
        int64_t prev_z = target;
        for (tt_window *c = b; c; c = c->next_sib) {
            if (c == w) continue;
            if (c->zorder > prev_z) break;
            c->zorder = ++prev_z;
            if (c->zorder > zorder_bottom) zorder_bottom = c->zorder;
        }
        return;
    }
    int64_t target = b->zorder;
    FOR_WINDOWS(c) {
        if (c != w && c->parent == w->parent && (w->parent || c->message_only == w->message_only) && c->zorder >= target) {
            c->zorder++;
            if (c->zorder > zorder_bottom) zorder_bottom = c->zorder;
        }
    }
    w->zorder = target;
    if (w->zorder < zorder_top) zorder_top = w->zorder;
}
static HWND owner_root_locked(tt_window *c)
{
    if (!c || !c->owner) return NULL;
    tt_window *ow = tt_window_get(c->owner);
    for (int d = 0; ow && ow->parent && d < 64; d++) ow = tt_window_get(ow->parent);
    return ow ? ow->hwnd : NULL;
}
static void set_owned_topmost_flags_locked(HWND owner, bool on, int depth = 0)
{
    if (depth >= 32) return;
    for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
        if (c->destroyed || c->parent || tt_is_child(c) || c->message_only || c->hwnd == owner || owner_root_locked(c) != owner) continue;
        if (on) c->exstyle |= 0x8u /* WS_EX_TOPMOST */;
        else c->exstyle &= ~0x8u;
        set_owned_topmost_flags_locked(c->hwnd, on, depth + 1);
    }
}
static void collect_owned_locked(tt_window *owner, std::vector<HWND> &out, int depth = 0)
{
    if (depth >= 32) return;
    std::vector<tt_window *> owned;
    for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
        if (c->destroyed || c->parent || tt_is_child(c) || c->message_only || c == owner || owner_root_locked(c) != owner->hwnd) continue;
        owned.push_back(c);
    }
    for (tt_window *c : owned) {
        out.push_back(c->hwnd);
        collect_owned_locked(c, out, depth + 1);
    }
}
namespace tt_user32 {
void collect_owned_windows(tt_window *owner, std::vector<HWND> &out)
{
    pthread_mutex_lock(&win_lock);
    if (owner && !owner->destroyed) collect_owned_locked(owner, out);
    pthread_mutex_unlock(&win_lock);
}
bool promote_topmost_owner(tt_window *ow, tt_window *topmost)
{
    bool moved = false;
    pthread_mutex_lock(&win_lock);
    if (ow && !ow->destroyed && topmost && !topmost->destroyed && !(ow->exstyle & 0x8u) &&
        !ow->parent && !tt_is_child(ow) && !ow->message_only &&
        !topmost->parent && !tt_is_child(topmost) && !topmost->message_only) {
        bool already_below = ow->zorder > topmost->zorder;
        if (already_below) {
            for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
                if (c != ow && c != topmost && !c->destroyed && !c->parent && !tt_is_child(c) && !c->message_only &&
                    c->zorder > topmost->zorder && c->zorder < ow->zorder) { already_below = false; break; }
            }
        }
        if (!already_below) { insert_below_locked(ow, topmost); moved = true; }
        promoted_owners.insert(ow->hwnd);
    }
    pthread_mutex_unlock(&win_lock);
    return moved;
}
}
static void place_owned_above_locked(tt_window *owner, std::vector<HWND> *notified = nullptr, int depth = 0)
{
    if (depth >= 32) return;
    std::vector<tt_window *> owned;
    for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
        if (c->destroyed || c->parent || tt_is_child(c) || c->message_only || c == owner || owner_root_locked(c) != owner->hwnd) continue;
        owned.push_back(c);
    }
    if (notified) {
        for (tt_window *c : owned) notified->push_back(c->hwnd);
    }
    /* Insert top-to-bottom directly above owner so each subsequent owned window lands below
     * previously placed higher-z siblings, preserving their relative z-order above owner;
     * do not pull a topmost owned window down into the non-topmost band. */
    for (size_t i = 0; i < owned.size(); i++) {
        if (!((owned[i]->exstyle & 0x8u) && !(owner->exstyle & 0x8u) && owned[i]->zorder < owner->zorder))
            insert_above_locked(owned[i], owner);
        place_owned_above_locked(owned[i], notified, depth + 1);
    }
}
static tt_window *lowest_topmost_locked(tt_window *skip)
{
    tt_window *best = NULL;
    for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
        if (c == skip || c->destroyed || c->parent || tt_is_child(c) || c->message_only) continue;
        if (!(c->exstyle & 0x8u) && !promoted_owners.count(c->hwnd)) continue;
        best = c;
    }
    return best;
}
bool tt_user32::set_zorder(tt_window *w, HWND after, bool no_owner_zorder, std::vector<HWND> *owned_notified)
{
    bool toplevel0 = !w->parent && !tt_is_child(w) && !w->message_only;
    HWND shell_h = toplevel0 ? tt_get_shell_window_for_desk(desktop_window_obj(w->hwnd)) : NULL;
    pthread_mutex_lock(&win_lock);
    zlist_sync_locked(w);
    tt_window *prev_a = sibling_step(w, false), *prev_b = sibling_step(w, true);
    HWND prev_above = prev_a ? prev_a->hwnd : NULL, prev_below = prev_b ? prev_b->hwnd : NULL;
    bool prev_tm = (w->exstyle & 0x8u) != 0;
    bool toplevel = !w->parent && !tt_is_child(w) && !w->message_only;
    auto place_top = [&](tt_window *x) {
        x->zorder = --zorder_top;
        if (x->zlist_kind) zlist_insert_front_locked(x);
    };
    auto place_bottom = [&](tt_window *x) {
        x->zorder = ++zorder_bottom;
        if (x->zlist_kind) zlist_insert_back_locked(x);
    };
    if (toplevel && shell_h && w->hwnd == shell_h) {
        w->exstyle &= ~0x8u;
        place_bottom(w);
        tt_window *new_a = sibling_step(w, false), *new_b = sibling_step(w, true);
        HWND new_above = new_a ? new_a->hwnd : NULL, new_below = new_b ? new_b->hwnd : NULL;
        bool new_tm = (w->exstyle & 0x8u) != 0;
        pthread_mutex_unlock(&win_lock);
        return new_above != prev_above || new_below != prev_below || new_tm != prev_tm;
    }
    if (after == (HWND)(LONG_PTR)-1) {   /* HWND_TOPMOST */
        if (toplevel) {
            w->exstyle |= 0x8u;
            promoted_owners.erase(w->hwnd);
            if (!no_owner_zorder) set_owned_topmost_flags_locked(w->hwnd, true);
        }
        place_top(w);
        if (toplevel && !no_owner_zorder) place_owned_above_locked(w, owned_notified);
    } else if (after == (HWND)(LONG_PTR)-2) {   /* HWND_NOTOPMOST */
        if (toplevel) {
            /* Walk up to highest topmost owner and check if any window in the owner/owned tree is topmost. */
            tt_window *root = w;
            if (!no_owner_zorder) {
                tt_window *cur = w;
                for (int d = 0; d < 32 && cur->owner; d++) {
                    tt_window *ow = tt_window_get(cur->owner);
                    for (int k = 0; ow && ow->parent && k < 64; k++) ow = tt_window_get(ow->parent);
                    if (!ow || ow == cur || ow->destroyed) break;
                    if (ow->exstyle & 0x8u) root = ow;
                    cur = ow;
                }
            }
            bool any_tm = (root->exstyle & 0x8u) != 0;
            if (!any_tm && !no_owner_zorder) {
                std::vector<HWND> own_list;
                collect_owned_locked(root, own_list);
                for (HWND oh : own_list) {
                    if (tt_window *ow = tt_window_get(oh); ow && (ow->exstyle & 0x8u)) { any_tm = true; break; }
                }
            }
            if (any_tm) {
                root->exstyle &= ~0x8u;
                w->exstyle &= ~0x8u;
                promoted_owners.erase(root->hwnd);
                promoted_owners.erase(w->hwnd);
                if (!no_owner_zorder) set_owned_topmost_flags_locked(root->hwnd, false);
                if (tt_window *lt = lowest_topmost_locked(root)) insert_below_locked(root, lt);
                else place_top(root);
                if (!no_owner_zorder) place_owned_above_locked(root, owned_notified);
            }
        } else {
            place_top(w);
        }
    } else if (after == (HWND)0) {   /* HWND_TOP */
        if (toplevel) promoted_owners.erase(w->hwnd);
        if (toplevel && !(w->exstyle & 0x8u)) {
            if (tt_window *lt = lowest_topmost_locked(w)) insert_below_locked(w, lt);
            else place_top(w);
        } else {
            place_top(w);
        }
        if (toplevel && !no_owner_zorder) place_owned_above_locked(w, owned_notified);
    } else if (after == (HWND)1) {   /* HWND_BOTTOM */
        if (toplevel) {
            w->exstyle &= ~0x8u;
            promoted_owners.erase(w->hwnd);
            if (!no_owner_zorder) set_owned_topmost_flags_locked(w->hwnd, false);
        }
        place_bottom(w);
        if (toplevel && !no_owner_zorder) place_owned_above_locked(w, owned_notified);
    } else if (tt_window *a = tt_window_get(after); a && a != w && a->parent == w->parent && (w->parent || a->message_only == w->message_only)) {
        if (toplevel) {
            bool a_tm = (a->exstyle & 0x8u) != 0;
            bool tm = false;
            if (a_tm) {
                tt_window *below_a = sibling_step(a, true);
                if (below_a == w) below_a = sibling_step(below_a, true);
                tm = below_a && (below_a->exstyle & 0x8u) != 0;
            }
            if (tm) w->exstyle |= 0x8u;
            else w->exstyle &= ~0x8u;
            promoted_owners.erase(w->hwnd);
            if (!no_owner_zorder) set_owned_topmost_flags_locked(w->hwnd, tm);
            insert_below_locked(w, a);
            if (!no_owner_zorder) place_owned_above_locked(w, owned_notified);
        } else {
            insert_below_locked(w, a);
        }
    }
    if (toplevel && shell_h && w->hwnd != shell_h) {
        if (tt_window *sw = tt_window_get(shell_h); sw && !sw->destroyed && sibling_step(sw, true))
            place_bottom(sw);
    }
    tt_window *new_a = sibling_step(w, false), *new_b = sibling_step(w, true);
    HWND new_above = new_a ? new_a->hwnd : NULL, new_below = new_b ? new_b->hwnd : NULL;
    bool new_tm = (w->exstyle & 0x8u) != 0;
    pthread_mutex_unlock(&win_lock);
    return new_above != prev_above || new_below != prev_below || new_tm != prev_tm;
}
/* the topmost visible, enabled window h owns (Windows: the last active one; activation raises it) */
static WINAPI HWND tt_GetLastActivePopup(HWND h)
{
    if (!tt_window_get(h)) {
        if (tt_xwin_owner(h, NULL)) return h;
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return NULL;
    }
    std::vector<HWND> tops;
    pthread_mutex_lock(&win_lock);
    sorted_children(NULL, tops);
    pthread_mutex_unlock(&win_lock);
    for (HWND t : tops) { tt_window *w = tt_window_get(t); if (w && w->owner == h && w->visible && w->enabled) return t; }
    return h;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_window_thread_process_id_cold(HWND h, DWORD *pid)
{
    if (h == tt_GetDesktopWindow() || h == message_window()) {
        if (pid && tt_mem_writable(pid, sizeof(DWORD))) {
            DWORD p = cached_pid();
            memcpy(pid, &p, sizeof p);
        }
        return (DWORD)tt_ensure_thread()->tid;
    }
    uint32_t tid = 0; pid_t p = tt_xwin_owner(h, &tid);
    if (!p) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (pid) *pid = (DWORD)p;
    return tid;
}
static WINAPI TT_NOSP DWORD tt_GetWindowThreadProcessId(HWND h, DWORD *pid)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return get_window_thread_process_id_cold(h, pid);
    if (pid) *pid = cached_pid();
    return (DWORD)w->thread->tid;
}

int tt_user32::wcscmp_ci(const WCHAR *a, const WCHAR *b) { for (; *a && tt_upcase16_hot(*a) == tt_upcase16_hot(*b); a++, b++) {} return tt_upcase16_hot(*a) - tt_upcase16_hot(*b); }
/* FindWindowEx: children of parent (NULL or the desktop: top-level windows; HWND_MESSAGE: message-only
 * windows) after 'after' in z-order */
/* FindWindowEx: children of parent (NULL or the desktop: top-level windows; HWND_MESSAGE: message-only
 * windows) after 'after' in z-order. Other processes' windows count, as on Windows (a second instance
 * finds the first one's window): after this process's own. */
static HWND find_window_ex(HWND parent, HWND after, const void *cls, const void *title, bool unicode)
{
    if (parent == message_window()) parent = HWND_MESSAGE;   /* the message root (GetAncestor of a message-only window) */
    bool top = !parent || parent == tt_GetDesktopWindow() || parent == HWND_MESSAGE;
    if (!top && !tt_window_get(parent) && !tt_xwin_owner(parent, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    std::vector<WCHAR> want_title;
    bool has_title = false;
    if (title) {
        if (unicode) {
            size_t tlen = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)title, 0x100000, &tlen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            want_title.assign((const WCHAR *)title, (const WCHAR *)title + tlen + 1);
        } else {
            size_t alen = 0;
            if (!tt_safe_cstrnlen((const char *)title, 0x100000, &alen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            WCHAR *t = tt_acp2w((const char *)title, -1);
            if (!t) return NULL;
            want_title.assign(t, t + tt_wcslen(t) + 1);
            free(t);
        }
        has_title = true;
    }
    class_key k(cls, unicode);
    bool started = !after;
    /* NULL parent and NULL after: the message-only windows after the top-level ones (documented) */
    for (int pass = 0; pass < (!parent && !after ? 2 : 1); pass++) {
        bool msg = pass || parent == HWND_MESSAGE;
        std::vector<HWND> list;
        HWND matched = NULL;
        pthread_mutex_lock(&win_lock);
        ATOM want_atom = k.atom;
        if (!want_atom && cls && k.name[0] == '#' && k.name[1] >= '1' && k.name[1] <= '9') {
            unsigned v = 0; bool ok = true;
            for (const WCHAR *p = k.name + 1; *p; p++) {
                if (*p < '0' || *p > '9') { ok = false; break; }
                v = v * 10u + (unsigned)(*p - '0');
                if (v > 0xBFFFu) { ok = false; break; }
            }
            if (ok) want_atom = (ATOM)v;
        }
        if (msg) sorted_children(NULL, list, true);
        else if (top || tt_window_get(parent)) sorted_children(top ? NULL : parent, list);
        for (HWND h : list) {
            if (!started) { started = h == after; continue; }
            tt_window *w = tt_window_get(h);
            bool cls_ok = !cls || (want_atom ? (w->cls->atom == want_atom) : (wcscmp_ci(w->cls->name, k.name) == 0));
            if (w && cls_ok && (!has_title || !wcscmp_ci(w->title ? w->title : (const WCHAR *)u"", want_title.data()))) {
                matched = h;
                break;
            }
        }
        pthread_mutex_unlock(&win_lock);
        if (matched) return matched;
        std::vector<xm_win> others;
        if (top) foreign_toplevels_ex(others, msg);
        else foreign_children(parent, others);
        for (const xm_win &w : others) {
            if (!started) { started = w.hwnd == after; continue; }
            if (foreign_match(w, cls, title, unicode)) return w.hwnd;
        }
    }
    return NULL;
}
static WINAPI HWND tt_FindWindowW(LPCWSTR c, LPCWSTR t) { return find_window_ex(NULL, NULL, c, t, true); }
static WINAPI HWND tt_FindWindowA(LPCSTR c, LPCSTR t) { return find_window_ex(NULL, NULL, c, t, false); }
static WINAPI HWND tt_FindWindowExW(HWND p, HWND a, LPCWSTR c, LPCWSTR t) { return find_window_ex(p, a, c, t, true); }
static WINAPI HWND tt_FindWindowExA(HWND p, HWND a, LPCSTR c, LPCSTR t) { return find_window_ex(p, a, c, t, false); }
typedef BOOL (WINAPI *wndenum_fn)(HWND, LPARAM);
/* the callbacks run without win_lock on a snapshot; windows destroyed meanwhile are skipped */
/* the callbacks run without win_lock on a snapshot; windows destroyed meanwhile are skipped. Other
 * processes' top-level windows follow this process's own (Windows lists all of the desktop's). */
extern WINAPI __attribute__((noinline, cold)) void tt_diag_record_enumwin_caller(const void *ra);
static WINAPI BOOL tt_EnumWindows(wndenum_fn fn, LPARAM lp)
{
    if (__builtin_expect(tt_debug >= 1, 0))
        tt_diag_record_enumwin_caller(__builtin_return_address(0));
    std::vector<HWND> list;
    pthread_mutex_lock(&win_lock); sorted_children(NULL, list); pthread_mutex_unlock(&win_lock);
    size_t local = list.size();
    foreign_toplevels(list);
    for (size_t i = 0; i < list.size(); i++) if ((i < local ? tt_window_get(list[i]) != NULL : tt_xwin_owner(list[i], NULL) != 0) && !fn(list[i], lp)) return FALSE;
    return TRUE;
}
static WINAPI BOOL tt_EnumThreadWindows(DWORD tid, wndenum_fn fn, LPARAM lp)
{
    std::vector<HWND> all, list;
    pthread_mutex_lock(&win_lock);
    sorted_children(NULL, all); sorted_children(NULL, all, true);
    for (HWND h : all) { tt_window *w = tt_window_get(h); if (w && (DWORD)w->thread->tid == tid) list.push_back(h); }
    pthread_mutex_unlock(&win_lock);
    size_t local = list.size();
    if (list.empty()) foreign_thread_toplevels(tid, list);   /* a thread of another process */
    if (list.empty()) return FALSE;
    for (size_t i = 0; i < list.size(); i++) if ((i < local ? tt_window_get(list[i]) != NULL : tt_xwin_owner(list[i], NULL) != 0) && !fn(list[i], lp)) return FALSE;
    return TRUE;
}
static WINAPI BOOL tt_EnumChildWindows(HWND p, wndenum_fn fn, LPARAM lp)
{
    if (!p || p == tt_GetDesktopWindow()) return tt_EnumWindows(fn, lp);
    std::vector<HWND> list;
    if (tt_window_get(p)) {
        pthread_mutex_lock(&win_lock); descendants(p, list); pthread_mutex_unlock(&win_lock);
        /* children in other processes (SetParent across processes) and theirs: after our own */
        std::vector<HWND> roots = list; roots.insert(roots.begin(), p);
        for (HWND r : roots) {
            std::vector<HWND> xs; xchildren_of(r, xs);
            for (HWND x : xs) {
                list.push_back(x);
                std::vector<xm_win> sub; foreign_descendants(x, sub);
                for (const xm_win &w : sub) list.push_back(w.hwnd);
            }
        }
    } else if (tt_xwin_owner(p, NULL)) {
        std::vector<xm_win> sub; foreign_descendants(p, sub);
        for (const xm_win &w : sub) list.push_back(w.hwnd);
    } else { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (list.empty()) return FALSE;   /* no children: FALSE, as Windows (user32:win:401) */
    for (HWND h : list) if ((tt_window_get(h) || tt_xwin_owner(h, NULL)) && !fn(h, lp)) return FALSE;
    return TRUE;
}

/* GetWindowModuleFileNameA/W: resolves the owning module of a window belonging to this process
 * (Windows rejects foreign-process handles with ERROR_INVALID_WINDOW_HANDLE and delegates directly
 * to GetModuleFileName(GWLP_HINSTANCE, ...), returning 0 / ERROR_MOD_NOT_FOUND for invalid non-NULL handles). */
static WINAPI UINT tt_GetWindowModuleFileNameW(HWND h, LPWSTR buf, UINT cap)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!cap) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    typedef DWORD (WINAPI *gmfn_w_t)(HMODULE, LPWSTR, DWORD);
    static const gmfn_w_t gmfn = (gmfn_w_t)tt_builtin_lookup("kernel32", "GetModuleFileNameW");
    if (!gmfn) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return 0; }
    return (UINT)gmfn(w->inst, buf, cap);
}
static WINAPI UINT tt_GetWindowModuleFileNameA(HWND h, LPSTR buf, UINT cap)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (!cap) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    typedef DWORD (WINAPI *gmfn_a_t)(HMODULE, LPSTR, DWORD);
    static const gmfn_a_t gmfn = (gmfn_a_t)tt_builtin_lookup("kernel32", "GetModuleFileNameA");
    if (!gmfn) { tt_set_last_error(ERROR_MOD_NOT_FOUND); return 0; }
    return (UINT)gmfn(w->inst, buf, cap);
}

TT_EXPORTS("user32", user32_window, TT_X(CreateWindowExW), TT_X(CreateWindowExA), TT_X(DestroyWindow), TT_X(ShowWindow), TT_X(ShowWindowAsync),
    TT_X(IsWindow), TT_X(IsWindowVisible), TT_X(IsWindowEnabled), TT_X(EnableWindow), TT_X(IsIconic), TT_X(IsZoomed), TT_X(IsWindowUnicode),
    TT_X(IsChild), TT_X(GetParent), TT_X(GetAncestor), TT_X(SetParent), TT_X(GetDesktopWindow), TT_X(GetShellWindow), TT_X(GetWindow),
    TT_X(GetTopWindow), TT_X(GetLastActivePopup), TT_X(GetWindowThreadProcessId), TT_X(GetWindowModuleFileNameW), TT_X(GetWindowModuleFileNameA),
    { "GetWindowModuleFileName", (void *)tt_GetWindowModuleFileNameA }, TT_X(FindWindowW), TT_X(FindWindowA), TT_X(FindWindowExW),
    TT_X(FindWindowExA), TT_X(EnumWindows), TT_X(EnumThreadWindows), TT_X(EnumChildWindows), TT_X(SetWinEventHook), TT_X(UnhookWinEvent),
    TT_X(NotifyWinEvent), TT_X(IsWinEventHookInstalled))

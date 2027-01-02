/* user32_window.cpp: WinEvent hooks, CreateWindow, update regions, DestroyWindow, ShowWindow, the window tree, FindWindow and EnumWindows (split from user32.cpp) */
#include "user32_internal.h"
#include "util/sysv_lock.h"
#include "controls_ref.h"
#include "user_focus.h"
#include "proclist.h"
#include "util/box_vec.h"
#include "util/fiber_tls.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include "util/rwlock.h"
#include "util/win_id.h"
#include <unordered_map>
#include <unordered_set>
extern "C" void tt_clear_real_class(HWND);
extern "C" const char *tt_lookup_real_class(HWND);
extern "C" WINAPI HWND tt_get_shell_window_for_desk(int desk);
bool tt_menu_valid(HMENU h);                    /* menu.cpp */
bool tt_caret_info(HWND *h, RECT *r, bool *visible); /* stdctrls.cpp */
bool tt_trace_budget(unsigned *n, const char *what); /* process.cpp */
extern DWORD g_proc_default_layout;            /* user32_ui_ext.cpp: SetProcessDefaultLayout */
#include "nls.h"

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

void tt_wl_sync_gl_children(struct tt_wl_window *ww);
void tt_timers_window_destroyed(tt_thread *th, HWND h);
void tt_dinput_foreground_lost(void);   /* dinput.cpp */
extern "C" void tt_shell_window_destroyed(HWND h);
extern "C" { void tt_clip_window_destroyed(HWND h); void tt_window_glass_destroyed(HWND h); }
extern "C" void tt_user32_focus_window_destroyed(HWND h);
extern "C" void tt_user32_purge_window_msgs(tt_thread *t, HWND h);
extern __thread bool tt_actctx_used;
void *tt_actctx_hold(void *h);
void tt_actctx_unhold(void *c);
uint32_t tt_user32::win_live_count = 0;
uint32_t tt_user32::win_peak_count = 0;
uint32_t tt_user32::win_actctx_count = 0;
void *tt_user32::win_actctx[MAX_WINDOWS];
static int free_slot_hint = 1;                     /* protected by win_lock */
static std::unordered_set<HWND> promoted_owners;   /* protected by win_lock */
struct zlist { tt_window *first = nullptr, *last = nullptr; };
static zlist top_zlist, msg_zlist;                 /* protected by win_lock */
static std::unordered_map<HWND, zlist> foreign_zlists; /* protected by win_lock */
static pthread_mutex_t implicit_attach_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, std::pair<DWORD, DWORD>> implicit_attach_map;
static uint32_t implicit_attach_count = 0;
static bool any_window(HWND h);

/* WM_GETMINMAXINFO's default ptMinTrackSize; ins: the frame, with WS_EX_CLIENTEDGE */
POINT default_min_track(DWORD style, DWORD ex, const RECT &ins)
{
    if (!(ex & WS_EX_TOOLWINDOW) && (style & (WS_DLGFRAME | WS_BORDER)))
        return { tt_GetSystemMetrics(34 /* SM_CXMINTRACK */), tt_GetSystemMetrics(35 /* SM_CYMINTRACK */) };
    if (style & (WS_THICKFRAME | WS_DLGFRAME | WS_BORDER)) return { ins.right * 2, ins.bottom * 2 };
    return { 0, 0 };
}
/* what a tool window's answer to WM_GETMINMAXINFO is raised to: the message says 16x16, the window becomes 42x39 (Win11 26100) */
void tool_min_track(DWORD style, DWORD ex, POINT *min)
{
    if (!(ex & WS_EX_TOOLWINDOW) || !(style & (WS_DLGFRAME | WS_BORDER))) return;
    min->x = std::max<LONG>(min->x, 42);
    min->y = std::max<LONG>(min->y, tt_GetSystemMetrics(35 /* SM_CYMINTRACK */));
}
static void implicit_attach_detach(HWND h)
{
    if (!h || __builtin_expect(__atomic_load_n(&implicit_attach_count, __ATOMIC_ACQUIRE) == 0, 1)) return;
    std::pair<DWORD, DWORD> pair = { 0, 0 };
    {
        tt::SysvScopedLock g(implicit_attach_lock);
        auto it = implicit_attach_map.find(h);
        if (it == implicit_attach_map.end()) return;
        pair = it->second;
        implicit_attach_map.erase(it);
        __atomic_store_n(&implicit_attach_count, (uint32_t)implicit_attach_map.size(), __ATOMIC_RELEASE);
    }
    DWORD saved_err = tt_get_last_error();
    attach_thread_input_internal(pair.first, pair.second, FALSE);
    tt_set_last_error(saved_err);
}

static void implicit_attach_update(HWND h, DWORD child_tid, DWORD parent_tid)
{
    if (!h || !child_tid || !parent_tid || child_tid == parent_tid) {
        implicit_attach_detach(h);
        return;
    }
    {
        tt::SysvScopedLock g(implicit_attach_lock);
        auto it = implicit_attach_map.find(h);
        if (it != implicit_attach_map.end() && it->second.first == child_tid && it->second.second == parent_tid)
            return;
    }
    implicit_attach_detach(h);
    DWORD saved_err = tt_get_last_error();
    if (attach_thread_input_internal(child_tid, parent_tid, TRUE)) {
        bool tracked = false;
        {
            tt::SysvScopedLock g(implicit_attach_lock);
            auto it = implicit_attach_map.find(h);
            if (it != implicit_attach_map.end()) {
                it->second = { child_tid, parent_tid };
                tracked = true;
            } else if (tt::try_hash_insert_probe(implicit_attach_map)) {
                implicit_attach_map.emplace(h, std::make_pair(child_tid, parent_tid));
                tracked = true;
            }
            if (tracked)
                __atomic_store_n(&implicit_attach_count, (uint32_t)implicit_attach_map.size(), __ATOMIC_RELEASE);
        }
        if (!tracked) attach_thread_input_internal(child_tid, parent_tid, FALSE);
    }
    tt_set_last_error(saved_err);
}

uint32_t tt_user32::total_owned_count = 0;
uint32_t tt_user32::foreign_parent_child_count = 0;
static std::unordered_map<HWND, std::vector<tt_window *>> owned_by;   /* win_lock: owner HWND -> windows with w->owner == owner */
static bool any_indirect_owner = false;   /* win_lock: true if any window's owner has a parent (rare GWLP_HWNDPARENT to child / SetParent on owner) */

void tt_user32::set_window_owner_locked(tt_window *w, HWND new_owner)
{
    if (!w || w->owner == new_owner) return;
    if (w->owner) {
        auto it = owned_by.find(w->owner);
        if (it != owned_by.end()) {
            auto &v = it->second;
            for (size_t i = 0; i < v.size(); i++) {
                if (v[i] == w) { v[i] = v.back(); v.pop_back(); break; }
            }
            if (v.empty()) owned_by.erase(it);
        }
        if (__atomic_sub_fetch(&total_owned_count, 1u, __ATOMIC_RELEASE) == 0)
            any_indirect_owner = false;
    }
    w->owner = new_owner;
    if (new_owner) {
        auto it = owned_by.find(new_owner);
        if (it == owned_by.end() && tt::try_hash_insert_probe(owned_by))
            it = owned_by.emplace(new_owner, std::vector<tt_window *>()).first;
        if (it != owned_by.end() && tt::try_vec_grow(it->second, it->second.size() + 1u))
            it->second.push_back(w);
        else
            any_indirect_owner = true;
        __atomic_add_fetch(&total_owned_count, 1u, __ATOMIC_RELEASE);
        if (tt_window *ow = tt_window_get(new_owner); ow && ow->parent)
            any_indirect_owner = true;
    }
}
static inline bool has_direct_owned_locked(HWND owner)
{
    if (__atomic_load_n(&total_owned_count, __ATOMIC_RELAXED) == 0) return false;
    if (any_indirect_owner) return true;
    auto it = owned_by.find(owner);
    return it != owned_by.end() && !it->second.empty();
}
static HWND owner_root_locked(tt_window *c);
static void collect_direct_owned_zorder_locked(HWND owner, std::vector<tt_window *> &out)
{
    out.clear();
    if (__atomic_load_n(&total_owned_count, __ATOMIC_RELAXED) == 0) return;
    if (!any_indirect_owner) {
        auto it = owned_by.find(owner);
        if (it == owned_by.end()) return;
        for (tt_window *c : it->second) {
            if (c->destroyed || c->parent || tt_is_child(c) || c->message_only || c->hwnd == owner) continue;
            if (tt::try_vec_grow(out, out.size() + 1u)) out.push_back(c);
        }
        if (out.size() > 1)
            std::sort(out.begin(), out.end(), [](const tt_window *a, const tt_window *b) { return z_above(a, b); });
        return;
    }
    for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
        if (c->destroyed || c->parent || tt_is_child(c) || c->message_only || c->hwnd == owner || owner_root_locked(c) != owner) continue;
        if (tt::try_vec_grow(out, out.size() + 1u)) out.push_back(c);
    }
}

static WINAPI __attribute__((noinline, cold)) bool zlist_endpoints_foreign_locked(
    HWND parent, tt_window **zp_out, uint8_t *kind_out, tt_window ***first_out, tt_window ***last_out, bool create)
{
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
static WINAPI TT_NOSP __attribute__((noipa)) bool zlist_endpoints_locked(
    HWND parent, bool msg_only, tt_window **zp_out, uint8_t *kind_out,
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
    if (__builtin_expect(p && (uint32_t)(uintptr_t)p->hwnd == (uint32_t)(uintptr_t)parent, 1)) {
        *kind_out = 3;
        *zp_out = p;
        *first_out = &p->first_child;
        *last_out = &p->last_child;
        return true;
    }
    return zlist_endpoints_foreign_locked(parent, zp_out, kind_out, first_out, last_out, create);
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
    if (w->zlist_kind == 4) __atomic_sub_fetch(&foreign_parent_child_count, 1u, __ATOMIC_RELEASE);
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
    if (kind == 4) __atomic_add_fetch(&foreign_parent_child_count, 1u, __ATOMIC_RELEASE);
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
    auto before = [&](const tt_window *a, const tt_window *b) {
        return kind == 1 ? z_above(a, b) : (a->zorder <= b->zorder);
    };
    if (!*first || before(w, *first)) {
        zlist_place_between_locked(w, first, last, nullptr, *first, zp, kind, w->parent);
    } else if (!before(w, *last)) {
        zlist_place_between_locked(w, first, last, *last, nullptr, zp, kind, w->parent);
    } else {
        tt_window *c = *first;
        while (c && !before(w, c)) c = c->next_sib;
        zlist_place_between_locked(w, first, last, c ? c->prev_sib : *last, c, zp, kind, w->parent);
    }
}
tt_window *tt_user32::zlist_first_locked(HWND parent)
{
    if (!parent) return top_zlist.first;
    int pi = hwnd_index(parent);
    tt_window *p = (pi >= 0) ? __atomic_load_n(&windows[pi], __ATOMIC_ACQUIRE) : nullptr;
    if (p && (uint32_t)(uintptr_t)p->hwnd == (uint32_t)(uintptr_t)parent) return p->first_child;
    auto it = foreign_zlists.find(parent);
    return it != foreign_zlists.end() ? it->second.first : nullptr;
}
static void zlist_detach_children_locked(tt_window *w)
{
    if (!w || !w->first_child) return;
    zlist &dst = foreign_zlists[w->hwnd];
    for (tt_window *c = w->first_child; c; c = c->next_sib) {
        if (c->zlist_kind != 4) __atomic_add_fetch(&foreign_parent_child_count, 1u, __ATOMIC_RELEASE);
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
void tt_user32::zlist_sync_locked(tt_window *w)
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
static tt::FiberVal<int> wev_depth;
static __attribute__((noinline)) void wev_call(tt_wehook *k, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    tt_undo_left();
    if (wev_depth.get() >= 32) return;   /* a callback that makes the event again, without end */
    tt::UnwindUndo on_unwind(nullptr, [](void *p) { if (p) wev_depth.dec(); });   /* a longjmp */
    tt::KernelCallback kernel;
    bool bumped = wev_depth.inc();
    if (bumped) on_unwind.held((void *)1);
    k->fn((HANDLE)k, ev, h, obj, child, tt_win_id(tid), time);
    if (bumped) wev_depth.dec();
}
static void wev_unref(tt_wehook *k) { if (!__atomic_sub_fetch(&k->refs, 1, __ATOMIC_ACQ_REL)) free(k); }
/* a sent message nobody waits for, freed (a WinEvent lets go of its hook) */
void tt_user32::sent_free_unwaited(tt_sent *s)
{
    if (s->kind == SENT_WINEVENT) wev_unref((tt_wehook *)s->cb_data);
    sent_async_free(s);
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
struct wev_sync_batch { size_t i, n; tt_wehook *k[]; };
static void wev_sync_drop(void *p)
{
    if (!p) return;
    auto *b = (wev_sync_batch *)p;
    for (size_t j = b->i; j < b->n; j++) wev_unref(b->k[j]);
    free(b);
}
/* the event for this process's hooks. remote: it comes from process `pid` (out of context only, no own-process
 * or own-thread skipping); me: the generating thread when it is ours and has a TEB (synchronous calls), else NULL */
void tt_user32::wev_local(DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time, bool remote, uint32_t pid, tt_thread *me)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) return;
    wev_sync_batch *batch = nullptr;
    {
        std::vector<tt_wehook *> sync, async;
        pthread_mutex_lock(&wehook_lock);
        for (tt_wehook *k = wehooks; k; k = k->next) {
            if (ev < k->min || ev > k->max) continue;
            if ((k->idproc && k->idproc != pid) || (k->idthread && k->idthread != tid)) continue;
            if (!remote && ((k->flags & WINEVENT_SKIPOWNPROCESS_) || ((k->flags & WINEVENT_SKIPOWNTHREAD_) && k->owner_tid == tid))) continue;
            /* out of context is queued even for the hook's own thread (Win11: msg.c test_winevents 12608/12611) */
            auto &dst = (!remote && me && (k->flags & WINEVENT_INCONTEXT_)) ? sync : async;
            if (!tt::try_vec_grow(dst, dst.size() + 1u)) continue;
            __atomic_add_fetch(&k->refs, 1, __ATOMIC_RELAXED);
            dst.push_back(k);
        }
        pthread_mutex_unlock(&wehook_lock);
        for (tt_wehook *k : async) wev_queue(k, ev, h, obj, child, tid, time);
        if (!sync.empty()) {
            batch = (wev_sync_batch *)malloc(sizeof *batch + sync.size() * sizeof(tt_wehook *));
            if (batch) {
                batch->i = 0;
                batch->n = sync.size();
                memcpy(batch->k, sync.data(), sync.size() * sizeof(tt_wehook *));
            } else {
                for (tt_wehook *k : sync) wev_unref(k);
            }
        }
    }
    if (!batch) return;
    tt::UnwindUndo on_unwind(batch, wev_sync_drop);
    while (batch->i < batch->n) {
        tt_wehook *k = batch->k[batch->i];
        if (!__atomic_load_n(&k->dead, __ATOMIC_ACQUIRE)) wev_call(k, ev, h, obj, child, tid, time);
        batch->i++;
        wev_unref(k);
    }
    on_unwind.end();
    free(batch);
}
/* An event of ours. src: the thread it belongs to (a window's, for events the Wayland thread or another
 * thread generates for it), NULL: the calling thread */
static void win_event(DWORD ev, HWND h, LONG obj, LONG child, tt_thread *src = NULL)
{
    if (!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE) && !tt_wev_any()) return;   /* no hook anywhere: one load or two */
    tt_thread *me = tt_thread_has_teb() ? tt_current() : NULL;
    if (!src) src = me;
    DWORD tid = src ? (DWORD)src->tid : 0, time = msg_time();
    wev_local(ev, h, obj, child, tid, time, false, (uint32_t)tt_self_pid(), me);
    std::vector<pid_t> pids;
    tt_wev_targets(ev, tid, &pids);
    if (pids.empty()) return;
    tt_xm_hdr q = {};
    q.op = XM_WINEVENT; q.hwnd = (uint32_t)(uintptr_t)h; q.msg = ev;
    q.wp = (uint64_t)(int64_t)obj; q.lp = (uint64_t)(int64_t)child; q.arg[0] = tid; q.arg[1] = time;
    tt_wev_send(pids, q);
}
void tt_user32::window_event(DWORD ev, tt_window *w) { win_event(ev, w->hwnd, 0 /* OBJID_WINDOW */, 0 /* CHILDID_SELF */, w->thread); }
void tt_user32::client_event(DWORD ev, tt_window *w) { win_event(ev, w ? w->hwnd : NULL, -4 /* OBJID_CLIENT */, 0 /* CHILDID_SELF */, w ? w->thread : NULL); }
/* the foreground window changes (GetForegroundWindow): EVENT_SYSTEM_FOREGROUND for a new one */
void tt_user32::set_active(tt_window *w)
{
    HWND h = w ? w->hwnd : NULL;
    if (w) {
        __atomic_store_n(&desktop_fg, false, __ATOMIC_RELEASE);
        xproc_fg_clear();
    }
    if (__atomic_exchange_n(&active_hwnd, h, __ATOMIC_ACQ_REL) == h) return;
    tt_dinput_foreground_lost();
    if (w) {
        if (w->thread) sync_queue_cursor_state((DWORD)w->thread->tid);
        tt_wl_note_activated(w->wl, false);
        window_event(EVENT_SYSTEM_FOREGROUND_, w);
    }
}
bool tt_user32::set_active_cas(tt_window *w, HWND expected)
{
    HWND h = w ? w->hwnd : NULL;
    HWND cur = expected;
    if (!__atomic_compare_exchange_n(&active_hwnd, &cur, h, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return false;
    tt_dinput_foreground_lost();
    if (w) {
        __atomic_store_n(&desktop_fg, false, __ATOMIC_RELEASE);
        xproc_fg_clear();
        tt_wl_note_activated(w->wl, false);
    }
    return true;
}
static WINAPI HANDLE tt_SetWinEventHook(DWORD min, DWORD max, HMODULE mod, void *fn, DWORD idproc, DWORD idthread, DWORD flags)
{
    /* Windows' checks, in its order: an in-context hook needs its module; the range; the procedure */
    if ((flags & WINEVENT_INCONTEXT_) && !mod) { tt_set_last_error(1428 /* ERROR_HOOK_NEEDS_HMOD */); return NULL; }
    if (min > max) { tt_set_last_error(1426 /* ERROR_INVALID_HOOK_FILTER */); return NULL; }
    if (!fn) { tt_set_last_error(1427 /* ERROR_INVALID_FILTER_PROC */); return NULL; }
    idproc = tt_linux_id(idproc); idthread = tt_linux_id(idthread);
    if (idthread && (!idproc || idproc == tt_self_pid())) {
        bool live = false;
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) {
                if ((DWORD)t->tid == idthread && !t->finished) { live = true; break; }
            }
        }
        if (!live) { tt_set_last_error(1444 /* ERROR_INVALID_THREAD_ID */); return NULL; }
    }
    tt_wehook *k = (tt_wehook *)calloc(1, sizeof *k);
    if (!k) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    k->refs = 1;
    k->min = min; k->max = max; k->idproc = idproc; k->idthread = idthread; k->flags = flags; k->fn = (WINEVENTPROC_)fn;
    k->owner = tt_ensure_thread(); k->owner_tid = (DWORD)k->owner->tid;
    tt_thread_pin(k->owner);   /* (its callbacks are queued to it) */
    /* other processes' events: only a hook that can hear them is in the session's table */
    k->slot = idproc != tt_self_pid() ? tt_wev_register(min, max, idproc, idthread, flags) : -1;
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
/* is there a hook (of any process) that an event `ev` of this thread would reach */
extern WINAPI bool tt_wev_any_ms();
static WINAPI __attribute__((noinline, cold)) void notify_win_event_slow(DWORD ev, HWND h, LONG obj, LONG child, tt_thread *t)
{
    win_event(ev, h, obj, child, t);
}
static WINAPI TT_NOSP void tt_NotifyWinEvent(DWORD ev, HWND h, LONG obj, LONG child)
{
    tt_window *w = tt_window_get(h);
    if (!w) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    if (__builtin_expect(!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE) && !tt_wev_any_ms(), 1))
        return;
    notify_win_event_slow(ev, h, obj, child, w ? w->thread : NULL);
}
static WINAPI __attribute__((noinline, cold)) BOOL is_win_event_hook_installed_slow(DWORD ev)
{
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    if (__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE)) {
        pthread_mutex_lock(&wehook_lock);
        for (tt_wehook *k = wehooks; k; k = k->next)
            if (ev >= k->min && ev <= k->max && !(k->flags & WINEVENT_SKIPOWNPROCESS_) && (!k->idproc || k->idproc == tt_self_pid())
                && (!k->idthread || k->idthread == tid)) { pthread_mutex_unlock(&wehook_lock); return TRUE; }
        pthread_mutex_unlock(&wehook_lock);
    }
    std::vector<pid_t> pids;
    tt_wev_targets(ev, tid, &pids, true);   /* (a hooking process that just ended has no hook) */
    return !pids.empty();
}
static WINAPI TT_NOSP BOOL tt_IsWinEventHookInstalled(DWORD ev)
{
    if (__builtin_expect(!__atomic_load_n(&wehooks_live, __ATOMIC_ACQUIRE) && !tt_wev_any_ms(), 1))
        return FALSE;
    return is_win_event_hook_installed_slow(ev);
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
static void insert_below_locked(tt_window *w, tt_window *a);
static tt_window *lowest_topmost_locked(tt_window *skip);
static HWND owner_root_locked(tt_window *c);
static void place_owned_above_locked(tt_window *owner, std::vector<HWND> *notified = nullptr, int depth = 0);
static void unpromote_owners_locked(tt_window *w);
/* unicode: the strings' kind; kind: the window's kind for the system controls (the creating API's) */
static void apply_create_minmax(tt_window *w, int cmd);
extern "C" { void tt_mdi_child_created(HWND client, HWND child); }
/* w is marked destroyed: nobody gets an answer from it any more */
static void sent_drop_to(tt_window *w)
{
    if (!w->thread) return;
    queue_ref ref(w->thread);
    if (ref.q != &dead_queue) sent_drop_waiting(ref.q, w->hwnd);
}
static void win_actctx_release(int idx)
{
    if (idx < 0) return;
    if (void *ac = __atomic_exchange_n(&win_actctx[idx], (void *)nullptr, __ATOMIC_ACQ_REL)) {
        __atomic_sub_fetch(&win_actctx_count, 1, __ATOMIC_RELEASE);
        ::tt_actctx_unhold(ac);
    }
}

/* Win8+ compatibility manifest check (WI-1, Win11 26100 sweep147/235): WS_CHILD | WS_EX_LAYERED requires a
 * supportedOS GUID for Windows 8, 8.1, or 10/11 in the process's activation context manifest. */
bool tt_user32::allows_layered_child(void)
{
    static int cached = 0;   /* 0: unknown, 1: no, 2: yes */
    int c = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(c != 0, 1)) return c == 2;
    typedef BOOL (WINAPI *qac_t)(DWORD, HANDLE, void *, ULONG, void *, SIZE_T, SIZE_T *);
    auto qac = (qac_t)tt_builtin_lookup("kernel32", "QueryActCtxW");
    bool ok = false;
    if (qac) {
        DWORD saved_err = tt_get_last_error();
        struct guid16 { uint32_t d1; uint16_t d2, d3; uint8_t d4[8]; };
        struct compat_elem { guid16 Id; DWORD Type; DWORD pad; alignas(8) uint64_t MaxVersionTested; };
        struct compat_hdr { DWORD ElementCount; DWORD pad; };
        static_assert(sizeof(guid16) == 16 && sizeof(compat_elem) == 32 && sizeof(compat_hdr) == 8);
        alignas(8) uint8_t buf[8 + 32 * 16];
        SIZE_T written = 0;
        if (qac(0, nullptr, nullptr, 6 /* CompatibilityInformationInActivationContext */, buf, sizeof buf, &written) &&
            written >= sizeof(compat_hdr)) {
            static const guid16 g_win8  = { 0x4a2f28e3u, 0x53b9, 0x4441, { 0xba, 0x9c, 0xd6, 0x9d, 0x4a, 0x4a, 0x6e, 0x38 } };
            static const guid16 g_win81 = { 0x1f676c76u, 0x80e1, 0x4239, { 0x95, 0xbb, 0x83, 0xd0, 0xf6, 0xd0, 0xda, 0x78 } };
            static const guid16 g_win10 = { 0x8e0f7a12u, 0xbfb3, 0x4fe8, { 0xb9, 0xa5, 0x48, 0xfd, 0x50, 0xa1, 0x5a, 0x9a } };
            compat_hdr hdr = {};
            memcpy(&hdr, buf, sizeof hdr);
            size_t max_el = (written - sizeof(compat_hdr)) / sizeof(compat_elem);
            size_t cnt = hdr.ElementCount < max_el ? (size_t)hdr.ElementCount : max_el;
            for (size_t i = 0; i < cnt; i++) {
                compat_elem el = {};
                memcpy(&el, buf + sizeof(compat_hdr) + i * sizeof(compat_elem), sizeof el);
                if (el.Type == 1 && (!memcmp(&el.Id, &g_win8, sizeof(guid16)) ||
                                     !memcmp(&el.Id, &g_win81, sizeof(guid16)) ||
                                     !memcmp(&el.Id, &g_win10, sizeof(guid16)))) {
                    ok = true;
                    break;
                }
            }
        }
        tt_set_last_error(saved_err);
    }
    __atomic_store_n(&cached, ok ? 2 : 1, __ATOMIC_RELEASE);
    return ok;
}

static bool xdg_popup_allowed(void)
{
    static int xdg_popup_cached;   /* 0 = unset, 1 = disabled, 2 = enabled */
    int xp = __atomic_load_n(&xdg_popup_cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!xp, 0)) {
        const char *env = getenv("TITANIA_XDG_POPUP");
        xp = (env && env[0] == '0') ? 1 : 2;
        __atomic_store_n(&xdg_popup_cached, xp, __ATOMIC_RELEASE);
    }
    return xp == 2;
}
/* Owned borderless click-through layered popup (e.g. WPF GlowWindow / Win32 drop-shadow):
 * a subsurface of its owner's surface instead of an independent toplevel (minimized and previewed with it). */
static bool is_owned_shadow_popup(const tt_window *w)
{
    if (!w || !w->owner || tt_is_child(w) || w->message_only) return false;
    if (w->cls && (!wcscmp_ci(w->cls->name, (const WCHAR *)u"#32768") ||
                   !wcscmp_ci(w->cls->name, (const WCHAR *)u"tooltips_class32")))
        return false;
    return (w->style & WS_POPUP) &&
           !(w->style & (WS_CAPTION | WS_THICKFRAME)) &&
           (w->exstyle & (0x80000u /* WS_EX_LAYERED */ | 0x20u /* WS_EX_TRANSPARENT */)) == (0x80000u | 0x20u) &&
           !(w->exstyle & 0x00040000u /* WS_EX_APPWINDOW */);
}
/* Owned borderless no-activate popup (e.g. WPF <Popup>/<ContextMenu>/<ComboBox> dropdown):
 * routed as a clickable non-grabbing xdg_popup when its owner is visible so Wayland positions it
 * at exact owner-relative coordinates instead of centering an xdg_toplevel, while activatable
 * WS_EX_TOOLWINDOW popups (without WS_EX_NOACTIVATE) keep toplevel activation and keyboard focus. */
static bool is_owned_borderless_popup(const tt_window *w)
{
    if (!w || !w->owner || tt_is_child(w) || w->message_only) return false;
    if (!(w->style & WS_POPUP) || (w->style & 0x00470000u /* WS_DLGFRAME|WS_THICKFRAME|WS_MINIMIZEBOX|WS_MAXIMIZEBOX */)) return false;
    if (w->exstyle & (0x00040000u /* WS_EX_APPWINDOW */ | 0x00000001u /* WS_EX_DLGMODALFRAME */)) return false;
    if (!(w->exstyle & 0x08000000u /* WS_EX_NOACTIVATE */)) return false;
    return !(w->cls && !wcscmp_ci(w->cls->name, (const WCHAR *)u"#32770"));
}
static TT_COLD_FN void trace_create_window_no_class(const void *cls_lookup, bool cls_lookup_uni)
{
    class_key k(cls_lookup, cls_lookup_uni);
    TT_TRACE("CreateWindow: no class %s\n", tt::U8(k.name).c_str());
}

static TT_COLD_FN void trace_create_window_ok(HWND hwnd, const WCHAR *cls_name, DWORD style, int cx, int cy)
{
    static unsigned cw_traces;
    if (tt_trace_budget(&cw_traces, "CreateWindow")) {
        char *cn = tt_w2u(cls_name, -1);
        TT_TRACE("CreateWindow %p class=%s style=%#x %dx%d\n", hwnd, cn ? cn : "", style, cx, cy);
        free(cn);
    }
}

static TT_COLD_FN void trace_show_window(HWND h, int cmd, tt_window *w)
{
    static unsigned sw_traces;
    if (tt_trace_budget(&sw_traces, "ShowWindow")) {
        RECT tr = tt_rect_load(&w->rect);
        TT_TRACE("ShowWindow(%p, %d) style %#x ex %#x %ldx%ld\n", h, cmd, (DWORD)w->style, (DWORD)w->exstyle, (long)(tr.right - tr.left), (long)(tr.bottom - tr.top));
    }
}

static WINAPI HWND create_window(DWORD ex, const void *cls_name, const void *title, DWORD style, int x, int y, int cx, int cy,
                          HWND parent, HMENU menu, HINSTANCE inst, void *param, bool unicode, bool kind)
{
    tt_thread *me = tt_ensure_thread();
    if (queue_of(me) == &dead_queue) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    const int x0 = x, y0 = y, cx0 = cx, cy0 = cy;   /* with CW_USEDEFAULT */
    const DWORD style0 = style;
    if (tt_is_child_style(style) && (ex & 0x80000u /* WS_EX_LAYERED */) && !allows_layered_child())
        return NULL;   /* Win11 26100 (sweep147/235): NULL, last error untouched */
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
    WCHAR cls_snap_w[257] = {};
    bool has_cls_snap = false;
    if ((uintptr_t)cls_name >= 0x10000) {
        if (unicode) {
            size_t clen = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)cls_name, SIZE_MAX / sizeof(WCHAR), &clen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            if (clen > 256) { tt_set_last_error(1407 /* ERROR_CANNOT_FIND_WND_CLASS */); return NULL; }
            if (clen && !tt_peek_copy(cls_snap_w, cls_name, clen * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            cls_snap_w[clen] = 0;
        } else {
            size_t clen = 0;
            if (!tt_safe_cstrnlen((const char *)cls_name, SIZE_MAX, &clen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            if (clen > 1024) { tt_set_last_error(1407 /* ERROR_CANNOT_FIND_WND_CLASS */); return NULL; }
            char ca[1025];
            if (clen && !tt_peek_copy(ca, cls_name, clen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            ca[clen] = 0;
            int wn = clen == 0 ? 0 : tt_acp_to_utf16(ca, (int)clen, nullptr, 0);
            if (wn < 0 || wn > 256) { tt_set_last_error(1407 /* ERROR_CANNOT_FIND_WND_CLASS */); return NULL; }
            if (wn > 0) tt_acp_to_utf16(ca, (int)clen, cls_snap_w, wn);
            cls_snap_w[wn] = 0;
        }
        has_cls_snap = true;
    }
    const void *cls_lookup = has_cls_snap ? (const void *)cls_snap_w : cls_name;
    bool cls_lookup_uni = has_cls_snap ? true : unicode;
    /* cls_now: what the window takes from this registration of the class. Another thread may unregister it meanwhile,
     * and its struct then serves another class (bug: extra bytes of one, size and procedure of the other) */
    tt_class cls_now;
    tt_class *cls = find_or_system_class(class_key(cls_lookup, cls_lookup_uni, inst), true, &cls_now);
    if (!cls) {
        if (__builtin_expect(tt_debug, 0)) trace_create_window_no_class(cls_lookup, cls_lookup_uni);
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
    /* Win11: creating a visible WS_EX_MDICHILD restores any currently maximized sibling MDI child
     * BEFORE HCBT_CREATEWND runs for the new child (msg.c:4608,4651,4754). */
    if ((ex & 0x40u /* WS_EX_MDICHILD */) && (style & WS_VISIBLE) && tt_is_child_style(style) && parent && tt_window_get(parent)) {
        HWND prev_max = NULL;
        pthread_mutex_lock(&win_lock);
        if (tt_window *pw = tt_window_get(parent)) {
            for (tt_window *c = pw->first_child; c; c = c->next_sib) {
                if (!c->destroyed && (c->exstyle & 0x40u) && c->maximized) { prev_max = c->hwnd; break; }
            }
        }
        pthread_mutex_unlock(&win_lock);
        if (prev_max) {
            send_notify(prev_max, 0x000B /* WM_SETREDRAW */, FALSE, 0);
            if (tt_window_get(prev_max)) tt_ShowWindow(prev_max, 1 /* SW_SHOWNORMAL */);
            if (tt_window_get(prev_max)) send_notify(prev_max, 0x000B /* WM_SETREDRAW */, TRUE, 0);
            if (!tt_window_get(parent)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        }
    }
    WNDPROC win_proc = cls_now.dual ? dual_defproc_only(cls_now.proc, kind) : cls_now.proc;
    /* the program's title, read before win_lock is taken: a fault under the lock would leave it locked for good.
     * ANSI resource-ordinal escape {0xFF, lo, hi} (used by Static SS_BITMAP/SS_ICON) maps to {0xFFFF, id, 0}. */
    WCHAR *text = nullptr;
    const bool win_uni = cls_now.dual ? kind : cls_now.unicode;
    if (title) {
        bool static_res_ord = !unicode && !wcscmp_ci(cls_now.name, (const WCHAR *)u"static") &&
                              ((style & 0x1Fu) == 0x03u /* SS_ICON */ || (style & 0x1Fu) == 0x0Eu /* SS_BITMAP */);
        if (unicode) {
            size_t tlen = 0, tchars = 0, tbytes = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)title, SIZE_MAX / sizeof(WCHAR), &tlen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            if (!tt::checked_add(tlen, (size_t)1, &tchars) || !tt::checked_mul(tchars, sizeof(WCHAR), &tbytes)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL;
            }
            WCHAR *tw = (WCHAR *)malloc(tbytes);
            if (tw) {
                if (tlen && !tt_peek_copy(tw, title, tlen * sizeof(WCHAR))) {
                    free(tw); tt_set_last_error(ERROR_NOACCESS_); return NULL;
                }
                tw[tlen] = 0;
                if (!win_uni) {
                    char *a = tt_w2acp(tw, -1);
                    if (a) {
                        text = tt_acp2w(a, -1);
                        free(a);
                        free(tw);
                    } else text = tw;
                } else text = tw;
            }
        } else {
            WCHAR *ord = static_res_ord ? (WCHAR *)xl_ansi_ordinal(title, true) : nullptr;
            if (ord) {
                text = ord;
            } else {
                size_t alen = 0;
                if (!tt_safe_cstrnlen((const char *)title, SIZE_MAX, &alen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
                std::string at;
                if (alen) {
                    if (!tt::try_str_reset_resize(at, alen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
                    if (!tt_peek_copy(&at[0], title, alen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
                }
                text = tt_acp2w(at.c_str(), -1);   /* the ANSI code page */
            }
        }
    }
    uint8_t *extra = (uint8_t *)calloc(1, (size_t)cls_now.wnd_extra + 8);
    tt_window *w = (tt_window *)calloc(1, sizeof *w);
    if (!extra || !w || (title && !text)) {
        free(extra); free(w); free(text); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    /* a window that is no child gets its class's menu when it names none (Wine user32:menu; bug: a menu named in
     * WNDCLASS never appeared) */
    HMENU class_menu = !menu && !tt_is_child_style(style) ? load_class_menu(cls, inst) : NULL;
    if (class_menu) menu = class_menu;
    void *create_actctx = __builtin_expect(::tt_actctx_used, 0) ? ::tt_actctx_hold(nullptr) : nullptr;
    auto fail = [&](DWORD err) {
        if (create_actctx) ::tt_actctx_unhold(create_actctx);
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
        tt_xwin_heal(windows[idx]->hwnd, windows[idx]->thread ? (uint32_t)windows[idx]->thread->tid : 1u);   /* the slot names that window again */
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
        set_window_owner_locked(w, ow ? ow->hwnd : parent == tt_GetDesktopWindow() ? nullptr : parent);   /* owned by the desktop: not owned (user32:win:154) */
        if (ow && !w->message_only && (ow->exstyle & WS_EX_TOPMOST)) {
            norm_ex |= WS_EX_TOPMOST;
            w->exstyle |= WS_EX_TOPMOST;
        }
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
        if (tt_window *lt = lowest_topmost_locked(nullptr)) insert_below_locked(w, lt);   /* below a promoted owner too (Win11) */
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
    w->rect = (RECT){ 0, 0, 0, 0 };
    w->normal_rect = w->rect;
    w->has_normal_rect = true;
    w->client = (RECT){ 0, 0, 0, 0 };
    __atomic_store_n(&win_actctx[idx], create_actctx, __ATOMIC_RELEASE);
    if (create_actctx) __atomic_add_fetch(&win_actctx_count, 1, __ATOMIC_RELEASE);
    __atomic_store_n(&windows[idx], w, __ATOMIC_RELEASE);
    uint32_t live = __atomic_add_fetch(&win_live_count, 1, __ATOMIC_RELEASE);
    uint32_t peak = __atomic_load_n(&win_peak_count, __ATOMIC_RELAXED);
    while (live > peak && !__atomic_compare_exchange_n(&win_peak_count, &peak, live, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {}
    pthread_mutex_unlock(&win_lock);

    /* Win11: creating a child of another thread's window attaches their input queues (win.c:847,879). */
    if (tt_is_child_style(style) && parent) {
        if (tt_window *pw = tt_window_get(parent); pw && pw->thread && pw->thread != me)
            implicit_attach_update(w->hwnd, (DWORD)me->tid, (DWORD)pw->thread->tid);
    }

    if (!tt_is_child_style(style) && menu) tt_menu_window_attach(w->hwnd, menu);
    struct create_teardown {
        static void cancel(tt_window *cw, int cidx, HMENU cmenu)
        {
            cw->in_create = false;
            if (!__atomic_exchange_n(&cw->destroyed, true, __ATOMIC_SEQ_CST))
                __atomic_sub_fetch(&win_live_count, 1, __ATOMIC_RELEASE);
            HWND ch = cw->hwnd;
            tt_clear_real_class(ch);
            tt_dialog_forget(ch);
            tt_user32_purge_window_msgs(cw->thread, ch);
            sent_drop_to(cw);
            props_free(cw);
            placement_forget(ch);
            hotkeys_window_destroyed(ch);
            ::tt_timers_window_destroyed(cw->thread, ch);
            implicit_attach_detach(ch);
            tt_window_glass_destroyed(ch);
            { extern void tt_scroll_forget(HWND); tt_scroll_forget(ch); }
            tt_menu_window_destroyed(ch, cmenu);
            desktop_window_destroyed(ch);
            win_actctx_release(cidx);
            pthread_mutex_lock(&win_lock);
            if (cidx >= 0 && cidx < MAX_WINDOWS && windows[cidx] == cw) {
                __atomic_store_n(&windows[cidx], (tt_window *)NULL, __ATOMIC_RELEASE);
                if (cidx > 0 && cidx != DESKTOP_INDEX) free_slot_hint = cidx;
            }
            zlist_detach_children_locked(cw);
            zlist_unlink_locked(cw);
            set_window_owner_locked(cw, NULL);
            win_unlink(cw);
            free(cw->title);
            cw->title = NULL;
            uint8_t *ex_ptr = cw->extra;
            __atomic_store_n(&cw->extra, (uint8_t *)NULL, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&win_lock);
            free(ex_ptr);
            tt_xwin_free(ch);
        }
    };
    tt::UnwindUndo on_create_flag((void *)w->hwnd, [](void *p) {
        if (tt_window *cw = tt_window_get((HWND)p)) cw->in_create = false;
    }, /*at_end=*/true);
    tt::UnwindUndo on_create((void *)w->hwnd, [](void *p) {
        if (tt_unwind_ending) return;
        HWND ch = (HWND)p;
        tt_window *cw = tt_window_get(ch);
        if (!cw) return;
        cw->in_create = false;
        if (__atomic_load_n(&cw->destroyed, __ATOMIC_ACQUIRE)) return;
        bool linked = false;
        pthread_mutex_lock(&win_lock);
        linked = (cw == win_first || cw->lprev != NULL);
        pthread_mutex_unlock(&win_lock);
        if (linked) destroy_window(cw, DESTROY_QUIET);
        else create_teardown::cancel(cw, hwnd_index(ch), NULL);
    });
    auto end_create = [&]() { on_create.end(); on_create_flag.end(); };
    w->in_create = true;
    { extern void tt_scroll_forget(HWND); tt_scroll_forget(w->hwnd); }   /* clear stale state; DefWindowProc(WM_NCCREATE) initializes WS_*SCROLL */
    const void *cs_cls = cls_name;
    if ((uintptr_t)cls_name < 0x10000) {
        cs_cls = (const void *)(uintptr_t)cls_now.atom;
    } else {
        if (wcscmp_ci(cls_snap_w, cls_now.name) != 0) cs_cls = (const void *)(uintptr_t)cls_now.atom;
    }
    {
        struct create_scratch {
            CREATESTRUCTW cs;
            struct { const void *cls, *title; HANDLE owner; int x, y, cx, cy; DWORD style; LPARAM param; } mdi;
            struct { CREATESTRUCTW *lpcs; HWND insert_after; } cbt;
            MINMAXINFO mmi;
        };
        tt::GuestScratch<create_scratch> cbuf;
        if (!cbuf) {
            w->in_create = false;
            end_create();
            create_teardown::cancel(w, idx, class_menu);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return NULL;
        }
        tt::UnwindUndo cbuf_u(cbuf.heap ? (void *)cbuf.get() : nullptr, tt_heap_free);
        CREATESTRUCTW &cs = cbuf->cs;
        cs = { param, inst, menu, parent, cy, cx, y, x, (LONG)style, title, cs_cls, cs_ex };
        /* an MDI child's lpCreateParams is a structure with what the program passed, not its parameter itself (Wine
         * user32:win test_mdi dereferences it) */
        cbuf->mdi = { cls_name, title, inst, x0, y0, cx0, cy0, style0, (LPARAM)param };   /* MDICREATESTRUCT */
        if (ex & 0x40 /* WS_EX_MDICHILD */) cs.lpCreateParams = &cbuf->mdi;
        {   /* WH_CBT HCBT_CREATEWND: nonzero cancels the creation */
            cbuf->cbt = { &cs, NULL };
            if (hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_CREATEWND_, (WPARAM)w->hwnd, (LPARAM)&cbuf->cbt, unicode)) {
                TT_TRACE("CreateWindow cancelled by a CBT hook\n");
                end_create();
                create_teardown::cancel(w, idx, class_menu);
                return NULL;
            }
            pthread_mutex_lock(&win_lock);
            bool dead = __atomic_load_n(&w->destroyed, __ATOMIC_ACQUIRE);
            if (!dead) { win_link(w); zlist_insert_by_zorder_locked(w); }
            pthread_mutex_unlock(&win_lock);
            if (dead) { w->in_create = false; end_create(); implicit_attach_detach(w->hwnd); return NULL; }
            if (w->style == (style & ~WS_VISIBLE)) w->style = norm_style & ~WS_VISIBLE;
            else w->style &= ~WS_VISIBLE;
            if (w->exstyle == (cs_ex & ~0x80000u)) w->exstyle = norm_ex;
            else w->exstyle |= (ex & 0x80000u);
            if (cbuf->cbt.insert_after) set_zorder(w, cbuf->cbt.insert_after);
        }
        int w_cx = std::max(cs.cx, 0), w_cy = std::max(cs.cy, 0);
        if ((norm_style & WS_THICKFRAME) || !(norm_style & (WS_POPUP | WS_CHILD))) {
            RECT maxr = mr;
            if (w->parent && tt_is_child(w)) {
                SIZE pc = parent_client_size(w);
                maxr = (RECT){ 0, 0, pc.cx, pc.cy };
            }
            RECT ins; frame_insets(norm_style, norm_ex, &ins, tt_is_child(w));
            if (norm_ex & 0x200 /* WS_EX_CLIENTEDGE */) { ins.left += 2; ins.top += 2; ins.right += 2; ins.bottom += 2; }
            maxr.left -= ins.left; maxr.top -= ins.bottom /* without the caption */; maxr.right += ins.right; maxr.bottom += ins.bottom;
            MINMAXINFO &mmi = cbuf->mmi;
            mmi = {
                { 0, 0 },
                { maxr.right - maxr.left, maxr.bottom - maxr.top },
                { maxr.left, maxr.top },
                default_min_track(norm_style, norm_ex, ins),
                { tt_GetSystemMetrics(59 /* SM_CXMAXTRACK */), tt_GetSystemMetrics(60 /* SM_CYMAXTRACK */) }
            };
            call_wndproc(w, WM_GETMINMAXINFO, 0, (LPARAM)&mmi);
            if (!tt_window_get(w->hwnd) || w->destroyed) return NULL;
            tool_min_track(norm_style, norm_ex, &mmi.ptMinTrackSize);
            if (w_cx > mmi.ptMaxTrackSize.x) w_cx = mmi.ptMaxTrackSize.x;
            if (w_cy > mmi.ptMaxTrackSize.y) w_cy = mmi.ptMaxTrackSize.y;
            if (w_cx < mmi.ptMinTrackSize.x) w_cx = mmi.ptMinTrackSize.x;
            if (w_cy < mmi.ptMinTrackSize.y) w_cy = mmi.ptMinTrackSize.y;
        }
        {
            int rx = cs.x, ry = cs.y;
            if (tt_is_child_style(style)) {
                if (tt_window *pw = tt_window_get(parent); pw && (pw->exstyle & 0x00400000u /* WS_EX_LAYOUTRTL */))
                    rx = (pw->client.right - pw->client.left) - rx - w_cx;
            }
            LONG rr = (LONG)std::clamp<int64_t>((int64_t)rx + (int64_t)w_cx, INT32_MIN, INT32_MAX);
            LONG rb = (LONG)std::clamp<int64_t>((int64_t)ry + (int64_t)w_cy, INT32_MIN, INT32_MAX);
            w->rect = (RECT){ rx, ry, rr, rb };
            w->normal_rect = w->rect;
            update_client(w);
            if (!w->parent && !tt_is_child(w) && !w->message_only && (w->dpi_ctx & 0xfu) == 2u)
                w->last_dpi = (uint16_t)monitor_dpi_pub(window_monitor(w));
        }
        /* A refused creation destroys the window as Windows does (review F2: before, the handle was only freed;
         * children created in WM_CREATE, hot keys, properties and scroll state outlived it, and a reused handle
         * adopted the orphans) and gives the handle back (bug: the slot stayed taken; 16384 refused creations
         * and CreateWindow failed for good). */
        /* the create structure's strings in the procedure's kind (bug: the creating API's) */
        auto create_msg = [&](UINT m) { tt::KernelCallback kernel; return call_wndproc_from(w, m, 0, (LPARAM)&cs, unicode, MAP_CALL); };
        if (!create_msg(WM_NCCREATE)) {
            TT_TRACE("WM_NCCREATE returned FALSE\n");
            w->in_create = false;
            end_create();
            destroy_window(w, DESTROY_NCCREATE_FAILED);
            return NULL;
        }
        tt_imm_window_created(w);
        update_client(w, true);
        if (!tt_is_child(w) && !w->message_only) tt_set_last_error(0);   /* as Windows (oracle): a top-level window past WM_NCCREATE clears the error, also when WM_CREATE fails */
        if (create_msg(WM_CREATE) == -1) { w->in_create = false; end_create(); destroy_window(w, DESTROY_CREATE_FAILED); return NULL; }
    }
    w->in_create = false;
    end_create();
    if (w->destroyed) return NULL;
    bool is_menu   = !wcscmp_ci(cls->name, (const WCHAR *)u"#32768");
    bool is_tip    = !wcscmp_ci(cls->name, (const WCHAR *)u"tooltips_class32");
    bool is_shadow = is_owned_shadow_popup(w);
    bool is_flyout = !is_shadow && is_owned_borderless_popup(w);
    if (!tt_is_child(w) && !w->message_only && (is_menu || is_tip || is_shadow || is_flyout)) {
        /* a menu, tooltip, owned click-through shadow popup, or owned borderless flyout/dropdown:
         * an xdg_popup of its owner's surface (menus grab the input; shadows: a subsurface), else drawn into the owner's
         * surface for menus/tooltips (TITANIA_XDG_POPUP=0 forces that). Menus and flyouts require
         * a visible owner so hidden-owner tray menus keep the layer-shell/toplevel fallback;
         * tooltips and shadow popups may be created or shown before their owner maps, or inside its WM_CREATE. */
        bool allow_popup = xdg_popup_allowed();
        tt_window *o = (w->owner && tt_window_get(w->owner)) ? tt_window_get(tt_GetAncestor(w->owner, 2 /* GA_ROOT */)) : NULL;
        struct tt_wl_window *owl = (o && o != w) ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : NULL;
        if (o && o != w && allow_popup &&
            ((is_tip || is_shadow) ? (owl || (o->in_create && !o->message_only && tt_wl_available())) : (o->visible && owl))) {
            w->wl_popup = true;
            if (owl) {
                struct tt_wl_window *pwl = tt_wl_create_popup(w, owl, is_menu, is_tip, is_shadow);
                __atomic_store_n(&w->wl, pwl, __ATOMIC_RELEASE);
                if (pwl) tt_layered_compose(w);
            }
        } else if (is_tip && !w->owner && allow_popup && tt_wl_available()) {
            w->wl_popup = true;
        } else if (o && !is_shadow && !is_flyout) {
            w->overlay = o->visible;
        }
    }
    if (!w->wl && !tt_is_child(w) && !w->message_only && !w->overlay && !w->wl_popup) {
        struct tt_wl_window *wl = tt_wl_available() ? tt_wl_create_toplevel(w) : NULL;
        __atomic_store_n(&w->wl, wl, __ATOMIC_RELEASE);
        if (wl) {
            tt_layered_compose(w);   /* what WM_CREATE set: layered attributes, a region, a sheet of glass */
            tt_devnotify_ensure_watcher();
            /* Bind any owned wl_popup windows (tooltips/shadows) created (and possibly shown) during WM_CREATE. */
            std::vector<HWND> pending_popups;
            pthread_mutex_lock(&win_lock);
            for (tt_window *c = win_first; c; c = c->lnext) {
                if (__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) || c == w ||
                    !c->wl_popup || __atomic_load_n(&c->wl, __ATOMIC_ACQUIRE) || c->wl_parked || !c->owner) continue;
                tt_window *r = tt_window_get(c->owner), *hare = r;
                while (r && r->parent) {
                    r = tt_window_get(r->parent);
                    if (hare && hare->parent) hare = tt_window_get(hare->parent);
                    if (hare && hare->parent) hare = tt_window_get(hare->parent);
                    if (r && r == hare) break;
                }
                if (r == w && tt::try_vec_grow(pending_popups, pending_popups.size() + 1u)) pending_popups.push_back(c->hwnd);
            }
            pthread_mutex_unlock(&win_lock);
            for (HWND ch : pending_popups) {
                if (w->destroyed || __atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) != wl) break;
                tt_window *c = tt_window_get(ch);
                if (!c || c->destroyed || !c->wl_popup || __atomic_load_n(&c->wl, __ATOMIC_ACQUIRE) || c->wl_parked) continue;
                bool cm = c->cls && !wcscmp_ci(c->cls->name, (const WCHAR *)u"#32768");
                bool ct = c->cls && !wcscmp_ci(c->cls->name, (const WCHAR *)u"tooltips_class32");
                struct tt_wl_window *pwl = tt_wl_create_popup(c, wl, cm, ct, is_owned_shadow_popup(c));
                __atomic_store_n(&c->wl, pwl, __ATOMIC_RELEASE);
                if (pwl) {
                    tt_layered_compose(c);
                    if (c->visible) {
                        sync_backend(c);
                        tt_wlhints_before_show(c);
                        tt_wl_show(pwl, true);
                    }
                }
            }
        }
    }
    window_event(EVENT_OBJECT_CREATE_, w);   /* after WM_CREATE, before the size messages and before it is shown (Windows' order) */
    if (w->style & (WS_CHILD | WS_POPUP)) send_create_size(w, false);
    else w->need_size = true;
    if (w->destroyed) return NULL;
    if ((w->style & WS_MINIMIZE) || (style & WS_MINIMIZE)) {
        w->style &= ~WS_MINIMIZE;
        apply_create_minmax(w, SW_MINIMIZE);
        if (!tt_window_get(w->hwnd) || w->destroyed) return NULL;
    } else if ((w->style & WS_MAXIMIZE) || (style & WS_MAXIMIZE)) {
        w->style &= ~WS_MAXIMIZE;
        apply_create_minmax(w, SW_SHOWMAXIMIZED);
        if (!tt_window_get(w->hwnd) || w->destroyed) return NULL;
    }
    if (tt_is_child_style(style) && parent && !tt_window_get(parent) && tt_xwin_owner(parent, NULL)) {   /* created into another process's window */
        xcall(parent, XC_CHILD_ADD, (uint64_t)(uintptr_t)w->hwnd, 0, 0, 0, NULL, false);
        if (pid_t pp = tt_xwin_owner(parent, NULL)) xwatch_parent(pp);   /* its process may end without destroying it */
        embed_sync(w);
    }
    if (tt_is_child(w) && !(w->exstyle & 0x00000004u /* WS_EX_NOPARENTNOTIFY */) && any_window(w->parent)) {   /* (the other process finds its child then) */
        send_notify(w->parent, 0x0210 /* WM_PARENTNOTIFY */, (WPARAM)(WM_CREATE | ((DWORD)(WORD)w->id << 16)), (LPARAM)w->hwnd);
        if (w->destroyed) return NULL;
    }
    if (__builtin_expect(tt_debug, 0)) trace_create_window_ok(w->hwnd, cls->name, style, cx, cy);
    if ((style & WS_VISIBLE) && !w->visible) {
        w->style &= ~WS_VISIBLE;
        show_window(w->hwnd, 5 /* SW_SHOW */, false, nullptr, true);
    }
    else if (w->wl && w->visible && !w->wl_parked) {
        /* Shown during WM_CREATE before w->wl existed: sync fullscreen/maximized state and map once. */
        bool sized = sync_backend(w);
        if (!w->destroyed && w->wl && w->visible && !w->wl_parked) {
            if (w->maximized && !w->fullscreen && !w->minimized) tt_wl_set_maximized(w->wl, true);
            if (w->minimized) tt_wl_set_minimized(w->wl);
            tt_wlhints_before_show(w);
            tt_wl_show(w->wl, true);
        }
        if (sized && !w->destroyed) send_size_move(w);
    }
    if (!w->destroyed && (w->exstyle & 0x40u /* WS_EX_MDICHILD */) && w->visible && w->parent)
        tt_mdi_child_created(w->parent, w->hwnd);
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
    if (!w->wl) __atomic_store_n(&w->wl, tt_wl_create_popup(w, owl, false, true), __ATOMIC_RELEASE);
    else tt_wl_set_popup_parent(w->wl, owl);
}

/* on screen: the window and every ancestor it is a child of are visible (IsWindowVisible),
 * and no ancestor is minimized (a minimized window itself still paints its icon/frame).
 * When allow_no_redraw is true, WM_SETREDRAW FALSE (no_redraw) keeps invalidations. */
static bool tree_paintable(const tt_window *w, bool allow_no_redraw)
{
    for (int d = 0; w && d < 64; d++) {
        bool vis_style = (w->style & WS_VISIBLE) != 0 || (allow_no_redraw && w->no_redraw);
        if (!w->visible || !vis_style || (d > 0 && w->minimized) || (!allow_no_redraw && w->no_redraw) || w->message_only)
            return false;
        if (!w->parent) return true;
        const tt_window *p = tt_window_get(w->parent);
        if (!p) return tt_xembed_parent_shown(w->hwnd) != 0;
        w = p;
    }
    return w == nullptr || (w->visible && !w->minimized);
}
bool tt_user32::paintable_on_screen(const tt_window *w) { return tree_paintable(w, false); }
bool tt_user32::shown_on_screen(const tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (!w->visible || !(w->style & WS_VISIBLE) || w->no_redraw || w->message_only) return false;   /* under the message root: never visible */
        if (!w->parent) return true;
        const tt_window *p = tt_window_get(w->parent);
        if (!p) return tt_xembed_parent_shown(w->hwnd) != 0;   /* (locks may be held: what its process said last) */
        w = p;
    }
    return w == nullptr || w->visible;
}
/* whether w's parent is on screen, as shown_on_screen; another process's too (bug: "no" for it, so an embedded browser's
 * window was shown without WM_WINDOWPOSCHANGED, update region and WM_PAINT). What its process said last comes a moment
 * late: "hidden" may be over, so it is asked then */
bool tt_user32::parent_shown(const tt_window *w)
{
    if (const tt_window *p = tt_window_get(w->parent)) return shown_on_screen(p);
    tt_xwin_info xi;
    return tt_xembed_parent_shown(w->hwnd) > 0 || (foreign(w->parent, &xi) && xi.visible);
}
/* the size of the client area of w's parent, also of another process's (0 x 0: none) */
SIZE tt_user32::parent_client_size(const tt_window *w)
{
    if (const tt_window *p = tt_window_get(w->parent)) return { client_w(p), client_h(p) };
    tt_xwin_info xi;
    if (foreign(w->parent, &xi)) return { xi.client.right - xi.client.left, xi.client.bottom - xi.client.top };
    return { 0, 0 };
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
int tt_user32::client_w(const tt_window *w) { RECT c = tt_rect_load(&w->client); return c.right - c.left; }
int tt_user32::client_h(const tt_window *w) { RECT c = tt_rect_load(&w->client); return c.bottom - c.top; }
static RECT visible_client_bounds(const tt_window *w)
{
    if (client_w(w) <= 0 || client_h(w) <= 0) return (RECT){ 0, 0, 0, 0 };
    const tt_window *base = w;
    LONG shift_x = 0, shift_y = 0;
    for (int d = 0; d < 64 && tt_is_child(base) && base->parent && base->cls && (base->cls->style & 0x80 /* CS_PARENTDC */); d++) {
        const tt_window *p = tt_window_get(base->parent);
        if (!p || p->destroyed) break;
        RECT br = tt_rect_load(&base->rect), bc = tt_rect_load(&base->client);
        shift_x += br.left + bc.left;
        shift_y += br.top + bc.top;
        base = p;
    }
    RECT vis = { -shift_x, -shift_y, client_w(base) - shift_x, client_h(base) - shift_y };
    if (vis.right <= vis.left || vis.bottom <= vis.top) return (RECT){ 0, 0, 0, 0 };
    RECT br0 = tt_rect_load(&base->rect), bc0 = tt_rect_load(&base->client);
    LONG ox = br0.left + bc0.left + shift_x, oy = br0.top + bc0.top + shift_y;
    const tt_window *cur = base;
    for (int d = 0; d < 64 && tt_is_child(cur) && cur->parent; d++) {
        const tt_window *p = tt_window_get(cur->parent);
        if (!p || p->destroyed) break;
        LONG pl = -ox, pt = -oy, pr = client_w(p) - ox, pb = client_h(p) - oy;
        if (pl > vis.left) vis.left = pl;
        if (pt > vis.top) vis.top = pt;
        if (pr < vis.right) vis.right = pr;
        if (pb < vis.bottom) vis.bottom = pb;
        if (vis.right <= vis.left || vis.bottom <= vis.top) return (RECT){ 0, 0, 0, 0 };
        RECT pr0 = tt_rect_load(&p->rect), pc0 = tt_rect_load(&p->client);
        ox += pr0.left + pc0.left;
        oy += pr0.top + pc0.top;
        cur = p;
    }
    return vis;
}
bool tt_user32::upd_has_client_dirty(const tt_window *w)
{
    if (!w->update || !pixman_region32_not_empty(w->update)) return false;
    RECT vis = visible_client_bounds(w);
    if (vis.right <= vis.left || vis.bottom <= vis.top) return false;
    pixman_region32_t cl;
    pixman_region32_init_rect(&cl, vis.left, vis.top, (unsigned)(vis.right - vis.left), (unsigned)(vis.bottom - vis.top));
    pixman_region32_intersect(&cl, &cl, w->update);
    bool nonempty = pixman_region32_not_empty(&cl);
    pixman_region32_fini(&cl);
    return nonempty;
}
bool tt_user32::ancestor_needs_paint(const tt_window *w)
{
    for (const tt_window *p = w; tt_is_child(p) && p->parent; ) {
        p = tt_window_get(p->parent);
        if (!p) break;
        if (__atomic_load_n(&p->needs_paint, __ATOMIC_ACQUIRE)) return true;
    }
    return false;
}
struct SmallWinList {
    tt_window *buf[32];
    int n = 0;
    std::vector<tt_window *> extra;
    void push(tt_window *c) noexcept {
        if (n < 32) buf[n++] = c;
        else if (tt::try_vec_grow(extra, extra.size() + 1u)) extra.push_back(c);
    }
    template <typename Fn> void each(Fn &&fn) const {
        for (int i = 0; i < n; i++) fn(buf[i]);
        for (tt_window *c : extra) fn(c);
    }
};
static void collect_visible_children(tt_window *w, SmallWinList &out)
{
    if (!w || !w->first_child) return;
    pthread_mutex_lock(&win_lock);
    for (tt_window *c = w->first_child; c; c = c->next_sib)
        if (!c->destroyed && c->visible && tt_is_child(c) && c->parent == w->hwnd) out.push(c);
    pthread_mutex_unlock(&win_lock);
}
/* w has painted: windows of other threads below it, whose WM_PAINT waited for that (peek), may go on */
__attribute__((noinline, cold)) void tt_user32::wake_painters(tt_window *w, const tt_thread *painted, int)
{
    if (!w) return;
    std::vector<tt_window *> stack;
    std::unordered_set<tt_window *> seen;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(seen, 1u)) return;
    seen.insert(w);
    stack.push_back(w);
    while (!stack.empty()) {
        tt_window *cur = stack.back();
        stack.pop_back();
        SmallWinList kids;
        collect_visible_children(cur, kids);
        kids.each([&](tt_window *c) {
            if (seen.count(c)) return;
            if (c->thread != painted && __atomic_load_n(&c->needs_paint, __ATOMIC_ACQUIRE)) upd_changed(c);   /* (its hint may be used up) */
            if (tt::try_vec_grow(stack, stack.size() + 1u) && tt::try_hash_insert_probe(seen, 1u)) {
                seen.insert(c);
                stack.push_back(c);
            }
        });
    }
}
/* needs_paint follows the region; the queue's hint makes peek() look for WM_PAINT */
void tt_user32::upd_changed(tt_window *w)
{
    bool need = upd_has_client_dirty(w) || w->internal_paint || w->ncpaint_dirty;
    bool was = w->needs_paint;
    __atomic_store_n(&w->needs_paint, need, __ATOMIC_RELEASE);
    if (!need) __atomic_store_n(&w->erase_pending, false, __ATOMIC_RELEASE);
    if (w->thread) {
        if (need) {
            queue_ref ref(w->thread);
            struct tt_msgq *q = ref.q;
            if (q != &dead_queue) {
                paint_dirty_set(q, w, true);
                __atomic_store_n(&q->paint_hint, 1, __ATOMIC_RELEASE);
                if (!was || w->visible) __atomic_or_fetch(&q->changed, (uint32_t)QS_PAINT_, __ATOMIC_RELEASE);
                /* a child of another thread: the caller wakes only the thread of the window it invalidated */
                if (__builtin_expect(__atomic_load_n(&implicit_attach_count, __ATOMIC_RELAXED) != 0, 0)) tt_thread_wake(w->thread);
            }
        } else if (was) {
            {
                queue_ref ref(w->thread);
                struct tt_msgq *q = ref.q;
                if (q != &dead_queue) paint_dirty_set(q, w, false);
            }
            if (__builtin_expect(__atomic_load_n(&implicit_attach_count, __ATOMIC_RELAXED) != 0, 0)) wake_painters(w, w->thread);
        }
    }
}
/* add a region (client coordinates, NULL: the whole client area) to the update region */
static void upd_add(tt_window *w, const pixman_region32_t *r, bool erase)
{
    if (w->destroying || w->destroyed) return;
    RECT vis = visible_client_bounds(w);
    const bool has_vis = vis.right > vis.left && vis.bottom > vis.top;
    auto clip_erase_region = [&](pixman_region32_t *reg) {
        if (!(w->style & 0x02000000u /* WS_CLIPCHILDREN */) || !w->first_child) return;
        const pixman_box32_t *ext = pixman_region32_extents(reg);
        if (ext->x1 >= ext->x2 || ext->y1 >= ext->y2) return;
        RECT hits[16]; int nh = 0; std::vector<RECT> extra;
        pthread_mutex_lock(&win_lock);
        for (tt_window *k = w->first_child; k; k = k->next_sib) {
            if (k->destroyed || !k->visible || !tt_is_child(k) || k->parent != w->hwnd) continue;
            RECT krc = tt_rect_load(&k->rect);
            if (krc.right <= krc.left || krc.bottom <= krc.top) continue;
            if (krc.right <= ext->x1 || krc.left >= ext->x2 || krc.bottom <= ext->y1 || krc.top >= ext->y2) continue;
            if (nh < 16) hits[nh++] = krc;
            else if (tt::try_vec_grow(extra, extra.size() + 1u)) extra.push_back(krc);
        }
        pthread_mutex_unlock(&win_lock);
        auto sub_one = [&](const RECT &krc) {
            pixman_region32_t kr;
            pixman_region32_init_rect(&kr, krc.left, krc.top, (unsigned)(krc.right - krc.left), (unsigned)(krc.bottom - krc.top));
            pixman_region32_subtract(reg, reg, &kr);
            pixman_region32_fini(&kr);
        };
        for (int i = 0; i < nh && pixman_region32_not_empty(reg); i++) sub_one(hits[i]);
        for (const RECT &krc : extra) { if (!pixman_region32_not_empty(reg)) break; sub_one(krc); }
    };
    if (!r) {
        w->update_full = true;
        if (has_vis) {
            if (!w->update) {
                w->update = new (std::nothrow) pixman_region32_t;
                if (!w->update) return;
                pixman_region32_init_rect(w->update, vis.left, vis.top, (unsigned)(vis.right - vis.left), (unsigned)(vis.bottom - vis.top));
            } else if (!pixman_region32_not_empty(w->update)) {
                pixman_region32_fini(w->update);
                pixman_region32_init_rect(w->update, vis.left, vis.top, (unsigned)(vis.right - vis.left), (unsigned)(vis.bottom - vis.top));
            } else {
                pixman_region32_t c;
                pixman_region32_init_rect(&c, vis.left, vis.top, (unsigned)(vis.right - vis.left), (unsigned)(vis.bottom - vis.top));
                pixman_region32_union(w->update, w->update, &c);
                pixman_region32_fini(&c);
            }
            if (erase) {
                if (!(w->style & 0x02000000u /* WS_CLIPCHILDREN */) || !w->first_child) {
                    __atomic_store_n(&w->erase_pending, true, __ATOMIC_RELEASE);
                } else {
                    pixman_region32_t c;
                    pixman_region32_init_rect(&c, vis.left, vis.top, (unsigned)(vis.right - vis.left), (unsigned)(vis.bottom - vis.top));
                    clip_erase_region(&c);
                    if (pixman_region32_not_empty(&c)) __atomic_store_n(&w->erase_pending, true, __ATOMIC_RELEASE);
                    pixman_region32_fini(&c);
                }
            }
        }
        upd_changed(w);
        return;
    }
    if (!w->update) {
        w->update = new (std::nothrow) pixman_region32_t;
        if (!w->update) return;
        pixman_region32_init(w->update);
    }
    pixman_region32_t c;
    if (has_vis)
        pixman_region32_init_rect(&c, vis.left, vis.top, (unsigned)(vis.right - vis.left), (unsigned)(vis.bottom - vis.top));
    else
        pixman_region32_init(&c);
    if (tt_is_child(w)) {
        pixman_region32_intersect(&c, &c, (pixman_region32_t *)r);
        if (pixman_region32_not_empty(&c)) {
            pixman_region32_union(w->update, w->update, &c);
            if (erase) {
                clip_erase_region(&c);
                if (pixman_region32_not_empty(&c)) __atomic_store_n(&w->erase_pending, true, __ATOMIC_RELEASE);
            }
        }
    } else {
        pixman_region32_union(w->update, w->update, (pixman_region32_t *)r);
        if (erase && pixman_region32_not_empty(&c)) {
            pixman_region32_intersect(&c, &c, (pixman_region32_t *)r);
            clip_erase_region(&c);
            if (pixman_region32_not_empty(&c)) __atomic_store_n(&w->erase_pending, true, __ATOMIC_RELEASE);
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
    if (!w || !w->first_child) return kids;
    pthread_mutex_lock(&win_lock);
    for (tt_window *c = w->first_child; c; c = c->next_sib)
        if (!c->destroyed && c->visible && tt_is_child(c) && c->parent == w->hwnd) {
            if (tt::try_vec_grow(kids, kids.size() + 1u)) kids.push_back(c);
        }
    pthread_mutex_unlock(&win_lock);
    return kids;
}
/* RedrawWindow's invalidation and validation for one window and, as the flags and WS_CLIPCHILDREN say,
 * its children. rgn: client coordinates (it may reach into the frame), NULL: the whole window. */
static void redraw_rgn(tt_window *root, const pixman_region32_t *root_rgn, UINT root_f)
{
    struct RedrawItem {
        tt_window *w;
        pixman_region32_t rgn;
        bool has_rgn;
        UINT f;
    };
    if (!root || root->destroying || root->destroyed) return;
    std::vector<RedrawItem> stack;
    std::unordered_set<tt_window *> seen;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(seen, 1u)) return;
    seen.insert(root);
    RedrawItem first{};
    first.w = root;
    first.has_rgn = (root_rgn != nullptr);
    first.f = root_f;
    if (root_rgn) {
        pixman_region32_init(&first.rgn);
        pixman_region32_copy(&first.rgn, (pixman_region32_t *)root_rgn);
    }
    stack.push_back(first);
    while (!stack.empty()) {
        RedrawItem cur = stack.back();
        stack.pop_back();
        tt_window *w = cur.w;
        const pixman_region32_t *rgn = cur.has_rgn ? &cur.rgn : nullptr;
        UINT f = cur.f;
        if (!w || w->destroying || w->destroyed) {
            if (cur.has_rgn) pixman_region32_fini(&cur.rgn);
            continue;
        }
        /* Win11 26100 (sweep147 paint): hidden windows and descendants of hidden/minimized parents get no update region
         * (preserve explicit dirty rects on hidden unredirected ULW windows per test_arc_ulw_paint_1440,
         * and across WM_SETREDRAW FALSE / on minimized windows themselves). */
        if ((f & RDW_INVALIDATE_) && !(f & RDW_INTERNALPAINT_) && !tree_paintable(w, true) &&
            !tt_window_is_unredirected_layered(w)) {
            if (cur.has_rgn) pixman_region32_fini(&cur.rgn);
            continue;
        }
        RECT wr = tt_rect_load(&w->rect), wc = tt_rect_load(&w->client);
        int ww = wr.right - wr.left, wh = wr.bottom - wr.top;
        /* the window rectangle in client coordinates: only needed when rgn != nullptr */
        pixman_region32_t win = {};
        if (rgn) {
            pixman_region32_init_rect(&win, -wc.left, -wc.top, (unsigned)std::max(0, ww), (unsigned)std::max(0, wh));
            pixman_region32_intersect(&win, &win, (pixman_region32_t *)rgn);
        }
        if (f & RDW_INVALIDATE_) {
            if (f & RDW_FRAME_) __atomic_store_n(&w->needs_ncpaint, true, __ATOMIC_RELEASE);
            if (f & RDW_INTERNALPAINT_) {
                __atomic_store_n(&w->internal_paint, true, __ATOMIC_RELEASE);
                if (f & RDW_ERASE_) __atomic_store_n(&w->erase_pending, true, __ATOMIC_RELEASE);
            }
            upd_add(w, rgn, f & RDW_ERASE_);
            if ((f & RDW_FRAME_) && !upd_has_client_dirty(w) && !w->internal_paint &&
                ww > 0 && wh > 0 &&
                (!rgn || pixman_region32_not_empty(&win))) {
                __atomic_store_n(&w->ncpaint_dirty, true, __ATOMIC_RELEASE);
                upd_changed(w);
            }
        } else if (f & RDW_VALIDATE_) {
            if (f & RDW_NOFRAME_) { __atomic_store_n(&w->needs_ncpaint, false, __ATOMIC_RELEASE); __atomic_store_n(&w->ncpaint_dirty, false, __ATOMIC_RELEASE); }
            if (f & RDW_NOINTERNALPAINT_) __atomic_store_n(&w->internal_paint, false, __ATOMIC_RELEASE);
            if (f & RDW_NOERASE_) __atomic_store_n(&w->erase_pending, false, __ATOMIC_RELEASE);
            upd_sub(w, rgn);
            if (!upd_has_client_dirty(w)) { if (!rgn) __atomic_store_n(&w->ncpaint_dirty, false, __ATOMIC_RELEASE); upd_changed(w); }
        } else {
            if (f & RDW_INTERNALPAINT_) __atomic_store_n(&w->internal_paint, true, __ATOMIC_RELEASE);
            if (f & RDW_NOINTERNALPAINT_) __atomic_store_n(&w->internal_paint, false, __ATOMIC_RELEASE);
            upd_changed(w);
        }
        bool children = (f & RDW_ALLCHILDREN_) || (!(f & RDW_NOCHILDREN_) && !(w->style & 0x02000000 /* WS_CLIPCHILDREN */));
        if (children && (f & (RDW_INVALIDATE_ | RDW_VALIDATE_)) && w->first_child) {
            pixman_region32_t cl = {};
            if (!rgn) pixman_region32_init_rect(&cl, 0, 0, (unsigned)std::max(0, wc.right - wc.left), (unsigned)std::max(0, wc.bottom - wc.top));
            pixman_region32_t *src = rgn ? &win : &cl;
            const pixman_box32_t *ext = pixman_region32_extents(src);
            if (ext->x1 < ext->x2 && ext->y1 < ext->y2) {
                tt_window *hits[16]; int nh = 0; std::vector<tt_window *> extra;
                pthread_mutex_lock(&win_lock);
                for (tt_window *c = w->first_child; c; c = c->next_sib) {
                    if (c->destroyed || !c->visible || !tt_is_child(c) || c->parent != w->hwnd) continue;
                    RECT crc = tt_rect_load(&c->rect);
                    if (crc.right <= crc.left || crc.bottom <= crc.top) continue;
                    if (crc.right <= ext->x1 || crc.left >= ext->x2 || crc.bottom <= ext->y1 || crc.top >= ext->y2) continue;
                    if (nh < 16) hits[nh++] = c;
                    else if (tt::try_vec_grow(extra, extra.size() + 1u)) extra.push_back(c);
                }
                pthread_mutex_unlock(&win_lock);
                auto enqueue_child = [&](tt_window *c) {
                    if (seen.count(c)) return;
                    if ((f & RDW_INVALIDATE_) && tt_window_is_unredirected_layered(c)) return;
                    bool is_pdc = c->cls && (c->cls->style & 0x80 /* CS_PARENTDC */);
                    RECT crc = tt_rect_load(&c->rect), ccl = tt_rect_load(&c->client);
                    pixman_region32_t k;
                    pixman_region32_init_rect(&k, crc.left, crc.top, (unsigned)std::max(0L, (long)(crc.right - crc.left)), (unsigned)std::max(0L, (long)(crc.bottom - crc.top)));
                    pixman_region32_intersect(&k, &k, src);
                    if (pixman_region32_not_empty(&k) && tt::try_vec_grow(stack, stack.size() + 1u)) {
                        if (is_pdc) pixman_region32_copy(&k, src);
                        pixman_region32_translate(&k, -(crc.left + ccl.left), -(crc.top + ccl.top));
                        UINT cf = (f & RDW_INVALIDATE_) ? (f | RDW_FRAME_ | RDW_ERASE_) : (f & ~(UINT)(RDW_NOFRAME_ | RDW_NOERASE_));
                        if (tt::try_hash_insert_probe(seen, 1u)) {
                            seen.insert(c);
                            stack.push_back({ c, k, true, cf });
                        } else {
                            pixman_region32_fini(&k);
                        }
                    } else {
                        pixman_region32_fini(&k);
                    }
                };
                for (size_t i = extra.size(); i-- > 0; ) enqueue_child(extra[i]);
                for (int i = nh; i-- > 0; ) enqueue_child(hits[i]);
            }
            if (!rgn) pixman_region32_fini(&cl);
        } else if (children && (f & (RDW_INTERNALPAINT_ | RDW_NOINTERNALPAINT_))) {
            SmallWinList kids;
            collect_visible_children(w, kids);
            std::vector<tt_window *> tmp;
            kids.each([&](tt_window *c) {
                if (tt::try_vec_grow(tmp, tmp.size() + 1u)) tmp.push_back(c);
            });
            for (size_t i = tmp.size(); i-- > 0; ) {
                tt_window *c = tmp[i];
                if (seen.count(c)) continue;
                if ((f & RDW_INTERNALPAINT_) && tt_window_is_unredirected_layered(c)) continue;
                if (tt::try_vec_grow(stack, stack.size() + 1u) && tt::try_hash_insert_probe(seen, 1u)) {
                    seen.insert(c);
                    RedrawItem item{};
                    item.w = c;
                    item.has_rgn = false;
                    item.f = f;
                    stack.push_back(item);
                }
            }
        }
        if (rgn) pixman_region32_fini(&win);
        if (cur.has_rgn) pixman_region32_fini(&cur.rgn);
    }
}
void tt_user32::redraw_locked(tt_window *w, const pixman_region32_t *rgn, UINT f)
{
    pthread_mutex_lock(&upd_lock);
    redraw_rgn(w, rgn, f);
    pthread_mutex_unlock(&upd_lock);
    if (w->thread && (!tt_thread_has_teb() || w->thread != tt_current() ||
                      __builtin_expect(__atomic_load_n(&w->thread->msg_wake_fd1, __ATOMIC_RELAXED) != 0, 0)))
        tt_thread_wake(w->thread);
}
/* invalidate the whole window as InvalidateRect(w, NULL, TRUE) does (children without WS_CLIPCHILDREN) */
void tt_user32::mark_needs_paint(tt_window *w) { redraw_locked(w, nullptr, RDW_INVALIDATE_ | RDW_ERASE_); }
/* the window and all its children paint again, frames included (a page shown) */
void tt_user32::redraw_tree(tt_window *root)
{
    if (!root) return;
    redraw_locked(root, nullptr, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_FRAME_ | RDW_ALLCHILDREN_);
}
/* a child's old place (a rectangle in its parent's client coordinates) shows the parent again, and
 * the siblings that were under it */
void tt_user32::redraw_parent_area(tt_window *child, RECT r)
{
    tt_window *p = (tt_is_child(child)) ? tt_window_get(child->parent) : nullptr;
    if (!p || p->destroying || p->destroyed || !shown_on_screen(p) || tt_window_is_unredirected_layered(p) || r.right <= r.left || r.bottom <= r.top) return;
    RECT pvis = visible_client_bounds(p);
    if (pvis.right <= pvis.left || pvis.bottom <= pvis.top) return;
    pixman_region32_t g; pixman_region32_init_rect(&g, r.left, r.top, (unsigned)(r.right - r.left), (unsigned)(r.bottom - r.top));
    redraw_locked(p, &g, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_ALLCHILDREN_);
    pixman_region32_fini(&g);
}
void tt_user32::redraw_parent_on_child_resize(tt_window *child, const RECT &old_r)
{
    tt_window *p = (tt_is_child(child)) ? tt_window_get(child->parent) : nullptr;
    if (!p || p->destroying || p->destroyed || !shown_on_screen(p) || tt_window_is_unredirected_layered(p)) return;
    RECT pvis = visible_client_bounds(p);
    if (pvis.right <= pvis.left || pvis.bottom <= pvis.top) return;
    pixman_region32_t old_g, new_g, unc;
    if (old_r.right > old_r.left && old_r.bottom > old_r.top)
        pixman_region32_init_rect(&old_g, old_r.left, old_r.top, (unsigned)(old_r.right - old_r.left), (unsigned)(old_r.bottom - old_r.top));
    else pixman_region32_init(&old_g);
    if (child->rect.right > child->rect.left && child->rect.bottom > child->rect.top)
        pixman_region32_init_rect(&new_g, child->rect.left, child->rect.top, (unsigned)(child->rect.right - child->rect.left), (unsigned)(child->rect.bottom - child->rect.top));
    else pixman_region32_init(&new_g);
    pixman_region32_init(&unc);
    pixman_region32_subtract(&unc, &old_g, &new_g);
    if (pixman_region32_not_empty(&unc))
        redraw_locked(p, &unc, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_ALLCHILDREN_);
    if (!(p->style & 0x02000000u /* WS_CLIPCHILDREN */) && pixman_region32_not_empty(&new_g))
        redraw_locked(p, &new_g, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_NOCHILDREN_);
    pixman_region32_fini(&old_g); pixman_region32_fini(&new_g); pixman_region32_fini(&unc);
}
static void clip_update_locked(tt_window *root)
{
    if (!root) return;
    std::vector<tt_window *> stack;
    std::unordered_set<tt_window *> seen;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(seen, 1u)) return;
    seen.insert(root);
    stack.push_back(root);
    while (!stack.empty()) {
        tt_window *w = stack.back();
        stack.pop_back();
        if (w->update && pixman_region32_not_empty(w->update)) {
            RECT vis = visible_client_bounds(w);
            if (vis.right <= vis.left || vis.bottom <= vis.top) {
                pixman_region32_clear(w->update);
            } else {
                pixman_region32_t c;
                pixman_region32_init_rect(&c, vis.left, vis.top, (unsigned)(vis.right - vis.left), (unsigned)(vis.bottom - vis.top));
                pixman_region32_intersect(w->update, w->update, &c);
                pixman_region32_fini(&c);
            }
            upd_changed(w);
        }
        SmallWinList kids;
        collect_visible_children(w, kids);
        kids.each([&](tt_window *c) {
            if (seen.count(c)) return;
            if (tt::try_vec_grow(stack, stack.size() + 1u) && tt::try_hash_insert_probe(seen, 1u)) {
                seen.insert(c);
                stack.push_back(c);
            }
        });
    }
}
void tt_user32::clip_update_tree(tt_window *w)
{
    if (!w) return;
    pthread_mutex_lock(&upd_lock);
    clip_update_locked(w);
    pthread_mutex_unlock(&upd_lock);
}
void tt_user32::propagate_child_move_update(tt_window *w, const RECT &old_rect, bool z_changed)
{
    tt_window *p = (w && tt_is_child(w)) ? tt_window_get(w->parent) : nullptr;
    if (!p || p->destroying || p->destroyed || !shown_on_screen(p)) return;
    RECT pvis = visible_client_bounds(p);
    if (pvis.right <= pvis.left || pvis.bottom <= pvis.top) return;
    bool is_composited = ((p->exstyle | w->exstyle) & 0x02000000u /* WS_EX_COMPOSITED */) != 0;
    RECT wr = tt_rect_load(&w->rect);
    bool rect_moved = memcmp(&old_rect, &wr, sizeof old_rect) != 0;
    if (!rect_moved && !(z_changed && is_composited)) return;
    RECT prc = tt_rect_load(&p->client);
    RECT pc = { 0, 0, prc.right - prc.left, prc.bottom - prc.top };
    auto clip_rect = [&](const RECT &r) -> RECT {
        RECT o = { std::max(r.left, pc.left), std::max(r.top, pc.top), std::min(r.right, pc.right), std::min(r.bottom, pc.bottom) };
        if (o.right <= o.left || o.bottom <= o.top) return { 0, 0, 0, 0 };
        return o;
    };
    RECT old_vis = clip_rect(old_rect), new_vis = clip_rect(wr);
    pthread_mutex_lock(&upd_lock);
    /* 1. Parent update region: WS_EX_COMPOSITED unions old_vis|new_vis (even under WS_CLIPCHILDREN);
     * non-composited uncovers old_vis \ new_vis (msg.c:9542). */
    {
        pixman_region32_t unc, nw;
        if (old_vis.right > old_vis.left && old_vis.bottom > old_vis.top)
            pixman_region32_init_rect(&unc, old_vis.left, old_vis.top, (unsigned)(old_vis.right - old_vis.left), (unsigned)(old_vis.bottom - old_vis.top));
        else
            pixman_region32_init(&unc);
        if (new_vis.right > new_vis.left && new_vis.bottom > new_vis.top)
            pixman_region32_init_rect(&nw, new_vis.left, new_vis.top, (unsigned)(new_vis.right - new_vis.left), (unsigned)(new_vis.bottom - new_vis.top));
        else
            pixman_region32_init(&nw);
        if (is_composited) {
            pixman_region32_union(&unc, &unc, &nw);
            if (pixman_region32_not_empty(&unc) && !tt_window_is_unredirected_layered(p)) upd_add(p, &unc, true);
        } else {
            pixman_region32_subtract(&unc, &unc, &nw);
            if (pixman_region32_not_empty(&unc) && !tt_window_is_unredirected_layered(p))
                redraw_rgn(p, &unc, RDW_INVALIDATE_ | RDW_ERASE_ | RDW_NOCHILDREN_);
        }
        pixman_region32_fini(&unc); pixman_region32_fini(&nw);
    }
    /* 2. Child update region: WS_EX_COMPOSITED invalidates child client clipped to parent client (msg.c:9603). */
    RECT wc = tt_rect_load(&w->client);
    if (is_composited && !tt_window_is_unredirected_layered(w)) {
        LONG cw = wc.right - wc.left, ch = wc.bottom - wc.top;
        LONG ox = wr.left + wc.left, oy = wr.top + wc.top;
        RECT cc = { std::max<LONG>(0, pc.left - ox), std::max<LONG>(0, pc.top - oy),
                    std::min<LONG>(cw, pc.right - ox), std::min<LONG>(ch, pc.bottom - oy) };
        if (cc.right > cc.left && cc.bottom > cc.top) {
            pixman_region32_t cr;
            pixman_region32_init_rect(&cr, cc.left, cc.top, (unsigned)(cc.right - cc.left), (unsigned)(cc.bottom - cc.top));
            upd_add(w, &cr, true);
            pixman_region32_fini(&cr);
        }
    }
    /* 3. Clip w's existing update region to new visible bounds and map it to parent & children. */
    clip_update_locked(w);
    if (w->update && pixman_region32_not_empty(w->update)) {
        if (!is_composited && !tt_window_is_unredirected_layered(p)) {
            pixman_region32_t pu;
            pixman_region32_init(&pu);
            pixman_region32_copy(&pu, w->update);
            pixman_region32_translate(&pu, wr.left + wc.left, wr.top + wc.top);
            upd_add(p, &pu, w->erase_pending);
            pixman_region32_fini(&pu);
        }
        SmallWinList kids;
        collect_visible_children(w, kids);
        kids.each([&](tt_window *c) {
            if (tt_window_is_unredirected_layered(c)) return;
            RECT crc = tt_rect_load(&c->rect), ccl = tt_rect_load(&c->client);
            pixman_region32_t cu;
            pixman_region32_init(&cu);
            pixman_region32_copy(&cu, w->update);
            pixman_region32_translate(&cu, -(crc.left + ccl.left), -(crc.top + ccl.top));
            upd_add(c, &cu, w->erase_pending);
            pixman_region32_fini(&cu);
        });
    }
    pthread_mutex_unlock(&upd_lock);
    if (p->thread) tt_thread_wake(p->thread);
    if (is_composited && w->thread && w->thread != p->thread) tt_thread_wake(w->thread);
}
void tt_user32::invalidate_resize_update(tt_window *w, LONG old_cw, LONG old_ch, bool erased_now, bool full_redraw)
{
    RECT wc = tt_rect_load(&w->client);
    LONG new_cw = wc.right - wc.left, new_ch = wc.bottom - wc.top;
    if (erased_now) {
        if (new_cw > 0 && new_ch > 0) {
            pixman_region32_t cr;
            pixman_region32_init_rect(&cr, 0, 0, (unsigned)new_cw, (unsigned)new_ch);
            pthread_mutex_lock(&upd_lock);
            upd_add(w, &cr, false);
            pthread_mutex_unlock(&upd_lock);
            pixman_region32_fini(&cr);
            if (w->thread) tt_thread_wake(w->thread);
        }
        return;
    }
    if (full_redraw) {
        mark_needs_paint(w);
        return;
    }
    /* Win11: without CS_HREDRAW/CS_VREDRAW, only newly exposed client strips are invalidated (msg.c:9874,5737). */
    pixman_region32_t nr, or_, diff;
    if (new_cw > 0 && new_ch > 0) pixman_region32_init_rect(&nr, 0, 0, (unsigned)new_cw, (unsigned)new_ch);
    else pixman_region32_init(&nr);
    if (old_cw > 0 && old_ch > 0) pixman_region32_init_rect(&or_, 0, 0, (unsigned)old_cw, (unsigned)old_ch);
    else pixman_region32_init(&or_);
    pixman_region32_init(&diff);
    pixman_region32_subtract(&diff, &nr, &or_);
    pthread_mutex_lock(&upd_lock);
    clip_update_locked(w);
    bool added = pixman_region32_not_empty(&diff);
    if (added) upd_add(w, &diff, true);
    pthread_mutex_unlock(&upd_lock);
    if (added && w->thread) tt_thread_wake(w->thread);
    pixman_region32_fini(&nr); pixman_region32_fini(&or_); pixman_region32_fini(&diff);
}
extern "C" int tt_scroll_window_update(HWND h, int dx, int dy, const RECT *moved, const RECT *clip, void *out_hrgn, RECT *out_rect, bool invalidate, bool erase)
{
    tt_window *w = tt_window_get(h);
    if (!w || !moved || !clip) return 1 /* NULLREGION */;
    pixman_region32_t all, dst, res, cl;
    if (moved->right > moved->left && moved->bottom > moved->top)
        pixman_region32_init_rect(&all, moved->left, moved->top, (unsigned)(moved->right - moved->left), (unsigned)(moved->bottom - moved->top));
    else
        pixman_region32_init(&all);
    if (clip->right > clip->left && clip->bottom > clip->top)
        pixman_region32_init_rect(&cl, clip->left, clip->top, (unsigned)(clip->right - clip->left), (unsigned)(clip->bottom - clip->top));
    else
        pixman_region32_init(&cl);
    pixman_region32_init(&dst);
    pixman_region32_copy(&dst, &all);
    pixman_region32_translate(&dst, dx, dy);
    pixman_region32_intersect(&dst, &dst, &cl);
    pixman_region32_init(&res);
    pixman_region32_subtract(&res, &all, &dst);

    pthread_mutex_lock(&upd_lock);
    if (invalidate && w->update && pixman_region32_not_empty(w->update)) {
        pixman_region32_t shifted, kept;
        pixman_region32_init(&shifted);
        pixman_region32_init(&kept);
        pixman_region32_intersect(&shifted, w->update, &all);
        pixman_region32_translate(&shifted, dx, dy);
        pixman_region32_intersect(&shifted, &shifted, &cl);
        pixman_region32_intersect(&kept, w->update, &cl);
        pixman_region32_union(&res, &res, &shifted);
        pixman_region32_union(&res, &res, &kept);
        pixman_region32_fini(&shifted);
        pixman_region32_fini(&kept);
    }
    if (invalidate && pixman_region32_not_empty(&res))
        redraw_rgn(w, &res, (UINT)RDW_INVALIDATE_ | (erase ? (UINT)RDW_ERASE_ : 0u));
    pthread_mutex_unlock(&upd_lock);
    if (invalidate && w->thread) tt_thread_wake(w->thread);

    int n = pixman_region32_n_rects(&res);
    int type = n == 0 ? 1 /* NULLREGION */ : n == 1 ? 2 /* SIMPLEREGION */ : 3 /* COMPLEXREGION */;
    if (out_hrgn) tt_gdi_region_set(out_hrgn, &res);
    if (out_rect) {
        if (n > 0) { pixman_box32_t *e = pixman_region32_extents(&res); *out_rect = { e->x1, e->y1, e->x2, e->y2 }; }
        else *out_rect = {};
    }
    pixman_region32_fini(&all); pixman_region32_fini(&dst); pixman_region32_fini(&res); pixman_region32_fini(&cl);
    return type;
}
bool tt_window_take_ncpaint(tt_window *w)
{
    pthread_mutex_lock(&upd_lock);
    bool take = w->needs_ncpaint;
    if (take) {
        __atomic_store_n(&w->needs_ncpaint, false, __ATOMIC_RELEASE);
        __atomic_store_n(&w->ncpaint_dirty, false, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&upd_lock);
    return take;
}
void tt_window_clear_erase(tt_window *w)
{
    pthread_mutex_lock(&upd_lock);
    __atomic_store_n(&w->erase_pending, false, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&upd_lock);
}
bool tt_window_take_update(tt_window *w, pixman_region32_t *out, bool *erase, bool *full_out)
{
    pthread_mutex_lock(&upd_lock);
    if (w->update) pixman_region32_copy(out, w->update); else pixman_region32_clear(out);
    *erase = w->erase_pending;
    if (full_out) *full_out = w->update_full;
    __atomic_store_n(&w->erase_pending, false, __ATOMIC_RELEASE);
    __atomic_store_n(&w->internal_paint, false, __ATOMIC_RELEASE);
    w->update_full = false;
    __atomic_store_n(&w->ncpaint_dirty, false, __ATOMIC_RELEASE);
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
    /* from the client area: it knows where another process's parent is (bug: the rectangle in that parent was taken as
     * the screen's; GetWindowDC and UpdateLayeredWindow drew nothing on an embedded child) */
    RECT r = tt_rect_load(&w->rect), c = tt_rect_load(&w->client);
    LONG x, y; client_origin(w, &x, &y);
    x -= c.left; y -= c.top;
    return { x, y, x + r.right - r.left, y + r.bottom - r.top };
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
    if (!parent || !parent->first_child) return;
    const pixman_box32_t *ext = pixman_region32_extents(r);
    if (ext->x1 >= ext->x2 || ext->y1 >= ext->y2) return;
    LONG pox = 0, poy = 0;
    client_origin(parent, &pox, &poy);
    RECT hits[32]; int nh = 0; std::vector<RECT> extra;
    pthread_mutex_lock(&win_lock);
    for (tt_window *s = parent->first_child; s; s = s->next_sib) {
        if (s == below || (below && s->zorder >= below->zorder)) break;
        if (s->destroyed || !s->visible || !tt_is_child(s) || s->parent != parent->hwnd) continue;
        RECT sr = tt_rect_load(&s->rect);
        if (sr.right <= sr.left || sr.bottom <= sr.top) continue;
        RECT scr = { pox + sr.left, poy + sr.top, pox + sr.right, poy + sr.bottom };
        if (scr.right <= ext->x1 || scr.left >= ext->x2 || scr.bottom <= ext->y1 || scr.top >= ext->y2) continue;
        if (nh < 32) hits[nh++] = scr;
        else if (tt::try_vec_grow(extra, extra.size() + 1u)) extra.push_back(scr);
    }
    pthread_mutex_unlock(&win_lock);
    for (int i = 0; i < nh && pixman_region32_not_empty(r); i++) sub_rect(r, hits[i]);
    for (const RECT &scr : extra) { if (!pixman_region32_not_empty(r)) break; sub_rect(r, scr); }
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
    tt::BoxVec<HWND> todo;
    if (!todo.v) return;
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
        if (r == o && tt::try_vec_grow(*todo.v, todo.v->size() + 1u)) todo.v->push_back(c->hwnd);
    }
    pthread_mutex_unlock(&win_lock);
    for (HWND h : *todo.v) tt_window_redraw_frame(h);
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
    if (!w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, WM_DESTROY, 0, 0);
    else send_message(h, WM_DESTROY, 0, 0);
    tt::BoxVec<HWND> kids;        /* (the walk does not survive program code) */
    if (kids.v) {
        pthread_mutex_lock(&win_lock);
        for (tt_window *c = w->first_child; c; c = c->next_sib)
            if (!c->destroyed && c->parent == h && tt::try_vec_grow(*kids.v, kids.v->size() + 1u)) kids.v->push_back(c->hwnd);
        pthread_mutex_unlock(&win_lock);
        for (HWND k : *kids.v) if (tt_window *c = tt_window_get(k); c && c->parent == h) send_destroy(c);
    }
}
/* Destroys h's children (unless owned_only) and owned windows. The walk runs without the lock while each destroy runs program
 * code, and a window may be created meanwhile (another thread, a WM_DESTROY handler) behind a node the walk
 * stands on: walk again until a pass destroys nothing (review F7). A child whose destruction a CBT hook vetoes
 * counts as nothing, so the passes end. */
static void destroy_children(HWND h, bool owned_only, bool destroy_owned = true,
                             std::vector<std::pair<tt_thread *, HWND>> **deferred_cross = nullptr,
                             tt::UnwindUndo *deferred_undo = nullptr)
{
    tt_thread *me = tt_ensure_thread();
    HWND desk = tt_GetDesktopWindow();
    /* Fast leaf check before heap-allocating cross_queued / BoxVec */
    {
        pthread_mutex_lock(&win_lock);
        bool any = false;
        if (!owned_only) {
            tt_window *pw = tt_window_get(h);
            if (pw && pw->first_child) any = true;
            else if (!foreign_zlists.empty() && foreign_zlists.find(h) != foreign_zlists.end()) any = true;
        }
        if (!any && destroy_owned && has_direct_owned_locked(h)) any = true;
        pthread_mutex_unlock(&win_lock);
        if (!any) return;
    }
    auto *cross_queued = new (std::nothrow) std::unordered_set<HWND>();
    tt::UnwindUndo cross_q_undo(cross_queued, [](void *p) { delete static_cast<std::unordered_set<HWND> *>(p); });
    tt::BoxVec<HWND> todo;
    if (cross_queued && todo.v) {
        for (bool again = true; again; ) {
            again = false;
            todo.v->clear();
            pthread_mutex_lock(&win_lock);
            if (!owned_only) {
                tt_window *pw = tt_window_get(h);
                tt_window *first = pw ? pw->first_child : nullptr;
                if (!first && !foreign_zlists.empty()) {
                    auto fit = foreign_zlists.find(h);
                    if (fit != foreign_zlists.end()) first = fit->second.first;
                }
                for (tt_window *c = first; c; c = c->next_sib)
                    if (!c->destroyed && !c->destroying && c->parent == h && !cross_queued->count(c->hwnd) &&
                        tt::try_vec_grow(*todo.v, todo.v->size() + 1u))
                        todo.v->push_back(c->hwnd);
            }
            if (destroy_owned && has_direct_owned_locked(h)) {
                /* an owned window that has a parent of its own now (SetParent) outlives its owner (user32:win:360) */
                if (!any_indirect_owner) {
                    auto it = owned_by.find(h);
                    if (it != owned_by.end()) {
                        for (tt_window *c : it->second)
                            if (!c->destroyed && !c->destroying && c->owner == h && (!c->parent || c->parent == desk) &&
                                !cross_queued->count(c->hwnd) &&
                                tt::try_vec_grow(*todo.v, todo.v->size() + 1u))
                                todo.v->push_back(c->hwnd);
                    }
                } else {
                    for (tt_window *list : { top_zlist.first, msg_zlist.first }) {
                        for (tt_window *c = list; c; c = c->next_sib)
                            if (!c->destroyed && !c->destroying && c->owner == h && (!c->parent || c->parent == desk) &&
                                !cross_queued->count(c->hwnd) &&
                                tt::try_vec_grow(*todo.v, todo.v->size() + 1u))
                                todo.v->push_back(c->hwnd);
                    }
                }
            }
            pthread_mutex_unlock(&win_lock);
            for (HWND ch : *todo.v) {
                tt_window *c = tt_window_get(ch);
                if (!c || c->destroyed || c->destroying) continue;
                if (c->thread && c->thread != me) {
                    if (cross_queued->insert(ch).second) {
                        if (deferred_cross) {
                            if (!*deferred_cross) {
                                *deferred_cross = new (std::nothrow) std::vector<std::pair<tt_thread *, HWND>>();
                                if (deferred_undo) deferred_undo->held(*deferred_cross);
                            }
                            if (*deferred_cross) (*deferred_cross)->push_back({ c->thread, ch });
                            else destroy_on_thread(c->thread, ch);
                        } else {
                            destroy_on_thread(c->thread, ch);
                        }
                    }
                    continue;
                }
                tt_DestroyWindow(ch);
                if (!tt_window_get(ch) || c->destroyed) again = true;
            }
        }
    }
    cross_q_undo.end();
    delete cross_queued;
}
/* A thread takes its windows with it when it ends, as on Windows: no message, no hook (none of its code runs any
 * more). Children and owned windows on other threads are destroyed by those. */
void tt_user32::windows_thread_exit(tt_thread *t)
{
    if (!t->msgq || t->msgq == &dead_queue) return;   /* never made a window */
    std::vector<HWND> mine;
    pthread_mutex_lock(&win_lock);
    FOR_WINDOWS(c) if (c->thread == t && !__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) && tt::try_vec_grow(mine, mine.size() + 1u)) mine.push_back(c->hwnd);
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
static void clear_warp_lock(bool reset_clip)
{
    bool had = false;
    pthread_mutex_lock(&input_state_lock);
    if (lock_from_warp) {
        lock_from_warp = false;
        pointer_mode_cache_invalidate_locked();
        had = true;
    }
    pthread_mutex_unlock(&input_state_lock);
    if (reset_clip) clip_cursor_reset();
    if (had) update_pointer_mode();
}
static BOOL destroy_window_impl(tt_window *w, destroy_how how)
{
    HWND h = w->hwnd;
    if (how == DESTROY_WITH_PARENT) {   /* as a child of the same process, which its parent's WM_DESTROY reached before */
        if (focus_within(h)) tt_SetFocus(NULL);   /* the parent's process took it already; XE_KILLFOCUS may come later than this */
        if (!tt_window_get(h) || w->destroyed) return TRUE;
        send_destroy(w);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
        how = DESTROY_CALL;
    }
    const bool messages = how != DESTROY_THREAD_END && how != DESTROY_QUIET;
    if (w->destroying && how != DESTROY_THREAD_END) tt_undo_left();
    if (w->destroying && how != DESTROY_THREAD_END) return TRUE;   /* reached again through an owner cycle (A owns B owns A): recursed forever */
    tt::UnwindUndo on_destroying((void *)h, [](void *p) {
        if (tt_window *dw = tt_window_get((HWND)p); dw && !__atomic_load_n(&dw->destroyed, __ATOMIC_ACQUIRE)) {
            dw->destroying = false;
            __atomic_store_n(&dw->ncdestroying, false, __ATOMIC_RELEASE);
        }
    });
    w->destroying = true;
    if (how == DESTROY_CALL && !w->destroy_sent /* else it goes with its parent */ && hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_DESTROYWND_, (WPARAM)h, 0)) { w->destroying = false; return FALSE; }
    if (how == DESTROY_CALL && !w->destroy_sent && tt_is_child(w) && !(w->exstyle & 0x00000004u /* WS_EX_NOPARENTNOTIFY */) && any_window(w->parent)) {
        send_notify(w->parent, 0x0210 /* WM_PARENTNOTIFY */, (WPARAM)(WM_DESTROY | ((DWORD)(WORD)w->id << 16)), (LPARAM)h);
        if (!tt_window_get(h) || w->destroyed) return TRUE;
    }
    bool was_vis = w->visible;
    bool parent_vis = !tt_is_child(w) || parent_shown(w);
    if (messages && how != DESTROY_NCCREATE_FAILED && w->visible && !w->destroy_sent) {
        if (tt_is_child(w) && (w->message_only || (w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX)))) {
            call_wndproc(w, WM_SHOWWINDOW, FALSE, 0);
            if (!tt_window_get(h) || w->destroyed) return TRUE;
        }
        if (parent_vis) {
            /* the window's place, as Windows reports it even with SWP_NOMOVE | SWP_NOSIZE (user32:win:1064) */
            tt::GuestScratch<WINDOWPOS> wp;
            if (wp) {
                tt::UnwindUndo wp_u(wp.heap ? (void *)wp.get() : nullptr, tt_heap_free);
                *wp.get() = { h, nullptr, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top,
                              SWP_HIDEWINDOW | SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER };
                call_wndproc(w, WM_WINDOWPOSCHANGING, 0, (LPARAM)wp.get());
                if (!tt_window_get(h) || w->destroyed) return TRUE;
                w->visible = false; w->style &= ~WS_VISIBLE;
                window_event(EVENT_OBJECT_HIDE_, w);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
                wp->flags |= 0x1800 /* SWP_NOCLIENTSIZE | SWP_NOCLIENTMOVE */;
                call_wndproc(w, WM_WINDOWPOSCHANGED, 0, (LPARAM)wp.get());
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            } else {
                w->visible = false; w->style &= ~WS_VISIBLE;
                window_event(EVENT_OBJECT_HIDE_, w);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            }
        } else {
            w->visible = false; w->style &= ~WS_VISIBLE;
        }
    }
    if ((how == DESTROY_CALL || how == DESTROY_THREAD_END) && !w->destroy_sent) {
        if (tt_is_child(w) && w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX)) {
            if (messages && queue_focus_within(w, h) && w->parent) {
                if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed && !pw->destroying) {
                    tt_SetFocus(w->parent);
                    if (!tt_window_get(h) || w->destroyed) return TRUE;
                }
            }
        } else {
            bool glob_act = (__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h);
            bool loc_act = !glob_act && messages && (queue_active_window(w) == h);
            if (glob_act || loc_act) {
                if (glob_act) clear_warp_lock(true);
                tt_window *next_w = nullptr;
                if (messages && w->owner) {
                    tt_window *ow = tt_window_get(w->owner);
                    if (ow && ow != w && tt_can_activate_window(ow) && ow->visible && ow->thread == w->thread)
                        next_w = ow;
                }
                if (!next_w) next_w = next_active_zorder(w, glob_act && !messages, true);
                if (!next_w) next_w = next_active_zorder(w, glob_act && !messages, false);
                if (glob_act) {
                    activate_change(next_w);
                    if (!tt_window_get(h) || w->destroyed) return TRUE;
                    if (!__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE)) {
                        tt_wnf_foreground(false);
                        update_pointer_mode();
                    }
                } else {
                    activate_local_change(w, next_w);
                    if (!tt_window_get(h) || w->destroyed) return TRUE;
                }
            }
            if (messages && queue_focus_within(w, h)) {
                tt_SetFocus(NULL);
                if (!tt_window_get(h) || w->destroyed) return TRUE;
            }
        }
    }
    overlay_uncover(w);
    {   /* children of other processes go with it: their threads destroy them (queued, as Windows' server does) */
        std::vector<HWND> xs; xchildren_of(h, xs);
        for (HWND x : xs) { xcall(x, XC_DESTROY, 0, 1, 0, 0, NULL, true); xchild_note(h, x, false); }
    }
    bool top_owner = !w->parent && !tt_is_child(w);
    if (messages) { if (top_owner) destroy_children(h, true, true); }   /* owned windows of top-level first */
    else {
        HWND desk = tt_GetDesktopWindow();
        struct orphan { tt_thread *t; HWND h; bool quiet; };
        std::vector<orphan> xdestroy;
        pthread_mutex_lock(&win_lock);
        auto note_child = [&](tt_window *c) {
            if (__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) || c->thread == w->thread) return;
            /* Other-thread children survive parent thread exit as hidden orphaned windows until
             * the child's thread next pumps messages (Win11 user32:win:867,990; user32_585). */
            bool quiet = !c->visible && !c->first_child;   /* a hidden one without children sees no message at all (Win11 26100, sweep131).
                shortcut: Windows destroys it at once, here it lives until its thread handles messages: when teardown is safe from any thread */
            c->visible = false;
            __atomic_and_fetch(&c->style.v, ~(DWORD)WS_VISIBLE, __ATOMIC_RELEASE);
            c->destroy_sent = true;   /* Win11: thread exit sends WM_NCDESTROY (no WM_DESTROY) to cross-thread children */
            if (tt::try_vec_grow(xdestroy, xdestroy.size() + 1u))
                xdestroy.push_back({ c->thread, c->hwnd, quiet });
        };
        for (tt_window *c = w->first_child; c; c = c->next_sib)
            if (c->parent == h) note_child(c);
        if (top_owner && has_direct_owned_locked(h)) {
            if (!any_indirect_owner) {
                auto it = owned_by.find(h);
                if (it != owned_by.end()) {
                    for (tt_window *c : it->second) {
                        if (__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) || c->thread == w->thread) continue;
                        if (c->owner == h && (!c->parent || c->parent == desk) && c->parent != h) {
                            if (tt::try_vec_grow(xdestroy, xdestroy.size() + 1u))
                                xdestroy.push_back({ c->thread, c->hwnd, false });
                        }
                    }
                }
            } else {
                for (tt_window *list : { top_zlist.first, msg_zlist.first }) {
                    for (tt_window *c = list; c; c = c->next_sib) {
                        if (__atomic_load_n(&c->destroyed, __ATOMIC_ACQUIRE) || c->thread == w->thread) continue;
                        if (c->owner == h && (!c->parent || c->parent == desk) && c->parent != h) {
                            if (tt::try_vec_grow(xdestroy, xdestroy.size() + 1u))
                                xdestroy.push_back({ c->thread, c->hwnd, false });
                        }
                    }
                }
            }
        }
        pthread_mutex_unlock(&win_lock);
        for (auto &o : xdestroy) destroy_on_thread(o.t, o.h, o.quiet);
    }
    w->in_create = false;
    if (how == DESTROY_CALL && !w->destroy_sent)   /* (a creation that failed was never announced; children go with parent) */
        window_event(EVENT_OBJECT_DESTROY_, w);
    /* Win11: if parent's WM_SETFOCUS bounced focus back into the dying child, re-shift to parent
     * before WM_DESTROY and again before WM_NCDESTROY (msg.c:4403,4622,4677,4865). */
    if (how == DESTROY_CALL && !w->destroy_sent && messages && tt_is_child(w) &&
        w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX) && queue_focus_within(w, h)) {
        if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed && !pw->destroying) {
            tt_SetFocus(w->parent);
            if (!tt_window_get(h) || w->destroyed) return TRUE;
        }
    }
    if (messages && how != DESTROY_NCCREATE_FAILED) {
        send_destroy(w);
    }
    if (how == DESTROY_CALL && messages && tt_is_child(w) &&
        w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX) && queue_focus_within(w, h)) {
        if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed && !pw->destroying) {
            tt_SetFocus(w->parent);
            if (!tt_window_get(h) || w->destroyed) return TRUE;
        }
    }
    if (messages) {
        using CrossVec = std::vector<std::pair<tt_thread *, HWND>>;
        CrossVec *cross_ncdestroy = nullptr;
        tt::UnwindUndo cross_undo(nullptr, [](void *p) { delete static_cast<CrossVec *>(p); });
        destroy_children(h, false, top_owner, &cross_ncdestroy, &cross_undo);   /* also what its WM_DESTROY handler created: Windows destroys it too (it survived it) */
        __atomic_store_n(&w->ncdestroying, true, __ATOMIC_RELEASE);
        call_wndproc(w, WM_NCDESTROY, 0, 0);
        if (cross_ncdestroy) {
            for (auto &o : *cross_ncdestroy) destroy_on_thread(o.first, o.second);
        }
        cross_undo.end();
        delete cross_ncdestroy;
    }
    bool uncover = was_vis && (tt_is_child(w));
    /* Set before the focus, active and pointer window are looked at below (focus_event, pointer_motion). The first one
     * takes the window apart: a thread that ends and one that destroys the parent may both get here. */
    if (__atomic_exchange_n(&w->destroyed, true, __ATOMIC_SEQ_CST)) return TRUE;
    on_destroying.end();
    __atomic_sub_fetch(&win_live_count, 1, __ATOMIC_RELEASE);
    tt_clear_real_class(h);
    tt_dialog_forget(h);
    if (__builtin_expect(__atomic_load_n(&tt_richedit_dirty_scroll_count, __ATOMIC_ACQUIRE) != 0, 0))
        tt_richedit_window_destroyed(w);
    tt_listbox_forget(h);   /* also covers subclass-swallowed WM_NCDESTROY (ListBox/MDI) */
    if (!messages) tt_combo_forget(h);   /* no WM_NCDESTROY told it */
    if (uncover) redraw_parent_area(w, tt_rect_load(&w->rect));   /* its place shows the parent again */
    pthread_mutex_lock(&upd_lock);
    if (w->update) { pixman_region32_fini(w->update); delete w->update; w->update = NULL; }
    bool had_paint = w->needs_paint;
    __atomic_store_n(&w->needs_paint, false, __ATOMIC_RELEASE);
    __atomic_store_n(&w->needs_ncpaint, false, __ATOMIC_RELEASE);
    __atomic_store_n(&w->ncpaint_dirty, false, __ATOMIC_RELEASE);
    __atomic_store_n(&w->erase_pending, false, __ATOMIC_RELEASE);
    __atomic_store_n(&w->internal_paint, false, __ATOMIC_RELEASE);
    if (had_paint && w->thread) {
        queue_ref ref(w->thread);
        if (ref.q != &dead_queue) paint_dirty_set(ref.q, w, false);
    }
    pthread_mutex_unlock(&upd_lock);
    tt_window_glass_destroyed(h);
    { tt_scroll_forget(h); }   /* a later window with this handle starts without scroll state */
    placement_forget(h);
    tt_menu_window_destroyed(h, tt_is_child(w) ? NULL : w->menu);   /* a window takes its menu with it */
    tt_clip_window_destroyed(h);
    if (tt_thread_has_teb() && tt_current() == w->thread) {
        HWND ch = nullptr; RECT cr = {}; bool vis = false;
        if (::tt_caret_info(&ch, &cr, &vis) && ch == h) {
            DWORD saved_err = tt_get_last_error();
            if (auto dc_fn = TT_BUILTIN_FN("user32", DestroyCaret, BOOL)) dc_fn();
            tt_set_last_error(saved_err);
        }
    }
    tt_shell_window_destroyed(h);
    implicit_attach_detach(h);
    tt_user32_focus_window_destroyed(h);   /* shell_ext: property store, animations, appbar, theme/notify state */
    tt_user32_purge_window_msgs(w->thread, h);
    sent_drop_to(w);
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
    w->fullscreen = false; w->fs_pending = false; w->fs_req = 0; w->fs_saved = false;
    if (w->fs_emu_mode) {
        int em = w->fs_emu_mon;
        w->fs_emu_mode = false;
        restore_fs_mode(em);
    }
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
    {
        HWND expected = h;
        if (__atomic_compare_exchange_n(&active_hwnd, &expected, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            clip_cursor_reset();
            pthread_mutex_lock(&input_state_lock);
            if (lock_from_warp) {
                lock_from_warp = false;
                pointer_mode_cache_invalidate_locked();
            }
            pthread_mutex_unlock(&input_state_lock);
            tt_wnf_foreground(false);
            tt_dinput_foreground_lost();
            update_pointer_mode();
        }
    }
    raw_focus_clear(h);   /* the compositor focuses another surface next */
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
    tt_devnotify_window_destroyed(h);
    ::tt_timers_window_destroyed(w->thread, h);
    desktop_window_destroyed(h);
    if (w->parent && !tt_window_get(w->parent) && tt_xwin_owner(w->parent, NULL))   /* a child of another process's window: it forgets it */
        xcall(w->parent, XC_CHILD_REMOVE, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
    if (tt_xembed_host(h)) tt_xembed_update(h, NULL, RECT{}, false);   /* its subsurface there goes */
    win_actctx_release(hwnd_index(h));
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
    unpromote_owners_locked(w);
    set_window_owner_locked(w, NULL);
    free(w->title);   /* readers on other threads hold win_lock; the struct stays, its title (up to 1 MiB) need not */
    w->title = NULL;
    void *orphan_ctl = nullptr;
    const tt::ctl_ops *orphan_ops = nullptr;
    uint8_t *extra = w->extra;   /* other threads copy it under win_lock (extra_copy), this one is its own */
    tt::tt_ctl_destroy_locked(w, &orphan_ctl, &orphan_ops);
    __atomic_store_n(&w->extra, (uint8_t *)NULL, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&win_lock);
    if (orphan_ctl && orphan_ops) {
        tt_combo_forget(h);   /* unlink before dropping last ref so find_combo cannot bump refs 0->1 */
        orphan_ops->detach(orphan_ctl);
    }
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
    if (!w->thread || w->thread != tt_ensure_thread()) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    return destroy_window_impl(w, DESTROY_CALL);
}
BOOL tt_user32::destroy_window(tt_window *w, destroy_how how)
{
    return destroy_window_impl(w, how);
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
RECT tt_user32::compute_min_rect(tt_window *w)
{
    int min_cx = tt_GetSystemMetrics(57 /* SM_CXMINIMIZED */), min_cy = tt_GetSystemMetrics(58 /* SM_CYMINIMIZED */);
    if (tt_is_child(w) && w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX)) {
        tt_window *pw = tt_window_get(w->parent);
        SIZE pc = parent_client_size(w);
        POINT mp = { 0, pc.cy - min_cy };
        if (!placement_get_min_pos(w->hwnd, &mp)) {
            int pcw = pc.cx, sx = 0, sy = pc.cy - min_cy;
            for (int tries = 0; tries < 64; tries++) {
                bool clash = false;
                pthread_mutex_lock(&win_lock);
                for (tt_window *c = pw ? pw->first_child : nullptr; c; c = c->next_sib) {
                    if (c != w && !c->destroyed && c->minimized && c->rect.left == sx && c->rect.top == sy) { clash = true; break; }
                }
                pthread_mutex_unlock(&win_lock);
                if (!clash) break;
                sx += min_cx;
                if (sx + min_cx > pcw) { sx = 0; sy -= min_cy; }
            }
            mp = (POINT){ sx, sy };
        }
        return (RECT){ mp.x, mp.y, mp.x + min_cx, mp.y + min_cy };
    }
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
        return (RECT){ sx, sy, sx + min_cx, sy + min_cy };
    }
    return (RECT){ -32000, -32000, -32000 + min_cx, -32000 + min_cy };
}
static bool compute_max_rect(tt_window *w, RECT *out)
{
    HWND h = w->hwnd;
    if (w->message_only) { *out = w->rect; return true; }
    MINMAXINFO mmi = {};
    if (tt_is_child(w) && w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX)) {
        auto [pcw, pch] = parent_client_size(w);
        RECT ins; frame_insets(w, &ins);
        int bx = ins.left;
        mmi = (MINMAXINFO){ { 0, 0 }, { pcw + 2 * bx, pch + 2 * bx }, { -bx, -bx }, { 0, 0 }, { 32767, 32767 } };
    } else {
        RECT mr = monitor_rect(window_monitor(w));
        RECT ins; frame_insets((w->style & WS_CAPTION) == WS_CAPTION ? w->style : w->style & ~WS_BORDER, w->exstyle, &ins, false);
        if (w->exstyle & 0x200 /* WS_EX_CLIENTEDGE */) { ins.left += 2; ins.top += 2; ins.right += 2; ins.bottom += 2; }
        RECT tr = { mr.left - ins.left, mr.top - ins.bottom /* without the caption */, mr.right + ins.right, mr.bottom + ins.bottom };
        mmi = (MINMAXINFO){ { 0, 0 }, { tr.right - tr.left, tr.bottom - tr.top }, { tr.left, tr.top },
                            default_min_track(w->style, w->exstyle, ins),
                            { tt_GetSystemMetrics(59), tt_GetSystemMetrics(60) } };
    }
    {
        tt::GuestScratch<MINMAXINFO> gmmi;
        if (gmmi) {
            tt::UnwindUndo gmmi_u(gmmi.heap ? (void *)gmmi.get() : nullptr, tt_heap_free);
            *gmmi.get() = mmi;
            if (!w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, WM_GETMINMAXINFO, 0, (LPARAM)gmmi.get());
            else send_message(h, WM_GETMINMAXINFO, 0, (LPARAM)gmmi.get());
            mmi = *gmmi.get();
        }
    }
    if (!tt_window_get(h) || w->destroyed) return false;
    *out = (RECT){ mmi.ptMaxPosition.x, mmi.ptMaxPosition.y,
                   mmi.ptMaxPosition.x + mmi.ptMaxSize.x, mmi.ptMaxPosition.y + mmi.ptMaxSize.y };
    return true;
}
static void apply_create_minmax(tt_window *w, int cmd)
{
    HWND h = w->hwnd;
    if (hooked(WH_CBT_) && (call_hooks(WH_CBT_, HCBT_MINMAX_, (WPARAM)h, cmd) || !tt_window_get(h) || w->destroyed))
        return;
    bool to_min = (cmd == SW_MINIMIZE);
    if (!w->maximized && !w->minimized) {
        w->normal_rect = w->rect;
        w->has_normal_rect = true;
    }
    RECT target = w->rect;
    if (to_min) target = compute_min_rect(w);
    else if (!compute_max_rect(w, &target)) return;
    w->minimized = to_min;
    w->restore_on_focus = to_min;
    tt_vk_window_minimized();
    w->maximized = !to_min;
    bool defer_max = false;
    if (to_min) {
        w->style = (w->style | WS_MINIMIZE) & ~WS_MAXIMIZE;
        tt_wl_set_minimized(w->wl);
        SmallWinList kids;
        collect_visible_children(w, kids);
        kids.each([](tt_window *c) {
            redraw_locked(c, nullptr, RDW_VALIDATE_ | RDW_NOFRAME_ | RDW_NOERASE_ | RDW_ALLCHILDREN_);
        });
    } else {
        w->style = (w->style | WS_MAXIMIZE) & ~WS_MINIMIZE;
        if (rect_covers_monitor(w, &target)) defer_max = true;
        else tt_wl_set_maximized(w->wl, true);
    }
    placement_on_show(w, false, false, cmd);
    UINT sf = 0x8000u /* SWP_STATECHANGED */ | SWP_FRAMECHANGED | SWP_NOACTIVATE | (to_min ? 0x0100u /* SWP_NOCOPYBITS */ : 0u);
    if (to_min && tt_is_child(w)) sf |= SWP_NOZORDER;
    set_window_pos_internal(h, (HWND)0 /* HWND_TOP */, target.left, target.top, target.right - target.left, target.bottom - target.top, sf, false, false);
    if (defer_max && tt_window_get(h) && !w->destroyed && w->maximized && !w->minimized && !w->fullscreen && !rect_covers_monitor(w, &w->rect))
        tt_wl_set_maximized(w->wl, true);
    if (to_min && !tt_is_child(w) && tt_window_get(h) && !w->destroyed)
        tt_ShowOwnedPopups(h, FALSE);
}
static DWORD g_startup_flags = 0;
static WORD g_startup_show = 0;
static bool g_startup_inited = false;
extern "C" {
void tt_user32_set_startup_show(DWORD flags, WORD show)
{
    __atomic_store_n(&g_startup_show, show, __ATOMIC_RELEASE);
    __atomic_store_n(&g_startup_flags, flags, __ATOMIC_RELEASE);
    __atomic_store_n(&g_startup_inited, true, __ATOMIC_RELEASE);
}
void tt_user32_modify_startup_flags(DWORD mask, DWORD flags)
{
    DWORD cur = __atomic_load_n(&g_startup_flags, __ATOMIC_ACQUIRE);
    while (!__atomic_compare_exchange_n(&g_startup_flags, &cur, (cur & ~mask) | (flags & mask), false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
}
}
static BOOL show_window_impl(HWND h, int cmd, bool from_swp, bool *size_needed_out, bool from_api = false)
{
    tt_window *w = tt_window_get(h);
    if (!w) {   /* another process's window: its thread shows it (bug: FALSE without an error) */
        LRESULT r = 0;
        if (!tt_xwin_owner(h, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
        return xcall(h, XC_SHOWWINDOW, (uint64_t)cmd, 0, 0, 0, &r, false) ? (BOOL)r : FALSE;
    }
    bool startup_applies = !tt_is_child(w) && !w->owner &&
                           (!(w->style & WS_POPUP) || (w->style & WS_CAPTION) == WS_CAPTION);
    if (!from_swp && from_api && startup_applies) {
        if (!__atomic_load_n(&g_startup_inited, __ATOMIC_ACQUIRE)) {
            uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
            if (!peb || !tt_mem_readable(peb + PEB_ProcessParameters, sizeof(void *))) peb = tt_peb;
            if (peb) {
                RTL_USER_PROCESS_PARAMETERS *pp = *(RTL_USER_PROCESS_PARAMETERS **)(peb + PEB_ProcessParameters);
                if (pp && tt_mem_readable(&pp->WindowFlags, sizeof pp->WindowFlags) &&
                    tt_mem_readable(&pp->ShowWindowFlags, sizeof pp->ShowWindowFlags)) {
                    tt_user32_set_startup_show(pp->WindowFlags, (WORD)pp->ShowWindowFlags);
                }
            }
        }
        if (__builtin_expect((__atomic_load_n(&g_startup_flags, __ATOMIC_ACQUIRE) & 1u /* STARTF_USESHOWWINDOW */) != 0, 0)) {
            DWORD prev = __atomic_fetch_and(&g_startup_flags, ~1u, __ATOMIC_ACQ_REL);
            if (cmd == 10 /* SW_SHOWDEFAULT */ || cmd == SW_SHOWNORMAL || cmd == 5 /* SW_SHOW */) {
                if (prev & 1u)
                    cmd = (int)__atomic_load_n(&g_startup_show, __ATOMIC_ACQUIRE);
                else if (cmd == 10 /* SW_SHOWDEFAULT */)
                    cmd = SW_SHOWNORMAL;
            }
        } else if (cmd == 10 /* SW_SHOWDEFAULT */) {
            cmd = SW_SHOWNORMAL;
        }
    }
    if (__builtin_expect(tt_debug > 1, 0)) trace_show_window(h, cmd, w);
    bool hide_no_activate = (from_swp && cmd == -1);
    if (hide_no_activate) cmd = SW_HIDE;
    constexpr int SW_NORMALNA = 0xCC;
    bool was = w->visible && !w->no_redraw, was_min = w->minimized, was_max = w->maximized;
    if (!from_swp && cmd != SW_NORMALNA && (cmd < 0 || cmd > 11)) return was ? 0x18 : FALSE;
    if (!from_swp && cmd == 11 /* SW_FORCEMINIMIZE */ && (tt_is_child(w) || !was)) return was ? 0x18 : FALSE;

    if (from_swp) {
        bool show = cmd != SW_HIDE;
        if (!show && was) overlay_uncover(w);
        w->no_redraw = false;
        w->visible = show;
        if (show) w->hidden_by_owner = false;
        if (!show) w->cfg_maximized = false;
        if (show) w->style |= WS_VISIBLE; else w->style &= ~WS_VISIBLE;
        if (show != was) {
            window_event(show ? EVENT_OBJECT_SHOW_ : EVENT_OBJECT_HIDE_, w);
            if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
            tt_dcomp_window_changed();
        }
        if (show && w->wl_popup && !w->wl && !w->wl_parked && tt_wl_available()) {
            HWND ph = w->owner ? w->owner : __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
            tt_window *o = (ph && tt_window_get(ph)) ? tt_window_get(tt_GetAncestor(ph, 2 /* GA_ROOT */)) : NULL;
            struct tt_wl_window *owl = o ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : NULL;
            bool is_menu = w->cls && !wcscmp_ci(w->cls->name, (const WCHAR *)u"#32768");
            bool is_tip  = w->cls && !wcscmp_ci(w->cls->name, (const WCHAR *)u"tooltips_class32");
            if (o && o != w && owl) {
                struct tt_wl_window *pwl = tt_wl_create_popup(w, owl, is_menu, is_tip, is_owned_shadow_popup(w));
                __atomic_store_n(&w->wl, pwl, __ATOMIC_RELEASE);
                if (pwl) tt_layered_compose(w);
            } else if (!w->owner) {
                w->wl_popup = false;
                struct tt_wl_window *wl = tt_wl_create_toplevel(w);
                __atomic_store_n(&w->wl, wl, __ATOMIC_RELEASE);
                if (wl) tt_devnotify_ensure_watcher();
            }
        } else if (show && !w->wl_popup && !w->overlay && w->wl && !w->wl_parked && xdg_popup_allowed()) {
            bool shadow = is_owned_shadow_popup(w);
            bool flyout = !shadow && is_owned_borderless_popup(w);
            if (shadow || flyout) {
                tt_window *o = tt_window_get(w->owner) ? tt_window_get(tt_GetAncestor(w->owner, 2 /* GA_ROOT */)) : NULL;
                struct tt_wl_window *owl = (o && o != w) ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : NULL;
                if (owl && (shadow || o->visible) && tt_wl_promote_popup(w->wl, owl, shadow)) w->wl_popup = true;
            }
        }
        if (w->wl && !w->wl_parked) {
            if (show) {
                if (sync_backend(w) && size_needed_out) *size_needed_out = true;
                tt_wlhints_before_show(w);
                if (!was) tt_wl_set_passive(w->wl, !w->minimized && cmd == 8 /* SWP_NOACTIVATE */);
            }
            tt_wl_show(w->wl, show);
        }
        if (show && !was) {
            if (!tt_window_is_unredirected_layered(w)) {
                redraw_tree(w);
            } else if (w->thread) {
                /* re-arm paint_hint/QS_PAINT if this window or a descendant was explicitly invalidated while hidden */
                queue_ref ref(w->thread);
                if (ref.q != &dead_queue && __atomic_load_n(&ref.q->paint_dirty, __ATOMIC_ACQUIRE)) {
                    __atomic_store_n(&ref.q->paint_hint, 1, __ATOMIC_RELEASE);
                    if (__atomic_load_n(&w->needs_paint, __ATOMIC_ACQUIRE)) {
                        __atomic_or_fetch(&ref.q->changed, (uint32_t)QS_PAINT_, __ATOMIC_RELEASE);
                        tt_thread_wake(w->thread);
                    }
                }
            }
        }
        if (!show && was) {
            redraw_locked(w, nullptr, RDW_VALIDATE_ | RDW_NOFRAME_ | RDW_NOERASE_ | RDW_ALLCHILDREN_);
            if (tt_is_child(w)) redraw_parent_area(w, tt_rect_load(&w->rect));
        }
        if (show != was) {
            if (struct tt_wl_window *aww = gl_ancestor_wl(w)) tt_wl_sync_gl_children(aww);
            embed_sync(w); tt_xembed_relayout();
        }
        return was ? 0x18 : FALSE;
    }

    auto send = [&](UINT msg, WPARAM wp, LPARAM lp) -> LRESULT {
        if (!w->thread || w->thread == tt_ensure_thread()) return call_wndproc(w, msg, wp, lp);
        return send_message(h, msg, wp, lp);
    };
    bool parent_vis = !tt_is_child(w) || parent_shown(w);
    bool want_min = cmd == SW_MINIMIZE || cmd == SW_SHOWMINIMIZED || cmd == 7 /* SW_SHOWMINNOACTIVE */ || cmd == 11 /* SW_FORCEMINIMIZE */;
    bool want_max = cmd == SW_SHOWMAXIMIZED;
    bool want_restore = cmd == SW_RESTORE || cmd == SW_SHOWNORMAL || cmd == 10 /* SW_SHOWDEFAULT */ || cmd == 4 /* SW_SHOWNOACTIVATE */ || cmd == SW_NORMALNA;
    bool is_minmax = want_min || want_max || (want_restore && (was_min || was_max));

    if (!is_minmax) {
        if (cmd == SW_NORMALNA) return was ? 0x18 : FALSE;
        bool show = cmd != SW_HIDE;
        if (show == was && cmd != 8 /* SW_SHOWNA */) {
            if (show && w->wl && !w->minimized && cmd != 4 &&
                !(w->exstyle & 0x08000000u /* WS_EX_NOACTIVATE */) && !(w->style & WS_DISABLED) &&
                !w->overlay && !w->wl_popup && tt_wl_has_runtime_token())
                tt_wl_activate(w->wl);
            return was ? 0x18 : FALSE;
        }
        send(WM_SHOWWINDOW, show, 0);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
        if (tt_is_child(w) && !parent_vis) {
            if (show != was) {
                w->no_redraw = false;
                w->visible = show;
                if (!show) w->cfg_maximized = false;
                if (show) w->style |= WS_VISIBLE; else w->style &= ~WS_VISIBLE;
                /* A WS_CHILD reparented back to desktop owns a live Wayland toplevel via sync_toplevel:
                 * map/unmap it here without taking the SWP path (preserves W19-19 SetParent messages). */
                if (w->wl && !w->wl_parked) {
                    if (show) {
                        sync_backend(w);
                        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                        if (w->wl && !w->wl_parked && w->visible) {
                            tt_wlhints_before_show(w);
                            tt_wl_set_passive(w->wl, cmd == 8 /* SW_SHOWNA */ || cmd == 4 /* SW_SHOWNOACTIVATE */);
                            tt_wl_show(w->wl, true);
                        }
                    } else {
                        tt_wl_show(w->wl, false);
                    }
                    if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                    if (show && w->visible && !tt_window_is_unredirected_layered(w)) redraw_tree(w);
                    else if (!show && !w->visible) redraw_locked(w, nullptr, RDW_VALIDATE_ | RDW_NOFRAME_ | RDW_NOERASE_ | RDW_ALLCHILDREN_);
                }
                tt_dcomp_window_changed();
                embed_sync(w); tt_xembed_relayout();
                if (!show && __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE) == h && w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX)) {
                    if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed) tt_SetFocus(w->parent);
                }
            }
            return was ? 0x18 : FALSE;
        }
        UINT sf = SWP_NOSIZE | SWP_NOMOVE | (show ? SWP_SHOWWINDOW : SWP_HIDEWINDOW);
        bool no_act = tt_is_child(w) || cmd == 4 /* SW_SHOWNOACTIVATE */ || cmd == 8 /* SW_SHOWNA */ ||
                      (show && (w->overlay || w->wl_popup || w->message_only || (w->exstyle & 0x08000000u) || (w->style & WS_DISABLED)));
        if (no_act) sf |= SWP_NOACTIVATE;
        if (!show || tt_is_child(w) || cmd == 4) sf |= SWP_NOZORDER;
        if (!show && !tt_is_child(w) && __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) != h && queue_active_window(w) != h) sf |= SWP_NOACTIVATE;
        if (show == was) {   /* SW_SHOWNA on already visible window: WM_WINDOWPOSCHANGING only */
            tt::GuestScratch<WINDOWPOS> p;
            if (p) {
                tt::UnwindUndo p_u(p.heap ? (void *)p.get() : nullptr, tt_heap_free);
                *p.get() = { h, NULL, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top, sf };
                send(WM_WINDOWPOSCHANGING, 0, (LPARAM)p.get());
            }
            return 0x18;
        }
        set_window_pos_internal(h, (HWND)0 /* HWND_TOP */, 0, 0, 0, 0, sf, false, false);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
        if (!show && was) {
            if (tt_is_child(w) && w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX)) {
                if (queue_focus_within(w, h)) {
                    if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed) queue_set_focus(w, w->parent);
                    if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                }
            } else if (!tt_is_child(w)) {
                bool glob_act = (__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h);
                bool loc_act = !glob_act && (queue_active_window(w) == h);
                if (glob_act || loc_act) {
                    if (glob_act) clear_warp_lock(false);
                    tt_window *next_w = nullptr;
                    if (w->owner) {
                        tt_window *ow = tt_window_get(w->owner);
                        if (ow && ow != w && tt_can_activate_window(ow) && ow->visible && !ow->minimized &&
                            (glob_act || ow->thread == w->thread))
                            next_w = ow;
                    }
                    if (!next_w) next_w = next_active_zorder(w, glob_act, true);
                    if (!next_w) next_w = next_active_zorder(w, glob_act, false);
                    if (next_w && !next_w->destroyed) set_zorder(next_w, (HWND)0 /* HWND_TOP */, false, nullptr);
                    if (glob_act) activate_change(next_w);
                    else activate_local_change(w, next_w);
                    if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
                }
            }
        }
        if (show && w->need_size && tt_window_get(h) && !w->destroyed) send_create_size(w, true);
        return was ? 0x18 : FALSE;
    }

    /* Min/max/restore transition: HCBT_MINMAX -> (WM_QUERYOPEN) -> (WM_GETMINMAXINFO) -> single SWP with SWP_STATECHANGED -> EVENT_SYSTEM_MINIMIZE*. */
    if (hooked(WH_CBT_) && (call_hooks(WH_CBT_, HCBT_MINMAX_, (WPARAM)h, cmd) || !tt_window_get(h) || w->destroyed))
        return was ? 0x18 : FALSE;
    if (was_min && !want_min) {
        if (!send(0x0013 /* WM_QUERYOPEN */, 0, 0) || !tt_window_get(h) || w->destroyed)
            return was ? 0x18 : FALSE;
    }
    if ((want_min && was && was_min) || (want_max && was && was_max))
        return 0x18;
    if (want_min && !was_min && !tt_is_child(w) && queue_focus_within(w, h)) {
        queue_set_focus(w, NULL);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    }

    bool new_min = false, new_max = false;
    if (want_min) {
        new_min = true;
        new_max = was_max;
    } else if (want_max) {
        new_min = false;
        new_max = true;
    } else if (was_min) {
        new_min = false;
        new_max = (cmd == 4 /* SW_SHOWNOACTIVATE */ || cmd == SW_NORMALNA) ? false : (was_max || placement_restore_to_max(h));
    }
    if ((new_min && !was_min) || (new_max && !was_max && !was_min)) {
        if (!was_max && !was_min) {
            w->normal_rect = w->rect;
            w->has_normal_rect = true;
        }
    }
    RECT target = w->rect;
    if (new_min) {
        target = compute_min_rect(w);
    } else if (new_max) {
        if (!compute_max_rect(w, &target)) return was ? 0x18 : FALSE;
    } else {
        target = w->has_normal_rect ? w->normal_rect : w->rect;
    }

    w->minimized = new_min;
    if (new_min != was_min) tt_vk_window_minimized();
    w->maximized = new_max;
    bool defer_max = false;
    if (new_min) {
        w->style = (w->style | WS_MINIMIZE) & ~WS_MAXIMIZE;
        tt_wl_set_minimized(w->wl);
        if (!was_min) {
            SmallWinList kids;
            collect_visible_children(w, kids);
            kids.each([](tt_window *c) {
                redraw_locked(c, nullptr, RDW_VALIDATE_ | RDW_NOFRAME_ | RDW_NOERASE_ | RDW_ALLCHILDREN_);
            });
        }
    } else if (new_max) {
        w->style = (w->style | WS_MAXIMIZE) & ~WS_MINIMIZE;
        if (rect_covers_monitor(w, &target)) defer_max = true;
        else tt_wl_set_maximized(w->wl, true);
    } else {
        w->style &= ~(WS_MINIMIZE | WS_MAXIMIZE);
        if (was_max) tt_wl_set_maximized(w->wl, false);
    }
    w->restore_on_focus = w->minimized;
    if (w->minimized != was_min) tt_dcomp_window_changed();
    placement_on_show(w, was_min, was_max, cmd);

    if (w->wl && !w->minimized && cmd != 4 && cmd != 8 && cmd != SW_NORMALNA &&
        !(w->exstyle & 0x08000000u) && !(w->style & WS_DISABLED) && !w->overlay && !w->wl_popup &&
        (was_min || (was && tt_wl_has_runtime_token())))
        tt_wl_activate(w->wl);

    bool no_act = (cmd == 4 /* SW_SHOWNOACTIVATE */ || cmd == SW_NORMALNA || cmd == 7 /* SW_SHOWMINNOACTIVE */ || cmd == SW_MINIMIZE || cmd == 11 /* SW_FORCEMINIMIZE */ ||
                   w->overlay || w->wl_popup || w->message_only || (w->exstyle & 0x08000000u) || (w->style & WS_DISABLED));
    UINT sf = 0x8000u /* SWP_STATECHANGED */ | SWP_FRAMECHANGED;
    if (((cmd == SW_SHOWNORMAL && (w->exstyle & 0x40u)) ? !w->visible : !was) || cmd == SW_MINIMIZE) sf |= SWP_SHOWWINDOW;
    if (new_min || was_min) sf |= 0x0100u /* SWP_NOCOPYBITS */;
    if (no_act) sf |= SWP_NOACTIVATE;
    if ((new_min && (tt_is_child(w) || no_act)) || (no_act && tt_is_child(w))) sf |= SWP_NOZORDER;

    bool restore_active_min = was_min && !new_min && !tt_is_child(w) &&
        (get_active_window() == h || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h);
    if (restore_active_min && !no_act) {
        send(WM_NCACTIVATE, TRUE, 0);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
        {
            tt::GuestScratch<WINDOWPOS> pre_wp;
            if (pre_wp) {
                tt::UnwindUndo pre_u(pre_wp.heap ? (void *)pre_wp.get() : nullptr, tt_heap_free);
                *pre_wp.get() = { h, NULL, w->rect.left, w->rect.top, w->rect.right - w->rect.left, w->rect.bottom - w->rect.top, SWP_NOSIZE | SWP_NOMOVE };
                send(WM_WINDOWPOSCHANGING, 0, (LPARAM)pre_wp.get());
            }
        }
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    }

    set_window_pos_internal(h, (HWND)0 /* HWND_TOP */, target.left, target.top, target.right - target.left, target.bottom - target.top, sf, false, false);
    if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    if (defer_max && w->maximized && !w->minimized && !w->fullscreen && !rect_covers_monitor(w, &w->rect))
        tt_wl_set_maximized(w->wl, true);
    if (w->minimized && !was_min && !tt_is_child(w)) {
        tt_ShowOwnedPopups(h, FALSE);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    } else if (was_min && !w->minimized) {
        tt_wl_set_minimized(w->wl, false);
        if (!tt_is_child(w)) {
            tt_ShowOwnedPopups(h, TRUE);
            if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
        }
    }

    if (w->minimized != was_min)
        window_event(w->minimized ? EVENT_SYSTEM_MINIMIZESTART_ : EVENT_SYSTEM_MINIMIZEEND_, w);
    if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    if (was_min && !w->minimized && !tt_is_child(w) && !no_act && from_api /* else posted by the compositor's focus (bug: WM_ACTIVATE came twice) */ &&
        (restore_active_min || __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h)) {
        if (!focus_within(h)) tt_SetFocus(h);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
        send_notify(h, WM_ACTIVATE, 1 /* WA_ACTIVE */, 0);
        if (!tt_window_get(h) || w->destroyed) return was ? 0x18 : FALSE;
    }

    if (w->minimized && !was_min) {
        if (tt_is_child(w) && w->parent && w->parent != HWND_FROM_INDEX(DESKTOP_INDEX)) {
            if (queue_focus_within(w, h) && w->parent) {
                if (tt_window *pw = tt_window_get(w->parent); pw && !pw->destroyed) queue_set_focus(w, w->parent);
            }
        } else {
            auto is_h_or_owned = [&](HWND a) -> bool {
                if (a == h) return true;
                if (!a || !(cmd == SW_MINIMIZE || cmd == 7 || cmd == 11)) return false;
                tt_window *aw = tt_window_get(a);
                for (int d = 0; aw && d < 32 && aw->owner; d++) {
                    if (aw->owner == h) return true;
                    aw = tt_window_get(aw->owner);
                }
                return false;
            };
            HWND glob_act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
            bool glob_owned = is_h_or_owned(glob_act);
            HWND loc_act = glob_owned ? NULL : queue_active_window(w);
            bool loc_owned = !glob_owned && is_h_or_owned(loc_act);
            if (glob_owned || loc_owned) {
                if (glob_owned) clear_warp_lock(true);
                if (cmd == SW_MINIMIZE || cmd == 7 || cmd == 11) {
                    if (!(w->exstyle & 0x8u)) set_zorder(w, (HWND)1 /* HWND_BOTTOM */, false, nullptr);
                    tt_window *next_w = next_active_zorder(w, glob_owned, true);
                    if (next_w && !next_w->destroyed) set_zorder(next_w, (HWND)0 /* HWND_TOP */, false, nullptr);
                    if (glob_owned) activate_change(next_w);
                    else activate_local_change(tt_window_get(loc_act), next_w);
                } else if (cmd == SW_SHOWMINIMIZED && queue_focus_within(w, h)) {
                    queue_set_focus(w, NULL);
                }
            }
        }
    } else if (was_min && !w->minimized && tt_is_child(w) && cmd == SW_RESTORE) {
        if (w->exstyle & 0x40u /* WS_EX_MDICHILD */) {
            if (!focus_within(h)) tt_SetFocus(h);
        } else {
            HWND root = tt_GetAncestor(h, 2 /* GA_ROOT */);
            if (root && root != h && tt_window_get(root))
                tt_SetWindowPos(root, (HWND)0 /* HWND_TOP */, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }
    }
    if (w->need_size && tt_window_get(h) && !w->destroyed) send_create_size(w, true);
    return was ? 0x18 : FALSE;   /* Windows' value for a window that was visible */
}
WINAPI BOOL tt_user32::tt_ShowWindow(HWND h, int cmd)
{
    return show_window_impl(h, cmd, false, nullptr, true);
}
BOOL tt_user32::show_window(HWND h, int cmd, bool from_swp, bool *size_needed_out, bool from_api)
{
    return show_window_impl(h, cmd, from_swp, size_needed_out, from_api);
}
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
/* (a parent that is gone hides nothing). The cached "shown" first: every repaint asks this, and tt_xwin_owner costs microseconds */
static WINAPI __attribute__((noinline, cold)) BOOL foreign_parent_visible(const tt_window *w)
{
    return tt_xembed_parent_shown(w->hwnd) > 0 || !tt_xwin_owner(w->parent, NULL) || parent_shown(w);
}
static inline __attribute__((always_inline)) bool shown_on_screen_fast(const tt_window *w)
{
    for (int d = 0; w && d < 64; d++) {
        if (!w->visible || !(w->style & WS_VISIBLE) || w->no_redraw || w->message_only) return false;
        if (!w->parent) return true;
        const tt_window *p = tt_window_get(w->parent);
        if (__builtin_expect(!p, 0)) return foreign_parent_visible(w);
        w = p;
    }
    return w == nullptr || w->visible;
}
/* another process's window (xwindow.cpp): what its owner says about it */
WINAPI TT_NOSP bool tt_user32::foreign(HWND h, tt_xwin_info *i) { return !tt_window_get(h) && tt_xwin_query(h, i); }
static WINAPI __attribute__((noinline, cold)) BOOL is_window_foreign(HWND h) { return tt_xwin_owner(h, NULL) != 0; }
static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL is_window_visible_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.visible;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL is_window_enabled_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.enabled;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL is_iconic_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.iconic;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL is_zoomed_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.zoomed;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) BOOL is_window_unicode_slow(HWND h)
{
    tt_xwin_info xi;
    if (foreign(h, &xi)) return xi.unicode;
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI TT_NOSP __attribute__((noinline, cold)) HWND get_parent_slow(HWND h)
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
static WINAPI __attribute__((noinline, cold)) BOOL enable_window_missing(HWND h, BOOL e)
{
    if (tt_xwin_owner(h, NULL)) { LRESULT r = 0; xcall(h, XC_ENABLE, (uint64_t)(e != FALSE), 0, 0, 0, &r, false); return (BOOL)r; }
    tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
    return FALSE;
}
static WINAPI __attribute__((noinline)) BOOL enable_window_change(HWND h, tt_window *w, bool was, bool now)
{
    w->enabled = now;
    if (now) w->style &= ~WS_DISABLED; else w->style |= WS_DISABLED;
    if (!now) {
        HWND cur_focus = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        if (cur_focus == h) {
            tt_window *fw = tt_window_get(cur_focus);
            if (fw && fw->thread && same_input_queue((DWORD)tt_ensure_thread()->tid, (DWORD)fw->thread->tid))
                tt_SetFocus(nullptr);
        } else if (queue_bg_focus_window(w) == h) {
            queue_set_focus(w, nullptr);
        }
        if (!(w = tt_window_get(h)) || w->destroyed) return !was;
    }
    window_event(0x800Au /* EVENT_OBJECT_STATECHANGE */, w);
    if (!(w = tt_window_get(h)) || w->destroyed) return !was;
    tt_SendMessageW(h, 0x000A /* WM_ENABLE */, now, 0);
    tt_window *w2 = tt_window_get(h);
    tt_wlhints_enabled_changed(w2);
    embed_sync(w2);
    tt_xembed_relayout();
    return !was;
}
WINAPI TT_NOSP BOOL tt_user32::tt_EnableWindow(HWND h, BOOL e)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return enable_window_missing(h, e);
    bool was = w->enabled, now = e != FALSE;
    if (!now) {
        tt_SendMessageW(h, 0x001F /* WM_CANCELMODE */, 0, 0);
        if (!(w = tt_window_get(h)) || w->destroyed) return !was;
    }
    if (was != now) return enable_window_change(h, w, was, now);   /* input over embedded children */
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
static WINAPI __attribute__((noinline, cold)) BOOL is_child_slow(HWND p, HWND c)
{
    if ((!any_window(p) && p != tt_GetDesktopWindow()) || (!any_window(c) && c != tt_GetDesktopWindow())) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return FALSE;
    }
    HWND x = c;
    for (int d = 0; d < 1024 && x; d++) {
        if (tt_window *wx = tt_window_get(x)) {
            if (!tt_is_child_style(wx->style)) break;
            HWND up = wx->parent == HWND_MESSAGE ? NULL : wx->parent;
            if (up == p) return TRUE;
            x = up;
        } else {
            tt_xwin_info xi;
            if (!foreign(x, &xi) || !tt_is_child_style(xi.style)) break;
            HWND up = (HWND)(uintptr_t)xi.parent;
            if (up == p) return TRUE;
            x = up;
        }
    }
    return FALSE;
}
static WINAPI TT_NOSP BOOL tt_IsChild(HWND p, HWND c)
{
    tt_window *wp = tt_window_get(p);
    tt_window *wc = tt_window_get(c);
    if (__builtin_expect(!wp || !wc, 0)) return is_child_slow(p, c);
    tt_window *wx = wc;
    for (int d = 0; d < 1024; d++) {
        if (!tt_is_child_style(wx->style)) return FALSE;
        HWND up = wx->parent == HWND_MESSAGE ? NULL : wx->parent;
        if (!up) return FALSE;
        if (up == p) return TRUE;
        wx = tt_window_get(up);
        if (__builtin_expect(!wx, 0)) return is_child_slow(p, c);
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
static WINAPI __attribute__((noinline, cold)) HWND get_ancestor_slow(HWND h, UINT f)
{
    tt_window *w = tt_window_get(h);
    if (!w && !tt_xwin_owner(h, NULL)) { if (h != tt_GetDesktopWindow() && h != message_window()) tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    /* the chain may cross into other processes (SetParent across processes) */
    if (f == 1 /* GA_PARENT */) { HWND p = any_parent(h); return p && any_window(p) ? p : (w && w->message_only ? message_window() : tt_GetDesktopWindow()); }
    if (f != 2 /* GA_ROOT */ && f != 3 /* GA_ROOTOWNER */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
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
static WINAPI __attribute__((noinline)) TT_NOSP tt_window *win_get_ms(HWND h) { return tt_window_get(h); }
WINAPI TT_NOSP HWND tt_user32::tt_GetAncestor(HWND h, UINT f)
{
    tt_window *w = win_get_ms(h);
    if (__builtin_expect(!w, 0)) return get_ancestor_slow(h, f);
    if (f == 1 /* GA_PARENT */) {
        HWND p = w->parent == HWND_MESSAGE ? NULL : w->parent;
        if (!p) return w->message_only ? message_window() : desktop_window();
        if (__builtin_expect(win_get_ms(p) != nullptr, 1)) return p;
        return get_ancestor_slow(h, f);
    }
    if (f == 2 /* GA_ROOT */) {
        HWND r = h;
        tt_window *wr = w;
        for (int d = 0; d < 1024; d++) {
            HWND p = wr->parent == HWND_MESSAGE ? NULL : wr->parent;
            if (!p) return r;
            tt_window *wp = win_get_ms(p);
            if (__builtin_expect(!wp, 0)) return get_ancestor_slow(r, 2);
            r = p; wr = wp;
        }
        return r;
    }
    if (f == 3 /* GA_ROOTOWNER */) {
        HWND r = h, msgw = message_window(), desk = desktop_window();
        for (int d = 0; d < 1024; d++) {
            HWND o = tt_GetParent(r);
            if (!o || o == r) return r;
            if (o == desk || o == msgw) return o;
            if (__builtin_expect(!win_get_ms(o), 0)) return get_ancestor_slow(r, 3);
            r = o;
        }
        return r;
    }
    return get_ancestor_slow(h, f);
}
/* SetParent across processes (a browser's window embedded in its host's, WebView2, CEF): the window's own
 * thread re-parents it (another process's window: asked through its owner), and the new parent's
 * process learns of its child there (XC_CHILD_ADD: EnumChildWindows, FindWindowEx, destruction with
 * the parent) */
static bool setparent_local_cycle_locked(HWND h, tt_window *lpw)
{
    /* Win11 cycle check (user32:win:4962-4967): reject parent-chain cycles, and reject owner-chain
     * cycles only when new_parent is top-level (!lpw->parent); SetParent(parent, child_of_owned) succeeds. */
    tt_window *anc = lpw;
    for (int d = 0; anc && d < 1024; d++) {
        if (anc->hwnd == h) return true;
        anc = anc->parent ? tt_window_get(anc->parent) : nullptr;
    }
    if (anc) return true;
    if (lpw && !lpw->parent) {
        anc = lpw;
        for (int d = 0; anc && d < 1024; d++) {
            if (anc->hwnd == h) return true;
            anc = anc->owner ? tt_window_get(anc->owner) : nullptr;
        }
        if (anc) return true;
    }
    return false;
}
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
    if (pw) {
        tt::SysvScopedLock l(win_lock);
        if (setparent_local_cycle_locked(h, tt_window_get(new_parent))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return NULL;
        }
    }
    bool was_vis = w->visible;
    bool top_to_child_vis = was_vis && !w->parent && new_parent && !to_msg;
    if (top_to_child_vis) {
        show_window(h, SW_HIDE, false, nullptr, false);
        w = tt_window_get(h);
        if (!w || w->destroyed) return NULL;
    } else if (was_vis) {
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
        tt::SysvScopedLock l(win_lock);
        w = tt_window_get(h);
        if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        tt_window *lpw = new_parent ? tt_window_get(new_parent) : nullptr;
        if (pw && !lpw) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
        local_parent = (lpw != nullptr);
        if (lpw && setparent_local_cycle_locked(h, lpw)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
        o = w->parent;
        was_msg = w->message_only;
        w->parent = new_parent;
        w->message_only = to_msg;
        if (new_parent && owned_by.find(w->hwnd) != owned_by.end()) any_indirect_owner = true;
        changed = (o != w->parent || was_msg != w->message_only);
        if (changed) {
            w->destroy_sent = false;   /* (its old parent's WM_DESTROY reached it: its own destruction is later) */
            if (w->zlist_kind) zlist_insert_by_zorder_locked(w);
        }
        if (lpw) w->dpi_ctx = lpw->dpi_ctx;
        rx = w->rect.left; ry = w->rect.top;
    }
    if (changed) {   /* the other processes involved learn of it */
        DWORD new_pt = 0;
        if (new_parent && local_parent && !to_msg) {
            if (tt_window *npw = tt_window_get(new_parent); npw && !npw->destroyed && npw->thread)
                new_pt = (DWORD)npw->thread->tid;
        }
        implicit_attach_update(h, w->thread ? (DWORD)w->thread->tid : 0, new_pt);
        if (o && !tt_window_get(o) && tt_xwin_owner(o, NULL)) xcall(o, XC_CHILD_REMOVE, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
        if (new_parent && !local_parent && !to_msg) {
            xcall(p, XC_CHILD_ADD, (uint64_t)(uintptr_t)h, 0, 0, 0, NULL, false);
            if (pid_t pp = tt_xwin_owner(p, NULL)) xwatch_parent(pp);   /* its process may end without destroying it */
        }
        sync_toplevel(w);
        embed_sync(w);   /* its pixels and input go to the new parent's process, or come back */
        if (old_ww) tt_wl_sync_gl_children(old_ww);
        window_event(0x800Fu /* EVENT_OBJECT_PARENTCHANGE */, w);
        if (!tt_window_get(h) || w->destroyed) return NULL;
        if (new_parent && tt_is_child(w)) {
            bool glob_act = (__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE) == h);
            bool loc_act = !glob_act && (queue_active_window(w) == h);
            if (glob_act || loc_act) {
                tt_window *next_w = next_active_zorder(w, glob_act, true);
                if (!next_w) next_w = next_active_zorder(w, glob_act, false);
                if (glob_act) activate_change(next_w);
                else activate_local_change(w, next_w);
                if (!tt_window_get(h) || w->destroyed) return NULL;
            }
        }
    }
    set_window_pos_internal(h, (HWND)0 /* HWND_TOP */, (int)rx, (int)ry, 0, 0, SWP_NOSIZE, changed);
    if (top_to_child_vis && (w = tt_window_get(h)) && !w->destroyed) {
        show_window(h, 5 /* SW_SHOW */, false, nullptr, false);
    } else if (was_vis && (w = tt_window_get(h)) && !w->destroyed) {
        if (!w->thread || w->thread == tt_ensure_thread()) call_wndproc(w, WM_SHOWWINDOW, TRUE, 0);
        else send_message(h, WM_SHOWWINDOW, TRUE, 0);
    }
    return o ? o : (was_msg ? message_window() : tt_GetDesktopWindow());   /* a top-level window's parent is the desktop or message root */
}
WINAPI HWND tt_user32::tt_GetDesktopWindow(void) { return HWND_FROM_INDEX(DESKTOP_INDEX); }
static WINAPI TT_NOSP HWND tt_GetShellWindow(void) { return tt_get_shell_window_for_desk(get_thread_desktop_obj(ensure_thread_ms())); }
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
static WINAPI __attribute__((noinline, cold)) void zlist_insert_by_zorder_locked_ms(tt_window *w)
{
    zlist_insert_by_zorder_locked(w);
}
static WINAPI TT_NOSP __attribute__((noipa)) tt_window *sibling_step(tt_window *w, bool next)
{
    if (!w || !w->zlist_kind) return NULL;
    tt_window **first = nullptr, **last = nullptr, *zp = nullptr; uint8_t kind = 0;
    bool found = zlist_endpoints_locked(w->parent, w->message_only, &zp, &kind, &first, &last, false);
    if (__builtin_expect(!found || w->zlist_kind != kind || w->zparent != zp || w->zparent_hwnd != w->parent, 0))
        zlist_insert_by_zorder_locked_ms(w);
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
        if (parent ? c->parent == parent : (!c->parent && !tt_is_child(c) && c->message_only == msg_only)) {
            if (tt::try_vec_grow(out, out.size() + 1u)) out.push_back(c->hwnd);
        }
    }
}
void tt_user32::descendants(HWND parent, std::vector<HWND> &out)   /* depth-first, parents before their children; win_lock held */
{
    std::vector<HWND> stack, kids;
    std::unordered_set<HWND> seen;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(seen, 1u)) return;
    seen.insert(parent);
    stack.push_back(parent);
    while (!stack.empty()) {
        HWND cur = stack.back();
        stack.pop_back();
        if (cur != parent) {
            if (!tt::try_vec_grow(out, out.size() + 1u)) break;
            out.push_back(cur);
        }
        kids.clear();
        sorted_children(cur, kids);
        for (size_t i = kids.size(); i-- > 0; ) {
            HWND k = kids[i];
            if (seen.count(k)) continue;
            if (!tt::try_vec_grow(stack, stack.size() + 1u) || !tt::try_hash_insert_probe(seen, 1u)) continue;
            seen.insert(k);
            stack.push_back(k);
        }
    }
}
static WINAPI __attribute__((noinline, cold)) HWND get_window_foreign(HWND h, UINT cmd)
{
    if (h == tt_GetDesktopWindow() || h == message_window()) {
        if (cmd == 5) {
            pthread_mutex_lock(&win_lock);
            tt_window *r = sibling_edge(NULL, true, h == message_window());
            pthread_mutex_unlock(&win_lock);
            return r ? r->hwnd : NULL;
        }
        if (cmd <= 6) return NULL;
        tt_set_last_error(1443 /* ERROR_INVALID_GW_COMMAND */);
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
    case 0: case 1: case 2: case 3: {
        if (!xi.parent) return NULL;
        std::vector<xm_win> kids;
        foreign_children((HWND)(uintptr_t)xi.parent, kids);
        if (kids.empty()) return NULL;
        if (cmd == 0) return kids.front().hwnd;
        if (cmd == 1) return kids.back().hwnd;
        for (size_t i = 0; i < kids.size(); i++) {
            if (kids[i].hwnd == h) {
                if (cmd == 2) return (i + 1 < kids.size()) ? kids[i + 1].hwnd : NULL;
                return (i > 0) ? kids[i - 1].hwnd : NULL;
            }
        }
        return NULL;
    }
    case 6: return NULL;
    default: tt_set_last_error(1443 /* ERROR_INVALID_GW_COMMAND */); return NULL;
    }
}
static WINAPI __attribute__((noinline, cold)) HWND get_window_foreign_child(HWND h)
{
    std::vector<xm_win> kids;
    foreign_children(h, kids);
    return kids.empty() ? NULL : kids[0].hwnd;
}
static WINAPI TT_NOSP HWND tt_GetWindow(HWND h, UINT cmd)
{
    tt_window *w = tt_window_get(h), *r = NULL;
    if (__builtin_expect(!w, 0)) return get_window_foreign(h, cmd);
    tt_mutex_lock_ms(&win_lock);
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
    default: tt_mutex_unlock_ms(&win_lock); tt_set_last_error(1443 /* ERROR_INVALID_GW_COMMAND */); return NULL;
    }
    tt_mutex_unlock_ms(&win_lock);
    if (!r && cmd == 5) return get_window_foreign_child(h);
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
    if (!r && h) {
        std::vector<xm_win> kids;
        foreign_children(h, kids);
        if (!kids.empty()) return kids[0].hwnd;
    }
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
    tt_window *ow = tt_window_get(c->owner), *hare = ow;
    while (ow && ow->parent) {
        ow = tt_window_get(ow->parent);
        if (hare && hare->parent) hare = tt_window_get(hare->parent);
        if (hare && hare->parent) hare = tt_window_get(hare->parent);
        if (ow && ow == hare) break;
    }
    return ow ? ow->hwnd : NULL;
}
static void set_owned_topmost_flags_locked(HWND root_owner, bool on)
{
    if (!has_direct_owned_locked(root_owner)) return;
    std::vector<HWND> stack;
    std::vector<tt_window *> owned;
    std::unordered_set<HWND> seen;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(seen, 1u)) return;
    seen.insert(root_owner);
    stack.push_back(root_owner);
    while (!stack.empty()) {
        HWND owner = stack.back();
        stack.pop_back();
        collect_direct_owned_zorder_locked(owner, owned);
        for (tt_window *c : owned) {
            if (seen.count(c->hwnd)) continue;
            if (on) c->exstyle |= 0x8u /* WS_EX_TOPMOST */;
            else c->exstyle &= ~0x8u;
            if (tt::try_vec_grow(stack, stack.size() + 1u) && tt::try_hash_insert_probe(seen, 1u)) {
                seen.insert(c->hwnd);
                stack.push_back(c->hwnd);
            }
        }
    }
}
static void collect_owned_locked(tt_window *root_owner, std::vector<HWND> &out)
{
    if (!root_owner || !has_direct_owned_locked(root_owner->hwnd)) return;
    std::vector<tt_window *> stack, owned;
    std::unordered_set<tt_window *> seen;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(seen, 1u)) return;
    seen.insert(root_owner);
    stack.push_back(root_owner);
    while (!stack.empty()) {
        tt_window *owner = stack.back();
        stack.pop_back();
        if (owner != root_owner) {
            if (!tt::try_vec_grow(out, out.size() + 1u)) break;
            out.push_back(owner->hwnd);
        }
        collect_direct_owned_zorder_locked(owner->hwnd, owned);
        for (size_t i = owned.size(); i-- > 0; ) {
            tt_window *c = owned[i];
            if (seen.count(c)) continue;
            if (!tt::try_vec_grow(stack, stack.size() + 1u) || !tt::try_hash_insert_probe(seen, 1u)) continue;
            seen.insert(c);
            stack.push_back(c);
        }
    }
}
namespace tt_user32 {
void collect_owned_windows(tt_window *owner, std::vector<HWND> &out)
{
    if (!owner || __atomic_load_n(&total_owned_count, __ATOMIC_ACQUIRE) == 0) return;
    pthread_mutex_lock(&win_lock);
    if (!owner->destroyed) collect_owned_locked(owner, out);
    pthread_mutex_unlock(&win_lock);
}
bool promote_topmost_owner(tt_window *ow, tt_window *topmost)
{
    bool moved = false;
    pthread_mutex_lock(&win_lock);
    if (ow && !ow->destroyed && topmost && !topmost->destroyed && !(ow->exstyle & 0x8u) &&
        !ow->parent && !tt_is_child(ow) && !ow->message_only &&
        !topmost->parent && !tt_is_child(topmost) && !topmost->message_only) {
        auto owned_by_ow = [&](tt_window *c) {
            tt_window *hare = c;
            while (c) {
                HWND r = owner_root_locked(c);
                if (!r || r == ow->hwnd) return r != NULL;
                c = tt_window_get(r);
                for (int step = 0; step < 2 && hare; step++) {
                    HWND hr = owner_root_locked(hare);
                    hare = hr ? tt_window_get(hr) : nullptr;
                }
                if (c && c == hare) return false;
            }
            return false;
        };
        bool already_below = ow->zorder > topmost->zorder;
        if (already_below) {   /* ow's own owned popups may sit between them */
            for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
                if (c != ow && c != topmost && !c->destroyed && !c->parent && !tt_is_child(c) && !c->message_only &&
                    c->zorder > topmost->zorder && c->zorder < ow->zorder && !owned_by_ow(c)) { already_below = false; break; }
            }
        }
        if (!already_below) {
            insert_below_locked(ow, topmost);
            place_owned_above_locked(ow, nullptr);   /* its other owned popups stay above it (win.c:12224) */
            moved = true;
        }
        if (tt::try_hash_insert_probe(promoted_owners, 1u))
            promoted_owners.insert(ow->hwnd);
    }
    pthread_mutex_unlock(&win_lock);
    return moved;
}
}
static void place_owned_above_locked(tt_window *root_owner, std::vector<HWND> *notified, int)
{
    if (!root_owner || !has_direct_owned_locked(root_owner->hwnd)) return;
    std::vector<tt_window *> stack, owned;
    std::unordered_set<tt_window *> seen;
    if (!tt::try_vec_grow(stack, 1u) || !tt::try_hash_insert_probe(seen, 1u)) return;
    seen.insert(root_owner);
    stack.push_back(root_owner);
    while (!stack.empty()) {
        tt_window *owner = stack.back();
        stack.pop_back();
        collect_direct_owned_zorder_locked(owner->hwnd, owned);
        size_t w = 0;
        for (size_t i = 0; i < owned.size(); i++)
            if (!seen.count(owned[i])) owned[w++] = owned[i];
        owned.resize(w);
        if (notified) {
            for (tt_window *c : owned) {
                if (tt::try_vec_grow(*notified, notified->size() + 1u)) notified->push_back(c->hwnd);
            }
        }
        /* Insert top-to-bottom directly above owner so each subsequent owned window lands below
         * previously placed higher-z siblings, preserving their relative z-order above owner;
         * do not pull a topmost owned window down into the non-topmost band. */
        for (size_t i = 0; i < owned.size(); i++) {
            if (!((owned[i]->exstyle & 0x8u) && !(owner->exstyle & 0x8u) && owned[i]->zorder < owner->zorder))
                insert_above_locked(owned[i], owner);
        }
        for (size_t i = owned.size(); i-- > 0; ) {
            tt_window *c = owned[i];
            if (seen.count(c)) continue;
            if (tt::try_vec_grow(stack, stack.size() + 1u) && tt::try_hash_insert_probe(seen, 1u)) {
                seen.insert(c);
                stack.push_back(c);
            }
        }
    }
}
static void unpromote_owners_locked(tt_window *w)
{
    if (!w->owner || promoted_owners.empty()) return;
    tt_window *o = w, *hare = w;
    for (;;) {
        tt_window *ow = tt_window_get(owner_root_locked(o));
        if (!ow || ow == w || ow == o) break;
        if (promoted_owners.count(ow->hwnd)) {
            std::vector<HWND> owned;
            collect_owned_locked(ow, owned);
            bool tm = false;
            for (HWND x : owned) if (tt_window *c = tt_window_get(x); c && (c->exstyle & 0x8u)) { tm = true; break; }
            if (!tm) promoted_owners.erase(ow->hwnd);
        }
        o = ow;
        for (int step = 0; step < 2 && hare; step++) {
            HWND hr = owner_root_locked(hare);
            hare = hr ? tt_window_get(hr) : nullptr;
        }
        if (hare && o == hare) break;
    }
}
static tt_window *owner_chain_root_locked(tt_window *w)
{
    tt_window *cur = w, *hare = w;
    while (cur && cur->owner) {
        tt_window *ow = tt_window_get(owner_root_locked(cur));
        if (!ow || ow == cur || ow->destroyed) break;
        cur = ow;
        for (int step = 0; step < 2 && hare && hare->owner; step++) {
            tt_window *hw = tt_window_get(owner_root_locked(hare));
            hare = (hw && hw != hare && !hw->destroyed) ? hw : nullptr;
        }
        if (hare && cur == hare) break;
    }
    return cur;
}
static tt_window *lowest_topmost_locked(tt_window *skip)
{
    tt_window *skip_root = skip ? owner_chain_root_locked(skip) : nullptr;
    tt_window *best = NULL;
    for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
        if (c == skip || c->destroyed || c->parent || tt_is_child(c) || c->message_only) continue;
        if (!(c->exstyle & 0x8u)) {
            if (!promoted_owners.count(c->hwnd)) continue;
            if (skip_root && owner_chain_root_locked(c) == skip_root) continue;
        }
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
    struct OwnerChain {
        tt_window *inline_buf[32];
        size_t inline_n = 0;
        std::vector<tt_window *> extra;
        bool push(tt_window *ow) {
            if (inline_n < 32) { inline_buf[inline_n++] = ow; return true; }
            if (!tt::try_vec_grow(extra, extra.size() + 1)) return false;
            extra.push_back(ow);
            return true;
        }
        size_t size() const { return inline_n + extra.size(); }
        tt_window *operator[](size_t i) const { return i < inline_n ? inline_buf[i] : extra[i - inline_n]; }
    };
    auto collect_nontopmost_owners = [&](tt_window *x, OwnerChain &owners) {
        tt_window *cur = x, *hare = x;
        while (cur && cur->owner) {
            tt_window *ow = tt_window_get(owner_root_locked(cur));
            if (!ow || ow == cur || ow->destroyed || (ow->exstyle & 0x8u)) break;
            if (!owners.push(ow)) break;
            cur = ow;
            for (int step = 0; step < 2 && hare && hare->owner; step++) {
                tt_window *hw = tt_window_get(owner_root_locked(hare));
                hare = (hw && hw != hare && !hw->destroyed && !(hw->exstyle & 0x8u)) ? hw : nullptr;
            }
            if (hare && cur == hare) break;
        }
    };
    auto raise_nontopmost_owners = [&](tt_window *x) {
        if (no_owner_zorder || !x->owner) return;
        OwnerChain owners;
        collect_nontopmost_owners(x, owners);
        for (size_t i = owners.size(); i-- > 0; ) {
            if (tt_window *lt = lowest_topmost_locked(owners[i])) insert_below_locked(owners[i], lt);
            else place_top(owners[i]);
            place_owned_above_locked(owners[i], nullptr);
        }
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
                unpromote_owners_locked(root);
                if (root != w) unpromote_owners_locked(w);
                if (tt_window *lt = lowest_topmost_locked(root)) insert_below_locked(root, lt);
                else place_top(root);
                if (!no_owner_zorder) place_owned_above_locked(root, owned_notified);
                if (root != w) {
                    if (tt_window *lt = lowest_topmost_locked(w)) insert_below_locked(w, lt);
                    else place_top(w);
                    if (!no_owner_zorder) place_owned_above_locked(w, nullptr);
                }
            }
        } else {
            place_top(w);
        }
    } else if (after == (HWND)0) {   /* HWND_TOP */
        if (toplevel) promoted_owners.erase(w->hwnd);
        if (toplevel && !(w->exstyle & 0x8u)) {
            raise_nontopmost_owners(w);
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
            unpromote_owners_locked(w);
        }
        if (toplevel && !no_owner_zorder && w->owner) {
            OwnerChain owners;
            collect_nontopmost_owners(w, owners);
            size_t n = owners.size();
            if (n > 0) {
                for (size_t i = 0; i < n; i++) promoted_owners.erase(owners[i]->hwnd);
                tt_window *base = owners[n - 1];
                place_bottom(base);
                for (size_t i = n - 1; i-- > 0; ) {
                    insert_above_locked(owners[i], base);
                    base = owners[i];
                }
                insert_above_locked(w, base);
            } else {
                place_bottom(w);
            }
            place_owned_above_locked(w, owned_notified);
        } else {
            place_bottom(w);
            if (toplevel && !no_owner_zorder) place_owned_above_locked(w, owned_notified);
        }
    } else if (tt_window *a = tt_window_get(after); a && a != w && a->parent == w->parent && (w->parent || a->message_only == w->message_only)) {
        if (toplevel) {
            bool a_tm = (a->exstyle & 0x8u) != 0;
            bool tm = false;
            if (a_tm && no_owner_zorder) tm = true;   /* SWP_NOOWNERZORDER: topmost also below the lowest topmost window (Win11 26100) */
            else if (a_tm) {
                tt_window *below_a = sibling_step(a, true);
                if (below_a == w) below_a = sibling_step(below_a, true);
                tm = below_a && (below_a->exstyle & 0x8u) != 0;
            }
            if (tm) w->exstyle |= 0x8u;
            else w->exstyle &= ~0x8u;
            promoted_owners.erase(w->hwnd);
            if (!no_owner_zorder) set_owned_topmost_flags_locked(w->hwnd, tm);
            if (!tm) unpromote_owners_locked(w);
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
static WINAPI __attribute__((noinline, cold)) HWND get_last_active_popup_missing(HWND h)
{
    if (tt_xwin_owner(h, NULL)) return h;
    tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    return NULL;
}
static WINAPI TT_NOSP HWND tt_GetLastActivePopup(HWND h)
{
    if (__builtin_expect(!tt_window_get(h), 0))
        return get_last_active_popup_missing(h);
    tt_mutex_lock_ms(&win_lock);
    HWND cur = h;
    for (int d = 0; d < 64; d++) {
        HWND found = NULL;
        for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
            if (!c->destroyed && !c->parent && !tt_is_child(c) && !c->message_only &&
                c->owner == cur && c->visible) {
                found = c->hwnd;
                break;
            }
        }
        if (!found || found == cur) break;
        cur = found;
    }
    tt_mutex_unlock_ms(&win_lock);
    return cur;
}
static WINAPI __attribute__((noinline, cold)) DWORD get_window_thread_process_id_cold(HWND h, DWORD *pid)
{
    if (tt_window *w = tt_window_get(h); w && !w->thread) {
        if (pid) {
            DWORD p = tt_win_id(1);
            (void)tt_poke_copy(pid, &p, sizeof p);
        }
        return tt_win_id(1);
    }
    if (h == tt_GetDesktopWindow() || h == message_window()) {
        if (pid) {
            DWORD p = tt_win_id(tt_self_pid());
            (void)tt_poke_copy(pid, &p, sizeof p);
        }
        return tt_win_id(tt_ensure_thread()->tid);
    }
    uint32_t tid = 0; pid_t p = tt_xwin_owner(h, &tid);
    if (!p) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (pid) *pid = tt_win_id(p);
    return tt_win_id(tid);
}
static WINAPI TT_NOSP DWORD tt_GetWindowThreadProcessId(HWND h, DWORD *pid)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w || !w->thread, 0)) return get_window_thread_process_id_cold(h, pid);
    if (pid) *pid = tt_win_id(tt_self_pid());
    return tt_win_id(w->thread->tid);
}

static std::vector<HWND> g_tray_minimized;
static pthread_mutex_t g_tray_lock = PTHREAD_MUTEX_INITIALIZER;
static HWND g_shell_tray_hwnd = nullptr;
static LRESULT WINAPI shell_tray_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x0111 /* WM_COMMAND */) {
        WORD id = (WORD)(wp & 0xFFFFu);
        if (id == 419 /* TRAY_MINIMIZE_ALL */) {
            tt::BoxVec<HWND> to_min;
            if (!to_min.v) return 0;
            pthread_mutex_lock(&win_lock);
            for (tt_window *c = top_zlist.first; c; c = c->next_sib) {
                if (!c->destroyed && c->visible && !c->minimized && !c->message_only && !tt_is_child(c)) {
                    if (!tt::try_vec_grow(*to_min.v, to_min.v->size() + 1u)) break;
                    to_min.v->push_back(c->hwnd);
                }
            }
            pthread_mutex_unlock(&win_lock);
            {
                std::vector<HWND> saved;
                bool saved_ok = tt::try_vec_grow(saved, to_min.v->size());
                if (saved_ok) saved = *to_min.v;
                tt::SysvScopedLock tl(g_tray_lock);
                if (saved_ok) g_tray_minimized = std::move(saved);
                else g_tray_minimized.clear();
            }
            for (HWND th : *to_min.v) tt_ShowWindow(th, SW_MINIMIZE);
            return 0;
        }
        if (id == 416 /* TRAY_MINIMIZE_ALL_UNDO */) {
            tt::BoxVec<HWND> to_res;
            if (!to_res.v) return 0;
            {
                tt::SysvScopedLock tl(g_tray_lock);
                *to_res.v = std::move(g_tray_minimized);
                g_tray_minimized.clear();
            }
            for (HWND th : *to_res.v) {
                if (tt_window *c = tt_window_get(th); c && !c->destroyed && c->minimized)
                    tt_ShowWindow(th, SW_RESTORE);
            }
            return 0;
        }
    }
    return tt_DefWindowProcW(h, m, wp, lp);
}
TT_IMAGE_PROCS("user32", wndproc_shell_tray, (void *)shell_tray_wndproc)
static HWND ensure_shell_tray_wnd()
{
    HWND existing = __atomic_load_n(&g_shell_tray_hwnd, __ATOMIC_ACQUIRE);
    if (existing) return existing;
    tt::SysvScopedLock tl(g_tray_lock);
    if (g_shell_tray_hwnd) return g_shell_tray_hwnd;
    static tt_class tray_cls = {};
    static const WCHAR tray_name[] = { 'S','h','e','l','l','_','T','r','a','y','W','n','d',0 };
    if (!tray_cls.name[0]) {
        memcpy(tray_cls.name, tray_name, sizeof tray_name);
        tray_cls.atom = tt_user_atom_add(tray_name);
        tray_cls.proc = shell_tray_wndproc;
        tray_cls.unicode = true;
    }
    tt_window *w = (tt_window *)calloc(1, sizeof *w);
    if (!w) return nullptr;
    int idx = -1;
    pthread_mutex_lock(&win_lock);
    for (int i = MAX_WINDOWS - 1; i >= 1; i--) {
        if (!windows[i] && i != DESKTOP_INDEX && i != MESSAGE_INDEX) { idx = i; break; }
    }
    HWND nh = (idx > 0) ? HWND_FROM_INDEX(idx) : nullptr;
    if (!nh || idx <= 0) {
        pthread_mutex_unlock(&win_lock);
        free(w);
        return nullptr;
    }
    w->hwnd = nh;
    w->cls = &tray_cls;
    w->proc = shell_tray_wndproc;
    w->style = WS_POPUP;
    w->exstyle = WS_EX_TOOLWINDOW;
    w->unicode = w->proc_unicode = true;
    w->enabled = true;
    w->title = (WCHAR *)calloc(1, sizeof(WCHAR));
    __atomic_store_n(&win_actctx[idx], (void *)nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&windows[idx], w, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&win_lock);
    __atomic_store_n(&g_shell_tray_hwnd, nh, __ATOMIC_RELEASE);
    return nh;
}

int tt_user32::wcscmp_ci(const WCHAR *a, const WCHAR *b) { for (; *a && tt_upcase16_hot(*a) == tt_upcase16_hot(*b); a++, b++) {} return tt_upcase16_hot(*a) - tt_upcase16_hot(*b); }
/* FindWindowEx: children of parent (NULL or the desktop: top-level windows; HWND_MESSAGE: message-only
 * windows) after 'after' in z-order */
/* FindWindowEx: children of parent (NULL or the desktop: top-level windows; HWND_MESSAGE: message-only
 * windows) after 'after' in z-order. Other processes' windows count, as on Windows (a second instance
 * finds the first one's window): after this process's own. */
static WINAPI HWND find_window_ex(HWND parent, HWND after, const void *cls, const void *title, bool unicode)
{
    if (parent == message_window()) parent = HWND_MESSAGE;   /* the message root (GetAncestor of a message-only window) */
    bool top = !parent || parent == tt_GetDesktopWindow() || parent == HWND_MESSAGE;
    if (!top && !tt_window_get(parent) && !tt_xwin_owner(parent, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return NULL; }
    std::vector<WCHAR> want_title;
    bool has_title = false;
    if (title) {
        if (unicode) {
            size_t tlen = 0, tchars = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)title, SIZE_MAX / sizeof(WCHAR), &tlen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            if (!tt::checked_add(tlen, (size_t)1, &tchars) || !tt::try_vec_grow(want_title, tchars)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL;
            }
            want_title.resize(tchars);
            if (tlen && !tt_peek_copy(want_title.data(), title, tlen * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            want_title[tlen] = 0;
        } else {
            size_t alen = 0;
            if (!tt_safe_cstrnlen((const char *)title, SIZE_MAX, &alen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            std::string atitle;
            if (alen) {
                if (!tt::try_str_reset_resize(atitle, alen)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
                if (!tt_peek_copy(&atitle[0], title, alen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            }
            WCHAR *t = tt_acp2w(atitle.c_str(), -1);
            if (!t) return NULL;
            size_t wn = tt_wcslen(t);
            if (!tt::try_vec_grow(want_title, wn + 1)) { free(t); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
            want_title.assign(t, t + wn + 1);
            free(t);
        }
        has_title = true;
    }
    WCHAR cls_snap_w[257] = {};
    const void *safe_cls = cls;
    bool safe_cls_uni = unicode;
    if (cls && (uintptr_t)cls >= 0x10000) {
        if (unicode) {
            size_t clen = 0;
            if (!tt_safe_cwcsnlen((const WCHAR *)cls, SIZE_MAX / sizeof(WCHAR), &clen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            if (clen > 256) return NULL;
            if (clen && !tt_peek_copy(cls_snap_w, cls, clen * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            cls_snap_w[clen] = 0;
        } else {
            size_t clen = 0;
            if (!tt_safe_cstrnlen((const char *)cls, SIZE_MAX, &clen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            if (clen > 1024) return NULL;
            char ca[1025];
            if (clen && !tt_peek_copy(ca, cls, clen)) { tt_set_last_error(ERROR_NOACCESS_); return NULL; }
            ca[clen] = 0;
            int wn = clen == 0 ? 0 : tt_acp_to_utf16(ca, (int)clen, nullptr, 0);
            if (wn < 0 || wn > 256) return NULL;
            if (wn > 0) tt_acp_to_utf16(ca, (int)clen, cls_snap_w, wn);
            cls_snap_w[wn] = 0;
        }
        safe_cls = cls_snap_w;
        safe_cls_uni = true;
    }
    class_key k(safe_cls, safe_cls_uni);
    bool started = !after;
    /* NULL parent: search top-level windows first, then message-only windows, but not after a top-level one (Win11 26100, wave_1076) */
    std::vector<xm_win> cached_msg_others;
    bool have_cached_msg = false;
    for (int pass = 0; pass < (!parent && !(after && started) ? 2 : 1); pass++) {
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
        if (top) {
            if (pass == 0 && !parent && !(after && started)) {
                foreign_toplevels_both(others, cached_msg_others);
                have_cached_msg = true;
            } else if (pass == 1 && have_cached_msg) {
                others = std::move(cached_msg_others);
            } else {
                foreign_toplevels_ex(others, msg);
            }
        } else {
            foreign_children(parent, others);
        }
        for (const xm_win &w : others) {
            if (!started) { started = w.hwnd == after; continue; }
            if (foreign_match(w, safe_cls, has_title ? want_title.data() : NULL, true)) return w.hwnd;
        }
        if (!msg && top && !after && (!cls || (!k.atom && wcscmp_ci(k.name, (const WCHAR *)u"Shell_TrayWnd") == 0)) &&
            (!has_title || !want_title[0])) {
            return ensure_shell_tray_wnd();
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
    if (!tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::BoxVec<HWND> list(false);   /* preserve i386 fs:0 across WNDENUMPROC */
    if (!list.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    pthread_mutex_lock(&win_lock); sorted_children(NULL, *list.v); pthread_mutex_unlock(&win_lock);
    size_t local = list.v->size();
    foreign_toplevels(*list.v);
    for (size_t i = 0; i < list.v->size(); i++) {
        HWND h = (*list.v)[i];
        if ((i < local ? tt_window_get(h) != NULL : tt_xwin_owner(h, NULL) != 0) && !fn(h, lp)) return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumThreadWindows(DWORD tid, wndenum_fn fn, LPARAM lp)
{
    if (!tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::BoxVec<HWND> list(false);   /* preserve i386 fs:0 across WNDENUMPROC */
    if (!list.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tid = tt_linux_id(tid);
    {
        std::vector<HWND> all;
        pthread_mutex_lock(&win_lock);
        sorted_children(NULL, all); sorted_children(NULL, all, true);
        for (HWND h : all) {
            tt_window *w = tt_window_get(h);
            if (w && w->thread && (DWORD)w->thread->tid == tid) {
                if (!tt::try_vec_grow(*list.v, list.v->size() + 1u)) break;
                list.v->push_back(h);
            }
        }
        pthread_mutex_unlock(&win_lock);
    }
    size_t local = list.v->size();
    if (list.v->empty()) foreign_thread_toplevels(tid, *list.v);   /* a thread of another process */
    if (list.v->empty()) {
        bool alive = false;
        if (tid) {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next)
                if ((DWORD)t->tid == tid) { alive = true; break; }
        }
        if (!alive && tid) {
            pid_t owner = 0;
            alive = tt_thread_scope(tid, &owner) != TT_SCOPE_NONE;
        }
        if (!alive) tt_set_last_error(ERROR_INVALID_PARAMETER);
        return TRUE;
    }
    for (size_t i = 0; i < list.v->size(); i++) {
        HWND h = (*list.v)[i];
        if ((i < local ? tt_window_get(h) != NULL : tt_xwin_owner(h, NULL) != 0) && !fn(h, lp)) return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_EnumChildWindows(HWND p, wndenum_fn fn, LPARAM lp)
{
    if (!p || p == tt_GetDesktopWindow()) return tt_EnumWindows(fn, lp);
    if (!tt_window_get(p) && !tt_xwin_owner(p, NULL)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (!tt_code_callable((const void *)fn)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::BoxVec<HWND> list(false);   /* preserve i386 fs:0 across WNDENUMPROC */
    if (!list.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (tt_window_get(p)) {
        pthread_mutex_lock(&win_lock); descendants(p, *list.v); pthread_mutex_unlock(&win_lock);
        /* children in other processes (SetParent across processes) and theirs: after our own */
        const size_t nlocal = list.v->size();
        std::vector<HWND> xs;
        auto append_xkids = [&](HWND r) {
            xs.clear();
            xchildren_of(r, xs);
            for (HWND x : xs) {
                if (tt::try_vec_grow(*list.v, list.v->size() + 1u)) list.v->push_back(x);
                std::vector<xm_win> sub; foreign_descendants(x, sub);
                for (const xm_win &w : sub)
                    if (tt::try_vec_grow(*list.v, list.v->size() + 1u)) list.v->push_back(w.hwnd);
            }
        };
        append_xkids(p);
        for (size_t i = 0; i < nlocal; i++) append_xkids((*list.v)[i]);
    } else if (tt_xwin_owner(p, NULL)) {
        std::vector<xm_win> sub; foreign_descendants(p, sub);
        for (const xm_win &w : sub)
            if (tt::try_vec_grow(*list.v, list.v->size() + 1u)) list.v->push_back(w.hwnd);
    } else { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return FALSE; }
    if (list.v->empty()) return FALSE;   /* no children: FALSE, as Windows (user32:win:401) */
    for (HWND h : *list.v) {
        if ((tt_window_get(h) || tt_xwin_owner(h, NULL)) && !fn(h, lp)) return FALSE;
    }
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
    static void *gmfn_slot = nullptr;
    auto gmfn = (gmfn_w_t)tt_cached_builtin(&gmfn_slot, "kernel32", "GetModuleFileNameW");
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
    static void *gmfn_slot = nullptr;
    auto gmfn = (gmfn_a_t)tt_cached_builtin(&gmfn_slot, "kernel32", "GetModuleFileNameA");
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

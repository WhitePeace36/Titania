/* user32_events.cpp: DefWindowProc, moving and sizing toplevels, backend events (Wayland thread), hot keys (split from user32.cpp) */
#include "user32_internal.h"
#include "user_focus.h"
#include "portal.h"
#include "util/guest_copy.h"
#include "util/keep_errno.h"
#include "util/peek_len.h"
#include "util/run_dir.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/box_vec.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include "user32_rawpads.h"
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>

/* ------------------------------------------------------------------ DefWindowProc */

LRESULT tt_nc_hittest(HWND h, POINT pt);                        /* nonclient.cpp */
void tt_nc_paint(HWND h, WPARAM wp = 1);
LRESULT tt_nc_mouse(HWND h, UINT m, WPARAM wp, LPARAM lp);
bool tt_nc_syscommand(HWND h, WPARAM wp, LPARAM lp);
bool tt_nc_key(HWND h, UINT m, WPARAM wp, LPARAM lp);
void tt_menu_cancel_mode(HWND h);                               /* menu.cpp */
void tt_menu_paint_bar(HWND h, HDC dc, const RECT &r);
void tt_scroll_created(HWND h, DWORD style);                    /* scrollbar.cpp */
void tt_scroll_paint_nc(HWND h, HDC dc, bool whole);
WINAPI bool tt_menu_in_mode(void);
HANDLE tt_ux_dialog_ctlcolor(HWND dlg, UINT msg, HDC hdc, HWND child); /* shell_ext.cpp */
void tt_wl_sync_gl_children(struct tt_wl_window *ww);
POINT default_min_track(DWORD style, DWORD ex, const RECT &ins);   /* user32_window.cpp */
void tool_min_track(DWORD style, DWORD ex, POINT *min);
[[gnu::noinline]] static LRESULT defwndproc_print(HWND h, tt_window *w, WPARAM wp, LPARAM lp)
{
    if (!w) return 0;
    if (lp & 0x01 /* PRF_CHECKVISIBLE */) {
        bool vis = true;
        for (tt_window *p = w; p; p = (p->parent && tt_is_child(p)) ? tt_window_get(p->parent) : nullptr)
            if (!p->visible) { vis = false; break; }
        if (!vis) return 0;
    }
    typedef int (WINAPI *savedc_t)(HDC);
    typedef BOOL (WINAPI *restdc_t)(HDC, int);
    typedef int (WINAPI *icr_t)(HDC, int, int, int, int);
    typedef BOOL (WINAPI *ovo_t)(HDC, int, int, POINT *);
    typedef HBRUSH (WINAPI *gscb_t)(int);
    typedef int (WINAPI *fr_t)(HDC, const RECT *, HBRUSH);
    typedef BOOL (WINAPI *de_t)(HDC, RECT *, UINT, UINT);
    static void *s_sd, *s_rd, *s_icr, *s_ovo, *s_gscb, *s_fr, *s_frm, *s_de;
    auto pSave = (savedc_t)tt_cached_builtin(&s_sd, "gdi32", "SaveDC");
    auto pRest = (restdc_t)tt_cached_builtin(&s_rd, "gdi32", "RestoreDC");
    auto pIcr  = (icr_t)tt_cached_builtin(&s_icr, "gdi32", "IntersectClipRect");
    auto pOvo  = (ovo_t)tt_cached_builtin(&s_ovo, "gdi32", "OffsetViewportOrgEx");
    struct PrintDcGuard {
        restdc_t rest;
        HDC dc;
        int sv;
        static void undo(void *p)
        {
            auto *g = static_cast<PrintDcGuard *>(p);
            if (!g) return;
            PrintDcGuard copy = *g;
            delete g;
            if (copy.sv && copy.rest) copy.rest(copy.dc, copy.sv);
        }
    };
    HDC dc = (HDC)wp;
    RECT wc = tt_rect_load(&w->client);
    bool do_nc = (lp & 0x02 /* PRF_NONCLIENT */) != 0;
    if (do_nc && dc) {
        auto pGscb = (gscb_t)tt_cached_builtin(&s_gscb, "user32", "GetSysColorBrush");
        auto pFill = (fr_t)tt_cached_builtin(&s_fr, "user32", "FillRect");
        auto pFrm  = (fr_t)tt_cached_builtin(&s_frm, "user32", "FrameRect");
        auto pEdge = (de_t)tt_cached_builtin(&s_de, "user32", "DrawEdge");
        RECT r0 = tt_rect_load(&w->rect);
        RECT wr = { 0, 0, r0.right - r0.left, r0.bottom - r0.top };
        if (wr.right > 0 && wr.bottom > 0) {
            tt_nc_parts n; tt_nc_layout(w, &n);
            int ncsv = pSave ? pSave(dc) : 0;
            auto *ncg = ncsv ? new (std::nothrow) PrintDcGuard{ pRest, dc, ncsv } : nullptr;
            tt::UnwindUndo nc_undo(ncg, PrintDcGuard::undo);
            HBRUSH face = pGscb ? pGscb(15 /* COLOR_BTNFACE */) : nullptr;
            if (pFill && face) {
                RECT strips[4] = {
                    { 0, 0, wr.right, wc.top },
                    { 0, wc.bottom, wr.right, wr.bottom },
                    { 0, wc.top, wc.left, wc.bottom },
                    { wc.right, wc.top, wr.right, wc.bottom },
                };
                for (const RECT &s : strips)
                    if (s.right > s.left && s.bottom > s.top) pFill(dc, &s, face);
            }
            if ((w->style & WS_THICKFRAME) || (w->style & WS_DLGFRAME) || (w->exstyle & 0x1 /* WS_EX_DLGMODALFRAME */)) {
                RECT er = wr;
                if (pEdge) pEdge(dc, &er, 0x5 /* EDGE_RAISED */, 0xF /* BF_RECT */);
            } else if (w->style & WS_BORDER) {
                HBRUSH wfr = pGscb ? pGscb(6 /* COLOR_WINDOWFRAME */) : nullptr;
                if (pFrm && wfr) pFrm(dc, &wr, wfr);
            }
            RECT cap = n.caption;
            if (cap.right <= cap.left && !tt_is_child(w) && ((w->style & WS_CAPTION) == WS_CAPTION) &&
                n.frame.top > n.border && !w->fullscreen && !__atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE))
                cap = { n.border, n.border, wr.right - n.border, n.frame.top };
            if (cap.right > cap.left && cap.bottom > cap.top && pFill && pGscb) {
                if (HBRUSH cbr = pGscb(2 /* COLOR_ACTIVECAPTION */)) pFill(dc, &cap, cbr);
            }
            if (n.menu.right > n.menu.left && n.menu.bottom > n.menu.top) tt_menu_paint_bar(h, dc, n.menu);
            if (n.edge.right > n.edge.left && n.edge.bottom > n.edge.top && pEdge) {
                RECT er = n.edge;
                pEdge(dc, &er, 0xA /* EDGE_SUNKEN */, 0xF /* BF_RECT */);
            }
            if ((n.vscroll.right > n.vscroll.left && n.vscroll.bottom > n.vscroll.top) ||
                (n.hscroll.right > n.hscroll.left && n.hscroll.bottom > n.hscroll.top))
                tt_scroll_paint_nc(h, dc, true);
            if (n.sizebox.right > n.sizebox.left && n.sizebox.bottom > n.sizebox.top && pFill && face)
                pFill(dc, &n.sizebox, face);
            nc_undo.end();
            delete ncg;
            if (ncsv && pRest) pRest(dc, ncsv);
            tt_set_last_error(0);
        }
    }
    bool do_client_pass = (lp & (0x08 /* PRF_ERASEBKGND */ | 0x04 /* PRF_CLIENT */ | 0x10 /* PRF_CHILDREN */)) != 0;
    if (do_client_pass) {
        int clsv = (do_nc && dc && pSave) ? pSave(dc) : 0;
        auto *clg = clsv ? new (std::nothrow) PrintDcGuard{ pRest, dc, clsv } : nullptr;
        tt::UnwindUndo cl_undo(clg, PrintDcGuard::undo);
        if (do_nc && dc) {
            if (pIcr) pIcr(dc, wc.left, wc.top, wc.right, wc.bottom);
            if (pOvo && (wc.left || wc.top)) pOvo(dc, wc.left, wc.top, nullptr);
        }
        if (lp & 0x08 /* PRF_ERASEBKGND */) send_message(h, WM_ERASEBKGND, wp, 0);
        if (lp & 0x04 /* PRF_CLIENT */) send_message(h, 0x0318 /* WM_PRINTCLIENT */, wp, lp);
        if ((lp & (0x10 /* PRF_CHILDREN */ | 0x04 /* PRF_CLIENT */)) == (0x10 | 0x04)) {
            auto *kids = new (std::nothrow) std::vector<HWND>();
            if (kids) {
                pthread_mutex_lock(&win_lock);
                sorted_children(h, *kids);
                pthread_mutex_unlock(&win_lock);
                tt::UnwindUndo kids_undo(kids, [](void *p) { delete static_cast<std::vector<HWND> *>(p); });
                for (int i = (int)kids->size() - 1; i >= 0; i--) {
                    HWND kh = (*kids)[i];
                    tt_window *cw = tt_window_get(kh);
                    if (!cw || cw->destroyed || !(cw->style & WS_VISIBLE)) continue;
                    RECT cr = cw->rect;
                    int ksv = (dc && pSave) ? pSave(dc) : 0;
                    auto *kg = ksv ? new (std::nothrow) PrintDcGuard{ pRest, dc, ksv } : nullptr;
                    tt::UnwindUndo k_undo(kg, PrintDcGuard::undo);
                    if (pIcr) pIcr(dc, cr.left, cr.top, cr.right, cr.bottom);
                    if (pOvo) pOvo(dc, cr.left, cr.top, nullptr);
                    send_message(kh, 0x0317 /* WM_PRINT */, wp, 0x02 | 0x04 | 0x08 | 0x10);
                    k_undo.end();
                    delete kg;
                    if (ksv && pRest) pRest(dc, ksv);
                }
                kids_undo.end();
                delete kids;
            }
        }
        cl_undo.end();
        delete clg;
        if (clsv && pRest) pRest(dc, clsv);
    }
    return 1;
}

static struct tt_wl_window *gl_ancestor_wl(tt_window *w)
{
    for (int d = 0; w && !w->wl && w->parent && d < 64; d++) w = tt_window_get(w->parent);
    return w ? w->wl : NULL;
}
/* ------------------------------------------------------------------ moving and sizing toplevels
 * Wayland clients cannot place their windows: the compositor moves and resizes them
 * (xdg_toplevel.move/resize) with the serial of the button press that started the drag. Windows'
 * ways of starting one all end here:
 *  - DefWindowProc's WM_NCLBUTTONDOWN on HTCAPTION or a sizing border (a real hit test, or an
 *    application sending it from its WM_LBUTTONDOWN to drag a borderless window) becomes
 *    WM_SYSCOMMAND SC_MOVE / SC_SIZE + WMSZ_*, whose DefWindowProc runs the modal loop below;
 *  - an application that tracks the mouse itself (SetCapture, then SetWindowPos with a new position
 *    on every WM_MOUSEMOVE while the button is down) cannot move anything on Wayland: its first such
 *    SetWindowPos starts the compositor's move instead, and when the move ends the capture window gets
 *    the WM_LBUTTONUP it would have seen, so it ends its drag (drag_by_setwindowpos).
 * The loop sends WM_ENTERSIZEMOVE, takes the capture (WM_CAPTURECHANGED to the previous holder),
 * keeps dispatching everything but mouse input (painting goes on) until the compositor gives the
 * pointer back, then releases the capture and sends WM_EXITSIZEMOVE. The button release went to the
 * compositor: GetKeyState(VK_LBUTTON) is up afterwards and no WM_LBUTTONUP arrives, as on Windows.
 * The window's position as the application sees it does not change (Wayland reports none), so
 * GetWindowRect, ScreenToClient and the mouse coordinates stay consistent with each other. */
WINAPI HWND tt_user32::set_capture(HWND h)
{
    HWND o = __atomic_exchange_n(&capture_hwnd, h, __ATOMIC_ACQ_REL);
    if (o) {
        if (tt_window *ow = tt_window_get(o))
            window_event(0x0009 /* EVENT_SYSTEM_CAPTUREEND */, ow);
    }
    if (h) {
        if (tt_window *hw = tt_window_get(h))
            window_event(0x0008 /* EVENT_SYSTEM_CAPTURESTART */, hw);
    }
    if (o) {
        if (tt_window_get(o))
            send_notify(o, 0x0215 /* WM_CAPTURECHANGED */, 0, (LPARAM)h);
    }
    return o;
}
/* Menu tracking takes capture on the owner even if the owner already holds capture (notifying it with
 * WM_CAPTURECHANGED while GUI_INMENUMODE is active), and releases capture when exiting menu mode. */
HWND tt_user_menu_capture(HWND h, bool enter)
{
    if (enter) {
        HWND o = __atomic_exchange_n(&capture_hwnd, h, __ATOMIC_ACQ_REL);
        if (o && tt_window_get(o)) send_notify(o, 0x0215 /* WM_CAPTURECHANGED */, 0, (LPARAM)h);
        return o;
    }
    HWND expected = h;
    if (__atomic_compare_exchange_n(&capture_hwnd, &expected, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
        if (tt_window *hw = tt_window_get(h); hw && !hw->destroying && !hw->ncdestroying) {
            window_event(0x0009 /* EVENT_SYSTEM_CAPTUREEND */, hw);
            send_notify(h, 0x0215 /* WM_CAPTURECHANGED */, 0, 0);
        }
    }
    return h;
}
/* Set around focus-driven SC_RESTORE so DefWindowProc restores without duplicate WM_ACTIVATE or leaking a sentinel lParam. */
static tt::FiberVal<HWND> focus_restore_hwnd;
bool tt_wl_minimize_pending(struct tt_wl_window *ww);
void tt_dinput_focus_lost(void);                                        /* dinput.cpp */
void tt_dinput_foreground_lost(void);
void tt_dinput_mouse_buttons_lost(void);
void tt_dinput_sync_key(unsigned dik, bool down);
static const uint8_t mouse_vks[5] = { 1, 2, 4, 5, 6 };
static HWND button_hwnd;   /* the window the last mouse button went down on: its thread has it in its sync state */
/* on a window's thread, in input order: the keys (arg NULL) or mouse buttons (arg non-NULL) were released while another
 * program had the input, so they are up in its sync state too; GetKeyboardState reads that state as it is (bug: a key or
 * button held across Alt+Tab stayed down there, and with it Ctrl in a later Ctrl+V). One down again whose input comes to
 * this thread keeps its state: a filtered PeekMessage may have taken its message, queued after this call, already (bug:
 * BDO's held A/D read up in GetKeyState after a focus bounce) */
static void sync_released_run(void *buttons)
{
    struct tt_msgq *q = my_queue();
    if (q == &dead_queue) return;
    tt_window *t = tt_window_get(__atomic_load_n(buttons ? &button_hwnd : &focus_hwnd, __ATOMIC_RELAXED));
    bool here = t && t->thread == q->owner;
    auto clear = [&](int vk) {
        if (!here || !(__atomic_load_n(&key_state[vk], __ATOMIC_RELAXED) & 0x80)) q->sync_keys[vk] &= (uint8_t)~0x80;
    };
    /* (sync_key_seq stays: a toggle that changed meanwhile, Caps Lock from wl_keyboard.modifiers, is still pulled) */
    if (buttons) for (uint8_t vk : mouse_vks) clear(vk);
    else for (int vk = 0; vk < 256; vk++) clear(vk);
}
static void sync_released(tt_window *w, tt_window *also, bool buttons)
{
    void *arg = buttons ? (void *)1 : NULL;
    auto log_drop = []() {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned sync_rel_n;
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&sync_rel_n, "user32 sync key release dropped"))
                TT_TRACE("user32: sync key release dropped (queue full)\n");
        }
    };
    if (w && !tt_post_thread_call_input(w->thread, sync_released_run, arg)) log_drop();
    if (also && (!w || also->thread != w->thread) && !tt_post_thread_call_input(also->thread, sync_released_run, arg))
        log_drop();
}
extern "C" {
void tt_shm_ensure_init(void);
void tt_shm_fg_publish(uint32_t pid, uint32_t hwnd);
void tt_shm_fg_clear_if(uint64_t expected);
void tt_shm_key_publish(uint8_t vk, bool down, bool is_press);
void tt_shm_key_release_mine(uint8_t vk);
void tt_shm_watch_set(int kind, bool on);
bool tt_shm_watch_has_other(int kind);
bool tt_xproc_broadcast_raw_kbd(uint8_t scan, bool ext, uint8_t vk, bool down, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash);
bool tt_xproc_broadcast_raw_mouse_btn(USHORT btn_flags, USHORT btn_data, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash);
bool tt_xproc_ll_key_eaten(uint8_t vk, DWORD scan, bool ext, bool down, bool sys, bool alt, bool injected, uint64_t extra);
bool tt_xproc_ll_mouse_eaten(UINT msg, LONG x, LONG y, DWORD mouse_data, bool injected, uint64_t extra);
bool tt_xproc_hotkey_pressed(uint8_t vk, UINT mods, bool repeat);
}
static inline bool ll_waits_any(uint32_t mask)
{
    if (ll_waits(mask)) return true;
    if ((mask & HOOK_BIT(WH_KEYBOARD_LL_)) && tt_shm_watch_has_other(2)) return true;
    if ((mask & HOOK_BIT(WH_MOUSE_LL_)) && tt_shm_watch_has_other(3)) return true;
    return false;
}
static inline uint32_t current_desk_hash(tt_window *w)
{
    return tt_thread_has_teb() ? get_thread_desktop_hash(tt_ensure_thread()) : desktop_window_hash(w ? w->hwnd : active_hwnd);
}
static void clear_mouse_buttons(void)
{
    bool held = false;
    for (uint8_t vk : mouse_vks) {
        held |= (__atomic_fetch_and(&key_state[vk], (uint8_t)~0x80, __ATOMIC_RELAXED) & 0x80) != 0;
        __atomic_add_fetch(&key_async_seq[vk], 1, __ATOMIC_RELEASE);
        tt_shm_key_release_mine(vk);
    }
    /* none held: every release came as a message, which updates the sync state itself */
    if (held) sync_released(tt_window_get(__atomic_load_n(&button_hwnd, __ATOMIC_RELAXED)), tt_window_get(capture_hwnd), true);
}
void tt_user_on_pointer_buttons_lost(void)
{
    tt_dinput_mouse_buttons_lost();   /* not behind a low-level hook: DirectInput's presses are not either */
    if (ll_waits(HOOK_LL_BUSY) && ll_defer({ [](const ll_event &) { clear_mouse_buttons(); } }, HOOK_LL_BUSY)) return;
    clear_mouse_buttons();
}
static tt_window *top_window(tt_window *w)
{
    for (int d = 0; w && d < 64 && (tt_is_child(w)); d++) { tt_window *p = tt_window_get(w->parent); if (!p) break; w = p; }
    return w;
}
static HWND drag_capture;            /* drag_by_setwindowpos: the window that tracked the mouse */
void tt_user_on_grab_end(tt_window *w)
{
    if (ll_waits(HOOK_LL_BUSY) && ll_defer({ [](const ll_event &e) { tt_user_on_grab_end(e.w); }, w }, HOOK_LL_BUSY)) return;
    if (HWND c = __atomic_load_n(&drag_capture, __ATOMIC_ACQUIRE)) {   /* the application's own drag: the release it never got */
        tt_window *t = tt_window_get(c);
        if ((!t || top_window(t) == w) &&
            __atomic_compare_exchange_n(&drag_capture, &c, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            tt_dinput_mouse_buttons_lost();
            clear_mouse_buttons();
            if (t) {
                POINT p = cursor_pos_get(); LONG ox, oy; client_origin(t, &ox, &oy);
                queue_input(t->thread, c, WM_LBUTTONUP, mouse_keys(), (LPARAM)((((p.y - oy) & 0xFFFF) << 16) | ((p.x - ox) & 0xFFFF)),
                            false, 0, input_src_pack(IMDT_MOUSE_, IMO_SYSTEM_));
            }
        }
    }
    if (w->thread) tt_thread_wake_msg(w->thread);
}
static void move_size_loop(HWND h, int wmsz, LPARAM start_lp)
{
    static const int edge_of_wmsz[9] = { 0, 4, 8, 1, 5, 9, 2, 6, 10 };   /* WMSZ_* -> xdg_toplevel resize edge */
    tt_window *w = tt_window_get(h);
    tt_window *top = top_window(w);
    bool is_resize = (wmsz >= 1 && wmsz <= 8);
    if (!top || top != w || (is_resize && !(w->style & 0x00040000 /* WS_THICKFRAME */))) return;
    if (w->maximized || w->fullscreen) return;
    if (hooked(WH_CBT_)) {
        tt::GuestScratch<RECT> r;
        if (r) {
            tt::UnwindUndo r_u(r.heap ? (void *)r.get() : nullptr, tt_heap_free);
            *r.get() = w->rect;   /* (what a hook changes of it has no effect: the compositor places the window) */
            if (call_hooks(WH_CBT_, HCBT_MOVESIZE_, (WPARAM)h, (LPARAM)r.get())) return;
        }
        w = tt_window_get(h);
        top = top_window(w);
        if (!top || top != w || w->destroyed) return;
    }
    bool wl_grab = top->wl && tt_wl_begin_grab(top->wl, is_resize ? edge_of_wmsz[wmsz] : 0);
    if (!wl_grab && top->wl && wmsz != 9) return;
    RECT orig = w->rect;
    POINT anchor = start_lp ? (POINT){ (short)LOWORD_(start_lp), (short)HIWORD_(start_lp) } : cursor_pos_get();
    send_message(h, 0x0231 /* WM_ENTERSIZEMOVE */, 0, 0);
    if (!tt_window_get(h)) return;
    set_capture(h);
    tt_thread *me = tt_ensure_thread();
    bool quit = false; int quit_code = 0;
    /* a jump out of a window procedure: the thread counted as waiting for messages for good */
    tt::UnwindUndo on_unwind((void *)nullptr, [](void *n) { if (n) __atomic_sub_fetch((uint32_t *)n, 1, __ATOMIC_RELEASE); }, /*at_end=*/true);
    { tt::NoStop ns; __atomic_add_fetch(&me->msg_waiting, 1, __ATOMIC_SEQ_CST); on_unwind.held(&me->msg_waiting); }
    auto wl_grab_live = [&]() -> bool {
        tt_window *cur = tt_window_get(h);
        return cur && !cur->destroyed && cur->wl && tt_wl_grab_active(cur->wl);
    };
    {
    tt::GuestScratch<MSG> m;
    if (m) {
    tt::UnwindUndo m_undo(m.heap ? (void *)m.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    if (wl_grab) {
        while (wl_grab_live()) {
            uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
            if (tt_PeekMessageW(m.get(), NULL, 0, 0, PM_REMOVE)) {
                if (m->message == WM_QUIT) { quit = true; quit_code = (int)m->wParam; break; }
                if (tt_msg_filter(m.get(), 4 /* MSGF_SIZE */)) continue;
                if ((m->message >= WM_MOUSEMOVE && m->message <= 0x020E) || (m->message >= 0x00A0 && m->message <= 0x00AD)) continue;   /* the compositor's drag */
                tt_TranslateMessage(m.get());
                tt_DispatchMessageW(m.get());
                continue;
            }
            if (!wl_grab_live()) break;
            struct timespec ts = { 0, 100000000 };
            __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
            if (wl_grab_live() && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                tt_futex_wait(&me->wake_seq, seq, &ts);
            __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        }
    } else {
        while (tt_window_get(h) && __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE) == h) {
            uint32_t seq = __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE);
            if (tt_PeekMessageW(m.get(), NULL, 0, 0, PM_REMOVE)) {
                if (m->message == WM_QUIT) { quit = true; quit_code = (int)m->wParam; break; }
                if (tt_msg_filter(m.get(), 4 /* MSGF_SIZE */)) continue;
                if (m->message == WM_LBUTTONUP || (m->message == WM_KEYDOWN && m->wParam == 0x0D /* VK_RETURN */)) break;
                if (m->message == WM_KEYDOWN && m->wParam == 0x1B /* VK_ESCAPE */) {
                    tt_SetWindowPos(h, NULL, orig.left, orig.top, orig.right - orig.left, orig.bottom - orig.top, SWP_NOZORDER | SWP_NOACTIVATE);
                    break;
                }
                if (m->message == WM_MOUSEMOVE) {
                    POINT pt = cursor_pos_get();
                    LONG dx = pt.x - anchor.x, dy = pt.y - anchor.y;
                    RECT nr = orig;
                    if (!is_resize) {
                        nr.left += dx; nr.right += dx; nr.top += dy; nr.bottom += dy;
                    } else {
                        if (wmsz == 1 || wmsz == 4 || wmsz == 7) nr.left += dx;
                        if (wmsz == 2 || wmsz == 5 || wmsz == 8) nr.right += dx;
                        if (wmsz == 3 || wmsz == 4 || wmsz == 5) nr.top += dy;
                        if (wmsz == 6 || wmsz == 7 || wmsz == 8) nr.bottom += dy;
                    }
                    tt_SetWindowPos(h, NULL, nr.left, nr.top, nr.right - nr.left, nr.bottom - nr.top, SWP_NOZORDER | SWP_NOACTIVATE);
                    continue;
                }
                tt_TranslateMessage(m.get());
                tt_DispatchMessageW(m.get());
                continue;
            }
            struct timespec ts = { 0, 100000000 };
            __atomic_exchange_n(&me->wake_sleeping, 1, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE) == h && __atomic_load_n(&me->wake_seq, __ATOMIC_ACQUIRE) == seq)
                tt_futex_wait(&me->wake_seq, seq, &ts);
            __atomic_store_n(&me->wake_sleeping, 0, __ATOMIC_RELAXED);
        }
    }
    }
    }
    { tt::NoStop ns; on_unwind.end(); __atomic_sub_fetch(&me->msg_waiting, 1, __ATOMIC_RELEASE); }   /* (what follows calls the program) */
    if (wl_grab) {
        tt_dinput_mouse_buttons_lost();
        clear_mouse_buttons();
    }
    {
        HWND expected = h;
        if (__atomic_compare_exchange_n(&capture_hwnd, &expected, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) && tt_window_get(h))
            send_notify(h, 0x0215 /* WM_CAPTURECHANGED */, 0, 0);
    }
    if (tt_window_get(h)) send_message(h, 0x0232 /* WM_EXITSIZEMOVE */, 0, 0);
    if (quit) tt_PostQuitMessage(quit_code);
}
static int8_t g_drag_grab_race_hook = -1;
static pthread_once_t g_drag_grab_race_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) bool drag_grab_race_hook_slow()
{
    pthread_once(&g_drag_grab_race_once, [] {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_DRAG_GRAB_RACE");
        __atomic_store_n(&g_drag_grab_race_hook, (int8_t)(h && !strcmp(h, "1") && e && !strcmp(e, "1")), __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&g_drag_grab_race_hook, __ATOMIC_ACQUIRE) != 0;
}
static inline bool drag_grab_race_hook()
{
    int8_t v = __atomic_load_n(&g_drag_grab_race_hook, __ATOMIC_ACQUIRE);
    return __builtin_expect(v >= 0, 1) ? v != 0 : drag_grab_race_hook_slow();
}
/* drag_by_setwindowpos: SetWindowPos moves a toplevel while the mouse is captured in it and the left
 * button is down (an application dragging its borderless window by hand) */
bool tt_user32::drag_by_setwindowpos(tt_window *w)
{
    bool test_race = __builtin_expect(drag_grab_race_hook(), 0);
    if ((!w->wl && !test_race) || (tt_is_child(w))) return false;
    if (__atomic_load_n(&drag_capture, __ATOMIC_ACQUIRE)) return w->wl ? tt_wl_grab_active(w->wl) : false;   /* moves queued before the compositor took over */
    if (!test_race && !(__atomic_load_n(&key_state[1], __ATOMIC_RELAXED) & 0x80)) return false;
    tt_window *c = tt_window_get(__atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE));
    if (!c || top_window(c) != w || (w->wl && tt_wl_grab_active(w->wl))) return false;
    HWND expected = NULL;
    if (!__atomic_compare_exchange_n(&drag_capture, &expected, c->hwnd, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return w->wl ? tt_wl_grab_active(w->wl) : false;
    bool began;
    if (__builtin_expect(test_race, 0)) {
        static int step = 0;
        int cur_step = __atomic_fetch_add(&step, 1, __ATOMIC_RELAXED);
        if (cur_step == 0) {
            began = false; /* exercise failed-grab CAS rollback */
        } else {
            tt_user_on_grab_end(w); /* exercise immediate grab-end during begin_grab */
            began = true;
        }
    } else {
        began = tt_wl_begin_grab(w->wl, 0);
    }
    if (!began) {
        HWND cur = c->hwnd;
        __atomic_compare_exchange_n(&drag_capture, &cur, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        return false;
    }
    return true;
}
/* WM_GETOBJECT(OBJID_QUERYCLASSNAMEIDX): the system control classes answer 65536 + their index in the accessibility
 * class name list (Windows; Wine user32/comctl32 class tests). Titania's controls leave it to DefWindowProc. The header
 * is left out: comctl32 v6's answers 0. */
static LRESULT class_name_index(const tt_window *w)
{
    static const struct { const char16_t *name; int idx; } table[] = {
        { u"ListBox", 0 }, { u"ComboLBox", 0 }, { u"Button", 2 }, { u"Static", 3 }, { u"Edit", 4 }, { u"ComboBox", 5 },
        { u"ScrollBar", 10 }, { u"msctls_statusbar32", 11 }, { u"ToolbarWindow32", 12 }, { u"msctls_progress32", 13 },
        { u"SysAnimate32", 14 }, { u"SysTabControl32", 15 }, { u"msctls_hotkey32", 16 }, { u"msctls_trackbar32", 18 },
        { u"SysListView32", 19 }, { u"msctls_updown32", 22 }, { u"tooltips_class32", 24 }, { u"SysTreeView32", 25 },
    };
    if (!w || !w->cls || (!w->cls->system && !w->cls->global)) return 0;   /* (comctl32 registers its classes global) */
    for (const auto &e : table) if (!wcscmp_ci(w->cls->name, (const WCHAR *)e.name)) return 0x10000 + e.idx;
    return 0;
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static void raw_hid_publish_mine(void);

static constexpr bool def_wndproc_is_handled(UINT m)
{
    switch (m) {
    case WM_ACTIVATE: case 0x000B: case WM_SETTEXT: case WM_GETTEXT: case WM_GETTEXTLENGTH:
    case WM_PAINT: case WM_CLOSE: case 0x0011: case 0x0013: case WM_ERASEBKGND: case WM_SHOWWINDOW:
    case 0x0019: case 0x001F: case WM_SETCURSOR: case WM_MOUSEACTIVATE_: case 0x003D:
    case WM_WINDOWPOSCHANGING: case WM_WINDOWPOSCHANGED: case 0x004D: case 0x0055: case 0x007B:
    case 0x007F: case 0x0080: case WM_NCCREATE: case WM_NCCALCSIZE: case WM_NCHITTEST:
    case 0x0085: case WM_NCACTIVATE:
    case 0x00A0: case 0x00A1: case 0x00A2: case 0x00A3: case 0x00A4: case 0x00A5: case 0x00A6: case 0x00AC:
    case WM_KEYDOWN: case WM_KEYUP: case WM_SYSKEYDOWN: case WM_SYSKEYUP: case WM_SYSCHAR:
    case 0x010D: case 0x010E: case 0x010F: case WM_SYSCOMMAND:
    case 0x0132: case 0x0133: case 0x0134: case 0x0135: case 0x0136: case 0x0137: case 0x0138:
    case WM_RBUTTONUP: case WM_MOUSEWHEEL: case 0x020C: case WM_MOUSEHWHEEL: case 0x0240: case 0x024B:
    case 0x0281: case 0x0282: case 0x0283: case 0x0285: case 0x0286: case 0x0290: case 0x0291:
    case 0x0317: case 0x0319:
        return true;
    default:
        return false;
    }
}
struct def_msg_mask_t { uint64_t bits[13]; };
static constexpr def_msg_mask_t def_msg_mask = []() {
    def_msg_mask_t t = {};
    for (UINT m = 0; m <= 0x0319u; m++)
        if (def_wndproc_is_handled(m)) t.bits[m >> 6] |= 1ull << (m & 63u);
    return t;
}();
static WINAPI __attribute__((noinline)) LRESULT def_wndproc_w_slow(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    switch (m) {
    case WM_NCCALCSIZE: if (w && lp) nc_calc(w, w->style, w->exstyle, (RECT *)lp); return 0;
    case 0x0085 /* WM_NCPAINT */: if (w) tt_nc_paint(h, wp); return 0;
    case 0x00A0: case 0x00A1: case 0x00A2: case 0x00A3: case 0x00A4: case 0x00A6:   /* WM_NCMOUSEMOVE ... */
        if (m == 0x00A0 /* WM_NCMOUSEMOVE */ && w && (wp == 2 /* HTCAPTION */ || wp == 3 /* HTSYSMENU */ ||
            wp == 8 /* HTMINBUTTON */ || wp == 9 /* HTMAXBUTTON */ || wp == 20 /* HTCLOSE */ || wp == 21 /* HTHELP */))
            track_nc_leave_if_idle(h);
        if (m == 0x00A1 /* WM_NCLBUTTONDOWN */ && wp == 2 /* HTCAPTION */ && w && !tt_is_child(w) && !(w->style & WS_DISABLED) && get_active_window() != h) {
            typedef HWND (WINAPI *saw_t)(HWND);
            static void *s_saw;
            if (auto saw = (saw_t)tt_cached_builtin(&s_saw, "user32", "SetActiveWindow")) saw(h);
            if (!tt_window_get(h) || w->destroyed) return 0;
        }
        return tt_nc_mouse(h, m, wp, lp);
    case WM_NCCREATE:
        if (w && (w->style & (WS_HSCROLL | WS_VSCROLL)))
            ::tt_scroll_created(h, w->style);
        return TRUE;
    case WM_SHOWWINDOW: {   /* from ShowOwnedPopups (lp: SW_PARENTCLOSING / SW_PARENTOPENING), not ShowWindow (0) */
        if (!lp || !w || !w->owner || tt_is_child(w) || !w->visible == !wp) return 0;
        if (wp && !w->hidden_by_owner) return 0;   /* shown again only when hidden this way */
        w->hidden_by_owner = !wp;
        set_window_pos_internal(h, NULL, 0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | (wp ? SWP_SHOWWINDOW : SWP_HIDEWINDOW),
            false, false);
        return 0;
    }
    case WM_CLOSE: tt_DestroyWindow(h); return 0;
    case 0x003D /* WM_GETOBJECT */: return (LONG)lp == -12 /* OBJID_QUERYCLASSNAMEIDX */ ? class_name_index(w) : 0;
    case WM_ACTIVATE:   /* Windows: an activated window that is not minimized gets the keyboard focus (a child that has it keeps it) */
        if (LOWORD_(wp)) {
            raw_hid_publish_mine();
            if (w && !w->minimized && !focus_within(h) && get_active_window() == h) tt_SetFocus(h);
        }
        return 0;
    case 0x001F /* WM_CANCELMODE */: {
        ::tt_menu_cancel_mode(h);
        if (!::tt_menu_in_mode() && capture_hwnd == h) set_capture(NULL);
        return 0;
    }
    case 0x0019 /* WM_CTLCOLOR */:
    case 0x0132 /* WM_CTLCOLORMSGBOX */:
    case 0x0133 /* WM_CTLCOLOREDIT */:
    case 0x0134 /* WM_CTLCOLORLISTBOX */:
    case 0x0135 /* WM_CTLCOLORBTN */:
    case 0x0136 /* WM_CTLCOLORDLG */:
    case 0x0137 /* WM_CTLCOLORSCROLLBAR */:
    case 0x0138 /* WM_CTLCOLORSTATIC */: {
        /* uxtheme hooks DefWindowProcA/W for dialog WM_CTLCOLOR* except WM_CTLCOLORDLG (Win11) */
        if (m == 0x0132 || m == 0x0135 || m == 0x0138) {
            if (HANDLE ubr = ::tt_ux_dialog_ctlcolor(h, m, (HDC)wp, (HWND)lp)) return (LRESULT)ubr;
        }
        typedef DWORD (WINAPI *gsc_t)(int);
        typedef HANDLE (WINAPI *gscb_t)(int);
        typedef DWORD (WINAPI *stc_t)(HDC, DWORD);
        typedef DWORD (WINAPI *sbc_t)(HDC, DWORD);
        static void *gsc_slot, *gscb_slot, *stc_slot, *sbc_slot;
        auto gsc = (gsc_t)tt_cached_builtin(&gsc_slot, "user32", "GetSysColor");
        auto gscb = (gscb_t)tt_cached_builtin(&gscb_slot, "user32", "GetSysColorBrush");
        auto stc = (stc_t)tt_cached_builtin(&stc_slot, "gdi32", "SetTextColor");
        auto sbc = (sbc_t)tt_cached_builtin(&sbc_slot, "gdi32", "SetBkColor");
        int bg = (m == 0x0137) ? 0 /* COLOR_SCROLLBAR */
               : (m == 0x0135 || m == 0x0136 || m == 0x0138) ? 15 /* COLOR_3DFACE */
               : 5 /* COLOR_WINDOW */;
        int fg = (m == 0x0135 || m == 0x0136 || m == 0x0138) ? 18 /* COLOR_BTNTEXT */ : 8 /* COLOR_WINDOWTEXT */;
        if (wp && gsc && stc && sbc) { stc((HDC)wp, gsc(fg)); sbc((HDC)wp, gsc(bg)); }
        return gscb ? (LRESULT)gscb(bg) : 0;
    }
    case 0x0011 /* WM_QUERYENDSESSION */:
    case 0x0013 /* WM_QUERYOPEN */: return TRUE;
    case WM_PAINT: {   /* validate (and erase) like BeginPaint/EndPaint */
        struct { HDC hdc; BOOL fErase; RECT rc; BOOL r1, r2; BYTE res[32]; } ps;
        typedef HDC (WINAPI *bp_t)(HWND, void *); typedef BOOL (WINAPI *ep_t)(HWND, const void *);
        static void *bp_slot, *ep_slot;
        auto bp = (bp_t)tt_cached_builtin(&bp_slot, "user32", "BeginPaint");
        auto ep = (ep_t)tt_cached_builtin(&ep_slot, "user32", "EndPaint");
        if (w && bp && bp(h, &ps) && ep) ep(h, &ps);
        return 0;
    }
    case WM_ERASEBKGND: { return tt_gdi_erase_background(h, (HDC)wp) ? 1 : 0; }
    case WM_NCHITTEST: { POINT pt = { (short)LOWORD_(lp), (short)HIWORD_(lp) }; return tt_nc_hittest(h, pt); }
    case WM_SETCURSOR: {
        /* a child asks its parent first, except over a sizing border */
        short hit = (short)LOWORD_(lp);
        if (w && (tt_is_child(w)) && (hit < 10 /* HTSIZEFIRST */ || hit > 17 /* HTSIZELAST */)
            && send_message(w->parent, WM_SETCURSOR, wp, lp)) return TRUE;   /* (also in another process: no time limit, as Windows) */
        UINT id = 32512;   /* IDC_ARROW */
        switch (hit) {
        case -2: {   /* HTERROR: a press beeps */
            WORD m = HIWORD_(lp);
            if (m == WM_LBUTTONDOWN || m == WM_RBUTTONDOWN || m == WM_MBUTTONDOWN || m == WM_XBUTTONDOWN) { typedef BOOL (WINAPI *mb_t)(UINT); static void *mb_slot; auto mb = (mb_t)tt_cached_builtin(&mb_slot, "user32", "MessageBeep"); if (mb) mb(0); }
            break;
        }
        case 1: {   /* HTCLIENT: the class cursor of the window under the pointer; Win11 returns FALSE */
            tt_window *t = tt_window_get((HWND)wp);
            HCURSOR c = t ? t->cls->cursor : NULL;
            if (c) tt_set_cursor_internal(c);
            return FALSE;
        }
        case 10: case 11: id = 32644; break;   /* HTLEFT, HTRIGHT: IDC_SIZEWE */
        case 12: case 15: id = 32645; break;   /* HTTOP, HTBOTTOM: IDC_SIZENS */
        case 13: case 17: id = 32642; break;   /* HTTOPLEFT, HTBOTTOMRIGHT: IDC_SIZENWSE */
        case 14: case 16: id = 32643; break;   /* HTTOPRIGHT, HTBOTTOMLEFT: IDC_SIZENESW */
        }
        typedef HCURSOR (WINAPI *lc_t)(HINSTANCE, LPCWSTR);
        static void *lc_slot;
        auto lc = (lc_t)tt_cached_builtin(&lc_slot, "user32", "LoadCursorW");
        HCURSOR c = lc ? lc(NULL, (LPCWSTR)(uintptr_t)id) : NULL;
        tt_set_cursor_internal(c ? c : (HCURSOR)(uintptr_t)id);
        return (hit >= 10 && hit <= 17) ? TRUE : FALSE;   /* Win11 26100: TRUE on sizing borders only */
    }
    case WM_GETTEXT: return title_text_w(h, (LPWSTR)lp, (int)wp);
    case WM_GETTEXTLENGTH: return title_len_w(h);
    case 0x0055 /* WM_NOTIFYFORMAT */: return (lp == 3 /* NF_QUERY */ && w) ? (w->proc_unicode ? 2 : 1) : 0;
    case 0x0080 /* WM_SETICON */: return w ? tt_wlhints_set_icon(w, wp, (HICON)lp) : 0;
    case 0x007F /* WM_GETICON */: return w ? tt_wlhints_get_icon(w, wp) : 0;
    case WM_SETTEXT: {
        if (!w) return FALSE;
        if (!lp) { set_title(w, NULL); return TRUE; }
        size_t slen = 0;
        if ((uintptr_t)lp < 0x10000 || !tt_peek_len((const WCHAR *)lp, &slen)) return FALSE;
        if (slen >= SIZE_MAX / sizeof(WCHAR)) return FALSE;
        WCHAR *buf = (WCHAR *)malloc((slen + 1) * sizeof(WCHAR));
        if (!buf) return FALSE;
        if (slen && !tt_peek_copy(buf, (const WCHAR *)lp, slen * sizeof(WCHAR))) { free(buf); return FALSE; }
        buf[slen] = 0;
        tt::UnwindUndo buf_undo(buf, free);
        set_title(w, buf);
        buf_undo.end();
        free(buf);
        return TRUE;
    }
    case WM_SYSCOMMAND:
        if (hooked(WH_CBT_) && call_hooks(WH_CBT_, HCBT_SYSCOMMAND_, wp, lp)) return 0;
        switch (wp & 0xFFF0) {
        case 0xF060: if (w && (w->style & WS_DISABLED)) return 0; return tt_SendMessageW(h, WM_CLOSE, 0, 0);   /* SC_CLOSE: sent, as on Windows (Ctrl+F4 closes an MDI child at once) */
        case 0xF020: if (w && (w->style & WS_DISABLED)) return 0; tt_ShowWindow(h, SW_MINIMIZE); return 0;        /* SC_MINIMIZE */
        case 0xF030: if (w && (w->style & WS_DISABLED)) return 0; tt_ShowWindow(h, SW_SHOWMAXIMIZED); return 0;   /* SC_MAXIMIZE */
        case 0xF120:   /* SC_RESTORE; focus-driven restore only while still minimized (activation follows in activation_run) */
            if (w && (w->style & WS_DISABLED)) return 0;
            if (focus_restore_hwnd.get() == h && lp == 0) {
                focus_restore_hwnd.set(NULL);
                if (w && w->minimized) show_window(h, SW_RESTORE, false, nullptr, false);
            } else {
                tt_ShowWindow(h, SW_RESTORE);
            }
            return 0;
        case 0xF010: if (w && (w->style & WS_DISABLED)) return 0; move_size_loop(h, 0, lp); return 0;                  /* SC_MOVE (+ HTCAPTION from a caption drag) */
        case 0xF000: if (w && (w->style & WS_DISABLED)) return 0; move_size_loop(h, (int)(wp & 0xF), lp); return 0;    /* SC_SIZE + WMSZ_* */
        }
        tt_nc_syscommand(h, wp, lp);   /* SC_VSCROLL, SC_HSCROLL, SC_MOUSEMENU, SC_KEYMENU */
        return 0;
    case WM_KEYDOWN:
        if (wp == 0x70 /* VK_F1 */) tt_PostMessageW(h, 0x004D /* WM_KEYF1 */, 0, 0);
        return 0;
    case 0x004D: {   /* WM_KEYF1 */
        struct HelpInfo { UINT cbSize; int iContextType, iCtrlId; HANDLE hItemHandle; DWORD_PTR dwContextId; POINT MousePos; };
        static_assert(sizeof(HelpInfo) == (TT_64 ? 40 : 28), "HELPINFO ABI");
        tt::GuestScratch<HelpInfo> hi;
        if (hi) {
            tt::UnwindUndo hi_u(hi.heap ? (void *)hi.get() : nullptr, tt_heap_free);
            *hi.get() = { sizeof(HelpInfo), 1 /* HELPINFO_WINDOW */, w ? (int)(intptr_t)w->id : 0, h, 0, cursor_pos_get() };
            send_message(h, 0x0053 /* WM_HELP */, 0, (LPARAM)hi.get());
        }
        return 0;
    }
    case WM_SYSKEYDOWN:
        if (wp == 0x73 /* VK_F4 */ && (lp & (1 << 29))) { tt_PostMessageW(h, WM_SYSCOMMAND, 0xF060, 0); return 0; }
        if (wp == 0x79 /* VK_F10 */ && (tt_GetKeyState(0x10) & 0x8000)) { send_message(h, 0x007B /* WM_CONTEXTMENU */, (WPARAM)h, (LPARAM)-1); return 0; }   /* Shift+F10 */
        tt_nc_key(h, m, wp, lp);
        return 0;
    case WM_SYSKEYUP: case WM_SYSCHAR:
        tt_nc_key(h, m, wp, lp);   /* Alt, F10 and Alt+letter open the menu bar */
        return 0;
    case WM_KEYUP:   /* the context menu key */
        if (wp == 0x5D /* VK_APPS */) tt_PostMessageW(h, 0x007B, (WPARAM)h, (LPARAM)-1);
        return 0;
    case WM_RBUTTONUP: {   /* a right click asks for the context menu, at the screen position */
        LONG ox = 0, oy = 0;
        if (w) client_origin(w, &ox, &oy);
        LONG x = (short)LOWORD_(lp) + ox, y = (short)HIWORD_(lp) + oy;
        send_message(h, 0x007B, (WPARAM)h, (LPARAM)(((y & 0xFFFF) << 16) | (x & 0xFFFF)));
        return 0;
    }
    case 0x00A5 /* WM_NCRBUTTONUP */: send_message(h, 0x007B, (WPARAM)h, lp); return 0;
    case 0x00AC /* WM_NCXBUTTONUP */:
    case 0x020C /* WM_XBUTTONUP */: {
        WORD btn = HIWORD_(wp);
        WORD cmd = btn == 1 ? 1 /* APPCOMMAND_BROWSER_BACKWARD */ : btn == 2 ? 2 /* APPCOMMAND_BROWSER_FORWARD */ : 0;
        if (!cmd) return 0;
        WORD mk = (m == 0x020C) ? (WORD)(LOWORD_(wp) & 0x0FFFu) : 0;
        LPARAM alp = (LPARAM)((((DWORD)(cmd | 0x8000u /* FAPPCOMMAND_MOUSE */)) << 16) | mk);
        return send_message(h, 0x0319 /* WM_APPCOMMAND */, (WPARAM)h, alp) ? TRUE : FALSE;
    }
    case 0x0319 /* WM_APPCOMMAND */:
        if (w && tt_is_child(w) && w->parent) return send_message(w->parent, 0x0319, wp, lp);
        return 0;
    case 0x007B /* WM_CONTEXTMENU */:   /* not handled by a child: its parent may */
        if (w && (tt_is_child(w)) && w->parent) send_message(w->parent, 0x007B, (WPARAM)h, lp);
        return 0;
    case 0x010D: case 0x010E: case 0x010F: case 0x0281: case 0x0282: case 0x0283: case 0x0285:
    case 0x0290: case 0x0291:
        return tt_imm_def_window_proc(h, m, wp, lp, true);
    case 0x0286: { WCHAR c = (WCHAR)wp; tt_post_chars(h, WM_CHAR, &c, 1, lp); return 0; }   /* WM_IME_CHAR: the character (an ANSI application window: its ANSI bytes) */
    case 0x000B: {   /* WM_SETREDRAW: FALSE clears WS_VISIBLE without hiding (nothing paints), TRUE sets it again */
        tt_window *w = tt_window_get(h);
        if (!w) return 0;
        bool was_vis = w->visible, was_off = w->no_redraw;
        w->no_redraw = !wp;
        if (wp) {
            w->visible = true;
            w->style |= WS_VISIBLE;
            if (!was_vis) {
                if (w->wl && !w->wl_parked) {
                    sync_backend(w);
                    tt_wlhints_before_show(w);
                    tt_wl_show(w->wl, true);
                }
                if (struct tt_wl_window *aww = gl_ancestor_wl(w)) tt_wl_sync_gl_children(aww);
            }
            pthread_mutex_lock(&upd_lock);
            upd_changed(w);
            if (was_off) wake_painters(w, nullptr);   /* invalidated meanwhile: their threads may have looked already and found nothing to paint */
            pthread_mutex_unlock(&upd_lock);
        } else {
            w->style &= ~WS_VISIBLE;
        }
        embed_sync(w);
        if (wp) tt_xembed_relayout();   /* what another window's move hid under it shows again; FALSE leaves the picture on screen */
        return 0;
    }
    case WM_NCACTIVATE: return TRUE;
    case WM_MOUSEWHEEL: case WM_MOUSEHWHEEL: {   /* up to the first window that scrolls */
        tt_window *w = tt_window_get(h);
        return w && tt_is_child(w) && w->parent ? send_message(w->parent, m, wp, lp) : 0;
    }
    case WM_MOUSEACTIVATE_: {
        /* a child lets its parent decide; WS_EX_NOACTIVATE top-levels and caption clicks do not activate */
        if (w && tt_is_child(w) && w->parent) { LRESULT r = send_message(w->parent, WM_MOUSEACTIVATE_, wp, lp); if (r) return r; }
        tt_window *tw = wp ? tt_window_get((HWND)wp) : w;
        if (tw && (tw->exstyle & 0x08000000u /* WS_EX_NOACTIVATE */)) return 3 /* MA_NOACTIVATE */;
        return HIWORD_(lp) == WM_LBUTTONDOWN && LOWORD_(lp) == 2 /* HTCAPTION */ ? 3 /* MA_NOACTIVATE */ : 1 /* MA_ACTIVATE */;
    }
    case 0x0240 /* WM_TOUCH */: pointer_defwndproc_touch(lp); return 0;
    case 0x024B /* WM_POINTERACTIVATE */: return 1 /* PA_ACTIVATE */;
    case 0x0317 /* WM_PRINT */: return defwndproc_print(h, w, wp, lp);
    case WM_WINDOWPOSCHANGING: {
        WINDOWPOS pos;
        if (w && lp && tt_peek_copy(&pos, (const void *)lp, sizeof pos)) {
            if (!(pos.flags & SWP_NOSIZE) && !w->message_only &&
                ((w->style & WS_THICKFRAME) || !(w->style & (WS_POPUP | WS_CHILD)))) {
                RECT maxr = monitor_rect(window_monitor(w));
                if (w->parent && tt_is_child(w)) {
                    SIZE pc = parent_client_size(w);
                    maxr = (RECT){ 0, 0, pc.cx, pc.cy };
                }
                RECT max_ins; frame_insets(w, &max_ins);
                if (w->exstyle & 0x200 /* WS_EX_CLIENTEDGE */) { max_ins.left += 2; max_ins.top += 2; max_ins.right += 2; max_ins.bottom += 2; }
                maxr.left -= max_ins.left; maxr.top -= max_ins.bottom /* without the caption */; maxr.right += max_ins.right; maxr.bottom += max_ins.bottom;
                MINMAXINFO mmi = { { 0, 0 }, { maxr.right - maxr.left, maxr.bottom - maxr.top }, { maxr.left, maxr.top },
                                   default_min_track(w->style, w->exstyle, max_ins),
                                   { tt_GetSystemMetrics(59 /* SM_CXMAXTRACK */), tt_GetSystemMetrics(60 /* SM_CYMAXTRACK */) } };
                {
                    tt::GuestScratch<MINMAXINFO> gmmi;
                    if (gmmi) {
                        tt::UnwindUndo gmmi_u(gmmi.heap ? (void *)gmmi.get() : nullptr, tt_heap_free);
                        *gmmi.get() = mmi;
                        send_message(h, WM_GETMINMAXINFO, 0, (LPARAM)gmmi.get());
                        mmi = *gmmi.get();
                    }
                }
                if (tt_window *w2 = tt_window_get(h); w2 && !w2->minimized && tt_peek_copy(&pos, (const void *)lp, sizeof pos)) {
                    tool_min_track(w2->style, w2->exstyle, &mmi.ptMinTrackSize);
                    if (pos.cx > mmi.ptMaxTrackSize.x) pos.cx = mmi.ptMaxTrackSize.x;
                    if (pos.cy > mmi.ptMaxTrackSize.y) pos.cy = mmi.ptMaxTrackSize.y;
                    if (pos.cx < mmi.ptMinTrackSize.x) pos.cx = mmi.ptMinTrackSize.x;
                    if (pos.cy < mmi.ptMinTrackSize.y) pos.cy = mmi.ptMinTrackSize.y;
                    (void)tt_poke_copy((void *)lp, &pos, sizeof pos);
                }
            }
        }
        return 0;
    }
    case WM_WINDOWPOSCHANGED: {
        WINDOWPOS pos;
        if (w && lp && tt_peek_copy(&pos, (const void *)lp, sizeof pos)) {
            /* the client area's changes (SWP_NOCLIENTMOVE/SWP_NOCLIENTSIZE), as Windows: not the window's */
            if (!(pos.flags & 0x1000 /* SWP_NOCLIENTMOVE */)) {
                LPARAM mv_lp = (LPARAM)(((w->rect.top + w->client.top) << 16) | ((w->rect.left + w->client.left) & 0xFFFF));
                send_message(h, WM_MOVE, 0, mv_lp);
                w = tt_window_get(h);
                if (!w || w->destroyed) return 0;
            }
            if (!(pos.flags & 0x0800 /* SWP_NOCLIENTSIZE */) || (pos.flags & 0x8000 /* SWP_STATECHANGED */)) {
                /* a minimized window's client area is empty on Windows: SIZE_MINIMIZED carries 0x0 */
                LONG cw = w->client.right - w->client.left, ch = w->client.bottom - w->client.top;
                WPARAM sz_wp = w->minimized ? 1 : w->maximized ? 2 : 0;
                LPARAM sz_lp = w->minimized ? 0 : (LPARAM)((ch << 16) | (cw & 0xFFFF));
                send_message(h, WM_SIZE, sz_wp, sz_lp);
            }
        }
        return 0;
    }
    }
    return 0;
}
LRESULT WINAPI TT_NOSP tt_user32::tt_DefWindowProcW(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return def_wndproc_w_slow(h, m, wp, lp);
    if (__builtin_expect(m <= 0x0319u && ((def_msg_mask.bits[m >> 6] >> (m & 63u)) & 1ull), 0))
        return def_wndproc_w_slow(h, m, wp, lp);
    return 0;
}
static WINAPI __attribute__((noinline)) LRESULT def_wndproc_a_slow(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (!tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    if (m == WM_GETTEXT) return title_text_a(h, (LPSTR)lp, (int)wp);
    if (m == WM_SETTEXT) {
        tt_window *w = tt_window_get(h);
        if (!w) return FALSE;
        if (!lp) { set_title(w, NULL); return TRUE; }
        size_t slen = 0;
        if ((uintptr_t)lp < 0x10000 || !tt_peek_len((const char *)lp, &slen)) return FALSE;
        if (slen >= (size_t)INT_MAX) return FALSE;
        char *buf = (char *)malloc(slen + 1);
        if (!buf) return FALSE;
        if (slen && !tt_peek_copy(buf, (const char *)lp, slen)) { free(buf); return FALSE; }
        buf[slen] = 0;
        WCHAR *u = tt_acp2w(buf, (int)slen);
        free(buf);
        if (!u) return FALSE;
        tt::UnwindUndo u_undo(u, free);
        set_title(w, u);
        u_undo.end();
        free(u);
        return TRUE;
    }
    if (m == WM_GETTEXTLENGTH) return title_len_a(h);
    if (m == 0x010F && (lp & 0x800) && !tt_imm_is_ime_window(h)) {   /* WM_IME_COMPOSITION: an ANSI window gets DBCS WM_IME_CHARs */
        typedef void *(WINAPI *gc_t)(HWND); typedef LONG (WINAPI *gcs_t)(void *, DWORD, void *, DWORD);
        static void *gc_slot, *gcs_slot, *lead_slot;
        auto gc = (gc_t)tt_cached_builtin(&gc_slot, "imm32", "ImmGetContext");
        void *imc = gc ? gc(h) : NULL;
        if (imc) {
            auto gcs = (gcs_t)tt_cached_builtin(&gcs_slot, "imm32", "ImmGetCompositionStringA");
            LONG n = gcs ? gcs(imc, 0x800, NULL, 0) : 0;
            std::vector<BYTE> buf((size_t)(n > 0 ? n : 0) + 1);
            if (n > 0 && gcs) gcs(imc, 0x800, buf.data(), (DWORD)n);
            typedef BOOL (WINAPI *lead_t)(BYTE);
            auto lead = (lead_t)tt_cached_builtin(&lead_slot, "kernel32", "IsDBCSLeadByte");
            for (LONG i = 0; i < n; i++) {
                WPARAM c = buf[(size_t)i];
                if (lead && lead(buf[(size_t)i]) && i + 1 < n) { c = (c << 8) | buf[(size_t)i + 1]; i++; }
                send_message_from(h, 0x0286, c, 1, 1);
            }
        }
        return tt_imm_def_window_proc(h, m, wp, lp, false);
    }
    if (m == 0x0286) {   /* WM_IME_CHAR: a double-byte character is two WM_CHARs (PostMessageA joins them again in the queue) */
        if (wp >> 8) tt_PostMessageA(h, WM_CHAR, (wp >> 8) & 0xFF, lp);
        tt_PostMessageA(h, WM_CHAR, wp & 0xFF, lp);
        return 0;
    }
    return def_wndproc_w_slow(h, m, wp, lp);
}
LRESULT WINAPI TT_NOSP tt_user32::tt_DefWindowProcA(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    if (__builtin_expect(!w, 0)) return def_wndproc_w_slow(h, m, wp, lp);
    if (__builtin_expect(m <= 0x0319u && ((def_msg_mask.bits[m >> 6] >> (m & 63u)) & 1ull), 0))
        return def_wndproc_a_slow(h, m, wp, lp);
    return 0;
}
/* CallWindowProcA/W: a procedure handle (GetWindowLongPtr of a procedure of the other kind) names the
 * procedure and its kind; a plain pointer is taken to be of the caller's kind. The message is translated
 * when the kinds differ; Titania's control procedures take characters as UTF-16 (an ANSI subclass handing
 * WM_CHAR on to a builtin control: bug, the byte arrived as a UTF-16 code; topic 67) */
static WINAPI __attribute__((noinline, cold)) LRESULT call_window_proc_slow(WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp, bool unicode)
{
    bool kind = unicode;
    const bool handle = proc_is_handle((const void *)p);
    if (handle && !proc_from_handle((const void *)p, &p, &kind)) return 0;
    if (!p) return 0;
    tt_window *win = tt_window_get(h);   /* the procedure runs in the window's DPI & activation context */
    auto call = [&](UINT m2, WPARAM a, LPARAM b) -> LRESULT { return win ? call_proc_in_ctx(win, p, h, m2, a, b) : p(h, m2, a, b); };
    if (xlate_msg(m)) {
        if (handle) {
            bool to = takes_unicode(win, (const void *)p, kind, m);
            if (to != unicode) return translate(win, m, wp, lp, to, MAP_CALL, call);
        } else {
            WNDPROC in = proc_in(p);
            if (!dual_thunk_base(in) && runtime_proc((const void *)in)) {
                if (is_defproc((const void *)p)) {
                    /* Win11 26100 (run17/p16_sweep209:468-475): raw Def*ProcA/W addresses run in their
                     * own A/W kind under CallWindowProcA/W with no translation. */
                } else if (win && win->cls && !win->cls->dual && in == win->cls->proc) {
                    /* Raw non-dual control class proc (RichEdit20W/A, comctl32): runs in its own
                     * class A/W kind regardless of CallWindowProcA/W; only host-control char msgs convert. */
                    bool own = win->cls->unicode;
                    bool to = takes_unicode(win, (const void *)in, own, m);
                    if (to != own) return translate(win, m, wp, lp, to, MAP_CALL, call);
                } else {
                    /* Runtime subclass thunks (AutoComplete, ole32, etc.): translate between caller's
                     * CallWindowProcA/W encoding and target's expected kind. */
                    bool to = takes_unicode(win, (const void *)p, unicode, m);
                    if (to != unicode) return translate(win, m, wp, lp, to, MAP_CALL, call);
                }
            }
        }
    }
    return call(m, wp, lp);
}
static inline __attribute__((always_inline)) LRESULT call_window_proc(WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp, bool unicode)
{
    if (!p) return 0;
    if (__builtin_expect(proc_is_handle((const void *)p) || xlate_msg(m), 0))
        return call_window_proc_slow(p, h, m, wp, lp, unicode);
    tt_window *win = tt_window_get(h);   /* the procedure runs in the window's DPI & activation context */
    return win ? call_proc_in_ctx(win, p, h, m, wp, lp) : p(h, m, wp, lp);
}
/* a runtime subclass handing a message on to the procedure it replaced, as it got it: untranslated (the
 * message is already in the window's kind; combobox.cpp) */
LRESULT tt_call_proc_raw(WNDPROC p, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    bool kind;
    if (proc_is_handle((const void *)p) && !proc_from_handle((const void *)p, &p, &kind)) return 0;
    if (!p) return 0;
    tt_window *win = tt_window_get(h);
    return win ? call_proc_in_ctx(win, p, h, m, wp, lp) : p(h, m, wp, lp);
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static WINAPI TT_NOSP LRESULT tt_CallWindowProcW(WNDPROC p, HWND h, UINT m, WPARAM w, LPARAM l) { return call_window_proc(p, h, m, w, l, true); }
static WINAPI TT_NOSP LRESULT tt_CallWindowProcA(WNDPROC p, HWND h, UINT m, WPARAM w, LPARAM l) { return call_window_proc(p, h, m, w, l, false); }

/* ------------------------------------------------------------------ backend events (Wayland thread) */

void tt_user32::handle_internal(MSG *m)
{
    tt_window *w = tt_window_get(m->hwnd);
    /* a configure queued for the toplevel surface a window had before it became a child (SetParent):
     * stale (bug: a full-screen popup's late configure gave the child the monitor's size) */
    if (!w || tt_is_child(w)) return;
    int cw = (int)(m->wParam & 0xFFFF), ch = (int)((m->wParam >> 16) & 0xFFFF);
    int flags = (int)(m->lParam & 0xF);   /* fullscreen 1, maximized 2, the compositor's size 4 */
    uint32_t settled = (uint32_t)((ULONG_PTR)m->lParam >> 4) & 0x0FFFFFFF;   /* the fullscreen request answered when it came */
    bool fs = flags & 1, mx = flags & 2, sized = flags & 4;
    bool was_cfg_max = w->cfg_maximized;
    bool was_max = w->maximized;
    /* a floating window that stays floating: the configure only echoes the size Titania gave the backend when it
     * was sent; applied later it undoes a newer SetWindowPos (bug: DirectDraw's restored window became 640x480 again) */
    if (!fs && !mx && !sized && !was_cfg_max && !was_max && !w->fullscreen) return;
    /* Titania changed the window's fullscreen state (a window covering its monitor, or no longer): configures in the
     * other state predate that request and must not resize the window, until one confirms it (bug: DirectDraw's
     * exclusive window went back to its windowed size, its restored window to the monitor's; tests/ddraw.c). A
     * fullscreen configure takes the monitor's size now: one queued before a display mode change has the old
     * mode's (bug: the native size after SetDisplayMode). After the confirmation the compositor's own changes
     * apply; so they do once the compositor has answered the request (a configure that came after its
     * wl_display.sync, or 500 ms after it) in the other state: it refused the request (a KWin rule), and the
     * user's maximize, resize or unfullscreen must not be dropped for good (review 138 F2). */
    if (w->fs_pending) {
        bool confirms = fs == w->fullscreen;
        if (!confirms && settled != w->fs_req) return;
        w->fs_pending = false;
        /* the floating state confirmed: its size is only the echo of the size Titania had given the backend when the
         * compositor answered, possibly the fullscreen mode's (bug: the restored window became 640x480 again) */
        if (confirms && !fs && !mx) {
            w->cfg_maximized = false;
            return;
        }
    }
    if (!was_cfg_max && mx && !was_max && !w->fullscreen && !w->minimized) {
        w->normal_rect = w->rect;
        w->has_normal_rect = true;
    }
    w->cfg_maximized = mx;
    if (!fs) {
        w->maximized = mx;
        if (mx && !w->minimized) w->style |= WS_MAXIMIZE;
        else if (!mx) w->style &= ~WS_MAXIMIZE;
    }
    bool max_changed = !fs && ((mx != was_cfg_max) || (mx != was_max));
    /* Leaving maximized into floating without a compositor-dictated size (0x0 floating configure or
     * non-resizable window): restore the saved floating rect and sync the backend's app_size back to it. */
    if (!fs && !mx && was_cfg_max && !sized && w->has_normal_rect) {
        RECT old_r = tt_rect_load(&w->rect);
        if (!was_max && memcmp(&old_r, &w->normal_rect, sizeof old_r) == 0) {
            if (w->visible && w->wl) sync_backend(w);
            return;
        }
        RECT old_c = tt_rect_load(&w->client);
        tt_rect_store(&w->rect, w->normal_rect);
        update_client(w, true, true, &old_r, &old_c, nullptr);
        if (w->visible && w->wl) sync_backend(w);
        send_size_move(w);
        window_event(EVENT_OBJECT_LOCATIONCHANGE_, w);
        if (!tt_window_is_unredirected_layered(w)) {
            pthread_mutex_lock(&upd_lock);
            __atomic_store_n(&w->needs_ncpaint, true, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&upd_lock);
            mark_needs_paint(w);
        }
        return;
    }
    if (w->minimized) return;   /* its surface keeps the size it had before (sync_backend) */
    RECT sr = surface_of(w);   /* the configured size is the surface's: client area, menu bar and scroll bars */
    if (w->fullscreen && fs) { RECT mr = monitor_rect(w->fs_monitor); cw = mr.right - mr.left; ch = mr.bottom - mr.top; }
    if (cw > 0 && ch > 0 && (cw != sr.right - sr.left || ch != sr.bottom - sr.top)) {
        RECT old_r = tt_rect_load(&w->rect), old_c = tt_rect_load(&w->client);
        bool old_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
        auto apply_cfg_rect = [&]() {
            RECT ins; frame_insets(w, &ins);
            if (fs || w->fullscreen || __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE)) memset(&ins, 0, sizeof ins);
            RECT nr = tt_rect_load(&w->rect);
            if (fs) { RECT mr = monitor_rect(w->fs_monitor); nr.left = mr.left; nr.top = mr.top; }
            nr.right = nr.left + cw + ins.left + ins.right;
            nr.bottom = nr.top + ch + ins.top + ins.bottom;
            tt_rect_store(&w->rect, nr);
            if (!fs && !mx && !w->fullscreen) { w->normal_rect = nr; w->has_normal_rect = true; }
        };
        apply_cfg_rect();
        update_client(w, true, true, &old_r, &old_c, nullptr);
        if (w->destroyed) return;
        bool cur_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
        if (cur_custom != old_custom) {
            apply_cfg_rect();
            update_client(w, true, true, &old_r, &old_c, nullptr);
            if (w->destroyed) return;
            cur_custom = __atomic_load_n(&w->custom_frame, __ATOMIC_ACQUIRE);
        }
        if (w->wl) {
            if (cur_custom != old_custom) tt_wl_set_decorated(w->wl, tt_window_wants_ssd(w));
            RECT sr2 = surface_of(w);
            RECT wc2 = tt_rect_load(&w->client);
            tt_wl_set_content_offset(w->wl, std::max<LONG>(0, wc2.left - sr2.left), std::max<LONG>(0, wc2.top - sr2.top));
        }
        send_size_move(w);
        window_event(EVENT_OBJECT_LOCATIONCHANGE_, w);
        if (!tt_window_is_unredirected_layered(w)) {
            pthread_mutex_lock(&upd_lock);
            __atomic_store_n(&w->needs_ncpaint, true, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&upd_lock);
            mark_needs_paint(w);
        }
    } else if (max_changed && !w->minimized) {
        send_size_move(w);
    }
}

void tt_user_on_configure(tt_window *w, int width, int height, bool fullscreen, bool maximized, bool activated, bool sized, uint32_t settled)
{
    WPARAM wp = ((WPARAM)(width & 0xFFFF)) | ((WPARAM)(height & 0xFFFF) << 16);
    ULONG_PTR lp = (fullscreen ? 1 : 0) | (maximized ? 2 : 0) | (sized ? 4 : 0) | ((ULONG_PTR)(settled & 0x0FFFFFFF) << 4);
    queue_post(w->thread, w->hwnd, TT_WM_CONFIGURE, wp, (LPARAM)lp, false, QS_INTERNAL_);
    (void)activated;
}
bool tt_post_native(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    tt_window *w = tt_window_get(h);
    return w && w->thread && queue_post(w->thread, h, msg, wp, lp);
}
bool tt_post_thread_call(tt_thread *t, void (*fn)(void *), void *arg) { return t && queue_post(t, NULL, TT_WM_CALL, (WPARAM)fn, (LPARAM)arg, false, QS_INTERNAL_); }
/* the same, but in the order of input: it runs after the keys queued before it (the input method) */
bool tt_post_thread_call_input(tt_thread *t, void (*fn)(void *), void *arg) { return t && queue_post(t, NULL, TT_WM_CALL, (WPARAM)fn, (LPARAM)arg, false, QS_INTERNAL_ | QS_KEY_); }
/* a key the input method presses (Backspace, Delete): key-down, its character, key-up, all posted in
 * one go so they stay ahead of the text committed next; TranslateMessage adds nothing to that key-down */
bool tt_post_ime_keys_then_call(HWND h, unsigned nback, unsigned ndel, void (*fn)(void *), void *arg)
{
    tt_window *w = tt_window_get(h);
    if (!w || !w->thread) return false;
    queue_ref ref(w->thread);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;
    /* the block goes in at the head, where the event was (bug: appended at the tail, so input queued
     * behind the event, another IME event or a key, overtook the commit): the posted keys come out
     * first, the call is then the first input-ordered entry and stays behind the keys */
    unsigned n = nback * 3 + ndel * 2 + 1;
    msgq_lock(q);
    if (!msgq_room(q, QS_INTERNAL_, n)) { msgq_unlock(q); return false; }   /* no room: the caller runs the rest now */
    int start = (q->head - (int)n) & q->mask;
    int i = start;
    DWORD t = msg_time();
    auto put = [&](UINT m, WPARAM wp, LPARAM lp, uint16_t qs, uint64_t xc) {
        q->e[i].msg = (MSG){ m == TT_WM_CALL ? NULL : h, m, wp, lp, t, cursor_pos_get() };
        q->e[i].hw = false; q->e[i].qs = qs; q->e[i].xc = xc; q->e[i].pointer_frame_id = 0; q->e[i].extra = 0; q->e[i].input_src = 0;
        msgq_count(q, qs, 1);
        i = (i + 1) & q->mask;
    };
    uint64_t none = key_chars_pack(nullptr, 0, false, false);   /* TranslateMessage adds nothing */
    for (unsigned k = 0; k < nback; k++) {
        put(WM_KEYDOWN, 0x08 /* VK_BACK */, 1, QS_POSTED_, none);
        put(WM_CHAR, 0x08, 1, QS_POSTED_, 0);
        put(WM_KEYUP, 0x08, (LPARAM)0xC0000001, QS_POSTED_, 0);
    }
    for (unsigned k = 0; k < ndel; k++) {
        put(WM_KEYDOWN, 0x2E /* VK_DELETE */, 1, QS_POSTED_, none);
        put(WM_KEYUP, 0x2E, (LPARAM)0xC0000001, QS_POSTED_, 0);
    }
    put(TT_WM_CALL, (WPARAM)fn, (LPARAM)arg, QS_INTERNAL_ | QS_KEY_, 0);
    __atomic_store_n(&q->head, start, __ATOMIC_RELEASE);
    uint32_t ch_bits = qs_report(QS_INTERNAL_ | QS_KEY_);
    if (nback || ndel) ch_bits |= QS_POSTED_;
    __atomic_or_fetch(&q->changed, ch_bits, __ATOMIC_RELEASE);
    msgq_unlock(q);
    tt_thread_wake_msg(w->thread);
    return true;
}
void tt_user_on_close(tt_window *w) { queue_post(w->thread, w->hwnd, WM_SYSCOMMAND, 0xF060, 0); }
/* the compositor placed a popup (it may have slid or flipped it onto the screen): the window rectangle
 * follows, so hit-testing and drawing match what is on screen */
void tt_user_on_popup_configure(tt_window *w, int x, int y, int width, int height)
{
    (void)width; (void)height;
    RECT s = surface_of(w);
    int nx = x - s.left, ny = y - s.top;
    RECT wr = tt_rect_load(&w->rect);
    if (nx == wr.left && ny == wr.top) return;
    int ww = wr.right - wr.left, hh = wr.bottom - wr.top;
    tt_rect_store(&w->rect, (RECT){ nx, ny, nx + ww, ny + hh });
    __atomic_store_n(&w->inherited_mon1, 0, __ATOMIC_RELEASE);
}
/* dismissed (a click outside a menu): the window's thread cancels its mode */
void tt_user_on_popup_done(tt_window *w) { queue_post(w->thread, w->hwnd, 0x001F /* WM_CANCELMODE */, 0, 0); }
bool tt_window_popups_free(HWND owner)   /* menus may leave the owner's surface (xdg_popup) */
{
    static int xdg_popup_cached;   /* 0 = unset, 1 = disabled, 2 = enabled */
    int xp = __atomic_load_n(&xdg_popup_cached, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!xp, 0)) {
        const char *env = getenv("TITANIA_XDG_POPUP");
        xp = (env && env[0] == '0') ? 1 : 2;
        __atomic_store_n(&xdg_popup_cached, xp, __ATOMIC_RELEASE);
    }
    tt_window *o = tt_window_get(tt_GetAncestor(owner, 2 /* GA_ROOT */));
    return o && o->visible && __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) && xp == 2;
}
/* a combo box's drop-down list: an xdg_popup (with a grab) of the owner's toplevel while it is open,
 * else a child of the owner. The window keeps its contents; the caller hides it first and places it
 * afterwards (screen coordinates as a popup, the owner's client coordinates as a child). */
bool tt_window_set_popup(HWND h, HWND owner, bool on)
{
    tt_window *w = tt_window_get(h);
    if (!w || w->visible) return false;
    if (on) {
        if (w->wl_popup) return true;
        if (!tt_window_popups_free(owner)) return false;
        tt_window *o = tt_window_get(tt_GetAncestor(owner, 2 /* GA_ROOT */));
        struct tt_wl_window *owl = (o && o != w) ? __atomic_load_n(&o->wl, __ATOMIC_ACQUIRE) : NULL;
        if (!owl) return false;
        if (struct tt_wl_window *old_wl = __atomic_exchange_n(&w->wl, (struct tt_wl_window *)NULL, __ATOMIC_ACQ_REL)) {
            tt_gl_window_destroyed(w->hwnd, true);
            tt_wlhints_destroyed(w);
            tt_wl_destroy(old_wl);
            w->wl_parked = false;
            w->fullscreen = false; w->fs_pending = false; w->fs_req = 0;
        }
        pthread_mutex_lock(&win_lock);
        w->style = (w->style & ~WS_CHILD) | WS_POPUP;
        w->parent = NULL; set_window_owner_locked(w, owner);
        w->zorder = --zorder_top;
        zlist_sync_locked(w);
        pthread_mutex_unlock(&win_lock);
        w->wl_popup = true;
        __atomic_store_n(&w->wl, tt_wl_create_popup(w, owl, true), __ATOMIC_RELEASE);
    } else {
        if (!w->wl_popup) return true;
        if (struct tt_wl_window *old_wl = __atomic_exchange_n(&w->wl, (struct tt_wl_window *)NULL, __ATOMIC_ACQ_REL)) {
            tt_gl_window_destroyed(w->hwnd, true);
            tt_wlhints_destroyed(w);
            tt_wl_destroy(old_wl);
        }
        w->wl_popup = false;
        w->fullscreen = false; w->fs_pending = false; w->fs_req = 0;
        pthread_mutex_lock(&win_lock);
        w->style = (w->style & ~WS_POPUP) | WS_CHILD;
        w->parent = owner; set_window_owner_locked(w, NULL);
        w->zorder = ++zorder_bottom;
        zlist_sync_locked(w);
        pthread_mutex_unlock(&win_lock);
    }
    return true;
}
WCHAR tt_user32::input_dead;     /* the dead key typed last, waiting for the next character */
bool tt_user32::altgr_ctrl;      /* the left Ctrl that AltGr pressed */
bool tt_user32::alt_alone;       /* Alt went down as WM_SYSKEYDOWN and no SYS key came since (post_key) */
static bool key_injected[256];   /* down by SendInput: no compositor tells of its release */
/* the compositor's focus has made a window active already: WH_CBT hooks are told (on its thread) and cannot refuse */
static void cbt_focus_note(void *h)
{
    if (!hooked(WH_CBT_) || !tt_window_get((HWND)h)) return;
    {
        struct CbtAct { BOOL mouse; HWND active; };
        tt::GuestScratch<CbtAct> a;
        if (a) {
            tt::UnwindUndo a_u(a.heap ? (void *)a.get() : nullptr, tt_heap_free);
            *a.get() = { FALSE, NULL };
            call_hooks(WH_CBT_, HCBT_ACTIVATE_, (WPARAM)h, (LPARAM)a.get());
        }
    }
    call_hooks(WH_CBT_, HCBT_SETFOCUS_, (WPARAM)focus_hwnd, 0);
}
static tt_window *alive(tt_window *w) { return w && !__atomic_load_n(&w->destroyed, __ATOMIC_SEQ_CST) ? w : NULL; }
/* The messages of a change of the active window that the compositor made: sent, as on Windows, so on the thread of the
 * window (the compositor's thread never waits for a window procedure). Order: win-26100-q1440/run24/p51_diff_381.txt,
 * capture.active_window; run25/p54_sweep389_win26100_x64.tsv, focus.* */
enum : uint8_t { APP_NONE, APP_WINDOW /* another thread of the program */, APP_THREAD /* every top-level window of the thread, hidden ones too */ };   /* who gets WM_ACTIVATEAPP */
struct activation {
    HWND hwnd;                 /* becomes active (on) or stops being it */
    HWND other;                /* the one before or after it, of the same thread */
    HWND killed, focus;        /* get WM_KILLFOCUS and WM_SETFOCUS, or NULL */
    HWND killed_to;
    DWORD other_tid;           /* WM_ACTIVATEAPP's lParam */
    uint32_t state;            /* WM_ACTIVATE's wParam */
    bool on;
    uint8_t app;               /* APP_* */
    bool activate;             /* WM_NCACTIVATE and WM_ACTIVATE */
    bool restore = false;      /* deliver focus-driven WM_SYSCOMMAND(SC_RESTORE, 0) atomically before activation */
};
void tt_user32::activate_app(tt_thread *t, bool on, DWORD other_tid)
{
    tt::BoxVec<std::pair<int64_t, HWND>> to;
    if (!to.v) return;
    {
        tt::ScopedLock l(win_lock);
        FOR_WINDOWS(w)
            if (!w->destroyed && !w->message_only && w->thread == t && !tt_is_child(w)) {
                if (!tt::try_vec_grow(*to.v, to.v->size() + 1)) break;
                to.v->push_back({ w->zorder, w->hwnd });
            }
    }
    std::sort(to.v->begin(), to.v->end());
    for (auto &e : *to.v) if (alive(tt_window_get(e.second))) send_notify(e.second, WM_ACTIVATEAPP, on, (LPARAM)tt_win_id(other_tid));
}
static void activation_run(void *p)
{
    activation a = *(activation *)p;
    delete (activation *)p;
    if (a.restore) {
        if (tt_window *rw = alive(tt_window_get(a.hwnd)); rw && rw->minimized) {
            HWND prev_fr = NULL;
            tt::UnwindUndo fr_undo([&] { return (void *)(prev_fr = focus_restore_hwnd.get()); },
                                   [](void *old_h) { focus_restore_hwnd.set((HWND)old_h); });
            focus_restore_hwnd.set(a.hwnd);
            send_notify(a.hwnd, WM_SYSCOMMAND, 0xF120 /* SC_RESTORE */, 0);
            fr_undo.back();
            focus_restore_hwnd.set(prev_fr);
        }
        if (tt_window *rw = alive(tt_window_get(a.hwnd)); rw && rw->minimized) a.state |= 0x10000u;
    }
    auto tell = [](HWND h, UINT m, WPARAM wp, LPARAM lp) { if (alive(tt_window_get(h))) send_notify(h, m, wp, lp); };
    auto app = [&] {
        if (a.app == APP_THREAD) activate_app(tt_current(), a.on, a.other_tid);
        else if (a.app) tell(a.hwnd, WM_ACTIVATEAPP, a.on, (LPARAM)tt_win_id(a.other_tid));
    };
    if (a.on) app();
    if (a.activate) {
        tell(a.hwnd, WM_NCACTIVATE, a.on, (LPARAM)a.other);
        tell(a.hwnd, WM_ACTIVATE, a.state, (LPARAM)a.other);
    }
    if (!a.on) app();
    if (a.killed) tell(a.killed, WM_KILLFOCUS, (WPARAM)a.killed_to, 0);
    HWND f = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
    HWND gain = (a.focus && (!f || f == a.focus) && alive(tt_window_get(a.focus))) ? a.focus : NULL;
    HWND killed_live = (a.killed && a.killed != f && alive(tt_window_get(a.killed))) ? a.killed : NULL;
    if (killed_live || gain || (!a.on && !f)) tt_imm_focus_changed(killed_live, gain);
    if (gain) tell(gain, WM_SETFOCUS, (WPARAM)a.killed, 0);   /* else its WM_ACTIVATE set the focus elsewhere */
}
static void post_activation(tt_thread *t, const activation &a)
{
    activation *p = new (std::nothrow) activation(a);
    if (!p) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned act_oom_n;
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&act_oom_n, "user32 activation dropped (oom)"))
                TT_TRACE("user32: activation messages dropped (oom)\n");
        }
        return;
    }
    if (!tt_post_thread_call(t, activation_run, p)) {
        delete p;
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned act_full_n;
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&act_full_n, "user32 activation dropped (queue full)"))
                TT_TRACE("user32: activation messages dropped (queue full)\n");
        }
    }
}
/* on the thread of the window that has the capture: the program lost the foreground (same rows, capture.*) */
static void capture_lost_run(void *p)
{
    HWND h = (HWND)p;
    if (__atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE) != h) return;
    send_notify(h, 0x001F /* WM_CANCELMODE */, 0, 0);
    HWND exp = h;
    if (!__atomic_compare_exchange_n(&capture_hwnd, &exp, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return;   /* DefWindowProc released it */
    tt_window *w = alive(tt_window_get(h));
    if (!w) return;
    window_event(0x0009 /* EVENT_SYSTEM_CAPTUREEND */, w);
    send_notify(h, 0x0215 /* WM_CAPTURECHANGED */, 0, 0);
}
static void post_key_msg(tt_window *w, uint8_t vk, uint8_t scan, bool ext, bool down, bool was, bool sys, uint64_t xc);
extern "C" void tt_emit_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down, HWND w);
static uint8_t generic_vk(uint8_t vk);
static bool num_lock_on(void);
struct vk_set { uint64_t b[4]; bool has(int vk) const { return (b[vk >> 6] >> (vk & 63)) & 1; } void add(int vk) { b[vk >> 6] |= 1ull << (vk & 63); } };
/* a key released while no window of ours had the keyboard, in a program still in front: its key-up and raw input's break,
 * as Windows sends them to the focus window (f) (bug: SDL3/Source 2 kept a strafe key down after a passive window took the keyboard) */
static void key_up_lost(tt_window *f, uint8_t vk)
{
    if ((vk < 7 && vk != 3) || (vk >= 0x10 && vk <= 0x12)) return;   /* mouse buttons; a generic modifier goes with its side */
    uint8_t scan = 0; bool ext = false;
    int e = tt_kbd_evdev(f ? thread_hkl_of(f->thread) : NULL, vk, false);
    if (e >= 0) tt_kbd_scan((uint32_t)e, &scan, &ext);
    tt_emit_raw_key(scan, ext, generic_vk(vk), false, f ? f->hwnd : NULL);
    if (f) post_key_msg(f, vk, scan, ext, false, true, false /* no SC_KEYMENU for a lost Alt */, 0);
}
/* the keys are released elsewhere: up (Alt+Tab), Caps, Num and Scroll Lock stay toggled. all: also those SendInput pressed.
 * tell: the program stays in front without a deactivation, so its focus window is told (key_up_lost). keep: still held */
static void keys_lost(tt_window *w, bool all, bool tell, const vk_set *keep = nullptr)
{
    bool held = false;
    tt_window *f = tell ? alive(tt_window_get(focus_hwnd)) : nullptr;
    if (tell && !f) f = alive(tt_window_get(active_hwnd));
    for (int i = 0; i < 256; i++) {
        if ((!all && __atomic_load_n(&key_injected[i], __ATOMIC_RELAXED)) || (keep && keep->has(i))) continue;
        if (__atomic_fetch_and(&key_state[i], 1, __ATOMIC_RELAXED) & 0x80) {
            __atomic_add_fetch(&key_async_seq[i], 1, __ATOMIC_RELEASE);
            tt_shm_key_release_mine((uint8_t)i);
            held = true;
            if (tell) key_up_lost(f, (uint8_t)i);
        }
    }
    if (held) sync_released(w, f ? f : tt_window_get(focus_hwnd), false);   /* the thread the keys went to, after them */
    __atomic_store_n(&input_dead, (WCHAR)0, __ATOMIC_RELAXED);
    __atomic_store_n(&alt_alone, false, __ATOMIC_RELAXED);
}
static void focus_event(tt_window *w, bool focused)
{
    auto set_q_active = [](tt_window *tw, HWND val) {
        if (!tw || !tw->thread) return;
        struct tt_msgq *tq = __atomic_load_n(&tw->thread->msgq, __ATOMIC_ACQUIRE);
        if (tq && tq != &dead_queue) __atomic_store_n(&tq->active_hwnd, val, __ATOMIC_RELEASE);
    };
    auto clear_q_active = [](tt_window *tw, HWND expected) {
        if (!tw || !tw->thread) return;
        struct tt_msgq *tq = __atomic_load_n(&tw->thread->msgq, __ATOMIC_ACQUIRE);
        if (tq && tq != &dead_queue)
            __atomic_compare_exchange_n(&tq->active_hwnd, &expected, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    };
    if (focused) {
        if (!alive(w)) return;   /* (the event may have waited behind a low-level hook) */
        if (hooked(WH_CBT_) && active_hwnd != w->hwnd) tt_post_thread_call(w->thread, cbt_focus_note, w->hwnd);
        /* Atomically transition active_hwnd via CAS so `had` is exact: when w is already active
         * (had == true), never call set_active(w) unconditionally — a concurrent SetActiveWindow
         * switching away would otherwise be clobbered back to w while skipping focus/messages. */
        HWND prev_act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        bool had = false;
        for (;;) {
            if (prev_act == w->hwnd) {
                __atomic_store_n(&desktop_fg, false, __ATOMIC_RELEASE);
                xproc_fg_clear();
                had = true;
                break;
            }
            if (set_active_cas(w, prev_act)) {
                had = false;
                break;
            }
            prev_act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        }
        /* a child of the window that already has the focus keeps it (the program set it before the
         * compositor activated the window, or it had it when the window was deactivated) */
        HWND old_f = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        tt_window *f = tt_window_get(old_f);
        HWND keep = had ? old_f : f && is_descendant(f, w->hwnd) ? f->hwnd : w->hwnd;
        if (!had) {
            if (prev_act) {
                if (tt_window *pw = tt_window_get(prev_act)) clear_q_active(pw, prev_act);
            }
            set_q_active(w, w->hwnd);
            __atomic_store_n(&focus_hwnd, keep, __ATOMIC_SEQ_CST);   /* before the second look at `destroyed` below */
            if (w->thread) sync_queue_cursor_state((DWORD)w->thread->tid);
            window_event(EVENT_SYSTEM_FOREGROUND_, w);
        }
        tt_wnf_foreground(true);   /* the session's foreground process (wnf.cpp: GameInput's focus policy) */
        /* a child of another process embedded under it had the focus when it was deactivated: it gets it back */
        HWND back = tt_xembed_activate(w->hwnd, true);
        if (back) __atomic_store_n(&focus_hwnd, back, __ATOMIC_SEQ_CST);
        if (!alive(w)) {   /* destroyed meanwhile: destroy_window may have looked before all this was set */
            HWND a = w->hwnd;
            __atomic_compare_exchange_n(&active_hwnd, &a, (HWND)NULL, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
            clear_q_active(w, w->hwnd);
            if (back || !had) {
                HWND k = back ? back : keep;
                __atomic_compare_exchange_n(&focus_hwnd, &k, (HWND)NULL, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
            }
            if (!__atomic_load_n(&active_hwnd, __ATOMIC_RELAXED)) tt_wnf_foreground(false);
            return;
        }
        /* Wayland has no "unminimized" event: a minimized window the user brings back (task switcher, task
         * bar) is restored the way Windows' shell does it (bug 282: Unity stayed minimized and drew nothing).
         * A pre-minimize enter arriving before set_minimized settled on the compositor is not a restore (P2W-2). */
        bool restore = w->minimized && w->restore_on_focus && !tt_wl_minimize_pending(w->wl);
        if (!had) {
            tt_window *pw = alive(tt_window_get(prev_act));   /* another window of the program: it stays the active program */
            DWORD ptid = pw && pw->thread ? (DWORD)pw->thread->tid : 0, tid = w->thread ? (DWORD)w->thread->tid : 0;
            bool same = ptid && ptid == tid, same_q = ptid && tid && same_input_queue(ptid, tid);
            HWND of = f && f->hwnd != keep ? f->hwnd : NULL;
            uint8_t app = same_q ? APP_NONE : pw ? APP_WINDOW : APP_THREAD;
            /* a capture in another input queue would go on taking the mouse from the new window */
            HWND cap = __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE);
            tt_window *cw = pw && !same_q ? tt_window_get(cap) : NULL;
            if (cw && cw->thread && !same_input_queue((DWORD)cw->thread->tid, tid) &&
                __atomic_compare_exchange_n(&capture_hwnd, &cap, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                window_event(0x0009 /* EVENT_SYSTEM_CAPTUREEND */, cw);
                queue_post(cw->thread, cw->hwnd, 0x0215 /* WM_CAPTURECHANGED */, 0, 0);
            }
            if (pw) post_activation(pw->thread, { pw->hwnd, same ? w->hwnd : NULL, same ? NULL : of, NULL, same ? keep : NULL, tid, pw->minimized ? 0x10000u : 0u, false, app, true, false });
            post_activation(w->thread, { w->hwnd, same ? prev_act : NULL, same || !pw ? of : NULL, back ? NULL : keep, keep, ptid,
                                         w->minimized && !restore ? 0x10001u : 1u /* HIWORD: fMinimized */, true, app, true, restore });
        } else if (restore) {
            post_activation(w->thread, { w->hwnd, NULL, NULL, NULL, NULL, 0, 0, true, APP_NONE, false, true });
        }
        /* a clip or hidden cursor set while inactive takes effect now (on the window's thread, which owns that state). Not
         * on deactivation: the compositor ends the constraint itself then, and an unlock from here would warp the pointer */
        if (!tt_post_thread_call(w->thread, [](void *p) { if (tt_window *a = tt_window_get((HWND)p)) tt_imm_window_active(a); update_pointer_mode(); }, w->hwnd)) {
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned pm_drop_n;
                extern bool tt_trace_budget(unsigned *n, const char *what);
                if (tt_trace_budget(&pm_drop_n, "user32 focus pointer-mode dropped"))
                    TT_TRACE("user32: focus pointer-mode update dropped (queue full)\n");
            }
        }
    }
    else {
        HWND act = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE);
        bool was = act == w->hwnd;
        HWND cur_f = __atomic_load_n(&focus_hwnd, __ATOMIC_ACQUIRE);
        tt_window *fw = cur_f ? tt_window_get(cur_f) : nullptr;
        bool focus_in_w = fw && (fw == w || is_descendant(fw, w->hwnd));
        bool min = w->minimized;
        bool deact = was || focus_in_w || min;   /* else the active window stays: it gets the key-ups, SendInput's keys stay down */
        keys_lost(alive(w), deact || !act, !deact);
        /* the state first, then the messages: a program that asks for the foreground window in one must not find its own */
        clear_q_active(w, w->hwnd);
        HWND exp_a = w->hwnd;
        if (__atomic_compare_exchange_n(&active_hwnd, &exp_a, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) || !exp_a) {   /* no active window (left): also when the program gave it up before */
            pthread_mutex_lock(&input_state_lock);
            clip_active = false;
            lock_from_warp = false;
            set_pointer_locked(false);
            pointer_mode_cache_invalidate_locked();
            pthread_mutex_unlock(&input_state_lock);
            clip_cursor_reset_owned();   /* owner-checked SHM clear; safe from Wayland/xmsg threads */
            tt_wl_pointer_unlock_nowarp();
            tt_wnf_foreground(false);
            tt_dinput_foreground_lost();
        }
        if (focus_in_w) {
            HWND exp_f = cur_f;
            __atomic_compare_exchange_n(&focus_hwnd, &exp_f, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        }
        /* any window's capture ends with the program's activation (bug: only w's; a popup stayed open and took the next click) */
        HWND cur_c = __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE);
        tt_window *cw = cur_c ? tt_window_get(cur_c) : nullptr;
        if (cw && (was || !act || cw == w || is_descendant(cw, w->hwnd))) tt_post_thread_call(cw->thread, capture_lost_run, cur_c);
        /* nothing for a window the program deactivated itself (bug: the messages came again), but for one that is minimized its
         * WM_ACTIVATE, as before (tests/wlhints.c; Windows sends none, focus.own_SW_MINIMIZE.then_another_program: row FOA-3) */
        if (was || focus_in_w || min)
            post_activation(w->thread, { w->hwnd, NULL, focus_in_w && alive(fw) ? cur_f : NULL, NULL, NULL, 0, min ? 0x10000u : 0u /* HIWORD: fMinimized */,
                                         false, was ? APP_THREAD : APP_NONE, was || min });
        if (min && alive(w)) w->restore_on_focus = true;   /* it had the focus minimized: the next focus is the user's */
        /* an embedded child of another process under it loses the focus and the capture (it is told) */
        if (HWND gone = tt_xembed_activate(w->hwnd, false)) {
            HWND exp_g = gone;
            __atomic_compare_exchange_n(&focus_hwnd, &exp_g, (HWND)NULL, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
        }
    }
}
void tt_user32::xproc_focus_lost(void)
{
    tt_window *a = alive(tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE)));
    if (a) {
        focus_event(a, false);
        return;
    }
    /* No local active window: clear local clip_active + owner-checked SHM (never clobbers a newer
     * foreground process's clip and never calls update_pointer_mode() from TEB-less xmsg thread). */
    clip_cursor_reset_owned();
    HWND cur_c = __atomic_load_n(&capture_hwnd, __ATOMIC_ACQUIRE);
    if (tt_window *cw = alive(tt_window_get(cur_c)); cw && cw->thread)
        tt_post_thread_call(cw->thread, capture_lost_run, cur_c);
}
/* Shared lock-free table publishing each process's active HID raw-input pad usage bitmask (bits 0..2 for
 * usages 4/5/8) so background RIDEV_EXINPUTSINK skips delivery when the foreground process consumes it. */
struct RawHidSlot { uint32_t pid; uint32_t mask; };
static constexpr size_t RAW_HID_SHM_SLOTS = 512;
static RawHidSlot *raw_hid_shm_ptr;
static pthread_once_t raw_hid_shm_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t raw_hid_slot_mu = PTHREAD_MUTEX_INITIALIZER;
static int raw_hid_my_slot = -1;
static void raw_hid_shm_init(void)
{
    tt::KeepErrno keep_errno;
    char dir[256] = "";
    if (!tt_shared_run_dir("raw-hid", dir, sizeof dir)) return;
    char path[sizeof dir + 8];
    int n = snprintf(path, sizeof path, "%s/regs", dir);
    if (n <= 0 || (size_t)n >= sizeof path) return;
    int fd;
    do { fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return;
    const size_t sz = RAW_HID_SHM_SLOTS * sizeof(RawHidSlot);
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077) != 0) {
        close(fd);
        return;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size < sz) {
        int r;
        do { r = posix_fallocate(fd, 0, (off_t)sz); } while (r == EINTR);
        if (r != 0) { close(fd); return; }
    }
    void *m = mmap(nullptr, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m != MAP_FAILED) __atomic_store_n(&raw_hid_shm_ptr, (RawHidSlot *)m, __ATOMIC_RELEASE);
}
static inline RawHidSlot *raw_hid_shm_get(void)
{
    pthread_once(&raw_hid_shm_once, raw_hid_shm_init);
    return __atomic_load_n(&raw_hid_shm_ptr, __ATOMIC_ACQUIRE);
}
static inline uint32_t raw_hid_usage_bit(USHORT usage)
{
    return usage == 4 ? 1u : usage == 5 ? 2u : usage == 8 ? 4u : 0u;
}
static inline uint32_t raw_hid_local_mask(void)
{
    return ((__atomic_load_n(&raw_pad_rt[0], __ATOMIC_RELAXED) >> 63) ? 1u : 0u) |
           ((__atomic_load_n(&raw_pad_rt[1], __ATOMIC_RELAXED) >> 63) ? 2u : 0u) |
           ((__atomic_load_n(&raw_pad_rt[2], __ATOMIC_RELAXED) >> 63) ? 4u : 0u);
}
static uint32_t raw_hid_last_pub = UINT32_MAX;
[[gnu::noinline]] static void raw_hid_publish_mine(void)
{
    RawHidSlot *tbl = raw_hid_shm_get();
    if (!tbl) return;
    uint32_t me = tt_self_pid();
    uint32_t mask = raw_hid_local_mask();
    int slot = __atomic_load_n(&raw_hid_my_slot, __ATOMIC_ACQUIRE);
    if (slot >= 0 && __atomic_load_n(&tbl[slot].pid, __ATOMIC_RELAXED) == me) {
        __atomic_store_n(&tbl[slot].mask, mask, __ATOMIC_RELEASE);
        __atomic_store_n(&raw_hid_last_pub, mask, __ATOMIC_RELEASE);
        return;
    }
    tt::ScopedLock l(raw_hid_slot_mu);
    mask = raw_hid_local_mask();
    slot = __atomic_load_n(&raw_hid_my_slot, __ATOMIC_ACQUIRE);
    if (slot >= 0 && __atomic_load_n(&tbl[slot].pid, __ATOMIC_RELAXED) == me) {
        __atomic_store_n(&tbl[slot].mask, mask, __ATOMIC_RELEASE);
        __atomic_store_n(&raw_hid_last_pub, mask, __ATOMIC_RELEASE);
        return;
    }
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < RAW_HID_SHM_SLOTS; i++) {
            uint32_t cur = __atomic_load_n(&tbl[i].pid, __ATOMIC_ACQUIRE);
            if (cur == me) {
                __atomic_store_n(&tbl[i].mask, mask, __ATOMIC_RELEASE);
                __atomic_store_n(&raw_hid_my_slot, (int)i, __ATOMIC_RELEASE);
                __atomic_store_n(&raw_hid_last_pub, mask, __ATOMIC_RELEASE);
                return;
            }
            if (cur == 0 || (pass == 1 && kill((pid_t)cur, 0) < 0 && errno == ESRCH)) {
                uint32_t exp = cur;
                if (__atomic_compare_exchange_n(&tbl[i].pid, &exp, me, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    __atomic_store_n(&tbl[i].mask, mask, __ATOMIC_RELEASE);
                    __atomic_store_n(&raw_hid_my_slot, (int)i, __ATOMIC_RELEASE);
                    __atomic_store_n(&raw_hid_last_pub, mask, __ATOMIC_RELEASE);
                    return;
                }
            }
        }
    }
}
static inline void raw_hid_publish_if_changed(void)
{
    uint32_t mask = raw_hid_local_mask();
    if (__builtin_expect(__atomic_load_n(&raw_hid_last_pub, __ATOMIC_RELAXED) != mask, 0))
        raw_hid_publish_mine();
}
static bool raw_hid_fg_consumed(USHORT usage)
{
    uint32_t bit = raw_hid_usage_bit(usage);
    if (!bit) return false;
    pid_t fg_pid = 0;
    if (!xproc_other_fg_active(nullptr, &fg_pid) || fg_pid <= 0) return false;
    RawHidSlot *tbl = raw_hid_shm_get();
    if (!tbl) return false;
    uint32_t target = (uint32_t)fg_pid;
    for (size_t i = 0; i < RAW_HID_SHM_SLOTS; i++) {
        if (__atomic_load_n(&tbl[i].pid, __ATOMIC_ACQUIRE) == target)
            return (__atomic_load_n(&tbl[i].mask, __ATOMIC_ACQUIRE) & bit) != 0;
    }
    return false;
}

/* h loses the compositor's keyboard (or its surface): when it had it without being the active window (tt_user_on_focus_unasked),
 * the active one keeps the program's raw input and the session's foreground (bug: no WM_INPUT, key breaks too, until the
 * compositor's next enter, and no foreground process for the others) */
void tt_user32::raw_focus_clear(HWND h)
{
    tt_window *a = alive(tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE)));
    HWND heir = a && a->hwnd != h && a->visible && !a->minimized ? a->hwnd : NULL, exp = h;
    if (__atomic_compare_exchange_n(&wl_focus_hwnd, &exp, heir, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED) && heir)
        tt_shm_fg_publish(tt_self_pid(), (uint32_t)(uintptr_t)heir);
    else tt_shm_fg_clear_if(((uint64_t)tt_self_pid() << 32) | (uint32_t)(uintptr_t)h);
}
/* for raw input, which does not wait for low-level hooks: neither does this (or input is lost after a switch to the game) */
static void raw_focus(tt_window *w, bool focused)
{
    raw_hid_publish_mine();
    HWND h = w->hwnd;
    if (focused) {
        xproc_fg_clear();
        tt_shm_fg_publish(tt_self_pid(), (uint32_t)(uintptr_t)h);
        __atomic_store_n(&wl_focus_hwnd, h, __ATOMIC_SEQ_CST);
    }
    if (!focused || !alive(w)) raw_focus_clear(h);   /* destroyed: destroy_window may have looked before it was set */
    __atomic_store_n(&wl_focus_seen, true, __ATOMIC_RELEASE);
}
static void early_keys_lost(void)   /* not with the rest: key_input reads altgr_ctrl and feeds DirectInput before the keys queue */
{
    __atomic_store_n(&altgr_ctrl, false, __ATOMIC_RELAXED);
    tt_dinput_focus_lost();
}
/* the virtual keys of keys held at wl_keyboard.enter (evdev), in the layout of the thread they go to (as tt_user_on_focus_keys) */
static void held_vks(tt_window *w, const uint32_t *evdev, size_t n, vk_set &out)
{
    tt_window *f = tt_window_get(focus_hwnd);
    HANDLE hkl = thread_hkl_of((f ? f : w)->thread);
    for (size_t i = 0; i < n; i++) {
        uint8_t scan; bool ext;
        if (!tt_kbd_scan(evdev[i], &scan, &ext)) continue;
        uint8_t vk = tt_kbd_vk(hkl, evdev[i]);
        if (uint8_t nav = tt_kbd_numpad_nav(evdev[i])) if (!num_lock_on()) vk = nav;
        if (vk == 0xA5 && tt_kbd_altgr(hkl)) { out.add(0xA2); out.add(0x11); }
        if (vk) { out.add(vk); out.add(generic_vk(vk)); }
    }
}
/* the keyboard left w with keys held and goes to another window of ours (held: the keys still held at its enter, which stay
 * down), or w ended. The program stays in front, so it is told of the keys that went up meanwhile. SendInput's stay down, as on
 * Windows (tests/test_activation_1440.c seat): nothing but SendInput releases them */
void tt_user_on_keys_lost(tt_window *w, const uint32_t *held, size_t n)
{
    early_keys_lost();
    vk_set *keep = n ? new (std::nothrow) vk_set{} : nullptr;   /* (none: they go up and come down again, without a message) */
    if (keep) held_vks(w, held, n, *keep);
    auto run = [](const ll_event &e) { keys_lost(e.w, false, true, (vk_set *)e.hkl); delete (vk_set *)e.hkl; };
    ll_event e = { run, w };
    e.hkl = keep;
    if (ll_waits(HOOK_LL_BUSY) && ll_defer(e, HOOK_LL_BUSY)) return;
    run(e);
}
/* the compositor took the keyboard from w and gave it to no window of ours: the program loses the foreground, whichever of
 * its windows is the active one */
void tt_user_on_focus_gone(tt_window *w)
{
    early_keys_lost();
    __atomic_store_n(&wl_focus_hwnd, (HWND)NULL, __ATOMIC_RELAXED);
    __atomic_store_n(&wl_focus_seen, true, __ATOMIC_RELEASE);
    uint32_t me = tt_self_pid();
    if (w) tt_shm_fg_clear_if(((uint64_t)me << 32) | (uint32_t)(uintptr_t)w->hwnd);
    if (HWND a = __atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE); a && (!w || a != w->hwnd))
        tt_shm_fg_clear_if(((uint64_t)me << 32) | (uint32_t)(uintptr_t)a);
    auto run = [](const ll_event &e) {
        tt_window *a = tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE));
        if (a && a != e.w) focus_event(a, false);
        focus_event(e.w, false);
    };
    ll_event e = { run, w };
    if (ll_waits(HOOK_LL_BUSY) && ll_defer(e, HOOK_LL_BUSY)) return;
    run(e);
}
/* true: w, which the program shows without activating it, got the keyboard from the compositor all the same, and the active
 * window of the program stays what it is (the keys go to its focus window) */
bool tt_user_on_focus_unasked(tt_window *w)
{
    tt_window *a = tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE));
    if (!a || a == w || !alive(a) || !a->visible || a->minimized) return false;
    raw_focus(w, true);   /* w has the compositor's keyboard, also when a ends (bug: no raw input after a splash) */
    return true;
}
void tt_user_on_focus(tt_window *w, bool focused)
{
    if (!w) return;
    if (!focused) early_keys_lost();
    raw_focus(w, focused);
    if (ll_waits(HOOK_LL_BUSY) && ll_defer({ [](const ll_event &e) { focus_event(e.w, e.a); }, w, focused }, HOOK_LL_BUSY)) return;
    focus_event(w, focused);
}


/* raw input ring: an HRAWINPUT is 0x52000000 | a 24-bit sequence number whose low bits index this ring
 * (so GetRawInputData works from WM_INPUT). An entry remembers its sequence number, so a handle whose
 * data was overwritten, or taken out by GetRawInputBuffer, is ERROR_INVALID_HANDLE (bug: 1024 entries,
 * no check: after a burst of high-rate mouse input an old WM_INPUT read a newer event's data). The ring
 * holds more than a full message queue: an entry is only made for a WM_INPUT that is queued (queue_raw), so
 * one flooded thread cannot overwrite its own queued events. */
RAWINPUT tt_user32::raw_ring[RAW_RING];
uint32_t tt_user32::raw_tag[RAW_RING];                          /* the entry's sequence number; 0: free or taken */
namespace tt_user32 { uint32_t raw_seq[RAW_RING]; }             /* per-slot seqlock (odd while raw_push_locked writes) */
uint8_t *tt_user32::raw_hid[RAW_RING];
static constexpr UINT RAW_HID_SBO = 128;
static uint8_t raw_hid_sbo[RAW_RING][RAW_HID_SBO];
/* Store HID report bytes into ring slot i (raw_lock held); returns any previous heap buffer to free off-lock. */
static inline uint8_t *raw_hid_store_locked(int i, const uint8_t *report, UINT len, uint8_t *&heap_buf)
{
    uint8_t *old = raw_hid[i];
    uint8_t *to_free = (old && old != raw_hid_sbo[i]) ? old : nullptr;
    if (heap_buf) {
        raw_hid[i] = heap_buf;
        heap_buf = nullptr;
    } else {
        if (len) memcpy(raw_hid_sbo[i], report, len);
        raw_hid[i] = raw_hid_sbo[i];
    }
    return to_free;
}
static uint32_t raw_next = 1;
pthread_mutex_t tt_user32::raw_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread double raw_acc_x, raw_acc_y;   /* the sub-count remainder of the thread delivering the motion */
tt_user32::FiberProxy<bool> tt_user32::in_send_input;                         /* raw input from SendInput carries its dwExtraInfo */
__thread bool tt_user32::in_system_cursor_move;                 /* SetCursorPos / ClipCursor generated WM_MOUSEMOVE */
__thread uint32_t tt_user32::cur_input_src_device;               /* OS-thread GetCurrentInputMessageSource deviceType */
__thread uint32_t tt_user32::cur_input_src_origin;               /* OS-thread GetCurrentInputMessageSource originId */
tt::FiberObj<tt_user32::small_fiber_stack<tt_user32::input_src_frame>> tt_user32::input_src_stack;
void tt_user32::input_src_restore(void *p)
{
    if (!p) return;
    size_t target = (size_t)(uintptr_t)p - 1u;
    if (auto *st = input_src_stack.peek(); st && st->n > target) {
        input_src_frame f = st->at(target);
        st->truncate(target);
        if (tt_issuer() == f.owner) {
            cur_input_src_device = f.dev;
            cur_input_src_origin = f.orig;
        }
    }
}

static inline __attribute__((always_inline)) HANDLE raw_push_locked(const RAWINPUT *ri)   /* raw_lock held */
{
    uint32_t seq = raw_next++ & 0xFFFFFF;
    if (!seq) seq = raw_next++ & 0xFFFFFF;
    uint32_t i = seq % RAW_RING;
    uint32_t s = __atomic_load_n(&raw_seq[i], __ATOMIC_RELAXED);
    __atomic_store_n(&raw_seq[i], s + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    raw_ring[i] = *ri;
    __atomic_store_n(&raw_tag[i], seq, __ATOMIC_RELEASE);
    __atomic_store_n(&raw_seq[i], s + 2, __ATOMIC_RELEASE);
    return (HANDLE)(uintptr_t)(0x52000000u | seq);
}
/* the ring index of a live HRAWINPUT, -1 if the handle is not (or no longer) valid (raw_lock held) */
int tt_user32::raw_index_locked(uintptr_t v)
{
    if ((v & ~(uintptr_t)0xFFFFFF) != 0x52000000u || !(v & 0xFFFFFF)) return -1;
    uint32_t seq = (uint32_t)(v & 0xFFFFFF), i = seq % RAW_RING;
    return __atomic_load_n(&raw_tag[i], __ATOMIC_ACQUIRE) == seq ? (int)i : -1;
}
/* the data of an HRAWINPUT; false if the handle is not (or no longer) valid */
bool tt_user32::raw_get(HANDLE h, RAWINPUT *out)
{
    pthread_mutex_lock(&raw_lock);
    int i = raw_index_locked((uintptr_t)h);
    if (i >= 0) *out = raw_ring[i];
    pthread_mutex_unlock(&raw_lock);
    return i >= 0;
}
void tt_user32::raw_invalidate(HANDLE h)
{
    uintptr_t v = (uintptr_t)h;
    if ((v & ~(uintptr_t)0xFFFFFF) != 0x52000000u || !(v & 0xFFFFFF)) return;
    uint32_t seq = (uint32_t)(v & 0xFFFFFF), i = seq % RAW_RING;
    uint32_t cur = __atomic_load_n(&raw_tag[i], __ATOMIC_ACQUIRE);
    if (cur == seq)
        __atomic_compare_exchange_n(&raw_tag[i], &cur, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
}

/* where raw mouse / keyboard input goes (from the registrations, RegisterRawInputDevices), each one
 * word so every reader gets a consistent route without a lock: bit 63 registered, bits 32-62 the
 * RIDEV_* flags, the low 32 bits the target HWND (handles are 32-bit values; tt_window_get compares
 * those). Bug: a struct read unlocked by most readers, under raw_lock by post_raw (a lock round trip
 * per event, and contention with the app's GetRawInputData) */
uint64_t tt_user32::raw_mouse_rt __attribute__((aligned(8))), tt_user32::raw_kbd_rt __attribute__((aligned(8)));
uint64_t tt_user32::raw_route_word(const raw_route &r)
{
    return r.on ? (1ull << 63) | ((uint64_t)(r.flags & 0x7FFFFFFF) << 32) | (uint32_t)(uintptr_t)r.target : 0;
}
raw_route tt_user32::raw_route_get(const uint64_t &w)
{
    uint64_t v = __atomic_load_n(&w, __ATOMIC_ACQUIRE);
    return raw_route{ (v >> 63) != 0, (DWORD)(v >> 32) & 0x7FFFFFFF, (HWND)(uintptr_t)(uint32_t)v };
}
bool tt_user32::raw_on(const uint64_t &w)
{
    bool on = (__atomic_load_n(&w, __ATOMIC_RELAXED) >> 63) != 0;
    if (__builtin_expect(&w >= &raw_pad_rt[0] && &w <= &raw_pad_rt[2], 0))
        raw_hid_publish_if_changed();
    return on;
}

/* the process has the keyboard focus (a surface of it has wl_keyboard focus): raw input without
 * RIDEV_(EX)INPUTSINK needs it. Set only from the compositor's focus events (tt_user_on_focus); until
 * one came (no compositor, no seat), the active window decides (bug: active_hwnd, which the program
 * writes itself: SetActiveWindow(NULL) or the destruction of the active window dropped all raw input
 * while another window kept the focus, and ShowWindow made an unfocused process "foreground") */
static bool raw_foreground(void)
{
    if (xproc_other_fg_active()) return false;
    if (__atomic_load_n(&wl_focus_seen, __ATOMIC_ACQUIRE)) return __atomic_load_n(&wl_focus_hwnd, __ATOMIC_RELAXED) != NULL;
    return tt_window_get(active_hwnd) != NULL;
}
bool tt_user32::raw_foreground_active(void) { return raw_foreground(); }

/* Deferred raw-input wakes & note_input() during a Wayland dispatch batch (event_thread):
 * every individual RAWINPUT is still appended to the target queue in exact 1:1 order, while
 * futex wakeups and note_input() coalesce to once at the end of the dispatch batch so the
 * raw-input thread does not wake mid-batch and ping-pong q->lock + raw_lock. */
static __thread tt_thread *raw_batch_wakes[8];
static __thread int raw_batch_nwakes;
static void wake_raw_target(tt_thread *t)
{
    if (!t) return;
    if (input_batch_depth > 0) {
        for (int i = 0; i < raw_batch_nwakes; i++)
            if (raw_batch_wakes[i] == t) return;
        if (raw_batch_nwakes < 8) {
            tt_thread_ref(t);
            raw_batch_wakes[raw_batch_nwakes++] = t;
            return;
        }
    }
    tt_thread_wake_msg(t);
}
void tt_user_input_batch_begin(void) { input_batch_depth++; }
void tt_user_input_batch_end(void)
{
    if (input_batch_depth <= 0) { input_batch_depth = 0; return; }
    if (--input_batch_depth > 0) return;
    if (input_batch_noted) {
        input_batch_noted = false;
        note_input();
    }
    int n = raw_batch_nwakes;
    raw_batch_nwakes = 0;
    for (int i = 0; i < n; i++) {
        tt_thread *t = raw_batch_wakes[i];
        raw_batch_wakes[i] = NULL;
        tt_thread_wake_msg(t);
        tt_thread_unref(t);
    }
}

/* queue a WM_INPUT with its data: the ring entry is made only when the queue has room (bug: it was made
 * first, so every event the full queue dropped overwrote the data of a queued one, and after a long UI
 * stall every queued WM_INPUT had lost its data, button and key events included). What comes to a full
 * queue is lost, moves too (recorded on Windows 11 26100, q1440.raw.12000_moves_of_1: 9987 messages, each
 * with its own move, their sum 9987). Lock order: queue, then ring.
 * Pad: with p's report (*hid, malloc'ed: what is to be freed comes back in it). */
template <bool Pad = false>
static bool queue_raw(tt_thread *t, HWND h, const RAWINPUT *ri, bool remote_injected = false, LPARAM remote_extra = 0, raw_pad *p = nullptr, const uint8_t *hid_report = nullptr, UINT hid_len = 0, uint8_t **hid_heap = nullptr)
{
    queue_ref ref(t);
    struct tt_msgq *q = ref.q;
    if (q == &dead_queue) return false;   /* the thread ended (review 99 L1: no check) */
    const uint16_t qs = QS_RAWINPUT_;
    const bool inj = in_send_input || remote_injected;
    const LPARAM ext = in_send_input ? (LPARAM)injected_extra : (remote_injected ? remote_extra : 0);
    const uint16_t raw_src = input_src_pack(Pad ? IMDT_UNAVAILABLE_ : ri->dwType == 0 ? IMDT_MOUSE_ : IMDT_KEYBOARD_, inj ? IMO_INJECTED_ : IMO_HARDWARE_);
    msgq_lock(q);
    if constexpr (Pad)
        /* pads report up to 1000 times a second whether or not anything moves: of a program that does not read they get half of the
         * places at most, the rest is left to the mouse and the keyboard, and the newest state replaces the one before it */
        if (p->last && msgq_n(q, QS_RAWINPUT_) >= QINPUT_MAX / 2) {
            auto mine = [&](int i) { return q->e[i].msg.message == WM_INPUT && q->e[i].msg.lParam == (LPARAM)p->last; };
            int e = p->last_at & q->mask;    /* its newest one, if the program has not taken it out yet; messages taken out before it move it */
            if (((e - q->head) & q->mask) >= msgq_used(q) || !mine(e)) { e = q->tail; do e = e == q->head ? -1 : (e - 1) & q->mask; while (e >= 0 && !mine(e)); }
            if (e >= 0) {
                p->last_at = e;
                uint8_t *old_heap = nullptr;
                pthread_mutex_lock(&raw_lock);
                int i = raw_index_locked((uintptr_t)p->last);
                if (i >= 0) old_heap = raw_hid_store_locked(i, hid_report, hid_len, *hid_heap);
                pthread_mutex_unlock(&raw_lock);
                if (i >= 0) { msgq_unlock(q); if (old_heap) free(old_heap); return true; }
            }
            p->last = nullptr;               /* not searched for again */
        }
    if (!msgq_room(q, qs)) {
        msgq_unlock(q);
        TT_FIXME("message queue overflow: raw input dropped\n");
        return false;
    }
    uint8_t *old_heap = nullptr;
    pthread_mutex_lock(&raw_lock);
    HANDLE hr = raw_push_locked(ri);
    if constexpr (Pad) {
        p->last = hr; p->last_at = q->tail;
        old_heap = raw_hid_store_locked(raw_index_locked((uintptr_t)hr), hid_report, hid_len, *hid_heap);
    }
    pthread_mutex_unlock(&raw_lock);
    q->e[q->tail].msg = (MSG){ h, WM_INPUT, ri->wParam, (LPARAM)hr, msg_time(), cursor_pos_get() };
    q->e[q->tail].hw = false;
    q->e[q->tail].qs = qs;
    q->e[q->tail].xc = 0;
    q->e[q->tail].pointer_frame_id = 0;
    q->e[q->tail].extra = ext;
    q->e[q->tail].input_src = raw_src;
    msgq_count(q, qs, 1);
    __atomic_store_n(&q->tail, (q->tail + 1) & q->mask, __ATOMIC_RELEASE);
    __atomic_or_fetch(&q->changed, qs_report(qs), __ATOMIC_RELEASE);
    msgq_unlock(q);
    if constexpr (Pad) if (old_heap) free(old_heap);
    wake_raw_target(t);
    return true;
}

/* WM_INPUT to the registration's target (the focus window without one). A process without the
 * foreground gets raw input only with RIDEV_(EX)INPUTSINK, as RIM_INPUTSINK (bug: one target for every
 * device, the last one registered, and always RIM_INPUT) */
static inline __attribute__((always_inline)) tt_window *raw_receiver(const raw_route &rt, bool remote_fg_consumed, bool *in_front)
{
    if (!rt.on) return NULL;
    bool fg = *in_front = raw_foreground();
    if (!fg) {
        if (!(rt.flags & (RIDEV_INPUTSINK | RIDEV_EXINPUTSINK))) return NULL;
        if ((rt.flags & RIDEV_EXINPUTSINK) && !(rt.flags & RIDEV_INPUTSINK) && remote_fg_consumed) return NULL;
    }
    tt_window *t = rt.target ? tt_window_get(rt.target) : NULL;
    if (!t) t = tt_window_get(focus_hwnd);
    if (!t) t = tt_window_get(active_hwnd);
    if (!t) t = tt_window_get(__atomic_load_n(&wl_focus_hwnd, __ATOMIC_RELAXED));   /* the focus event waits for a low-level hook */
    return t;
}
void tt_user32::post_raw(RAWINPUT *ri, bool remote_fg_consumed)
{
    bool fg;
    tt_window *t = raw_receiver(raw_route_get(ri->dwType == 0 ? raw_mouse_rt : raw_kbd_rt), remote_fg_consumed, &fg);
    if (!t) return;
    ri->wParam = fg ? 0 /* RIM_INPUT */ : 1 /* RIM_INPUTSINK */;
    if (in_send_input) {
        ri->hDevice = NULL;   /* Windows: SendInput/mouse_event/keybd_event raw input carries NULL hDevice */
        if (ri->dwType == 0) ri->d.mouse.ulExtraInformation = (ULONG)injected_extra;
        else ri->d.kb.ExtraInformation = (ULONG)injected_extra;
    }
    queue_raw(t->thread, t->hwnd, ri);
}
/* a controller's input report, p.coll->len[0] bytes with the report ID first (user32_rawpads.cpp).
 * Background RIDEV_EXINPUTSINK skips delivery when the foreground process has an active registration for p.usage. */
void tt_user32::post_raw_hid(const raw_route &rt, raw_pad &p, const uint8_t *report)
{
    raw_hid_publish_if_changed();
    bool remote_fg = !raw_foreground() && (rt.flags & RIDEV_EXINPUTSINK) && !(rt.flags & RIDEV_INPUTSINK) &&
                     raw_hid_fg_consumed(p.usage);
    bool fg;
    tt_window *t = raw_receiver(rt, remote_fg, &fg);
    if (!t) return;
    const raw_hid_head head = { p.coll->len[0], 1 };
    uint8_t *heap = nullptr;
    if (__builtin_expect(head.dwSizeHid > RAW_HID_SBO, 0)) {
        heap = (uint8_t *)malloc(head.dwSizeHid);
        if (!heap) return;
        memcpy(heap, report, head.dwSizeHid);
    }
    RAWINPUT ri = { 2 /* RIM_TYPEHID */, 0, (HANDLE)(RAW_JOY_BASE + p.id), fg ? 0u : 1u, { 0 } };
    memcpy(&ri.d, &head, sizeof head);
    queue_raw<true>(t->thread, t->hwnd, &ri, false, 0, &p, report, head.dwSizeHid, &heap);
    if (heap) free(heap);
}
static tt_window *raw_remote_target(const uint64_t &rt_word, bool fg_consumed, uint32_t sender_desk_hash, bool *out_fg)
{
    raw_route rt = raw_route_get(rt_word);
    if (!rt.on) return NULL;
    bool fg = *out_fg = raw_foreground();
    if (!fg) {
        if (!(rt.flags & (RIDEV_INPUTSINK | RIDEV_EXINPUTSINK))) return NULL;
        if ((rt.flags & RIDEV_EXINPUTSINK) && !(rt.flags & RIDEV_INPUTSINK) && fg_consumed) return NULL;
    }
    tt_window *t = rt.target ? tt_window_get(rt.target) : NULL;
    if (!t && fg) t = tt_window_get(focus_hwnd);
    if (!t && fg) t = tt_window_get(active_hwnd);
    if (!t && fg) t = tt_window_get(__atomic_load_n(&wl_focus_hwnd, __ATOMIC_RELAXED));
    if (!t || t->destroyed) return NULL;
    if (!fg && desktop_window_hash(t->hwnd) != sender_desk_hash) return NULL;
    return t;
}
extern "C" bool tt_user_remote_raw_mouse_ex(LONG dx, LONG dy, USHORT usFlags, USHORT usButtonFlags, USHORT usButtonData,
                                            bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash)
{
    bool fg = false;
    tt_window *t = raw_remote_target(raw_mouse_rt, fg_consumed, sender_desk_hash, &fg);
    if (!t) return false;
    RAWINPUT ri = { 0, sizeof(RAWINPUT), injected ? NULL : (HANDLE)1 /* GetRawInputDeviceList's mouse */, fg ? 0u : 1u, { 0 } };
    ri.d.mouse.usFlags = usFlags;
    ri.d.mouse.usButtonFlags = usButtonFlags;
    ri.d.mouse.usButtonData = usButtonData;
    ri.d.mouse.lLastX = dx;
    ri.d.mouse.lLastY = dy;
    ri.d.mouse.ulExtraInformation = extra;
    queue_raw(t->thread, t->hwnd, &ri, injected, (LPARAM)extra);
    return fg;
}
bool tt_user32::post_raw_remote_mouse(LONG dx, LONG dy, USHORT usFlags, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash)
{
    return tt_user_remote_raw_mouse_ex(dx, dy, usFlags, 0, 0, injected, extra, fg_consumed, sender_desk_hash);
}
extern "C" bool tt_user_remote_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down, bool injected, ULONG extra, bool fg_consumed, uint32_t sender_desk_hash)
{
    bool fg = false;
    tt_window *t = raw_remote_target(raw_kbd_rt, fg_consumed, sender_desk_hash, &fg);
    if (!t) return false;
    RAWINPUT ri = { 1 /* RIM_TYPEKEYBOARD */, sizeof(RAWINPUT), injected ? NULL : (HANDLE)2, fg ? 0u : 1u, { 0 } };
    ri.d.kb.MakeCode = scan;
    ri.d.kb.Flags = (down ? 0 : 1) | (ext ? 2 : 0);
    ri.d.kb.VKey = vk;
    ri.d.kb.Message = down ? WM_KEYDOWN : WM_KEYUP;
    ri.d.kb.ExtraInformation = extra;
    queue_raw(t->thread, t->hwnd, &ri, injected, (LPARAM)extra);
    return fg;
}
/* RIDEV_NOLEGACY: the device makes no window messages (WM_KEY*, WM_CHAR; WM_MOUSEMOVE, buttons, wheel,
 * also the WM_MOUSEMOVE of SetCursorPos), as in Wine's Windows-verified tests (bug: they all came) */
bool tt_user32::raw_nolegacy(const uint64_t &w) { raw_route r = raw_route_get(w); return r.on && (r.flags & 0x30) == RIDEV_NOLEGACY; }

void tt_dinput_keyboard(unsigned dik, bool down);                     /* dinput.cpp */
void tt_dinput_mouse_button(int b, bool down);
void tt_dinput_mouse_wheel(int delta);
static uint8_t generic_vk(uint8_t vk) { return vk == 0xA0 || vk == 0xA1 ? 0x10 : vk == 0xA2 || vk == 0xA3 ? 0x11 : vk == 0xA4 || vk == 0xA5 ? 0x12 : vk; }
void tt_user32::set_key_state(uint8_t vk, bool down)
{
    bool bump = true;
    if (down) {
        __atomic_store_n(&key_pressed_async[vk], 1, __ATOMIC_RELAXED);
        uint8_t prev = __atomic_fetch_or(&key_state[vk], 0x80, __ATOMIC_RELAXED);
        bump = !(prev & 0x80);
        if (bump && (vk == 0x14 || vk == 0x90 || vk == 0x91))
            __atomic_xor_fetch(&key_state[vk], 1, __ATOMIC_RELAXED);
    } else {
        __atomic_and_fetch(&key_state[vk], (uint8_t)~0x80, __ATOMIC_RELAXED);
    }
    if (bump) __atomic_add_fetch(&key_async_seq[vk], 1, __ATOMIC_RELEASE);
    tt_shm_key_publish(vk, down, down);
    uint8_t g = generic_vk(vk);
    __atomic_store_n(&key_injected[vk], down && in_send_input, __ATOMIC_RELAXED);
    __atomic_store_n(&key_injected[g], down && in_send_input, __ATOMIC_RELAXED);
    if (g != vk) {   /* the generic modifier VKs mirror L/R */
        uint8_t l = g == 0x10 ? 0xA0 : g == 0x11 ? 0xA2 : 0xA4;
        bool g_down = ((__atomic_load_n(&key_state[l], __ATOMIC_RELAXED) | __atomic_load_n(&key_state[l + 1], __ATOMIC_RELAXED)) & 0x80) != 0;
        bool g_bump = true;
        if (g_down) {
            if (down) __atomic_store_n(&key_pressed_async[g], 1, __ATOMIC_RELAXED);
            uint8_t g_prev = __atomic_fetch_or(&key_state[g], 0x80, __ATOMIC_RELAXED);
            g_bump = !(down && (g_prev & 0x80));
        } else {
            __atomic_and_fetch(&key_state[g], (uint8_t)~0x80, __ATOMIC_RELAXED);
        }
        if (g_bump) __atomic_add_fetch(&key_async_seq[g], 1, __ATOMIC_RELEASE);
        tt_shm_key_publish(g, g_down, down && g_down);
    }
}
static bool alt_down(void) { return (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) != 0; }
/* WM_(SYS)KEYDOWN/UP for a key whose state is already updated, as Windows picks them (Wine's
 * Windows-verified user32 input tests): Alt goes down as WM_SYSKEYDOWN unless Ctrl is down and
 * comes up as WM_SYSKEYUP only when no other key was handled meanwhile; Ctrl comes up as
 * WM_SYSKEYUP while Alt is held; other keys are SYS with Alt and without Ctrl, F10 always.
 * KF_ALTDOWN is set whenever Alt is down. Returns whether it was a SYS message. */
static bool key_would_be_sys(uint8_t vk, bool down)   /* (the key's own state does not matter: before or after it changed) */
{
    uint8_t g = generic_vk(vk);
    bool ctrl = (__atomic_load_n(&key_state[0x11], __ATOMIC_RELAXED) & 0x80) != 0;
    if (g == 0x12) return down ? !ctrl : __atomic_load_n(&alt_alone, __ATOMIC_RELAXED);
    if (g == 0x11) return !down && alt_down();
    return (alt_down() && !ctrl) || g == 0x79 /* F10 */;
}
static bool key_is_sys(uint8_t vk, bool down)
{
    bool sys = key_would_be_sys(vk, down);
    if (generic_vk(vk) != 0x12) { if (sys) __atomic_store_n(&alt_alone, false, __ATOMIC_RELAXED); }
    else if (!down) __atomic_store_n(&alt_alone, false, __ATOMIC_RELAXED);
    else if (sys) __atomic_store_n(&alt_alone, true, __ATOMIC_RELAXED);
    return sys;
}
/* WH_KEYBOARD_LL, before the key changes anything */
static bool key_eaten(uint8_t vk, DWORD scan, bool ext, bool down)
{
    bool sys = key_would_be_sys(vk, down);
    bool alt = generic_vk(vk) == 0x12 ? down : alt_down();
    if (hooked(WH_KEYBOARD_LL_) && ll_key_eaten(vk, scan, ext, down, sys, alt)) return true;
    return tt_shm_watch_has_other(2) && tt_xproc_ll_key_eaten(vk, scan, ext, down, sys, alt, in_send_input, (uint64_t)injected_extra);
}
static void post_key_msg(tt_window *w, uint8_t vk, uint8_t scan, bool ext, bool down, bool was, bool sys, uint64_t xc)
{
    if (!w || raw_nolegacy(raw_kbd_rt)) return;
    bool alt = (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) != 0;
    LPARAM lp = 1 | ((LPARAM)scan << 16) | ((LPARAM)ext << 24) | ((LPARAM)(alt ? 1 : 0) << 29) | ((LPARAM)(was ? 1 : 0) << 30) | ((LPARAM)(down ? 0 : 1) << 31);
    UINT km = down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP);
    if (tt_xembed_route_key(focus_hwnd, km, generic_vk(vk), lp, xc)) return;   /* the focus is in a child of another process */
    queue_input(w->thread, w->hwnd, down ? (sys ? WM_SYSKEYDOWN : WM_KEYDOWN) : (sys ? WM_SYSKEYUP : WM_KEYUP), generic_vk(vk), lp, false, xc);
}
void tt_user32::post_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down, bool remote_fg_consumed)
{
    RAWINPUT ri = { 1 /* RIM_TYPEKEYBOARD */, sizeof(RAWINPUT), (HANDLE)2, 0, { 0 } };
    ri.d.kb.MakeCode = scan; ri.d.kb.Flags = (down ? 0 : 1) | (ext ? 2 : 0); ri.d.kb.VKey = vk; ri.d.kb.Message = down ? WM_KEYDOWN : WM_KEYUP;
    post_raw(&ri, remote_fg_consumed);
}
/* in the background, the other processes first (as the mouse's): the foreground one's consumption keeps the key from our
 * RIDEV_EXINPUTSINK (bug: it went to every background RIDEV_EXINPUTSINK while a foreground process had keyboard raw input) */
extern "C" void tt_emit_raw_key(uint8_t scan, bool ext, uint8_t vk, bool down, HWND w)
{
    bool local = raw_on(raw_kbd_rt), fg = raw_foreground_active();
    if (local && fg) post_raw_key(scan, ext, vk, down);
    bool remote_fg = tt_shm_watch_has_other(1) &&
        tt_xproc_broadcast_raw_kbd(scan, ext, vk, down, in_send_input, (ULONG)injected_extra, fg && local,
                                   tt_thread_has_teb() ? get_thread_desktop_hash(tt_ensure_thread()) : desktop_window_hash(w ? w : active_hwnd));
    if (local && !fg) post_raw_key(scan, ext, vk, down, remote_fg);
}
/* the characters a key-down makes (TranslateMessage posts them): WM_CHAR, or WM_SYSCHAR for Alt+key;
 * a dead key makes WM_DEADCHAR and combines with the next character (or both are sent) */
static uint64_t key_chars(HANDLE hkl, uint32_t evdev, uint8_t vk, uint32_t utf32, bool sys)
{
    WCHAR c[2]; bool dead = false;
    uint8_t ksnap[256];
    for (int i = 0; i < 256; i++) ksnap[i] = __atomic_load_n(&key_state[i], __ATOMIC_RELAXED);
    int n = tt_kbd_key_chars(hkl, evdev, vk, ksnap, c, &dead);
    if (n < 0) {   /* no keymap at all: the compositor's character */
        n = 0;
        if (utf32 && utf32 != 0x7F && !((ksnap[0x11] & 0x80) && utf32 >= 0x20)) {
            if (utf32 >= 0x10000) { c[0] = (WCHAR)(0xD800 + ((utf32 - 0x10000) >> 10)); c[1] = (WCHAR)(0xDC00 + ((utf32 - 0x10000) & 0x3FF)); n = 2; }
            else { c[0] = (WCHAR)utf32; n = 1; }
        }
    }
    if (n <= 0) return key_chars_pack(c, 0, false, sys);   /* none: TranslateMessage posts nothing */
    if (dead) {
        WCHAR prev = __atomic_exchange_n(&input_dead, (WCHAR)0, __ATOMIC_ACQ_REL);
        if (prev) { WCHAR both[2] = { prev, c[0] }; return key_chars_pack(both, 2, false, sys); }
        __atomic_store_n(&input_dead, c[0], __ATOMIC_RELEASE);
        return key_chars_pack(c, 1, true, sys);
    }
    if (WCHAR d = __atomic_exchange_n(&input_dead, (WCHAR)0, __ATOMIC_ACQ_REL)) {
        WCHAR comp = n == 1 ? tt_kbd_compose(d, c[0]) : 0;
        if (comp) return key_chars_pack(&comp, 1, false, sys);
        WCHAR all[3] = { d, c[0], n > 1 ? c[1] : (WCHAR)0 };
        return key_chars_pack(all, n + 1, false, sys);
    }
    return key_chars_pack(c, n, false, sys);
}
/* WM_(SYS)(DEAD)CHAR: queued in UTF-16, as Windows does; GetMessageA/PeekMessageA give an ANSI window's
 * loop the ANSI code page (a double-byte character as two messages, lead byte first) and DispatchMessageW
 * translates for an ANSI procedure (bug: post_chars queued ANSI bytes by the window's kind, which a W loop
 * then saw, and an A loop on a builtin control got UTF-16 codes from GetMessageA) */
void tt_user32::post_chars(tt_window *w, UINT msg, const WCHAR *c, int n, LPARAM lp)
{
    /* like a program's: lost with error 1816 when 10000 messages wait (Windows 11 26100, question 260) */
    for (int i = 0; i < n; i++) queue_post_slow_ms(w->thread, w->hwnd, msg, c[i], lp);
}
void tt_post_chars(HWND h, UINT msg, const WCHAR *c, int n, LPARAM lp)
{
    if (tt_window *w = tt_window_get(h)) post_chars(w, msg, c, n, lp);
    else for (int i = 0; i < n; i++) tt_PostMessageW(h, msg, c[i], lp);
}
/* ------------------------------------------------------------------ hot keys
 * RegisterHotKey: a key going down with exactly the registered modifiers (either Alt/Ctrl/Shift/Win
 * key) becomes WM_HOTKEY (wParam = id, lParam = MAKELPARAM(modifiers, vk)) for the window or, with
 * none, the registering thread; the key-down itself is not delivered (its key-up is), the key state
 * changes as usual. A combination belongs to one registration in the process. Keys reach the process
 * only while one of its windows has the keyboard focus (Wayland gives no global keyboard), so hot keys
 * fire then; system-wide shortcuts would need the desktop portal's GlobalShortcuts. */
enum { MOD_ALT_ = 1, MOD_CONTROL_ = 2, MOD_SHIFT_ = 4, MOD_WIN_ = 8, MOD_NOREPEAT_ = 0x4000 };
struct tt_hotkey { HWND hwnd; tt_thread *thread; int id; UINT mods, vk; uint64_t token; };
static std::vector<tt_hotkey> hotkeys;
static pthread_mutex_t hotkey_lock = PTHREAD_MUTEX_INITIALIZER;
static int hotkey_count;   /* read without the lock: no registrations, no lookup per key */
static uint64_t hotkey_next_token = 1;
static uint64_t hotkey_portal_gen = 0;
static UINT current_mods(void)
{
    UINT m = 0;
    if (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) m |= MOD_ALT_;
    if (__atomic_load_n(&key_state[0x11], __ATOMIC_RELAXED) & 0x80) m |= MOD_CONTROL_;
    if (__atomic_load_n(&key_state[0x10], __ATOMIC_RELAXED) & 0x80) m |= MOD_SHIFT_;
    if ((__atomic_load_n(&key_state[0x5B], __ATOMIC_RELAXED) | __atomic_load_n(&key_state[0x5C], __ATOMIC_RELAXED)) & 0x80) m |= MOD_WIN_;
    return m;
}
/* Hot keys of threads that have ended go with them, as on Windows (review F3: a thread's hot keys stayed
 * registered, the combination taken for everyone, its key eaten and WM_HOTKEY piling up in the dead thread's
 * queue). Thread structs are never freed, so `finished` is safe to read; pruned under hotkey_lock wherever the
 * table is looked at (a thread that ends by TerminateThread or ExitThread runs none of user32's code). */
static bool hotkeys_prune_locked(void)
{
    size_t w = 0;
    for (size_t i = 0; i < hotkeys.size(); i++) {
        if (__atomic_load_n(&hotkeys[i].thread->finished, __ATOMIC_ACQUIRE)) continue;
        if (w != i) hotkeys[w] = hotkeys[i];
        w++;
    }
    bool pruned = w != hotkeys.size();
    hotkeys.resize(w);
    __atomic_store_n(&hotkey_count, (int)hotkeys.size(), __ATOMIC_RELEASE);
    return pruned;
}
static bool hotkeys_portal_snapshot_locked(std::vector<tt_portal_shortcut> &snap)
{
    snap.clear();
    if (!tt::try_vec_grow(snap, hotkeys.size())) return false;
    for (const tt_hotkey &k : hotkeys) snap.push_back({ k.token, k.mods & 0xFu, k.vk });
    return true;
}
static void hotkey_portal_activated(uint64_t token)
{
    tt_hotkey hit = {};
    bool found = false;
    bool pruned = false, snap_ok = false;
    uint64_t pgen = 0;
    std::vector<tt_portal_shortcut> snap;
    tt_shm_ensure_init();
    pthread_mutex_lock(&hotkey_lock);
    pruned = hotkeys_prune_locked();
    for (const tt_hotkey &k : hotkeys) {
        if (k.token == token) { hit = k; found = true; break; }
    }
    if (pruned) {
        tt_shm_watch_set(4, !hotkeys.empty());
        pgen = ++hotkey_portal_gen;
        snap_ok = hotkeys_portal_snapshot_locked(snap);
    }
    pthread_mutex_unlock(&hotkey_lock);
    if (pruned && snap_ok) tt_portal_shortcuts_sync(pgen, snap, hotkey_portal_activated);
    if (found)
        queue_post_program(hit.thread, hit.hwnd, 0x0312 /* WM_HOTKEY */, (WPARAM)hit.id, (LPARAM)((hit.vk << 16) | (hit.mods & 0xF)));
}
/* a key-down: a registered combination posts WM_HOTKEY and eats the key (lost, too, when 10000 posted messages wait: Windows 11
 * 26100, question 260) */
static bool hotkey_match_local(uint8_t vk, UINT mods, bool repeat)
{
    if (!__atomic_load_n(&hotkey_count, __ATOMIC_ACQUIRE)) return false;
    UINT g = generic_vk(vk);
    tt_shm_ensure_init();
    pthread_mutex_lock(&hotkey_lock);
    if (hotkeys_prune_locked()) tt_shm_watch_set(4, !hotkeys.empty());
    for (const tt_hotkey &k : hotkeys) {
        if ((k.mods & 0xF) != mods || (k.vk != vk && k.vk != g)) continue;
        tt_hotkey hit = k;
        pthread_mutex_unlock(&hotkey_lock);
        if (!(repeat && (hit.mods & MOD_NOREPEAT_)))
            queue_post_program(hit.thread, hit.hwnd, 0x0312 /* WM_HOTKEY */, (WPARAM)hit.id, (LPARAM)((hit.vk << 16) | (hit.mods & 0xF)));
        return true;
    }
    pthread_mutex_unlock(&hotkey_lock);
    return false;
}
extern "C" bool tt_user_remote_hotkey(uint8_t vk, UINT mods, bool repeat)
{
    return hotkey_match_local(vk, mods & 0xFu, repeat);
}
bool tt_user32::hotkey_pressed(uint8_t vk, bool repeat)
{
    UINT mods = current_mods();
    if (hotkey_match_local(vk, mods, repeat)) return true;
    return tt_shm_watch_has_other(4) && tt_xproc_hotkey_pressed(vk, mods, repeat);
}
void tt_user32::hotkeys_window_destroyed(HWND h)
{
    if (!__atomic_load_n(&hotkey_count, __ATOMIC_ACQUIRE)) return;
    bool removed = false, snap_ok = false;
    uint64_t pgen = 0;
    std::vector<tt_portal_shortcut> snap;
    tt_shm_ensure_init();
    pthread_mutex_lock(&hotkey_lock);
    size_t w = 0;
    for (size_t i = 0; i < hotkeys.size(); i++) {
        if (hotkeys[i].hwnd == h) continue;
        if (w != i) hotkeys[w] = hotkeys[i];
        w++;
    }
    removed = w != hotkeys.size();
    hotkeys.resize(w);
    int cnt = (int)hotkeys.size();
    __atomic_store_n(&hotkey_count, cnt, __ATOMIC_RELEASE);
    if (removed) {
        tt_shm_watch_set(4, cnt > 0);
        pgen = ++hotkey_portal_gen;
        snap_ok = hotkeys_portal_snapshot_locked(snap);
    }
    pthread_mutex_unlock(&hotkey_lock);
    if (removed && snap_ok) tt_portal_shortcuts_sync(pgen, snap, hotkey_portal_activated);
}
/* the window's owner check: NULL is the thread, else a window of this thread */
static bool hotkey_owner(HWND h)
{
    if (!h) return true;
    tt_window *w = tt_window_get(h);
    if (!w) { tt_set_last_error(tt_xwin_owner(h, NULL) ? 1408 /* ERROR_WINDOW_OF_OTHER_THREAD */ : ERROR_INVALID_WINDOW_HANDLE); return false; }
    if (w->thread != tt_ensure_thread()) { tt_set_last_error(1408); return false; }
    return true;
}
static WINAPI BOOL tt_RegisterHotKey(HWND h, int id, UINT mods, UINT vk)
{
    if (!hotkey_owner(h)) return FALSE;
    if (vk > 0xFF || (mods & ~(UINT)(0xF | MOD_NOREPEAT_))) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return FALSE; }
    tt_thread *me = tt_ensure_thread();
    std::vector<tt_portal_shortcut> snap;
    tt_shm_ensure_init();
    pthread_mutex_lock(&hotkey_lock);
    hotkeys_prune_locked();
    tt_hotkey *same = nullptr;
    for (tt_hotkey &k : hotkeys) if (k.hwnd == h && k.id == id && (h || k.thread == me)) same = &k;
    for (tt_hotkey &k : hotkeys)
        if ((k.mods & 0xF) == (mods & 0xF) && k.vk == vk) {   /* the combination is taken (by this registration too) */
            pthread_mutex_unlock(&hotkey_lock);
            tt_set_last_error(1409 /* ERROR_HOTKEY_ALREADY_REGISTERED */);
            return FALSE;
        }
    if (same) { same->mods = mods; same->vk = vk; same->token = hotkey_next_token++; }   /* the same window and id: a new combination */
    else {
        if (!tt::try_vec_grow(hotkeys, hotkeys.size() + 1)) {
            pthread_mutex_unlock(&hotkey_lock);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        tt_thread_pin(me);
        hotkeys.push_back({ h, me, id, mods, vk, hotkey_next_token++ });
    }
    __atomic_store_n(&hotkey_count, (int)hotkeys.size(), __ATOMIC_RELEASE);
    tt_shm_watch_set(4, true);
    uint64_t pgen = ++hotkey_portal_gen;
    bool snap_ok = hotkeys_portal_snapshot_locked(snap);
    pthread_mutex_unlock(&hotkey_lock);
    if (snap_ok) tt_portal_shortcuts_sync(pgen, snap, hotkey_portal_activated);
    return TRUE;
}
static WINAPI BOOL tt_UnregisterHotKey(HWND h, int id)
{
    if (!hotkey_owner(h)) return FALSE;
    tt_thread *me = tt_ensure_thread();
    std::vector<tt_portal_shortcut> snap;
    tt_shm_ensure_init();
    pthread_mutex_lock(&hotkey_lock);
    for (size_t i = 0; i < hotkeys.size(); i++)
        if (hotkeys[i].hwnd == h && hotkeys[i].id == id && (h || hotkeys[i].thread == me)) {
            hotkeys[i] = hotkeys.back();
            hotkeys.pop_back();
            int cnt = (int)hotkeys.size();
            __atomic_store_n(&hotkey_count, cnt, __ATOMIC_RELEASE);
            tt_shm_watch_set(4, cnt > 0);
            uint64_t pgen = ++hotkey_portal_gen;
            bool snap_ok = hotkeys_portal_snapshot_locked(snap);
            pthread_mutex_unlock(&hotkey_lock);
            if (snap_ok) tt_portal_shortcuts_sync(pgen, snap, hotkey_portal_activated);
            return TRUE;
        }
    pthread_mutex_unlock(&hotkey_lock);
    tt_set_last_error(1419 /* ERROR_HOTKEY_NOT_REGISTERED */);
    return FALSE;
}

/* A key in two parts. key_input finds its virtual key and gives it to DirectInput and raw input, on the thread it comes
 * from; key_deliver does what a low-level hook comes before (key state, hot keys, messages) and waits for that hook, on the
 * hooks' thread for the compositor's keys (ll_defer). So what the first part reads must not wait with the second:
 * altgr_ctrl, the layout group, Num Lock. */
enum { ALTGR_CTRL_SCAN = 0x21D };   /* Windows' scan code in KBDLLHOOKSTRUCT for the left Ctrl that AltGr presses */
struct key_event { uint32_t evdev, utf32; HANDLE hkl; uint16_t scan; uint8_t vk; bool ext, down, repeat; };
static __attribute__((noinline, cold)) void log_key_deliver(const key_event &k, bool was, bool sys, HWND target)
{
    static unsigned n;
    if (__atomic_load_n(&n, __ATOMIC_RELAXED) >= 64) return;
    unsigned c = __atomic_add_fetch(&n, 1, __ATOMIC_RELAXED);
    if (c > 64) return;
    bool alt = (__atomic_load_n(&key_state[0x12], __ATOMIC_RELAXED) & 0x80) != 0;
    LPARAM lp = 1 | ((LPARAM)(uint8_t)k.scan << 16) | ((LPARAM)k.ext << 24) | ((LPARAM)(alt ? 1 : 0) << 29) | ((LPARAM)(was ? 1 : 0) << 30) | ((LPARAM)(k.down ? 0 : 1) << 31);
    tt_log("user32: key_deliver evdev=%u scan=0x%X vk=0x%02X lParam=0x%08lX down=%d sys=%d focus=%p target=%p hkl=%p mods=0x%X%s\n",
           k.evdev, (unsigned)k.scan, (unsigned)k.vk, (unsigned long)(uint32_t)lp, (int)k.down, (int)sys,
           focus_hwnd, target, k.hkl, current_mods(), c == 64 ? " (no more logged)" : "");
}
static void key_deliver(tt_window *w, const key_event &k)
{
    constexpr uint32_t ll = HOOK_BIT(WH_KEYBOARD_LL_) | HOOK_LL_BUSY;
    if (ll_waits_any(ll) && ll_defer({ [](const ll_event &e) {
            key_deliver(e.w, { e.a & 0xFFFF, e.c, e.hkl, (uint16_t)(e.b >> 8), (uint8_t)e.b, (e.d & 1) != 0, (e.a >> 16) != 0, (e.d & 2) != 0 });
        }, w, k.evdev | ((uint32_t)k.down << 16), k.vk | ((uint32_t)k.scan << 8), k.utf32, (k.ext ? 1u : 0) | (k.repeat ? 2u : 0), 0, 0, 0, k.hkl }, ll, k.repeat ? LL_REPEAT : LL_KEEP)) return;
    if ((hooked(WH_KEYBOARD_LL_) || tt_shm_watch_has_other(2)) && key_eaten(k.vk, k.scan, k.ext, k.down)) return;
    bool was = (__atomic_load_n(&key_state[k.vk], __ATOMIC_RELAXED) & 0x80) != 0, altgr = k.scan == ALTGR_CTRL_SCAN;
    set_key_state(k.vk, k.down);
    bool sys = key_is_sys(k.vk, k.down);   /* also for an eaten hot key: Alt was not pressed alone */
    if (k.down && !altgr && hotkey_pressed(k.vk, k.repeat)) return;
    /* keyboard messages go to the focus window (a dialog's control, a combo box's field), the
     * active window when nothing has the focus */
    tt_window *f = tt_window_get(focus_hwnd);
    if (!f) f = alive(w);
    if (__builtin_expect(tt_debug >= 1, 0)) log_key_deliver(k, was, sys, f ? f->hwnd : NULL);
    if (f && !raw_nolegacy(raw_kbd_rt)) post_key_msg(f, k.vk, (uint8_t)k.scan, k.ext, k.down, was, sys, k.down && !altgr ? key_chars(k.hkl, k.evdev, k.vk, k.utf32, sys) : 0);
}
static uint32_t locks_waiting;   /* tt_user_on_kb_locks calls behind waiting keys, the last one's Num Lock */
static bool num_lock_next;
static bool num_lock_on(void)
{
    return __atomic_load_n(&locks_waiting, __ATOMIC_ACQUIRE) ? __atomic_load_n(&num_lock_next, __ATOMIC_RELAXED)
                                                             : (__atomic_load_n(&key_state[0x90], __ATOMIC_RELAXED) & 1) != 0;
}
/* a key from the compositor (or SendInput): virtual key and characters from the active layout.
 * force_vk: SendInput's own virtual key (VK_NUMPAD5 stays VK_NUMPAD5 without Num Lock) */
extern "C" unsigned tt_evdev_to_dik(uint32_t evdev, uint8_t scan, bool ext)
{
    if (evdev == 119 /* KEY_PAUSE */) return 0xC5u /* DIK_PAUSE */;
    return (unsigned)scan | (ext ? 0x80u : 0u);
}
void tt_user32::key_input(tt_window *w, uint32_t evdev, bool down, uint32_t utf32, bool repeat, uint8_t force_vk)
{
    uint8_t scan; bool ext;
    if (!tt_kbd_scan(evdev, &scan, &ext)) return;
    tt_window *f = tt_window_get(focus_hwnd);
    if (!f) f = w;
    HANDLE hkl = f ? thread_hkl_of(f->thread) : NULL;
    uint8_t vk = force_vk ? force_vk : tt_kbd_vk(hkl, evdev);
    if (uint8_t nav = tt_kbd_numpad_nav(evdev)) if (!force_vk && !num_lock_on()) vk = nav;   /* the keypad without Num Lock */
    /* AltGr (right Alt on a layout with KLLF_ALTGR) is Ctrl+Alt on Windows: the layout injects a
     * left Ctrl before it goes down and before it comes up, so Ctrl and Alt are both down while it
     * is held. That Ctrl is a key event of its own: DirectInput reports DIK_LCONTROL and raw input
     * a WM_INPUT for it, before the right Alt (bug: only the window messages had it) */
    if (vk == 0xA5 && (down ? tt_kbd_altgr(hkl) : __atomic_load_n(&altgr_ctrl, __ATOMIC_RELAXED))) {
        if (!repeat) tt_dinput_keyboard(0x1D, down);
        __atomic_store_n(&altgr_ctrl, down, __ATOMIC_RELAXED);
        tt_emit_raw_key(0x1D, false, 0x11, down, f ? f->hwnd : NULL);
        key_deliver(w, { evdev, 0, hkl, ALTGR_CTRL_SCAN, 0xA2, false, down, repeat });
    }
    if (!repeat) tt_dinput_keyboard(tt_evdev_to_dik(evdev, scan, ext), down);   /* DIK codes: scan|80h, Pause=C5h (SPE-2) */
    if (!vk) return;
    tt_emit_raw_key(scan, ext, generic_vk(vk), down, f ? f->hwnd : NULL);
    key_deliver(w, { evdev, utf32, hkl, scan, vk, ext, down, repeat });
}
void tt_user_on_key(tt_window *w, uint32_t evdev, bool down, uint32_t sym, uint32_t utf32, bool repeat)
{
    note_input();
    (void)sym;
    key_input(w, evdev, down, utf32, repeat, 0);
}
/* A key already held when the compositor gave us the keyboard (wl_keyboard.enter): down for GetAsyncKeyState and, in input
 * order, in the sync state of the thread the keys go to, as Windows syncs a thread's key state with the async one when it
 * comes to the foreground. No message, no low-level hook call, no toggle: the key went down while another program had the
 * input (bug: a movement key or Ctrl held across Alt+Tab read up until pressed again). */
static void held_key_run(void *p)
{
    struct tt_msgq *q = my_queue();
    if (q == &dead_queue) return;
    uint8_t vk = (uint8_t)(uintptr_t)p, g = generic_vk(vk);
    /* released since: its key-up, queued after this call, may already have been taken by a filtered PeekMessage (bug: the
     * key stuck down). (sync_key_seq stays, as in sync_released_run) */
    if (__atomic_load_n(&key_state[vk], __ATOMIC_RELAXED) & 0x80) q->sync_keys[vk] |= 0x80;
    if (__atomic_load_n(&key_state[g], __ATOMIC_RELAXED) & 0x80) q->sync_keys[g] |= 0x80;
}
static void held_key(tt_window *w, uint8_t vk)
{
    /* behind the focus event and keys waiting for a low-level hook */
    if (ll_waits(HOOK_BIT(WH_KEYBOARD_LL_) | HOOK_LL_BUSY) &&
        ll_defer({ [](const ll_event &e) { held_key(e.w, (uint8_t)e.a); }, w, vk }, HOOK_BIT(WH_KEYBOARD_LL_) | HOOK_LL_BUSY)) return;
    if (!alive(w)) return;
    uint8_t g = generic_vk(vk);
    /* down already (a key event came first, or kept down by tt_user_on_keys_lost): only the sync state of the thread it goes to now */
    if (!(__atomic_fetch_or(&key_state[vk], 0x80, __ATOMIC_RELAXED) & 0x80)) {
        __atomic_add_fetch(&key_async_seq[vk], 1, __ATOMIC_RELEASE);
        tt_shm_key_publish(vk, true, false);
        if (g != vk) { __atomic_or_fetch(&key_state[g], 0x80, __ATOMIC_RELAXED); __atomic_add_fetch(&key_async_seq[g], 1, __ATOMIC_RELEASE); tt_shm_key_publish(g, true, false); }
    }
    tt_window *f = tt_window_get(focus_hwnd);
    if (!f) f = alive(w);
    if (f && !tt_post_thread_call_input(f->thread, held_key_run, (void *)(uintptr_t)vk)) {
        if (__builtin_expect(tt_debug, 0)) {
            static unsigned held_drop_n;
            extern bool tt_trace_budget(unsigned *n, const char *what);
            if (tt_trace_budget(&held_drop_n, "user32 held key sync dropped"))
                TT_TRACE("user32: held key sync dropped (queue full)\n");
        }
    }
}
void tt_user_on_focus_keys(tt_window *w, const uint32_t *evdev, size_t n)
{
    if (!alive(w)) return;
    tt_window *f = tt_window_get(focus_hwnd);
    HANDLE hkl = thread_hkl_of((f ? f : w)->thread);
    for (size_t i = 0; i < n; i++) {
        uint8_t scan; bool ext;
        if (!tt_kbd_scan(evdev[i], &scan, &ext)) continue;
        uint8_t vk = tt_kbd_vk(hkl, evdev[i]);
        if (uint8_t nav = tt_kbd_numpad_nav(evdev[i])) if (!num_lock_on()) vk = nav;
        if (vk == 0xA5 && tt_kbd_altgr(hkl)) {   /* AltGr: its left Ctrl too (key_input) */
            __atomic_store_n(&altgr_ctrl, true, __ATOMIC_RELAXED);
            tt_dinput_sync_key(0x1D, true);
            held_key(w, 0xA2);
        }
        tt_dinput_sync_key(tt_evdev_to_dik(evdev[i], scan, ext), true);
        if (vk) held_key(w, vk);
    }
}
/* the compositor's lock state and layout group (wl_keyboard.modifiers) */
static void locks_event(HANDLE hkl, bool caps, bool num)   /* hkl: the layout the user switched to, or NULL */
{
    if (caps) __atomic_or_fetch(&key_state[0x14], 1, __ATOMIC_RELAXED); else __atomic_and_fetch(&key_state[0x14], (uint8_t)~1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&key_async_seq[0x14], 1, __ATOMIC_RELEASE);
    if (num) __atomic_or_fetch(&key_state[0x90], 1, __ATOMIC_RELAXED); else __atomic_and_fetch(&key_state[0x90], (uint8_t)~1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&key_async_seq[0x90], 1, __ATOMIC_RELEASE);
    if (hkl) {
        tt_window *f = tt_window_get(focus_hwnd);
        if (!f) f = tt_window_get(active_hwnd);
        if (f) queue_post(f->thread, f->hwnd, 0x0051 /* WM_INPUTLANGCHANGE */, 0, (LPARAM)hkl);
    }
}
void tt_user_on_kb_locks(uint32_t group, bool caps, bool num)
{
    HANDLE hkl = tt_kbd_set_group(group);   /* at once, and Num Lock where num_lock_on sees it: for the next key_input */
    if (ll_waits(HOOK_LL_BUSY)) {
        __atomic_store_n(&num_lock_next, num, __ATOMIC_RELAXED);
        __atomic_add_fetch(&locks_waiting, 1, __ATOMIC_RELEASE);
        if (ll_defer({ [](const ll_event &e) { locks_event(e.hkl, e.a, e.b); __atomic_sub_fetch(&locks_waiting, 1, __ATOMIC_RELEASE); }, NULL, caps, num, 0, 0, 0, 0, 0, hkl }, HOOK_LL_BUSY)) return;
        __atomic_sub_fetch(&locks_waiting, 1, __ATOMIC_RELEASE);
    }
    locks_event(hkl, caps, num);
}

WPARAM tt_user32::mouse_keys(void)
{
    WPARAM k = 0;
    if (__atomic_load_n(&key_state[0x01], __ATOMIC_RELAXED) & 0x80) k |= 1;
    if (__atomic_load_n(&key_state[0x02], __ATOMIC_RELAXED) & 0x80) k |= 2;
    if (__atomic_load_n(&key_state[0x10], __ATOMIC_RELAXED) & 0x80) k |= 4;
    if (__atomic_load_n(&key_state[0x11], __ATOMIC_RELAXED) & 0x80) k |= 8;
    if (__atomic_load_n(&key_state[0x04], __ATOMIC_RELAXED) & 0x80) k |= 0x10;
    if (__atomic_load_n(&key_state[0x05], __ATOMIC_RELAXED) & 0x80) k |= 0x20;
    if (__atomic_load_n(&key_state[0x06], __ATOMIC_RELAXED) & 0x80) k |= 0x40;
    return k;
}
bool tt_user32::pointer_locked;
bool tt_user32::locked_moved;
uint32_t tt_user32::cursor_epoch, tt_user32::lock_epoch;
void tt_user32::set_pointer_locked(bool locked)
{
    if (pointer_locked != locked) { cursor_moved_by_program(); __atomic_store_n(&lock_epoch, lock_epoch + 1, __ATOMIC_RELAXED); }
    __atomic_store_n(&pointer_locked, locked, __ATOMIC_RELEASE);
    locked_moved = false;
}

/* caller holds input_state_lock */
void tt_user32::clamp_clip(void)
{
    if (!clip_active) return;
    if (vcur_x < (double)clip_rect.left) vcur_x = (double)clip_rect.left;
    else if (vcur_x >= (double)clip_rect.right) vcur_x = (double)clip_rect.right - 1.0;
    if (vcur_y < (double)clip_rect.top) vcur_y = (double)clip_rect.top;
    else if (vcur_y >= (double)clip_rect.bottom) vcur_y = (double)clip_rect.bottom - 1.0;
}

/* Mouse input goes to the capture window, else to the deepest window under the pointer inside the
 * toplevel w; the latter is hit-tested when the thread retrieves it (hit_test_input). */
void tt_user32::post_mouse(tt_window *w, UINT msg, WPARAM extra)
{
    if (raw_nolegacy(raw_mouse_rt)) return;
    POINT p = cursor_pos_get();
    tt_window *t = tt_window_get(capture_hwnd);
    if (!t && w && tt_window_is_click_through(w)) {
        w = topmost_child(NULL, [&](tt_window *c) {
            return c->visible && !c->minimized && !tt_window_is_click_through(c) && on_window(c, p);
        });
    } else if (!t && w && (w->exstyle & 0x20 /* WS_EX_TRANSPARENT */) && w->thread) {
        /* Win11 26100 (sweep147 hit/hit2): WS_EX_TRANSPARENT without WS_EX_LAYERED passes through only to same-thread windows */
        tt_window *under = topmost_child(NULL, [&](tt_window *c) {
            return c != w && c->visible && !c->minimized && !tt_window_is_click_through(c) &&
                   !(c->exstyle & 0x20) && c->thread == w->thread && z_above(w, c) && on_window(c, p);
        });
        if (under) w = under;
    }
    if (w && tt_xembed_route_mouse(w->hwnd, p, msg, mouse_keys() | extra, t != NULL)) return;   /* over a child of another process */
    if (!t) t = w ? deepest_child(w, p) : NULL;
    if (!t) return;
    LONG ox, oy; client_origin(t, &ox, &oy);
    LPARAM lp = (LPARAM)((((p.y - oy) & 0xFFFF) << 16) | ((p.x - ox) & 0xFFFF));
    queue_input(t->thread, t->hwnd, msg, mouse_keys() | extra, lp, true);   /* captured too: hit_test_input routes it (CS_DBLCLKS) */
}

constexpr uint32_t LL_MOUSE = HOOK_BIT(WH_MOUSE_LL_) | HOOK_LL_BUSY;
void tt_user_on_pointer_enter(tt_window *w, bool entered)
{
    if (ll_waits(HOOK_LL_BUSY) && ll_defer({ [](const ll_event &e) { tt_user_on_pointer_enter(e.w, e.a); }, w, entered }, HOOK_LL_BUSY)) return;
    pthread_mutex_lock(&input_state_lock);
    pointer_window = entered ? alive(w) : NULL;   /* (destroy_window clears it under the lock, after `destroyed`) */
    pthread_mutex_unlock(&input_state_lock);
    if (!entered) { track_pointer_left(); tt_xembed_pointer_left(); }                  /* WM_MOUSELEAVE only for TrackMouseEvent(TME_LEAVE) */
}
void tt_user32::surface_origin(tt_window *w, LONG *x, LONG *y) { RECT r; tt_window_surface_rect(w, &r); *x = r.left; *y = r.top; }
/* Motion may wait for a low-level hook. When the program has moved the cursor since (SetCursorPos, ClipCursor) or the pointer
 * lock changed, a position from before is void: the camera would jump with it (epoch: cursor_epoch when it came). Not for
 * SendInput, whose caller asked for the position. */
static bool motion_void(tt_window *w, uint32_t epoch) { return !alive(w) || (epoch != __atomic_load_n(&cursor_epoch, __ATOMIC_RELAXED) && !in_send_input); }
static void pointer_motion(tt_window *w, double sx, double sy, uint32_t epoch)
{
    if (ll_waits_any(LL_MOUSE) && ll_defer({ [](const ll_event &e) { pointer_motion(e.w, e.x, e.y, e.epoch); }, w, 0, 0, 0, 0, sx, sy, epoch }, LL_MOUSE, LL_REPLACE)) return;
    LONG ox, oy; surface_origin(w, &ox, &oy);   /* surface coordinates: the menu bar and scroll bars are on the surface too */
    POINT mpt = { (LONG)floor(ox + sx), (LONG)floor(oy + sy) };
    if ((hooked(WH_MOUSE_LL_) || tt_shm_watch_has_other(3)) &&
        (motion_void(w, epoch) || (hooked(WH_MOUSE_LL_) && ll_mouse_eaten(WM_MOUSEMOVE, mpt, 0)) ||
         (tt_shm_watch_has_other(3) && tt_xproc_ll_mouse_eaten(WM_MOUSEMOVE, mpt.x, mpt.y, 0, in_send_input, (uint64_t)injected_extra))))
        return;
    pthread_mutex_lock(&input_state_lock);
    if (motion_void(w, epoch)) { pthread_mutex_unlock(&input_state_lock); return; }
    pointer_window = w;
    vcur_x = ox + sx; vcur_y = oy + sy;
    clamp_clip();
    LONG nx = (LONG)floor(vcur_x), ny = (LONG)floor(vcur_y);
    cursor_pos_store_locked(nx, ny);
    pthread_mutex_unlock(&input_state_lock);
    mouse_move_record(nx, ny, in_send_input ? (ULONG_PTR)injected_extra : 0);
    post_mouse(w, WM_MOUSEMOVE, 0);
    track_motion();
}
void tt_user_on_pointer_motion(tt_window *w, double sx, double sy)
{
    note_input();
    pointer_motion(w, sx, sy, __atomic_load_n(&cursor_epoch, __ATOMIC_RELAXED));
}
/* the virtual cursor for games that warp the pointer (mouse-look). epoch: lock_epoch when it came. A SetCursorPos since does
 * not void a relative motion: a game that centres the cursor every frame would lose what the user moved meanwhile. */
static void locked_motion(double dx, double dy, uint32_t epoch)
{
    if (!__atomic_load_n(&pointer_locked, __ATOMIC_ACQUIRE)) return;
    if (ll_waits_any(LL_MOUSE) && ll_defer({ [](const ll_event &e) { locked_motion(e.x, e.y, e.epoch); }, NULL, 0, 0, 0, 0, dx, dy, epoch }, LL_MOUSE, LL_ADD)) return;
    if (hooked(WH_MOUSE_LL_) || tt_shm_watch_has_other(3)) {
        pthread_mutex_lock(&input_state_lock);
        bool locked = pointer_locked && pointer_window && epoch == lock_epoch;
        POINT np = { (LONG)floor(vcur_x + dx), (LONG)floor(vcur_y + dy) }, old = cursor_pos_get();
        pthread_mutex_unlock(&input_state_lock);
        if (locked && (np.x != old.x || np.y != old.y) &&
            ((hooked(WH_MOUSE_LL_) && ll_mouse_eaten(WM_MOUSEMOVE, np, 0)) ||
             (tt_shm_watch_has_other(3) && tt_xproc_ll_mouse_eaten(WM_MOUSEMOVE, np.x, np.y, 0, in_send_input, (uint64_t)injected_extra))))
            return;
    }
    tt_window *pw = NULL;
    LONG rec_x = 0, rec_y = 0;
    pthread_mutex_lock(&input_state_lock);
    if (pointer_locked && pointer_window && epoch == lock_epoch) {
        POINT old = cursor_pos_get();
        vcur_x += dx; vcur_y += dy;
        clamp_clip();
        LONG nx = (LONG)floor(vcur_x), ny = (LONG)floor(vcur_y);
        if (nx != old.x || ny != old.y) {
            cursor_pos_store_locked(nx, ny);
            rec_x = nx; rec_y = ny;
            locked_moved = true;
            pw = pointer_window;
        }
    }
    pthread_mutex_unlock(&input_state_lock);
    if (pw) {
        mouse_move_record(rec_x, rec_y, in_send_input ? (ULONG_PTR)injected_extra : 0);
        post_mouse(pw, WM_MOUSEMOVE, 0);
    }
}
void tt_user_on_pointer_relative(double dx, double dy, double udx, double udy, bool absolute)
{
    note_input();
    tt_dinput_mouse_move(udx, udy);                                    /* DirectInput reports unaccelerated motion */
    bool local = raw_on(raw_mouse_rt), remote = tt_shm_watch_has_other(0);
    if (local || remote) {
        /* raw input is unaccelerated, integer counts; keep fractional remainders */
        raw_acc_x += udx; raw_acc_y += udy;
        LONG ix = (LONG)raw_acc_x, iy = (LONG)raw_acc_y;
        raw_acc_x -= ix; raw_acc_y -= iy;
        if (ix || iy) {
            bool fg = raw_foreground_active();
            RAWINPUT ri = { 0 /* RIM_TYPEMOUSE */, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } };
            ri.d.mouse.usFlags = 0 /* MOUSE_MOVE_RELATIVE */; ri.d.mouse.lLastX = ix; ri.d.mouse.lLastY = iy;
            if (local && fg) post_raw(&ri);
            bool remote_fg = remote &&
                xproc_broadcast_raw_mouse(ix, iy, 0 /* MOUSE_MOVE_RELATIVE */, in_send_input, (ULONG)injected_extra, fg && local, current_desk_hash(NULL));
            if (local && !fg) post_raw(&ri, remote_fg);
        }
    }
    if (!absolute) locked_motion(dx, dy, __atomic_load_n(&lock_epoch, __ATOMIC_RELAXED));
}
struct mouse_button { UINT msg; uint8_t vk; WORD x; USHORT raw; };
static void pointer_button(tt_window *w, const mouse_button &b, bool down)
{
    if (ll_waits_any(LL_MOUSE) && ll_defer({ [](const ll_event &e) { pointer_button(alive(e.w), { e.a, (uint8_t)e.b, (WORD)e.c, 0 }, e.d); }, w, b.msg, b.vk, b.x, down }, LL_MOUSE)) return;
    POINT cp = cursor_pos_get();
    if (hooked(WH_MOUSE_LL_) && ll_mouse_eaten(b.msg, cp, b.x)) return;
    if (tt_shm_watch_has_other(3) && tt_xproc_ll_mouse_eaten(b.msg, cp.x, cp.y, (DWORD)b.x << 16, in_send_input, (uint64_t)injected_extra)) return;
    if (down && w) __atomic_store_n(&button_hwnd, w->hwnd, __ATOMIC_RELAXED);
    if (down) { __atomic_store_n(&key_pressed_async[b.vk], 1, __ATOMIC_RELAXED); __atomic_or_fetch(&key_state[b.vk], 0x80, __ATOMIC_RELAXED); }
    else __atomic_and_fetch(&key_state[b.vk], (uint8_t)~0x80, __ATOMIC_RELAXED);
    __atomic_add_fetch(&key_async_seq[b.vk], 1, __ATOMIC_RELEASE);
    tt_shm_key_publish(b.vk, down, down);
    post_mouse(w, b.msg, (WPARAM)b.x << 16);
}
void tt_user_on_pointer_button(tt_window *w, uint32_t button, bool down)
{
    note_input();
    mouse_button b;
    switch (button) {
    case 0x110: b = { down ? (UINT)WM_LBUTTONDOWN : (UINT)WM_LBUTTONUP, 1, 0, (USHORT)(down ? 0x1 : 0x2) }; break;
    case 0x111: b = { down ? (UINT)WM_RBUTTONDOWN : (UINT)WM_RBUTTONUP, 2, 0, (USHORT)(down ? 0x4 : 0x8) }; break;
    case 0x112: b = { down ? (UINT)WM_MBUTTONDOWN : (UINT)WM_MBUTTONUP, 4, 0, (USHORT)(down ? 0x10 : 0x20) }; break;
    case 0x113: b = { down ? (UINT)WM_XBUTTONDOWN : (UINT)WM_XBUTTONUP, 5, 1, (USHORT)(down ? 0x40 : 0x80) }; break;
    case 0x114: b = { down ? (UINT)WM_XBUTTONDOWN : (UINT)WM_XBUTTONUP, 6, 2, (USHORT)(down ? 0x100 : 0x200) }; break;
    default: return;
    }
    tt_dinput_mouse_button((int)(button - 0x110), down);
    bool local = raw_on(raw_mouse_rt), remote = tt_shm_watch_has_other(0);
    if (local || remote) {
        bool fg = raw_foreground_active();
        RAWINPUT ri = { 0, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } };
        ri.d.mouse.usButtonFlags = b.raw;
        if (local && fg) post_raw(&ri);
        bool remote_fg = remote &&
            tt_xproc_broadcast_raw_mouse_btn(b.raw, 0, in_send_input, (ULONG)injected_extra, fg && local, current_desk_hash(w));
        if (local && !fg) post_raw(&ri, remote_fg);
    }
    pointer_button(w, b, down);
}
static void pointer_axis(tt_window *w, bool horizontal, int value120)
{
    if (ll_waits_any(LL_MOUSE) && ll_defer({ [](const ll_event &e) { pointer_axis(alive(e.w), e.a, (int)e.b); }, w, horizontal, (uint32_t)value120 }, LL_MOUSE)) return;
    POINT p = cursor_pos_get();
    UINT wm = horizontal ? WM_MOUSEHWHEEL : WM_MOUSEWHEEL;
    if (hooked(WH_MOUSE_LL_) && ll_mouse_eaten(wm, p, (WORD)value120)) return;
    if (tt_shm_watch_has_other(3) && tt_xproc_ll_mouse_eaten(wm, p.x, p.y, (DWORD)(uint16_t)(int16_t)value120 << 16, in_send_input, (uint64_t)injected_extra)) return;
    if (w && !raw_nolegacy(raw_mouse_rt) && tt_xembed_route_mouse(w->hwnd, p, wm,
                                                                  mouse_keys() | ((WPARAM)(uint16_t)(int16_t)value120 << 16), false)) return;
    if (raw_nolegacy(raw_mouse_rt)) return;
    bool under;   /* (the program moved the pointer off w, which a locked or hidden one allows: the focus window) */
    tt_window *t = wheel_target(w && on_window(w, p) && !tt_window_is_click_through(w) ? w : NULL, p, tt_window_get(focus_hwnd), &under);
    if (!t) t = w;
    if (!t) return;
    LPARAM lp = (LPARAM)(((p.y & 0xFFFF) << 16) | (p.x & 0xFFFF));   /* wheel uses screen coords */
    queue_input(t->thread, t->hwnd, wm, mouse_keys() | ((WPARAM)(uint16_t)(int16_t)value120 << 16), lp, under);
}
void tt_user_on_pointer_axis(tt_window *w, bool horizontal, int value120)
{
    note_input();
    if (!horizontal) tt_dinput_mouse_wheel(value120);
    USHORT bf = horizontal ? 0x800 : 0x400;
    USHORT bd = (USHORT)(int16_t)value120;
    bool local = raw_on(raw_mouse_rt), remote = tt_shm_watch_has_other(0);
    if (local || remote) {
        bool fg = raw_foreground_active();
        RAWINPUT ri = { 0, sizeof(RAWINPUT), (HANDLE)1, 0, { 0 } };
        ri.d.mouse.usButtonFlags = bf; ri.d.mouse.usButtonData = bd;
        if (local && fg) post_raw(&ri);
        bool remote_fg = remote &&
            tt_xproc_broadcast_raw_mouse_btn(bf, bd, in_send_input, (ULONG)injected_extra, fg && local, current_desk_hash(w));
        if (local && !fg) post_raw(&ri, remote_fg);
    }
    pointer_axis(w, horizontal, value120);
}

/* H89 P2-2 test hook (TITANIA_TEST_HOOKS=1): inject fractional pointer motion (centipixels) on active_hwnd. */
uint32_t tt_user_test_h89_cursor(int op, int a, int b)
{
    tt_window *w = tt_window_get(__atomic_load_n(&active_hwnd, __ATOMIC_ACQUIRE));
    if (!w) return 0;
    if (op == 94) {
        tt_user_on_pointer_motion(w, a / 100.0, b / 100.0);
        return 1;
    }
    if (op == 95) {
        tt_user_on_pointer_enter(w, true);
        tt_user_on_pointer_relative(a / 100.0, b / 100.0, a / 100.0, b / 100.0, false);
        return 1;
    }
    return 0;
}

TT_EXPORTS("user32", user32_events, TT_X(DefWindowProcW), TT_X(DefWindowProcA), TT_X(CallWindowProcW), TT_X(CallWindowProcA), TT_X(RegisterHotKey),
    TT_X(UnregisterHotKey))
/* user32!DefWindowProcA/W forward to ntdll on Windows (same function pointer preserves identity) */
TT_EXPORTS("ntdll", user32_ntdll_procs,
    { "NtdllDefWindowProc_A", (void *)tt_DefWindowProcA }, { "NtdllDefWindowProc_W", (void *)tt_DefWindowProcW })
